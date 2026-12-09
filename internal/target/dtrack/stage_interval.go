package dtrack

import (
	"fmt"
	"strings"
	"time"
)

const (
	openEndMarker       = ".."
	maxPropertyValueLen = 255
)

// DefaultDeploymentGapTolerance is the default time a new pod may start after a deployment
// interval was closed and still continue that interval.
const DefaultDeploymentGapTolerance = 2 * time.Minute

// StageInterval represents a single ISO-8601 time interval (<Start>/<End>).
// If End == nil, the deployment is currently active in this stage (<Start>/..).
type StageInterval struct {
	Start time.Time
	End   *time.Time
}

// ParseStageIntervals parses a comma-separated ISO-8601 interval string, e.g.:
// "2026-10-01T10:00:00Z/2026-10-15T14:30:00Z,2026-10-20T08:00:00Z/.."
func ParseStageIntervals(raw string) ([]StageInterval, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}

	parts := strings.Split(raw, ",")
	intervals := make([]StageInterval, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		bounds := strings.SplitN(part, "/", 2)
		start, err := time.Parse(time.RFC3339, strings.TrimSpace(bounds[0]))
		if err != nil {
			return nil, fmt.Errorf("invalid interval start %q: %w", bounds[0], err)
		}

		var endPtr *time.Time
		if len(bounds) == 2 {
			endStr := strings.TrimSpace(bounds[1])
			if endStr != "" && endStr != openEndMarker {
				end, err := time.Parse(time.RFC3339, endStr)
				if err != nil {
					return nil, fmt.Errorf("invalid interval end %q: %w", endStr, err)
				}
				endUTC := end.UTC()
				endPtr = &endUTC
			}
		}

		intervals = append(intervals, StageInterval{
			Start: start.UTC(),
			End:   endPtr,
		})
	}

	return intervals, nil
}

// FormatStageIntervals serializes the intervals back into ISO-8601 format
// and ensures that Dependency-Track's 255-character limit is respected.
func FormatStageIntervals(intervals []StageInterval) string {
	if len(intervals) == 0 {
		return ""
	}

	formatSlice := func(slice []StageInterval) string {
		strs := make([]string, 0, len(slice))
		for _, iv := range slice {
			startStr := iv.Start.UTC().Format(time.RFC3339)
			if iv.End == nil {
				strs = append(strs, startStr+"/"+openEndMarker)
			} else {
				strs = append(strs, startStr+"/"+iv.End.UTC().Format(time.RFC3339))
			}
		}
		return strings.Join(strs, ",")
	}

	res := formatSlice(intervals)
	// Prevent VARCHAR(255) overflow in case of frequent rollbacks:
	// Always retain the very first interval (first_deployed_at) and the most recent intervals.
	for len(res) > maxPropertyValueLen && len(intervals) > 2 {
		intervals = append(intervals[:1], intervals[2:]...)
		res = formatSlice(intervals)
	}
	return res
}

// OpenIntervalInput are the inputs of OpenStageInterval.
type OpenIntervalInput struct {
	// ReleaseStart is the creation time of the ReplicaSet (first deployment of the release).
	ReleaseStart time.Time
	// PodStart is the creation time of the pod. Zero if unknown.
	PodStart time.Time
	// Now is the current time. Zero means time.Now().
	Now time.Time
	// GapTolerance merges a closed interval with a new pod starting shortly after it. <= 0 disables this.
	GapTolerance time.Duration
	// ImageChanged tells that the pod runs a different image than the one recorded for the same
	// project version (rolling release of a mutable version).
	ImageChanged bool
}

// OpenStageInterval decides how the interval list of a stage changes when the project
// is seen running in that stage. All times are handled with the second resolution of the
// stored format, so a repeated sync of the same pod never looks like a newer pod.
//
//   - No history: a new open interval starts at ReleaseStart (ReplicaSet creation time).
//   - Last interval open: the project is already active, nothing is opened. Only if the
//     list consists of this single interval may its start move back to an older
//     ReleaseStart (e.g. an older ReplicaSet seen in a second namespace). With earlier
//     intervals present the start is never touched, otherwise a rollback (which reuses an
//     old ReplicaSet) would be rewritten to the ReplicaSet's creation time.
//   - Last interval closed: this is a redeployment (e.g. rollback) starting at PodStart
//     (creation time of the new pod). If PodStart lies within GapTolerance after the end of
//     the closed interval (pod restart, Recreate strategy, node drain), the closed interval
//     is re-opened instead, so a short interruption does not look like a redeployment.
//     A GapTolerance <= 0 disables this merging.
//   - ImageChanged (a different image of the same project version): a new release. An open
//     interval ends at PodStart and a new one starts there; a closed interval is never
//     re-opened by the gap tolerance. A known PodStart that is not later than the start of
//     the last interval belongs to an older pod (e.g. an old pod re-synced during a rollout)
//     and is no new release. Neither is an unknown PodStart for an open interval, because
//     the time of the release cannot be told.
//
// A PodStart in the future (clock skew) is capped at Now.
func OpenStageInterval(existingRaw string, in OpenIntervalInput) string {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC().Truncate(time.Second)
	releaseStart := now
	if !in.ReleaseStart.IsZero() {
		releaseStart = in.ReleaseStart.UTC().Truncate(time.Second)
	}
	podKnown := !in.PodStart.IsZero()
	// Unknown pod start: assume "now". The (possibly much older) releaseStart must not be
	// used here, it could re-open an old closed interval on a rollback.
	podStart := now
	if podKnown {
		podStart = in.PodStart.UTC().Truncate(time.Second)
		if podStart.After(now) {
			podStart = now
		}
	}

	intervals, err := ParseStageIntervals(existingRaw)
	if err != nil || len(intervals) == 0 {
		return FormatStageIntervals([]StageInterval{{Start: releaseStart, End: nil}})
	}

	last := &intervals[len(intervals)-1]
	stalePod := podKnown && !podStart.After(last.Start)
	newRelease := in.ImageChanged && podKnown && !stalePod
	if last.End == nil {
		if newRelease {
			last.End = &podStart
			intervals = append(intervals, StageInterval{Start: podStart, End: nil})
			return FormatStageIntervals(intervals)
		}
		if len(intervals) == 1 && releaseStart.Before(last.Start) {
			last.Start = releaseStart
		}
		return FormatStageIntervals(intervals)
	}

	preventMerge := in.ImageChanged && !stalePod
	if !preventMerge && in.GapTolerance > 0 && !podStart.After(last.End.Add(in.GapTolerance)) {
		last.End = nil
		return FormatStageIntervals(intervals)
	}

	start := podStart
	if start.Before(*last.End) {
		start = *last.End
	}
	intervals = append(intervals, StageInterval{Start: start, End: nil})
	return FormatStageIntervals(intervals)
}

// CloseStageInterval closes the currently open interval when deactivating a project version.
func CloseStageInterval(existingRaw string, deactivatedAt time.Time) string {
	if deactivatedAt.IsZero() {
		deactivatedAt = time.Now().UTC()
	} else {
		deactivatedAt = deactivatedAt.UTC()
	}

	intervals, err := ParseStageIntervals(existingRaw)
	if err != nil || len(intervals) == 0 {
		return existingRaw
	}

	last := &intervals[len(intervals)-1]
	if last.End == nil {
		if deactivatedAt.Before(last.Start) {
			deactivatedAt = last.Start
		}
		last.End = &deactivatedAt
	}
	return FormatStageIntervals(intervals)
}

// IsActiveAt checks whether the project was active in this stage at timestamp t
// (can be used for historical trend calculations).
func IsActiveAt(intervals []StageInterval, t time.Time) bool {
	for _, iv := range intervals {
		if t.Before(iv.Start) {
			continue
		}
		if iv.End == nil || !t.After(*iv.End) {
			return true
		}
	}
	return false
}
