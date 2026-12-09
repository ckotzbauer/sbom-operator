package dtrack

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	dtrack "github.com/DependencyTrack/client-go"
	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const releaseTol = 2 * time.Minute

// A new image for the same version splits the open interval at the start of the new pod.
func TestOpenStageInterval_ImageChanged_SplitsOpenInterval(t *testing.T) {
	open := "2026-11-01T08:00:00Z/.."
	v := OpenStageInterval(open, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: tm(5, 8, 0), Now: tm(5, 8, 1), GapTolerance: releaseTol, ImageChanged: true})
	assert.Equal(t, "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z,2026-11-05T08:00:00Z/..", v)

	// the same pod synced again (retry, reconcile) does not split a second time
	again := OpenStageInterval(v, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: tm(5, 8, 0), Now: tm(5, 8, 5), GapTolerance: releaseTol, ImageChanged: true})
	assert.Equal(t, v, again)

	// the next release splits again
	v2 := OpenStageInterval(v, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: tm(7, 8, 0), Now: tm(7, 8, 1), GapTolerance: releaseTol, ImageChanged: true})
	assert.Equal(t, "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z,2026-11-05T08:00:00Z/2026-11-07T08:00:00Z,2026-11-07T08:00:00Z/..", v2)
}

// Without a changed image the open interval is never touched.
func TestOpenStageInterval_ImageUnchanged_KeepsOpenInterval(t *testing.T) {
	open := "2026-11-01T08:00:00Z/.."
	assert.Equal(t, open, OpenStageInterval(open, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: tm(5, 8, 0), Now: tm(5, 8, 1), GapTolerance: releaseTol}))
}

// The old pod was already removed, the new one starts within the gap tolerance: with a changed
// image this is a new release, without it a restart.
func TestOpenStageInterval_ImageChanged_IgnoresGapTolerance(t *testing.T) {
	closed := "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z"
	podStart := time.Date(2026, 11, 5, 8, 0, 30, 0, time.UTC)
	now := tm(5, 8, 1)

	assert.Equal(t, "2026-11-01T08:00:00Z/..", OpenStageInterval(closed, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: podStart, Now: now, GapTolerance: releaseTol}))
	assert.Equal(t,
		"2026-11-01T08:00:00Z/2026-11-05T08:00:00Z,2026-11-05T08:00:30Z/..",
		OpenStageInterval(closed, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: podStart, Now: now, GapTolerance: releaseTol, ImageChanged: true}))
}

// An unknown pod start or a pod that is not newer than the current interval is no new release.
func TestOpenStageInterval_ImageChanged_NeedsNewerPod(t *testing.T) {
	open := "2026-11-05T08:00:00Z/.."

	// pod start unknown
	assert.Equal(t, open, OpenStageInterval(open, OpenIntervalInput{ReleaseStart: tm(5, 8, 0), PodStart: time.Time{}, Now: tm(6, 8, 0), GapTolerance: releaseTol, ImageChanged: true}))
	// old pod (older than the current release), e.g. seen again during a rollout
	assert.Equal(t, open, OpenStageInterval(open, OpenIntervalInput{ReleaseStart: tm(5, 8, 0), PodStart: tm(3, 8, 0), Now: tm(6, 8, 0), GapTolerance: releaseTol, ImageChanged: true}))
	// same start
	assert.Equal(t, open, OpenStageInterval(open, OpenIntervalInput{ReleaseStart: tm(5, 8, 0), PodStart: tm(5, 8, 0), Now: tm(6, 8, 0), GapTolerance: releaseTol, ImageChanged: true}))
}

// A pod start in the future (clock skew) is capped at now.
func TestOpenStageInterval_ImageChanged_CapsSplitAtNow(t *testing.T) {
	v := OpenStageInterval("2026-11-01T08:00:00Z/..", OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: tm(5, 8, 10), Now: tm(5, 8, 0), GapTolerance: releaseTol, ImageChanged: true})
	assert.Equal(t, "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z,2026-11-05T08:00:00Z/..", v)
}

// A closed interval is not re-opened for a new image, even if the pod start is unknown:
// the new release starts at "now" instead of merging into the old one.
func TestOpenStageInterval_ImageChanged_ClosedIntervalUnknownPodStart(t *testing.T) {
	closed := "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z"
	now := time.Date(2026, 11, 5, 8, 0, 30, 0, time.UTC)

	assert.Equal(t, "2026-11-01T08:00:00Z/..", OpenStageInterval(closed, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), Now: now, GapTolerance: releaseTol}))
	assert.Equal(t,
		"2026-11-01T08:00:00Z/2026-11-05T08:00:00Z,2026-11-05T08:00:30Z/..",
		OpenStageInterval(closed, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), Now: now, GapTolerance: releaseTol, ImageChanged: true}))
}

// A known old pod must still be merged by the gap tolerance, even with a changed image.
func TestOpenStageInterval_ImageChanged_StalePodStillMerges(t *testing.T) {
	closed := "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z"
	v := OpenStageInterval(closed, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: tm(1, 8, 0), Now: tm(5, 8, 1), GapTolerance: releaseTol, ImageChanged: true})
	assert.Equal(t, "2026-11-01T08:00:00Z/..", v)
}

// Times are compared with the second resolution of the stored format: a retry of the same pod
// (whose start was stored truncated) must not split a second time.
func TestOpenStageInterval_SubSecondPrecisionDoesNotSplitTwice(t *testing.T) {
	podStart := time.Date(2026, 11, 5, 8, 0, 0, 450_000_000, time.UTC)
	in := OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: podStart, Now: podStart.Add(time.Second), GapTolerance: releaseTol, ImageChanged: true}

	v := OpenStageInterval("2026-11-01T08:00:00Z/..", in)
	assert.Equal(t, "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z,2026-11-05T08:00:00Z/..", v)
	assert.Equal(t, v, OpenStageInterval(v, in))
}

// A pod start in the future (clock skew) is capped at now for closed intervals as well.
func TestOpenStageInterval_FuturePodStartIsCappedAtNow(t *testing.T) {
	closed := "2026-11-01T08:00:00Z/2026-11-02T08:00:00Z"
	v := OpenStageInterval(closed, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: tm(5, 8, 10), Now: tm(5, 8, 0)})
	assert.Equal(t, "2026-11-01T08:00:00Z/2026-11-02T08:00:00Z,2026-11-05T08:00:00Z/..", v)
}

type processSbomFake struct {
	mu          sync.Mutex
	projectUUID uuid.UUID
	tags        []string
	props       []dtrack.ProjectProperty
	updateFails bool
	propFails   bool
	deactivated bool
	updates     int
	srv         *httptest.Server
}

func newProcessSbomFake(t *testing.T, existing string, tags ...string) *processSbomFake {
	f := &processSbomFake{projectUUID: uuid.New(), tags: tags}
	if existing != "" {
		f.props = []dtrack.ProjectProperty{{Group: deploymentTimestampGroup, Name: "cluster-a", Value: existing, Type: "STRING"}}
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		propPath := "/api/v1/project/" + f.projectUUID.String() + "/property"
		switch {
		case r.URL.Path == "/api/v1/bom":
			_, _ = w.Write([]byte(`{"token":"t"}`))
		case r.URL.Path == "/api/v1/project/lookup":
			p := dtrack.Project{UUID: f.projectUUID, Name: "library/app", Version: "1.0-SNAPSHOT", Active: true}
			for _, n := range f.tags {
				p.Tags = append(p.Tags, dtrack.Tag{Name: n})
			}
			_ = json.NewEncoder(w).Encode(p)
		case r.URL.Path == "/api/v1/project/"+f.projectUUID.String() && r.Method == http.MethodGet:
			p := dtrack.Project{UUID: f.projectUUID, Name: "library/app", Version: "1.0-SNAPSHOT", Active: !f.deactivated}
			for _, n := range f.tags {
				p.Tags = append(p.Tags, dtrack.Tag{Name: n})
			}
			_ = json.NewEncoder(w).Encode(p)
		case r.URL.Path == "/api/v1/project/"+f.projectUUID.String() && r.Method == http.MethodPatch:
			var p dtrack.Project
			_ = json.NewDecoder(r.Body).Decode(&p)
			if p.Tags != nil {
				f.tags = f.tags[:0]
				for _, tg := range p.Tags {
					f.tags = append(f.tags, tg.Name)
				}
			}
			f.deactivated = !p.Active
			_ = json.NewEncoder(w).Encode(p)
		case r.URL.Path == "/api/v1/project" && r.Method == http.MethodPost:
			f.updates++
			if f.updateFails {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			var p dtrack.Project
			_ = json.NewDecoder(r.Body).Decode(&p)
			f.tags = f.tags[:0]
			for _, tg := range p.Tags {
				f.tags = append(f.tags, tg.Name)
			}
			_ = json.NewEncoder(w).Encode(p)
		case r.URL.Path == propPath && r.Method == http.MethodGet:
			if f.propFails {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(f.props)
		case r.URL.Path == propPath && r.Method == http.MethodPut:
			var p dtrack.ProjectProperty
			_ = json.NewDecoder(r.Body).Decode(&p)
			f.props = append(f.props, p)
			_ = json.NewEncoder(w).Encode(p)
		case r.URL.Path == propPath && r.Method == http.MethodPost:
			var p dtrack.ProjectProperty
			_ = json.NewDecoder(r.Body).Decode(&p)
			for i := range f.props {
				if f.props[i].Name == p.Name {
					f.props[i].Value = p.Value
				}
			}
			_ = json.NewEncoder(w).Encode(p)
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *processSbomFake) property() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.props {
		if p.Name == "cluster-a" {
			return p.Value
		}
	}
	return ""
}

func (f *processSbomFake) newTarget(t *testing.T) *DependencyTrackTarget {
	g := NewDependencyTrackTarget(f.srv.URL, "apikey", "", "", "", "", "cluster-a", "tag", "", "", "", true, false, "", true)
	require.NoError(t, g.Initialize())
	g.imageProjectMap = make(map[string]map[string]map[uuid.UUID]struct{})
	return g
}

func (f *processSbomFake) process(t *testing.T, imageID string, podCreated time.Time) error {
	return f.processWith(t, f.newTarget(t), imageID, podCreated)
}

func (f *processSbomFake) processWith(t *testing.T, g *DependencyTrackTarget, imageID string, podCreated time.Time) error {
	return g.ProcessSbom(context.Background(), &target.TargetContext{
		Image:           &liboci.RegistryImage{ImageID: imageID, Image: "app:1.0-SNAPSHOT"},
		Pod:             &libk8s.PodInfo{PodNamespace: "payment"},
		Containers:      []*libk8s.ContainerInfo{{Name: "app"}},
		Attestation:     &oci.AttestationSbom{Sbom: "{}"},
		DeploymentTime:  podCreated.Add(-time.Hour),
		PodCreationTime: podCreated,
	})
}

func (f *processSbomFake) updateCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.updates
}

func (f *processSbomFake) rawImageID() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.tags {
		if strings.HasPrefix(n, "raw-image-id=") {
			return strings.TrimPrefix(n, "raw-image-id=")
		}
	}
	return ""
}

// Rolling release of a mutable version: same project, new image id -> new interval.
func TestProcessSbom_RollingRelease_SplitsInterval(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	podStart := time.Now().UTC().Add(-time.Hour) // with sub-second precision, as from the API server clock
	f := newProcessSbomFake(t, FormatStageIntervals([]StageInterval{{Start: start}}),
		sbomOperator, kubernetesCluster+"=cluster-a", podNamespaceTagKey+"=payment", "raw-image-id=app@sha256:old")

	require.NoError(t, f.process(t, "app@sha256:new", podStart))
	podStart = podStart.Truncate(time.Second)
	want := FormatStageIntervals([]StageInterval{{Start: start, End: &podStart}, {Start: podStart}})
	assert.Equal(t, want, f.property())
	assert.Equal(t, "app@sha256:new", f.rawImageID())

	// the same pod processed again: raw-image-id is now current, nothing changes
	require.NoError(t, f.process(t, "app@sha256:new", podStart))
	assert.Equal(t, want, f.property())
}

// Same image id (restart, reconcile): the open interval stays untouched.
func TestProcessSbom_SameImage_KeepsInterval(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	open := FormatStageIntervals([]StageInterval{{Start: start}})
	f := newProcessSbomFake(t, open,
		sbomOperator, kubernetesCluster+"=cluster-a", podNamespaceTagKey+"=payment", "raw-image-id=app@sha256:same")

	require.NoError(t, f.process(t, "app@sha256:same", time.Now().UTC().Add(-time.Hour)))
	assert.Equal(t, open, f.property())
}

// raw-image-id is a single value shared by all scopes: a project of another namespace is not
// evidence for a new release.
func TestProcessSbom_SharedProject_NoImageChangeSignal(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	open := FormatStageIntervals([]StageInterval{{Start: start}})
	f := newProcessSbomFake(t, open,
		sbomOperator, kubernetesCluster+"=cluster-a", podNamespaceTagKey+"=other", "raw-image-id=app@sha256:old")

	require.NoError(t, f.process(t, "app@sha256:new", time.Now().UTC().Add(-time.Hour)))
	assert.Equal(t, open, f.property())
}

// A failed project update is returned, so the pod is retried instead of being annotated.
func TestProcessSbom_ProjectUpdateFailureIsReturned(t *testing.T) {
	f := newProcessSbomFake(t, "",
		sbomOperator, kubernetesCluster+"=cluster-a", podNamespaceTagKey+"=payment", "raw-image-id=app@sha256:old")
	f.updateFails = true

	err := f.process(t, "app@sha256:new", time.Now().UTC().Add(-time.Hour))
	require.Error(t, err)
	assert.Equal(t, "app@sha256:old", f.rawImageID())
	assert.Equal(t, 1, f.updateCount())
}

// The interval sync runs before the update: if it fails, raw-image-id stays old, so the retry
// still detects the new release, and the project cache is not touched.
func TestProcessSbom_SyncFailure_KeepsOldRawImageIdForRetry(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	podStart := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	f := newProcessSbomFake(t, FormatStageIntervals([]StageInterval{{Start: start}}),
		sbomOperator, kubernetesCluster+"=cluster-a", podNamespaceTagKey+"=payment", "raw-image-id=app@sha256:old")
	g := f.newTarget(t)

	f.mu.Lock()
	f.propFails = true
	f.mu.Unlock()
	require.Error(t, f.processWith(t, g, "app@sha256:new", podStart))
	assert.Equal(t, "app@sha256:old", f.rawImageID())
	assert.Equal(t, 0, f.updateCount())
	assert.Empty(t, g.imageProjectMap, "a failed sync must not put the new image into the cache")

	f.mu.Lock()
	f.propFails = false
	f.mu.Unlock()
	require.NoError(t, f.processWith(t, g, "app@sha256:new", podStart))
	assert.Equal(t, FormatStageIntervals([]StageInterval{{Start: start, End: &podStart}, {Start: podStart}}), f.property())
	assert.Equal(t, "app@sha256:new", f.rawImageID())
	assert.Contains(t, g.imageProjectMap, "app@sha256:new")
}

// Without deployment history and active-status management a failed project update only loses tags:
// it is logged, the pod is annotated and no retry loop starts (API keys without project rights).
func TestProcessSbom_ProjectUpdateFailureIsIgnoredWithoutHistoryAndActiveStatus(t *testing.T) {
	f := newProcessSbomFake(t, "",
		sbomOperator, kubernetesCluster+"=cluster-a", podNamespaceTagKey+"=payment", "raw-image-id=app@sha256:old")
	f.updateFails = true
	g := NewDependencyTrackTarget(f.srv.URL, "apikey", "", "", "", "", "cluster-a", "tag", "", "", "", true, false, "", false)
	require.NoError(t, g.Initialize())
	g.imageProjectMap = make(map[string]map[string]map[uuid.UUID]struct{})

	require.NoError(t, f.processWith(t, g, "app@sha256:new", time.Now().UTC().Add(-time.Hour)))
	assert.Equal(t, 1, f.updateCount())
	assert.Equal(t, "app@sha256:old", f.rawImageID(), "the failed update is not persisted")
}

// With active-status management the failed update is returned as well.
func TestProcessSbom_ProjectUpdateFailureIsReturnedWithActiveStatus(t *testing.T) {
	f := newProcessSbomFake(t, "",
		sbomOperator, kubernetesCluster+"=cluster-a", podNamespaceTagKey+"=payment", "raw-image-id=app@sha256:old")
	f.updateFails = true
	g := NewDependencyTrackTarget(f.srv.URL, "apikey", "", "", "", "", "cluster-a", "tag", "", "", "", true, true, "", false)
	require.NoError(t, g.Initialize())
	g.imageProjectMap = make(map[string]map[string]map[uuid.UUID]struct{})

	require.Error(t, f.processWith(t, g, "app@sha256:new", time.Now().UTC().Add(-time.Hour)))
}

func (f *processSbomFake) oldImage(removedAt time.Time) *target.TargetImage {
	return &target.TargetImage{RegistryImage: &liboci.RegistryImage{ImageID: "app@sha256:old", Image: "app:1.0-SNAPSHOT"}, Namespace: "payment", RemovedAt: removedAt}
}

// assertWellFormed fails for intervals that are unparsable, end before they start or have no length.
func assertWellFormed(t *testing.T, raw string) []StageInterval {
	t.Helper()
	intervals, err := ParseStageIntervals(raw)
	require.NoError(t, err, raw)
	for i, iv := range intervals {
		if iv.End != nil {
			assert.True(t, iv.End.After(iv.Start), "interval %d has no length: %s", i, raw)
		}
		if i > 0 && intervals[i-1].End != nil {
			assert.False(t, iv.Start.Before(*intervals[i-1].End), "interval %d starts before the previous one ended: %s", i, raw)
		}
	}
	return intervals
}

// Rolling release, the new pod is scanned first: the split happens and the cleanup event of the
// old pod arrives afterwards. The old digest is evicted from the cache by the scan, so the cleanup
// finds no project and must not close the new interval (no zero-length [T2/T2]).
func TestRollingRelease_NewPodScannedBeforeOldPodRemoved(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	podStart := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	f := newProcessSbomFake(t, FormatStageIntervals([]StageInterval{{Start: start}}),
		sbomOperator, kubernetesCluster+"=cluster-a", podNamespaceTagKey+"=payment", "raw-image-id=app@sha256:old")
	g := f.newTarget(t)
	g.putProjectInCache("payment", "app@sha256:old", f.projectUUID)

	require.NoError(t, f.processWith(t, g, "app@sha256:new", podStart))
	want := FormatStageIntervals([]StageInterval{{Start: start, End: &podStart}, {Start: podStart}})
	require.Equal(t, want, f.property())
	assert.NotContains(t, g.imageProjectMap, "app@sha256:old")

	require.NoError(t, g.Deactivate(context.Background(), []*target.TargetImage{f.oldImage(podStart.Add(20 * time.Second))}))
	assert.Equal(t, want, f.property())
	assertWellFormed(t, f.property())
}

// Same order, but the cache still holds the old digest (e.g. evicted later): the raw-image-id guard
// in removeOrDeactivate sees the newer digest and leaves interval and tags alone.
func TestRollingRelease_StaleCacheEntryDoesNotCloseNewInterval(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	podStart := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	f := newProcessSbomFake(t, FormatStageIntervals([]StageInterval{{Start: start}}),
		sbomOperator, kubernetesCluster+"=cluster-a", podNamespaceTagKey+"=payment", "raw-image-id=app@sha256:old")
	g := f.newTarget(t)

	require.NoError(t, f.processWith(t, g, "app@sha256:new", podStart))
	want := f.property()
	g.putProjectInCache("payment", "app@sha256:old", f.projectUUID)

	require.NoError(t, g.Deactivate(context.Background(), []*target.TargetImage{f.oldImage(podStart.Add(20 * time.Second))}))
	assert.Equal(t, want, f.property())
	assert.Equal(t, "app@sha256:new", f.rawImageID())
}

// Rolling release, the old pod is removed first: the interval is closed at its stop time and the
// new pod then starts a new one, also within the gap tolerance (new image).
func TestRollingRelease_OldPodRemovedBeforeNewPodScanned(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	stopped := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	podStart := stopped.Add(30 * time.Second) // within the gap tolerance
	f := newProcessSbomFake(t, FormatStageIntervals([]StageInterval{{Start: start}}),
		sbomOperator, kubernetesCluster+"=cluster-a", podNamespaceTagKey+"=payment", "raw-image-id=app@sha256:old")
	g := f.newTarget(t)
	g.putProjectInCache("payment", "app@sha256:old", f.projectUUID)

	require.NoError(t, g.Deactivate(context.Background(), []*target.TargetImage{f.oldImage(stopped)}))
	require.Equal(t, FormatStageIntervals([]StageInterval{{Start: start, End: &stopped}}), f.property())

	require.NoError(t, f.processWith(t, g, "app@sha256:new", podStart))
	want := FormatStageIntervals([]StageInterval{{Start: start, End: &stopped}, {Start: podStart}})
	assert.Equal(t, want, f.property())
	assertWellFormed(t, f.property())
}

// The old pod terminates after the new pod was created and is removed first: its stop time lies
// behind the start of the new pod. The result must stay well-formed (no overlap, no zero length).
func TestRollingRelease_OldPodStopsAfterNewPodStart(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	podStart := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	stopped := podStart.Add(20 * time.Second)
	f := newProcessSbomFake(t, FormatStageIntervals([]StageInterval{{Start: start}}),
		sbomOperator, kubernetesCluster+"=cluster-a", podNamespaceTagKey+"=payment", "raw-image-id=app@sha256:old")
	g := f.newTarget(t)
	g.putProjectInCache("payment", "app@sha256:old", f.projectUUID)

	require.NoError(t, g.Deactivate(context.Background(), []*target.TargetImage{f.oldImage(stopped)}))
	require.NoError(t, f.processWith(t, g, "app@sha256:new", podStart))

	intervals := assertWellFormed(t, f.property())
	require.Len(t, intervals, 2)
	assert.True(t, intervals[1].End == nil, "the new interval is open")
}
