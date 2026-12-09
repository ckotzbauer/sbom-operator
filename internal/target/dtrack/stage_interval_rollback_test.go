package dtrack

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dtrack "github.com/DependencyTrack/client-go"
	"github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tm(day, hour, min int) time.Time {
	return time.Date(2026, 11, day, hour, min, 0, 0, time.UTC)
}

// A rollback reuses an old ReplicaSet. Later syncs (reconcile, retry, second namespace) pass the
// old ReplicaSet creation time again and must not rewrite the rollback start.
func TestOpenStageInterval_RollbackIsNotRewrittenByLaterSyncs(t *testing.T) {
	rs := tm(1, 8, 0) // creation time of the reused ReplicaSet

	v := OpenStageInterval("", OpenIntervalInput{ReleaseStart: rs, PodStart: rs, Now: tm(1, 8, 0), GapTolerance: 2 * time.Minute})
	v = CloseStageInterval(v, tm(5, 8, 0))
	v = OpenStageInterval(v, OpenIntervalInput{ReleaseStart: rs, PodStart: tm(10, 8, 0), Now: tm(10, 8, 1), GapTolerance: 2 * time.Minute})
	assert.Equal(t, "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z,2026-11-10T08:00:00Z/..", v)

	// reconcile / retry / second namespace: same release time, same pod time
	again := OpenStageInterval(v, OpenIntervalInput{ReleaseStart: rs, PodStart: tm(10, 8, 0), Now: tm(12, 8, 0), GapTolerance: 2 * time.Minute})
	assert.Equal(t, v, again)
	// second namespace with an older pod/ReplicaSet must not move the start either
	again = OpenStageInterval(v, OpenIntervalInput{ReleaseStart: rs, PodStart: rs, Now: tm(12, 8, 0), GapTolerance: 2 * time.Minute})
	assert.Equal(t, v, again)
}

func TestOpenStageInterval_SingleOpenIntervalMovesBackToOlderRelease(t *testing.T) {
	v := OpenStageInterval("2026-11-03T08:00:00Z/..", OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: tm(3, 8, 0), Now: tm(4, 8, 0), GapTolerance: 2 * time.Minute})
	assert.Equal(t, "2026-11-01T08:00:00Z/..", v)
}

func TestOpenStageInterval_RollbackNeverStartsBeforePreviousEnd(t *testing.T) {
	v := OpenStageInterval("2026-11-01T08:00:00Z/2026-11-05T08:00:00Z", OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: tm(2, 8, 0), Now: tm(6, 8, 0)})
	assert.Equal(t, "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z,2026-11-05T08:00:00Z/..", v)
}

// Case 05: short interruption (pod restart, Recreate) is not a redeployment.
func TestOpenStageInterval_GapToleranceReopensClosedInterval(t *testing.T) {
	closed := "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z"
	tol := 2 * time.Minute

	// new pod started 30s after close -> same deployment, interval is continued
	v := OpenStageInterval(closed, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: time.Date(2026, 11, 5, 8, 0, 30, 0, time.UTC), Now: tm(5, 8, 1), GapTolerance: tol})
	assert.Equal(t, "2026-11-01T08:00:00Z/..", v)

	// pod started before the interval was closed (close detected late) -> continued as well
	v = OpenStageInterval(closed, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: tm(5, 7, 59), Now: tm(5, 8, 1), GapTolerance: tol})
	assert.Equal(t, "2026-11-01T08:00:00Z/..", v)

	// gap larger than tolerance -> real redeployment
	v = OpenStageInterval(closed, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: tm(5, 8, 5), Now: tm(5, 8, 6), GapTolerance: tol})
	assert.Equal(t, closed+",2026-11-05T08:05:00Z/..", v)

	// tolerance disabled -> always a new interval
	v = OpenStageInterval(closed, OpenIntervalInput{ReleaseStart: tm(1, 8, 0), PodStart: time.Date(2026, 11, 5, 8, 0, 30, 0, time.UTC), Now: tm(5, 8, 1)})
	assert.Equal(t, closed+",2026-11-05T08:00:30Z/..", v)
}

// If closing the interval fails, the project must stay active and tagged (no PATCH), so the
// next cleanup finds it again via LoadImages and retries.
func TestHandleProjectDeactivation_CloseFailureDoesNotPatchProject(t *testing.T) {
	projectUUID := uuid.New()
	patched := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/project/"+projectUUID.String()+"/property" && r.Method == http.MethodGet:
			w.WriteHeader(http.StatusInternalServerError)
			return
		case r.URL.Path == "/api/v1/project/"+projectUUID.String() && r.Method == http.MethodPatch:
			patched = true
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	g := NewDependencyTrackTarget(srv.URL, "apikey", "", "", "", "", "cluster-a", "tag", "", "", "", true, true, "", true)
	require.NoError(t, g.Initialize())
	client, err := dtrack.NewClient(srv.URL, dtrack.WithAPIKey("apikey"))
	require.NoError(t, err)

	proj := dtrack.Project{
		UUID: projectUUID, Name: "app", Version: "1.0", Active: true,
		Tags: []dtrack.Tag{{Name: sbomOperator}, {Name: kubernetesCluster + "=cluster-a"}, {Name: podNamespaceTagKey + "=payment"}},
	}
	img := &target.TargetImage{RegistryImage: &oci.RegistryImage{ImageID: "app:1.0"}, Namespace: "payment"}

	err = g.handleProjectDeactivation(context.Background(), client, &proj, img, false)
	assert.Error(t, err)
	assert.False(t, patched, "project must not be patched/deactivated when the interval could not be closed")
}

func deactivationFixture(t *testing.T, startVal string) (*DependencyTrackTarget, *dtrack.Client, *dtrack.Project, *[]dtrack.ProjectProperty, func()) {
	projectUUID := uuid.New()
	props := []dtrack.ProjectProperty{{Group: deploymentTimestampGroup, Name: "cluster-a", Value: startVal, Type: "STRING"}}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		propPath := "/api/v1/project/" + projectUUID.String() + "/property"
		switch {
		case r.URL.Path == propPath && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(props)
			return
		case r.URL.Path == propPath && r.Method == http.MethodPost:
			var p dtrack.ProjectProperty
			_ = json.NewDecoder(r.Body).Decode(&p)
			for i := range props {
				if props[i].Name == p.Name {
					props[i].Value = p.Value
				}
			}
			_ = json.NewEncoder(w).Encode(p)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))

	g := NewDependencyTrackTarget(srv.URL, "apikey", "", "", "", "", "cluster-a", "tag", "", "", "", true, true, "", true)
	require.NoError(t, g.Initialize())
	client, err := dtrack.NewClient(srv.URL, dtrack.WithAPIKey("apikey"))
	require.NoError(t, err)
	proj := &dtrack.Project{
		UUID: projectUUID, Name: "app", Version: "1.0", Active: true,
		Tags: []dtrack.Tag{{Name: sbomOperator}, {Name: kubernetesCluster + "=cluster-a"}, {Name: podNamespaceTagKey + "=payment"}},
	}
	return g, client, proj, &props, srv.Close
}

// The interval ends when the pod stopped (RemovedAt), not when the removal was detected.
func TestHandleProjectDeactivation_ClosesIntervalAtRemovedAt(t *testing.T) {
	g, client, proj, props, closeSrv := deactivationFixture(t, "2026-11-01T08:00:00Z/..")
	defer closeSrv()

	img := &target.TargetImage{
		RegistryImage: &oci.RegistryImage{ImageID: "app:1.0"}, Namespace: "payment",
		RemovedAt: time.Date(2026, 11, 5, 8, 0, 0, 0, time.UTC),
	}
	require.NoError(t, g.handleProjectDeactivation(context.Background(), client, proj, img, false))
	assert.Equal(t, "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z", (*props)[0].Value)
}

// Unknown or future RemovedAt falls back to the detection time.
func TestHandleProjectDeactivation_RemovedAtFallsBackToNow(t *testing.T) {
	for name, removedAt := range map[string]time.Time{"zero": {}, "future": time.Now().Add(24 * time.Hour)} {
		t.Run(name, func(t *testing.T) {
			g, client, proj, props, closeSrv := deactivationFixture(t, "2026-11-01T08:00:00Z/..")
			defer closeSrv()
			before := time.Now().UTC().Add(-time.Second)

			img := &target.TargetImage{RegistryImage: &oci.RegistryImage{ImageID: "app:1.0"}, Namespace: "payment", RemovedAt: removedAt}
			require.NoError(t, g.handleProjectDeactivation(context.Background(), client, proj, img, false))

			ivs, err := ParseStageIntervals((*props)[0].Value)
			require.NoError(t, err)
			require.Len(t, ivs, 1)
			require.NotNil(t, ivs[0].End)
			assert.True(t, ivs[0].End.After(before))
			assert.False(t, ivs[0].End.After(time.Now().UTC().Add(time.Second)))
		})
	}
}

// An unknown pod start must not fall back to the (old) ReplicaSet time: that would re-open
// the old closed interval on a rollback instead of starting a new one.
func TestOpenStageInterval_UnknownPodStartUsesNow(t *testing.T) {
	existing := "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z"
	releaseStart := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC) // old ReplicaSet reused by the rollback
	now := time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)

	got := OpenStageInterval(existing, OpenIntervalInput{ReleaseStart: releaseStart, PodStart: time.Time{}, Now: now, GapTolerance: DefaultDeploymentGapTolerance})
	assert.Equal(t, "2026-11-01T08:00:00Z/2026-11-05T08:00:00Z,2026-11-10T09:00:00Z/..", got)
}
