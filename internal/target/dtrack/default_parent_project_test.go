package dtrack

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	dtrack "github.com/DependencyTrack/client-go"
	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProcessSbomDefaultParentProject(t *testing.T) {
	const (
		parentUUID = "aaaaaaaa-1111-2222-3333-444444444444"
		otherUUID  = "bbbbbbbb-1111-2222-3333-444444444444"
		rootRef    = `"parent":{"uuid":"cccccccc-1111-2222-3333-444444444444"}`
	)
	nested := `{"name":"my-cluster","uuid":"` + parentUUID + `",` + rootRef + `}`
	versioned := func(version, id string) string {
		return `{"name":"my-cluster","version":"` + version + `","uuid":"` + id + `"}`
	}

	tests := []struct {
		name          string
		defaultParent string
		annotation    string
		projects      string // response of the search by name
		searchStatus  int
		wantParent    string
		wantErr       string
		wantNoSearch  bool
	}{
		{name: "uuid needs no lookup", defaultParent: parentUUID, wantParent: parentUUID, wantNoSearch: true},
		{name: "nested project by name", defaultParent: "my-cluster", projects: `[` + nested + `]`, wantParent: parentUUID},
		{name: "project without version is preferred", defaultParent: "my-cluster", projects: `[` + versioned("1.0", otherUUID) + `,` + nested + `]`, wantParent: parentUUID},
		{name: "only one version", defaultParent: "my-cluster", projects: `[` + versioned("1.0", parentUUID) + `]`, wantParent: parentUUID},
		{name: "name and version", defaultParent: "my-cluster:1.0", wantParent: parentUUID, wantNoSearch: true},
		{name: "unknown version", defaultParent: "my-cluster:2.0", wantErr: "2.0", wantNoSearch: true},
		{name: "several versions", defaultParent: "my-cluster", projects: `[` + versioned("1.0", otherUUID) + `,` + versioned("2.0", parentUUID) + `]`, wantErr: "ambiguous"},
		{name: "not found", defaultParent: "my-cluster", projects: `[]`, wantErr: "does not exist or is not accessible"},
		{name: "lookup fails", defaultParent: "my-cluster", searchStatus: http.StatusForbidden, wantErr: "status: 403"},
		{name: "annotation wins without resolving the default", defaultParent: "my-cluster", annotation: parentUUID, wantParent: parentUUID, wantNoSearch: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			uploaded, uploadParent := false, ""
			var update *dtrack.Project
			searched := false
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				q := r.URL.Query()
				switch {
				case r.URL.Path == "/api/v1/bom":
					uploaded, uploadParent = true, r.FormValue("parentUUID")
					_, _ = w.Write([]byte(`{"token":"uuid-token"}`))
				case r.URL.Path == "/api/v1/project/lookup" && q.Get("name") == "my-cluster":
					if q.Get("version") != "1.0" {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					_, _ = w.Write([]byte(versioned("1.0", parentUUID)))
				case r.URL.Path == "/api/v1/project/lookup":
					_, _ = w.Write([]byte(`{"name":"alpine","version":"3.14","uuid":"8c940608-8e62-431a-ac5d-2092b7c41372"}`))
				case r.URL.Path == "/api/v1/project" && r.Method == http.MethodGet:
					searched = true
					assert.Equal(t, "my-cluster", q.Get("name"))
					assert.Equal(t, "false", q.Get("onlyRoot"), "nested projects must be found")
					if tt.searchStatus != 0 {
						w.WriteHeader(tt.searchStatus)
						return
					}
					_, _ = w.Write([]byte(tt.projects))
				case r.URL.Path == "/api/v1/project" && r.Method == http.MethodPost:
					update = &dtrack.Project{}
					assert.NoError(t, json.NewDecoder(r.Body).Decode(update))
					_, _ = w.Write([]byte(`{}`))
				default:
					_, _ = w.Write([]byte(`{}`))
				}
			}))
			defer ts.Close()

			g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", tt.defaultParent, "my.parent", "", true, false, "", false)
			require.NoError(t, g.ValidateConfig())
			require.NoError(t, g.Initialize())
			// Pre-populate so LoadImages is skipped during ProcessSbom.
			g.imageProjectMap = make(map[string]map[string]map[uuid.UUID]struct{})

			pod := &libk8s.PodInfo{PodNamespace: "default", Annotations: map[string]string{}}
			if tt.annotation != "" {
				pod.Annotations["my.parent"] = tt.annotation
			}
			err := g.ProcessSbom(context.Background(), &target.TargetContext{
				Image:       &liboci.RegistryImage{ImageID: "alpine:3.14", Image: "alpine:3.14"},
				Pod:         pod,
				Containers:  []*libk8s.ContainerInfo{{Name: "alpine"}},
				Attestation: &oci.AttestationSbom{Sbom: "{}"},
			})

			assert.Equal(t, !tt.wantNoSearch, searched)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.False(t, uploaded, "nothing may be uploaded without the configured parent")
				return
			}
			require.NoError(t, err)
			assert.True(t, uploaded)
			assert.Equal(t, tt.wantParent, uploadParent)
			require.NotNil(t, update)
			require.NotNil(t, update.ParentRef)
			assert.Equal(t, tt.wantParent, update.ParentRef.UUID.String())
		})
	}
}
