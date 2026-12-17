package dtrack

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	dtrack "github.com/DependencyTrack/client-go"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	kubernetes "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/target"
)

func TestRenderTemplatedTags(t *testing.T) {
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ctx := func(image string) *target.TargetContext {
		return &target.TargetContext{
			Image: &liboci.RegistryImage{
				ImageID: "ghcr.io/my-org/order-service@" + digest,
				Image:   image,
			},
			Pod:        &kubernetes.PodInfo{PodNamespace: "payment"},
			Containers: []*kubernetes.ContainerInfo{{Name: "order-api"}},
		}
	}

	tests := []struct {
		name      string
		templates []string
		image     string
		want      []string
	}{
		{
			name:      "no templates",
			templates: nil,
			image:     "ghcr.io/my-org/order-service:1.4.2",
			want:      nil,
		},
		{
			name:      "image tag",
			templates: []string{"image-tag={{.Tag}}"},
			image:     "ghcr.io/my-org/order-service:1.4.2",
			want:      []string{"image-tag=1.4.2"},
		},
		{
			name:      "tag kept for tag@digest references",
			templates: []string{"image-tag={{.Tag}}"},
			image:     "ghcr.io/my-org/order-service:1.4.2@" + digest,
			want:      []string{"image-tag=1.4.2"},
		},
		{
			name:      "several templates, empty results skipped",
			templates: []string{"image-tag={{.Tag}}", "{{if .ExplicitDigest}}pinned{{end}}", "ns={{.Namespace}}"},
			image:     "ghcr.io/my-org/order-service:1.4.2",
			want:      []string{"image-tag=1.4.2", "ns=payment"},
		},
		{
			name:      "failing template skipped",
			templates: []string{"{{.Unknown}}", "image-tag={{.Tag}}"},
			image:     "ghcr.io/my-org/order-service:1.4.2",
			want:      []string{"image-tag=1.4.2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewDependencyTrackTarget("http://localhost", "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", false, false, "", false).
				WithTemplatedTags(tt.templates)
			require.NoError(t, g.ValidateConfig())

			tags := g.renderTemplatedTags(ctx(tt.image), "ghcr.io/my-org/order-service", "1.4.2")
			if tt.want == nil {
				assert.Empty(t, tags)
			} else {
				assert.Equal(t, tt.want, tags)
			}
		})
	}
}

func TestValidateConfigInvalidTagTemplate(t *testing.T) {
	g := NewDependencyTrackTarget("http://localhost", "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", false, false, "", false).
		WithTemplatedTags([]string{"image-tag={{.Tag"})
	err := g.ValidateConfig()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dtrack-templated-tags")
}

func TestProcessSbomAddsTemplatedTags(t *testing.T) {
	var updated dtrack.Project
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/bom":
			_, _ = w.Write([]byte(`{"token": "uuid-token"}`))
		case r.URL.Path == "/api/v1/project/lookup":
			_, _ = w.Write([]byte(`{"name":"alpine","version":"3.14","uuid":"8c940608-8e62-431a-ac5d-2092b7c41372","tags":[{"name":"image-tag=3"}]}`))
		case r.URL.Path == "/api/v1/project" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&updated)
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	// The second template renders a tag the project already has.
	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", false, false, "", false).
		WithTemplatedTags([]string{"image-tag={{.Tag}}", "image-tag=3"})
	require.NoError(t, g.ValidateConfig())
	require.NoError(t, g.Initialize())
	g.imageProjectMap = make(map[string]map[string]map[uuid.UUID]struct{})

	ctx := &target.TargetContext{
		Image:       &liboci.RegistryImage{ImageID: "alpine:3.14", Image: "alpine:3.14"},
		Pod:         &kubernetes.PodInfo{PodNamespace: "default"},
		Containers:  []*kubernetes.ContainerInfo{{Name: "alpine"}},
		Attestation: &oci.AttestationSbom{Sbom: "{}"},
	}
	require.NoError(t, g.ProcessSbom(context.Background(), ctx))

	var imageTags []string
	for _, tag := range updated.Tags {
		if strings.HasPrefix(tag.Name, "image-tag=") {
			imageTags = append(imageTags, tag.Name)
		}
	}
	assert.Equal(t, []string{"image-tag=3", "image-tag=3.14"}, imageTags)
}
