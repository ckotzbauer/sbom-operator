package dtrack

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	dtrack "github.com/DependencyTrack/client-go"
	libk8s_real "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetRepoWithVersion(t *testing.T) {
	tests := []struct {
		name             string
		image            *liboci.RegistryImage
		useShortName     bool
		k8sClusterId     string
		k8sClusterIdMode string
		expectedName     string
		expectedVersion  string
		scope            string
	}{
		{
			name:             "Long name, tag mode",
			image:            &liboci.RegistryImage{ImageID: "docker.io/library/alpine:3.14", Image: "alpine:3.14"},
			useShortName:     false,
			k8sClusterId:     "my-cluster",
			k8sClusterIdMode: "tag",
			expectedName:     "docker.io/library/alpine",
			expectedVersion:  "3.14",
		},
		{
			name:             "Long name, prefix mode",
			image:            &liboci.RegistryImage{ImageID: "docker.io/library/alpine:3.14", Image: "alpine:3.14"},
			useShortName:     false,
			k8sClusterId:     "my-cluster",
			k8sClusterIdMode: "prefix",
			expectedName:     "my-cluster-docker.io/library/alpine",
			expectedVersion:  "3.14",
		},
		{
			name:             "Short name, prefix mode",
			image:            &liboci.RegistryImage{ImageID: "docker.io/library/alpine:3.14", Image: "alpine:3.14"},
			useShortName:     true,
			k8sClusterId:     "my-cluster",
			k8sClusterIdMode: "prefix",
			expectedName:     "my-cluster-library/alpine",
			expectedVersion:  "3.14",
		},
		{
			name:             "Short name, tag mode",
			image:            &liboci.RegistryImage{ImageID: "docker.io/library/alpine:3.14", Image: "alpine:3.14"},
			useShortName:     true,
			k8sClusterId:     "my-cluster",
			k8sClusterIdMode: "tag",
			expectedName:     "library/alpine",
			expectedVersion:  "3.14",
		},
		{
			name:             "SHA version",
			image:            &liboci.RegistryImage{ImageID: "docker.io/library/alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300", Image: "alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300"},
			useShortName:     true,
			k8sClusterId:     "my-cluster",
			k8sClusterIdMode: "tag",
			expectedName:     "library/alpine",
			expectedVersion:  "sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300",
		},
		{
			name:             "SHA version",
			image:            &liboci.RegistryImage{ImageID: "docker.io/library/alpine:3.14", Image: "alpine:3.14"},
			useShortName:     true,
			k8sClusterId:     "my-cluster",
			k8sClusterIdMode: "tag",
			scope:            "testScope",
			expectedName:     "library/alpine-testScope",
			expectedVersion:  "3.14",
		},
		{
			name:             "Tag and digest version",
			image:            &liboci.RegistryImage{ImageID: "docker.io/library/redis@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952", Image: "docker.io/library/redis:7.4.2-alpine@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952"},
			useShortName:     false,
			k8sClusterId:     "my-cluster",
			k8sClusterIdMode: "tag",
			expectedName:     "docker.io/library/redis",
			expectedVersion:  "7.4.2-alpine@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952",
		},
		{
			name:             "Tag and digest version with registry port and short name",
			image:            &liboci.RegistryImage{ImageID: "localhost:5000/redis@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952", Image: "localhost:5000/redis:7.4.2-alpine@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952"},
			useShortName:     true,
			k8sClusterId:     "my-cluster",
			k8sClusterIdMode: "tag",
			expectedName:     "redis",
			expectedVersion:  "7.4.2-alpine@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952",
		},
		{
			name:             "containerd tag@digest from spec, default naming",
			image:            &liboci.RegistryImage{ImageID: "docker.io/library/redis@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952", Image: "docker.io/library/redis:7.4.2-alpine@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952"},
			useShortName:     false,
			k8sClusterId:     "my-cluster",
			k8sClusterIdMode: "tag",
			expectedName:     "docker.io/library/redis",
			expectedVersion:  "7.4.2-alpine@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952",
		},
		{
			name:             "Tag-only image with digest ImageID keeps tag-only version",
			image:            &liboci.RegistryImage{ImageID: "docker.io/library/nginx@sha256:1111111111111111111111111111111111111111111111111111111111111111", Image: "docker.io/library/nginx:1.28.0-alpine"},
			useShortName:     false,
			k8sClusterId:     "my-cluster",
			k8sClusterIdMode: "tag",
			expectedName:     "docker.io/library/nginx",
			expectedVersion:  "1.28.0-alpine",
		},
		{
			name:             "Digest-only image with registry port keeps digest version",
			image:            &liboci.RegistryImage{ImageID: "localhost:5000/memcached@sha256:e93269864a7d8f94d0ddfba2a2b863ceaeb8b98073db7fa6df74b8f39783b856", Image: "localhost:5000/memcached@sha256:e93269864a7d8f94d0ddfba2a2b863ceaeb8b98073db7fa6df74b8f39783b856"},
			useShortName:     false,
			k8sClusterId:     "my-cluster",
			k8sClusterIdMode: "tag",
			expectedName:     "localhost:5000/memcached",
			expectedVersion:  "sha256:e93269864a7d8f94d0ddfba2a2b863ceaeb8b98073db7fa6df74b8f39783b856",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dtrackTarget := &DependencyTrackTarget{k8sClusterIdMode: tt.k8sClusterIdMode}
			ctx := &target.TargetContext{Image: tt.image, Attestation: &oci.AttestationSbom{Scope: tt.scope}}
			name, version := dtrackTarget.getRepoWithVersion(ctx, tt.useShortName, tt.k8sClusterId)
			assert.Equal(t, tt.expectedName, name)
			assert.Equal(t, tt.expectedVersion, version)
		})
	}
}

func TestContainsTag(t *testing.T) {
	tags := []dtrack.Tag{
		{Name: "tag1"},
		{Name: "kubernetes-cluster=my-cluster"},
		{Name: "kubernetes-cluster=prod-eu"},
		{Name: "kubernetes-cluster=sandbox/app-worker"},
	}

	assert.True(t, containsTag(tags, "tag1"))
	assert.True(t, containsTag(tags, "kubernetes-cluster=my-cluster"))
	assert.False(t, containsTag(tags, "tag2"))
	assert.False(t, containsTag(tags, "kubernetes-cluster=prod"))
	assert.False(t, containsTag(tags, "kubernetes-cluster=sandbox/app"))
}

func TestRemoveTag(t *testing.T) {
	tags := []dtrack.Tag{
		{Name: "tag1"},
		{Name: "tag2"},
	}

	newTags := removeTag(tags, "tag1")
	assert.Len(t, newTags, 1)
	assert.Equal(t, "tag2", newTags[0].Name)

	newTags = removeTag(tags, "tag3")
	assert.Len(t, newTags, 2)
}

func TestGetNameAndVersionFromString(t *testing.T) {
	n, v := getNameAndVersionFromString("name:version", ":")
	assert.Equal(t, "name", n)
	assert.Equal(t, "version", v)

	n, v = getNameAndVersionFromString("name:1.28.0-alpine@sha256:abcdef", ":")
	assert.Equal(t, "name", n)
	assert.Equal(t, "1.28.0-alpine@sha256:abcdef", v)

	n, v = getNameAndVersionFromString("name", ":")
	assert.Equal(t, "name", n)
	assert.Equal(t, "", v)
}

func TestIdentifyProjectNameAndVersion_TagAndDigestTemplate(t *testing.T) {
	dtrackTarget := &DependencyTrackTarget{
		baseUrl:             "https://dtrack.example.com",
		apiKey:              "test-key",
		k8sClusterIdMode:    "tag",
		templateProjectName: "{{.Repository}}:{{.Tag}}@{{.Digest}}",
	}
	require.NoError(t, dtrackTarget.ValidateConfig())

	tests := []struct {
		name            string
		image           *liboci.RegistryImage
		expectedName    string
		expectedVersion string
	}{
		{
			name:            "Tag-only image opts into tag@digest via template",
			image:           &liboci.RegistryImage{ImageID: "docker.io/library/nginx@sha256:1111111111111111111111111111111111111111111111111111111111111111", Image: "docker.io/library/nginx:1.28.0-alpine"},
			expectedName:    "docker.io/library/nginx",
			expectedVersion: "1.28.0-alpine@sha256:1111111111111111111111111111111111111111111111111111111111111111",
		},
		{
			name:            "Tag@digest image renders without duplicating digest",
			image:           &liboci.RegistryImage{ImageID: "docker.io/library/redis@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952", Image: "docker.io/library/redis:7.4.2-alpine@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952"},
			expectedName:    "docker.io/library/redis",
			expectedVersion: "7.4.2-alpine@sha256:02419de7eddf55aa5bcf49efb74e88fa8d931b4d77c07eff8a6b2144472b6952",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := &target.TargetContext{
				Image:       tt.image,
				Pod:         &libk8s_real.PodInfo{PodNamespace: "default"},
				Attestation: &oci.AttestationSbom{Scope: oci.ScopeAll},
			}
			name, version := dtrackTarget.identifyProjectNameAndVersion(ctx)
			assert.Equal(t, tt.expectedName, name)
			assert.Equal(t, tt.expectedVersion, version)
		})
	}
}

func TestGetContainerNameFromAnnotationKey(t *testing.T) {
	c := getContainerNameFromAnnotationKey("prefix/container", "/")
	assert.Equal(t, "container", c)

	c = getContainerNameFromAnnotationKey("container", "/")
	assert.Equal(t, "", c)
}

func TestNewDependencyTrackTarget(t *testing.T) {
	target := NewDependencyTrackTarget("url", "api", "matcher", "ca", "cert", "key", "cluster", "tag", "parent", "p-ann", "n-ann", true, true, "", false)
	assert.Equal(t, "url", target.baseUrl)
	assert.Equal(t, "api", target.apiKey)
	assert.Equal(t, "matcher", target.podLabelTagMatcher)
	assert.Equal(t, "ca", target.caCertFile)
	assert.Equal(t, "cert", target.clientCertFile)
	assert.Equal(t, "key", target.clientKeyFile)
	assert.Equal(t, "cluster", target.k8sClusterId)
	assert.Equal(t, "tag", target.k8sClusterIdMode)
	assert.Equal(t, "parent", target.defaultParentProject)
	assert.Equal(t, "p-ann", target.parentProjectAnnotationKey)
	assert.Equal(t, "n-ann", target.projectNameAnnotationKey)
	assert.True(t, target.useShortName)
	assert.True(t, target.manageProjectActiveStatus)
}

func TestInitialize(t *testing.T) {
	target := &DependencyTrackTarget{
		apiKey: "apikey",
	}
	err := target.Initialize()
	assert.NoError(t, err)
	assert.Len(t, target.clientOptions, 1)

	target.caCertFile = "ca.crt"
	err = target.Initialize()
	assert.NoError(t, err)
	assert.Len(t, target.clientOptions, 2)
}

func TestValidateConfig(t *testing.T) {
	tests := []struct {
		name        string
		target      *DependencyTrackTarget
		wantErr     bool
		errContains []string
	}{
		{
			name: "Workload identity without apiKey",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifProvider:       "kubernetes",
				wifServiceAccount: "sbom-operator",
			},
			wantErr: false,
		},
		{
			name: "apiKey and workload identity are mutually exclusive",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				apiKey:            "apikey",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifProvider:       "kubernetes",
				wifServiceAccount: "sbom-operator",
			},
			wantErr:     true,
			errContains: []string{"dtrack-api-key", "dtrack-wif-token-file"},
		},
		{
			name: "Workload identity without provider",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifServiceAccount: "sbom-operator",
			},
			wantErr:     true,
			errContains: []string{"dtrack-wif-provider"},
		},
		{
			name: "Workload identity without service account",
			target: &DependencyTrackTarget{
				baseUrl:      "http://localhost:8080",
				wifTokenFile: "/var/run/secrets/dependency-track/token",
				wifProvider:  "kubernetes",
			},
			wantErr:     true,
			errContains: []string{"dtrack-wif-service-account"},
		},
		{
			name: "Workload identity with mTLS is not supported",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifProvider:       "kubernetes",
				wifServiceAccount: "sbom-operator",
				caCertFile:        "ca.crt",
				clientCertFile:    "client.crt",
				clientKeyFile:     "client.key",
			},
			wantErr:     true,
			errContains: []string{"dtrack-wif-token-file", "dtrack-ca-cert-file"},
		},
		{
			name: "Workload identity with JWT header",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifProvider:       "kubernetes",
				wifServiceAccount: "sbom-operator",
				wifJwtHeader:      "x-workload-token",
			},
			wantErr:     false,
			errContains: []string{},
		},
		{
			name: "JWT header without workload identity",
			target: &DependencyTrackTarget{
				baseUrl:      "http://localhost:8080",
				apiKey:       "apikey",
				wifJwtHeader: "x-workload-token",
			},
			wantErr:     true,
			errContains: []string{"dtrack-wif-jwt-header", "dtrack-wif-token-file"},
		},
		{
			name: "JWT header Authorization",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifProvider:       "kubernetes",
				wifServiceAccount: "sbom-operator",
				wifJwtHeader:      "Authorization",
			},
			wantErr:     true,
			errContains: []string{"dtrack-wif-jwt-header"},
		},
		{
			name: "JWT header authorization lowercase",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifProvider:       "kubernetes",
				wifServiceAccount: "sbom-operator",
				wifJwtHeader:      "authorization",
			},
			wantErr:     true,
			errContains: []string{"dtrack-wif-jwt-header"},
		},
		{
			name: "JWT header X-Api-Key",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifProvider:       "kubernetes",
				wifServiceAccount: "sbom-operator",
				wifJwtHeader:      "X-Api-Key",
			},
			wantErr:     true,
			errContains: []string{"dtrack-wif-jwt-header"},
		},
		{
			name: "JWT header x-api-key lowercase",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifProvider:       "kubernetes",
				wifServiceAccount: "sbom-operator",
				wifJwtHeader:      "x-api-key",
			},
			wantErr:     true,
			errContains: []string{"dtrack-wif-jwt-header"},
		},
		{
			name: "JWT header AUTHORIZATION uppercase",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifProvider:       "kubernetes",
				wifServiceAccount: "sbom-operator",
				wifJwtHeader:      "AUTHORIZATION",
			},
			wantErr:     true,
			errContains: []string{"dtrack-wif-jwt-header"},
		},
		{
			name: "JWT header with space",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifProvider:       "kubernetes",
				wifServiceAccount: "sbom-operator",
				wifJwtHeader:      "x workload",
			},
			wantErr:     true,
			errContains: []string{"dtrack-wif-jwt-header"},
		},
		{
			name: "JWT header with colon",
			target: &DependencyTrackTarget{
				baseUrl:           "http://localhost:8080",
				wifTokenFile:      "/var/run/secrets/dependency-track/token",
				wifProvider:       "kubernetes",
				wifServiceAccount: "sbom-operator",
				wifJwtHeader:      "x-token:",
			},
			wantErr:     true,
			errContains: []string{"dtrack-wif-jwt-header"},
		},
		{
			name: "Neither apiKey nor workload identity",
			target: &DependencyTrackTarget{
				baseUrl: "http://localhost:8080",
			},
			wantErr:     true,
			errContains: []string{"dtrack-api-key", "dtrack-wif-token-file"},
		},
		{
			name: "Valid config",
			target: &DependencyTrackTarget{
				baseUrl: "http://localhost:8080",
				apiKey:  "apikey",
			},
			wantErr: false,
		},
		{
			name: "Missing baseUrl",
			target: &DependencyTrackTarget{
				apiKey: "apikey",
			},
			wantErr: true,
		},
		{
			name: "Missing apiKey",
			target: &DependencyTrackTarget{
				baseUrl: "http://localhost:8080",
			},
			wantErr: true,
		},
		{
			name: "Default parent project by name",
			target: &DependencyTrackTarget{
				baseUrl:                   "http://localhost:8080",
				apiKey:                    "apikey",
				defaultParentProject:      "my-cluster",
				manageProjectActiveStatus: true,
			},
			wantErr: false,
		},
		{
			name: "Default parent project with version but without name",
			target: &DependencyTrackTarget{
				baseUrl:              "http://localhost:8080",
				apiKey:               "apikey",
				defaultParentProject: ":1.0",
			},
			wantErr:     true,
			errContains: []string{"dtrack-default-parent-project"},
		},
		{
			name: "Missing client cert/key for mTLS",
			target: &DependencyTrackTarget{
				baseUrl:    "http://localhost:8080",
				apiKey:     "apikey",
				caCertFile: "ca.crt",
			},
			wantErr: true,
		},
		{
			name: "Manage active status without parent project",
			target: &DependencyTrackTarget{
				baseUrl:                   "http://localhost:8080",
				apiKey:                    "apikey",
				manageProjectActiveStatus: true,
			},
			wantErr: true,
		},
		{
			name: "Manage active status with default parent",
			target: &DependencyTrackTarget{
				baseUrl:                   "http://localhost:8080",
				apiKey:                    "apikey",
				defaultParentProject:      "8c940608-8e62-431a-ac5d-2092b7c41372",
				manageProjectActiveStatus: true,
			},
			wantErr: false,
		},
		{
			name: "Manage active status with parent annotation key",
			target: &DependencyTrackTarget{
				baseUrl:                    "http://localhost:8080",
				apiKey:                     "apikey",
				parentProjectAnnotationKey: "example.com/parent",
				manageProjectActiveStatus:  true,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.target.ValidateConfig()
			if tt.wantErr {
				assert.Error(t, err)
				for _, s := range tt.errContains {
					assert.ErrorContains(t, err, s)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestProcessSbomUnsupportedMediaType(t *testing.T) {
	ctx := &target.TargetContext{
		Image:       &liboci.RegistryImage{ImageID: "alpine:3.14", Image: "alpine:3.14"},
		Pod:         &libk8s_real.PodInfo{PodNamespace: "default"},
		Containers:  []*libk8s_real.ContainerInfo{{Name: "alpine"}},
		Attestation: &oci.AttestationSbom{MediaType: "unsupported"},
	}
	g := NewDependencyTrackTarget("", "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", true, false, "", false)
	err := g.ProcessSbom(context.Background(), ctx)
	assert.ErrorIs(t, err, target.ErrUnsupportedSbom)
	assert.Contains(t, err.Error(), "media type unsupported")
}

func TestProcessSbomEmptyMediaTypeIsNotRejected(t *testing.T) {
	ctx := &target.TargetContext{
		Image:       &liboci.RegistryImage{ImageID: "alpine:3.14", Image: "alpine:3.14"},
		Pod:         &libk8s_real.PodInfo{PodNamespace: "default"},
		Containers:  []*libk8s_real.ContainerInfo{{Name: "alpine"}},
		Attestation: &oci.AttestationSbom{MediaType: "", Sbom: ""},
	}
	g := NewDependencyTrackTarget("", "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", true, false, "", false)
	err := g.ProcessSbom(context.Background(), ctx)
	assert.NoError(t, err)
}

func TestProcessSbomMinimal(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/api/v1/project" {
			if r.Method == "POST" {
				_, _ = w.Write([]byte("{}"))
			} else {
				_, _ = w.Write([]byte("[]"))
			}
			return
		}
		_, _ = w.Write([]byte("{\"version\": \"4.8.0\", \"token\": \"uuid-token\", \"name\": \"alpine\", \"version\": \"3.14\", \"uuid\": \"8c940608-8e62-431a-ac5d-2092b7c41372\", \"totalCount\": 0}"))
	}))
	defer ts.Close()

	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", true, false, "", false)
	err := g.Initialize()
	assert.NoError(t, err)

	ctx := &target.TargetContext{
		Image:       &liboci.RegistryImage{ImageID: "alpine:3.14", Image: "alpine:3.14"},
		Pod:         &libk8s_real.PodInfo{PodNamespace: "default"},
		Containers:  []*libk8s_real.ContainerInfo{{Name: "alpine"}},
		Attestation: &oci.AttestationSbom{},
	}

	_ = g.ProcessSbom(context.Background(), ctx)
}

func TestProcessSbomParentProject(t *testing.T) {
	parentUUID := "aaaaaaaa-1111-2222-3333-444444444444"

	tests := []struct {
		name            string
		annotationValue string
		parentProjects  string
		expectParentRef bool
	}{
		{
			name:            "parent project by name only (no version)",
			annotationValue: "MyParentProject",
			parentProjects:  `[{"name":"MyParentProject","version":"","uuid":"` + parentUUID + `"}]`,
			expectParentRef: true,
		},
		{
			name:            "parent project by name and version",
			annotationValue: "MyParentProject:1.0",
			parentProjects:  `[{"name":"MyParentProject","version":"1.0","uuid":"` + parentUUID + `"}]`,
			expectParentRef: true,
		},
		{
			name:            "explicit version does not match any returned project",
			annotationValue: "MyParentProject:2.0",
			parentProjects:  `[{"name":"MyParentProject","version":"1.0","uuid":"` + parentUUID + `"}]`,
			expectParentRef: false,
		},
		{
			name:            "no parent project found",
			annotationValue: "MyParentProject",
			parentProjects:  `[]`,
			expectParentRef: false,
		},
		{
			name:            "parent project with uuuid",
			annotationValue: "aaaaaaaa-1111-2222-3333-44444444444",
			parentProjects:  `[{"name":"MyParentProject","version":"","uuid":"` + parentUUID + `"}]`,
			expectParentRef: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			updateBody := ""
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				switch {
				case r.URL.Path == "/api/v1/bom":
					_, _ = w.Write([]byte(`{"token": "uuid-token"}`))
				case r.URL.Path == "/api/v1/project/lookup":
					_, _ = w.Write([]byte(`{"name":"alpine","version":"3.14","uuid":"8c940608-8e62-431a-ac5d-2092b7c41372"}`))
				case r.URL.Path == "/api/v1/project" && r.Method == http.MethodGet:
					// GetProjectsForName for parent lookup
					_, _ = w.Write([]byte(tt.parentProjects))
				case r.URL.Path == "/api/v1/project" && r.Method == http.MethodPost:
					// Project.Update - capture the body to inspect ParentRef
					buf, _ := io.ReadAll(r.Body)
					updateBody = string(buf)
					logrus.Infof("%s", updateBody)
					_, _ = w.Write([]byte(`{}`))
				default:
					// any other output
					_, _ = w.Write([]byte(`{}`))
				}
			}))
			defer ts.Close()

			g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "my.parent.project", "", true, false, "", false)
			err := g.Initialize()
			assert.NoError(t, err)
			// Pre-populate so LoadImages is skipped during ProcessSbom.
			g.imageProjectMap = make(map[string]map[string]map[uuid.UUID]struct{})

			ctx := &target.TargetContext{
				Image:       &liboci.RegistryImage{ImageID: "alpine:3.14", Image: "alpine:3.14"},
				Pod:         &libk8s_real.PodInfo{PodNamespace: "default", Annotations: map[string]string{"my.parent.project/alpine": tt.annotationValue}},
				Containers:  []*libk8s_real.ContainerInfo{{Name: "alpine"}},
				Attestation: &oci.AttestationSbom{Sbom: "{}"},
			}

			err = g.ProcessSbom(context.Background(), ctx)
			assert.NoError(t, err)

			if tt.expectParentRef {
				assert.Contains(t, updateBody, parentUUID)
			} else {
				assert.NotContains(t, updateBody, parentUUID)
			}
		})
	}
}

func TestRemoveMinimal(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/api/v1/project" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		_, _ = w.Write([]byte("{\"version\": \"4.8.0\", \"totalCount\": 0}"))
	}))
	defer ts.Close()

	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", true, false, "", false)
	err := g.Initialize()
	assert.NoError(t, err)

	images := []*target.TargetImage{{RegistryImage: &liboci.RegistryImage{ImageID: "alpine:3.14", Image: "alpine:3.14"}}}

	_ = g.Remove(context.Background(), images)
}

// TestRawImageIdTagIsRotated ensures the raw-image-id tag is updated to reflect
// the current container digest each time ProcessSbom runs against an existing
// project. The previous behaviour froze the first digest forever and produced
// false orphans during cleanup when the same (projectName, version) was backed
// by a different digest (mutable :latest, re-pushed tag, multiple pods).
func TestRawImageIdTagIsRotated(t *testing.T) {
	t.Run("first digest is added", func(t *testing.T) {
		project := dtrack.Project{Tags: []dtrack.Tag{{Name: sbomOperator}}}
		ctx := &target.TargetContext{Image: &liboci.RegistryImage{ImageID: "alpine@sha256:aaa"}}

		project.Tags, _ = rotateRawImageIdTag(project.Tags, ctx.Image.ImageID)

		assert.Len(t, project.Tags, 2)
		assert.Equal(t, sbomOperator, project.Tags[0].Name)
		assert.Equal(t, "raw-image-id=alpine@sha256:aaa", project.Tags[1].Name)
	})

	t.Run("existing digest is replaced, not appended", func(t *testing.T) {
		project := dtrack.Project{Tags: []dtrack.Tag{
			{Name: sbomOperator},
			{Name: "raw-image-id=alpine@sha256:aaa"},
			{Name: "kubernetes-cluster=my-cluster"},
		}}

		project.Tags, _ = rotateRawImageIdTag(project.Tags, "alpine@sha256:bbb")

		assert.Len(t, project.Tags, 3)
		// raw-image-id replaced, other tags kept
		var rawTags []string
		for _, tag := range project.Tags {
			if strings.HasPrefix(tag.Name, "raw-image-id=") {
				rawTags = append(rawTags, tag.Name)
			}
		}
		assert.Equal(t, []string{"raw-image-id=alpine@sha256:bbb"}, rawTags)
		assert.True(t, containsTag(project.Tags, sbomOperator))
		assert.True(t, containsTag(project.Tags, "kubernetes-cluster=my-cluster"))
	})

	t.Run("multiple stale raw-image-id tags collapsed to one", func(t *testing.T) {
		project := dtrack.Project{Tags: []dtrack.Tag{
			{Name: "raw-image-id=alpine@sha256:aaa"},
			{Name: "raw-image-id=alpine@sha256:bbb"},
			{Name: sbomOperator},
		}}

		project.Tags, _ = rotateRawImageIdTag(project.Tags, "alpine@sha256:ccc")

		var rawTags []string
		for _, tag := range project.Tags {
			if strings.HasPrefix(tag.Name, "raw-image-id=") {
				rawTags = append(rawTags, tag.Name)
			}
		}
		assert.Equal(t, []string{"raw-image-id=alpine@sha256:ccc"}, rawTags)
	})
}

// TestLoadImagesResetsImageProjectMap ensures stale digest -> UUID entries do
// not survive across LoadImages calls. Without this, a re-pulled image would
// leave a stale entry pointing at a still-live project's UUID, and a subsequent
// Remove() on the stale digest would operate on the live project.
func TestLoadImagesResetsImageProjectMap(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/api/v1/project" && r.Method == "GET" {
			// One project tagged for our cluster, current raw-image-id=alpine@sha256:new
			_, _ = w.Write([]byte(`[{
				"name": "alpine", "version": "3.14",
				"uuid": "8c940608-8e62-431a-ac5d-2092b7c41372",
				"tags": [
					{"name": "kubernetes-cluster=my-cluster"},
					{"name": "sbom-operator"},
					{"name": "raw-image-id=alpine@sha256:new"},
					{"name": "namespace=default"}
				]
			}]`))
			return
		}
		if r.URL.Path == "/api/v1/version" {
			_, _ = w.Write([]byte(`{"version": "4.8.0"}`))
			return
		}
		_, _ = w.Write([]byte(`{"totalCount": 1}`))
	}))
	defer ts.Close()

	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", true, false, "", false)
	err := g.Initialize()
	assert.NoError(t, err)

	// Seed a stale entry from a previous reconcile cycle.
	staleUUID := uuid.MustParse("8c940608-8e62-431a-ac5d-2092b7c41372")
	g.imageProjectMap = map[string]map[string]map[uuid.UUID]struct{}{
		"alpine@sha256:OLD": {
			"default": {staleUUID: {}},
		},
	}

	images, err := g.LoadImages(context.Background())
	assert.NoError(t, err)

	// Returned set reflects the current DT state only.
	if assert.Len(t, images, 1) {
		assert.Equal(t, "alpine@sha256:new", images[0].ImageID)
		assert.Equal(t, "default", images[0].Namespace)
	}

	// The stale entry must be gone; only the current digest remains.
	_, staleStillPresent := g.imageProjectMap["alpine@sha256:OLD"]
	assert.False(t, staleStillPresent, "stale digest entry must be cleared on LoadImages")

	currentUUID, currentPresent := g.imageProjectMap["alpine@sha256:new"]
	assert.True(t, currentPresent)
	assert.Len(t, currentUUID, 1)
	assert.Equal(t, map[string]map[uuid.UUID]struct{}{
		"default": {uuid.MustParse("8c940608-8e62-431a-ac5d-2092b7c41372"): {}},
	}, currentUUID)
}

func TestLoadImagesTagMode(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/api/v1/project" && r.Method == "GET" {
			_, _ = w.Write([]byte("[{\"name\": \"alpine\", \"version\": \"3.14\", \"tags\": [{\"name\": \"kubernetes-cluster=my-cluster\"}], \"uuid\": \"8c940608-8e62-431a-ac5d-2092b7c41372\"}]"))
			return
		}
		if r.Method == "PATCH" {
			_, _ = w.Write([]byte("{}"))
			return
		}
		if r.URL.Path == "/api/v1/version" {
			_, _ = w.Write([]byte("{\"version\": \"4.8.0\"}"))
			return
		}
		_, _ = w.Write([]byte("{\"totalCount\": 1}"))
	}))
	defer ts.Close()

	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", true, false, "", false)
	err := g.Initialize()
	assert.NoError(t, err)

	_, _ = g.LoadImages(context.Background())
}

func TestGetRawImageId(t *testing.T) {
	assert.Equal(t, "", getRawImageId([]dtrack.Tag{{Name: "sbom-operator"}}))
	assert.Equal(t, "alpine@sha256:aaa", getRawImageId([]dtrack.Tag{{Name: "raw-image-id=alpine@sha256:aaa"}}))
	assert.Equal(t, "alpine@sha256:bbb", getRawImageId([]dtrack.Tag{
		{Name: "sbom-operator"},
		{Name: "raw-image-id=alpine@sha256:bbb"},
		{Name: "namespace=default"},
	}))
}

// TestProcessSbomReactivateWithoutUpload verifies the lookup-first optimization:
// when an inactive project already exists with a matching raw-image-id, the BOM is
// not re-uploaded and the project is reactivated instead.
func TestProcessSbomReactivateWithoutUpload(t *testing.T) {
	var postBomCount int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		switch r.URL.Path {
		case "/api/v1/version":
			_, _ = w.Write([]byte(`{"version": "5.0.0"}`))
		case "/api/v1/project/lookup":
			// existing inactive project with matching raw-image-id
			_, _ = w.Write([]byte(`{
				"name": "library/alpine", "version": "3.13", "active": false,
				"uuid": "11111111-2222-3333-4444-555555555555",
				"parent": {"uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},
				"tags": [{"name": "sbom-operator"}, {"name": "raw-image-id=alpine:3.13"}]
			}`))
		case "/api/v1/bom":
			postBomCount++
			_, _ = w.Write([]byte(`{"token": "tok"}`))
		case "/api/v1/project":
			if r.Method == "POST" {
				_, _ = w.Write([]byte(`{}`))
			} else {
				_, _ = w.Write([]byte(`[]`))
			}
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "8c940608-8e62-431a-ac5d-2092b7c41372", "", true, true, "", false)
	err := g.Initialize()
	assert.NoError(t, err)

	ctx := &target.TargetContext{
		Image:       &liboci.RegistryImage{ImageID: "alpine:3.13", Image: "alpine:3.13"},
		Pod:         &libk8s_real.PodInfo{PodNamespace: "default"},
		Containers:  []*libk8s_real.ContainerInfo{{Name: "alpine"}},
		Attestation: &oci.AttestationSbom{},
	}

	_ = g.ProcessSbom(context.Background(), ctx)
	assert.Equal(t, 0, postBomCount, "BOM must not be re-uploaded when reactivating an existing project")
}

// TestProcessSbomDeactivatesSiblings verifies that uploading a new version causes
// sibling versions under the same parent to be patched as inactive.
func TestProcessSbomDeactivatesSiblings(t *testing.T) {
	currentUUID := "55555555-6666-7777-8888-999999999999"
	siblingUUID := "66666666-7777-8888-9999-000000000000"
	untaggedSiblingUUID := "77777777-8888-9999-aaaa-bbbbbbbbbbbb"
	inactiveSiblingUUID := "88888888-9999-aaaa-bbbb-cccccccccccc"
	parent := "8c940608-8e62-431a-ac5d-2092b7c41372"

	var patchUUIDs []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		switch r.URL.Path {
		case "/api/v1/version", "/api/version":
			_, _ = w.Write([]byte(`{"version": "5.0.0"}`))
		case "/api/v1/project/lookup":
			_, _ = w.Write([]byte(`{
				"name": "library/alpine", "version": "3.14", "active": true,
				"uuid": "` + currentUUID + `",
				"tags": [{"name": "sbom-operator"}]
			}`))
		case "/api/v1/bom":
			_, _ = w.Write([]byte(`{"token": "tok"}`))
		case "/api/v1/project":
			if r.Method == http.MethodPost {
				_, _ = w.Write([]byte(`{}`))
			} else if r.URL.Query().Get("name") != "" {
				_, _ = w.Write([]byte(`[
					{"name": "library/alpine", "version": "3.14", "active": true, "uuid": "` + currentUUID + `", "tags": [{"name": "sbom-operator"}]},
					{"name": "library/alpine", "version": "3.13", "parent": {"uuid": "` + parent + `"}, "active": true, "uuid": "` + siblingUUID + `", "tags": [{"name": "sbom-operator"}]},
					{"name": "library/alpine", "version": "3.12", "active": true, "uuid": "` + untaggedSiblingUUID + `", "tags": []},
					{"name": "library/alpine", "version": "3.11", "active": false, "uuid": "` + inactiveSiblingUUID + `", "tags": [{"name": "sbom-operator"}]}
				]`))
			} else {
				_, _ = w.Write([]byte(`[]`))
			}
		default:
			if r.Method == http.MethodPatch {
				patchUUIDs = append(patchUUIDs, strings.TrimPrefix(r.URL.Path, "/api/v1/project/"))
			}
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", parent, "", "", true, true, "", false)
	err := g.ValidateConfig()
	assert.NoError(t, err)
	err = g.Initialize()
	assert.NoError(t, err)

	ctx := &target.TargetContext{
		Attestation: &oci.AttestationSbom{Sbom: "{}"},
		Image:       &liboci.RegistryImage{ImageID: "alpine:3.14", Image: "alpine:3.14"},
		Pod:         &libk8s_real.PodInfo{PodName: "p", PodNamespace: "default"},
		Containers:  []*libk8s_real.ContainerInfo{{Name: "alpine"}},
	}
	err = g.ProcessSbom(context.Background(), ctx)
	assert.NoError(t, err)

	assert.Equal(t, []string{siblingUUID}, patchUUIDs)
}

// TestProcessSbomRetriesWithoutIsLatestOnForbidden verifies that a 403 on the project update
// (isLatest is unique per project name; the current latest version belongs to another team) does
// not lose the tags: the update is retried without isLatest.
func TestProcessSbomRetriesWithoutIsLatestOnForbidden(t *testing.T) {
	parent := "8c940608-8e62-431a-ac5d-2092b7c41372"

	var updates []map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/version" || r.URL.Path == "/api/version":
			_, _ = w.Write([]byte(`{"version": "5.0.0"}`))
		case r.URL.Path == "/api/v1/project/lookup":
			_, _ = w.Write([]byte(`{"name": "library/alpine", "version": "3.14", "active": false, "uuid": "55555555-6666-7777-8888-999999999999", "parent": {"uuid": "` + parent + `"}}`))
		case r.URL.Path == "/api/v1/bom":
			_, _ = w.Write([]byte(`{"token": "tok"}`))
		case r.URL.Path == "/api/v1/project" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			updates = append(updates, body)
			if _, ok := body["isLatest"]; ok {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"status":403,"title":"Unauthorized project access attempt"}`))
				return
			}
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/api/v1/project":
			_, _ = w.Write([]byte(`[]`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", parent, "", "", true, true, "", false)
	assert.NoError(t, g.ValidateConfig())
	assert.NoError(t, g.Initialize())

	ctx := &target.TargetContext{
		Attestation: &oci.AttestationSbom{Sbom: "{}"},
		Image:       &liboci.RegistryImage{ImageID: "alpine:3.14", Image: "alpine:3.14"},
		Pod:         &libk8s_real.PodInfo{PodName: "p", PodNamespace: "default"},
		Containers:  []*libk8s_real.ContainerInfo{{Name: "alpine"}},
	}
	assert.NoError(t, g.ProcessSbom(context.Background(), ctx))

	if assert.Len(t, updates, 2) {
		assert.Contains(t, updates[0], "isLatest")
		assert.NotContains(t, updates[1], "isLatest")
		assert.Equal(t, true, updates[1]["active"])
		assert.Contains(t, updates[1], "tags")
	}
}

// TestDeactivate verifies that Deactivate patches projects as inactive instead of
// deleting them.
func TestDeactivate(t *testing.T) {
	projectUUID := "11111111-2222-3333-4444-555555555555"
	inactiveUUID := "88888888-9999-aaaa-bbbb-cccccccccccc"
	var patchCount, deleteCount int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		switch {
		case r.URL.Path == "/api/v1/version" || r.URL.Path == "/api/version":
			_, _ = w.Write([]byte(`{"version": "5.0.0"}`))
		case r.URL.Path == "/api/v1/project/"+projectUUID && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{
"name": "library/alpine", "version": "3.13", "active": true,
"uuid": "` + projectUUID + `",
"tags": [{"name": "sbom-operator"}, {"name": "raw-image-id=alpine:3.13"}]
}`))
		case r.URL.Path == "/api/v1/project/"+inactiveUUID && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{
"name": "library/alpine", "version": "3.12", "active": false,
"uuid": "` + inactiveUUID + `",
"tags": [{"name": "sbom-operator"}, {"name": "raw-image-id=alpine:3.12"}]
}`))
		case strings.HasPrefix(r.URL.Path, "/api/v1/project/") && r.Method == http.MethodPatch:
			patchCount++
			_, _ = w.Write([]byte(`{}`))
		case strings.HasPrefix(r.URL.Path, "/api/v1/project/") && r.Method == http.MethodDelete:
			deleteCount++
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer ts.Close()

	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", true, true, "", false)
	err := g.Initialize()
	assert.NoError(t, err)

	_, _ = g.LoadImages(context.Background())
	g.imageProjectMap["alpine:3.13"] = map[string]map[uuid.UUID]struct{}{
		"": {uuid.MustParse(projectUUID): {}},
	}
	g.imageProjectMap["alpine:3.12"] = map[string]map[uuid.UUID]struct{}{
		"": {uuid.MustParse(inactiveUUID): {}},
	}

	targetImages := []*target.TargetImage{
		{RegistryImage: &liboci.RegistryImage{ImageID: "alpine:3.13", Image: "alpine:3.13"}},
		{RegistryImage: &liboci.RegistryImage{ImageID: "alpine:3.12", Image: "alpine:3.12"}},
	}
	_ = g.Deactivate(context.Background(), targetImages)
	assert.Equal(t, 1, patchCount, "only the active project should be patched as inactive")
	assert.Equal(t, 0, deleteCount, "project must not be deleted")
	assert.True(t, g.ShouldDeactivateOrphans())
}

// TestDeactivateTagModeMultiCluster verifies that in tag mode, when a project is shared
// across two clusters, Deactivate only removes the current cluster's tag and keeps the
// project active via PATCH because another cluster is still using it.
func TestDeactivateTagModeMultiCluster(t *testing.T) {
	projectUUID := "11111111-2222-3333-4444-555555555555"
	var patchBodies []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		switch {
		case r.URL.Path == "/api/v1/version" || r.URL.Path == "/api/version":
			_, _ = w.Write([]byte(`{"version": "5.0.0"}`))
		case r.URL.Path == "/api/v1/project" && r.Method == http.MethodGet:
			// LoadImages returns the project tagged for both my-cluster and other-cluster
			_, _ = w.Write([]byte(`[{
"name": "library/alpine", "version": "3.13", "active": true,
"uuid": "` + projectUUID + `",
"tags": [
{"name": "sbom-operator"},
{"name": "kubernetes-cluster=my-cluster"},
{"name": "kubernetes-cluster=other-cluster"},
{"name": "raw-image-id=alpine:3.13"},
{"name": "namespace="}
]
}]`))
		case r.URL.Path == "/api/v1/project/"+projectUUID && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{
"name": "library/alpine", "version": "3.13", "active": true,
"uuid": "` + projectUUID + `",
"tags": [
{"name": "sbom-operator"},
{"name": "kubernetes-cluster=my-cluster"},
{"name": "kubernetes-cluster=other-cluster"},
{"name": "raw-image-id=alpine:3.13"}
]
}`))
		case r.URL.Path == "/api/v1/project/"+projectUUID && r.Method == http.MethodPatch:
			body, _ := io.ReadAll(r.Body)
			patchBodies = append(patchBodies, string(body))
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", true, true, "", false)
	err := g.Initialize()
	assert.NoError(t, err)

	targetImages := []*target.TargetImage{{RegistryImage: &liboci.RegistryImage{ImageID: "alpine:3.13", Image: "alpine:3.13"}}}
	_ = g.Deactivate(context.Background(), targetImages)

	// Exactly one PATCH call: keeps project active while removing my-cluster tag
	require.Len(t, patchBodies, 1)
	assert.Contains(t, patchBodies[0], `"active":true`)
	assert.Contains(t, patchBodies[0], `"kubernetes-cluster=other-cluster"`)
	assert.NotContains(t, patchBodies[0], `"kubernetes-cluster=my-cluster"`)
}

// TestLoadImagesSkipsInactiveProjects verifies that inactive projects are not
// returned when active-status management is enabled, so they don't surface as
// orphans and rolled-back images get re-scanned.
func TestLoadImagesSkipsInactiveProjects(t *testing.T) {
	activeUUID := "11111111-2222-3333-4444-555555555555"
	inactiveUUID := "66666666-7777-8888-9999-000000000000"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/api/v1/project" && r.Method == "GET" {
			_, _ = w.Write([]byte(`[
				{"name": "library/alpine", "version": "3.14", "active": true,
				 "uuid": "` + activeUUID + `",
				 "tags": [
					{"name": "kubernetes-cluster=my-cluster"},
					{"name": "sbom-operator"},
					{"name": "raw-image-id=alpine:3.14"},
					{"name": "namespace=default"}
				 ]},
				{"name": "library/alpine", "version": "3.13", "active": false,
				 "uuid": "` + inactiveUUID + `",
				 "tags": [
					{"name": "kubernetes-cluster=my-cluster"},
					{"name": "sbom-operator"},
					{"name": "raw-image-id=alpine:3.13"},
					{"name": "namespace=default"}
				 ]}
			]`))
			return
		}
		if r.URL.Path == "/api/v1/version" {
			_, _ = w.Write([]byte(`{"version": "5.0.0"}`))
			return
		}
		_, _ = w.Write([]byte(`{"totalCount": 1}`))
	}))
	defer ts.Close()

	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", true, true, "", false)
	err := g.Initialize()
	assert.NoError(t, err)

	images, err := g.LoadImages(context.Background())
	assert.NoError(t, err)
	assert.Len(t, images, 1)
	assert.Equal(t, "alpine:3.14", images[0].ImageID)
	_, inactivePresent := g.imageProjectMap["alpine:3.13"]
	assert.False(t, inactivePresent, "inactive project must not populate imageProjectMap")
}

func TestDeactivateSiblingVersions_TagMode_MultiCluster(t *testing.T) {
	currentUUID := uuid.New()
	siblingOtherClusterUUID := uuid.New()
	siblingSharedClusterUUID := uuid.New()
	siblingOwnClusterOnlyUUID := uuid.New()
	parent := &dtrack.ParentRef{UUID: uuid.New()}
	var updatedProjects []dtrack.Project
	var patchedUUIDs []string

	mux := http.NewServeMux()
	mux.HandleFunc("/api/version", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"version": "4.11.0"}`))
	})

	mux.HandleFunc("/api/v1/project", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			siblings := []dtrack.Project{
				{
					UUID:      currentUUID,
					ParentRef: parent,
					Name:      "order-service-container",
					Version:   "1.1.0-rc2",
					Active:    true,
					Tags: []dtrack.Tag{
						{Name: "sbom-operator"},
						{Name: "kubernetes-cluster=approval_eu"},
					},
				},
				{
					// Scenario 1: Runs ONLY in approval_nar -> must NOT be touched at all
					UUID:      siblingOtherClusterUUID,
					ParentRef: parent,
					Name:      "order-service-container",
					Version:   "1.1.0-rc1",
					Active:    true,
					Tags: []dtrack.Tag{
						{Name: "sbom-operator"},
						{Name: "kubernetes-cluster=approval_nar"},
					},
				},
				{
					// Scenario 2: Runs in approval_eu AND approval_nar -> remove tag approval_eu via PATCH, stays active: true
					UUID:      siblingSharedClusterUUID,
					ParentRef: parent,
					Name:      "order-service-container",
					Version:   "1.1.0-rc1",
					Active:    true,
					Tags: []dtrack.Tag{
						{Name: "sbom-operator"},
						{Name: "kubernetes-cluster=approval_eu"},
						{Name: "kubernetes-cluster=approval_nar"},
					},
				},
				{
					// Scenario 3: Runs ONLY in approval_eu -> will be deactivated via PATCH (active: false)
					UUID:      siblingOwnClusterOnlyUUID,
					ParentRef: parent,
					Name:      "order-service-container",
					Version:   "1.0.9",
					Active:    true,
					Tags: []dtrack.Tag{
						{Name: "sbom-operator"},
						{Name: "kubernetes-cluster=approval_eu"},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(siblings)
		}
	})

	mux.HandleFunc("/api/v1/project/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/project/")
			var p dtrack.Project
			_ = json.NewDecoder(r.Body).Decode(&p)
			p.UUID = uuid.MustParse(id)

			if p.Active {
				// Scenario 2: pure tag update while staying active
				updatedProjects = append(updatedProjects, p)
			} else {
				// Scenario 3: full deactivation
				patchedUUIDs = append(patchedUUIDs, id)
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(p)
		}
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := dtrack.NewClient(server.URL, dtrack.WithAPIKey("test-key"))
	require.NoError(t, err)

	target := &DependencyTrackTarget{
		k8sClusterId:               "approval_eu",
		k8sClusterIdMode:           "tag",
		manageProjectActiveStatus:  true,
		defaultParentProjectParsed: &parent.UUID,
	}

	currentProject := dtrack.Project{
		UUID:      currentUUID,
		Name:      "order-service-container",
		Version:   "1.1.0-rc2",
		Active:    true,
		ParentRef: parent,
	}

	target.deactivateSiblingVersions(context.Background(), client, &currentProject, &liboci.RegistryImage{}, &libk8s_real.PodInfo{}, time.Time{})

	// Scenario 2 (siblingSharedClusterUUID): Tag-Update via PATCH, stays active: true
	require.Len(t, updatedProjects, 1)
	shared := updatedProjects[0]
	assert.Equal(t, siblingSharedClusterUUID, shared.UUID)
	assert.True(t, shared.Active)
	assert.False(t, containsTag(shared.Tags, "kubernetes-cluster=approval_eu"))
	assert.True(t, containsTag(shared.Tags, "kubernetes-cluster=approval_nar"))

	// Scenario 3 (siblingOwnClusterOnlyUUID): Deactivates via PATCH (and scenario 1 was ignored)
	assert.Equal(t, []string{siblingOwnClusterOnlyUUID.String()}, patchedUUIDs)
}

func TestPrefixMode_RemoveAndDeactivateOrphans(t *testing.T) {
	projectUUID := uuid.MustParse("8c940608-8e62-431a-ac5d-2092b7c41372")
	const imageID = "alpine@sha256:prefix123"

	tests := []struct {
		name           string
		removeAction   bool // true = Remove(), false = Deactivate()
		expectedMethod string
	}{
		{
			name:           "Prefix mode Remove deletes orphaned project seeded under real namespace tag",
			removeAction:   true,
			expectedMethod: http.MethodDelete,
		},
		{
			name:           "Prefix mode Deactivate patches orphaned project seeded under real namespace tag",
			removeAction:   false,
			expectedMethod: http.MethodPatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actionCalled := false

			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")

				// 1. LoadImages endpoint: returns a prefix-mode project with a real namespace tag
				if r.Method == http.MethodGet && r.URL.Path == "/api/v1/project" {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`[{
						"uuid": "` + projectUUID.String() + `",
						"name": "my-cluster-alpine",
						"version": "3.18",
						"active": true,
						"tags": [
						{"name": "namespace=production"},
						{"name": "sbom-operator"},
						{"name": "raw-image-id=` + imageID + `"}
						]
						}]`))
					return
				}

				// 2. Single project GET during removeOrDeactivate
				if r.Method == http.MethodGet && r.URL.Path == "/api/v1/project/"+projectUUID.String() {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{
						"uuid": "` + projectUUID.String() + `",
						"name": "my-cluster-alpine",
						"version": "3.18",
						"active": true,
						"tags": [
						{"name": "namespace=production"},
						{"name": "sbom-operator"},
						{"name": "raw-image-id=` + imageID + `"}
						]
						}`))
					return
				}

				// 3. Verify DELETE or PATCH call on the project UUID
				if r.Method == tt.expectedMethod && strings.HasPrefix(r.URL.Path, "/api/v1/project") {
					actionCalled = true
					w.WriteHeader(http.StatusOK)
					return
				}

				if r.URL.Path == "/api/v1/version" {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"version": "4.10.0"}`))
					return
				}

				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"totalCount": "1"}`))
			}))
			defer ts.Close()

			// Initialize target in "prefix" mode
			g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "prefix", "", "", "", true, !tt.removeAction, "", false)
			require.NoError(t, g.Initialize())

			// Precondition: prefix mode must report IsNamespaceAware() == false
			assert.False(t, g.IsNamespaceAware(), "Prefix mode must not be namespace-aware")

			// Step 1: LoadImages populates imageProjectMap under the real namespace ("production"), NOT ""
			loaded, err := g.LoadImages(context.Background())
			require.NoError(t, err)
			require.Len(t, loaded, 1)
			require.Contains(t, g.imageProjectMap[imageID], "production")

			// Step 2: Processor passes Namespace == "" for non-namespace-aware targets
			orphanInput := []*target.TargetImage{
				{
					RegistryImage: &liboci.RegistryImage{ImageID: imageID},
					Namespace:     "", // Crucial: simulates handleOrphanImages / globalOrphans behavior
				},
			}

			if tt.removeAction {
				err = g.Remove(context.Background(), orphanInput)
			} else {
				err = g.Deactivate(context.Background(), orphanInput)
			}
			require.NoError(t, err)

			// Step 3: Verify DT API was called and local cache entry was cleaned up
			assert.True(t, actionCalled, "Expected %s request to be sent to Dependency-Track for prefix-mode project", tt.expectedMethod)
			assert.NotContains(t, g.imageProjectMap, imageID, "Expected project entry to be removed from imageProjectMap after cleanup")
		})
	}
}

func TestHandleProjectDeactivation_TagMode_RemovesNamespaceTagAndProtectsUnscannedNamespace(t *testing.T) {
	projectUUID := uuid.New()
	patchCalled := false
	deactivateOrDeleteCalled := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodDelete && r.URL.Path == "/api/v1/project/"+projectUUID.String() {
			deactivateOrDeleteCalled = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
			return
		}

		if r.Method == http.MethodPatch && r.URL.Path == "/api/v1/project/"+projectUUID.String() {
			patchCalled = true
			var patched dtrack.Project
			_ = json.NewDecoder(r.Body).Decode(&patched)
			if !patched.Active {
				deactivateOrDeleteCalled = true
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"uuid": "` + projectUUID.String() + `"}`))
			return
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"version": "4.10.0"}`))
	}))
	defer ts.Close()

	// Initialize in standard "tag" mode (NOT tag-namespace mode)
	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", true, false, "", false)
	require.NoError(t, g.Initialize())

	// Scenario: In-memory cache ONLY knows about "ns-a" (simulating incomplete cache / unscanned "ns-b")
	imageID := "ghcr.io/org/app@sha256:123456"
	g.imageProjectMap = make(map[string]map[string]map[uuid.UUID]struct{})
	g.imageProjectMap[imageID] = map[string]map[uuid.UUID]struct{}{
		"ns-a": {projectUUID: {}},
	}

	// However, the project in Dependency-Track has tags for BOTH "ns-a" and "ns-b"
	project := &dtrack.Project{
		UUID:    projectUUID,
		Name:    "org/app",
		Version: "1.0.0",
		Active:  true,
		Tags: []dtrack.Tag{
			{Name: sbomOperator},
			{Name: "kubernetes-cluster=my-cluster"},
			{Name: podNamespaceTagKey + "=ns-a"},
			{Name: podNamespaceTagKey + "=ns-b"},
		},
	}

	client, err := dtrack.NewClient(ts.URL, dtrack.WithAPIKey("apikey"))
	require.NoError(t, err)

	img := &target.TargetImage{
		RegistryImage: &liboci.RegistryImage{
			Image:   "ghcr.io/org/app:1.0.0",
			ImageID: imageID,
		},
		Namespace: "ns-a",
	}

	err = g.handleProjectDeactivation(context.Background(), client, project, img, false)
	require.NoError(t, err)

	assert.True(t, patchCalled, "Expected Project.Patch to persist removal of stale namespace=ns-a tag")

	var remainingTags []string
	for _, tag := range project.Tags {
		remainingTags = append(remainingTags, tag.Name)
	}
	assert.NotContains(t, remainingTags, podNamespaceTagKey+"=ns-a", "Removed namespace tag must be stripped")
	assert.Contains(t, remainingTags, podNamespaceTagKey+"=ns-b", "Other active namespace tag must be kept")
	assert.Contains(t, remainingTags, "kubernetes-cluster=my-cluster", "Cluster tag must be kept while ns-b is active")

	// Verify project was NOT prematurely deactivated despite ns-b missing from local imageProjectMap
	assert.False(t, deactivateOrDeleteCalled, "Project must not be deactivated while another namespace tag exists on the project")
}

// TestHandleProjectDeactivation_TagMode_KeepsIntervalOpenWhileOtherNamespaceActive
// verifies that the deployment interval is NOT closed when another namespace in the
// same cluster still uses the project (tag mode shares the property across namespaces).
func TestHandleProjectDeactivation_TagMode_KeepsIntervalOpenWhileOtherNamespaceActive(t *testing.T) {
	projectUUID := uuid.New()
	propertyCalled := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/api/v1/project/"+projectUUID.String()+"/property") {
			propertyCalled = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"items": []}`))
			return
		}
		if r.Method == http.MethodPut && r.URL.Path == "/api/v1/project/"+projectUUID.String() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"uuid": "` + projectUUID.String() + `"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ts.Close()

	g := NewDependencyTrackTarget(ts.URL, "apikey", "", "", "", "", "my-cluster", "tag", "", "", "", true, true, "", false)
	require.NoError(t, g.Initialize())
	project := &dtrack.Project{
		UUID:    projectUUID,
		Name:    "shared-app",
		Version: "1.0",
		Active:  true,
		Tags: []dtrack.Tag{
			{Name: podNamespaceTagKey + "=ns-a"},
			{Name: podNamespaceTagKey + "=ns-b"},
			{Name: "kubernetes-cluster=my-cluster"},
			{Name: "sbom-operator"},
			{Name: "raw-image-id=shared@sha256:999"},
		},
	}
	imageID := "shared@sha256:999"
	targetImage := &target.TargetImage{
		RegistryImage: &liboci.RegistryImage{ImageID: imageID},
		Namespace:     "ns-a",
	}
	g.imageProjectMap = make(map[string]map[string]map[uuid.UUID]struct{})
	g.imageProjectMap[imageID] = map[string]map[uuid.UUID]struct{}{
		"ns-a": {projectUUID: {}},
	}

	client, err := dtrack.NewClient(ts.URL)
	require.NoError(t, err)
	err = g.handleProjectDeactivation(context.Background(), client, project, targetImage, false)
	assert.NoError(t, err)
	assert.False(t, propertyCalled, "Deployment interval must not be closed while another namespace is still active")
	assert.True(t, project.Active, "Project must remain active while another namespace uses it")

	tagNames := make([]string, 0, len(project.Tags))
	for _, tag := range project.Tags {
		tagNames = append(tagNames, tag.Name)
	}
	assert.NotContains(t, tagNames, podNamespaceTagKey+"=ns-a")
	assert.Contains(t, tagNames, podNamespaceTagKey+"=ns-b")
	assert.Contains(t, tagNames, "kubernetes-cluster=my-cluster")
}

func TestAddProjectToCache_EvictsStaleDigestInSameNamespace(t *testing.T) {
	projectUUID := uuid.New()
	oldDigest := "acrregistry.azurecr.io/app/order-service@sha256:6840ffbfd8"
	newDigest := "acrregistry.azurecr.io/app/order-service@sha256:1dc026e889"

	g := &DependencyTrackTarget{
		imageProjectMap: make(map[string]map[string]map[uuid.UUID]struct{}),
	}
	proj := dtrack.Project{UUID: projectUUID}

	// Initial rollout in namespace "app" and parallel deployment in "other-ns"
	require.NoError(t, g.addProjectToCache(context.Background(), "app", oldDigest, proj))
	require.NoError(t, g.addProjectToCache(context.Background(), "other-ns", oldDigest, proj))

	// Rolling update of mutable SNAPSHOT version updates digest in "app"
	require.NoError(t, g.addProjectToCache(context.Background(), "app", newDigest, proj))

	// Stale mapping in "app" must be evicted, while "other-ns" remains untouched
	_, staleInApp := g.imageProjectMap[oldDigest]["app"][projectUUID]
	assert.False(t, staleInApp, "expected stale digest mapping in app to be evicted")

	_, keptInOtherNs := g.imageProjectMap[oldDigest]["other-ns"][projectUUID]
	assert.True(t, keptInOtherNs, "expected mapping in unrelated namespace to remain intact")

	_, registeredInApp := g.imageProjectMap[newDigest]["app"][projectUUID]
	assert.True(t, registeredInApp, "expected new digest mapping to be registered in app")
}

func TestLoadImages_EmptyNamespaceFallbackAndDeduplication(t *testing.T) {
	legacyUUID := uuid.New()
	nsModeUUID := uuid.New()
	legacyImageID := "registry.example.io/app/legacy@sha256:aaa111"
	nsModeImageID := "registry.example.io/app/order-service@sha256:bbb222"

	t.Run("tag mode includes projects without namespace tag under empty namespace", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == "/api/version" || r.URL.Path == "/api/v1/version":
				_, _ = w.Write([]byte(`{"version": "4.12.0"}`))
			case r.URL.Path == "/api/v1/project" && r.Method == http.MethodGet:
				projects := []dtrack.Project{
					{
						UUID:    legacyUUID,
						Name:    "app/legacy",
						Version: "1.0.0",
						Active:  true,
						Tags: []dtrack.Tag{
							{Name: sbomOperator},
							{Name: kubernetesCluster + "=dev_eu"},
							{Name: rawImageId + "=" + legacyImageID},
						},
					},
				}
				_ = json.NewEncoder(w).Encode(projects)
			default:
				_, _ = w.Write([]byte(`[]`))
			}
		}))
		defer ts.Close()

		g := &DependencyTrackTarget{
			baseUrl:                   ts.URL,
			k8sClusterId:              "dev_eu",
			k8sClusterIdMode:          "tag",
			manageProjectActiveStatus: true,
		}

		images, err := g.LoadImages(context.Background())
		require.NoError(t, err)
		require.Len(t, images, 1)
		assert.Equal(t, legacyImageID, images[0].ImageID)
		assert.Equal(t, "", images[0].Namespace)

		_, cached := g.imageProjectMap[legacyImageID][""][legacyUUID]
		assert.True(t, cached, "expected legacy project without namespace tag to be cached under empty namespace")
	})

	t.Run("tag-namespace mode deduplicates identical namespaces from cluster and namespace tags", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == "/api/version" || r.URL.Path == "/api/v1/version":
				_, _ = w.Write([]byte(`{"version": "4.12.0"}`))
			case r.URL.Path == "/api/v1/project" && r.Method == http.MethodGet:
				projects := []dtrack.Project{
					{
						UUID:    nsModeUUID,
						Name:    "order-service/container",
						Version: "1.2.0-SNAPSHOT",
						Active:  true,
						Tags: []dtrack.Tag{
							{Name: sbomOperator},
							{Name: podNamespaceTagKey + "=app"},
							{Name: kubernetesCluster + "=dev_eu/app"},
							{Name: rawImageId + "=" + nsModeImageID},
						},
					},
				}
				_ = json.NewEncoder(w).Encode(projects)
			default:
				_, _ = w.Write([]byte(`[]`))
			}
		}))
		defer ts.Close()

		g := &DependencyTrackTarget{
			baseUrl:                   ts.URL,
			k8sClusterId:              "dev_eu",
			k8sClusterIdMode:          "tag-namespace",
			manageProjectActiveStatus: true,
		}

		images, err := g.LoadImages(context.Background())
		require.NoError(t, err)
		require.Len(t, images, 1, "expected duplicate app namespace entries to be deduplicated")
		assert.Equal(t, nsModeImageID, images[0].ImageID)
		assert.Equal(t, "app", images[0].Namespace)
	})
}

func TestDeactivate_SkipsProjectWhenRawImageIDMovedToNewerDigest(t *testing.T) {
	projectUUID := uuid.New()
	oldDigest := "acrregistry.azurecr.io/app/order-service@sha256:6840ffbfd8"
	newDigest := "acrregistry.azurecr.io/app/order-service@sha256:1dc026e889"

	writeCalled := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/version" || r.URL.Path == "/api/v1/version":
			_, _ = w.Write([]byte(`{"version": "4.12.0"}`))
		case r.URL.Path == "/api/v1/project/"+projectUUID.String() && r.Method == http.MethodGet:
			// Project in Dependency-Track has already been rotated to newDigest
			proj := dtrack.Project{
				UUID:    projectUUID,
				Name:    "order-service/container",
				Version: "1.2.0-SNAPSHOT",
				Active:  true,
				Tags: []dtrack.Tag{
					{Name: sbomOperator},
					{Name: kubernetesCluster + "=dev_eu/app"},
					{Name: rawImageId + "=" + newDigest},
				},
			}
			_ = json.NewEncoder(w).Encode(proj)
		case r.Method == http.MethodPatch || r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete:
			writeCalled = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	g := &DependencyTrackTarget{
		baseUrl:                   ts.URL,
		k8sClusterId:              "dev_eu",
		k8sClusterIdMode:          "tag-namespace",
		manageProjectActiveStatus: true,
		imageProjectMap: map[string]map[string]map[uuid.UUID]struct{}{
			// Simulate stale cache entry still pointing oldDigest -> projectUUID
			oldDigest: {
				"app": {projectUUID: {}},
			},
		},
	}

	err := g.Deactivate(context.Background(), []*target.TargetImage{
		{
			RegistryImage: &liboci.RegistryImage{ImageID: oldDigest},
			Namespace:     "app",
		},
	})
	require.NoError(t, err)
	assert.False(t, writeCalled, "must not patch, update, or delete project already updated to a newer digest")

	_, staleStillPresent := g.imageProjectMap[oldDigest]["app"][projectUUID]
	assert.False(t, staleStillPresent, "expected stale in-memory cache entry to be cleaned up")
}

func TestMutableSnapshotRollingUpdate_TerminatingOldPodDoesNotDeactivateProject(t *testing.T) {
	projectUUID := uuid.New()
	oldDigest := "acrregistry.azurecr.io/app/order-service@sha256:6840ffbfd8"
	newDigest := "acrregistry.azurecr.io/app/order-service@sha256:1dc026e889"

	var projectAPICalls []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/version" || r.URL.Path == "/api/v1/version" {
			_, _ = w.Write([]byte(`{"version": "4.12.0"}`))
			return
		}
		projectAPICalls = append(projectAPICalls, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ts.Close()

	g := &DependencyTrackTarget{
		baseUrl:                   ts.URL,
		k8sClusterId:              "dev_eu",
		k8sClusterIdMode:          "tag-namespace",
		manageProjectActiveStatus: true,
		imageProjectMap:           make(map[string]map[string]map[uuid.UUID]struct{}),
	}

	proj := dtrack.Project{
		UUID:    projectUUID,
		Name:    "order-service/container",
		Version: "1.2.0-SNAPSHOT",
		Active:  true,
	}

	// 1. Old pod (oldDigest) was processed first
	require.NoError(t, g.addProjectToCache(context.Background(), "app", oldDigest, proj))

	// 2. Rolling update deploys new pod (newDigest) with identical project name & version (1.2.0-SNAPSHOT)
	require.NoError(t, g.addProjectToCache(context.Background(), "app", newDigest, proj))

	// 3. Old pod terminates seconds later -> Deactivate(oldDigest) must be a no-op
	err := g.Deactivate(context.Background(), []*target.TargetImage{
		{
			RegistryImage: &liboci.RegistryImage{ImageID: oldDigest},
			Namespace:     "app",
		},
	})
	require.NoError(t, err)
	assert.Empty(t, projectAPICalls, "expected no Dependency-Track project API calls when deactivating evicted digest")

	_, newStillCached := g.imageProjectMap[newDigest]["app"][projectUUID]
	assert.True(t, newStillCached, "expected active new digest mapping to remain in cache")
}

func TestDeactivateSiblingVersions_DeactivatesSiblingWithOwnRawImageID(t *testing.T) {
	parentUUID := uuid.New()
	currentUUID := uuid.New()
	siblingUUID := uuid.New()

	const oldDigest = "registry.example.io/app/service@sha256:aaa111"
	const newDigest = "registry.example.io/app/service@sha256:bbb222"

	var deactivated []string

	mux := http.NewServeMux()
	mux.HandleFunc("/api/version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version": "4.12.0"}`))
	})
	mux.HandleFunc("/api/v1/project", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			siblings := []dtrack.Project{
				{
					UUID:      currentUUID,
					ParentRef: &dtrack.ParentRef{UUID: parentUUID},
					Name:      "service",
					Version:   "3.14",
					Active:    true,
					Tags: []dtrack.Tag{
						{Name: sbomOperator},
						{Name: kubernetesCluster + "=dev_eu/app"},
						{Name: rawImageId + "=" + newDigest},
					},
				},
				{
					UUID:      siblingUUID,
					ParentRef: &dtrack.ParentRef{UUID: parentUUID},
					Name:      "service",
					Version:   "3.13",
					Active:    true,
					Tags: []dtrack.Tag{
						{Name: sbomOperator},
						{Name: kubernetesCluster + "=dev_eu/app"},
						{Name: rawImageId + "=" + oldDigest},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(siblings)
		}
	})
	mux.HandleFunc("/api/v1/project/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/project/")
			var p dtrack.Project
			_ = json.NewDecoder(r.Body).Decode(&p)
			if !p.Active {
				deactivated = append(deactivated, id)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(p)
		}
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := dtrack.NewClient(server.URL, dtrack.WithAPIKey("test-key"))
	require.NoError(t, err)

	g := &DependencyTrackTarget{
		k8sClusterId:               "dev_eu",
		k8sClusterIdMode:           "tag-namespace",
		manageProjectActiveStatus:  true,
		defaultParentProjectParsed: &parentUUID,
	}

	currentProject := dtrack.Project{
		UUID:      currentUUID,
		Name:      "service",
		Version:   "3.14",
		Active:    true,
		ParentRef: &dtrack.ParentRef{UUID: parentUUID},
	}

	g.deactivateSiblingVersions(
		context.Background(),
		client,
		&currentProject,
		&liboci.RegistryImage{ImageID: newDigest},
		&libk8s_real.PodInfo{PodNamespace: "app"},
		time.Time{},
	)

	assert.Equal(t, []string{siblingUUID.String()}, deactivated, "sibling carrying its own raw-image-id tag must still be deactivated")
}

// Another cluster (tag mode) rewrote raw-image-id after this cluster registered the project.
// Removing the pod here must still drop this cluster's tags, while the project stays active
// because the other cluster still uses it.
func TestDeactivate_RawImageIDRewrittenByOtherCluster_StillCleansOwnTags(t *testing.T) {
	projectUUID := uuid.New()
	ownDigest := "registry.example.io/app/svc@sha256:aaa111"
	otherDigest := "registry.example.io/app/svc@sha256:bbb222"

	var patched dtrack.Project
	patchCalls, deleteCalls := 0, 0

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/version" || r.URL.Path == "/api/v1/version":
			_, _ = w.Write([]byte(`{"version": "4.12.0"}`))
		case r.URL.Path == "/api/v1/project/"+projectUUID.String() && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(dtrack.Project{
				UUID: projectUUID, Name: "svc", Version: "1.0-SNAPSHOT", Active: true,
				Tags: []dtrack.Tag{
					{Name: sbomOperator},
					{Name: kubernetesCluster + "=cluster_a"},
					{Name: kubernetesCluster + "=cluster_b"},
					{Name: podNamespaceTagKey + "=app"},
					{Name: rawImageId + "=" + otherDigest}, // written last by cluster_b
				},
			})
		case r.URL.Path == "/api/v1/project/"+projectUUID.String() && r.Method == http.MethodPatch:
			patchCalls++
			_ = json.NewDecoder(r.Body).Decode(&patched)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodDelete:
			deleteCalls++
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	g := &DependencyTrackTarget{
		baseUrl:                   ts.URL,
		k8sClusterId:              "cluster_a",
		k8sClusterIdMode:          "tag",
		manageProjectActiveStatus: true,
		imageProjectMap: map[string]map[string]map[uuid.UUID]struct{}{
			ownDigest: {"app": {projectUUID: {}}},
		},
	}

	require.NoError(t, g.Remove(context.Background(), []*target.TargetImage{
		{RegistryImage: &liboci.RegistryImage{ImageID: ownDigest}, Namespace: "app"},
	}))

	assert.Equal(t, 0, deleteCalls, "project is still used by cluster_b and must not be deleted")
	require.Equal(t, 1, patchCalls, "own cluster/namespace tags must be removed")
	tagNames := make([]string, 0, len(patched.Tags))
	for _, tg := range patched.Tags {
		tagNames = append(tagNames, tg.Name)
	}
	assert.NotContains(t, tagNames, kubernetesCluster+"=cluster_a")
	assert.NotContains(t, tagNames, podNamespaceTagKey+"=app")
	assert.Contains(t, tagNames, kubernetesCluster+"=cluster_b")
	assert.True(t, patched.Active, "project stays active for cluster_b")
}

// Tag mode (no namespace in cluster id): ns1 runs digest A, ns2 runs digest B of the same
// project; raw-image-id points to B. Deleting the ns1 pod must still remove the ns1 tag.
func TestDeactivate_RawImageIDMovedByOtherNamespace_StillRemovesNamespaceTag(t *testing.T) {
	projectUUID := uuid.New()
	digestA := "registry.example.io/app/svc@sha256:aaa111"
	digestB := "registry.example.io/app/svc@sha256:bbb222"

	var patched dtrack.Project
	patchCalls := 0

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/version" || r.URL.Path == "/api/v1/version":
			_, _ = w.Write([]byte(`{"version": "4.12.0"}`))
		case r.URL.Path == "/api/v1/project/"+projectUUID.String() && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(dtrack.Project{
				UUID: projectUUID, Name: "svc", Version: "1.0-SNAPSHOT", Active: true,
				Tags: []dtrack.Tag{
					{Name: sbomOperator},
					{Name: kubernetesCluster + "=cluster_a"},
					{Name: podNamespaceTagKey + "=ns1"},
					{Name: podNamespaceTagKey + "=ns2"},
					{Name: rawImageId + "=" + digestB},
				},
			})
		case r.URL.Path == "/api/v1/project/"+projectUUID.String() && r.Method == http.MethodPatch:
			patchCalls++
			_ = json.NewDecoder(r.Body).Decode(&patched)
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	g := &DependencyTrackTarget{
		baseUrl:                   ts.URL,
		k8sClusterId:              "cluster_a",
		k8sClusterIdMode:          "tag",
		manageProjectActiveStatus: true,
		imageProjectMap: map[string]map[string]map[uuid.UUID]struct{}{
			digestA: {"ns1": {projectUUID: {}}},
			digestB: {"ns2": {projectUUID: {}}},
		},
	}

	require.NoError(t, g.Deactivate(context.Background(), []*target.TargetImage{
		{RegistryImage: &liboci.RegistryImage{ImageID: digestA}, Namespace: "ns1"},
	}))

	require.Equal(t, 1, patchCalls, "stale namespace tag of ns1 must be removed")
	tagNames := make([]string, 0, len(patched.Tags))
	for _, tg := range patched.Tags {
		tagNames = append(tagNames, tg.Name)
	}
	assert.NotContains(t, tagNames, podNamespaceTagKey+"=ns1")
	assert.Contains(t, tagNames, podNamespaceTagKey+"=ns2")
	assert.Contains(t, tagNames, kubernetesCluster+"=cluster_a", "ns2 still uses the project in this cluster")
	assert.True(t, patched.Active)
}

// Single-scope project in tag mode: a stale cleanup of the old digest must still be skipped.
func TestDeactivate_TagMode_SingleScope_StillSkipsStaleDigest(t *testing.T) {
	projectUUID := uuid.New()
	oldDigest := "registry.example.io/app/svc@sha256:aaa111"
	newDigest := "registry.example.io/app/svc@sha256:bbb222"
	writeCalled := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/version" || r.URL.Path == "/api/v1/version":
			_, _ = w.Write([]byte(`{"version": "4.12.0"}`))
		case r.URL.Path == "/api/v1/project/"+projectUUID.String() && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(dtrack.Project{
				UUID: projectUUID, Name: "svc", Version: "1.0-SNAPSHOT", Active: true,
				Tags: []dtrack.Tag{
					{Name: sbomOperator},
					{Name: kubernetesCluster + "=cluster_a"},
					{Name: podNamespaceTagKey + "=app"},
					{Name: rawImageId + "=" + newDigest},
				},
			})
		case r.Method == http.MethodPatch || r.Method == http.MethodPut || r.Method == http.MethodPost || r.Method == http.MethodDelete:
			writeCalled = true
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	g := &DependencyTrackTarget{
		baseUrl:                   ts.URL,
		k8sClusterId:              "cluster_a",
		k8sClusterIdMode:          "tag",
		manageProjectActiveStatus: true,
		imageProjectMap: map[string]map[string]map[uuid.UUID]struct{}{
			oldDigest: {"app": {projectUUID: {}}},
		},
	}

	require.NoError(t, g.Deactivate(context.Background(), []*target.TargetImage{
		{RegistryImage: &liboci.RegistryImage{ImageID: oldDigest}, Namespace: "app"},
	}))
	assert.False(t, writeCalled, "project of a single scope already moved to a newer digest must not be touched")
}

func TestRotateRawImageIdTag_ReportsChangedImage(t *testing.T) {
	tag := func(n string) dtrack.Tag { return dtrack.Tag{Name: n} }

	_, changed := rotateRawImageIdTag([]dtrack.Tag{tag(sbomOperator)}, "app@sha256:a")
	assert.False(t, changed, "a project without raw-image-id tag is not changed")

	_, changed = rotateRawImageIdTag([]dtrack.Tag{tag("raw-image-id=app@sha256:a")}, "app@sha256:a")
	assert.False(t, changed, "same image")

	tags, changed := rotateRawImageIdTag([]dtrack.Tag{tag("raw-image-id=app@sha256:a"), tag(sbomOperator)}, "app@sha256:b")
	assert.True(t, changed, "different image")
	assert.Equal(t, []dtrack.Tag{tag(sbomOperator), tag("raw-image-id=app@sha256:b")}, tags)

	// several stale tags: the first one is the recorded image, all are dropped
	tags, changed = rotateRawImageIdTag([]dtrack.Tag{tag("raw-image-id=app@sha256:a"), tag("raw-image-id=app@sha256:b")}, "app@sha256:b")
	assert.True(t, changed)
	assert.Equal(t, []dtrack.Tag{tag("raw-image-id=app@sha256:b")}, tags)
}
