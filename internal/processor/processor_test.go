package processor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/kubernetes"
	internaloci "github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/syft"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/ckotzbauer/sbom-operator/internal/target/dtrack"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

func TestInitTargets(t *testing.T) {
	internal.OperatorConfig = &internal.Config{
		Targets:       []string{"dtrack", "configmap"},
		DtrackBaseUrl: "http://localhost",
		DtrackApiKey:  "api",
		Format:        "cyclonedx",
	}

	targets := initTargets(nil)
	assert.Len(t, targets, 2)
}

func TestIsNamespaceAllowed(t *testing.T) {
	p := &Processor{
		allowedNamespaces: make(map[string]bool),
	}

	internal.OperatorConfig = &internal.Config{NamespaceLabelSelector: ""}
	assert.True(t, p.isNamespaceAllowed("default"))

	internal.OperatorConfig = &internal.Config{NamespaceLabelSelector: "scan=true"}
	assert.False(t, p.isNamespaceAllowed("default"))

	p.addAllowedNamespace("default")
	assert.True(t, p.isNamespaceAllowed("default"))

	p.removeAllowedNamespace("default")
	assert.False(t, p.isNamespaceAllowed("default"))
}

func TestIsNamespaceAllowedWithStaticNamespaces(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })

	p := &Processor{allowedNamespaces: map[string]bool{"team-a": true}}
	internal.OperatorConfig = &internal.Config{Namespaces: []string{"team-a"}}

	assert.True(t, p.isNamespaceAllowed("team-a"))
	assert.False(t, p.isNamespaceAllowed("team-b"))
}

func TestIsNamespaceAllowedIgnoresBlankStaticNamespaces(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })

	// blank entries are no restriction, like an empty list: all namespaces are processed
	p := &Processor{allowedNamespaces: map[string]bool{}}
	internal.OperatorConfig = &internal.Config{Namespaces: []string{"", " "}}

	assert.True(t, p.isNamespaceAllowed("team-a"))
	assert.True(t, p.isNamespaceAllowed("default"))
}

func TestNamespaceLabelMatches(t *testing.T) {
	p := &Processor{}
	selector := "scan=true"

	labels1 := map[string]string{"scan": "true"}
	assert.True(t, p.namespaceLabelMatches(labels1, selector))

	labels2 := map[string]string{"scan": "false"}
	assert.False(t, p.namespaceLabelMatches(labels2, selector))

	labels3 := map[string]string{"foo": "bar"}
	assert.False(t, p.namespaceLabelMatches(labels3, selector))
}

type mockTarget struct {
	namespaceAware bool
	loadedImages   []*target.TargetImage
	loadErr        error

	removedImages []*target.TargetImage
	removeCalled  bool

	// failImage makes ProcessSbom fail for the given ImageID
	failImage       string
	processedImages []string

	// rejectMediaType makes ProcessSbom return target.ErrUnsupportedSbom for that media type
	rejectMediaType types.MediaType
	received        []*internaloci.AttestationSbom
}

func (m *mockTarget) Initialize() error { return nil }
func (m *mockTarget) ValidateConfig() error {
	return nil
}
func (m *mockTarget) ProcessSbom(ctx context.Context, tctx *target.TargetContext) error {
	m.processedImages = append(m.processedImages, tctx.Image.ImageID)
	m.received = append(m.received, tctx.Attestation)
	if m.rejectMediaType != "" && tctx.Attestation.MediaType == m.rejectMediaType {
		return fmt.Errorf("%w: %s", target.ErrUnsupportedSbom, m.rejectMediaType)
	}
	if m.failImage != "" && tctx.Image.ImageID == m.failImage {
		return fmt.Errorf("upload failed for %s", m.failImage)
	}
	return nil
}
func (m *mockTarget) IsNamespaceAware() bool { return m.namespaceAware }
func (m *mockTarget) LoadImages(ctx context.Context) ([]*target.TargetImage, error) {
	return m.loadedImages, m.loadErr
}
func (m *mockTarget) Remove(ctx context.Context, images []*target.TargetImage) error {
	m.removeCalled = true
	m.removedImages = images
	return nil
}

// mockDeactivateTarget extends mockTarget with target.DeactivateTarget
type mockDeactivateTarget struct {
	*mockTarget
	shouldDeactivate  bool
	deactivatedImages []*target.TargetImage
	deactivateCalled  bool
}

func (m *mockDeactivateTarget) ShouldDeactivateOrphans() bool {
	return m.shouldDeactivate
}

func (m *mockDeactivateTarget) Deactivate(ctx context.Context, images []*target.TargetImage) error {
	m.deactivateCalled = true
	m.deactivatedImages = images
	return nil
}

// Helper function to create TargetImages fast
func newTargetImg(id, namespace string) *target.TargetImage {
	return &target.TargetImage{
		RegistryImage: &liboci.RegistryImage{ImageID: id},
		Namespace:     namespace,
	}
}

func TestHandleOrphanImages_NamespaceBehavior(t *testing.T) {
	tests := []struct {
		name               string
		namespaceAware     bool
		deleteOrphansFlag  bool
		inputImages        []*target.TargetImage
		expectedCount      int
		expectEmptyNs      bool
		expectRemoveCalled bool
	}{
		{
			name:              "Namespace-aware Target retains same ImageID in different Namespaces",
			namespaceAware:    true,
			deleteOrphansFlag: true,
			inputImages: []*target.TargetImage{
				newTargetImg("sha256:111", "ns-alpha"),
				newTargetImg("sha256:111", "ns-beta"),
				newTargetImg("sha256:222", "ns-alpha"),
			},
			expectedCount:      3,
			expectEmptyNs:      false,
			expectRemoveCalled: true,
		},
		{
			name:              "Not namespace-aware target deduplicates ImageIDs and empties Namespace",
			namespaceAware:    false,
			deleteOrphansFlag: true,
			inputImages: []*target.TargetImage{
				newTargetImg("sha256:111", "ns-alpha"),
				newTargetImg("sha256:111", "ns-beta"),
				newTargetImg("sha256:222", "ns-alpha"),
			},
			expectedCount:      2, // sha256:111 und sha256:222
			expectEmptyNs:      true,
			expectRemoveCalled: true,
		},
		{
			name:              "No Remove call when DeleteOrphanImages is deactivated",
			namespaceAware:    true,
			deleteOrphansFlag: false,
			inputImages: []*target.TargetImage{
				newTargetImg("sha256:111", "ns-alpha"),
			},
			expectedCount:      0,
			expectRemoveCalled: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			internal.OperatorConfig.DeleteOrphanImages = tt.deleteOrphansFlag
			p := &Processor{}
			mt := &mockTarget{namespaceAware: tt.namespaceAware}

			p.handleOrphanImages(mt, tt.inputImages)

			if mt.removeCalled != tt.expectRemoveCalled {
				t.Fatalf("removeCalled = %v, expected %v", mt.removeCalled, tt.expectRemoveCalled)
			}

			if len(mt.removedImages) != tt.expectedCount {
				t.Fatalf("Number of deleted images = %d, expected %d", len(mt.removedImages), tt.expectedCount)
			}

			for _, img := range mt.removedImages {
				if tt.expectEmptyNs && img.Namespace != "" {
					t.Errorf("expected empy Namespace with not namespace-aware target, but got: %q", img.Namespace)
				}
				if !tt.expectEmptyNs && img.Namespace == "" {
					t.Errorf("Namespace was wrongly emptied for image %s", img.ImageID)
				}
			}
		})
	}
}

func TestHandleOrphanImages_DeactivateTarget(t *testing.T) {
	// Deactivate shall also be used if DeleteOrphanImages global is false
	internal.OperatorConfig.DeleteOrphanImages = false
	p := &Processor{}

	dt := &mockDeactivateTarget{
		mockTarget:       &mockTarget{namespaceAware: true},
		shouldDeactivate: true,
	}

	input := []*target.TargetImage{
		newTargetImg("sha256:111", "prod"),
		newTargetImg("sha256:111", "staging"),
	}

	p.handleOrphanImages(dt, input)

	if !dt.deactivateCalled {
		t.Fatal("Deactivate() was not called, although ShouldDeactivateOrphans() is true")
	}
	if dt.removeCalled {
		t.Fatal("Remove() must not be called when Deactivate() is active")
	}
	if len(dt.deactivatedImages) != 2 {
		t.Fatalf("expected 2 deactivated images, but got: %d", len(dt.deactivatedImages))
	}
}

func TestCollectAllImages_IncludesEveryContainerImage(t *testing.T) {
	// Regression test for #1063: during initial sync, allImages must contain
	// every running container's image, regardless of whether the pod needs
	// analysis. Otherwise the SBOMs of containers after the first one in a pod
	// are removed as orphans.
	pods := []libk8s.PodInfo{
		{
			PodNamespace: "ns-1",
			Containers: []*libk8s.ContainerInfo{
				{Name: "app", Image: &liboci.RegistryImage{ImageID: "img-app"}},
				{Name: "sidecar", Image: &liboci.RegistryImage{ImageID: "img-sidecar"}},
			},
		},
	}

	allImages := collectAllImages(pods)

	images := allImages["ns-1"]
	if len(images) != 2 {
		t.Fatalf("expected 2 container images in allImages, got %d", len(images))
	}
	var ids []string
	for _, img := range images {
		ids = append(ids, img.ImageID)
	}
	assert.ElementsMatch(t, []string{"img-app", "img-sidecar"}, ids)
}

func TestExecuteSyftScans_NamespaceFiltering(t *testing.T) {
	internal.OperatorConfig.DeleteOrphanImages = true

	// active cluster images:
	// - "img-shared" runs ONLY NUR in "ns-keep" (was deleted in "ns-remove")
	// - "img-active" runs in "ns-keep"
	// - "img-orphan" runs nowhere anymore
	allClusterImages := map[string][]*liboci.RegistryImage{
		"ns-keep": {
			{ImageID: "img-shared"},
			{ImageID: "img-active"},
		},
		"ns-remove": {},
	}

	t.Run("Namespace-aware Target deletes image only in the Namespace, in which it is missing", func(t *testing.T) {
		nsTarget := &mockTarget{
			namespaceAware: true,
			loadedImages: []*target.TargetImage{
				newTargetImg("img-shared", "ns-keep"),   // Still active in ns-keep -> retain
				newTargetImg("img-shared", "ns-remove"), // Missing in ns-remove -> delete!
				newTargetImg("img-active", "ns-keep"),   // Still active in ns-keep -> retain
			},
		}

		p := &Processor{
			Targets: []target.Target{nsTarget},
			imageMap: map[string]*cachedImage{
				"img-shared": {namespaces: map[string]struct{}{
					"ns-keep":   {},
					"ns-remove": {},
				}},
				"img-active": {namespaces: map[string]struct{}{
					"ns-keep": {},
				}},
			},
		}

		p.executeSyftScans([]libk8s.PodInfo{}, allClusterImages)

		if len(nsTarget.removedImages) != 1 {
			t.Fatalf("expects exactly 1 image to delete, but was: %d", len(nsTarget.removedImages))
		}
		if nsTarget.removedImages[0].ImageID != "img-shared" || nsTarget.removedImages[0].Namespace != "ns-remove" {
			t.Errorf("wrong image deleted: %+v (Namespace: %s)",
				nsTarget.removedImages[0].ImageID, nsTarget.removedImages[0].Namespace)
		}
	})

	t.Run("Not namespace-aware target keeps image while it is running in any Namespace", func(t *testing.T) {
		globalTarget := &mockTarget{
			namespaceAware: false,
			loadedImages: []*target.TargetImage{
				newTargetImg("img-shared", ""), // Still runs in ns-keep -> retain!
				newTargetImg("img-orphan", ""), // Runs in no Namespace anymore -> delete!
			},
		}

		p := &Processor{
			Targets:  []target.Target{globalTarget},
			imageMap: make(map[string]*cachedImage),
		}

		p.executeSyftScans([]libk8s.PodInfo{}, allClusterImages)

		if len(globalTarget.removedImages) != 1 {
			t.Fatalf("expects exactly 1 image to delete, but was: %d", len(globalTarget.removedImages))
		}
		if globalTarget.removedImages[0].ImageID != "img-orphan" {
			t.Errorf("expects 'img-orphan', but was: %s", globalTarget.removedImages[0].ImageID)
		}
	})
}

func TestScanPodAnnotatesOnlySuccessfulContainersAndRetries(t *testing.T) {
	internal.OperatorConfig = &internal.Config{}

	kc, updated := fakeKubeClient(t, podWith("app-pod-1", "prod", "img-good", "img-bad"))

	mt := &mockTarget{failImage: "img-bad"}
	p := &Processor{
		K8s:     kc,
		Targets: []target.Target{mt},
		imageMap: map[string]*cachedImage{
			"img-good": {attestations: []*internaloci.AttestationSbom{{Scope: internaloci.ScopeAll, Sbom: "{}"}}, namespaces: map[string]struct{}{}},
			"img-bad":  {attestations: []*internaloci.AttestationSbom{{Scope: internaloci.ScopeAll, Sbom: "{}"}}, namespaces: map[string]struct{}{}},
		},
	}

	pod := libk8s.PodInfo{
		PodName:      "app-pod-1",
		PodNamespace: "prod",
		Annotations:  map[string]string{},
		Containers: []*libk8s.ContainerInfo{
			{Name: "c1", Image: &liboci.RegistryImage{ImageID: "img-good"}},
			{Name: "c2", Image: &liboci.RegistryImage{ImageID: "img-bad"}},
		},
	}

	// First attempt: c1 succeeds, c2 fails.
	p.scanPod(pod)
	assert.Equal(t, "img-good", updated["app-pod-1"].Annotations["ckotzbauer.sbom-operator.io/c1"])
	if _, ok := updated["app-pod-1"].Annotations["ckotzbauer.sbom-operator.io/c2"]; ok {
		t.Fatal("failed container c2 was annotated as processed")
	}

	// Retry (as the periodic resync would do): c1 is skipped via its annotation,
	// c2 is uploaded again because it was never marked as processed.
	p.scanPod(pod)
	assert.ElementsMatch(t, []string{"img-good", "img-bad", "img-bad"}, mt.processedImages)
	if _, ok := updated["app-pod-1"].Annotations["ckotzbauer.sbom-operator.io/c2"]; ok {
		t.Fatal("failed container c2 was annotated as processed after retry")
	}
}

func TestResolveSyftCatalogers(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() {
		internal.OperatorConfig = origConfig
	})

	t.Run("Nil OperatorConfig returns nil safely", func(t *testing.T) {
		internal.OperatorConfig = nil
		assert.Nil(t, resolveSyftCatalogers(nil))
	})

	t.Run("Matching scope rule wins (case-insensitive contains) and overrides global catalogers", func(t *testing.T) {
		internal.OperatorConfig = &internal.Config{
			FetchOciAttestations:     true,
			SyftCatalogers:           []string{"golang"},
			SyftCatalogersScopeRules: []string{"application:os,alpine", "infra:python"},
		}
		attestations := []*internaloci.AttestationSbom{
			{Scope: "my-APPLICATION-sbom"},
		}

		got := resolveSyftCatalogers(attestations)
		assert.Equal(t, []string{"os", "alpine"}, got)
	})

	t.Run("Comma-split environment variable tokens are grouped into preceding rule", func(t *testing.T) {
		// Simulates []string flag/env splitting "application:os,alpine,infra:golang" on commas
		internal.OperatorConfig = &internal.Config{
			FetchOciAttestations:     true,
			SyftCatalogersScopeRules: []string{"application:os", "alpine", "infra:golang"},
		}
		attestations := []*internaloci.AttestationSbom{
			{Scope: "application"},
		}

		got := resolveSyftCatalogers(attestations)
		assert.Equal(t, []string{"os", "alpine"}, got)
	})

	t.Run("Rule ordering: first matching rule wins", func(t *testing.T) {
		internal.OperatorConfig = &internal.Config{
			FetchOciAttestations:     true,
			SyftCatalogersScopeRules: []string{"app:os", "application:golang"},
		}
		attestations := []*internaloci.AttestationSbom{
			{Scope: "application"},
		}

		got := resolveSyftCatalogers(attestations)
		assert.Equal(t, []string{"os"}, got)
	})

	t.Run("Malformed scope rules are ignored and fall back to global catalogers", func(t *testing.T) {
		internal.OperatorConfig = &internal.Config{
			FetchOciAttestations:     true,
			SyftCatalogers:           []string{"debian"},
			SyftCatalogersScopeRules: []string{"orphan-token", ":missing-scope", "empty-cat:", "   "},
		}
		attestations := []*internaloci.AttestationSbom{
			{Scope: "application"},
		}

		got := resolveSyftCatalogers(attestations)
		assert.Equal(t, []string{"debian"}, got)
	})

	t.Run("No matching scope rule falls back to global catalogers", func(t *testing.T) {
		internal.OperatorConfig = &internal.Config{
			FetchOciAttestations:     true,
			SyftCatalogers:           []string{"os"},
			SyftCatalogersScopeRules: []string{"infra:golang"},
		}
		attestations := []*internaloci.AttestationSbom{
			{Scope: "application"},
		}

		got := resolveSyftCatalogers(attestations)
		assert.Equal(t, []string{"os"}, got)
	})

	t.Run("No attestations present falls back to global catalogers", func(t *testing.T) {
		internal.OperatorConfig = &internal.Config{
			FetchOciAttestations:     true,
			SyftCatalogers:           []string{"golang,javascript"},
			SyftCatalogersScopeRules: []string{"application:os"},
		}

		got := resolveSyftCatalogers(nil)
		assert.Equal(t, []string{"golang,javascript"}, got)
	})
}

func TestRunCtxDefaultsToBackground(t *testing.T) {
	p := &Processor{}
	assert.NotNil(t, p.runCtx())
	assert.NoError(t, p.runCtx().Err())
}

func TestRunCtxReturnsProcessorContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Processor{ctx: ctx}
	cancel()
	assert.ErrorIs(t, p.runCtx().Err(), context.Canceled)
}

// podWith returns a pod whose containers c1, c2, ... run the given image IDs.
func podWith(name, namespace string, imageIDs ...string) *corev1.Pod {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
	for i, id := range imageIDs {
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses,
			corev1.ContainerStatus{Name: fmt.Sprintf("c%d", i+1), ImageID: id})
	}
	return pod
}

// podInfo is the scanner's view of a pod from podWith, without annotations.
func podInfo(pod *corev1.Pod) libk8s.PodInfo {
	info := libk8s.PodInfo{PodName: pod.Name, PodNamespace: pod.Namespace, Annotations: map[string]string{}}
	for _, cs := range pod.Status.ContainerStatuses {
		info.Containers = append(info.Containers, &libk8s.ContainerInfo{Name: cs.Name, Image: &liboci.RegistryImage{ImageID: cs.ImageID}})
	}
	return info
}

// fakeKubeClient serves GET and PUT for the given pods. The returned map holds
// the last pod written per name (empty until the operator annotates it).
func fakeKubeClient(t *testing.T, pods ...*corev1.Pod) (*kubernetes.KubeClient, map[string]*corev1.Pod) {
	t.Helper()
	updated := make(map[string]*corev1.Pod)
	for _, p := range pods {
		updated[p.Name] = &corev1.Pod{}
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		for _, p := range pods {
			if !strings.HasSuffix(r.URL.Path, "/namespaces/"+p.Namespace+"/pods/"+p.Name) {
				continue
			}
			switch r.Method {
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(p)
			case http.MethodPut:
				u := &corev1.Pod{}
				_ = json.NewDecoder(r.Body).Decode(u)
				updated[p.Name] = u
				_ = json.NewEncoder(w).Encode(u)
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(ts.Close)

	clientset, err := k8s.NewForConfig(&rest.Config{
		Host:          ts.URL,
		ContentConfig: rest.ContentConfig{ContentType: "application/json"},
	})
	require.NoError(t, err)
	return &kubernetes.KubeClient{Client: &libk8s.KubeClient{Client: clientset}}, updated
}

type fakeScanner struct {
	sbom       string
	err        error
	calls      int
	catalogers []string
	mediaType  types.MediaType
}

func (f *fakeScanner) MediaType() types.MediaType {
	if f.mediaType == "" {
		return internaloci.CycloneDXJSONMediaType
	}
	return f.mediaType
}

func (f *fakeScanner) ConvertSbom(rawSbom string, targetMediaType types.MediaType) (string, error) {
	return rawSbom, nil
}

func (f *fakeScanner) ExecuteSyft(img *liboci.RegistryImage, catalogers []string) (string, error) {
	f.calls++
	f.catalogers = catalogers
	return f.sbom, f.err
}

var (
	spdxSbom  = &internaloci.AttestationSbom{Scope: internaloci.ScopeAll, MediaType: internaloci.SPDXJSONMediaType, Sbom: "{spdx}"}
	spdxSbom2 = &internaloci.AttestationSbom{Scope: internaloci.ScopeAll, MediaType: internaloci.SPDXJSONMediaType, Sbom: "{spdx2}"}
	cdxSbom   = &internaloci.AttestationSbom{Scope: internaloci.ScopeAll, MediaType: internaloci.CycloneDXJSONMediaType, Sbom: "{cdx}"}
)

// fallbackProcessor returns a processor with dt (rejects SPDX) and cm (accepts all), and
// the image "img" cached from namespace "other" with the given attestations.
func fallbackProcessor(kc *kubernetes.KubeClient, sc *fakeScanner, atts ...*internaloci.AttestationSbom) (*Processor, *mockTarget, *mockTarget) {
	internal.OperatorConfig = &internal.Config{}
	dt := &mockTarget{rejectMediaType: internaloci.SPDXJSONMediaType}
	cm := &mockTarget{}
	p := &Processor{
		K8s:     kc,
		sy:      sc,
		Targets: []target.Target{dt, cm},
		imageMap: map[string]*cachedImage{
			"img": {attestations: atts, namespaces: map[string]struct{}{"other": {}}},
		},
	}
	return p, dt, cm
}

func sbomsOf(atts []*internaloci.AttestationSbom) []string {
	out := make([]string, 0, len(atts))
	for _, a := range atts {
		out = append(out, a.Sbom)
	}
	return out
}

const annotationC1 = "ckotzbauer.sbom-operator.io/c1"

func TestScanPodFallsBackToSyftOnlyForRejectingTarget(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	p, dt, cm := fallbackProcessor(kc, sc, spdxSbom)

	p.scanPod(podInfo(pod))

	assert.Equal(t, 1, sc.calls)
	assert.Equal(t, []string{"{spdx}", "{syft}"}, sbomsOf(dt.received))
	assert.Equal(t, types.MediaType(internaloci.CycloneDXJSONMediaType), dt.received[1].MediaType)
	assert.Equal(t, internaloci.ScopeAll, dt.received[1].Scope)
	assert.Equal(t, []string{"{spdx}"}, sbomsOf(cm.received))
	assert.Equal(t, "img", updated["pod-a"].Annotations[annotationC1])
	require.NotNil(t, p.imageMap["img"].fallback)
	assert.Equal(t, "{syft}", p.imageMap["img"].fallback.Sbom)
}

func TestScanPodReusesFallbackInOtherNamespace(t *testing.T) {
	podA := podWith("pod-a", "prod", "img")
	podB := podWith("pod-b", "staging", "img")
	kc, updated := fakeKubeClient(t, podA, podB)
	sc := &fakeScanner{sbom: "{syft}"}
	p, dt, cm := fallbackProcessor(kc, sc, spdxSbom)

	p.scanPod(podInfo(podA))
	p.scanPod(podInfo(podB))

	assert.Equal(t, 1, sc.calls)
	assert.Equal(t, []string{"{spdx}", "{syft}", "{spdx}", "{syft}"}, sbomsOf(dt.received))
	assert.Equal(t, []string{"{spdx}", "{spdx}"}, sbomsOf(cm.received))
	assert.Equal(t, "img", updated["pod-b"].Annotations[annotationC1])
}

func TestScanPodFallbackScanFailureIsRetried(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{err: errors.New("syft failed")}
	p, _, _ := fallbackProcessor(kc, sc, spdxSbom)

	p.scanPod(podInfo(pod))
	_, annotated := updated["pod-a"].Annotations[annotationC1]
	assert.False(t, annotated, "pod annotated although the fallback scan failed")
	_, processed := p.imageMap["img"].namespaces["prod"]
	assert.False(t, processed, "namespace cached as processed although the fallback scan failed")

	p.scanPod(podInfo(pod))
	assert.Equal(t, 2, sc.calls)
}

func TestScanPodFallbackUploadFailureIsRetried(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	p, dt, _ := fallbackProcessor(kc, sc, spdxSbom)
	dt.failImage = "img"

	p.scanPod(podInfo(pod))

	assert.Equal(t, []string{"{spdx}", "{syft}"}, sbomsOf(dt.received))
	_, annotated := updated["pod-a"].Annotations[annotationC1]
	assert.False(t, annotated, "pod annotated although the fallback upload failed")
}

func TestScanPodFallbackSentOnceForTwoRejectedSboms(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	p, dt, _ := fallbackProcessor(kc, sc, spdxSbom, spdxSbom2)

	p.scanPod(podInfo(pod))

	assert.Equal(t, 1, sc.calls)
	assert.Equal(t, []string{"{spdx}", "{spdx2}", "{syft}"}, sbomsOf(dt.received))
	assert.Equal(t, "img", updated["pod-a"].Annotations[annotationC1])
}

func TestScanPodNoFallbackWhenAWholeImageSbomWasAccepted(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	p, dt, _ := fallbackProcessor(kc, sc, cdxSbom, spdxSbom)

	p.scanPod(podInfo(pod))

	assert.Equal(t, 0, sc.calls)
	assert.Equal(t, []string{"{cdx}", "{spdx}"}, sbomsOf(dt.received))
	assert.Equal(t, "img", updated["pod-a"].Annotations[annotationC1])
}

func TestScanPodScopedRejectDoesNotFallBack(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	scoped := &internaloci.AttestationSbom{Scope: "application", MediaType: internaloci.SPDXJSONMediaType, Sbom: "{app}"}
	p, dt, _ := fallbackProcessor(kc, sc, cdxSbom, scoped)

	p.scanPod(podInfo(pod))

	assert.Equal(t, 0, sc.calls)
	assert.Equal(t, []string{"{cdx}", "{app}"}, sbomsOf(dt.received))
	assert.Equal(t, "img", updated["pod-a"].Annotations[annotationC1])
}

// A retry after a failed upload reuses the cached fallback instead of scanning again.
func TestScanPodFallbackReusedAfterUploadFailure(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, _ := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	p, dt, _ := fallbackProcessor(kc, sc, spdxSbom)
	dt.failImage = "img"

	p.scanPod(podInfo(pod))
	p.scanPod(podInfo(pod))

	assert.Equal(t, 1, sc.calls)
	assert.Equal(t, []string{"{spdx}", "{syft}", "{spdx}", "{syft}"}, sbomsOf(dt.received))
	require.NotNil(t, p.imageMap["img"].fallback)
	assert.Equal(t, "{syft}", p.imageMap["img"].fallback.Sbom)
	assert.NotContains(t, p.imageMap["img"].namespaces, "prod")
}

func TestScanPodSyftResultReusedAfterUploadFailure(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, _ := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	p, _, cm := fallbackProcessor(kc, sc)
	p.imageMap = map[string]*cachedImage{}
	cm.failImage = "img"

	p.scanPod(podInfo(pod))
	p.scanPod(podInfo(pod))

	assert.Equal(t, 1, sc.calls)
	assert.Equal(t, []string{"{syft}", "{syft}"}, sbomsOf(cm.received))
}

func TestScanPodPendingScanReusedInOtherNamespace(t *testing.T) {
	podA := podWith("pod-a", "prod", "img")
	podB := podWith("pod-b", "staging", "img")
	kc, updated := fakeKubeClient(t, podA, podB)
	sc := &fakeScanner{sbom: "{syft}"}
	p, _, cm := fallbackProcessor(kc, sc)
	p.imageMap = map[string]*cachedImage{}
	cm.failImage = "img"

	p.scanPod(podInfo(podA))
	cm.failImage = ""
	p.scanPod(podInfo(podB))

	assert.Equal(t, 1, sc.calls)
	assert.Contains(t, p.imageMap["img"].namespaces, "staging")
	assert.NotContains(t, p.imageMap["img"].namespaces, "prod")
	assert.Equal(t, "img", updated["pod-b"].Annotations[annotationC1])
	_, annotated := updated["pod-a"].Annotations[annotationC1]
	assert.False(t, annotated)
}

func TestImageRemovedFreesPendingEntry(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, _ := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	p, _, cm := fallbackProcessor(kc, sc)
	p.imageMap = map[string]*cachedImage{}
	cm.failImage = "img"

	p.scanPod(podInfo(pod))
	require.Contains(t, p.imageMap, "img")
	p.imageRemoved("img", "prod")

	assert.NotContains(t, p.imageMap, "img")
}

// Scope rules are matched as for a regular scan: the rejected whole-image SBOM
// must not match, but the image's scoped SBOMs do.
func TestScanPodFallbackResolvesCatalogersFromScopedSboms(t *testing.T) {
	appSbom := &internaloci.AttestationSbom{Scope: "application", MediaType: internaloci.CycloneDXJSONMediaType, Sbom: "{app}"}

	t.Run("whole-image SBOM does not match a scope rule", func(t *testing.T) {
		pod := podWith("pod-a", "prod", "img")
		kc, _ := fakeKubeClient(t, pod)
		sc := &fakeScanner{sbom: "{syft}"}
		p, _, _ := fallbackProcessor(kc, sc, spdxSbom)
		internal.OperatorConfig.SyftCatalogers = []string{"debian"}
		internal.OperatorConfig.SyftCatalogersScopeRules = []string{"all:golang"}

		p.scanPod(podInfo(pod))

		assert.Equal(t, []string{"debian"}, sc.catalogers)
	})

	t.Run("scoped SBOM matches a scope rule", func(t *testing.T) {
		pod := podWith("pod-a", "prod", "img")
		kc, _ := fakeKubeClient(t, pod)
		sc := &fakeScanner{sbom: "{syft}"}
		p, _, _ := fallbackProcessor(kc, sc, spdxSbom, appSbom)
		internal.OperatorConfig.SyftCatalogers = []string{"debian"}
		internal.OperatorConfig.SyftCatalogersScopeRules = []string{"all:golang", "application:os"}

		p.scanPod(podInfo(pod))

		assert.Equal(t, []string{"os"}, sc.catalogers)
	})
}

func TestScanPodFallbackUsesScannerMediaType(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, _ := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}", mediaType: internaloci.CycloneDXXMLMediaType}
	p, dt, _ := fallbackProcessor(kc, sc, spdxSbom)

	p.scanPod(podInfo(pod))

	require.Len(t, dt.received, 2)
	assert.Equal(t, types.MediaType(internaloci.CycloneDXXMLMediaType), dt.received[1].MediaType)
}

func TestScanPodSyftSbomUsesScannerMediaType(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, _ := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}", mediaType: internaloci.CycloneDXXMLMediaType}
	p, dt, _ := fallbackProcessor(kc, sc)
	p.imageMap = map[string]*cachedImage{}

	p.scanPod(podInfo(pod))

	require.Len(t, dt.received, 1)
	assert.Equal(t, types.MediaType(internaloci.CycloneDXXMLMediaType), dt.received[0].MediaType)
}

func TestValidateDtrackFormat(t *testing.T) {
	valid := []struct{ format, formatVersion string }{
		{"cyclonedx", ""}, {"cyclone", ""}, {"cyclonedxxml", ""}, {"cyclonedxjson", ""}, {"json", "1.5"},
	}
	for _, tt := range valid {
		assert.NoError(t, validateDtrackFormat(tt.format, tt.formatVersion), "%s/%s", tt.format, tt.formatVersion)
	}
	for _, format := range []string{"json", "spdxjson", "text", "", "1.6", " cyclonedx"} {
		err := validateDtrackFormat(format, "")
		require.Error(t, err, format)
		assert.Contains(t, err.Error(), "dependency-track only accepts CycloneDX")
	}
}

func TestScanPodFallbackSharedByTwoRejectingTargets(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	p, dt1, cm := fallbackProcessor(kc, sc, spdxSbom)
	dt2 := &mockTarget{rejectMediaType: internaloci.SPDXJSONMediaType}
	p.Targets = []target.Target{dt1, dt2, cm}

	p.scanPod(podInfo(pod))

	assert.Equal(t, 1, sc.calls)
	assert.Equal(t, []string{"{spdx}", "{syft}"}, sbomsOf(dt1.received))
	assert.Equal(t, []string{"{spdx}", "{syft}"}, sbomsOf(dt2.received))
	assert.Equal(t, []string{"{spdx}"}, sbomsOf(cm.received))
	assert.Equal(t, "img", updated["pod-a"].Annotations[annotationC1])
}

// fallbackLogs returns the log entries a scanPod run wrote, at all levels.
func fallbackLogs(t *testing.T, run func()) []*logrus.Entry {
	t.Helper()
	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)
	run()
	return hook.AllEntries()
}

func TestScanPodFallbackLogsRejectionOnce(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, _ := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	p, _, _ := fallbackProcessor(kc, sc, spdxSbom)

	entries := fallbackLogs(t, func() { p.scanPod(podInfo(pod)) })

	var mentions []*logrus.Entry
	for _, e := range entries {
		if err, ok := e.Data[logrus.ErrorKey].(error); ok && errors.Is(err, target.ErrUnsupportedSbom) {
			mentions = append(mentions, e)
		}
	}
	require.Len(t, mentions, 1, "the rejection is logged exactly once")
	assert.Equal(t, logrus.InfoLevel, mentions[0].Level)
	assert.Contains(t, mentions[0].Message, "Falling back to a Syft SBOM of image img for target")
}

func TestScanPodFallbackScanFailureLogsSkippedTargets(t *testing.T) {
	pod := podWith("pod-a", "prod", "img")
	kc, _ := fakeKubeClient(t, pod)
	sc := &fakeScanner{err: errors.New("syft failed")}
	p, dt1, cm := fallbackProcessor(kc, sc, spdxSbom)
	dt2 := &mockTarget{rejectMediaType: internaloci.SPDXJSONMediaType}
	p.Targets = []target.Target{dt1, dt2, cm}

	entries := fallbackLogs(t, func() { p.scanPod(podInfo(pod)) })

	var failures []*logrus.Entry
	for _, e := range entries {
		if strings.Contains(e.Message, "Fallback scan of image img failed") {
			failures = append(failures, e)
		}
	}
	require.Len(t, failures, 1)
	assert.Equal(t, logrus.WarnLevel, failures[0].Level)
	assert.Contains(t, failures[0].Message, "skipped targets: [*processor.mockTarget *processor.mockTarget]")
	assert.Equal(t, 1, sc.calls)
}

func TestScanPodInternal_ForceRescanHealsAnnotatedPodDrift(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })
	internal.OperatorConfig = &internal.Config{}

	const imageID = "registry.example.io/app/cc-shell@sha256:1dc026e889"

	pod := podWith("cc-shell-abc", "app", imageID)
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{err: errors.New("syft must not be called when cache is populated")}
	mt := &mockTarget{}
	p := &Processor{
		K8s:      kc,
		sy:       sc,
		Targets:  []target.Target{mt},
		imageMap: make(map[string]*cachedImage),
	}

	// Annotate the pod through the real KubeClient so HasAnnotation matches the configured key format
	initialInfo := podInfo(pod)
	kc.UpdatePodAnnotation(initialInfo, []string{initialInfo.Containers[0].Name})
	updatedPod := updated[pod.Name]
	require.NotEmpty(t, updatedPod.Annotations)

	annotatedInfo := podInfo(pod)
	annotatedInfo.Annotations = updatedPod.Annotations
	require.True(t, kc.HasAnnotation(annotatedInfo.Annotations, annotatedInfo.Containers[0]))

	p.imageScanned("app", imageID, []*internaloci.AttestationSbom{cdxSbom})

	// Normal scan skips annotated/cached pod
	p.scanPodInternal(annotatedInfo, false)
	assert.Empty(t, mt.received, "expected regular scan to skip annotated & cached pod")
	assert.Equal(t, 0, sc.calls)

	// Forced drift rescan dispatches cached SBOM without re-running Syft
	p.scanPodInternal(annotatedInfo, true)
	assert.Equal(t, []string{"{cdx}"}, sbomsOf(mt.received), "expected forceRescan to re-process pod and heal target drift")
	assert.Equal(t, 0, sc.calls)
}

func TestScanPodInternal_ForceRescanReusesCachedFallback(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })

	pod := podWith("pod-a", "app", "img")
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	p, dt, cm := fallbackProcessor(kc, sc, spdxSbom)

	// Initial scan generates and caches the Syft fallback for dt and annotates the pod
	p.scanPod(podInfo(pod))
	require.Equal(t, 1, sc.calls)
	require.Equal(t, "img", updated["pod-a"].Annotations[annotationC1])

	annotatedInfo := podInfo(pod)
	annotatedInfo.Annotations = updated["pod-a"].Annotations
	dt.received = nil
	cm.received = nil

	// Forced rescan must re-dispatch both cached attestations and cached fallback without invoking Syft again
	p.scanPodInternal(annotatedInfo, true)
	assert.Equal(t, 1, sc.calls, "expected forceRescan to reuse cached fallback without running Syft again")
	assert.Equal(t, []string{"{spdx}", "{syft}"}, sbomsOf(dt.received))
	assert.Equal(t, []string{"{spdx}"}, sbomsOf(cm.received))
}

type reconcileMockTarget struct {
	mockTarget
	namespaceAware bool
	loadImages     []*target.TargetImage
	loadErr        error
	loadCalls      int
	removed        []*target.TargetImage
}

func (m *reconcileMockTarget) LoadImages(ctx context.Context) ([]*target.TargetImage, error) {
	m.loadCalls++
	if m.loadErr != nil {
		return nil, m.loadErr
	}
	out := make([]*target.TargetImage, len(m.loadImages))
	copy(out, m.loadImages)
	return out, nil
}

func (m *reconcileMockTarget) ProcessSbom(ctx context.Context, tctx *target.TargetContext) error {
	if err := m.mockTarget.ProcessSbom(ctx, tctx); err != nil {
		return err
	}
	// Reflect newly synced image in subsequent LoadImages calls
	ns := ""
	if m.namespaceAware && tctx.Pod != nil {
		ns = tctx.Pod.PodNamespace
	}
	m.loadImages = append(m.loadImages, &target.TargetImage{
		RegistryImage: &liboci.RegistryImage{ImageID: tctx.Image.ImageID},
		Namespace:     ns,
	})
	return nil
}

func (m *reconcileMockTarget) Remove(ctx context.Context, images []*target.TargetImage) error {
	m.removed = append(m.removed, images...)
	return nil
}

func TestReconcilePods_HealsAnnotatedPodDriftAndRemovesOrphans(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}

	const runningImg = "registry.example.io/app/cc-shell@sha256:1dc026e889"
	const orphanImg = "registry.example.io/app/old-app@sha256:deadbeef00"

	pod := podWith("cc-shell-abc", "app", runningImg)
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{err: errors.New("syft must not run when cache has attestations")}

	// Target has only the orphan image; runningImg was externally deactivated/deleted -> drift
	tgt := &reconcileMockTarget{
		namespaceAware: true,
		loadImages: []*target.TargetImage{
			{RegistryImage: &liboci.RegistryImage{ImageID: orphanImg}, Namespace: "app"},
		},
	}

	p := &Processor{
		K8s:      kc,
		sy:       sc,
		Targets:  []target.Target{tgt},
		imageMap: make(map[string]*cachedImage),
	}

	// Mark pod as already annotated and cached (simulating prior successful scan)
	kc.UpdatePodAnnotation(podInfo(pod), []string{"c1"})
	annotated := podInfo(pod)
	annotated.Annotations = updated[pod.Name].Annotations
	require.True(t, kc.HasAnnotation(annotated.Annotations, annotated.Containers[0]))
	p.imageScanned("app", runningImg, []*internaloci.AttestationSbom{cdxSbom})

	p.reconcilePods([]libk8s.PodInfo{annotated})

	assert.Equal(t, []string{"{cdx}"}, sbomsOf(tgt.received), "expected drift on annotated pod to be healed")
	assert.Equal(t, 0, sc.calls, "expected cached attestation reuse without running Syft")
	require.Len(t, tgt.removed, 1)
	assert.Equal(t, orphanImg, tgt.removed[0].ImageID)
}

func TestReconcilePods_HealthyClusterLoadsImagesOnce(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}

	const runningImg = "registry.example.io/app/cc-shell@sha256:1dc026e889"

	pod := podWith("cc-shell-abc", "app", runningImg)
	kc, _ := fakeKubeClient(t, pod)
	sc := &fakeScanner{err: errors.New("syft must not run on healthy cluster")}

	tgt := &reconcileMockTarget{
		namespaceAware: true,
		loadImages: []*target.TargetImage{
			{RegistryImage: &liboci.RegistryImage{ImageID: runningImg}, Namespace: "app"},
		},
	}

	p := &Processor{
		K8s:      kc,
		sy:       sc,
		Targets:  []target.Target{tgt},
		imageMap: make(map[string]*cachedImage),
	}

	p.reconcilePods([]libk8s.PodInfo{podInfo(pod)})

	assert.Equal(t, 1, tgt.loadCalls, "healthy reconcile tick must call LoadImages only once per target")
	assert.Empty(t, tgt.received)
	assert.Empty(t, tgt.removed)
	assert.Equal(t, 0, sc.calls)
}

func TestCollectValidPodsAndReconcileLoop(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })
	internal.OperatorConfig = &internal.Config{
		NamespaceLabelSelector: "scan=true",
		DeleteOrphanImages:     true,
	}

	const runningImg = "registry.example.io/app/cc-shell@sha256:1dc026e889"
	allowedPod := podWith("cc-shell-1", "app", runningImg)
	disallowedPod := podWith("ignored-1", "kube-system", "registry.example.io/other@sha256:999")

	informer := cache.NewSharedIndexInformer(&cache.ListWatch{}, &corev1.Pod{}, 0, cache.Indexers{})
	require.NoError(t, informer.GetStore().Add(allowedPod))
	require.NoError(t, informer.GetStore().Add(disallowedPod))

	kc, _ := fakeKubeClient(t, allowedPod)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tgt := &reconcileMockTarget{
		namespaceAware: true,
		loadImages: []*target.TargetImage{
			{RegistryImage: &liboci.RegistryImage{ImageID: runningImg}, Namespace: "app"},
		},
	}

	p := &Processor{
		K8s:               kc,
		sy:                &fakeScanner{err: errors.New("syft must not run")},
		Targets:           []target.Target{tgt},
		imageMap:          make(map[string]*cachedImage),
		allowedNamespaces: map[string]bool{"app": true},
		ctx:               ctx,
	}

	// Verify collectValidPods filters out disallowed namespaces
	valid := p.collectValidPods(informer)
	require.Len(t, valid, 1)
	assert.Equal(t, "app", valid[0].PodNamespace)

	// Verify reconcileInformer runs cleanly against the informer store
	p.reconcileInformer(informer)
	assert.Equal(t, 1, tgt.loadCalls)

	// Verify reconcileLoop ticks and exits cleanly on context cancellation
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.reconcileLoop(informer, 10*time.Millisecond)
	}()

	require.Eventually(t, func() bool {
		p.scanMu.Lock()
		defer p.scanMu.Unlock()
		return tgt.loadCalls >= 2
	}, time.Second, 5*time.Millisecond)

	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reconcileLoop did not exit after context cancellation")
	}
}

type failingLoadTarget struct {
	mockTarget
}

func (f *failingLoadTarget) LoadImages(ctx context.Context) ([]*target.TargetImage, error) {
	return nil, errors.New("dtrack unavailable")
}

func TestReconcilePods_SkipsWhenAllTargetsFailLoadImages(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })
	internal.OperatorConfig = &internal.Config{}

	pod := podWith("cc-shell-1", "app", "img")
	kc, _ := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}

	p := &Processor{
		K8s:      kc,
		sy:       sc,
		Targets:  []target.Target{&failingLoadTarget{}},
		imageMap: make(map[string]*cachedImage),
	}

	p.reconcilePods([]libk8s.PodInfo{podInfo(pod)})
	assert.Equal(t, 0, sc.calls, "must not scan pods when LoadImages fails for all targets")
}

// mockNoInventoryTarget behaves like the OCI target: LoadImages never reports
// anything, so it cannot be used to detect drift.
type mockNoInventoryTarget struct {
	mockTarget
}

func (m *mockNoInventoryTarget) SupportsDriftDetection() bool { return false }

// annotatedCachedPod returns a pod that is already annotated and whose SBOM is cached.
func annotatedCachedPod(t *testing.T, p *Processor, kc *kubernetes.KubeClient, updated map[string]*corev1.Pod, pod *corev1.Pod) libk8s.PodInfo {
	t.Helper()
	kc.UpdatePodAnnotation(podInfo(pod), []string{"c1"})
	annotated := podInfo(pod)
	annotated.Annotations = updated[pod.Name].Annotations
	require.True(t, kc.HasAnnotation(annotated.Annotations, annotated.Containers[0]))
	p.imageScanned(pod.Namespace, pod.Status.ContainerStatuses[0].ImageID, []*internaloci.AttestationSbom{cdxSbom})
	return annotated
}

// A target without an inventory (e.g. OCI) must not make every annotated pod look
// like drift on each reconcile run.
func TestReconcilePods_TargetWithoutInventoryDoesNotTriggerRescan(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}

	const runningImg = "registry.example.io/app/cc-shell@sha256:1dc026e889"
	pod := podWith("cc-shell-abc", "app", runningImg)
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{err: errors.New("syft must not run")}

	healthy := &reconcileMockTarget{
		namespaceAware: true,
		loadImages:     []*target.TargetImage{{RegistryImage: &liboci.RegistryImage{ImageID: runningImg}, Namespace: "app"}},
	}
	ociLike := &mockNoInventoryTarget{}

	p := &Processor{K8s: kc, sy: sc, Targets: []target.Target{healthy, ociLike}, imageMap: make(map[string]*cachedImage)}
	annotated := annotatedCachedPod(t, p, kc, updated, pod)

	p.reconcilePods([]libk8s.PodInfo{annotated})

	assert.Empty(t, healthy.received, "healthy target must not be re-sent")
	assert.Empty(t, ociLike.received, "target without inventory must not be re-sent on every reconcile")
	assert.Equal(t, 0, sc.calls)
}

// Drift in one target must only heal that target and not re-upload to the others.
func TestReconcilePods_DriftOnlyHealsAffectedTarget(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}

	const runningImg = "registry.example.io/app/cc-shell@sha256:1dc026e889"
	pod := podWith("cc-shell-abc", "app", runningImg)
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{err: errors.New("syft must not run")}

	drifted := &reconcileMockTarget{namespaceAware: true} // project was deleted externally
	healthy := &reconcileMockTarget{
		namespaceAware: true,
		loadImages:     []*target.TargetImage{{RegistryImage: &liboci.RegistryImage{ImageID: runningImg}, Namespace: "app"}},
	}
	ociLike := &mockNoInventoryTarget{}

	p := &Processor{K8s: kc, sy: sc, Targets: []target.Target{drifted, healthy, ociLike}, imageMap: make(map[string]*cachedImage)}
	annotated := annotatedCachedPod(t, p, kc, updated, pod)

	p.reconcilePods([]libk8s.PodInfo{annotated})

	assert.Equal(t, []string{"{cdx}"}, sbomsOf(drifted.received), "drifted target must be healed")
	assert.Empty(t, healthy.received, "healthy target must not be re-sent")
	assert.Empty(t, ociLike.received, "target without inventory must not be re-sent")
	assert.Equal(t, 0, sc.calls)
}

func TestReconcilePods_UnannotatedPodUploadsToTargetWithoutInventoryOnce(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}

	const runningImg = "registry.example.io/app/cc-shell@sha256:1dc026e889"
	pod := podWith("cc-shell-abc", "app", runningImg)
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}

	dt := &reconcileMockTarget{namespaceAware: true}
	ociLike := &mockNoInventoryTarget{}

	p := &Processor{
		K8s:      kc,
		sy:       sc,
		Targets:  []target.Target{dt, ociLike},
		imageMap: make(map[string]*cachedImage),
	}

	// Initial sync with unannotated pod must deliver to BOTH dtrack and oci
	p.reconcilePods([]libk8s.PodInfo{podInfo(pod)})
	assert.Equal(t, []string{"{syft}"}, sbomsOf(dt.received))
	assert.Equal(t, []string{"{syft}"}, sbomsOf(ociLike.received))
	require.Equal(t, runningImg, updated[pod.Name].Annotations[annotationC1])

	// Subsequent reconcile tick with the now-annotated pod must not re-send to oci
	annotated := podInfo(pod)
	annotated.Annotations = updated[pod.Name].Annotations
	dt.received = nil
	ociLike.received = nil

	p.reconcilePods([]libk8s.PodInfo{annotated})
	assert.Empty(t, dt.received)
	assert.Empty(t, ociLike.received)
	assert.Equal(t, 1, sc.calls)
}

func TestReconcilePods_WriteOnlyTargetOnly_SkipsAfterCachedWithIgnoreAnnotations(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })
	internal.OperatorConfig = &internal.Config{
		IgnoreAnnotations:  true,
		DeleteOrphanImages: true,
	}

	const runningImg = "registry.example.io/app/cc-shell@sha256:1dc026e889"
	pod := podWith("cc-shell-abc", "app", runningImg)
	kc, _ := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}
	ociLike := &mockNoInventoryTarget{}

	p := &Processor{
		K8s:      kc,
		sy:       sc,
		Targets:  []target.Target{ociLike},
		imageMap: make(map[string]*cachedImage),
	}

	// First sync uploads the running pod once
	p.reconcilePods([]libk8s.PodInfo{podInfo(pod)})
	assert.Equal(t, []string{"{syft}"}, sbomsOf(ociLike.received))
	assert.Equal(t, 1, sc.calls)

	// Next reconcile tick skips because the image is cached for the namespace
	ociLike.received = nil
	p.reconcilePods([]libk8s.PodInfo{podInfo(pod)})
	assert.Empty(t, ociLike.received)
	assert.Equal(t, 1, sc.calls)
}

func TestReconcilePods_PartialLoadFailureDoesNotAnnotateUnannotatedPod(t *testing.T) {
	origConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = origConfig })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}

	const runningImg = "registry.example.io/app/cc-shell@sha256:1dc026e889"
	pod := podWith("cc-shell-abc", "app", runningImg)
	kc, updated := fakeKubeClient(t, pod)
	sc := &fakeScanner{sbom: "{syft}"}

	dt := &reconcileMockTarget{namespaceAware: true, loadErr: errors.New("dtrack unavailable")}
	git := &reconcileMockTarget{namespaceAware: false}

	p := &Processor{
		K8s:      kc,
		sy:       sc,
		Targets:  []target.Target{dt, git},
		imageMap: make(map[string]*cachedImage),
	}

	// 1. Partial LoadImages failure: git receives the SBOM, but pod stays unannotated
	//    and namespace is not marked processed so dt can catch up after recovery.
	p.reconcilePods([]libk8s.PodInfo{podInfo(pod)})
	assert.Equal(t, []string{"{syft}"}, sbomsOf(git.received))
	assert.Empty(t, dt.received)
	assert.Equal(t, 1, sc.calls)
	assert.Empty(t, updated[pod.Name].Annotations, "must not annotate pod while another target failed LoadImages")
	alreadyInNs, cached := p.getCachedAttestations("app", runningImg)
	assert.False(t, alreadyInNs, "must not mark namespace processed on partial LoadImages failure")
	require.Len(t, cached, 1, "scan result must remain cached for the retry")

	// 2. Once dt recovers, the next reconcile delivers the cached SBOM to dt only,
	//    without re-running Syft or re-uploading to git, and annotates the pod.
	dt.loadErr = nil
	git.received = nil

	p.reconcilePods([]libk8s.PodInfo{podInfo(pod)})
	assert.Equal(t, []string{"{syft}"}, sbomsOf(dt.received), "recovered target must receive cached SBOM")
	assert.Empty(t, git.received, "already-healthy target must not be re-sent")
	assert.Equal(t, 1, sc.calls, "must reuse cached scan result without running Syft again")
	assert.Equal(t, runningImg, updated[pod.Name].Annotations[annotationC1], "pod should be annotated once all targets succeed")
}

func TestEnsureTargetFormat_ConvertsSpdxBeforePassingToTarget(t *testing.T) {
	p := &Processor{
		sy: syft.New("json", map[string]string{}, "0.0.0", nil, false),
	}
	dtrackTarget := dtrack.NewDependencyTrackTarget("http://localhost", "key", "", "", "", "", "cluster", "tag", "", "", "", true, false, "", false)

	spdxAtt := &internaloci.AttestationSbom{
		Scope:     internaloci.ScopeAll,
		MediaType: internaloci.GetMediaType(internaloci.SPDXJSONMediaType),
		Sbom: `{
			"spdxVersion": "SPDX-2.3",
			"dataLicense": "CC0-1.0",
			"SPDXID": "SPDXRef-DOCUMENT",
			"name": "test-image",
			"documentNamespace": "https://example.com/spdx/test",
			"creationInfo": {"created": "2026-11-01T10:00:00Z", "creators": ["Tool: buildx"]},
			"packages": [{"name": "busybox", "SPDXID": "SPDXRef-Pkg-busybox", "versionInfo": "1.36.1", "downloadLocation": "NOASSERTION"}]
		}`,
	}

	convertedAtt, err := p.ensureTargetFormat(dtrackTarget, spdxAtt)
	require.NoError(t, err)

	// The target receives CycloneDX JSON, while the original attestation remains untouched
	assert.Equal(t, internaloci.GetMediaType(internaloci.CycloneDXJSONMediaType), convertedAtt.MediaType)
	assert.Contains(t, convertedAtt.Sbom, `"bomFormat":"CycloneDX"`)
	assert.Equal(t, internaloci.GetMediaType(internaloci.SPDXJSONMediaType), spdxAtt.MediaType)

	// Already supported media type is returned as-is without re-encoding
	sameAtt, err := p.ensureTargetFormat(dtrackTarget, convertedAtt)
	require.NoError(t, err)
	assert.Same(t, convertedAtt, sameAtt)

	// Nil or empty attestation is returned as-is
	nilAtt, err := p.ensureTargetFormat(dtrackTarget, nil)
	require.NoError(t, err)
	assert.Nil(t, nilAtt)

	// Invalid SBOM payload returns an error
	invalidAtt := &internaloci.AttestationSbom{
		Scope:     internaloci.ScopeAll,
		MediaType: internaloci.GetMediaType(internaloci.SPDXJSONMediaType),
		Sbom:      "not-a-valid-sbom",
	}
	_, err = p.ensureTargetFormat(dtrackTarget, invalidAtt)
	assert.Error(t, err)
}

func TestWarnOrphanFlagConflict(t *testing.T) {
	hook := logtest.NewGlobal()
	defer hook.Reset()

	assert.False(t, warnOrphanFlagConflict(true, false))
	assert.False(t, warnOrphanFlagConflict(false, true))
	assert.False(t, warnOrphanFlagConflict(false, false))
	assert.Empty(t, hook.AllEntries())

	assert.True(t, warnOrphanFlagConflict(true, true))
	require.Len(t, hook.AllEntries(), 1)
	assert.Equal(t, logrus.WarnLevel, hook.LastEntry().Level)
	assert.Contains(t, hook.LastEntry().Message, "deactivated and NOT deleted")
}

func TestSelectImageSboms(t *testing.T) {
	container := &internaloci.AttestationSbom{Scope: internaloci.ScopeContainer, MediaType: internaloci.CycloneDXJSONMediaType, Sbom: "{container}"}
	app := &internaloci.AttestationSbom{Scope: "application", MediaType: internaloci.CycloneDXJSONMediaType, Sbom: "{app}"}

	t.Run("container replaces the scan but retains its scope", func(t *testing.T) {
		selected, coversImage := selectImageSboms([]*internaloci.AttestationSbom{nil, app, container})
		require.True(t, coversImage)
		require.Len(t, selected, 2)
		assert.Same(t, app, selected[0])
		assert.Same(t, container, selected[1])
		assert.Equal(t, internaloci.ScopeContainer, selected[1].Scope)
	})

	t.Run("both image scopes are kept even with identical contents", func(t *testing.T) {
		all := *container
		all.Scope = internaloci.ScopeAll
		selected, coversImage := selectImageSboms([]*internaloci.AttestationSbom{container, app, &all})
		assert.True(t, coversImage)
		assert.Equal(t, []*internaloci.AttestationSbom{container, app, &all}, selected)
	})

	t.Run("application alone still needs an image scan", func(t *testing.T) {
		selected, coversImage := selectImageSboms([]*internaloci.AttestationSbom{app})
		assert.False(t, coversImage)
		assert.Equal(t, []*internaloci.AttestationSbom{app}, selected)
	})
}

func TestScanPodProcessesAllAndContainerWithoutSyft(t *testing.T) {
	for _, mediaType := range []types.MediaType{internaloci.CycloneDXJSONMediaType, internaloci.SPDXJSONMediaType} {
		t.Run(string(mediaType), func(t *testing.T) {
			pod := podWith("pod-a", "prod", "img")
			kc, updated := fakeKubeClient(t, pod)
			sc := &fakeScanner{sbom: "{syft}"}
			all := &internaloci.AttestationSbom{Scope: internaloci.ScopeAll, MediaType: mediaType, Sbom: "{all}"}
			container := &internaloci.AttestationSbom{Scope: internaloci.ScopeContainer, MediaType: internaloci.CycloneDXJSONMediaType, Sbom: "{container}"}
			p, dt, cm := fallbackProcessor(kc, sc, all, container)

			p.scanPod(podInfo(pod))

			assert.Zero(t, sc.calls)
			assert.Equal(t, []*internaloci.AttestationSbom{all, container}, dt.received)
			assert.Equal(t, []*internaloci.AttestationSbom{all, container}, cm.received)
			assert.Equal(t, "img", updated["pod-a"].Annotations[annotationC1])
		})
	}
}

func TestScanPodContainerImageSbomTargetFallback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mediaType types.MediaType
		calls     int
		want      []string
	}{
		{"accepted", internaloci.CycloneDXJSONMediaType, 0, []string{"{container}"}},
		{"rejected", internaloci.SPDXJSONMediaType, 1, []string{"{container}", "{syft}"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := podWith("pod-a", "prod", "img")
			kc, updated := fakeKubeClient(t, pod)
			sc := &fakeScanner{sbom: "{syft}"}
			selected, coversImage := selectImageSboms([]*internaloci.AttestationSbom{{Scope: internaloci.ScopeContainer, MediaType: tc.mediaType, Sbom: "{container}"}})
			require.True(t, coversImage)
			p, dt, cm := fallbackProcessor(kc, sc, selected...)

			p.scanPod(podInfo(pod))

			assert.Equal(t, tc.calls, sc.calls)
			assert.Equal(t, tc.want, sbomsOf(dt.received))
			assert.Equal(t, []string{"{container}"}, sbomsOf(cm.received))
			assert.Equal(t, "img", updated["pod-a"].Annotations[annotationC1])
		})
	}
}
