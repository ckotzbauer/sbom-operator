package kubernetes

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

// apiServer is a fake Kubernetes API that only allows requests inside the allowed namespaces
// (like a Role/RoleBinding would) and records every requested path.
type apiServer struct {
	mu      sync.Mutex
	paths   []string
	allowed map[string]bool
	pods    map[string][]corev1.Pod

	// optional behavior for the CheckPodAccess tests
	noWatch       map[string]bool // namespaces where watching pods is forbidden
	noUpdate      map[string]bool // namespaces where the access review denies update
	reviewFails   bool            // the access review itself is forbidden
	readNamespace bool            // GET /api/v1/namespaces/<ns> is allowed (cluster-wide read access)
	existing      map[string]bool // namespaces that exist (only relevant if readNamespace)
}

func (a *apiServer) requested() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.paths...)
}

func newKubeClient(t *testing.T, api *apiServer) *KubeClient {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.mu.Lock()
		api.paths = append(api.paths, r.URL.Path)
		api.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		// expected: /api/v1/namespaces/<ns>/pods
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if r.URL.Path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews" && r.Method == http.MethodPost {
			if api.reviewFails {
				writeForbidden(w, r)
				return
			}
			var review authv1.SelfSubjectAccessReview
			_ = json.NewDecoder(r.Body).Decode(&review)
			review.Status.Allowed = !api.noUpdate[review.Spec.ResourceAttributes.Namespace]
			_ = json.NewEncoder(w).Encode(&review)
			return
		}
		if len(parts) == 4 && parts[2] == "namespaces" && r.Method == http.MethodGet && api.readNamespace {
			if !api.existing[parts[3]] {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(&meta.Status{
					TypeMeta: meta.TypeMeta{Kind: "Status", APIVersion: "v1"},
					Status:   meta.StatusFailure,
					Reason:   meta.StatusReasonNotFound,
					Code:     http.StatusNotFound,
					Message:  "namespace not found",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(&corev1.Namespace{TypeMeta: meta.TypeMeta{Kind: "Namespace", APIVersion: "v1"}, ObjectMeta: meta.ObjectMeta{Name: parts[3]}})
			return
		}
		if len(parts) == 5 && parts[4] == "pods" && r.URL.Query().Get("watch") == "true" && api.noWatch[parts[3]] {
			writeForbidden(w, r)
			return
		}
		if len(parts) != 5 || parts[2] != "namespaces" || parts[4] != "pods" || !api.allowed[parts[3]] {
			writeForbidden(w, r)
			return
		}

		if r.URL.Query().Get("watch") == "true" {
			w.WriteHeader(http.StatusOK)
			enc := json.NewEncoder(w)
			if r.URL.Query().Get("sendInitialEvents") == "true" {
				// streaming list (WatchListClient): initial events followed by a bookmark
				for _, p := range api.pods[parts[3]] {
					p := p
					p.ResourceVersion = "1"
					_ = enc.Encode(&meta.WatchEvent{Type: string(watch.Added), Object: runtime.RawExtension{Object: &p}})
				}
				bookmark := &corev1.Pod{ObjectMeta: meta.ObjectMeta{
					ResourceVersion: "1",
					Annotations:     map[string]string{"k8s.io/initial-events-end": "true"},
				}}
				_ = enc.Encode(&meta.WatchEvent{Type: string(watch.Bookmark), Object: runtime.RawExtension{Object: bookmark}})
			}
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			// keep the watch open until the client goes away
			<-r.Context().Done()
			return
		}

		_ = json.NewEncoder(w).Encode(&corev1.PodList{
			TypeMeta: meta.TypeMeta{Kind: "PodList", APIVersion: "v1"},
			ListMeta: meta.ListMeta{ResourceVersion: "1"},
			Items:    api.pods[parts[3]],
		})
	}))
	t.Cleanup(ts.Close)

	clientset, err := k8s.NewForConfig(&rest.Config{
		Host:          ts.URL,
		ContentConfig: rest.ContentConfig{ContentType: "application/json"},
	})
	require.NoError(t, err)

	return &KubeClient{Client: &libk8s.KubeClient{Client: clientset}}
}

func writeForbidden(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(&meta.Status{
		TypeMeta: meta.TypeMeta{Kind: "Status", APIVersion: "v1"},
		Status:   meta.StatusFailure,
		Reason:   meta.StatusReasonForbidden,
		Code:     http.StatusForbidden,
		Message:  "forbidden: " + r.URL.Path,
	})
}

// pod returns a pod with a field (spec.nodeName) that transformPod strips from the cache.
func pod(ns, name string) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: meta.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.PodSpec{NodeName: "node-1"},
	}
}

func TestNormalizeNamespaces(t *testing.T) {
	assert.Empty(t, NormalizeNamespaces(nil))
	assert.Equal(t, []string{"a", "b", "c"}, NormalizeNamespaces([]string{" a", "b ", "", "a", "c", "  "}))
	assert.Empty(t, NormalizeNamespaces([]string{"", " ", ","}))
	assert.Equal(t, []string{"team-a", "team-b", "team-c"}, NormalizeNamespaces([]string{"team-a,team-b", " team-b , team-c,"}))
}

func TestResolveNamespacesStaticMakesNoApiCall(t *testing.T) {
	api := &apiServer{}
	client := newKubeClient(t, api)

	namespaces, err := client.ResolveNamespaces([]string{"team-a", "team-b", "team-a"}, "")
	require.NoError(t, err)

	require.Len(t, namespaces, 2)
	assert.Equal(t, "team-a", namespaces[0].Name)
	assert.Equal(t, "team-b", namespaces[1].Name)
	assert.Empty(t, api.requested(), "a static list must not need permissions on namespaces")
}

func TestCheckPodAccess(t *testing.T) {
	api := &apiServer{allowed: map[string]bool{"team-a": true}}
	client := newKubeClient(t, api)

	require.NoError(t, client.CheckPodAccess([]string{"team-a"}, true))

	err := client.CheckPodAccess([]string{"team-a", "kube-system"}, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `namespace "kube-system"`)
}

// Without the watch permission the informer would never sync, so the check fails; cron mode needs no watch.
func TestCheckPodAccessWatch(t *testing.T) {
	api := &apiServer{allowed: map[string]bool{"team-a": true}, noWatch: map[string]bool{"team-a": true}}
	client := newKubeClient(t, api)

	err := client.CheckPodAccess([]string{"team-a"}, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be watched")
	assert.Contains(t, err.Error(), `namespace "team-a"`)

	require.NoError(t, client.CheckPodAccess([]string{"team-a"}, false))
	for _, path := range api.requested() {
		assert.NotContains(t, path, "watch")
	}
}

// A missing update permission is found at startup, not when the first annotation fails.
func TestCheckPodAccessUpdate(t *testing.T) {
	api := &apiServer{allowed: map[string]bool{"team-a": true, "team-b": true}, noUpdate: map[string]bool{"team-b": true}}
	client := newKubeClient(t, api)

	require.NoError(t, client.CheckPodAccess([]string{"team-a"}, true))

	err := client.CheckPodAccess([]string{"team-a", "team-b"}, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be updated")
	assert.Contains(t, err.Error(), `namespace "team-b"`)
}

// If the access review itself is not allowed the check is skipped instead of failing the start.
func TestCheckPodAccessUpdateReviewForbiddenIsSkipped(t *testing.T) {
	api := &apiServer{allowed: map[string]bool{"team-a": true}, reviewFails: true}
	client := newKubeClient(t, api)

	require.NoError(t, client.CheckPodAccess([]string{"team-a"}, true))
}

// Listing pods in a namespace that does not exist succeeds with an empty result. With read access to
// namespaces the typo is reported; without it (namespace-only permissions) the check is skipped.
func TestCheckPodAccessMissingNamespace(t *testing.T) {
	api := &apiServer{allowed: map[string]bool{"team-a": true, "typo": true}, readNamespace: true, existing: map[string]bool{"team-a": true}}
	client := newKubeClient(t, api)

	require.NoError(t, client.CheckPodAccess([]string{"team-a"}, true))

	err := client.CheckPodAccess([]string{"team-a", "typo"}, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `namespace "typo" does not exist`)

	api = &apiServer{allowed: map[string]bool{"team-a": true}}
	require.NoError(t, newKubeClient(t, api).CheckPodAccess([]string{"team-a"}, true))
}

func TestHasNamespaces(t *testing.T) {
	assert.False(t, HasNamespaces(nil))
	assert.False(t, HasNamespaces([]string{"", " ", ","}))
	assert.True(t, HasNamespaces([]string{"", "team-a"}))
	assert.True(t, HasNamespaces([]string{" , team-a"}))
	for _, in := range [][]string{nil, {"", " ", ","}, {"a"}, {" , a"}, {"a,b"}, {" , "}, {", ,"}, {"a", ""}} {
		assert.Equal(t, len(NormalizeNamespaces(in)) > 0, HasNamespaces(in), in)
	}
}

func TestStartPodInformersWatchesOnlyConfiguredNamespaces(t *testing.T) {
	api := &apiServer{
		allowed: map[string]bool{"team-a": true, "team-b": true},
		pods: map[string][]corev1.Pod{
			"team-a": {pod("team-a", "a-1"), pod("team-a", "a-2")},
			"team-b": {pod("team-b", "b-1")},
		},
	}
	client := newKubeClient(t, api)

	informers, err := client.StartPodInformers([]string{"team-a", "team-b"}, "app=x", cache.ResourceEventHandlerFuncs{})
	require.NoError(t, err)

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		informers.Run(stop)
	}()

	require.Eventually(t, informers.HasSynced, 5*time.Second, 10*time.Millisecond)

	items := informers.GetStore().List()
	assert.Len(t, items, 3)
	for _, item := range items {
		p, ok := item.(*corev1.Pod)
		require.True(t, ok)
		assert.Empty(t, p.Spec.NodeName, "the transform must be applied")
		assert.NotEmpty(t, p.Name)
	}

	for _, path := range api.requested() {
		assert.NotEqual(t, "/api/v1/pods", path, "no cluster-wide pod request is allowed")
	}

	_, exists, err := informers.GetStore().GetByKey("team-b/b-1")
	require.NoError(t, err)
	assert.True(t, exists)

	close(stop)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("informers did not stop")
	}
}

func TestStartPodInformersWithoutNamespacesIsClusterWide(t *testing.T) {
	api := &apiServer{}
	client := newKubeClient(t, api)

	informers, err := client.StartPodInformers(nil, "", cache.ResourceEventHandlerFuncs{})
	require.NoError(t, err)
	require.Len(t, informers.informers, 1)

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		informers.Run(stop)
	}()
	// registered after the server's own cleanup, so it runs before the server is closed
	t.Cleanup(func() {
		close(stop)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("informers did not stop")
		}
	})

	// the mock API does not allow cluster-wide requests, so the informer asks for /api/v1/pods
	require.Eventually(t, func() bool {
		for _, p := range api.requested() {
			if p == "/api/v1/pods" {
				return true
			}
		}
		return false
	}, 5*time.Second, 10*time.Millisecond)
}

func TestMultiStore(t *testing.T) {
	s1 := cache.NewStore(cache.MetaNamespaceKeyFunc)
	s2 := cache.NewStore(cache.MetaNamespaceKeyFunc)
	p1, p2 := pod("a", "p1"), pod("b", "p2")
	require.NoError(t, s1.Add(&p1))
	require.NoError(t, s2.Add(&p2))

	m := &multiStore{stores: []cache.Store{s1, s2}}
	assert.Len(t, m.List(), 2)
	assert.ElementsMatch(t, []string{"a/p1", "b/p2"}, m.ListKeys())

	item, exists, err := m.GetByKey("b/p2")
	require.NoError(t, err)
	assert.True(t, exists)
	assert.Equal(t, "p2", item.(*corev1.Pod).Name)

	_, exists, err = m.GetByKey("c/none")
	require.NoError(t, err)
	assert.False(t, exists)

	assert.Error(t, m.Add(&p1))
	assert.Error(t, m.Delete(&p1))
}
