package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/kubernetes"
	"github.com/ckotzbauer/sbom-operator/internal/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// forbiddenCluster answers every request with 403 and counts the pod list requests. The access check
// lists with limit=1, the pod loader of a run without a limit.
type forbiddenCluster struct {
	mu            sync.Mutex
	preflightList int
	runList       int
}

func (f *forbiddenCluster) client(t *testing.T) *kubernetes.KubeClient {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pods") {
			if r.URL.Query().Get("limit") == "1" {
				f.preflightList++
			} else {
				f.runList++
			}
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(&meta.Status{
			TypeMeta: meta.TypeMeta{Kind: "Status", APIVersion: "v1"},
			Status:   meta.StatusFailure,
			Reason:   meta.StatusReasonForbidden,
			Code:     http.StatusForbidden,
			Message:  "forbidden",
		})
	}))
	t.Cleanup(ts.Close)

	clientset, err := k8s.NewForConfig(&rest.Config{Host: ts.URL, ContentConfig: rest.ContentConfig{ContentType: "application/json"}})
	require.NoError(t, err)

	return &kubernetes.KubeClient{Client: &libk8s.KubeClient{Client: clientset}}
}

func withConfig(t *testing.T, cfg *internal.Config) {
	t.Helper()
	orig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = orig })
	internal.OperatorConfig = cfg
}

func TestCheckNamespaceAccessWithoutStaticNamespacesMakesNoRequest(t *testing.T) {
	withConfig(t, &internal.Config{})
	api := &forbiddenCluster{}

	require.NoError(t, checkNamespaceAccess(api.client(t)))
	assert.Zero(t, api.preflightList+api.runList)
}

func TestCheckNamespaceAccessForbidden(t *testing.T) {
	withConfig(t, &internal.Config{Namespaces: []string{"team-a"}})

	err := checkNamespaceAccess((&forbiddenCluster{}).client(t))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `namespace "team-a"`)
}

// A run with a namespace that cannot be listed must not load the pods (a failed listing looks like
// pods that are gone and would make the orphan cleanup purge the targets).
func TestRunBackgroundServiceSkipsRunWithoutAccess(t *testing.T) {
	withConfig(t, &internal.Config{Namespaces: []string{"team-a"}, Cron: "@every 1h"})
	api := &forbiddenCluster{}
	cs := &CronService{cron: "@every 1h", processor: &processor.Processor{K8s: api.client(t)}}

	cs.runBackgroundService()

	assert.Equal(t, 1, api.preflightList)
	assert.Zero(t, api.runList, "the run itself must be skipped, the pods must not be loaded")
	assert.False(t, cs.running)
}
