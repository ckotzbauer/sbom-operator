package kubernetes

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ckotzbauer/libk8soci/pkg/util"
	"github.com/sirupsen/logrus"
	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
)

// NormalizeNamespaces splits the entries at commas, trims the names, drops empty entries and
// duplicates and keeps the order. Kubernetes namespace names never contain commas, so a
// comma-separated value (e.g. from an environment variable) is safe to split.
func NormalizeNamespaces(namespaces []string) []string {
	seen := make(map[string]struct{}, len(namespaces))
	out := make([]string, 0, len(namespaces))
	for _, entry := range namespaces {
		for _, ns := range strings.Split(entry, ",") {
			ns = strings.TrimSpace(ns)
			if ns == "" {
				continue
			}
			if _, ok := seen[ns]; ok {
				continue
			}
			seen[ns] = struct{}{}
			out = append(out, ns)
		}
	}
	return out
}

// ResolveNamespaces returns the namespaces to scan. With a static list no Kubernetes call is made,
// so no cluster-wide permission on namespaces is needed. Otherwise the namespaces are listed
// with the label selector.
func (client *KubeClient) ResolveNamespaces(static []string, labelSelector string) ([]corev1.Namespace, error) {
	static = NormalizeNamespaces(static)
	if len(static) == 0 {
		return client.Client.ListNamespaces(labelSelector)
	}

	namespaces := make([]corev1.Namespace, 0, len(static))
	for _, name := range static {
		namespaces = append(namespaces, corev1.Namespace{ObjectMeta: meta.ObjectMeta{Name: name}})
	}

	return namespaces, nil
}

// HasNamespaces reports whether NormalizeNamespaces would return at least one namespace. It does
// not allocate, so it can be used on hot paths.
func HasNamespaces(namespaces []string) bool {
	for _, entry := range namespaces {
		if strings.IndexFunc(entry, func(r rune) bool { return r != ',' && !unicode.IsSpace(r) }) >= 0 {
			return true
		}
	}

	return false
}

// CheckPodAccess verifies that the operator can work with pods in each namespace. It lets the
// operator fail with a clear message instead of an informer that retries forbidden requests
// forever, or a run that silently sees no pods and then cleans up the target.
//
//   - list is always checked.
//   - watch is checked if watch is true (informer mode). Without it the informer never syncs.
//   - update is checked with a SelfSubjectAccessReview (the processed-annotation is written with it).
//     If the review itself is not allowed, the check is skipped with a warning.
//   - If the namespaces API is readable (cluster-wide permissions) a namespace that does not exist is
//     reported, because listing pods in it succeeds with an empty result. If it is not readable
//     (namespace-only permissions) this check is skipped.
func (client *KubeClient) CheckPodAccess(namespaces []string, watch bool) error {
	ctx := context.Background()
	for _, ns := range NormalizeNamespaces(namespaces) {
		_, err := client.Client.Client.CoreV1().Pods(ns).List(ctx, meta.ListOptions{Limit: 1})
		if err != nil {
			return fmt.Errorf("pods cannot be listed in namespace %q: %w", ns, err)
		}

		if watch {
			if err := client.checkPodWatch(ctx, ns); err != nil {
				return fmt.Errorf("pods cannot be watched in namespace %q: %w", ns, err)
			}
		}

		if err := client.checkPodUpdate(ctx, ns); err != nil {
			return err
		}

		if _, err := client.Client.Client.CoreV1().Namespaces().Get(ctx, ns, meta.GetOptions{}); apierrors.IsNotFound(err) {
			return fmt.Errorf("namespace %q does not exist", ns)
		}
	}

	return nil
}

func (client *KubeClient) checkPodWatch(ctx context.Context, namespace string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	timeout := int64(1)
	w, err := client.Client.Client.CoreV1().Pods(namespace).Watch(ctx, meta.ListOptions{TimeoutSeconds: &timeout})
	if err != nil {
		return err
	}

	w.Stop()

	return nil
}

func (client *KubeClient) checkPodUpdate(ctx context.Context, namespace string) error {
	review := &authv1.SelfSubjectAccessReview{
		Spec: authv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &authv1.ResourceAttributes{Namespace: namespace, Verb: "update", Resource: "pods"},
		},
	}

	res, err := client.Client.Client.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, review, meta.CreateOptions{})
	if err != nil {
		logrus.WithError(err).Warnf("Could not verify the permission to update pods in namespace %q, skipping this check.", namespace)
		return nil
	}

	if !res.Status.Allowed {
		return fmt.Errorf("pods cannot be updated in namespace %q (needed for the processed-annotation)", namespace)
	}

	return nil
}

// StartPodInformers creates the pod informer(s). Without namespaces, a single cluster-wide informer
// is used. With namespaces, one informer per namespace is used, which only needs permissions
// on these namespaces.
func (client *KubeClient) StartPodInformers(namespaces []string, podLabelSelector string, handler cache.ResourceEventHandlerFuncs) (*PodInformers, error) {
	scopes := NormalizeNamespaces(namespaces)
	if len(scopes) == 0 {
		// an empty namespace lists and watches pods cluster-wide
		scopes = []string{meta.NamespaceAll}
	}

	informers := make([]cache.SharedIndexInformer, 0, len(scopes))
	for _, ns := range scopes {
		informer := client.createPodInformer(ns, podLabelSelector)
		if _, err := informer.AddEventHandler(handler); err != nil {
			return nil, err
		}

		if err := informer.SetTransform(transformPod); err != nil {
			return nil, err
		}

		informers = append(informers, informer)
	}

	return newPodInformers(informers), nil
}

// createPodInformer creates a pod informer for one namespace, or for all namespaces if the
// namespace is meta.NamespaceAll.
func (client *KubeClient) createPodInformer(namespace, labelSelector string) cache.SharedIndexInformer {
	ctx := context.Background()
	apply := func(options meta.ListOptions) meta.ListOptions {
		if len(labelSelector) > 0 {
			options.LabelSelector = util.Unescape(labelSelector)
			logrus.Tracef("Applied labelSelector %v", options.LabelSelector)
		}
		return options
	}

	return cache.NewSharedIndexInformer(
		&cache.ListWatch{
			ListFunc: func(options meta.ListOptions) (runtime.Object, error) {
				return client.Client.Client.CoreV1().Pods(namespace).List(ctx, apply(options))
			},
			WatchFunc: func(options meta.ListOptions) (watch.Interface, error) {
				return client.Client.Client.CoreV1().Pods(namespace).Watch(ctx, apply(options))
			},
		},
		&corev1.Pod{},
		0,
		cache.Indexers{})
}

// PodInformers bundles the pod informers of one or more namespaces.
type PodInformers struct {
	informers []cache.SharedIndexInformer
	store     cache.Store
}

func newPodInformers(informers []cache.SharedIndexInformer) *PodInformers {
	p := &PodInformers{informers: informers}
	if len(informers) == 1 {
		p.store = informers[0].GetStore()
		return p
	}

	stores := make([]cache.Store, 0, len(informers))
	for _, informer := range informers {
		stores = append(stores, informer.GetStore())
	}
	p.store = &multiStore{stores: stores}

	return p
}

// Run starts all informers and blocks until stop is closed and all informers have stopped.
func (p *PodInformers) Run(stop <-chan struct{}) {
	var wg sync.WaitGroup
	for _, informer := range p.informers {
		wg.Add(1)
		go func(i cache.SharedIndexInformer) {
			defer wg.Done()
			i.Run(stop)
		}(informer)
	}

	wg.Wait()
}

// HasSynced reports whether all informers have synced their initial list.
func (p *PodInformers) HasSynced() bool {
	for _, informer := range p.informers {
		if !informer.HasSynced() {
			return false
		}
	}

	return true
}

// GetStore returns the store of the informer, or a read-only view over the stores of all
// informers if there are several.
func (p *PodInformers) GetStore() cache.Store {
	return p.store
}

var errReadOnlyStore = errors.New("the store is read-only")

// multiStore is a read-only cache.Store over several stores. The informers own the content.
type multiStore struct {
	stores []cache.Store
}

func (m *multiStore) Add(obj interface{}) error            { return errReadOnlyStore }
func (m *multiStore) Update(obj interface{}) error         { return errReadOnlyStore }
func (m *multiStore) Delete(obj interface{}) error         { return errReadOnlyStore }
func (m *multiStore) Resync() error                        { return nil }
func (m *multiStore) Bookmark(rv string)                   {}
func (m *multiStore) LastStoreSyncResourceVersion() string { return "" }

func (m *multiStore) Replace(list []interface{}, rv string) error { return errReadOnlyStore }

func (m *multiStore) List() []interface{} {
	var all []interface{}
	for _, s := range m.stores {
		all = append(all, s.List()...)
	}

	return all
}

func (m *multiStore) ListKeys() []string {
	var all []string
	for _, s := range m.stores {
		all = append(all, s.ListKeys()...)
	}

	return all
}

func (m *multiStore) Get(obj interface{}) (interface{}, bool, error) {
	for _, s := range m.stores {
		item, exists, err := s.Get(obj)
		if err != nil || exists {
			return item, exists, err
		}
	}

	return nil, false, nil
}

func (m *multiStore) GetByKey(key string) (interface{}, bool, error) {
	for _, s := range m.stores {
		item, exists, err := s.GetByKey(key)
		if err != nil || exists {
			return item, exists, err
		}
	}

	return nil, false, nil
}
