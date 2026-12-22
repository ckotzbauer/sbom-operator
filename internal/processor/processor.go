package processor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/libstandard"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/job"
	"github.com/ckotzbauer/sbom-operator/internal/kubernetes"
	"github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/syft"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/ckotzbauer/sbom-operator/internal/target/configmap"
	"github.com/ckotzbauer/sbom-operator/internal/target/dtrack"
	"github.com/ckotzbauer/sbom-operator/internal/target/git"
	targetoci "github.com/ckotzbauer/sbom-operator/internal/target/oci"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/sirupsen/logrus"
	"k8s.io/client-go/tools/cache"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// sbomScanner is the part of *syft.Syft the processor uses.
type sbomScanner interface {
	ExecuteSyft(img *liboci.RegistryImage, catalogers []string) (string, error)
	MediaType() types.MediaType
	ConvertSbom(rawSbom string, targetMediaType types.MediaType) (string, error)
}

type Processor struct {
	K8s               *kubernetes.KubeClient
	sy                sbomScanner
	Targets           []target.Target
	imageMap          map[string]*cachedImage
	allowedNamespaces map[string]bool
	namespaceMutex    sync.RWMutex
	// scanMu serialises scanPod across the informer handlers, the initial
	// sync and the retry loop so imageMap is never accessed concurrently.
	scanMu sync.Mutex

	// ctx is set only by runInformerAsync (nil in cron mode, where runCtx falls back to context.Background()).
	ctx context.Context
}

// cachedImage holds the scanned SBOM attestations once per image ID
// and tracks which namespaces have already processed them via ProcessSbom.
// fallback is the Syft SBOM for targets that can't use any fetched
// whole-image SBOM; it is kept apart from attestations so targets that
// accepted a fetched SBOM never receive it.
type cachedImage struct {
	attestations []*oci.AttestationSbom
	fallback     *oci.AttestationSbom
	namespaces   map[string]struct{}
}

func New(k8s *kubernetes.KubeClient, sy *syft.Syft) *Processor {
	targets := make([]target.Target, 0)
	if !HasJobImage() {
		logrus.Debugf("Targets set to: %v", internal.OperatorConfig.Targets)
		targets = initTargets(k8s)
	}

	return &Processor{K8s: k8s, sy: sy, Targets: targets, imageMap: make(map[string]*cachedImage), allowedNamespaces: make(map[string]bool)}
}

// runCtx returns the processor's lifetime context, or context.Background()
// when the Processor was not created via New.
func (p *Processor) runCtx() context.Context {
	if p.ctx == nil {
		return context.Background()
	}
	return p.ctx
}

// podInformer is the part of an informer the processor needs. It is implemented by a single
// cache.SharedIndexInformer and by kubernetes.PodInformers (one informer per namespace).
type podInformer interface {
	Run(stopCh <-chan struct{})
	HasSynced() bool
	GetStore() cache.Store
}

func (p *Processor) ListenForPods() {
	// Static namespace list: one pod informer per namespace, no cluster-wide permissions needed.
	staticNamespaces := kubernetes.NormalizeNamespaces(internal.OperatorConfig.Namespaces)
	if len(staticNamespaces) > 0 {
		if err := p.K8s.CheckPodAccess(staticNamespaces, true); err != nil {
			logrus.WithError(err).Fatal("Missing permissions for the configured namespaces.")
			return
		}

		for _, ns := range staticNamespaces {
			p.allowedNamespaces[ns] = true
		}

		logrus.Infof("Watching pods in the namespaces: %s", strings.Join(staticNamespaces, ", "))
	}

	// Load allowed namespaces based on namespace-label-selector
	namespaceSelector := internal.OperatorConfig.NamespaceLabelSelector
	if namespaceSelector != "" {
		// Initial load of namespaces
		namespaces, err := p.K8s.Client.ListNamespaces(namespaceSelector)
		if err != nil {
			logrus.WithError(err).Fatalf("Failed to list namespaces with selector: %s", namespaceSelector)
			return
		}

		logrus.Debugf("Discovered %v namespaces matching selector '%s'", len(namespaces), namespaceSelector)
		for _, ns := range namespaces {
			p.allowedNamespaces[ns.Name] = true
			logrus.Tracef("Allowing namespace: %s", ns.Name)
		}

		// Start namespace informer to watch for namespace changes
		// We use an unfiltered informer and check labels manually to properly handle
		// the case where a namespace's labels are updated to no longer match the selector
		namespaceInformer, err := p.K8s.StartNamespaceInformer("", cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj interface{}) {
				ns := obj.(*corev1.Namespace)
				// Check if namespace matches the selector
				if p.namespaceLabelMatches(ns.Labels, namespaceSelector) {
					p.addAllowedNamespace(ns.Name)
				}
			},
			UpdateFunc: func(old, new interface{}) {
				newNs := new.(*corev1.Namespace)
				wasAllowed := p.isNamespaceAllowed(newNs.Name)
				shouldBeAllowed := p.namespaceLabelMatches(newNs.Labels, namespaceSelector)

				if shouldBeAllowed && !wasAllowed {
					p.addAllowedNamespace(newNs.Name)
				} else if !shouldBeAllowed && wasAllowed {
					p.removeAllowedNamespace(newNs.Name)
				}
			},
			DeleteFunc: func(obj interface{}) {
				ns := obj.(*corev1.Namespace)
				// Only remove if it was in the allowed list
				if p.isNamespaceAllowed(ns.Name) {
					p.removeAllowedNamespace(ns.Name)
				}
			},
		})

		if err != nil {
			logrus.WithError(err).Fatal("Can't create namespace informer")
			return
		}

		// Start the namespace informer asynchronously
		go func() {
			logrus.Info("Starting namespace informer")
			namespaceInformer.Run(make(chan struct{}))
		}()
	} else if len(staticNamespaces) == 0 {
		logrus.Debug("No namespace-label-selector configured, all namespaces will be processed")
	}

	var informer podInformer
	informer, err := p.K8s.StartPodInformers(staticNamespaces, internal.OperatorConfig.PodLabelSelector, cache.ResourceEventHandlerFuncs{
		UpdateFunc: func(old, new interface{}) {
			oldPod := old.(*corev1.Pod)
			newPod := new.(*corev1.Pod)

			// Filter by namespace if selector is configured
			if !p.isNamespaceAllowed(newPod.Namespace) {
				logrus.Tracef("Skipping pod %s/%s - namespace not in allowed list", newPod.Namespace, newPod.Name)
				return
			}

			oldInfo := p.K8s.Client.ExtractPodInfos(*oldPod)
			newInfo := p.K8s.Client.ExtractPodInfos(*newPod)
			logrus.Tracef("Pod %s/%s was updated.", newInfo.PodNamespace, newInfo.PodName)

			var removedContainers []*libk8s.ContainerInfo
			newInfo.Containers, removedContainers = getChangedContainers(oldInfo, newInfo)
			p.scanMu.Lock()
			p.scanPod(newInfo)
			p.cleanupImagesIfNeeded(removedContainers, oldInfo.PodNamespace, informer.GetStore().List(), containerStopTimesByImage(newPod, removedContainers, false))
			p.scanMu.Unlock()
		},
		DeleteFunc: func(obj interface{}) {
			pod := obj.(*corev1.Pod)

			// Filter by namespace if selector is configured
			if !p.isNamespaceAllowed(pod.Namespace) {
				logrus.Tracef("Skipping pod %s/%s - namespace not in allowed list", pod.Namespace, pod.Name)
				return
			}

			info := p.K8s.Client.ExtractPodInfos(*pod)
			logrus.Tracef("Pod %s/%s was removed.", info.PodNamespace, info.PodName)
			p.scanMu.Lock()
			p.cleanupImagesIfNeeded(info.Containers, info.PodNamespace, informer.GetStore().List(), containerStopTimesByImage(pod, info.Containers, true))
			p.scanMu.Unlock()
		},
	})

	if err != nil {
		logrus.WithError(err).Fatal("Can't listen for pod-changes.")
		return
	}

	// Periodically retry pods whose scan or upload failed (they stay unannotated).
	retryInterval := 5 * time.Minute
	if s := internal.OperatorConfig.RetryInterval; s != "" {
		parsed, err := time.ParseDuration(s)
		if err != nil {
			logrus.WithError(err).Fatal("Invalid value for retry-interval")
		}
		retryInterval = parsed
	}

	var reconcileInterval time.Duration
	if raw := strings.TrimSpace(internal.OperatorConfig.ReconcileInterval); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			logrus.WithError(err).Fatal("Invalid value for reconcile-interval")
		}
		if parsed < 0 {
			logrus.Fatalf("Invalid value for reconcile-interval: %q must not be negative", raw)
		}
		reconcileInterval = parsed
	}

	p.runInformerAsync(informer, reconcileInterval)

	// shortcut: with ignore-annotations=true annotation presence can't distinguish
	// failed from processed containers, so the retry loop would rescan the whole
	// cluster every tick. Retry stays event-driven there. Upgrade: track failures
	// explicitly (e.g. a failed-images set) instead of inferring them from annotations.
	if retryInterval > 0 && !HasJobImage() && !internal.OperatorConfig.IgnoreAnnotations {
		go p.retryFailedScans(informer, retryInterval)
	}
}

// retryFailedScans rescans all pods that still have unannotated containers,
// i.e. containers whose previous scan or upload failed. Annotated containers
// and images cached in imageMap are skipped inside scanPod.
func (p *Processor) retryFailedScans(informer podInformer, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		for _, po := range informer.GetStore().List() {
			pod, ok := po.(*corev1.Pod)
			if !ok || !p.isNamespaceAllowed(pod.Namespace) {
				continue
			}

			info := p.K8s.Client.ExtractPodInfos(*pod)
			for _, c := range info.Containers {
				if !p.K8s.HasAnnotation(info.Annotations, c) {
					// Lock per pod so informer handlers are not stalled by the
					// scans/uploads of the whole retry pass.
					p.scanMu.Lock()
					p.scanPod(info)
					p.scanMu.Unlock()
					break
				}
			}
		}
	}
}

func (p *Processor) isNamespaceAllowed(namespace string) bool {
	// If neither a namespace selector nor a namespace list is configured, allow all namespaces
	if internal.OperatorConfig.NamespaceLabelSelector == "" && !kubernetes.HasNamespaces(internal.OperatorConfig.Namespaces) {
		return true
	}

	// Check if namespace is in the allowed list (thread-safe read)
	p.namespaceMutex.RLock()
	defer p.namespaceMutex.RUnlock()
	return p.allowedNamespaces[namespace]
}

func (p *Processor) addAllowedNamespace(namespace string) {
	p.namespaceMutex.Lock()
	defer p.namespaceMutex.Unlock()
	p.allowedNamespaces[namespace] = true
	logrus.Infof("Namespace %s is now allowed for scanning", namespace)
}

func (p *Processor) removeAllowedNamespace(namespace string) {
	p.namespaceMutex.Lock()
	defer p.namespaceMutex.Unlock()
	delete(p.allowedNamespaces, namespace)
	logrus.Infof("Namespace %s is no longer allowed for scanning", namespace)
}

func (p *Processor) namespaceLabelMatches(nsLabels map[string]string, selector string) bool {
	// Parse the label selector
	labelSelector, err := labels.Parse(selector)
	if err != nil {
		logrus.WithError(err).Errorf("Failed to parse namespace label selector: %s", selector)
		return false
	}

	// Check if the namespace labels match the selector
	return labelSelector.Matches(labels.Set(nsLabels))
}

func (p *Processor) ProcessAllPods(pods []libk8s.PodInfo, allImages map[string][]*liboci.RegistryImage) {
	if !HasJobImage() {
		p.executeSyftScans(pods, allImages)
	} else {
		p.executeJobImage(pods)
	}
}

// imageScanned records the attestations for the given imageId and marks
// the namespace as processed.
func (p *Processor) imageScanned(namespace string, imageId string, attestations []*oci.AttestationSbom) {
	if p.imageMap == nil {
		p.imageMap = make(map[string]*cachedImage)
	}

	entry, exists := p.imageMap[imageId]
	if !exists {
		entry = &cachedImage{
			attestations: attestations,
			namespaces:   make(map[string]struct{}),
		}
		p.imageMap[imageId] = entry
	}
	entry.namespaces[namespace] = struct{}{}
}

// cacheScanResult caches the attestations of imageId without marking any
// namespace as processed. An existing entry is kept.
func (p *Processor) cacheScanResult(imageId string, attestations []*oci.AttestationSbom) {
	if p.imageMap == nil {
		p.imageMap = make(map[string]*cachedImage)
	}
	if _, exists := p.imageMap[imageId]; !exists {
		p.imageMap[imageId] = &cachedImage{attestations: attestations, namespaces: make(map[string]struct{})}
	}
}

// cachedFallback returns the cached Syft SBOM for targets that rejected the
// fetched whole-image SBOM of imageId, or nil.
func (p *Processor) cachedFallback(imageId string) *oci.AttestationSbom {
	if entry, exists := p.imageMap[imageId]; exists {
		return entry.fallback
	}
	return nil
}

// getCachedAttestations checks the cache:
// - alreadyInNamespace == true: ProcessSbom was already called for this namespace (skip everything).
// - attestations != nil: Image was scanned in another namespace (skip Syft, but run ProcessSbom).
// - both false/nil: Image has never been scanned (run Syft + ProcessSbom).
func (p *Processor) getCachedAttestations(namespace string, imageId string) (alreadyInNamespace bool, attestations []*oci.AttestationSbom) {
	entry, exists := p.imageMap[imageId]
	if !exists {
		return false, nil
	}

	if _, processed := entry.namespaces[namespace]; processed {
		return true, nil
	}

	return false, entry.attestations
}

func (p *Processor) scanPod(pod libk8s.PodInfo) {
	p.scanPodInternal(pod, false)
}

func (p *Processor) scanPodInternal(pod libk8s.PodInfo, forceRescan bool) {
	p.scanPodTargets(pod, forceRescan, nil, true)
}

// scanPodTargets is scanPodInternal restricted to the given targets (nil = all targets).
// Restricting the upload avoids re-sending to healthy targets when only one of them drifted.
// When markProcessed is false (e.g. partial LoadImages failure during reconcile), the pod is
// not annotated and namespaces are not marked processed so failed targets are retried later.
func (p *Processor) scanPodTargets(pod libk8s.PodInfo, forceRescan bool, only map[target.Target]struct{}, markProcessed bool) {
	p.K8s.InjectPullSecrets(pod)
	// Only the dtrack target consumes deployment timestamps. They are resolved lazily on the
	// first actual upload, so pods whose containers are all annotated or cached cost no
	// Kubernetes API calls (two per resolution) in the informer, retry and reconcile paths.
	var releaseTime, podTime time.Time
	timesResolved := false
	resolveTimesFor := func(t target.Target) {
		if timesResolved || !internal.OperatorConfig.DtrackDeploymentHistory {
			return
		}
		if _, ok := t.(*dtrack.DependencyTrackTarget); !ok {
			return
		}
		timesResolved = true
		releaseTime, podTime = p.K8s.ResolvePodTimestamps(p.runCtx(), pod)
	}
	// Group containers by ImageID to avoid duplicate scans within the same pod
	containersByImageID := make(map[string][]*libk8s.ContainerInfo)
	imageByID := make(map[string]*liboci.RegistryImage)
	// successful tracks the containers whose scan and upload succeeded; only
	// those get annotated so failed ones are retried later.
	successful := make(map[string]bool)

	for _, container := range pod.Containers {
		if !forceRescan && p.K8s.HasAnnotation(pod.Annotations, container) {
			logrus.Debugf("Skip image %s", container.Image.ImageID)
			continue
		}
		successful[container.Name] = false
		imgID := container.Image.ImageID
		containersByImageID[imgID] = append(containersByImageID[imgID], container)
		imageByID[imgID] = container.Image
	}

	for imgID, containerList := range containersByImageID {
		image := imageByID[imgID]

		alreadyInNs, cachedAttestations := p.getCachedAttestations(pod.PodNamespace, imgID)
		if !forceRescan && alreadyInNs {
			// Image was already processed for this namespace -> nothing to do, but
			// the container counts as processed and may be annotated.
			for _, c := range containerList {
				successful[c.Name] = true
			}
			continue
		}

		attestations := cachedAttestations
		if forceRescan && len(attestations) == 0 {
			if entry, exists := p.imageMap[imgID]; exists {
				attestations = entry.attestations
			}
		}
		if len(attestations) == 0 {
			// Image has not been scanned in any namespace yet -> fetch OCI or run Syft
			foundImageSbom := false
			if internal.OperatorConfig.FetchOciAttestations {
				logrus.Tracef("Starting to fetch SBOM attestations")
				fetchedAttestations, err := oci.FetchSbomAttestations(
					context.Background(),
					image,
					libstandard.ToMap(internal.OperatorConfig.RegistryProxies),
				)
				if err != nil {
					logrus.WithError(err).Warnf("Could not fetch OCI attestations for image %s", imgID)
				} else {
					attestations, foundImageSbom = selectImageSboms(fetchedAttestations)
					if foundImageSbom {
						logrus.Debugf("Found OCI image SBOM for %s. Skipping initial Syft scan", imgID)
					}
				}
			}

			if !foundImageSbom {
				sbom, err := p.sy.ExecuteSyft(image, resolveSyftCatalogers(attestations))
				if err != nil {
					logrus.WithError(err).Debugf("Scan of image %s failed and will be retried", imgID)
					continue
				}
				attestations = append(attestations, &oci.AttestationSbom{
					Scope:     oci.ScopeAll,
					MediaType: p.sy.MediaType(),
					Sbom:      sbom,
				})
			}
		}

		// Cache the scan before uploading, so a retry after a failed upload doesn't scan again
		p.cacheScanResult(imgID, attestations)

		// Send attestations to all targets for the current pod's namespace
		imageErr := false
		fallback := p.cachedFallback(imgID)
		// A target that can't use any whole-image SBOM gets a Syft SBOM instead.
		rejected := make(map[target.Target]error)
		accepted := make(map[target.Target]bool)
		for _, att := range attestations {
			for _, t := range p.Targets {
				if _, ok := only[t]; only != nil && !ok {
					continue
				}
				// Convert into a media type the target accepts; a failed conversion counts as
				// rejection so the Syft fallback below still applies to whole-image SBOMs.
				targetAtt, convErr := p.ensureTargetFormat(t, att)
				var err error
				if convErr != nil {
					logrus.WithError(convErr).Warnf("Failed to convert SBOM (media-type '%s', scope=%s) for target %T", att.MediaType, att.Scope, t)
					err = fmt.Errorf("%w: conversion of media type %s failed: %v", target.ErrUnsupportedSbom, att.MediaType, convErr)
				} else {
					resolveTimesFor(t)
					ctx := target.NewContext(image, &pod, targetAtt, releaseTime, podTime, containerList)
					err = t.ProcessSbom(p.runCtx(), ctx)
				}
				switch {
				case errors.Is(err, target.ErrUnsupportedSbom) && oci.IsImageSbomScope(att.Scope):
					if rejected[t] == nil {
						rejected[t] = err
					}
				case errors.Is(err, target.ErrUnsupportedSbom):
					// err names the scope and media type
					logrus.WithError(err).Warnf("Skipping SBOM of image %s for target %T", imgID, t)
				case err != nil:
					imageErr = true
					logrus.WithError(err).Warnf("Upload of image %s failed and will be retried", imgID)
				case oci.IsImageSbomScope(att.Scope):
					accepted[t] = true
				}
			}
		}

		var needFallback []target.Target
		for _, t := range p.Targets {
			if rejected[t] != nil && !accepted[t] {
				needFallback = append(needFallback, t)
			}
		}
		for i, t := range needFallback {
			logrus.WithError(rejected[t]).Infof("Falling back to a Syft SBOM of image %s for target %T", imgID, t)
			if fallback == nil {
				// Match scope rules as a regular scan would, i.e. without the rejected whole-image SBOMs.
				sbom, err := p.sy.ExecuteSyft(image, resolveSyftCatalogers(scopedAttestations(attestations)))
				if err != nil {
					imageErr = true
					skipped := make([]string, 0, len(needFallback)-i)
					for _, s := range needFallback[i:] {
						skipped = append(skipped, fmt.Sprintf("%T", s))
					}
					logrus.WithError(err).Warnf("Fallback scan of image %s failed and will be retried; skipped targets: %v", imgID, skipped)
					break
				}
				fallback = &oci.AttestationSbom{
					Scope:     oci.ScopeAll,
					MediaType: p.sy.MediaType(),
					Sbom:      sbom,
				}
				p.imageMap[imgID].fallback = fallback
			}
			resolveTimesFor(t)
			ctx := target.NewContext(image, &pod, fallback, releaseTime, podTime, containerList)
			if err := t.ProcessSbom(p.runCtx(), ctx); err != nil {
				imageErr = true
				logrus.WithError(err).Warnf("Upload of image %s failed and will be retried", imgID)
			}
		}

		// Mark this namespace as processed
		if !imageErr && markProcessed {
			p.imageScanned(pod.PodNamespace, imgID, attestations)
			for _, c := range containerList {
				successful[c.Name] = true
			}
		}
	}

	var annotated []string
	for name, ok := range successful {
		if ok {
			annotated = append(annotated, name)
		}
	}

	if len(annotated) > 0 {
		p.K8s.UpdatePodAnnotation(pod, annotated)
	}
}

// selectImageSboms retains the original scope of every fetched SBOM and reports
// whether any attachment can replace the initial Syft scan.
func selectImageSboms(fetched []*oci.AttestationSbom) ([]*oci.AttestationSbom, bool) {
	selected := make([]*oci.AttestationSbom, 0, len(fetched))
	hasImageSbom := false
	for _, att := range fetched {
		if att == nil {
			continue
		}
		hasImageSbom = hasImageSbom || oci.IsImageSbomScope(att.Scope)
		selected = append(selected, att)
	}
	return selected, hasImageSbom
}

type scopeCatalogerRule struct {
	scopePattern string
	catalogers   []string
}

// parseScopeCatalogerRules parses raw scope rule entries of the form "scope:cataloger1,cataloger2".
// Because []string flags and environment variables are split on commas by default, an entry like
// "application:os,alpine,infra:golang" arrives as ["application:os", "alpine", "infra:golang"].
// Tokens without a colon are therefore appended as additional catalogers to the preceding rule.
func parseScopeCatalogerRules(rawRules []string) []scopeCatalogerRule {
	var rules []scopeCatalogerRule
	for _, raw := range rawRules {
		token := strings.TrimSpace(raw)
		if token == "" {
			continue
		}
		if strings.Contains(token, ":") {
			parts := strings.SplitN(token, ":", 2)
			scopePattern := strings.TrimSpace(parts[0])
			catalogersStr := strings.TrimSpace(parts[1])
			if scopePattern == "" {
				continue
			}
			var cats []string
			for _, c := range strings.Split(catalogersStr, ",") {
				if trimmed := strings.TrimSpace(c); trimmed != "" {
					cats = append(cats, trimmed)
				}
			}
			rules = append(rules, scopeCatalogerRule{
				scopePattern: scopePattern,
				catalogers:   cats,
			})
		} else if len(rules) > 0 {
			// Continuation token from comma-splitting (e.g. "alpine" after "application:os")
			rules[len(rules)-1].catalogers = append(rules[len(rules)-1].catalogers, token)
		}
	}
	return rules
}

// scopedAttestations returns the attestations that do not cover the whole image.
func scopedAttestations(attestations []*oci.AttestationSbom) []*oci.AttestationSbom {
	scoped := make([]*oci.AttestationSbom, 0, len(attestations))
	for _, att := range attestations {
		if att != nil && !oci.IsImageSbomScope(att.Scope) {
			scoped = append(scoped, att)
		}
	}
	return scoped
}

// resolveSyftCatalogers determines which Syft cataloger expressions to apply for a container image.
// Precedence:
//  1. Scope-based rules (--syft-catalogers-scope-rules): evaluated in configured order using
//     case-insensitive substring matching (strings.Contains) against existing OCI attestation scopes.
//     The first matching rule wins and fully overrides --syft-catalogers.
//  2. Global --syft-catalogers config
func resolveSyftCatalogers(attestations []*oci.AttestationSbom) []string {
	if internal.OperatorConfig == nil {
		return nil
	}
	if len(internal.OperatorConfig.SyftCatalogersScopeRules) > 0 && len(attestations) > 0 {
		for _, rule := range parseScopeCatalogerRules(internal.OperatorConfig.SyftCatalogersScopeRules) {
			if len(rule.catalogers) == 0 {
				continue
			}
			patternLower := strings.ToLower(rule.scopePattern)
			for _, attestation := range attestations {
				if attestation != nil && strings.Contains(strings.ToLower(attestation.Scope), patternLower) {
					return rule.catalogers
				}
			}
		}
	}
	return internal.OperatorConfig.SyftCatalogers
}

// validateDtrackFormat checks that Syft encodes CycloneDX, the only format Dependency-Track accepts.
func validateDtrackFormat(format, formatVersion string) error {
	switch syft.EffectiveFamily(format, syft.ResolveFormatVersionWithFamily(format, formatVersion)) {
	case "cyclonedxjson", "cyclonedxxml":
		return nil
	}
	return fmt.Errorf("dependency-track only accepts CycloneDX: --%s must be one of cyclonedx, cyclone, cyclonedxxml, cyclonedxjson (got %q)", internal.ConfigKeyFormat, format)
}

// ensureTargetFormat checks whether the target accepts the attestation's current media type.
// If the target restricts supported media types and the attestation does not match,
// the processor converts the SBOM into the target's preferred media type before passing it to ProcessSbom.
func (p *Processor) ensureTargetFormat(t target.Target, att *oci.AttestationSbom) (*oci.AttestationSbom, error) {
	if att == nil || att.MediaType == "" || att.Sbom == "" {
		return att, nil
	}

	formatTarget, ok := t.(target.FormatCapableTarget)
	if !ok {
		return att, nil
	}

	supported := formatTarget.SupportedMediaTypes()
	if len(supported) == 0 {
		return att, nil
	}

	for _, accepted := range supported {
		if att.MediaType == accepted {
			return att, nil
		}
	}

	preferredMediaType := supported[0]
	if scannerMT := p.sy.MediaType(); scannerMT != "" {
		for _, accepted := range supported {
			if scannerMT == accepted {
				preferredMediaType = scannerMT
				break
			}
		}
	}
	logrus.Infof("Converting SBOM (scope=%s) from '%s' to '%s' for target", att.Scope, att.MediaType, preferredMediaType)

	convertedSbom, err := p.sy.ConvertSbom(att.Sbom, preferredMediaType)
	if err != nil {
		return nil, err
	}

	return &oci.AttestationSbom{
		Scope:     att.Scope,
		MediaType: preferredMediaType,
		Sbom:      convertedSbom,
	}, nil
}

// warnOrphanFlagConflict logs when both delete-orphan-images and dtrack-manage-project-active-status
// are set. The latter takes precedence for dtrack: orphans are deactivated, never deleted, so that
// version and deployment history are preserved. Returns true if the warning was logged.
func warnOrphanFlagConflict(deleteOrphanImages, manageProjectActiveStatus bool) bool {
	if !deleteOrphanImages || !manageProjectActiveStatus {
		return false
	}
	logrus.Warnf("Both --%s and --%s are set: for the dtrack target the latter takes precedence, orphaned projects are deactivated and NOT deleted (version and deployment history is kept). Unset --%s to silence this warning.",
		internal.ConfigKeyDeleteOrphanImages, internal.ConfigKeyDependencyTrackManageProjectActiveStatus, internal.ConfigKeyDeleteOrphanImages)
	return true
}

func initTargets(k8s *kubernetes.KubeClient) []target.Target {
	targets := make([]target.Target, 0)

	for _, ta := range internal.OperatorConfig.Targets {
		var err error

		// nolint QF1003
		if ta == "git" {
			workingTree := internal.OperatorConfig.GitWorkingTree
			workPath := internal.OperatorConfig.GitPath
			repository := internal.OperatorConfig.GitRepository
			branch := internal.OperatorConfig.GitBranch
			format := internal.OperatorConfig.Format
			token := internal.OperatorConfig.GitAccessToken
			userName := internal.OperatorConfig.GitUserName
			password := internal.OperatorConfig.GitPassword
			name := internal.OperatorConfig.GitAuthorName
			email := internal.OperatorConfig.GitAuthorEmail
			githubAppId := internal.OperatorConfig.GitHubAppId
			githubAppInstallationId := internal.OperatorConfig.GitHubAppInstallationId
			githubAppPrivateKey := internal.OperatorConfig.GitHubPrivateKey
			t := git.NewGitTarget(workingTree, workPath, repository, branch, name, email, token, userName, password, githubAppId, githubAppInstallationId, githubAppPrivateKey, format)
			err = t.ValidateConfig()
			targets = append(targets, t)
		} else if ta == "dtrack" {
			baseUrl := internal.OperatorConfig.DtrackBaseUrl
			apiKey := internal.OperatorConfig.DtrackApiKey
			podLabelTagMatcher := internal.OperatorConfig.DtrackLabelTagMatcher
			parentProjectAnnotationKey := internal.OperatorConfig.DtrackParentProjectAnnotationKey
			projectNameAnnotationKey := internal.OperatorConfig.DtrackProjectNameAnnotationKey
			caCertFile := internal.OperatorConfig.DtrackCaCertFile
			clientCertFile := internal.OperatorConfig.DtrackClientCertFile
			clientKeyFile := internal.OperatorConfig.DtrackClientKeyFile
			k8sClusterId := internal.OperatorConfig.KubernetesClusterId
			k8sClusterIdMode := internal.OperatorConfig.DtrackKubernetesClusterIdMode
			defaultParentProject := internal.OperatorConfig.DtrackDefaultParentProject
			useShortName := internal.OperatorConfig.DtrackUseShortName
			manageProjectActiveStatus := internal.OperatorConfig.DtrackManageProjectActiveStatus
			templateProjectName := internal.OperatorConfig.DtrackTemplatedProjectName
			deploymentTimestampsEnabled := internal.OperatorConfig.DtrackDeploymentHistory
			warnOrphanFlagConflict(internal.OperatorConfig.DeleteOrphanImages, manageProjectActiveStatus)
			gapTolerance := dtrack.DefaultDeploymentGapTolerance
			if raw := strings.TrimSpace(internal.OperatorConfig.DtrackDeploymentGapTolerance); raw != "" {
				parsed, perr := time.ParseDuration(raw)
				if perr != nil || parsed < 0 {
					logrus.Fatalf("Invalid value for %s: %q", internal.ConfigKeyDtrackDeploymentGapTolerance, raw)
				}
				gapTolerance = parsed
			}
			wifTokenFile := internal.OperatorConfig.DtrackWifTokenFile
			wifProvider := internal.OperatorConfig.DtrackWifProvider
			wifServiceAccount := internal.OperatorConfig.DtrackWifServiceAccount
			wifJwtHeader := internal.OperatorConfig.DtrackWifJwtHeader
			t := dtrack.NewDependencyTrackTarget(baseUrl, apiKey, podLabelTagMatcher, caCertFile, clientCertFile, clientKeyFile, k8sClusterId, k8sClusterIdMode, defaultParentProject, parentProjectAnnotationKey, projectNameAnnotationKey, useShortName, manageProjectActiveStatus, templateProjectName, deploymentTimestampsEnabled).
				WithDeploymentGapTolerance(gapTolerance).
				WithWorkloadIdentity(wifTokenFile, wifProvider, wifServiceAccount).
				WithWorkloadIdentityJwtHeader(wifJwtHeader).
				WithTemplatedTags(internal.OperatorConfig.DtrackTemplatedTags)
			err = validateDtrackFormat(internal.OperatorConfig.Format, internal.OperatorConfig.FormatVersion)
			if err == nil {
				err = t.ValidateConfig()
			}
			targets = append(targets, t)
		} else if ta == "oci" {
			registry := internal.OperatorConfig.OciRegistry
			username := internal.OperatorConfig.OciUser
			token := internal.OperatorConfig.OciToken
			format := internal.OperatorConfig.Format
			t := targetoci.NewOciTarget(registry, username, token, format)
			err = t.ValidateConfig()
			targets = append(targets, t)
		} else if ta == "configmap" {
			t := configmap.NewConfigMapTarget(k8s)
			err = t.ValidateConfig()
			targets = append(targets, t)
		} else {
			logrus.Fatalf("Unknown target %s", ta)
		}

		if err != nil {
			logrus.WithError(err).Fatal("Config-Validation failed!")
		}
	}

	if len(targets) == 0 {
		logrus.Fatalf("Please specify at least one target.")
	}

	return targets
}

func HasJobImage() bool {
	return internal.OperatorConfig.JobImage != ""
}

// ImageRemoved removes the namespace association for an image from the cache.
// If no namespace uses the image anymore (or if namespace is empty),
// the entire entry including the cached SBOM is freed from memory.
func (p *Processor) imageRemoved(imageId string, namespace string) {
	if p.imageMap == nil {
		return
	}

	entry, exists := p.imageMap[imageId]
	if !exists {
		return
	}

	if namespace == "" {
		delete(p.imageMap, imageId)
		return
	}

	delete(entry.namespaces, namespace)
	if len(entry.namespaces) == 0 {
		// Last namespace removed this image -> free SBOM payload from RAM
		delete(p.imageMap, imageId)
	}
}

func (p *Processor) executeSyftScans(pods []libk8s.PodInfo, allImages map[string][]*liboci.RegistryImage) {
	p.executeSyftScansInternal(pods, allImages, nil, nil, true)
}

// podKey identifies a pod in the drift map handed to executeSyftScansInternal.
func podKey(pod libk8s.PodInfo) string {
	return pod.PodNamespace + "/" + pod.PodName
}

// executeSyftScansInternal scans the given pods and reconciles orphans. With a non-nil drift
// map the pods are force-rescanned, but only towards the targets listed for them.
func (p *Processor) executeSyftScansInternal(pods []libk8s.PodInfo, allImages map[string][]*liboci.RegistryImage, drift map[string]map[target.Target]struct{}, preloaded map[target.Target][]*target.TargetImage, markProcessed bool) {
	for _, pod := range pods {
		if drift == nil {
			p.scanPodInternal(pod, false)
			continue
		}
		p.scanPodTargets(pod, true, drift[podKey(pod)], markProcessed)
	}

	// Build O(1) lookup sets of currently active images in the cluster
	globalActiveIDs := make(map[string]struct{})
	nsActiveIDs := make(map[string]map[string]struct{}, len(allImages))

	for ns, imgs := range allImages {
		nsSet := make(map[string]struct{}, len(imgs))
		for _, img := range imgs {
			globalActiveIDs[img.ImageID] = struct{}{}
			nsSet[img.ImageID] = struct{}{}
		}
		nsActiveIDs[ns] = nsSet
	}

	// Sync Processor cache with cluster reality (independent of target configurations)
	for imgID, cached := range p.imageMap {
		if _, running := globalActiveIDs[imgID]; !running && len(cached.namespaces) == 0 {
			p.imageRemoved(imgID, "") // Scanned, never uploaded, and no longer running
			continue
		}
		for ns := range cached.namespaces {
			if activeInNs, ok := nsActiveIDs[ns]; !ok {
				p.imageRemoved(imgID, ns) // Entire namespace has no active images anymore
			} else if _, stillRunning := activeInNs[imgID]; !stillRunning {
				p.imageRemoved(imgID, ns) // Image is no longer running in this specific namespace
			}
		}
	}

	// Reconcile orphan images per target
	for _, t := range p.Targets {
		var targetImages []*target.TargetImage
		if cached, ok := preloaded[t]; ok {
			targetImages = cached
		} else {
			var err error
			targetImages, err = t.LoadImages(p.runCtx())
			if err != nil {
				logrus.WithError(err).Error("Failed to load images from target")
				continue
			}
		}

		var removableImages []*target.TargetImage
		for _, targetImg := range targetImages {
			var isActive bool
			if !t.IsNamespaceAware() || targetImg.Namespace == "" {
				_, isActive = globalActiveIDs[targetImg.ImageID]
			} else if nsSet, ok := nsActiveIDs[targetImg.Namespace]; ok {
				_, isActive = nsSet[targetImg.ImageID]
			}

			if !isActive {
				removableImages = append(removableImages, targetImg)
				logrus.Debugf("Image %s marked for removal in namespace %s", targetImg.ImageID, targetImg.Namespace)
			}
		}

		if len(removableImages) > 0 {
			p.handleOrphanImages(t, removableImages)
		}
	}
}

func (p *Processor) executeJobImage(pods []libk8s.PodInfo) {
	jobClient := job.New(
		p.K8s,
		internal.OperatorConfig.JobImage,
		internal.OperatorConfig.JobImagePullSecret,
		internal.OperatorConfig.KubernetesClusterId,
		internal.OperatorConfig.JobTimeout)

	filteredPods := make([]libk8s.PodInfo, 0)
	for _, pod := range pods {
		filteredContainers := make([]*libk8s.ContainerInfo, 0)
		for _, container := range pod.Containers {
			if p.K8s.HasAnnotation(pod.Annotations, container) {
				logrus.Debugf("Skip image %s", container.Image.ImageID)
				continue
			}

			filteredContainers = append(filteredContainers, container)
		}

		if len(filteredContainers) > 0 {
			filteredPods = append(filteredPods, pod)
		}
	}

	j, err := jobClient.StartJob(filteredPods)
	if err != nil {
		// Already handled from job-module
		return
	}

	if jobClient.WaitForJob(j) {
		for _, pod := range filteredPods {
			names := make([]string, 0, len(pod.Containers))
			for _, c := range pod.Containers {
				names = append(names, c.Name)
			}
			p.K8s.UpdatePodAnnotation(pod, names)
		}
	}
}

func getChangedContainers(oldPod, newPod libk8s.PodInfo) ([]*libk8s.ContainerInfo, []*libk8s.ContainerInfo) {
	addedContainers := make([]*libk8s.ContainerInfo, 0)
	removedContainers := make([]*libk8s.ContainerInfo, 0)
	for _, c := range newPod.Containers {
		if !containsContainerImage(oldPod.Containers, c.Image.ImageID) {
			addedContainers = append(addedContainers, c)
		}
	}

	for _, c := range oldPod.Containers {
		if !containsContainerImage(newPod.Containers, c.Image.ImageID) {
			removedContainers = append(removedContainers, c)
		}
	}

	return addedContainers, removedContainers
}

func containsImage(images []*target.TargetImage, namespace string, image string) bool {
	for _, i := range images {
		if i.ImageID == image && (namespace == "" || i.Namespace == namespace) {
			return true
		}
	}

	return false
}

// collectAllImages builds the set of all images currently running in the
// cluster from every container of every pod. It must not depend on whether a
// pod needs analysis: an image whose container is already annotated still
// runs and must stay in the set, otherwise its SBOM is removed as an orphan.
func collectAllImages(pods []libk8s.PodInfo) map[string][]*liboci.RegistryImage {
	allImages := make(map[string][]*liboci.RegistryImage)
	for _, info := range pods {
		for _, c := range info.Containers {
			allImages[info.PodNamespace] = append(allImages[info.PodNamespace], c.Image)
		}
	}

	return allImages
}

func containsContainerImage(containers []*libk8s.ContainerInfo, image string) bool {
	for _, c := range containers {
		if c.Image.ImageID == image {
			return true
		}
	}

	return false
}

// containerStopTimesByImage returns, per ImageID of the given containers, when that image stopped
// running in pod. An ImageID is absent from the result if the time is unknown (the target then
// falls back to the time the removal was detected).
//   - deleted == true (pod delete event): the latest FinishedAt of the current terminated state,
//     but only if every removed container using that image has terminated; otherwise (e.g. forced
//     deletion, eviction: the container is still reported as running) the pod's DeletionTimestamp.
//   - deleted == false (in-place image update): the container name now runs the new image, so the
//     old instance's end is in LastTerminationState.
//
// Grouping by ImageID ensures that an earlier-terminated init container or sidecar never pulls
// back the stop time of another image, or of a still-running container using the same image.
// Results are never in the future (clock skew, DeletionTimestamp is the grace deadline).
func containerStopTimesByImage(pod *corev1.Pod, containers []*libk8s.ContainerInfo, deleted bool) map[string]time.Time {
	byImage := make(map[string][]*libk8s.ContainerInfo)
	for _, c := range containers {
		if c != nil && c.Image != nil {
			byImage[c.Image.ImageID] = append(byImage[c.Image.ImageID], c)
		}
	}

	statusByName := make(map[string]corev1.ContainerStatus, len(pod.Status.ContainerStatuses)+len(pod.Status.InitContainerStatuses)+len(pod.Status.EphemeralContainerStatuses))
	for _, group := range [][]corev1.ContainerStatus{pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses, pod.Status.EphemeralContainerStatuses} {
		for _, st := range group {
			statusByName[st.Name] = st
		}
	}

	now := time.Now()
	result := make(map[string]time.Time, len(byImage))
	for imageID, imgContainers := range byImage {
		var latest time.Time
		allTerminated := true
		for _, c := range imgContainers {
			st, ok := statusByName[c.Name]
			if !ok {
				allTerminated = false
				continue
			}
			term := st.LastTerminationState.Terminated
			if deleted {
				term = st.State.Terminated
			}
			if term == nil || term.FinishedAt.IsZero() {
				allTerminated = false
				continue
			}
			if term.FinishedAt.After(latest) {
				latest = term.FinishedAt.Time
			}
		}

		if !allTerminated || latest.IsZero() {
			latest = time.Time{}
			if deleted && pod.DeletionTimestamp != nil {
				latest = pod.DeletionTimestamp.Time
			}
		}
		if latest.IsZero() {
			continue
		}
		if latest.After(now) {
			latest = now
		}
		result[imageID] = latest.UTC()
	}
	return result
}

func (p *Processor) cleanupImagesIfNeeded(removedContainers []*libk8s.ContainerInfo, namespace string, allPods []interface{}, removedAtByImage map[string]time.Time) {
	if len(removedContainers) == 0 {
		return
	}

	var namespaceOrphans []*target.TargetImage
	var globalOrphans []*target.TargetImage

	for _, c := range removedContainers {
		foundInNamespace := false
		foundInCluster := false

		for _, po := range allPods {
			pod, ok := po.(*corev1.Pod)
			if !ok {
				continue
			}

			info := p.K8s.Client.ExtractPodInfos(*pod)
			if containsContainerImage(info.Containers, c.Image.ImageID) {
				foundInCluster = true
				if pod.Namespace == namespace {
					foundInNamespace = true
					break
				}
			}
		}

		// Not running in this namespace anymore -> remove namespace from Processor cache
		if !foundInNamespace {
			namespaceOrphans = append(namespaceOrphans, &target.TargetImage{
				RegistryImage: c.Image,
				Namespace:     namespace,
				RemovedAt:     removedAtByImage[c.Image.ImageID],
			})
			// Remove only this namespace association from the cache. If no other namespace uses it, ImageRemoved automatically deletes the whole entry.
			p.imageRemoved(c.Image.ImageID, namespace)
			logrus.Debugf("Image %s marked for removal in namespace %s", c.Image.ImageID, namespace)
		}

		// Not running anywhere in the cluster anymore -> relevant for non-namespace-aware targets
		if !foundInCluster {
			globalOrphans = append(globalOrphans, &target.TargetImage{
				RegistryImage: c.Image,
				Namespace:     "",
				RemovedAt:     removedAtByImage[c.Image.ImageID],
			})
			logrus.Debugf("Image %s marked for global removal", c.Image.ImageID)
		}
	}

	for _, t := range p.Targets {
		if t.IsNamespaceAware() {
			if len(namespaceOrphans) > 0 {
				p.handleOrphanImages(t, namespaceOrphans)
			}
		} else {
			if len(globalOrphans) > 0 {
				p.handleOrphanImages(t, globalOrphans)
			}
		}
	}
}

// handleOrphanImages dispatches orphan cleanup for a single target. Targets that
// implement DeactivateTarget and opt in via ShouldDeactivateOrphans have their
// orphans deactivated (rather than deleted) regardless of the global
// delete-orphan-images flag. All other targets follow delete-orphan-images.
func (p *Processor) handleOrphanImages(t target.Target, images []*target.TargetImage) {
	dt, isDeactivatable := t.(target.DeactivateTarget)
	shouldDeactivate := isDeactivatable && dt.ShouldDeactivateOrphans()

	if !shouldDeactivate && !internal.OperatorConfig.DeleteOrphanImages {
		return
	}

	actualOrphanedImages := images
	if !t.IsNamespaceAware() {
		seen := make(map[string]*target.TargetImage, len(images))
		actualOrphanedImages = make([]*target.TargetImage, 0, len(images))
		for _, img := range images {
			if merged, exists := seen[img.ImageID]; exists {
				// The image stopped running when its last instance stopped.
				if img.RemovedAt.After(merged.RemovedAt) {
					merged.RemovedAt = img.RemovedAt
				}
				continue
			}
			merged := &target.TargetImage{
				RegistryImage: img.RegistryImage,
				Namespace:     "",
				RemovedAt:     img.RemovedAt,
			}
			seen[img.ImageID] = merged
			actualOrphanedImages = append(actualOrphanedImages, merged)
		}
	}

	if shouldDeactivate {
		if err := dt.Deactivate(p.runCtx(), actualOrphanedImages); err != nil {
			logrus.WithError(err).Error("Failed to deactivate images in target")
		}
		return
	}

	if err := t.Remove(p.runCtx(), actualOrphanedImages); err != nil {
		logrus.WithError(err).Error("Failed to remove images from target")
	}
}

func (p *Processor) runInformerAsync(informer podInformer, reconcileInterval time.Duration) {
	// p.ctx is written before the informer handlers, retryFailedScans, and reconcileLoop, its only readers, start.
	ctx, cancel := context.WithCancel(context.Background())
	p.ctx = ctx
	stop := make(chan struct{})
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	// cancel is passed as a parameter so gosec (G118) sees it called.
	go func(cancel context.CancelFunc) {
		run := true
		for run {
			sig := <-sigs
			switch sig {
			case syscall.SIGTERM, syscall.SIGINT:
				logrus.Infof("Received signal %s", sig)
				close(stop)
				cancel()
				run = false
			}
		}
	}(cancel)

	go func() {
		if !HasJobImage() {
			for _, t := range p.Targets {
				err := t.Initialize()
				if err != nil {
					logrus.WithError(err).Fatal("Target could not be initialized,")
				}
			}
		}

		logrus.Info("Start pod-informer")
		informer.Run(stop)
		logrus.Info("Pod-informer has stopped")
		os.Exit(0)
	}()
	go func() {
		if !HasJobImage() {
			logrus.Info("Wait for cache to be synced")
			if !cache.WaitForCacheSync(stop, informer.HasSynced) {
				logrus.Fatal("Timed out waiting for the cache to sync")
			}

			logrus.Info("Finished cache sync")
			p.reconcileInformer(informer)

			if reconcileInterval > 0 {
				p.reconcileLoop(informer, reconcileInterval)
			}
		}
	}()

}

// reconcileLoop periodically compares running cluster pods against all targets
// to heal external drift (e.g. projects deactivated or deleted directly in
// Dependency-Track) and clean up any missed orphans.
func (p *Processor) reconcileLoop(informer podInformer, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-p.runCtx().Done():
			return
		case <-ticker.C:
			p.reconcileInformer(informer)
		}
	}
}

func (p *Processor) reconcileInformer(informer podInformer) {
	p.scanMu.Lock()
	defer p.scanMu.Unlock()

	p.reconcilePods(p.collectValidPods(informer))
}

func (p *Processor) reconcilePods(validPods []libk8s.PodInfo) {
	type loadedTarget struct {
		target target.Target
		images []*target.TargetImage
	}

	activeTargets := make([]loadedTarget, 0, len(p.Targets))
	preloaded := make(map[target.Target][]*target.TargetImage, len(p.Targets))
	for _, t := range p.Targets {
		targetImages, err := t.LoadImages(p.runCtx())
		if err != nil {
			logrus.WithError(err).Error("Failed to load images from target")
			continue
		}
		activeTargets = append(activeTargets, loadedTarget{target: t, images: targetImages})
		preloaded[t] = targetImages
	}

	if len(activeTargets) == 0 {
		return
	}

	allTargetsLoaded := len(activeTargets) == len(p.Targets)

	missingPods := make([]libk8s.PodInfo, 0)
	drift := make(map[string]map[target.Target]struct{})
	for _, info := range validPods {
		for _, c := range info.Containers {
			for _, lt := range activeTargets {
				if !target.SupportsDriftDetection(lt.target) {
					// Targets without an inventory (e.g. OCI) can't report external drift on
					// already-processed pods, so skip them once the container is annotated or
					// cached for this namespace. Unannotated pods still need their initial upload.
					alreadyInNs, _ := p.getCachedAttestations(info.PodNamespace, c.Image.ImageID)
					if p.K8s.HasAnnotation(info.Annotations, c) || alreadyInNs {
						continue
					}
				} else {
					expectedNs := ""
					if lt.target.IsNamespaceAware() {
						expectedNs = info.PodNamespace
					}
					if containsImage(lt.images, expectedNs, c.Image.ImageID) {
						continue
					}
				}
				key := podKey(info)
				if drift[key] == nil {
					drift[key] = make(map[target.Target]struct{})
					missingPods = append(missingPods, info)
					logrus.Debugf("Pod %s/%s needs to be analyzed", info.PodNamespace, info.PodName)
				}
				drift[key][lt.target] = struct{}{}
			}
		}
	}

	allImages := collectAllImages(validPods)
	// Reuse preloaded target images for orphan reconciliation when no pods were
	// re-scanned; otherwise reload so newly uploaded images are reflected.
	if len(missingPods) > 0 {
		preloaded = nil
	}
	p.executeSyftScansInternal(missingPods, allImages, drift, preloaded, allTargetsLoaded)
}

func (p *Processor) collectValidPods(informer podInformer) []libk8s.PodInfo {
	pods := informer.GetStore().List()
	validPods := make([]libk8s.PodInfo, 0, len(pods))
	for _, po := range pods {
		pod, ok := po.(*corev1.Pod)
		if !ok {
			continue
		}
		if !p.isNamespaceAllowed(pod.Namespace) {
			logrus.Tracef("Skipping pod %s/%s during sync - namespace not in allowed list", pod.Namespace, pod.Name)
			continue
		}
		validPods = append(validPods, p.K8s.Client.ExtractPodInfos(*pod))
	}
	return validPods
}
