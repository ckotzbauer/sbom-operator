package processor

import (
	"testing"
	"time"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func terminated(name string, finished time.Time) corev1.ContainerStatus {
	return corev1.ContainerStatus{
		Name:  name,
		State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(finished)}},
	}
}

func containerInfo(name string) []*libk8s.ContainerInfo {
	return []*libk8s.ContainerInfo{{Name: name, Image: &liboci.RegistryImage{ImageID: "sha256:" + name}}}
}

func TestContainerStopTimesByImage(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	older := past.Add(-10 * time.Minute)
	deletion := func(ts time.Time) *metav1.Time { m := metav1.NewTime(ts); return &m }

	t.Run("deleted pod: latest FinishedAt of the image's containers only", func(t *testing.T) {
		pod := &corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{
			terminated("a", older), terminated("a2", past), terminated("other", time.Now().Add(-time.Minute)),
		}}}
		containers := []*libk8s.ContainerInfo{
			{Name: "a", Image: &liboci.RegistryImage{ImageID: "sha256:x"}},
			{Name: "a2", Image: &liboci.RegistryImage{ImageID: "sha256:x"}},
		}
		got := containerStopTimesByImage(pod, containers, true)
		assert.Equal(t, map[string]time.Time{"sha256:x": past}, got)
	})

	t.Run("deleted pod without terminated state falls back to DeletionTimestamp", func(t *testing.T) {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: deletion(past)}}
		got := containerStopTimesByImage(pod, containerInfo("a"), true)
		assert.Equal(t, past, got["sha256:a"])
	})

	t.Run("early-terminated init container does not shorten the running app container", func(t *testing.T) {
		initDone := past.Add(-6 * time.Hour)
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: deletion(past)},
			Status: corev1.PodStatus{
				InitContainerStatuses: []corev1.ContainerStatus{terminated("migrate", initDone)},
				// force delete / eviction: app is still reported as running
				ContainerStatuses: []corev1.ContainerStatus{{Name: "app", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}},
			},
		}
		containers := []*libk8s.ContainerInfo{
			{Name: "migrate", Image: &liboci.RegistryImage{ImageID: "sha256:migrate"}},
			{Name: "app", Image: &liboci.RegistryImage{ImageID: "sha256:app"}},
		}
		got := containerStopTimesByImage(pod, containers, true)
		assert.Equal(t, initDone, got["sha256:migrate"])
		assert.Equal(t, past, got["sha256:app"], "app must end at the pod's deletion, not at the init container's end")
	})

	t.Run("same image in a terminated and a still running container uses the fallback", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: deletion(past)},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{
				terminated("a", older),
				{Name: "b", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			}},
		}
		containers := []*libk8s.ContainerInfo{
			{Name: "a", Image: &liboci.RegistryImage{ImageID: "sha256:same"}},
			{Name: "b", Image: &liboci.RegistryImage{ImageID: "sha256:same"}},
		}
		assert.Equal(t, past, containerStopTimesByImage(pod, containers, true)["sha256:same"])
	})

	t.Run("in-place image update uses LastTerminationState", func(t *testing.T) {
		pod := &corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
			Name:                 "a",
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(past)}},
			State:                corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(older)}},
		}}}}
		assert.Equal(t, past, containerStopTimesByImage(pod, containerInfo("a"), false)["sha256:a"])
	})

	t.Run("unknown is absent", func(t *testing.T) {
		assert.Empty(t, containerStopTimesByImage(&corev1.Pod{}, containerInfo("a"), true))
		assert.Empty(t, containerStopTimesByImage(&corev1.Pod{}, containerInfo("a"), false))
	})

	t.Run("never in the future", func(t *testing.T) {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: deletion(time.Now().Add(30 * time.Second))}} // grace deadline
		got := containerStopTimesByImage(pod, containerInfo("a"), true)["sha256:a"]
		assert.False(t, got.IsZero())
		assert.False(t, got.After(time.Now()))
	})
}

func TestHandleOrphanImages_NonNamespaceAwareKeepsLatestRemovedAt(t *testing.T) {
	prevConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = prevConfig })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}
	early := time.Now().Add(-2 * time.Hour).UTC()
	late := early.Add(time.Hour)

	mt := &mockTarget{namespaceAware: false}
	p := &Processor{}
	a := newTargetImg("sha256:111", "ns-a")
	a.RemovedAt = early
	b := newTargetImg("sha256:111", "ns-b")
	b.RemovedAt = late
	p.handleOrphanImages(mt, []*target.TargetImage{a, b})

	assert.Len(t, mt.removedImages, 1)
	assert.Equal(t, late, mt.removedImages[0].RemovedAt)
	assert.Equal(t, early, a.RemovedAt, "input must not be modified")
}
