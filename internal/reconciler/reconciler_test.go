package reconciler

import (
	"context"
	"slices"
	"testing"

	"blocky/internal/config"
	"blocky/internal/configsrc"
	"blocky/internal/docker"
	"github.com/rs/zerolog"
)

type fakeDocker struct {
	docker.Client
	calls []string
}

func (f *fakeDocker) Pause(_ context.Context, id string) error {
	f.calls = append(f.calls, "pause "+id)
	return nil
}

func (f *fakeDocker) Unpause(_ context.Context, id string) error {
	f.calls = append(f.calls, "unpause "+id)
	return nil
}

func newTestReconciler(t *testing.T) (*Reconciler, *fakeDocker, *configsrc.DockerLabels) {
	t.Helper()
	labels := configsrc.NewDockerLabels()
	store, err := configsrc.NewStore(zerolog.Nop(), 16, labels)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	fd := &fakeDocker{}
	r := New(config.Config{MaxRulesPerContainer: 16}, zerolog.Nop(), fd, nil, nil, store, labels)
	return r, fd, labels
}

// A container with a policy but no veth (host network, or a PID whose netns
// has no eth0) must be paused, not left running unfiltered.
func TestUnattachableContainerIsPaused(t *testing.T) {
	r, fd, labels := newTestReconciler(t)
	ctx := t.Context()
	c := docker.Container{
		ID: "c1", Name: "web", PID: 1 << 30, Status: "running", NetworkMode: "host",
		Labels: map[string]string{"blocky.enabled": "true", "blocky.allowed-ports": "443"},
	}
	labels.Upsert(c)
	r.reconcile(ctx, c)
	r.reconcile(ctx, c)

	rec, ok := r.Get("c1")
	if !ok || rec.Status != "paused:veth-not-found" {
		t.Fatalf("status = %q, want paused:veth-not-found", rec.Status)
	}
	if want := []string{"pause c1"}; !slices.Equal(fd.calls, want) {
		t.Fatalf("calls = %v, want %v", fd.calls, want)
	}

	// Policy removed: blocky unpauses what it paused.
	c.Labels = nil
	labels.Upsert(c)
	r.reconcile(ctx, c)
	if want := []string{"pause c1", "unpause c1"}; !slices.Equal(fd.calls, want) {
		t.Fatalf("calls = %v, want %v", fd.calls, want)
	}
}

func TestAlreadyPausedContainerIsAdopted(t *testing.T) {
	r, fd, labels := newTestReconciler(t)
	c := docker.Container{
		ID: "c1", Name: "web", PID: 1 << 30, Status: "paused",
		Labels: map[string]string{"blocky.enabled": "true"},
	}
	labels.Upsert(c)
	r.reconcile(t.Context(), c)
	if len(fd.calls) != 0 || !r.paused["c1"] {
		t.Fatalf("calls = %v, paused = %v; want no call and adopted", fd.calls, r.paused["c1"])
	}
}

func TestNoNetworkContainerIsNotPaused(t *testing.T) {
	r, fd, labels := newTestReconciler(t)
	c := docker.Container{
		ID: "c1", Name: "web", PID: 1 << 30, Status: "running", NetworkMode: "none",
		Labels: map[string]string{"blocky.enabled": "true"},
	}
	labels.Upsert(c)
	r.reconcile(t.Context(), c)
	if rec, _ := r.Get("c1"); rec.Status != "skipped:no-network" || len(fd.calls) != 0 {
		t.Fatalf("status = %q, calls = %v", rec.Status, fd.calls)
	}
}
