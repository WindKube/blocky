package reconciler

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"blocky/internal/config"
	"blocky/internal/configsrc"
	"blocky/internal/docker"
	"blocky/internal/types"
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

type harness struct {
	r      *Reconciler
	docker *fakeDocker
	labels *configsrc.DockerLabels
}

func newHarness(t *testing.T, dataDir string) *harness {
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
	cfg := config.Config{MaxRulesPerContainer: 16, DataDir: dataDir}
	return &harness{New(cfg, zerolog.Nop(), fd, nil, nil, store, labels), fd, labels}
}

// run feeds c in as the reconciler's view of a running container and
// reconciles everything, as seed and config changes do.
func (h *harness) run(t *testing.T, c docker.Container) {
	t.Helper()
	h.r.running[c.ID] = c
	h.labels.Upsert(c)
	h.r.reconcileAll(t.Context())
}

func (h *harness) wantCalls(t *testing.T, want ...string) {
	t.Helper()
	if !slices.Equal(h.docker.calls, want) {
		t.Fatalf("docker calls = %v, want %v", h.docker.calls, want)
	}
}

// hostNet has a policy but no veth: its PID has no netns to look into.
func hostNet(status string, labels map[string]string) docker.Container {
	return docker.Container{ID: "c1", Name: "web", PID: 1 << 30, Status: status,
		NetworkMode: "host", Labels: labels}
}

var withPolicy = map[string]string{"blocky.enabled": "true", "blocky.allowed-ports": "443"}

func TestUnattachableContainerIsPaused(t *testing.T) {
	h := newHarness(t, t.TempDir())
	h.run(t, hostNet("running", withPolicy))
	h.r.reconcileAll(t.Context())

	if rec, _ := h.r.Get("c1"); rec.Status != "paused:veth-not-found" {
		t.Fatalf("status = %q, want paused:veth-not-found", rec.Status)
	}
	h.wantCalls(t, "pause c1")

	h.run(t, hostNet("paused", nil))
	h.wantCalls(t, "pause c1", "unpause c1")
}

// A restart must not forget what blocky paused: once the policy is gone the
// container is unpaused, even though the new daemon never paused it itself.
func TestPausedContainerSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir)
	h.run(t, hostNet("running", withPolicy))
	h.wantCalls(t, "pause c1")

	h = newHarness(t, dir)
	if !h.r.paused["c1"] {
		t.Fatal("paused set not loaded from state file")
	}
	h.run(t, hostNet("paused", nil))
	h.wantCalls(t, "unpause c1")
	if b, _ := os.ReadFile(filepath.Join(dir, StateFile)); string(b) != `{"paused":[]}` {
		t.Fatalf("state file = %s", b)
	}
}

// A container someone else paused is left paused, and never unpaused by
// blocky.
func TestForeignPausedContainerIsNotAdopted(t *testing.T) {
	h := newHarness(t, t.TempDir())
	h.run(t, hostNet("paused", withPolicy))
	if rec, _ := h.r.Get("c1"); rec.Status != "paused:veth-not-found" || h.r.paused["c1"] {
		t.Fatalf("status = %q, adopted = %v", rec.Status, h.r.paused["c1"])
	}
	h.run(t, hostNet("paused", nil))
	h.wantCalls(t)
}

// Unpaused behind blocky's back (e.g. while it was down): pause again.
func TestExternallyUnpausedContainerIsPausedAgain(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir)
	h.run(t, hostNet("running", withPolicy))
	h = newHarness(t, dir)
	h.run(t, hostNet("running", withPolicy))
	h.wantCalls(t, "pause c1")
}

func TestNoNetworkContainerIsNotPaused(t *testing.T) {
	h := newHarness(t, "")
	c := hostNet("running", map[string]string{"blocky.enabled": "true"})
	c.NetworkMode = "none"
	h.run(t, c)
	if rec, _ := h.r.Get("c1"); rec.Status != "skipped:no-network" {
		t.Fatalf("status = %q", rec.Status)
	}
	h.wantCalls(t)
}

// The container can rewrite its resolv.conf at any time; only the servers
// first seen for its ID are allowed, across daemon restarts too.
func TestResolversPersistAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	conf := []netip.Addr{netip.MustParseAddr("10.0.0.2")}
	read := func(int) ([]netip.Addr, error) { return conf, nil }
	resolvers := func(h *harness) []string {
		rec, _ := h.r.Get("c1")
		return rec.Policy.Resolvers
	}

	h := newHarness(t, dir)
	h.r.readResolvers = read
	h.run(t, hostNet("running", withPolicy))
	if got := resolvers(h); !slices.Equal(got, []string{"10.0.0.2"}) {
		t.Fatalf("resolvers = %v", got)
	}

	conf = []netip.Addr{netip.MustParseAddr("203.0.113.9")}
	for _, restart := range []string{"daemon", "container"} {
		if restart == "daemon" {
			h = newHarness(t, dir)
			h.r.readResolvers = read
		} else {
			h.r.handleEvent(t.Context(), docker.Event{Action: "die", ID: "c1"})
		}
		h.run(t, hostNet("running", withPolicy))
		if got := resolvers(h); !slices.Equal(got, []string{"10.0.0.2"}) {
			t.Fatalf("after %s restart: resolvers = %v, want the first-seen 10.0.0.2", restart, got)
		}
	}

	h.r.handleEvent(t.Context(), docker.Event{Action: "destroy", ID: "c1"})
	if _, ok := newHarness(t, dir).r.resolvers["c1"]; ok {
		t.Fatal("resolvers kept after destroy")
	}
}

type listingDocker struct {
	fakeDocker
	lists  [][]docker.Container
	cancel context.CancelFunc
}

// Events breaks the stream at once, as a Docker restart does.
func (f *listingDocker) Events(context.Context) (<-chan docker.Event, <-chan error) {
	f.calls = append(f.calls, "events")
	errs := make(chan error, 1)
	errs <- errors.New("docker restarted")
	return make(chan docker.Event), errs
}

func (f *listingDocker) List(context.Context) ([]docker.Container, error) {
	f.calls = append(f.calls, "list")
	l := f.lists[0]
	f.lists = f.lists[1:]
	if len(f.lists) == 0 {
		f.cancel()
	}
	return l, nil
}

// Run subscribes before listing, and after the event stream breaks lists
// again and forgets containers that went away in the gap.
func TestRunResyncsAfterEventStreamBreaks(t *testing.T) {
	old := reconnectDelay
	reconnectDelay = 0
	t.Cleanup(func() { reconnectDelay = old })
	h := newHarness(t, t.TempDir())
	ctx, cancel := context.WithCancel(t.Context())
	fd := &listingDocker{cancel: cancel,
		lists: [][]docker.Container{{hostNet("running", withPolicy)}, {}}}
	h.r.docker = fd

	if err := h.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if want := []string{"events", "list", "pause c1", "events", "list"}; !slices.Equal(fd.calls, want) {
		t.Fatalf("docker calls = %v, want %v", fd.calls, want)
	}
	if rec, ok := h.r.Get("c1"); ok {
		t.Fatalf("gone container still recorded: %+v", rec)
	}
}

// A container in another container's netns shares its veth, so it cannot
// get a policy of its own.
func TestSharedNetnsContainerIsPaused(t *testing.T) {
	h := newHarness(t, t.TempDir())
	c := hostNet("running", withPolicy)
	c.NetworkMode = "container:abc"
	h.run(t, c)
	if rec, _ := h.r.Get("c1"); rec.Status != "paused:shared-netns" {
		t.Fatalf("status = %q, want paused:shared-netns", rec.Status)
	}
	h.wantCalls(t, "pause c1")
}

// A failure after attaching to some of a container's veths still records
// them, so the destroy that follows detaches every one.
func TestTrackKeepsPartiallyAttachedIfindexes(t *testing.T) {
	h := newHarness(t, t.TempDir())
	c := hostNet("running", withPolicy)
	h.r.byID[c.ID] = &types.Container{ID: c.ID, Ifindexes: []int{7}}
	h.r.track(c.ID, []int{8, 9})
	h.r.failClosed(t.Context(), c, "docker", true, types.Policy{}, "bpf-attach-failed")
	rec, _ := h.r.Get(c.ID)
	if !slices.Equal(rec.Ifindexes, []int{7, 8, 9}) || rec.Ifindex != 7 {
		t.Fatalf("record = %+v, want ifindexes [7 8 9]", rec)
	}
	if id, ok := h.r.LookupByIfindex(9); !ok || id.ID != c.ID {
		t.Fatalf("ifindex 9 not mapped to %s", c.ID)
	}
}

// In scope all a container without a policy is only observed: one blocky
// cannot attach to is shown as unobservable, never paused.
func TestScopeAllNeverPausesObservedContainers(t *testing.T) {
	for mode, want := range map[string]string{
		"host":          "unobservable:veth-not-found",
		"container:abc": "unobservable:shared-netns",
	} {
		h := newHarness(t, t.TempDir())
		h.r.cfg.Scope = config.ScopeAll
		c := hostNet("running", map[string]string{"app": "x"})
		c.NetworkMode = mode
		h.run(t, c)
		rec, ok := h.r.Get("c1")
		if !ok || rec.Status != want || rec.HasPolicy || !rec.Policy.Observe {
			t.Fatalf("%s: record = %+v, want %s", mode, rec, want)
		}
		h.wantCalls(t)
	}
}

// Labeled scope (the default) leaves containers without a policy alone, and
// so does scope all for blocky itself and for blocky.ignore.
func TestScopeSkipsUnmanagedContainers(t *testing.T) {
	for name, setup := range map[string]func(*harness, *docker.Container){
		"labeled": func(*harness, *docker.Container) {},
		"ignore": func(h *harness, c *docker.Container) {
			h.r.cfg.Scope = config.ScopeAll
			c.Labels = map[string]string{"blocky.ignore": "true"}
		},
		"self": func(h *harness, c *docker.Container) {
			h.r.cfg.Scope = config.ScopeAll
			h.r.self = c.ID
		},
	} {
		h := newHarness(t, t.TempDir())
		c := hostNet("running", nil)
		setup(h, &c)
		h.run(t, c)
		if rec, ok := h.r.Get("c1"); ok {
			t.Fatalf("%s: container recorded: %+v", name, rec)
		}
		h.wantCalls(t)
	}
}

// A policy still fails closed in scope all, even with blocky.ignore; once
// the policy is gone the container is unpaused and only observed.
func TestScopeAllKeepsPolicyContainersFailClosed(t *testing.T) {
	h := newHarness(t, t.TempDir())
	h.r.cfg.Scope = config.ScopeAll
	labels := map[string]string{"blocky.ignore": "true"}
	for k, v := range withPolicy {
		labels[k] = v
	}
	h.run(t, hostNet("running", labels))
	if rec, _ := h.r.Get("c1"); rec.Status != "paused:veth-not-found" || !rec.HasPolicy {
		t.Fatalf("record = %+v, want paused:veth-not-found", rec)
	}
	h.run(t, hostNet("paused", map[string]string{}))
	if rec, _ := h.r.Get("c1"); rec.Status != "unobservable:veth-not-found" || rec.HasPolicy {
		t.Fatalf("record = %+v, want unobservable:veth-not-found", rec)
	}
	h.wantCalls(t, "pause c1", "unpause c1")
}

// A container that loses its policy and then can't be observed must not
// keep enforcing the old policy on the veth it was attached to.
func TestUnobservableContainerIsDetached(t *testing.T) {
	h := newHarness(t, t.TempDir())
	h.r.cfg.Scope = config.ScopeAll
	var detached []int
	h.r.detach = func(ifindex int) error {
		detached = append(detached, ifindex)
		return nil
	}
	h.r.byID["c1"] = &types.Container{ID: "c1", Name: "web", HasPolicy: true, Status: "active", Ifindexes: []int{7}}
	h.r.byIfindex[7] = "c1"
	h.r.setIPsLocked("c1", []string{"172.17.0.9"})
	h.r.byID["c1"].IPs = []string{"172.17.0.9"}
	if c, ok := h.r.LookupByIP("172.17.0.9"); !ok || c.ID != "c1" {
		t.Fatalf("LookupByIP before = %+v, %v", c, ok)
	}
	h.run(t, hostNet("running", nil))
	if _, ok := h.r.LookupByIP("172.17.0.9"); ok {
		t.Fatal("IP of a detached container still mapped")
	}
	rec, _ := h.r.Get("c1")
	if !slices.Equal(detached, []int{7}) || rec.Status != "unobservable:veth-not-found" || len(rec.Ifindexes) != 0 {
		t.Fatalf("detached %v, record %+v", detached, rec)
	}
	if _, ok := h.r.LookupByIfindex(7); ok {
		t.Fatal("ifindex 7 still mapped")
	}
}

// Scope selected observes only containers named in BLOCKY_OBSERVE or
// labelled blocky.observe; the admin's list beats blocky.ignore.
func TestScopeSelectedPicksContainers(t *testing.T) {
	for name, tc := range map[string]struct {
		observe  []string
		labels   map[string]string
		self     bool
		observed bool
	}{
		"unselected":    {labels: map[string]string{"app": "x"}},
		"other name":    {observe: []string{"atlantis"}},
		"by name":       {observe: []string{"web"}, observed: true},
		"by label":      {labels: map[string]string{"blocky.observe": "true"}, observed: true},
		"label off":     {labels: map[string]string{"blocky.observe": "false"}},
		"label ignored": {labels: map[string]string{"blocky.observe": "true", "blocky.ignore": "true"}},
		"name ignored":  {observe: []string{"web"}, labels: map[string]string{"blocky.ignore": "true"}, observed: true},
		"self by name":  {observe: []string{"web"}, self: true},
		"self by label": {labels: map[string]string{"blocky.observe": "true"}, self: true},
	} {
		h := newHarness(t, t.TempDir())
		h.r.cfg.Scope, h.r.cfg.Observe = config.ScopeSelected, tc.observe
		c := hostNet("running", tc.labels)
		if tc.self {
			h.r.self = c.ID
		}
		h.run(t, c)
		rec, ok := h.r.Get("c1")
		if ok != tc.observed {
			t.Fatalf("%s: recorded = %v (%+v), want %v", name, ok, rec, tc.observed)
		}
		if ok && (rec.HasPolicy || !rec.Policy.Observe || rec.Origin != "") {
			t.Fatalf("%s: selected container enrolled: %+v", name, rec)
		}
		h.wantCalls(t)
	}
}

// A selected container blocky can't attach to stays running and is shown
// as unobservable, then is retried and recovers on the next reconcile.
func TestScopeSelectedNeverPauses(t *testing.T) {
	for mode, want := range map[string]string{
		"host":          "unobservable:veth-not-found",
		"container:abc": "unobservable:shared-netns",
	} {
		h := newHarness(t, t.TempDir())
		h.r.cfg.Scope, h.r.cfg.Observe = config.ScopeSelected, []string{"web"}
		c := hostNet("running", nil)
		c.NetworkMode = mode
		h.run(t, c)
		rec, ok := h.r.Get("c1")
		if !ok || rec.Status != want || rec.HasPolicy || !rec.Policy.Observe {
			t.Fatalf("%s: record = %+v, want %s", mode, rec, want)
		}
		h.wantCalls(t)
	}
}

// A selected container that also has a policy is enrolled: it fails closed.
// Losing the policy makes it observed again, and it is unpaused.
func TestScopeSelectedPolicyWins(t *testing.T) {
	h := newHarness(t, t.TempDir())
	h.r.cfg.Scope, h.r.cfg.Observe = config.ScopeSelected, []string{"web"}
	h.run(t, hostNet("running", withPolicy))
	if rec, _ := h.r.Get("c1"); rec.Status != "paused:veth-not-found" || !rec.HasPolicy {
		t.Fatalf("record = %+v, want paused:veth-not-found", rec)
	}
	h.run(t, hostNet("paused", map[string]string{}))
	if rec, _ := h.r.Get("c1"); rec.Status != "unobservable:veth-not-found" || rec.HasPolicy {
		t.Fatalf("record = %+v, want unobservable:veth-not-found", rec)
	}
	h.wantCalls(t, "pause c1", "unpause c1")
}
