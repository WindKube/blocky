// Package reconciler bridges Docker events and the config store to the BPF
// manager.
//
// It tracks running containers, feeds their labels to the Docker config
// source, and attaches the effective policy the store resolves for each
// container name. Store changes (YAML file edits, dashboard writes) trigger a
// resync of every running container.
package reconciler

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"blocky/internal/bpf"
	"blocky/internal/config"
	"blocky/internal/configsrc"
	dnscache "blocky/internal/dns"
	"blocky/internal/docker"
	"blocky/internal/netns"
	"blocky/internal/policy"
	"blocky/internal/types"
	"github.com/rs/zerolog"
)

// Reconciler maintains the registry of attached containers and drives the BPF
// manager from Docker events and config changes.
type Reconciler struct {
	cfg      config.Config
	log      zerolog.Logger
	docker   docker.Client
	bpf      *bpf.Manager
	dnsCache *dnscache.Cache
	store    *configsrc.Store
	labels   *configsrc.DockerLabels
	changes  <-chan struct{}

	// running and paused are only touched from the Run goroutine.
	running map[string]docker.Container
	paused  map[string]bool // containers blocky paused because it cannot filter them
	// statePath persists paused across restarts; empty disables persistence.
	statePath string
	// resolvers are read once per container ID and persisted, so a
	// compromised container cannot add a server by rewriting its resolv.conf
	// and waiting for a daemon or container restart.
	resolvers     map[string][]string
	readResolvers func(pid int) ([]netip.Addr, error)
	// prunedRestored is set once links restored from pins were checked.
	prunedRestored bool
	// self is blocky's own container ID, never observed.
	self   string
	detach func(ifindex int) error

	mu        sync.RWMutex
	byID      map[string]*types.Container
	byIfindex map[int]string    // ifindex -> container ID
	byIP      map[string]string // Docker network IP -> attached container ID
}

// New builds a Reconciler. dnsCache may be nil — when supplied, its per-container
// entries are forgotten on detach so a recycled ifindex never surfaces a stale
// IP→domain mapping from a previous container. labels must be one of store's
// sources.
func New(cfg config.Config, log zerolog.Logger, dc docker.Client, bm *bpf.Manager,
	dnsCache *dnscache.Cache, store *configsrc.Store, labels *configsrc.DockerLabels) *Reconciler {
	r := &Reconciler{
		cfg:           cfg,
		log:           log,
		docker:        dc,
		bpf:           bm,
		dnsCache:      dnsCache,
		store:         store,
		labels:        labels,
		changes:       store.Subscribe(),
		running:       map[string]docker.Container{},
		paused:        map[string]bool{},
		resolvers:     map[string][]string{},
		readResolvers: netns.Resolvers,
		self:          docker.SelfID(),
		byID:          map[string]*types.Container{},
		byIfindex:     map[int]string{},
		byIP:          map[string]string{},
	}
	if bm != nil {
		r.detach = bm.Detach
	}
	if cfg.DataDir != "" {
		r.statePath = filepath.Join(cfg.DataDir, StateFile)
		st, err := loadState(r.statePath)
		if err != nil {
			log.Error().Err(err).Str("path", r.statePath).Msg("reading reconciler state failed; starting empty")
		}
		for _, id := range st.Paused {
			r.paused[id] = true
		}
		for id, rs := range st.Resolvers {
			r.resolvers[id] = rs
		}
	}
	return r
}

func (r *Reconciler) saveState() {
	if r.statePath == "" {
		return
	}
	st := state{Paused: []string{}, Resolvers: r.resolvers}
	for id := range r.paused {
		st.Paused = append(st.Paused, id)
	}
	slices.Sort(st.Paused)
	if err := saveState(r.statePath, st); err != nil {
		r.log.Error().Err(err).Str("path", r.statePath).Msg("writing reconciler state failed")
	}
}

var reconnectDelay = 2 * time.Second

// Run blocks until ctx is canceled. It subscribes to Docker events before
// listing containers, so a container started during the list is not missed,
// and lists again after every reconnect, since events in the gap are lost.
func (r *Reconciler) Run(ctx context.Context) error {
	for {
		err := r.syncAndWatch(ctx)
		if ctx.Err() != nil {
			return nil
		}
		r.log.Error().Err(err).Msg("docker sync failed; reconnecting")
		select {
		case <-time.After(reconnectDelay):
		case <-ctx.Done():
			return nil
		}
	}
}

func (r *Reconciler) syncAndWatch(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events, errs := r.docker.Events(ctx)
	if err := r.seed(ctx); err != nil {
		return err
	}
	return r.consumeEvents(ctx, events, errs)
}

// seed makes the registry match the running containers: it is the initial
// sync and the resync after the event stream broke.
func (r *Reconciler) seed(ctx context.Context) error {
	containers, err := r.docker.List(ctx)
	if err != nil {
		return fmt.Errorf("docker list: %w", err)
	}
	r.log.Info().Int("count", len(containers)).Msg("syncing running containers")
	r.running = map[string]docker.Container{}
	for _, c := range containers {
		r.running[c.ID] = c
	}
	for _, rec := range r.Snapshot() {
		if _, ok := r.running[rec.ID]; !ok {
			r.applyDetach(rec.ID)
		}
	}
	// A container blocky paused that is gone or stopped is not paused any more.
	for id := range r.paused {
		if c, ok := r.running[id]; !ok || c.Status != "paused" {
			delete(r.paused, id)
		}
	}
	// Forget resolvers of containers destroyed while blocky was down; a
	// stopped container keeps its entry for when it starts again.
	for id := range r.resolvers {
		if _, ok := r.running[id]; ok {
			continue
		}
		if _, err := r.docker.Inspect(ctx, id); docker.IsNotFound(err) {
			delete(r.resolvers, id)
		}
	}
	r.saveState()
	r.labels.Set(containers)
	r.reconcileAll(ctx)
	r.dropUnclaimedLinks()
	return nil
}

// dropUnclaimedLinks detaches what a previous daemon left attached for
// containers that are gone or no longer have a policy. Only after the first
// sync: until then the restored links keep enforcing.
func (r *Reconciler) dropUnclaimedLinks() {
	if r.bpf == nil || r.prunedRestored {
		return
	}
	r.prunedRestored = true
	for _, ifindex := range r.bpf.Restored() {
		if _, ok := r.LookupByIfindex(ifindex); ok {
			continue
		}
		if err := r.bpf.Detach(ifindex); err != nil {
			r.log.Error().Err(err).Int("ifindex", ifindex).Msg("detaching an unclaimed restored link failed")
		}
	}
}

func (r *Reconciler) consumeEvents(ctx context.Context, events <-chan docker.Event, errs <-chan error) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.changes:
			r.reconcileAll(ctx)
		case e, ok := <-events:
			if !ok {
				return errors.New("docker events channel closed")
			}
			r.handleEvent(ctx, e)
		case err, ok := <-errs:
			if !ok {
				return errors.New("docker errors channel closed")
			}
			return err
		}
	}
}

func (r *Reconciler) handleEvent(ctx context.Context, e docker.Event) {
	switch e.Action {
	case "start", "unpause", "update":
		if e.Action == "unpause" && r.paused[e.ID] {
			delete(r.paused, e.ID)
			r.saveState()
		}
		c, err := r.docker.Inspect(ctx, e.ID)
		if err != nil {
			r.log.Warn().Err(err).Str("id", e.ID).Str("action", e.Action).Msg("inspect failed")
			return
		}
		r.running[c.ID] = c
		r.labels.Upsert(c)
		r.reconcile(ctx, c)
	case "network-connect", "network-disconnect":
		if _, ok := r.running[e.ID]; !ok {
			return
		}
		c, err := r.docker.Inspect(ctx, e.ID)
		if err != nil {
			r.log.Warn().Err(err).Str("id", e.ID).Str("action", e.Action).Msg("inspect failed")
			return
		}
		r.running[c.ID] = c
		r.reconcile(ctx, c)
	case "die", "destroy":
		delete(r.running, e.ID)
		_, known := r.resolvers[e.ID]
		if e.Action == "destroy" {
			delete(r.resolvers, e.ID)
		}
		if r.paused[e.ID] || (known && e.Action == "destroy") {
			delete(r.paused, e.ID)
			r.saveState()
		}
		r.labels.Remove(e.ID)
		r.applyDetach(e.ID)
	}
}

func (r *Reconciler) reconcileAll(ctx context.Context) {
	for _, c := range r.running {
		r.reconcile(ctx, c)
	}
}

// observes reports whether a container no source defines is still watched,
// never blocky itself. Scope all takes every container without
// blocky.ignore; scope selected those named in BLOCKY_OBSERVE (the admin's
// list beats blocky.ignore) or labelled blocky.observe without
// blocky.ignore.
func (r *Reconciler) observes(c docker.Container) bool {
	if c.ID == r.self {
		return false
	}
	ignored := policy.IsEnabled(c.Labels[policy.LabelKeyIgnore])
	switch r.cfg.Scope {
	case config.ScopeAll:
		return !ignored
	case config.ScopeSelected:
		return slices.Contains(r.cfg.Observe, c.Name) ||
			(!ignored && policy.IsEnabled(c.Labels[policy.LabelKeyObserve]))
	}
	return false
}

// reconcile applies the effective policy for one running container. A
// container no source defines is attached observe-only when observes says so
// and not managed at all otherwise (no record, no BPF). A policy that cannot be
// applied quarantines the container instead of leaving it unfiltered, and a
// container with a policy the BPF program cannot be attached to is paused.
// An observed container is never quarantined or paused.
func (r *Reconciler) reconcile(ctx context.Context, c docker.Container) {
	obj, enrolled := r.store.Resolve(c.Name)
	if !enrolled && !r.observes(c) {
		r.applyDetach(c.ID)
		r.resume(ctx, c)
		return
	}
	origin := string(obj.Origin)

	if c.PID <= 0 {
		r.log.Warn().Str("container", c.ID).Msg("container has no PID; skipping")
		r.applyDetach(c.ID)
		r.record(c, origin, false, types.Policy{}, "skipped:no-pid")
		return
	}

	status, pol := "observed", types.Policy{Observe: true}
	var err error
	if enrolled {
		status = "active"
		pol, err = obj.Policy(r.cfg.MaxRulesPerContainer)
	}
	if err != nil {
		status = "quarantined:invalid-config"
		if obj.Origin == configsrc.OriginDocker {
			status = "quarantined:invalid-label"
		}
		r.log.Warn().Err(err).Str("container", c.ID).Str("origin", origin).
			Msg("invalid policy; quarantining")
		pol = types.Policy{}
	}
	if status == "active" {
		pol.Resolvers = r.containerResolvers(c)
	}
	// Observed containers get their exposed ports too, so replies to inbound
	// connections pass via ct instead of each emitting a flow; past the cap
	// they go without rather than becoming unobservable.
	if status == "active" || (status == "observed" && len(c.ExposedPorts) <= bpf.MaxInbound) {
		pol.Inbound = c.ExposedPorts
	}

	if c.NetworkMode == "none" {
		r.record(c, origin, enrolled, pol, "skipped:no-network")
		r.resume(ctx, c)
		return
	}
	// Containers sharing a netns share its veth and so its policy.
	if strings.HasPrefix(c.NetworkMode, "container:") {
		r.failClosed(ctx, c, origin, enrolled, pol, "shared-netns")
		return
	}
	ifindexes, err := netns.FindHostVeths(c.PID)
	if err != nil {
		reason := "veth-not-found"
		if errors.Is(err, netns.ErrUnfilterable) {
			reason = "unfilterable-interface"
		}
		r.log.Warn().Err(err).Str("container", c.ID).Bool("enrolled", enrolled).Msg("veth lookup failed")
		r.failClosed(ctx, c, origin, enrolled, pol, reason)
		return
	}
	cur, known := r.Get(c.ID)
	if known && cur.PID == c.PID && cur.Status == status && cur.Origin == origin &&
		reflect.DeepEqual(cur.Policy, pol) && slices.Equal(cur.Ifindexes, ifindexes) {
		return
	}
	if status == "active" || status == "observed" {
		for _, ifindex := range ifindexes {
			if err := r.bpf.Attach(ifindex, pol); err != nil {
				r.log.Error().Err(err).Str("container", c.ID).Int("ifindex", ifindex).
					Bool("enrolled", enrolled).Msg("bpf attach failed")
				if !enrolled {
					r.track(c.ID, ifindexes)
					r.failClosed(ctx, c, origin, false, pol, "bpf-attach-failed")
					return
				}
				status = "quarantined:bpf-attach-failed"
				break
			}
		}
	}
	if strings.HasPrefix(status, "quarantined") {
		for _, ifindex := range ifindexes {
			if err := r.bpf.Quarantine(ifindex); err != nil {
				r.log.Error().Err(err).Str("container", c.ID).Int("ifindex", ifindex).
					Msg("bpf quarantine failed; pausing")
				r.track(c.ID, ifindexes)
				r.failClosed(ctx, c, origin, true, pol, "bpf-attach-failed")
				return
			}
		}
	}
	r.resume(ctx, c)
	for _, old := range cur.Ifindexes {
		if !slices.Contains(ifindexes, old) {
			r.detachIfindex(c.ID, old)
		}
	}

	r.mu.Lock()
	r.setIPsLocked(c.ID, c.IPs)
	r.byID[c.ID] = &types.Container{
		ID:        c.ID,
		Name:      c.Name,
		Image:     c.Image,
		HasPolicy: enrolled,
		Policy:    pol,
		Origin:    origin,
		Ifindex:   ifindexes[0],
		Ifindexes: ifindexes,
		IPs:       c.IPs,
		Status:    status,
		PID:       c.PID,
		CreatedAt: c.Created,
		UpdatedAt: time.Now(),
	}
	for _, ifindex := range ifindexes {
		r.byIfindex[ifindex] = c.ID
	}
	r.mu.Unlock()

	r.log.Info().Str("container", c.ID).Str("name", c.Name).Ints("ifindexes", ifindexes).
		Str("origin", origin).Str("status", status).Strs("exact", pol.Exact).
		Strs("suffix", pol.Suffix).Uints16("ports", pol.Ports).Strs("cidrs", pol.CIDRs).Msg("attached")
}

// containerResolvers returns the DNS servers c may query. A read failure
// leaves the list empty (DNS denied) and is retried on the next reconcile.
func (r *Reconciler) containerResolvers(c docker.Container) []string {
	if rs, ok := r.resolvers[c.ID]; ok {
		return rs
	}
	addrs, err := r.readResolvers(c.PID)
	if err != nil {
		r.log.Warn().Err(err).Str("container", c.ID).Msg("reading resolv.conf failed; DNS denied")
		return nil
	}
	rs := []string{}
	for _, a := range addrs {
		rs = append(rs, a.String())
	}
	r.resolvers[c.ID] = rs
	r.saveState()
	return rs
}

// failClosed pauses a container that has a policy but cannot be filtered
// (e.g. host networking), so it never runs unfiltered. Only if the pause
// itself fails is the container left running, with a failed:* status. A
// container someone else paused stays paused but is not adopted, so blocky
// never unpauses it. A container without a policy (enrolled false) is
// detached, so no earlier policy stays enforced, and marked unobservable.
func (r *Reconciler) failClosed(ctx context.Context, c docker.Container, origin string, enrolled bool, pol types.Policy, reason string) {
	if !enrolled {
		r.applyDetach(c.ID)
		r.resume(ctx, c)
		r.record(c, origin, false, pol, "unobservable:"+reason)
		return
	}
	if c.Status != "paused" {
		if err := r.docker.Pause(ctx, c.ID); err != nil {
			r.log.Error().Err(err).Str("container", c.ID).Msg("pause failed; container runs UNFILTERED")
			r.record(c, origin, true, pol, "failed:"+reason)
			return
		}
		r.setStatus(c.ID, "paused")
		r.paused[c.ID] = true
		r.saveState()
	}
	r.record(c, origin, true, pol, "paused:"+reason)
}

// resume unpauses a container blocky paused once it no longer has to.
func (r *Reconciler) resume(ctx context.Context, c docker.Container) {
	if !r.paused[c.ID] {
		return
	}
	if c.Status == "paused" {
		if err := r.docker.Unpause(ctx, c.ID); err != nil {
			r.log.Error().Err(err).Str("container", c.ID).Msg("unpause failed")
			return
		}
		r.setStatus(c.ID, "running")
		r.log.Info().Str("container", c.ID).Msg("unpaused")
	}
	delete(r.paused, c.ID)
	r.saveState()
}

// setStatus keeps the cached container state in step with what blocky did,
// so the next reconcile does not pause or unpause twice.
func (r *Reconciler) setStatus(id, status string) {
	if c, ok := r.running[id]; ok {
		c.Status = status
		r.running[id] = c
	}
}

// track adds ifindexes to id's record before a failure path records it, so
// a program attached to some of them is still detached later.
func (r *Reconciler) track(id string, ifindexes []int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.byID[id]
	if !ok {
		rec = &types.Container{ID: id}
		r.byID[id] = rec
	}
	for _, ifindex := range ifindexes {
		if !slices.Contains(rec.Ifindexes, ifindex) {
			rec.Ifindexes = append(rec.Ifindexes, ifindex)
		}
		r.byIfindex[ifindex] = id
	}
}

func (r *Reconciler) applyDetach(id string) {
	r.mu.Lock()
	r.setIPsLocked(id, nil)
	rec, ok := r.byID[id]
	delete(r.byID, id)
	r.mu.Unlock()
	if !ok {
		return
	}
	for _, ifindex := range rec.Ifindexes {
		r.detachIfindex(id, ifindex)
	}
}

// detachIfindex removes the program and policy from one host-side veth. The
// veth is often gone already (container died, network disconnected).
func (r *Reconciler) detachIfindex(id string, ifindex int) {
	r.mu.Lock()
	if r.byIfindex[ifindex] == id {
		delete(r.byIfindex, ifindex)
	}
	r.mu.Unlock()
	if err := r.detach(ifindex); err != nil {
		r.log.Error().Err(err).Str("container", id).Int("ifindex", ifindex).
			Msg("bpf detach failed")
		return
	}
	if r.dnsCache != nil {
		r.dnsCache.Forget(ifindex)
	}
	r.log.Info().Str("container", id).Int("ifindex", ifindex).Msg("detached")
}

func (r *Reconciler) record(c docker.Container, origin string, hasPolicy bool, p types.Policy, status string) {
	r.mu.Lock()
	r.setIPsLocked(c.ID, nil)
	// Keep a previous attachment's ifindexes so a later detach still clears them.
	var ifindexes []int
	if old, ok := r.byID[c.ID]; ok {
		ifindexes = old.Ifindexes
	}
	r.byID[c.ID] = &types.Container{
		ID:        c.ID,
		Name:      c.Name,
		Image:     c.Image,
		HasPolicy: hasPolicy,
		Policy:    p,
		Origin:    origin,
		Ifindexes: ifindexes,
		Status:    status,
		PID:       c.PID,
		CreatedAt: c.Created,
		UpdatedAt: time.Now(),
	}
	if len(ifindexes) > 0 {
		r.byID[c.ID].Ifindex = ifindexes[0]
	}
	r.mu.Unlock()
}

// LookupByIfindex implements tap.Registry.
func (r *Reconciler) LookupByIfindex(ifindex int) (types.Container, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.byIfindex[ifindex]
	if !ok {
		return types.Container{}, false
	}
	rec, ok := r.byID[id]
	if !ok {
		return types.Container{}, false
	}
	return *rec, true
}

// setIPsLocked makes ips the Docker network IPs indexed for id. Only attached
// containers are indexed; record and detach pass nil. Caller holds r.mu.
func (r *Reconciler) setIPsLocked(id string, ips []string) {
	if old, ok := r.byID[id]; ok {
		for _, ip := range old.IPs {
			if r.byIP[ip] == id {
				delete(r.byIP, ip)
			}
		}
	}
	for _, ip := range ips {
		r.byIP[ip] = id
	}
}

// LookupByIP returns the attached container that owns ip on a Docker network.
// The graph calls it for every flow event under the tap hub's lock.
func (r *Reconciler) LookupByIP(ip string) (types.Container, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.byID[r.byIP[ip]]
	if !ok {
		return types.Container{}, false
	}
	return *rec, true
}

// Snapshot returns a copy of every known container record. Used by the API.
func (r *Reconciler) Snapshot() []types.Container {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]types.Container, 0, len(r.byID))
	for _, c := range r.byID {
		out = append(out, *c)
	}
	return out
}

// Get returns one container's record by ID.
func (r *Reconciler) Get(id string) (types.Container, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.byID[id]
	if !ok {
		return types.Container{}, false
	}
	return *c, true
}
