package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"blocky/internal/netns"
	"blocky/internal/policy"
	"blocky/internal/types"
	"github.com/cilium/ebpf"
	"github.com/rs/zerolog"
)

const (
	modePass       uint8 = 0
	modeDeny       uint8 = 1
	modeQuarantine uint8 = 2
)

// policyMap is the subset of *ebpf.Map the policy writer uses.
type policyMap interface {
	Update(key, value any, flags ebpf.MapUpdateFlags) error
	Delete(key any) error
}

// generation records what was written under one gen, so it can be deleted
// without iterating the maps.
type generation struct {
	gen       uint32
	exact     int
	suffix    int
	ports     []uint16
	resolvers []uint32
}

// policyTable writes per-interface policies so the BPF program never sees a
// half-written one: rules go under a fresh gen, policy_meta[ifindex] is
// flipped to it in one element update, and only then is the old gen deleted.
// Gens come from one counter and are never reused, so ct entries cached under
// an old policy (or an earlier container on a recycled ifindex) miss.
type policyTable struct {
	log                                   zerolog.Logger
	meta, exact, suffix, ports, resolvers policyMap

	mu      sync.Mutex
	lastGen uint32
	live    map[uint32]generation // ifindex -> gen policy_meta points at
}

func newPolicyTable(log zerolog.Logger, meta, exact, suffix, ports, resolvers policyMap) *policyTable {
	return &policyTable{
		log: log, meta: meta, exact: exact, suffix: suffix, ports: ports, resolvers: resolvers,
		live: map[uint32]generation{},
	}
}

// write installs p for ifindex. quarantine installs a drop-all policy instead
// and ignores p. On error the previously live policy stays in force.
func (t *policyTable) write(ifindex uint32, p types.Policy, quarantine bool) error {
	if quarantine {
		p = types.Policy{}
	}
	if len(p.Exact) > policy.MaxRulesPerKind || len(p.Suffix) > policy.MaxRulesPerKind {
		return fmt.Errorf("too many rules: %d exact, %d suffix (max %d each)",
			len(p.Exact), len(p.Suffix), policy.MaxRulesPerKind)
	}
	if len(p.Ports) > policy.MaxPorts {
		return fmt.Errorf("too many ports: %d (max %d)", len(p.Ports), policy.MaxPorts)
	}
	if len(p.Resolvers) > netns.MaxResolvers {
		return fmt.Errorf("too many resolvers: %d (max %d)", len(p.Resolvers), netns.MaxResolvers)
	}
	var resolvers []uint32
	for _, s := range p.Resolvers {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return fmt.Errorf("resolver %q: not an IPv4 address", s)
		}
		b := a.As4()
		// Network byte order, as the program reads iphdr->daddr.
		resolvers = append(resolvers, binary.LittleEndian.Uint32(b[:]))
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	t.lastGen++
	next := generation{gen: t.lastGen, ports: slices.Clone(p.Ports), resolvers: resolvers}
	if err := t.writeGen(&next, p); err != nil {
		return errors.Join(err, t.deleteGen(next))
	}
	meta := buildMeta(p, quarantine, next.gen)
	if err := t.meta.Update(&ifindex, &meta, ebpf.UpdateAny); err != nil {
		return errors.Join(fmt.Errorf("policy_meta: %w", err), t.deleteGen(next))
	}
	prev, ok := t.live[ifindex]
	t.live[ifindex] = next
	if ok {
		t.dropGen(ifindex, prev)
	}
	return nil
}

// clear removes ifindex's policy: meta first, so the program passes before
// the rules disappear.
func (t *policyTable) clear(ifindex uint32) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.meta.Delete(&ifindex); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("delete policy_meta: %w", err)
	}
	if prev, ok := t.live[ifindex]; ok {
		delete(t.live, ifindex)
		t.dropGen(ifindex, prev)
	}
	return nil
}

// writeGen fills next's counters as it goes so a partial write can be undone.
func (t *policyTable) writeGen(next *generation, p types.Policy) error {
	for i, name := range p.Exact {
		k := blockyBPFRuleKeyT{Gen: next.gen, Idx: uint8(i)}
		v := buildRuleVal(name)
		if err := t.exact.Update(&k, &v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("policy_exact[%d]: %w", i, err)
		}
		next.exact = i + 1
	}
	for i, name := range p.Suffix {
		k := blockyBPFRuleKeyT{Gen: next.gen, Idx: uint8(i)}
		v := buildRuleVal(name)
		if err := t.suffix.Update(&k, &v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("policy_suffix[%d]: %w", i, err)
		}
		next.suffix = i + 1
	}
	for _, port := range p.Ports {
		k := blockyBPFPortKeyT{Gen: next.gen, Port: port}
		v := uint8(1)
		if err := t.ports.Update(&k, &v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("policy_ports[%d]: %w", port, err)
		}
	}
	for _, ip := range next.resolvers {
		k := blockyBPFResolverKeyT{Gen: next.gen, Ip: ip}
		v := uint8(1)
		if err := t.resolvers.Update(&k, &v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("policy_resolvers: %w", err)
		}
	}
	return nil
}

func (t *policyTable) deleteGen(g generation) error {
	var errs []error
	del := func(m policyMap, k any, what string) {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("delete %s: %w", what, err))
		}
	}
	for i := 0; i < g.exact; i++ {
		del(t.exact, &blockyBPFRuleKeyT{Gen: g.gen, Idx: uint8(i)}, fmt.Sprintf("policy_exact[%d]", i))
	}
	for i := 0; i < g.suffix; i++ {
		del(t.suffix, &blockyBPFRuleKeyT{Gen: g.gen, Idx: uint8(i)}, fmt.Sprintf("policy_suffix[%d]", i))
	}
	for _, port := range g.ports {
		del(t.ports, &blockyBPFPortKeyT{Gen: g.gen, Port: port}, fmt.Sprintf("policy_ports[%d]", port))
	}
	for _, ip := range g.resolvers {
		del(t.resolvers, &blockyBPFResolverKeyT{Gen: g.gen, Ip: ip}, "policy_resolvers")
	}
	return errors.Join(errs...)
}

// dropGen deletes a gen nothing points at any more. A failure only leaks map
// entries the program can no longer reach, so it is logged, not returned.
func (t *policyTable) dropGen(ifindex uint32, g generation) {
	if err := t.deleteGen(g); err != nil {
		t.log.Warn().Err(err).Uint32("ifindex", ifindex).Uint32("gen", g.gen).
			Msg("leaked entries of a replaced policy generation")
	}
}

func buildMeta(p types.Policy, quarantine bool, gen uint32) blockyBPFPolicyMetaT {
	meta := blockyBPFPolicyMetaT{
		Mode:     modeDeny,
		N_exact:  uint8(len(p.Exact)),
		N_suffix: uint8(len(p.Suffix)),
		N_ports:  uint8(len(p.Ports)),
		Gen:      gen,
	}
	switch {
	case quarantine:
		meta.Mode = modeQuarantine
	case !p.IsActive():
		meta.Mode = modePass
	}
	if p.Observe && !quarantine {
		meta.Observe = 1
	}
	return meta
}

func buildRuleVal(name string) blockyBPFRuleValT {
	var v blockyBPFRuleValT
	n := min(len(name), len(v.Name))
	// Name is []int8 in the generated bindings (signed char in C).
	for i := 0; i < n; i++ {
		v.Name[i] = int8(name[i])
	}
	v.Len = uint16(n)
	return v
}
