package bpf

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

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

	// MaxInbound mirrors MAX_INBOUND in blocky.c.
	MaxInbound = 64

	// genDeny mirrors GEN_DENY: deny rules are keyed by gen | genDeny.
	genDeny uint32 = 0x80000000
)

// policyMap is the subset of *ebpf.Map the policy writer uses.
type policyMap interface {
	Update(key, value any, flags ebpf.MapUpdateFlags) error
	Delete(key any) error
}

// generation records what was written under one gen, so it can be deleted
// without iterating the maps and an identical rewrite can be skipped.
type generation struct {
	gen        uint32
	exact      int // entries written so far, for deleteGen
	suffix     int
	denyExact  int
	denySuffix int
	ports      []uint16
	denyPorts  []uint16
	resolvers  []uint32
	inbound    []blockyBPFInboundKeyT
	cidrs      []blockyBPFCidrKeyT // Gen is gen
	denyCIDRs  []blockyBPFCidrKeyT // Gen is gen | genDeny

	// The policy itself, to compare with a rewrite. ports, resolvers,
	// inbound and cidrs are sorted; meta.Gen is gen.
	exactNames, suffixNames         []string
	denyExactNames, denySuffixNames []string
	meta                            blockyBPFPolicyMetaT
}

func sortCIDRs(c []blockyBPFCidrKeyT) {
	slices.SortFunc(c, func(a, b blockyBPFCidrKeyT) int {
		return cmp.Or(cmp.Compare(a.Ip, b.Ip), cmp.Compare(a.Prefixlen, b.Prefixlen))
	})
}

func (g *generation) sortSets() {
	slices.Sort(g.ports)
	slices.Sort(g.denyPorts)
	slices.Sort(g.resolvers)
	slices.SortFunc(g.inbound, func(a, b blockyBPFInboundKeyT) int {
		return cmp.Or(cmp.Compare(a.Proto, b.Proto), cmp.Compare(a.Port, b.Port))
	})
	sortCIDRs(g.cidrs)
	sortCIDRs(g.denyCIDRs)
}

func sameCIDRKeys(a, b []blockyBPFCidrKeyT) bool {
	return slices.EqualFunc(a, b, func(a, b blockyBPFCidrKeyT) bool {
		return a.Ip == b.Ip && a.Prefixlen == b.Prefixlen
	})
}

// samePolicy reports whether g and o enforce the same thing, gens aside.
func (g generation) samePolicy(o generation) bool {
	gm, om := g.meta, o.meta
	gm.Gen, om.Gen = 0, 0
	sameInbound := slices.EqualFunc(g.inbound, o.inbound, func(a, b blockyBPFInboundKeyT) bool {
		return a.Port == b.Port && a.Proto == b.Proto
	})
	return gm == om && sameInbound && sameCIDRKeys(g.cidrs, o.cidrs) && sameCIDRKeys(g.denyCIDRs, o.denyCIDRs) &&
		slices.Equal(g.ports, o.ports) && slices.Equal(g.denyPorts, o.denyPorts) &&
		slices.Equal(g.resolvers, o.resolvers) &&
		slices.Equal(g.exactNames, o.exactNames) && slices.Equal(g.suffixNames, o.suffixNames) &&
		slices.Equal(g.denyExactNames, o.denyExactNames) && slices.Equal(g.denySuffixNames, o.denySuffixNames)
}

// policyTable writes per-interface policies so the BPF program never sees a
// half-written one: rules go under a fresh gen, policy_meta[ifindex] is
// flipped to it in one element update, and only then is the old gen deleted.
// Gens come from one counter and are never reused, so ct entries cached under
// an old policy (or an earlier container on a recycled ifindex) miss.
type policyTable struct {
	log                                                   zerolog.Logger
	meta, exact, suffix, ports, resolvers, inbound, cidrs policyMap

	mu      sync.Mutex
	lastGen uint32
	live    map[uint32]generation // ifindex -> gen policy_meta points at
}

func newPolicyTable(log zerolog.Logger, meta, exact, suffix, ports, resolvers, inbound, cidrs policyMap) *policyTable {
	return &policyTable{
		log: log, meta: meta, exact: exact, suffix: suffix, ports: ports, resolvers: resolvers, inbound: inbound, cidrs: cidrs,
		live: map[uint32]generation{},
	}
}

// write installs p for ifindex. quarantine installs a drop-all policy instead
// and ignores p. On error the previously live policy stays in force. A policy
// equal to the live one is not rewritten: a new gen would orphan the ct
// entries of open flows (after a restart, all of them).
func (t *policyTable) write(ifindex uint32, p types.Policy, quarantine bool) error {
	if quarantine {
		p = types.Policy{}
	}
	for _, names := range [][]string{p.Exact, p.Suffix, p.DenyExact, p.DenySuffix} {
		if len(names) > policy.MaxRulesPerKind {
			return fmt.Errorf("too many name rules: %d of one kind (max %d)", len(names), policy.MaxRulesPerKind)
		}
	}
	if len(p.Ports) > policy.MaxPorts || len(p.DenyPorts) > policy.MaxPorts {
		return fmt.Errorf("too many ports: %d allowed, %d denied (max %d each)", len(p.Ports), len(p.DenyPorts), policy.MaxPorts)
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
	inbound, err := parseInbound(p.Inbound)
	if err != nil {
		return err
	}
	cidrs, err := parseCIDRs(p.CIDRs)
	if err != nil {
		return err
	}
	denyCIDRs, err := parseCIDRs(p.DenyCIDRs)
	if err != nil {
		return err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	next := generation{
		ports: slices.Clone(p.Ports), denyPorts: slices.Clone(p.DenyPorts),
		resolvers: resolvers, inbound: inbound, cidrs: cidrs, denyCIDRs: denyCIDRs,
		exactNames: slices.Clone(p.Exact), suffixNames: slices.Clone(p.Suffix),
		denyExactNames: slices.Clone(p.DenyExact), denySuffixNames: slices.Clone(p.DenySuffix),
		meta: buildMeta(p, quarantine, 0),
	}
	next.meta.N_cidrs = uint8(len(cidrs) + len(denyCIDRs)) //nolint:gosec // at most 2*MaxCIDRs
	next.sortSets()
	if cur, ok := t.live[ifindex]; ok && cur.samePolicy(next) {
		return nil
	}
	t.lastGen++
	next.gen, next.meta.Gen = t.lastGen, t.lastGen
	for i := range next.inbound {
		next.inbound[i].Gen = next.gen
	}
	for i := range next.cidrs {
		next.cidrs[i].Gen = next.gen
	}
	for i := range next.denyCIDRs {
		next.denyCIDRs[i].Gen = next.gen | genDeny
	}
	if err := t.writeGen(&next, p); err != nil {
		return errors.Join(err, t.deleteGen(next))
	}
	meta := next.meta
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

// restore adopts the state of maps written by a previous daemon.
func (t *policyTable) restore(lastGen uint32, live map[uint32]generation) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastGen = max(t.lastGen, lastGen)
	t.live = live
}

func (t *policyTable) liveIfindexes() map[uint32]bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[uint32]bool{}
	for ifindex := range t.live {
		out[ifindex] = true
	}
	return out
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
	names := []struct {
		m     policyMap
		what  string
		gen   uint32
		names []string
		n     *int
	}{
		{t.exact, "policy_exact", next.gen, p.Exact, &next.exact},
		{t.suffix, "policy_suffix", next.gen, p.Suffix, &next.suffix},
		{t.exact, "policy_exact deny", next.gen | genDeny, p.DenyExact, &next.denyExact},
		{t.suffix, "policy_suffix deny", next.gen | genDeny, p.DenySuffix, &next.denySuffix},
	}
	for _, l := range names {
		for i, name := range l.names {
			k := blockyBPFRuleKeyT{Gen: l.gen, Idx: uint8(i)} //nolint:gosec // at most MaxRulesPerKind
			v := buildRuleVal(name)
			if err := l.m.Update(&k, &v, ebpf.UpdateAny); err != nil {
				return fmt.Errorf("%s[%d]: %w", l.what, i, err)
			}
			*l.n = i + 1
		}
	}
	for _, l := range []struct {
		gen   uint32
		ports []uint16
	}{{next.gen, p.Ports}, {next.gen | genDeny, p.DenyPorts}} {
		for _, port := range l.ports {
			k := blockyBPFPortKeyT{Gen: l.gen, Port: port}
			v := uint8(1)
			if err := t.ports.Update(&k, &v, ebpf.UpdateAny); err != nil {
				return fmt.Errorf("policy_ports[%d]: %w", port, err)
			}
		}
	}
	for _, ip := range next.resolvers {
		k := blockyBPFResolverKeyT{Gen: next.gen, Ip: ip}
		v := uint8(1)
		if err := t.resolvers.Update(&k, &v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("policy_resolvers: %w", err)
		}
	}
	for _, k := range next.inbound {
		v := uint8(1)
		if err := t.inbound.Update(&k, &v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("policy_inbound[%d/%d]: %w", k.Port, k.Proto, err)
		}
	}
	for _, k := range slices.Concat(next.cidrs, next.denyCIDRs) {
		v := uint8(1)
		if err := t.cidrs.Update(&k, &v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("policy_cidrs: %w", err)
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
	for _, l := range []struct {
		m    policyMap
		what string
		gen  uint32
		n    int
	}{
		{t.exact, "policy_exact", g.gen, g.exact},
		{t.suffix, "policy_suffix", g.gen, g.suffix},
		{t.exact, "policy_exact deny", g.gen | genDeny, g.denyExact},
		{t.suffix, "policy_suffix deny", g.gen | genDeny, g.denySuffix},
	} {
		for i := 0; i < l.n; i++ {
			del(l.m, &blockyBPFRuleKeyT{Gen: l.gen, Idx: uint8(i)}, fmt.Sprintf("%s[%d]", l.what, i)) //nolint:gosec // at most MaxRulesPerKind
		}
	}
	for _, port := range g.ports {
		del(t.ports, &blockyBPFPortKeyT{Gen: g.gen, Port: port}, fmt.Sprintf("policy_ports[%d]", port))
	}
	for _, port := range g.denyPorts {
		del(t.ports, &blockyBPFPortKeyT{Gen: g.gen | genDeny, Port: port}, fmt.Sprintf("policy_ports deny[%d]", port))
	}
	for _, ip := range g.resolvers {
		del(t.resolvers, &blockyBPFResolverKeyT{Gen: g.gen, Ip: ip}, "policy_resolvers")
	}
	for _, k := range g.inbound {
		del(t.inbound, &k, "policy_inbound")
	}
	for _, k := range slices.Concat(g.cidrs, g.denyCIDRs) {
		del(t.cidrs, &k, "policy_cidrs")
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

		N_denyExact:  uint8(len(p.DenyExact)),
		N_denySuffix: uint8(len(p.DenySuffix)),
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

func ruleName(v blockyBPFRuleValT) string {
	n := min(int(v.Len), len(v.Name))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(v.Name[i])
	}
	return string(b)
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

// parseCIDRs turns IPv4 prefixes into policy_cidrs keys without a gen.
func parseCIDRs(cidrs []string) ([]blockyBPFCidrKeyT, error) {
	if len(cidrs) > policy.MaxCIDRs {
		return nil, fmt.Errorf("too many CIDR rules: %d (max %d)", len(cidrs), policy.MaxCIDRs)
	}
	var out []blockyBPFCidrKeyT
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 || p.Masked() != p {
			return nil, fmt.Errorf("CIDR %q: not a canonical IPv4 prefix", s)
		}
		b := p.Addr().As4()
		k := blockyBPFCidrKeyT{Prefixlen: 32 + uint32(p.Bits()), Ip: binary.LittleEndian.Uint32(b[:])} //nolint:gosec // 1..32
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out, nil
}

// parseInbound turns Docker port specs ("80/tcp") into policy_inbound keys
// without a gen. Protocols other than tcp and udp are ignored.
func parseInbound(specs []string) ([]blockyBPFInboundKeyT, error) {
	var out []blockyBPFInboundKeyT
	for _, spec := range specs {
		port, proto, _ := strings.Cut(spec, "/")
		var p uint8
		switch proto {
		case "tcp", "":
			p = syscall.IPPROTO_TCP
		case "udp":
			p = syscall.IPPROTO_UDP
		default:
			continue
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("inbound port %q: invalid", spec)
		}
		k := blockyBPFInboundKeyT{Port: uint16(n), Proto: p}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	if len(out) > MaxInbound {
		return nil, fmt.Errorf("too many exposed ports: %d (max %d)", len(out), MaxInbound)
	}
	return out, nil
}
