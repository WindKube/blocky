package bpf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/rs/zerolog"
)

// pinnedMaps survive a daemon restart together with the links, so the
// programs left attached keep enforcing and open flows keep their verdicts.
var pinnedMaps = []string{"policy_meta", "policy_exact", "policy_suffix", "policy_ports", "policy_resolvers", "policy_inbound", "policy_cidrs", "ct"}

// Cleanup detaches everything a stopped daemon left attached by removing
// its pins. Links still held open by a running daemon go when it exits.
func Cleanup(pinDir string) error {
	if pinDir == "" {
		return errors.New("no pin directory configured")
	}
	return os.RemoveAll(pinDir)
}

func loadPinned(log zerolog.Logger, spec *ebpf.CollectionSpec, objs *blockyBPFObjects, pinDir string) error {
	if err := os.MkdirAll(filepath.Join(pinDir, "links"), 0o700); err != nil {
		return fmt.Errorf("create pin dir (needs bpffs, in a container the host's /sys/fs/bpf; "+
			"BLOCKY_BPF_PIN_DIR= disables pinning): %w", err)
	}
	for _, name := range pinnedMaps {
		spec.Maps[name].Pinning = ebpf.PinByName
	}
	opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: pinDir}}
	err := spec.LoadAndAssign(objs, opts)
	if errors.Is(err, ebpf.ErrMapIncompatible) {
		// Left by another blocky version or BLOCKY_CT_MAP_SIZE. The links
		// keep their old maps until restore swaps the program in; the
		// reconciler then rewrites every policy.
		log.Warn().Err(err).Msg("pinned maps incompatible; recreating them")
		for _, name := range pinnedMaps {
			_ = os.Remove(filepath.Join(pinDir, name))
		}
		err = spec.LoadAndAssign(objs, opts)
	}
	return err
}

func (m *Manager) linkPin(ifindex int, dir string) string {
	return filepath.Join(m.pinDir, "links", fmt.Sprintf("%d-%s", ifindex, dir))
}

// restore adopts what a previous daemon left: the policy generations in the
// pinned maps and the pinned links, which get the freshly loaded programs.
// A link whose veth is gone, and a policy without a link, are removed.
func (m *Manager) restore() error {
	if err := m.restoreGens(); err != nil {
		return fmt.Errorf("restore policy generations: %w", err)
	}
	entries, err := os.ReadDir(filepath.Join(m.pinDir, "links"))
	if err != nil {
		return err
	}
	seen := map[int]bool{}
	for _, e := range entries {
		s, _, _ := strings.Cut(e.Name(), "-")
		if ifindex, err := strconv.Atoi(s); err == nil {
			seen[ifindex] = true
		} else {
			_ = os.Remove(filepath.Join(m.pinDir, "links", e.Name()))
		}
	}
	for ifindex := range seen {
		eg, err1 := m.adopt(ifindex, "egress", m.objs.BlockyEgress)
		re, err2 := m.adopt(ifindex, "response", m.objs.BlockyResponse)
		if err := errors.Join(err1, err2); err != nil {
			m.log.Info().Err(err).Int("ifindex", ifindex).Msg("dropping pinned link")
			for _, l := range []link.Link{eg, re} {
				if l != nil {
					_ = l.Unpin()
					_ = l.Close()
				}
			}
			continue
		}
		m.links[ifindex] = attachedLinks{egress: eg, response: re}
		m.restored = append(m.restored, ifindex)
	}
	for ifindex := range m.policies.liveIfindexes() {
		if _, ok := m.links[int(ifindex)]; !ok {
			if err := m.policies.clear(ifindex); err != nil {
				m.log.Warn().Err(err).Uint32("ifindex", ifindex).Msg("clearing orphaned policy failed")
			}
		}
	}
	return nil
}

func (m *Manager) adopt(ifindex int, dir string, prog *ebpf.Program) (link.Link, error) {
	path := m.linkPin(ifindex, dir)
	l, err := link.LoadPinnedLink(path, nil)
	if err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	info, err := l.Info()
	if err == nil && (info.TCX() == nil || int(info.TCX().Ifindex) != ifindex) {
		err = errors.New("veth is gone")
	}
	if err == nil {
		err = l.Update(prog)
	}
	if err != nil {
		_ = l.Unpin()
		_ = l.Close()
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	return l, nil
}

// restoreGens rebuilds the policy table from the maps, deletes rules no
// policy points at (a write cut short by a crash) and continues the gen
// counter above every gen still in use, ct included, so none is reused. It
// rebuilds each live policy in full, so the reconciler re-applying the same
// one after a restart is a no-op and open flows keep their ct verdicts.
func (m *Manager) restoreGens() error {
	live := map[uint32]generation{}
	owner := map[uint32]uint32{} // gen -> ifindex
	var maxGen uint32
	var ifindex uint32
	var meta blockyBPFPolicyMetaT
	it := m.objs.PolicyMeta.Iterate()
	for it.Next(&ifindex, &meta) {
		live[ifindex] = generation{gen: meta.Gen, exact: int(meta.N_exact), suffix: int(meta.N_suffix),
			denyExact: int(meta.N_denyExact), denySuffix: int(meta.N_denySuffix),
			exactNames: make([]string, meta.N_exact), suffixNames: make([]string, meta.N_suffix),
			denyExactNames: make([]string, meta.N_denyExact), denySuffixNames: make([]string, meta.N_denySuffix),
			meta: meta}
		owner[meta.Gen] = ifindex
		maxGen = max(maxGen, meta.Gen)
	}
	if err := it.Err(); err != nil {
		return err
	}
	// gen may carry genDeny: deny rules belong to the same policy.
	update := func(gen uint32, f func(*generation)) bool {
		gen &^= genDeny
		maxGen = max(maxGen, gen)
		ifx, ok := owner[gen]
		if ok {
			g := live[ifx]
			f(&g)
			live[ifx] = g
		}
		return ok
	}

	var stale []mapKey
	var rk blockyBPFRuleKeyT
	var rv blockyBPFRuleValT
	for i, mp := range []*ebpf.Map{m.objs.PolicyExact, m.objs.PolicySuffix} {
		it := mp.Iterate()
		for it.Next(&rk, &rv) {
			name := ruleName(rv)
			if !update(rk.Gen, func(g *generation) {
				deny := rk.Gen&genDeny != 0
				names := g.exactNames
				switch {
				case i == 0 && deny:
					names = g.denyExactNames
				case i == 1 && deny:
					names = g.denySuffixNames
				case i == 1:
					names = g.suffixNames
				}
				if int(rk.Idx) < len(names) {
					names[rk.Idx] = name
				}
			}) {
				k := rk
				stale = append(stale, mapKey{mp, &k})
			}
		}
		if err := it.Err(); err != nil {
			return err
		}
	}
	var pk blockyBPFPortKeyT
	var one uint8
	it = m.objs.PolicyPorts.Iterate()
	for it.Next(&pk, &one) {
		if !update(pk.Gen, func(g *generation) {
			if pk.Gen&genDeny != 0 {
				g.denyPorts = append(g.denyPorts, pk.Port)
			} else {
				g.ports = append(g.ports, pk.Port)
			}
		}) {
			k := pk
			stale = append(stale, mapKey{m.objs.PolicyPorts, &k})
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	var sk blockyBPFResolverKeyT
	it = m.objs.PolicyResolvers.Iterate()
	for it.Next(&sk, &one) {
		if !update(sk.Gen, func(g *generation) { g.resolvers = append(g.resolvers, sk.Ip) }) {
			k := sk
			stale = append(stale, mapKey{m.objs.PolicyResolvers, &k})
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	var ik blockyBPFInboundKeyT
	it = m.objs.PolicyInbound.Iterate()
	for it.Next(&ik, &one) {
		if !update(ik.Gen, func(g *generation) { g.inbound = append(g.inbound, ik) }) {
			k := ik
			stale = append(stale, mapKey{m.objs.PolicyInbound, &k})
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	var lk blockyBPFCidrKeyT
	it = m.objs.PolicyCidrs.Iterate()
	for it.Next(&lk, &one) {
		if !update(lk.Gen, func(g *generation) {
			if lk.Gen&genDeny != 0 {
				g.denyCIDRs = append(g.denyCIDRs, lk)
			} else {
				g.cidrs = append(g.cidrs, lk)
			}
		}) {
			k := lk
			stale = append(stale, mapKey{m.objs.PolicyCidrs, &k})
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	var ck blockyBPFCtKeyT
	var cv blockyBPFCtValT
	it = m.objs.Ct.Iterate()
	for it.Next(&ck, &cv) {
		maxGen = max(maxGen, ck.Gen)
	}
	if err := it.Err(); err != nil {
		return err
	}

	for _, k := range stale {
		_ = k.m.Delete(k.key)
	}
	for ifx, g := range live {
		g.sortSets()
		live[ifx] = g
	}
	m.policies.restore(maxGen, live)
	return nil
}

type mapKey struct {
	m   *ebpf.Map
	key any
}
