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
var pinnedMaps = []string{"policy_meta", "policy_exact", "policy_suffix", "policy_ports", "policy_resolvers", "ct"}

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
// counter above every gen still in use, ct included, so none is reused.
func (m *Manager) restoreGens() error {
	live := map[uint32]generation{}
	owner := map[uint32]uint32{} // gen -> ifindex
	var maxGen uint32
	var ifindex uint32
	var meta blockyBPFPolicyMetaT
	it := m.objs.PolicyMeta.Iterate()
	for it.Next(&ifindex, &meta) {
		live[ifindex] = generation{gen: meta.Gen, exact: int(meta.N_exact), suffix: int(meta.N_suffix)}
		owner[meta.Gen] = ifindex
		maxGen = max(maxGen, meta.Gen)
	}
	if err := it.Err(); err != nil {
		return err
	}

	var stale []mapKey
	var rk blockyBPFRuleKeyT
	var rv blockyBPFRuleValT
	for _, mp := range []*ebpf.Map{m.objs.PolicyExact, m.objs.PolicySuffix} {
		it := mp.Iterate()
		for it.Next(&rk, &rv) {
			maxGen = max(maxGen, rk.Gen)
			if _, ok := owner[rk.Gen]; !ok {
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
		maxGen = max(maxGen, pk.Gen)
		if ifx, ok := owner[pk.Gen]; ok {
			g := live[ifx]
			g.ports = append(g.ports, pk.Port)
			live[ifx] = g
		} else {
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
		maxGen = max(maxGen, sk.Gen)
		if ifx, ok := owner[sk.Gen]; ok {
			g := live[ifx]
			g.resolvers = append(g.resolvers, sk.Ip)
			live[ifx] = g
		} else {
			k := sk
			stale = append(stale, mapKey{m.objs.PolicyResolvers, &k})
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
	m.policies.restore(maxGen, live)
	return nil
}

type mapKey struct {
	m   *ebpf.Map
	key any
}
