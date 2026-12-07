package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/cilium/ebpf"
)

// MaxExclusions is EXCL_MAX_RULES in blocky.c: the counter slots.
const MaxExclusions = 256

const exclHideBlocked = 0x8000

// Exclusion is a global exclusion the datapath applies when it emits an
// event: a destination prefix (Prefix valid) or a destination port range.
// It never changes a verdict.
type Exclusion struct {
	Prefix      netip.Prefix
	PortLo      uint16
	PortHi      uint16
	Proto       string // tcp, udp or "" for both
	HideBlocked bool
}

type exclusionTable struct {
	mu    sync.Mutex
	cidrs map[blockyBPFExclCidrKeyT]bool
	ports map[uint32]blockyBPFExclPortT
	slots int
}

// SetExclusions replaces the datapath exclusions; rule i counts into slot i.
// It returns the hits counted under the previous rules and resets them.
func (m *Manager) SetExclusions(rules []Exclusion) ([]uint64, error) {
	t := &m.excl
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(rules) > MaxExclusions {
		return nil, fmt.Errorf("too many exclusions: %d (max %d)", len(rules), MaxExclusions)
	}
	prev, err := m.exclusionHitsLocked()
	if err != nil {
		return nil, err
	}
	zero := make([]uint64, len(prev))
	if n, err := ebpf.PossibleCPU(); err == nil {
		zero = make([]uint64, n)
	}
	for slot := range t.slots {
		if err := m.objs.ExclHits.Update(uint32(slot), zero, ebpf.UpdateAny); err != nil { //nolint:gosec // < MaxExclusions
			return prev, fmt.Errorf("reset exclusion counter: %w", err)
		}
	}
	t.slots = len(rules)

	if t.cidrs == nil {
		t.cidrs = map[blockyBPFExclCidrKeyT]bool{}
	}
	cidrs := map[blockyBPFExclCidrKeyT]bool{}
	ports := map[uint32]blockyBPFExclPortT{}
	for i, r := range rules {
		v := uint16(i + 1) //nolint:gosec // < MaxExclusions
		if r.HideBlocked {
			v |= exclHideBlocked
		}
		if r.Prefix.IsValid() {
			b := r.Prefix.Addr().As4()
			k := blockyBPFExclCidrKeyT{Prefixlen: uint32(r.Prefix.Bits()), Ip: binary.LittleEndian.Uint32(b[:])} //nolint:gosec // 1..32
			if cidrs[k] {
				continue
			}
			cidrs[k], t.cidrs[k] = true, true
			if err := m.objs.ExclCidrs.Update(k, v, ebpf.UpdateAny); err != nil {
				return prev, fmt.Errorf("write exclusion %s: %w", r.Prefix, err)
			}
			continue
		}
		for p := uint32(r.PortLo); p >= 1 && p <= uint32(r.PortHi); p++ {
			e := ports[p]
			if r.Proto != "udp" && e.Tcp == 0 {
				e.Tcp = v
			}
			if r.Proto != "tcp" && e.Udp == 0 {
				e.Udp = v
			}
			ports[p] = e
		}
	}
	for k := range t.cidrs {
		if !cidrs[k] {
			if err := m.objs.ExclCidrs.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return prev, fmt.Errorf("delete exclusion: %w", err)
			}
			delete(t.cidrs, k)
		}
	}

	var keys []uint32
	var vals []blockyBPFExclPortT
	for p, v := range ports {
		if t.ports[p] != v {
			keys, vals = append(keys, p), append(vals, v)
		}
	}
	for p := range t.ports {
		if _, ok := ports[p]; !ok {
			keys, vals = append(keys, p), append(vals, blockyBPFExclPortT{})
		}
	}
	if len(keys) > 0 {
		if _, err := m.objs.ExclPorts.BatchUpdate(keys, vals, nil); err != nil {
			// Unknown state: make the next call rewrite every key touched.
			for _, k := range keys {
				t.ports[k] = blockyBPFExclPortT{Tcp: 0xffff, Udp: 0xffff}
			}
			return prev, fmt.Errorf("write port exclusions: %w", err)
		}
	}
	t.ports = ports
	return prev, nil
}

// ExclusionHits returns the hits per slot of the current rules.
func (m *Manager) ExclusionHits() ([]uint64, error) {
	m.excl.mu.Lock()
	defer m.excl.mu.Unlock()
	return m.exclusionHitsLocked()
}

func (m *Manager) exclusionHitsLocked() ([]uint64, error) {
	out := make([]uint64, m.excl.slots)
	var per []uint64
	for slot := range out {
		if err := m.objs.ExclHits.Lookup(uint32(slot), &per); err != nil { //nolint:gosec // < MaxExclusions
			return nil, fmt.Errorf("read exclusion counter: %w", err)
		}
		for _, n := range per {
			out[slot] += n
		}
	}
	return out, nil
}
