package exclude

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"

	"blocky/internal/bpf"
	"blocky/internal/types"
)

// MaxRules caps the exclusions in effect; it is also the datapath's counter
// array size (EXCL_MAX_RULES in blocky.c).
const MaxRules = bpf.MaxExclusions

// Kernel applies the global IP and port rules in the datapath, so their
// events never reach the ring buffer. Implemented by bpf.Manager.
type Kernel interface {
	// SetExclusions replaces the rules (rule i counts into slot i) and
	// returns the hits counted under the previous ones.
	SetExclusions([]bpf.Exclusion) ([]uint64, error)
	ExclusionHits() ([]uint64, error)
}

type set struct {
	rules []Rule
	hits  []atomic.Uint64
}

// Filter holds the exclusions in effect. Excluded is lock-free: the hub
// calls it for every event.
type Filter struct {
	kernel Kernel
	cur    atomic.Pointer[set]

	mu    sync.Mutex
	base  map[string]uint64 // hits of earlier sets, by rule ID
	slots []string          // kernel slot -> rule ID
}

// NewFilter returns an empty filter. kernel may be nil.
func NewFilter(kernel Kernel) *Filter {
	f := &Filter{kernel: kernel, base: map[string]uint64{}}
	f.cur.Store(&set{})
	return f
}

// Update replaces the rules. The kernel gets the global IP and port rules;
// the rest are applied by Excluded. On a kernel error the userspace rules
// are still replaced, so nothing excluded is shown either way.
func (f *Filter) Update(rules []Rule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	next := &set{rules: rules, hits: make([]atomic.Uint64, len(rules))}
	old := f.cur.Swap(next)
	for i, r := range old.rules {
		f.base[r.ID()] += old.hits[i].Load()
	}
	if f.kernel == nil {
		return nil
	}
	var kr []bpf.Exclusion
	var slots []string
	for _, r := range rules {
		if !r.Global() || r.Kind == KindDomain {
			continue
		}
		kr = append(kr, bpf.Exclusion{Prefix: r.Prefix, PortLo: r.PortLo, PortHi: r.PortHi, Proto: r.Proto, HideBlocked: r.HideBlocked})
		slots = append(slots, r.ID())
	}
	var err error
	if len(kr) > bpf.MaxExclusions {
		err = fmt.Errorf("%d datapath exclusions (max %d)", len(kr), bpf.MaxExclusions)
		kr, slots = nil, nil
	}
	prev, kerr := f.kernel.SetExclusions(kr)
	f.credit(prev)
	f.slots = slots
	if kerr != nil {
		err = kerr
		// Leave nothing stale in the datapath: userspace filters it all.
		prev, _ = f.kernel.SetExclusions(nil)
		f.credit(prev)
		f.slots = nil
	}
	return err
}

func (f *Filter) credit(prev []uint64) {
	for i, n := range prev {
		if i < len(f.slots) {
			f.base[f.slots[i]] += n
		}
	}
}

// Excluded reports whether ev is hidden, counting it for the rule that hides it.
func (f *Filter) Excluded(ev *types.FlowEvent) bool {
	s := f.cur.Load()
	if len(s.rules) == 0 {
		return false
	}
	dst, _ := netip.ParseAddr(ev.DstIP)
	for i := range s.rules {
		if s.rules[i].matches(ev, dst) {
			s.hits[i].Add(1)
			return true
		}
	}
	return false
}

// Hidden reports whether ev is hidden, without counting it.
func (f *Filter) Hidden(ev *types.FlowEvent) bool {
	s := f.cur.Load()
	dst, _ := netip.ParseAddr(ev.DstIP)
	for i := range s.rules {
		if s.rules[i].matches(ev, dst) {
			return true
		}
	}
	return false
}

// Hits returns how many flows each rule hid, by rule ID, since the daemon
// started. Rules removed and added again keep their count.
func (f *Filter) Hits() map[string]uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]uint64, len(f.base))
	for id, n := range f.base {
		out[id] = n
	}
	s := f.cur.Load()
	for i, r := range s.rules {
		out[r.ID()] += s.hits[i].Load()
	}
	if f.kernel != nil {
		if kh, err := f.kernel.ExclusionHits(); err == nil {
			for i, n := range kh {
				if i < len(f.slots) {
					out[f.slots[i]] += n
				}
			}
		}
	}
	return out
}
