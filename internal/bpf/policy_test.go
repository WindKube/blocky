package bpf

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"blocky/internal/types"
	"github.com/cilium/ebpf"
	"github.com/rs/zerolog"
)

// fakeMaps mimics the policy maps. After every successful mutation it
// calls check, which plays the BPF program reading the maps at that instant.
type fakeMaps struct {
	meta, exact, suffix, ports, resolvers, inbound, cidrs *fakeMap
	check                                                 func()
	fail                                                  func(m, op string, key any) error
}

type fakeMap struct {
	name string
	fm   *fakeMaps
	data map[any]any
}

func newFakeMaps() *fakeMaps {
	f := &fakeMaps{}
	mk := func(n string) *fakeMap { return &fakeMap{name: n, fm: f, data: map[any]any{}} }
	f.meta, f.exact, f.suffix, f.ports, f.resolvers, f.inbound, f.cidrs = mk("meta"), mk("exact"), mk("suffix"), mk("ports"), mk("resolvers"), mk("inbound"), mk("cidrs")
	return f
}

func deref(v any) any { return reflect.ValueOf(v).Elem().Interface() }

func (m *fakeMap) Update(key, value any, _ ebpf.MapUpdateFlags) error {
	k := deref(key)
	if m.fm.fail != nil {
		if err := m.fm.fail(m.name, "update", k); err != nil {
			return err
		}
	}
	m.data[k] = deref(value)
	if m.fm.check != nil {
		m.fm.check()
	}
	return nil
}

func (m *fakeMap) Delete(key any) error {
	k := deref(key)
	if m.fm.fail != nil {
		if err := m.fm.fail(m.name, "delete", k); err != nil {
			return err
		}
	}
	if _, ok := m.data[k]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(m.data, k)
	if m.fm.check != nil {
		m.fm.check()
	}
	return nil
}

func (f *fakeMaps) table() *policyTable {
	return newPolicyTable(zerolog.Nop(), f.meta, f.exact, f.suffix, f.ports, f.resolvers, f.inbound, f.cidrs)
}

// visible is what the BPF program would enforce for ifindex right now, or an
// error if policy_meta points at entries that are missing.
func (f *fakeMaps) visible(ifindex uint32) (*types.Policy, error) {
	mv, ok := f.meta.data[ifindex]
	if !ok {
		return nil, nil
	}
	meta := mv.(blockyBPFPolicyMetaT)
	p := &types.Policy{Observe: meta.Observe == 1}
	read := func(m *fakeMap, n uint8, gen uint32) ([]string, error) {
		var out []string
		for i := uint8(0); i < n; i++ {
			v, ok := m.data[blockyBPFRuleKeyT{Gen: gen, Idx: i}]
			if !ok {
				return nil, fmt.Errorf("%s gen %d idx %d missing", m.name, meta.Gen, i)
			}
			rv := v.(blockyBPFRuleValT)
			b := make([]byte, rv.Len)
			for j := range b {
				b[j] = byte(rv.Name[j])
			}
			out = append(out, string(b))
		}
		return out, nil
	}
	var err error
	if p.Exact, err = read(f.exact, meta.N_exact, meta.Gen); err != nil {
		return nil, err
	}
	if p.Suffix, err = read(f.suffix, meta.N_suffix, meta.Gen); err != nil {
		return nil, err
	}
	if p.DenyExact, err = read(f.exact, meta.N_denyExact, meta.Gen|genDeny); err != nil {
		return nil, err
	}
	if p.DenySuffix, err = read(f.suffix, meta.N_denySuffix, meta.Gen|genDeny); err != nil {
		return nil, err
	}
	for k := range f.ports.data {
		switch pk := k.(blockyBPFPortKeyT); pk.Gen {
		case meta.Gen:
			p.Ports = append(p.Ports, pk.Port)
		case meta.Gen | genDeny:
			p.DenyPorts = append(p.DenyPorts, pk.Port)
		}
	}
	slices.Sort(p.Ports)
	slices.Sort(p.DenyPorts)
	for k := range f.resolvers.data {
		if rk := k.(blockyBPFResolverKeyT); rk.Gen == meta.Gen {
			p.Resolvers = append(p.Resolvers, ipToString(rk.Ip))
		}
	}
	slices.Sort(p.Resolvers)
	for k := range f.inbound.data {
		if ik := k.(blockyBPFInboundKeyT); ik.Gen == meta.Gen {
			proto := map[uint8]string{6: "tcp", 17: "udp"}[ik.Proto]
			p.Inbound = append(p.Inbound, fmt.Sprintf("%d/%s", ik.Port, proto))
		}
	}
	slices.Sort(p.Inbound)
	for k := range f.cidrs.data {
		switch ck := k.(blockyBPFCidrKeyT); ck.Gen {
		case meta.Gen:
			p.CIDRs = append(p.CIDRs, fmt.Sprintf("%s/%d", ipToString(ck.Ip), ck.Prefixlen-32))
		case meta.Gen | genDeny:
			p.DenyCIDRs = append(p.DenyCIDRs, fmt.Sprintf("%s/%d", ipToString(ck.Ip), ck.Prefixlen-32))
		}
	}
	slices.Sort(p.CIDRs)
	slices.Sort(p.DenyCIDRs)
	if len(p.CIDRs)+len(p.DenyCIDRs) != int(meta.N_cidrs) {
		return nil, fmt.Errorf("gen %d has %d CIDRs, meta says %d", meta.Gen, len(p.CIDRs), meta.N_cidrs)
	}
	if len(p.Ports) != int(meta.N_ports) {
		return nil, fmt.Errorf("gen %d has %d ports, meta says %d", meta.Gen, len(p.Ports), meta.N_ports)
	}
	return p, nil
}

func (f *fakeMaps) entries() int {
	return len(f.exact.data) + len(f.suffix.data) + len(f.ports.data) + len(f.resolvers.data) + len(f.inbound.data) + len(f.cidrs.data)
}

func samePolicy(a, b *types.Policy) bool {
	if a == nil || b == nil {
		return a == b
	}
	return slices.Equal(a.Exact, b.Exact) && slices.Equal(a.Suffix, b.Suffix) &&
		slices.Equal(a.Ports, b.Ports) && a.Observe == b.Observe &&
		slices.Equal(a.Resolvers, b.Resolvers) && slices.Equal(a.Inbound, b.Inbound) &&
		slices.Equal(a.CIDRs, b.CIDRs) && slices.Equal(a.DenyExact, b.DenyExact) &&
		slices.Equal(a.DenySuffix, b.DenySuffix) && slices.Equal(a.DenyPorts, b.DenyPorts) &&
		slices.Equal(a.DenyCIDRs, b.DenyCIDRs)
}

func TestPolicySwapIsAtomic(t *testing.T) {
	const ifx = 7
	steps := []types.Policy{
		{Exact: []string{"a.example.com", "b.example.com", "c.example.com"}, Ports: []uint16{53, 443, 8080}},
		{Exact: []string{"d.example.com"}, Resolvers: []string{"10.0.0.2", "8.8.8.8"}, Inbound: []string{"53/udp", "80/tcp"}},
		{Exact: []string{"a.example.com", "b.example.com"}, Suffix: []string{"*.x.io"}, Ports: []uint16{53, 443}},
		{Observe: true},
		{Exact: []string{"e.example.com"}, Resolvers: []string{"1.1.1.1"}},
		{CIDRs: []string{"10.0.0.0/8", "192.168.1.7/32"}, Ports: []uint16{53}},
		{CIDRs: []string{"10.1.0.0/16"}, Resolvers: []string{"1.1.1.1"}},
		{Suffix: []string{"github.com"}, DenyExact: []string{"gist.github.com"}, DenySuffix: []string{"evil.test"},
			Ports: []uint16{443}, DenyPorts: []uint16{25}, CIDRs: []string{"10.0.0.0/8"}, DenyCIDRs: []string{"10.0.0.5/32"}},
		{Observe: true, DenyExact: []string{"a.example.com"}, DenyCIDRs: []string{"192.0.2.0/24"}},
	}
	f := newFakeMaps()
	tbl := f.table()
	var before *types.Policy
	for i := range steps {
		want := &steps[i]
		ops := 0
		f.check = func() {
			ops++
			got, err := f.visible(ifx)
			if err != nil {
				t.Fatalf("step %d op %d: torn policy: %v", i, ops, err)
			}
			if !samePolicy(got, before) && !samePolicy(got, want) {
				t.Fatalf("step %d op %d: program sees %+v, want old %+v or new %+v", i, ops, got, before, want)
			}
		}
		if err := tbl.write(ifx, *want, false); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		f.check = nil
		got, _ := f.visible(ifx)
		if !samePolicy(got, want) {
			t.Fatalf("step %d: live %+v, want %+v", i, got, want)
		}
		if n := len(want.Exact) + len(want.Suffix) + len(want.Ports) + len(want.Resolvers) + len(want.Inbound) + len(want.CIDRs) +
			len(want.DenyExact) + len(want.DenySuffix) + len(want.DenyPorts) + len(want.DenyCIDRs); f.entries() != n {
			t.Fatalf("step %d: %d entries in maps, want %d (old generation leaked)", i, f.entries(), n)
		}
		before = want
	}
}

func TestPolicyFailedWriteKeepsPrevious(t *testing.T) {
	const ifx = 3
	old := types.Policy{Exact: []string{"a.example.com"}, Ports: []uint16{443}}
	next := types.Policy{Exact: []string{"b.example.com", "c.example.com"}, Ports: []uint16{53, 443},
		Resolvers: []string{"10.0.0.2", "10.0.0.3"}, Inbound: []string{"8080/tcp", "8080/udp"},
		CIDRs: []string{"10.10.0.1/32", "10.9.0.0/16"}}
	boom := errors.New("map full")

	for _, failAt := range []string{"exact", "ports", "resolvers", "inbound", "cidrs", "meta"} {
		t.Run(failAt, func(t *testing.T) {
			f := newFakeMaps()
			tbl := f.table()
			if err := tbl.write(ifx, old, false); err != nil {
				t.Fatal(err)
			}
			n := 0
			f.fail = func(m, op string, _ any) error {
				if m == failAt && op == "update" {
					if n++; n == 2 || m == "meta" {
						return boom
					}
				}
				return nil
			}
			if err := tbl.write(ifx, next, false); !errors.Is(err, boom) {
				t.Fatalf("write error = %v, want %v", err, boom)
			}
			got, err := f.visible(ifx)
			if err != nil || !samePolicy(got, &old) {
				t.Fatalf("live policy %+v (%v), want previous %+v", got, err, old)
			}
			if f.entries() != 2 {
				t.Fatalf("%d entries in maps, want 2: failed generation not cleaned up", f.entries())
			}

			f.fail = nil
			if err := tbl.write(ifx, next, false); err != nil {
				t.Fatal(err)
			}
			if got, _ := f.visible(ifx); !samePolicy(got, &next) {
				t.Fatalf("retry: live %+v, want %+v", got, next)
			}
			if f.entries() != 10 {
				t.Fatalf("retry: %d entries, want 10", f.entries())
			}
		})
	}
}

func TestPolicyGenerationsNeverReused(t *testing.T) {
	f := newFakeMaps()
	tbl := f.table()
	p := types.Policy{Exact: []string{"a.example.com"}}
	seen := map[uint32]bool{}
	gen := func(ifx uint32) uint32 { return f.meta.data[ifx].(blockyBPFPolicyMetaT).Gen }
	for _, ifx := range []uint32{5, 5, 6, 5} {
		if err := tbl.write(ifx, p, false); err != nil {
			t.Fatal(err)
		}
		g := gen(ifx)
		if g == 0 || seen[g] {
			t.Fatalf("gen %d reused or zero", g)
		}
		seen[g] = true
		if err := tbl.clear(ifx); err != nil {
			t.Fatal(err)
		}
	}
	if f.entries() != 0 || len(f.meta.data) != 0 {
		t.Fatalf("maps not empty after clear: %d rules, %d meta", f.entries(), len(f.meta.data))
	}
}

func TestPolicyClearRemovesMetaFirst(t *testing.T) {
	const ifx = 9
	f := newFakeMaps()
	tbl := f.table()
	if err := tbl.write(ifx, types.Policy{Exact: []string{"a.example.com", "b.example.com"}, Ports: []uint16{443}}, false); err != nil {
		t.Fatal(err)
	}
	f.check = func() {
		if _, err := f.visible(ifx); err != nil {
			t.Fatalf("torn policy during clear: %v", err)
		}
	}
	if err := tbl.clear(ifx); err != nil {
		t.Fatal(err)
	}
	if err := tbl.clear(ifx); err != nil {
		t.Fatalf("second clear: %v", err)
	}
}

func TestPolicyQuarantine(t *testing.T) {
	const ifx = 4
	f := newFakeMaps()
	tbl := f.table()
	if err := tbl.write(ifx, types.Policy{Exact: []string{"a.example.com"}, Observe: true}, true); err != nil {
		t.Fatal(err)
	}
	meta := f.meta.data[uint32(ifx)].(blockyBPFPolicyMetaT)
	if meta.Mode != modeQuarantine || meta.Observe != 0 || meta.N_exact != 0 || meta.N_ports != 0 {
		t.Fatalf("quarantine meta = %+v", meta)
	}
	if f.entries() != 0 {
		t.Fatalf("quarantine wrote %d rule entries", f.entries())
	}
}

func TestBuildMeta(t *testing.T) {
	cases := []struct {
		name    string
		p       types.Policy
		mode    uint8
		observe uint8
	}{
		{"rules", types.Policy{Exact: []string{"a.example.com"}, Ports: []uint16{443}}, modeDeny, 0},
		{"observe", types.Policy{Observe: true}, modeDeny, 1},
		{"inactive", types.Policy{}, modePass, 0},
	}
	for _, c := range cases {
		m := buildMeta(c.p, false, 42)
		if m.Mode != c.mode || m.Observe != c.observe || m.Gen != 42 ||
			int(m.N_exact) != len(c.p.Exact) || int(m.N_ports) != len(c.p.Ports) {
			t.Errorf("%s: buildMeta = %+v", c.name, m)
		}
	}
}

func TestPolicyTooManyRulesTouchesNothing(t *testing.T) {
	f := newFakeMaps()
	tbl := f.table()
	ports := make([]uint16, 17)
	for i := range ports {
		ports[i] = uint16(1000 + i)
	}
	if err := tbl.write(1, types.Policy{Ports: ports}, false); err == nil {
		t.Fatal("want error for 17 ports")
	}
	if f.entries() != 0 || len(f.meta.data) != 0 {
		t.Fatal("rejected policy touched the maps")
	}
}

func TestParseInbound(t *testing.T) {
	got, err := parseInbound([]string{"80/tcp", "53/udp", "9/sctp", "80/tcp", "8080"})
	want := []blockyBPFInboundKeyT{{Port: 80, Proto: 6}, {Port: 53, Proto: 17}, {Port: 8080, Proto: 6}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("parseInbound = %+v, %v; want %+v", got, err, want)
	}
	for _, bad := range []string{"0/tcp", "x/udp", "70000/tcp"} {
		if _, err := parseInbound([]string{bad}); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
	many := make([]string, MaxInbound+1)
	for i := range many {
		many[i] = fmt.Sprintf("%d/tcp", 1000+i)
	}
	if _, err := parseInbound(many); err == nil {
		t.Errorf("%d ports: want error", len(many))
	}
}

func TestParseCIDRs(t *testing.T) {
	got, err := parseCIDRs([]string{"10.0.0.0/8", "192.168.1.7/32", "10.0.0.0/8"})
	want := []blockyBPFCidrKeyT{{Prefixlen: 40, Ip: 0x0000000a}, {Prefixlen: 64, Ip: 0x0701a8c0}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("parseCIDRs = %+v, %v; want %+v", got, err, want)
	}
	for _, bad := range []string{"10.0.0.1/8", "0.0.0.0/0", "fd00::/8", "10.0.0.1", "x"} {
		if _, err := parseCIDRs([]string{bad}); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

// Rewriting the live policy keeps its gen, so ct verdicts of open flows
// stay valid; any change, or a quarantine, takes a new one.
func TestPolicyIdenticalRewriteKeepsGen(t *testing.T) {
	const ifx = 2
	f := newFakeMaps()
	tbl := f.table()
	gen := func() uint32 { return f.meta.data[uint32(ifx)].(blockyBPFPolicyMetaT).Gen }
	p := types.Policy{Exact: []string{"a.example.com"}, Ports: []uint16{443, 53},
		Resolvers: []string{"10.0.0.3", "10.0.0.2"}, Inbound: []string{"80/tcp", "53/udp"},
		CIDRs: []string{"10.1.0.0/16", "10.0.0.7/32"}}
	if err := tbl.write(ifx, p, false); err != nil {
		t.Fatal(err)
	}
	g := gen()
	same := types.Policy{Exact: []string{"a.example.com"}, Ports: []uint16{53, 443},
		Resolvers: []string{"10.0.0.2", "10.0.0.3"}, Inbound: []string{"53/udp", "80/tcp", "80/tcp"},
		CIDRs: []string{"10.0.0.7/32", "10.1.0.0/16"}}
	f.check = func() { t.Fatal("identical rewrite touched the maps") }
	if err := tbl.write(ifx, same, false); err != nil {
		t.Fatal(err)
	}
	f.check = nil
	for i, next := range []struct {
		p          types.Policy
		quarantine bool
	}{
		{types.Policy{Exact: []string{"a.example.com"}, Ports: []uint16{53, 443}}, false},
		{types.Policy{Exact: []string{"a.example.com"}, Ports: []uint16{53, 443}, CIDRs: []string{"10.0.0.7/32"}}, false},
		{types.Policy{}, true},
		{types.Policy{}, true},
		{p, false},
	} {
		if err := tbl.write(ifx, next.p, next.quarantine); err != nil {
			t.Fatal(err)
		}
		if changed := gen() != g; changed == (i == 3) {
			t.Fatalf("step %d: gen %d -> %d", i, g, gen())
		}
		g = gen()
	}
}
