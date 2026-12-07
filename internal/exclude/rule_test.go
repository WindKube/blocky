package exclude

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"

	"blocky/internal/bpf"
	"blocky/internal/types"
)

func TestParse(t *testing.T) {
	ok := map[string]string{
		"192.168.0.0/16": "192.168.0.0/16",
		" 10.0.0.1 ":     "10.0.0.1",
		"10.0.0.1/32":    "10.0.0.1",
		"53":             "53",
		"8000-9000/TCP":  "8000-9000/tcp",
		"443-443/udp":    "443/udp",
		"Example.COM":    "example.com",
		"*.example.com":  "*.example.com",
		"localhost":      "localhost",
		"_dmarc.test":    "_dmarc.test",
		"a-very-long-name-that-the-kernel-truncates.example.com": "a-very-long-name-that-the-kernel-truncates.example.com",
	}
	for in, want := range ok {
		r, err := Parse(in)
		if err != nil || r.Match != want {
			t.Errorf("Parse(%q) = %q, %v; want %q", in, r.Match, err, want)
		}
	}
	for _, in := range []string{"", "0.0.0.0/0", "10.0.0.1/8", "fd00::1", "fd00::/8", "0", "70000", "9000-8000", "80/sctp", "1.2.3", "*.", "*.*.example.com", "exa mple.com", "-a.com", "10.0.0.0/33"} {
		if r, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %+v, want error", in, r)
		}
	}
}

func rule(t *testing.T, match string, mod ...func(*Rule)) Rule {
	t.Helper()
	r, err := Parse(match)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range mod {
		m(&r)
	}
	return r
}

func TestMatches(t *testing.T) {
	ev := func(dst string, port uint16, proto, name string, v types.Verdict) *types.FlowEvent {
		return &types.FlowEvent{ContainerName: "web", DstIP: dst, DstPort: port, Protocol: proto, Name: name, Verdict: v}
	}
	allowed, dropped := types.VerdictAllow, types.VerdictDrop
	hideBlocked := func(r *Rule) { r.HideBlocked = true }
	onlyDB := func(r *Rule) { r.Container = "db" }
	cases := []struct {
		rule Rule
		ev   *types.FlowEvent
		want bool
	}{
		{rule(t, "192.168.0.0/16"), ev("192.168.3.4", 80, "tcp", "", allowed), true},
		{rule(t, "192.168.0.0/16"), ev("192.169.0.1", 80, "tcp", "", allowed), false},
		{rule(t, "192.168.0.0/16"), ev("192.168.3.4", 80, "tcp", "", dropped), false},
		{rule(t, "192.168.0.0/16", hideBlocked), ev("192.168.3.4", 80, "tcp", "", dropped), true},
		{rule(t, "192.168.0.0/16", onlyDB), ev("192.168.3.4", 80, "tcp", "", allowed), false},
		{rule(t, "8000-9000/tcp"), ev("1.1.1.1", 8080, "tcp", "", allowed), true},
		{rule(t, "8000-9000/tcp"), ev("1.1.1.1", 8080, "udp", "", allowed), false},
		{rule(t, "53"), ev("1.1.1.1", 53, "udp", "x.test", allowed), true},
		{rule(t, "example.com"), ev("1.1.1.1", 443, "tcp", "Example.com", allowed), true},
		{rule(t, "example.com"), ev("1.1.1.1", 443, "tcp", "www.example.com", allowed), false},
		{rule(t, "*.example.com"), ev("1.1.1.1", 443, "tcp", "www.example.com", allowed), true},
		{rule(t, "*.example.com"), ev("1.1.1.1", 443, "tcp", "example.com", allowed), false},
		{rule(t, "*.example.com"), ev("1.1.1.1", 443, "tcp", "badexample.com", allowed), false},
	}
	for i, c := range cases {
		if got := c.rule.Matches(c.ev); got != c.want {
			t.Errorf("%d: %q matches %+v = %v, want %v", i, c.rule.Match, *c.ev, got, c.want)
		}
	}
}

func TestID(t *testing.T) {
	a, b := rule(t, "10.0.0.1/32"), rule(t, "10.0.0.1")
	if a.ID() != b.ID() || len(a.ID()) != 12 {
		t.Errorf("IDs %q %q", a.ID(), b.ID())
	}
	b.Container = "web"
	if a.ID() == b.ID() {
		t.Error("container must change the ID")
	}
}

type fakeKernel struct {
	rules []bpf.Exclusion
	hits  []uint64
	fail  bool
}

func (k *fakeKernel) SetExclusions(r []bpf.Exclusion) ([]uint64, error) {
	prev := k.hits
	k.rules, k.hits = r, make([]uint64, len(r))
	if k.fail && len(r) > 0 {
		return prev, errors.New("map full")
	}
	return prev, nil
}

func (k *fakeKernel) ExclusionHits() ([]uint64, error) { return slices.Clone(k.hits), nil }

func TestFilter(t *testing.T) {
	k := &fakeKernel{}
	f := NewFilter(k)
	cidr, dom := rule(t, "10.0.0.0/8"), rule(t, "*.noise.test")
	scoped := rule(t, "443/tcp", func(r *Rule) { r.Container = "web" })
	if err := f.Update([]Rule{dom, cidr, scoped}); err != nil {
		t.Fatal(err)
	}
	if len(k.rules) != 1 || k.rules[0].Prefix != cidr.Prefix {
		t.Fatalf("kernel rules = %+v, want only the global cidr", k.rules)
	}
	k.hits[0] = 5
	for _, ev := range []types.FlowEvent{
		{Name: "a.noise.test", DstIP: "1.1.1.1", Verdict: types.VerdictAllow},
		{ContainerName: "web", DstIP: "1.1.1.1", DstPort: 443, Protocol: "tcp", Verdict: types.VerdictAllow},
	} {
		if !f.Excluded(&ev) {
			t.Errorf("%+v not excluded", ev)
		}
	}
	other := types.FlowEvent{ContainerName: "db", DstIP: "1.1.1.1", DstPort: 443, Protocol: "tcp", Verdict: types.VerdictAllow}
	if f.Excluded(&other) || f.Hidden(&other) {
		t.Error("db's tcp/443 excluded")
	}
	want := map[string]uint64{dom.ID(): 1, cidr.ID(): 5, scoped.ID(): 1}
	if got := f.Hits(); !maps.Equal(got, want) {
		t.Errorf("hits = %v, want %v", got, want)
	}
	// Counts survive an update, also for the kernel rule's previous slot.
	if err := f.Update([]Rule{cidr}); err != nil {
		t.Fatal(err)
	}
	k.hits[0] = 1
	want[cidr.ID()] = 6
	if got := f.Hits(); !maps.Equal(got, want) {
		t.Errorf("after update: hits = %v, want %v", got, want)
	}
	if f.Hidden(&types.FlowEvent{Name: "a.noise.test", Verdict: types.VerdictAllow}) {
		t.Error("removed rule still hides")
	}
}

// A failed datapath write leaves no kernel rules behind: userspace filters
// everything, and no hits land on the wrong rule.
func TestFilterKernelFailure(t *testing.T) {
	k := &fakeKernel{}
	f := NewFilter(k)
	old, next := rule(t, "10.0.0.0/8"), rule(t, "53/udp")
	if err := f.Update([]Rule{old}); err != nil {
		t.Fatal(err)
	}
	k.hits[0], k.fail = 3, true
	if err := f.Update([]Rule{next}); err == nil {
		t.Fatal("no error")
	}
	if len(k.rules) != 0 {
		t.Errorf("kernel rules after a failure = %+v, want none", k.rules)
	}
	if h := f.Hits(); h[old.ID()] != 3 || h[next.ID()] != 0 {
		t.Errorf("hits = %v", h)
	}
	if !f.Excluded(&types.FlowEvent{DstPort: 53, Protocol: "udp", Verdict: types.VerdictAllow}) {
		t.Error("userspace does not filter after a kernel failure")
	}
	var many []Rule
	for i := range bpf.MaxExclusions + 1 {
		many = append(many, rule(t, fmt.Sprintf("%d", i+1)))
	}
	k.fail = false
	if err := f.Update(many); err == nil || len(k.rules) != 0 {
		t.Errorf("over the datapath cap: %v, %d kernel rules", err, len(k.rules))
	}
}
