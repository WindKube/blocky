package configsrc

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"blocky/internal/docker"
	"blocky/internal/types"
)

func dom(d string) Target { return Target{Domain: d} }
func port(p int) Target   { return Target{Port: p} }
func web(d string) Target { return Target{Domain: d, Port: 80} }
func ip(s string, p int) Target {
	return Target{IP: netip.MustParseAddr(s), Port: p, Proto: "tcp"}
}

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]Target{"domain:API.Example.com": dom("api.example.com"), "port:8080": port(8080),
		"ip:10.0.0.1:5432/tcp": ip("10.0.0.1", 5432), "domain:a.com:80": web("a.com")} {
		if got, err := ParseTarget(in); err != nil || got != want || got.String() != strings.ToLower(in) {
			t.Errorf("ParseTarget(%q) = %v, %v", in, got, err)
		}
	}
	if got, err := ParseTarget("domain:a.com:443"); err != nil || got != dom("a.com") {
		t.Errorf("ParseTarget(domain:a.com:443) = %v, %v", got, err)
	}
	for _, in := range []string{"", "domain:", "port:0", "port:65536", "port:x", "ip:1.2.3.4", "ip:1.2.3.4:80", "ip:1.2.3.4:0/tcp", "ip:1.2.3.4:80/icmp", "ip:[::1]:80/tcp", "domain:a.com:22", "domain::80"} {
		if _, err := ParseTarget(in); err == nil {
			t.Errorf("ParseTarget(%q): no error", in)
		}
	}
}

func TestPasses(t *testing.T) {
	legacy := Object{Domains: []string{"a.com"}}
	ports := Object{Ports: []int{53, 443}}
	both := Object{Domains: []string{"a.com"}, Ports: []int{53, 443}}
	no443 := Object{Domains: []string{"a.com"}, Ports: []int{8080}}
	for _, c := range []struct {
		o    Object
		t    Target
		want bool
	}{
		{Object{}, dom("x.com"), true},
		{Object{}, port(22), true},
		{legacy, dom("A.com"), true},
		{legacy, dom("b.com"), false},
		{legacy, port(53), true},
		{legacy, port(8080), false},
		{ports, dom("b.com"), true},
		{ports, port(443), true},
		{ports, port(8080), false},
		{both, dom("a.com"), true},
		{both, dom("b.com"), false},
		{no443, dom("a.com"), false},
		{no443, port(8080), true},
		{Object{}, ip("10.0.0.1", 22), true},
		{ports, ip("10.0.0.1", 443), true},
		{both, ip("10.0.0.1", 443), false},
		{both, Target{IP: netip.MustParseAddr("10.0.0.1"), Port: 443, Proto: "udp"}, true},
		{Object{Domains: []string{"a.com"}, Ports: []int{443}, CIDRs: []string{"10.0.0.1/32"}}, ip("10.0.0.1", 443), true},
		{ports, ip("10.0.0.1", 22), false},
		{Object{Ports: []int{443}, CIDRs: []string{"10.0.0.0/8"}}, ip("10.1.2.3", 22), true},
		{Object{Ports: []int{443}, CIDRs: []string{"10.0.0.0/8"}}, ip("11.0.0.1", 22), false},
		{Object{CIDRs: []string{"10.0.0.1"}}, ip("10.0.0.1", 22), true},
		{Object{CIDRs: []string{"10.0.0.1/32"}}, dom("a.com"), false},
		{Object{CIDRs: []string{"10.0.0.1/32"}}, port(53), true},
		{Object{Domains: []string{"*.a.com"}}, dom("x.y.a.com"), true},
		{Object{Domains: []string{"*.a.com"}}, dom("a.com"), true},
		{Object{Domains: []string{"*.a.com"}}, dom("ba.com"), false},
		{Object{Domains: []string{"*.a.com"}, DeniedDomains: []string{"gist.a.com"}}, dom("gist.a.com"), false},
		{Object{Domains: []string{"*.a.com"}, DeniedDomains: []string{"gist.a.com"}}, dom("api.a.com"), true},
		{Object{Observe: true, DeniedDomains: []string{"*.evil.com"}}, dom("x.evil.com"), false},
		{Object{DeniedDomains: []string{"*.evil.com"}}, dom("good.com"), true},
		{Object{Ports: []int{25}, DeniedPorts: []int{25}}, port(25), false},
		{Object{CIDRs: []string{"10.0.0.0/8"}, DeniedCIDRs: []string{"10.0.0.0/24"}}, ip("10.0.0.9", 22), false},
		{Object{CIDRs: []string{"10.0.0.0/8"}, DeniedCIDRs: []string{"10.0.0.0/24"}}, ip("10.1.0.9", 22), true},
		{Object{CIDRs: []string{"10.0.0.0/8"}, DeniedPorts: []int{22}}, ip("10.1.0.9", 22), false},
		{Object{Ports: []int{443}, DeniedPorts: []int{443}}, dom("a.com"), false},
		{legacy, web("a.com"), true},
		{legacy, web("b.com"), false},
		{both, web("a.com"), false},
		{Object{Domains: []string{"a.com"}, Ports: []int{80}}, web("a.com"), true},
		{Object{Domains: []string{"a.com"}, Ports: []int{80}}, web("b.com"), false},
		{Object{Domains: []string{"a.com"}, Ports: []int{80}}, dom("a.com"), false},
		{Object{Ports: []int{80}}, web("b.com"), true},
		{Object{Ports: []int{80}, DeniedPorts: []int{80}}, web("a.com"), false},
		{Object{Ports: []int{443}, DeniedPorts: []int{80}}, dom("a.com"), true},
		{Object{Observe: true, DeniedDomains: []string{"*.evil.com"}}, web("x.evil.com"), false},
		{Object{Domains: []string{"a.com"}, Ports: []int{80}}, ip("10.0.0.1", 80), false},
		{Object{Ports: []int{80}}, ip("10.0.0.1", 80), true},
	} {
		if got := c.o.Passes(c.t); got != c.want {
			t.Errorf("%+v.Passes(%v) = %v, want %v", c.o, c.t, got, c.want)
		}
	}
}

func TestAllowBlock(t *testing.T) {
	for _, c := range []struct {
		name  string
		in    Object
		allow bool
		t     Target
		want  Object
		err   error
	}{
		{"first allow stays observe", Object{}, true, dom("a.com"), Object{Domains: []string{"a.com"}, Observe: true}, nil},
		{"first port allow", Object{}, true, port(8080), Object{Ports: []int{8080}, Observe: true}, nil},
		{"allow domain", Object{Domains: []string{"a.com"}}, true, dom("b.com"), Object{Domains: []string{"a.com", "b.com"}}, nil},
		{"allow domain adds 443", Object{Ports: []int{8080}}, true, dom("a.com"), Object{Domains: []string{"a.com"}, Ports: []int{8080, 443}}, nil},
		{"allow http domain adds 80", Object{Domains: []string{"a.com"}, Ports: []int{443}}, true, web("b.com"), Object{Domains: []string{"a.com", "b.com"}, Ports: []int{443, 80}}, nil},
		{"allow http domain in legacy mode", Object{Domains: []string{"a.com"}}, true, web("b.com"), Object{Domains: []string{"a.com", "b.com"}}, nil},
		{"block last http domain drops 80", Object{Domains: []string{"a.com"}, Ports: []int{80, 8080}}, false, web("a.com"), Object{Ports: []int{8080}}, nil},
		{"block http domain passing by port denies", Object{Ports: []int{80}}, false, web("a.com"), Object{Ports: []int{80}, DeniedDomains: []string{"a.com"}}, nil},
		{"allow passing is a no-op", Object{Ports: []int{443}}, true, dom("a.com"), Object{Ports: []int{443}}, nil},
		{"allow port", Object{Ports: []int{443}}, true, port(8080), Object{Ports: []int{443, 8080}}, nil},
		{"allow port in legacy mode", Object{Domains: []string{"a.com"}}, true, port(8080), Object{Domains: []string{"a.com"}}, ErrModeChange},
		{"block domain", Object{Domains: []string{"a.com", "b.com"}}, false, dom("B.com"), Object{Domains: []string{"a.com"}}, nil},
		{"block last domain drops 443", Object{Domains: []string{"a.com"}, Ports: []int{443, 8080}}, false, dom("a.com"), Object{Ports: []int{8080}}, nil},
		{"block port", Object{Ports: []int{443, 8080}}, false, port(8080), Object{Ports: []int{443}}, nil},
		{"block blocked is a no-op", Object{Ports: []int{443}}, false, port(22), Object{Ports: []int{443}}, nil},
		{"block via broader rule denies", Object{Ports: []int{443}}, false, dom("a.com"), Object{Ports: []int{443}, DeniedDomains: []string{"a.com"}}, nil},
		{"block resolver dns denies the port", Object{Domains: []string{"a.com"}}, false, port(53), Object{Domains: []string{"a.com"}, DeniedPorts: []int{53}}, nil},
		{"block last enforced rule denies", Object{Domains: []string{"a.com"}}, false, dom("a.com"), Object{Domains: []string{"a.com"}, DeniedDomains: []string{"a.com"}}, nil},
		{"block in observe mode denies", Object{Domains: []string{"a.com"}, Observe: true}, false, dom("a.com"), Object{Domains: []string{"a.com"}, Observe: true, DeniedDomains: []string{"a.com"}}, nil},
		{"block without rules denies", Object{Observe: true}, false, dom("a.com"), Object{Observe: true, DeniedDomains: []string{"a.com"}}, nil},
		{"block under an allowed wildcard denies", Object{Domains: []string{"*.a.com"}}, false, dom("gist.a.com"), Object{Domains: []string{"*.a.com"}, DeniedDomains: []string{"gist.a.com"}}, nil},
		{"block denied is a no-op", Object{Observe: true, DeniedPorts: []int{22}}, false, port(22), Object{Observe: true, DeniedPorts: []int{22}}, nil},
		{"allow lifts its own deny", Object{Domains: []string{"*.a.com"}, DeniedDomains: []string{"gist.a.com"}}, true, dom("gist.a.com"), Object{Domains: []string{"*.a.com"}}, nil},
		{"allow lifts the deny, then adds", Object{Domains: []string{"a.com"}, DeniedDomains: []string{"b.com"}}, true, dom("b.com"), Object{Domains: []string{"a.com", "b.com"}}, nil},
		{"allow under a denied wildcard", Object{DeniedDomains: []string{"*.evil.com"}}, true, dom("x.evil.com"), Object{}, ErrDenied},
		{"allow ip in a denied range", Object{DeniedCIDRs: []string{"10.0.0.0/8"}}, true, ip("10.0.0.1", 22), Object{}, ErrDenied},
		{"allow a denied ip", Object{Observe: true, DeniedCIDRs: []string{"10.0.0.1/32"}}, true, ip("10.0.0.1", 22), Object{Observe: true}, nil},
		{"first ip allow", Object{}, true, ip("10.0.0.1", 5432), Object{CIDRs: []string{"10.0.0.1/32"}, Observe: true}, nil},
		{"allow ip in legacy mode", Object{Domains: []string{"a.com"}}, true, ip("10.0.0.1", 5432), Object{Domains: []string{"a.com"}, CIDRs: []string{"10.0.0.1/32"}}, nil},
		{"allow ip in a range is a no-op", Object{Ports: []int{443}, CIDRs: []string{"10.0.0.0/8"}}, true, ip("10.0.0.1", 22), Object{Ports: []int{443}, CIDRs: []string{"10.0.0.0/8"}}, nil},
		{"allow ip on an allowed port is a no-op", Object{Ports: []int{443}}, true, ip("10.0.0.1", 443), Object{Ports: []int{443}}, nil},
		{"allow port with only cidrs", Object{CIDRs: []string{"10.0.0.1/32"}}, true, port(8080), Object{CIDRs: []string{"10.0.0.1/32"}}, ErrModeChange},
		{"block ip", Object{Ports: []int{443}, CIDRs: []string{"10.0.0.1/32", "10.0.0.2/32"}}, false, ip("10.0.0.1", 22), Object{Ports: []int{443}, CIDRs: []string{"10.0.0.2/32"}}, nil},
		{"block bare ip", Object{Ports: []int{443}, CIDRs: []string{"10.0.0.1"}}, false, ip("10.0.0.1", 22), Object{Ports: []int{443}}, nil},
		{"allow sni-less https ip", Object{Domains: []string{"a.com"}, Ports: []int{53, 443}}, true, ip("10.0.0.1", 443), Object{Domains: []string{"a.com"}, Ports: []int{53, 443}, CIDRs: []string{"10.0.0.1/32"}}, nil},
		{"block sni-less https ip", Object{Domains: []string{"a.com"}, Ports: []int{53, 443}, CIDRs: []string{"10.0.0.1/32"}}, false, ip("10.0.0.1", 443), Object{Domains: []string{"a.com"}, Ports: []int{53, 443}}, nil},
		{"block ip in a range", Object{Ports: []int{443}, CIDRs: []string{"10.0.0.0/8"}}, false, ip("10.0.0.1", 22), Object{Ports: []int{443}, CIDRs: []string{"10.0.0.0/8"}, DeniedCIDRs: []string{"10.0.0.1/32"}}, nil},
		{"block ip allowed by its port", Object{Ports: []int{22}, CIDRs: []string{"10.0.0.1/32"}}, false, ip("10.0.0.1", 22), Object{Ports: []int{22}, CIDRs: []string{"10.0.0.1/32"}, DeniedCIDRs: []string{"10.0.0.1/32"}}, nil},
		{"block last enforced ip", Object{CIDRs: []string{"10.0.0.1/32"}}, false, ip("10.0.0.1", 22), Object{CIDRs: []string{"10.0.0.1/32"}, DeniedCIDRs: []string{"10.0.0.1/32"}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := c.in
			beforeDomains := slices.Clone(c.in.Domains)
			var got Object
			var err error
			if c.allow {
				got, err = c.in.Allow(c.t)
			} else {
				got, err = c.in.Block(c.t)
			}
			if !errors.Is(err, c.err) {
				t.Fatalf("err = %v, want %v", err, c.err)
			}
			if c.err == nil && !got.SameRules(c.want) {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
			if !slices.Equal(before.Domains, beforeDomains) {
				t.Errorf("input mutated: %v", before.Domains)
			}
		})
	}
}

func TestStoreEdit(t *testing.T) {
	ctx := context.Background()
	labels := NewDockerLabels()
	labels.Set([]docker.Container{labelled("c1", "web", nil)})
	api := NewLocal(OriginAPI, filepath.Join(t.TempDir(), "api.json"))
	_ = api.Put(ctx, Object{Name: "svc", Ports: []int{443}})
	ui := NewLocal(OriginUI, filepath.Join(t.TempDir(), "ui.json"))
	_ = ui.Put(ctx, Object{Name: "web", Ports: []int{443}})
	s := newTestStore(t, labels, api, ui)
	notified := s.Subscribe()
	allow := func(tg Target) func(Object, bool) (*Object, error) {
		return func(o Object, _ bool) (*Object, error) {
			o, err := o.Allow(tg)
			return &o, err
		}
	}

	var ro *ReadOnlyError
	if _, _, err := s.Edit(ctx, OriginUI, "web", allow(port(80))); !errors.As(err, &ro) || ro.Owner != OriginDocker {
		t.Fatalf("label-owned web, with a shadowed ui copy: %v", err)
	}

	after, found, err := s.Edit(ctx, OriginUI, "new", allow(dom("a.com")))
	if err != nil || !found || after.Origin != OriginUI || !after.Observe || !slices.Equal(after.Domains, []string{"a.com"}) {
		t.Fatalf("create: %+v %v %v", after, found, err)
	}
	select {
	case <-notified:
	default:
		t.Error("no notification after an edit")
	}

	after, _, err = s.Edit(ctx, OriginUI, "svc", allow(port(8080)))
	if err != nil || after.Origin != OriginAPI || !slices.Equal(after.Ports, []int{443, 8080}) {
		t.Fatalf("ui edit of an api object stays api: %+v %v", after, err)
	}
	<-notified

	if _, _, err := s.Edit(ctx, OriginUI, "svc", allow(port(8080))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-notified:
		t.Error("notified after an edit that changed nothing")
	default:
	}

	if _, found, err := s.Edit(ctx, OriginUI, "new", func(Object, bool) (*Object, error) { return nil, nil }); err != nil || found {
		t.Fatalf("delete: %v %v", found, err)
	}

	s.LockAPI(true)
	if _, _, err := s.Edit(ctx, OriginUI, "svc", allow(port(22))); !errors.As(err, &ro) || !ro.Locked {
		t.Fatalf("locked api object: %v", err)
	}
	s.Unsubscribe(notified)
}

func TestRule(t *testing.T) {
	legacy := Object{Domains: []string{"API.example.com"}, CIDRs: []string{"10.0.0.0/8"}}
	ports := Object{Domains: []string{"api.example.com"}, Ports: []int{53, 443, 5432}}
	portsOnly := Object{Ports: []int{443}}
	ip := func(s string, port int, proto string) Target {
		return Target{IP: netip.MustParseAddr(s), Port: port, Proto: proto}
	}
	for _, c := range []struct {
		o    Object
		t    Target
		want string
	}{
		{legacy, Target{Domain: "api.example.com"}, "domain API.example.com"},
		{legacy, Target{Domain: "other.example.com"}, ""},
		{legacy, ip("10.1.2.3", 22, "tcp"), "cidr 10.0.0.0/8"},
		{legacy, ip("8.8.8.8", 22, "tcp"), ""},
		{legacy, Target{Port: 53}, "dns resolvers"},
		{ports, Target{Domain: "api.example.com"}, "domain api.example.com"},
		{ports, ip("8.8.8.8", 5432, "tcp"), "port 5432"},
		{ports, ip("8.8.8.8", 443, "tcp"), ""},
		{portsOnly, Target{Domain: "any.example.com"}, "port 443"},
		{Object{Observe: true}, Target{Domain: "api.example.com"}, ""},
		{Object{Domains: []string{"*.example.com"}}, Target{Domain: "a.example.com"}, "domain *.example.com"},
		{Object{Domains: []string{"*.example.com"}, DeniedDomains: []string{"gist.example.com"}}, Target{Domain: "gist.example.com"}, "deny domain gist.example.com"},
		{Object{Observe: true, DeniedPorts: []int{22}}, ip("8.8.8.8", 22, "tcp"), "deny port 22"},
		{Object{Ports: []int{5432}, DeniedCIDRs: []string{"10.0.0.0/8"}}, ip("10.1.2.3", 5432, "tcp"), "deny cidr 10.0.0.0/8"},
		{Object{DeniedPorts: []int{443}}, Target{Domain: "a.example.com"}, "deny port 443"},
	} {
		if got := c.o.Rule(c.t); got != c.want {
			t.Errorf("%+v.Rule(%v) = %q, want %q", c.o, c.t, got, c.want)
		}
	}
	ev := types.FlowEvent{ContainerName: "web", Name: "unlisted.example.com", DstIP: "1.1.1.1", DstPort: 53, Protocol: "udp"}
	if got := legacy.RuleFor(ev); got != "dns resolvers" {
		t.Errorf("RuleFor(DNS query) = %q", got)
	}
}
