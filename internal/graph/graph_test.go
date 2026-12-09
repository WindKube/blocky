package graph

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"blocky/internal/types"
)

type fakeReg map[string]types.Container // by IP

func (r fakeReg) Get(id string) (types.Container, bool) {
	for _, c := range r {
		if c.ID == id {
			return c, true
		}
	}
	return types.Container{}, false
}

func (r fakeReg) LookupByIP(ip string) (types.Container, bool) {
	c, ok := r[ip]
	return c, ok
}

var t0 = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

const (
	webID = "aaaaaaaaaaaa1111"
	dbID  = "bbbbbbbbbbbb2222"
)

var reg = fakeReg{
	"172.17.0.2": {ID: webID, Name: "web", Image: "nginx", Status: "active", Policy: types.Policy{Ports: []uint16{443}}},
	"172.17.0.3": {ID: dbID, Name: "db", Status: "active", Policy: types.Policy{Observe: true}},
}

func ev(at time.Duration, dst string, port uint16, name string, v types.Verdict, r types.Reason) types.FlowEvent {
	return types.FlowEvent{Timestamp: t0.Add(at), ContainerID: webID, ContainerName: "web", Ifindex: 7,
		SrcIP: "172.17.0.2", DstIP: dst, DstPort: port, Protocol: "tcp", Name: name, Verdict: v, Reason: r}
}

func newGraph(lim Limits) *Graph {
	if lim.MaxEdges == 0 {
		lim.MaxEdges = 100
	}
	if lim.MaxDestPerContainer == 0 {
		lim.MaxDestPerContainer = 100
	}
	if lim.Retention == 0 {
		lim.Retention = time.Hour
	}
	g := New(lim, reg)
	g.now = func() time.Time { return t0.Add(time.Minute) }
	return g
}

func all() Filter { return Filter{DNS: true, IP: true} }

func edgeTo(s Snapshot, dst string) *Edge {
	for i := range s.Edges {
		if s.Edges[i].Target == dst {
			return &s.Edges[i]
		}
	}
	return nil
}

func nodeByID(s Snapshot, id string) *Node {
	for i := range s.Nodes {
		if s.Nodes[i].ID == id {
			return &s.Nodes[i]
		}
	}
	return nil
}

func TestIdentities(t *testing.T) {
	g := newGraph(Limits{})
	g.Observe(ev(0, "1.2.3.4", 443, "api.example.com", types.VerdictAllow, types.ReasonSNIAllowed))
	g.Observe(ev(1, "1.2.3.5", 443, "api.example.com", types.VerdictDrop, types.ReasonSNIBlocked))
	g.Observe(ev(2, "10.0.0.9", 5432, "", types.VerdictDrop, types.ReasonPortBlocked))
	g.Observe(ev(3, "8.8.8.8", 9000, "", types.VerdictDrop, types.ReasonPortBlocked))
	dns := ev(4, "192.168.1.1", 53, "api.example.com", types.VerdictAllow, types.ReasonDNSExempt)
	dns.Protocol = "udp"
	g.Observe(dns)
	g.Observe(ev(5, "172.17.0.3", 5432, "", types.VerdictAllow, types.ReasonPortAllowed))
	g.Observe(ev(6, "172.17.0.2", 80, "", types.VerdictAllow, types.ReasonPortAllowed)) // itself: not a peer
	g.Observe(ev(7, "0.0.0.0", 443, "", types.VerdictDrop, types.ReasonIPv6Blocked))

	s := g.Snapshot(all())
	for _, want := range []struct{ id, kind, label, scope string }{
		{"c:aaaaaaaaaaaa", KindContainer, "web", ""},
		{"d:api.example.com", KindDomain, "api.example.com", ""},
		{"ip:10.0.0.9", KindIP, "10.0.0.9", "private"},
		{"ip:8.8.8.8", KindIP, "8.8.8.8", "public"},
		{"dns:192.168.1.1", KindDNS, "192.168.1.1", ""},
		{"c:bbbbbbbbbbbb", KindContainer, "db", ""},
		{"ip:172.17.0.2", KindIP, "172.17.0.2", "private"},
		{"ip:ipv6", KindIP, "IPv6", "ipv6"},
	} {
		n := nodeByID(s, want.id)
		if n == nil || n.Kind != want.kind || n.Label != want.label || n.Scope != want.scope {
			t.Errorf("node %s = %+v, want %+v", want.id, n, want)
		}
	}
	if len(s.Nodes) != 8 || len(s.Edges) != 7 {
		t.Fatalf("got %d nodes, %d edges", len(s.Nodes), len(s.Edges))
	}

	web := nodeByID(s, "c:aaaaaaaaaaaa")
	if web.Image != "nginx" || web.Mode != "enforce" || web.Status != "active" {
		t.Errorf("web annotations: %+v", web)
	}
	if db := nodeByID(s, "c:bbbbbbbbbbbb"); db.Mode != "observe" {
		t.Errorf("db mode: %+v", db)
	}
	if d := nodeByID(s, "d:api.example.com"); !slices.Equal(d.IPs, []string{"1.2.3.5", "1.2.3.4"}) {
		t.Errorf("domain IPs: %v", d.IPs)
	}

	api := edgeTo(s, "d:api.example.com")
	if api.Verdict != "mixed" || len(api.Ports) != 1 {
		t.Fatalf("api edge: %+v", api)
	}
	if p := api.Ports[0]; p.Port != 443 || p.Flows != 2 || p.Allowed != 1 || p.Dropped != 1 ||
		!slices.Equal(p.Reasons, []types.Reason{types.ReasonSNIAllowed, types.ReasonSNIBlocked}) {
		t.Errorf("api port: %+v", p)
	}
	if e := edgeTo(s, "dns:192.168.1.1"); !slices.Equal(e.Queries, []string{"api.example.com"}) || e.Ports[0].Proto != "udp" {
		t.Errorf("dns edge: %+v", e)
	}
	if e := edgeTo(s, "ip:10.0.0.9"); e.Verdict != "drop" {
		t.Errorf("ip edge: %+v", e)
	}
	if e := edgeTo(s, "ip:ipv6"); e.Ports[0].Proto != "ipv6/tcp" {
		t.Errorf("ipv6 edge: %+v", e)
	}
	if s.Edges[0].Target != "ip:ipv6" {
		t.Errorf("edges not newest first: %v", s.Edges[0].ID)
	}
}

func TestUnknownContainer(t *testing.T) {
	g := newGraph(Limits{})
	e := ev(0, "1.1.1.1", 443, "", types.VerdictAllow, types.ReasonPortAllowed)
	e.ContainerID, e.ContainerName = "", ""
	g.Observe(e)
	g.Observe(ev(0, "1.1.1.1", 443, "", types.VerdictAllow, types.ReasonPortAllowed))
	gone := ev(0, "1.1.1.1", 443, "", types.VerdictAllow, types.ReasonPortAllowed)
	gone.ContainerID, gone.ContainerName = "cccccccccccc3333", "old"
	g.Observe(gone)
	s := g.Snapshot(all())
	if n := nodeByID(s, "if:7"); n == nil || n.Label != "if7" || n.Status != "gone" {
		t.Errorf("if node: %+v", n)
	}
	if n := nodeByID(s, "c:cccccccccccc"); n == nil || n.Label != "old" || n.Status != "gone" {
		t.Errorf("gone node: %+v", n)
	}
}

func TestFilters(t *testing.T) {
	g := newGraph(Limits{})
	g.Observe(ev(-30*time.Minute, "1.1.1.1", 443, "old.example", types.VerdictAllow, types.ReasonSNIAllowed))
	g.Observe(ev(0, "1.2.3.4", 443, "api.example.com", types.VerdictAllow, types.ReasonSNIAllowed))
	g.Observe(ev(0, "1.2.3.4", 80, "api.example.com", types.VerdictDrop, types.ReasonPortBlocked))
	g.Observe(ev(0, "9.9.9.9", 9000, "", types.VerdictDrop, types.ReasonPortBlocked))
	dns := ev(0, "192.168.1.1", 53, "x", types.VerdictAllow, types.ReasonDNSExempt)
	g.Observe(dns)
	g.Observe(ev(0, "172.17.0.3", 5432, "", types.VerdictAllow, types.ReasonPortAllowed))
	fromDB := ev(0, "5.5.5.5", 443, "db.example", types.VerdictAllow, types.ReasonSNIAllowed)
	fromDB.ContainerID, fromDB.ContainerName = dbID, "db"
	g.Observe(fromDB)

	targets := func(f Filter) []string {
		var out []string
		for _, e := range g.Snapshot(f).Edges {
			out = append(out, e.Source+">"+e.Target)
		}
		slices.Sort(out)
		return out
	}
	for name, tc := range map[string]struct {
		f    Filter
		want []string
	}{
		"window": {Filter{Window: 5 * time.Minute, DNS: true, IP: true}, []string{
			"c:aaaaaaaaaaaa>c:bbbbbbbbbbbb", "c:aaaaaaaaaaaa>d:api.example.com", "c:aaaaaaaaaaaa>dns:192.168.1.1",
			"c:aaaaaaaaaaaa>ip:9.9.9.9", "c:bbbbbbbbbbbb>d:db.example"}},
		"defaults hide dns": {Filter{Window: 5 * time.Minute, IP: true}, []string{
			"c:aaaaaaaaaaaa>c:bbbbbbbbbbbb", "c:aaaaaaaaaaaa>d:api.example.com",
			"c:aaaaaaaaaaaa>ip:9.9.9.9", "c:bbbbbbbbbbbb>d:db.example"}},
		"no ip": {Filter{Window: 5 * time.Minute}, []string{
			"c:aaaaaaaaaaaa>c:bbbbbbbbbbbb", "c:aaaaaaaaaaaa>d:api.example.com", "c:bbbbbbbbbbbb>d:db.example"}},
		"drop": {Filter{Window: 5 * time.Minute, IP: true, Verdicts: []types.Verdict{types.VerdictDrop}}, []string{
			"c:aaaaaaaaaaaa>d:api.example.com", "c:aaaaaaaaaaaa>ip:9.9.9.9"}},
		"container name keeps edges to it": {Filter{Containers: []string{"db"}}, []string{
			"c:aaaaaaaaaaaa>c:bbbbbbbbbbbb", "c:bbbbbbbbbbbb>d:db.example"}},
		"container ID prefix": {Filter{Containers: []string{"aaaaaaaa"}, Window: 5 * time.Minute, IP: true}, []string{
			"c:aaaaaaaaaaaa>c:bbbbbbbbbbbb", "c:aaaaaaaaaaaa>d:api.example.com", "c:aaaaaaaaaaaa>ip:9.9.9.9"}},
		"unknown container": {Filter{Containers: []string{"nope"}}, nil},
	} {
		if got := targets(tc.f); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %v\nwant %v", name, got, tc.want)
		}
	}

	s := g.Snapshot(Filter{Window: 5 * time.Minute, IP: true, Verdicts: []types.Verdict{types.VerdictDrop}})
	if e := edgeTo(s, "d:api.example.com"); e.Verdict != "drop" || len(e.Ports) != 1 || e.Ports[0].Port != 80 {
		t.Errorf("verdict filter keeps only matching ports: %+v", e)
	}
	s = g.Snapshot(Filter{Limit: 2, DNS: true, IP: true})
	if len(s.Edges) != 2 || !s.Truncated || len(s.Nodes) != 3 {
		t.Errorf("limit: %d edges, %d nodes, truncated %v", len(s.Edges), len(s.Nodes), s.Truncated)
	}
	if s := g.Snapshot(all()); s.Truncated {
		t.Error("truncated without a limit")
	}
}

func TestPerContainerCap(t *testing.T) {
	g := newGraph(Limits{MaxDestPerContainer: 2})
	for i := range 5 {
		g.Observe(ev(0, fmt.Sprintf("1.1.1.%d", i), 443, "", types.VerdictAllow, types.ReasonPortAllowed))
	}
	g.Observe(ev(0, "1.1.1.0", 80, "", types.VerdictAllow, types.ReasonPortAllowed)) // known destination
	g.Observe(ev(0, "2.2.2.2", 22, "", types.VerdictDrop, types.ReasonPortBlocked))
	s := g.Snapshot(all())
	if len(s.Edges) != 3 {
		t.Fatalf("edges: %+v", s.Edges)
	}
	if e := edgeTo(s, "ip:1.1.1.0"); len(e.Ports) != 2 {
		t.Errorf("known destination keeps its edge: %+v", e)
	}
	o := edgeTo(s, "o:aaaaaaaaaaaa")
	if o == nil || o.Verdict != "mixed" || len(o.Ports) != 2 || o.Ports[1].Flows != 3 {
		t.Fatalf("overflow edge: %+v", o)
	}
	if n := nodeByID(s, "o:aaaaaaaaaaaa"); n.Kind != KindOther {
		t.Errorf("overflow node: %+v", n)
	}
}

func TestGlobalCapAndSweep(t *testing.T) {
	g := newGraph(Limits{MaxEdges: 3, Retention: 10 * time.Minute})
	for i := range 5 {
		g.Observe(ev(time.Duration(i)*time.Minute-20*time.Minute, fmt.Sprintf("1.1.1.%d", i), 443, "", types.VerdictAllow, types.ReasonPortAllowed))
	}
	g.Observe(ev(0, "1.1.1.2", 443, "", types.VerdictAllow, types.ReasonPortAllowed)) // refresh
	if len(g.edges) != 3 {
		t.Fatalf("edges: %d", len(g.edges))
	}
	for _, gone := range []string{"ip:1.1.1.0", "ip:1.1.1.1"} {
		if _, ok := g.nodes[gone]; ok {
			t.Errorf("%s not evicted", gone)
		}
	}
	rev := g.Revision()
	g.Sweep()
	if len(g.edges) != 1 || len(g.nodes) != 2 || len(g.dests["c:aaaaaaaaaaaa"]) != 1 {
		t.Fatalf("after sweep: %d edges, %d nodes", len(g.edges), len(g.nodes))
	}
	if g.Revision() == rev {
		t.Error("sweep did not bump the revision")
	}
	if _, ok := g.edges[[2]string{"c:aaaaaaaaaaaa", "ip:1.1.1.2"}]; !ok {
		t.Error("refreshed edge swept")
	}
}

func TestFlows(t *testing.T) {
	g := newGraph(Limits{})
	events := []types.FlowEvent{
		ev(0, "1.2.3.4", 443, "api.example.com", types.VerdictAllow, types.ReasonSNIAllowed),
		ev(1, "9.9.9.9", 9000, "", types.VerdictDrop, types.ReasonPortBlocked),
		ev(2, "1.2.3.4", 443, "api.example.com", types.VerdictDrop, types.ReasonSNIBlocked),
		ev(3, "172.17.0.3", 5432, "", types.VerdictAllow, types.ReasonPortAllowed),
	}
	got := g.Flows(events, "web", "d:api.example.com", 10)
	if len(got) != 2 || got[0].Verdict != types.VerdictDrop {
		t.Errorf("domain flows: %+v", got)
	}
	if got := g.Flows(events, "db", "", 10); len(got) != 1 || got[0].DstPort != 5432 {
		t.Errorf("flows to a container: %+v", got)
	}
	if got := g.Flows(events, "", "", 3); len(got) != 3 {
		t.Errorf("limit: %d", len(got))
	}
}

func TestRepliesAndPortCap(t *testing.T) {
	r := fakeReg{"172.17.0.2": {ID: webID, Name: "web", Policy: types.Policy{Ports: []uint16{443}, Inbound: []string{"8080/tcp"}}}}
	g := New(Limits{MaxEdges: 100, MaxDestPerContainer: 100, Retention: time.Hour}, r)
	g.now = func() time.Time { return t0.Add(time.Minute) }
	for i := range 3 {
		e := ev(0, "203.0.113.9", uint16(40000+i), "", types.VerdictDrop, types.ReasonPortBlocked)
		e.SrcPort = 8080
		g.Observe(e)
	}
	for i := range maxPortsPerEdge + 5 {
		e := ev(0, "203.0.113.10", uint16(50000+i), "", types.VerdictDrop, types.ReasonPortBlocked)
		e.SrcPort = 9000
		g.Observe(e)
	}
	s := g.Snapshot(all())
	rep := edgeTo(s, "ip:203.0.113.9")
	if rep == nil || len(rep.Ports) != 1 || !reflect.DeepEqual(rep.Ports[0], PortStat{Port: 8080, Proto: "tcp", Reply: true, Flows: 3, Dropped: 3,
		Reasons: []types.Reason{types.ReasonPortBlocked}, LastSeen: t0}) {
		t.Fatalf("reply edge: %+v", rep)
	}
	capped := edgeTo(s, "ip:203.0.113.10")
	if capped == nil || len(capped.Ports) != maxPortsPerEdge+1 || capped.Ports[0].Port != 0 || capped.Ports[0].Flows != 5 {
		t.Fatalf("capped edge: %d ports, first %+v", len(capped.Ports), capped.Ports[0])
	}
}

func TestPurge(t *testing.T) {
	g := newGraph(Limits{})
	g.Observe(ev(0, "192.0.2.1", 443, "noise.test", types.VerdictAllow, types.ReasonSNIAllowed))
	g.Observe(ev(0, "192.0.2.9", 8080, "", types.VerdictAllow, types.ReasonPortAllowed))
	g.Observe(ev(0, "192.0.2.9", 8080, "", types.VerdictDrop, types.ReasonPortBlocked))
	g.Observe(ev(0, "192.0.2.9", 22, "", types.VerdictAllow, types.ReasonPortAllowed))
	dns := ev(0, "10.0.0.53", 53, "noise.test", types.VerdictAllow, types.ReasonDNSExempt)
	dns.Protocol = "udp"
	g.Observe(dns)
	dns.Name = "keep.test"
	g.Observe(dns)

	// Hide noise.test and allowed tcp/8080.
	g.Purge(func(e *types.FlowEvent) bool {
		return e.Name == "noise.test" || e.DstPort == 8080 && e.Verdict == types.VerdictAllow
	})
	s := g.Snapshot(all())
	if edgeTo(s, "d:noise.test") != nil || nodeByID(s, "d:noise.test") != nil {
		t.Error("excluded domain still on the map")
	}
	ip := edgeTo(s, "ip:192.0.2.9")
	if ip == nil || len(ip.Ports) != 2 {
		t.Fatalf("ip edge = %+v, want ports 22 and the dropped 8080", ip)
	}
	for _, p := range ip.Ports {
		if p.Port == 8080 && (p.Allowed != 0 || p.Dropped != 1 || p.Flows != 1) {
			t.Errorf("8080 = %+v, want only the drop", p)
		}
	}
	if d := edgeTo(s, "dns:10.0.0.53"); d == nil || !slices.Equal(d.Queries, []string{"keep.test"}) {
		t.Errorf("dns edge = %+v, want only keep.test queried", d)
	}
}

func TestIngressIsNotAnEdge(t *testing.T) {
	g := newGraph(Limits{})
	in := ev(0, "172.17.0.3", 8080, "", types.VerdictAllow, types.ReasonIngress)
	in.Direction = types.DirIngress
	g.Observe(in)
	if s := g.Snapshot(all()); len(s.Edges) != 0 {
		t.Errorf("edges = %+v", s.Edges)
	}
}
