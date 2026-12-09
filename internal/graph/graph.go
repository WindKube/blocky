// Package graph aggregates flow events into a per-container connection graph:
// container nodes, destination nodes (domain, IP, DNS resolver, other
// container) and one edge per (source, destination) with per-port counters.
// Memory is bounded by a global edge cap, a per-container destination cap and
// idle retention.
package graph

import (
	"container/list"
	"context"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"blocky/internal/types"
)

// Node kinds.
const (
	KindContainer = "container"
	KindDomain    = "domain"
	KindIP        = "ip"
	KindDNS       = "dns"
	KindOther     = "other"
)

const (
	maxDomainIPs    = 16
	maxQueries      = 8
	maxPortsPerEdge = 64
)

// Registry resolves containers for node labels and container-to-container
// edges. Implemented by the reconciler.
type Registry interface {
	Get(id string) (types.Container, bool)
	LookupByIP(ip string) (types.Container, bool)
}

// Limits bound the graph's memory.
type Limits struct {
	MaxEdges            int
	MaxDestPerContainer int
	Retention           time.Duration
}

type portKey struct {
	port  uint16
	proto string
	reply bool
}

type portStat struct {
	flows, allowed, dropped uint64
	reasons                 []types.Reason
	lastSeen                time.Time
}

type edge struct {
	src, dst            string
	ports               map[portKey]*portStat
	queries             []string
	firstSeen, lastSeen time.Time
	elem                *list.Element
}

type node struct {
	kind, label string
	ips         []string
	containerID string
	refs        int
}

// Graph is safe for concurrent use.
type Graph struct {
	lim Limits
	reg Registry
	now func() time.Time

	mu    sync.Mutex
	rev   uint64
	nodes map[string]*node
	edges map[[2]string]*edge
	lru   *list.List // *edge, most recently seen first
	dests map[string]map[string]struct{}
}

// New builds a Graph. reg may be nil.
func New(lim Limits, reg Registry) *Graph {
	return &Graph{
		lim:   lim,
		reg:   reg,
		now:   time.Now,
		nodes: map[string]*node{},
		edges: map[[2]string]*edge{},
		lru:   list.New(),
		dests: map[string]map[string]struct{}{},
	}
}

// Revision changes whenever an edge is added, updated or evicted.
func (g *Graph) Revision() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.rev
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func srcOf(ev *types.FlowEvent) (id string, n node) {
	if ev.ContainerID == "" {
		label := "if" + strconv.Itoa(ev.Ifindex)
		return "if:" + strconv.Itoa(ev.Ifindex), node{kind: KindContainer, label: label}
	}
	label := ev.ContainerName
	if label == "" {
		label = shortID(ev.ContainerID)
	}
	return "c:" + shortID(ev.ContainerID), node{kind: KindContainer, label: label, containerID: ev.ContainerID}
}

// dstOf names the destination of ev. DNS traffic goes to the resolver node
// (the queried name is recorded on the edge), then a managed container owning
// the IP, then the SNI or DNS-derived name, then the bare IP.
func (g *Graph) dstOf(ev *types.FlowEvent) (id string, n node) {
	switch {
	case ev.Reason == types.ReasonIPv6Blocked:
		return "ip:ipv6", node{kind: KindIP, label: "IPv6"}
	case ev.DstPort == 53:
		return "dns:" + ev.DstIP, node{kind: KindDNS, label: ev.DstIP}
	}
	if g.reg != nil {
		if c, ok := g.reg.LookupByIP(ev.DstIP); ok && c.ID != ev.ContainerID {
			label := c.Name
			if label == "" {
				label = shortID(c.ID)
			}
			return "c:" + shortID(c.ID), node{kind: KindContainer, label: label, containerID: c.ID}
		}
	}
	if ev.Name != "" {
		return "d:" + ev.Name, node{kind: KindDomain, label: ev.Name}
	}
	return "ip:" + ev.DstIP, node{kind: KindIP, label: ev.DstIP}
}

// portOf keys ev by its destination port, or by its source port when that is
// one of the container's exposed ports: a server's reply whose inbound ct
// entry is gone (e.g. after a policy change) is judged like a new flow to the
// client's ephemeral port, and would otherwise add a port per connection.
func (g *Graph) portOf(ev *types.FlowEvent) portKey {
	if ev.Reason == types.ReasonIPv6Blocked {
		return portKey{port: ev.DstPort, proto: "ipv6/" + ev.Protocol}
	}
	if g.reg != nil && ev.ContainerID != "" && ev.SrcPort != 0 {
		if c, ok := g.reg.Get(ev.ContainerID); ok {
			exposed := strconv.Itoa(int(ev.SrcPort)) + "/" + ev.Protocol
			if slices.Contains(c.Policy.Inbound, exposed) {
				return portKey{port: ev.SrcPort, proto: ev.Protocol, reply: true}
			}
		}
	}
	return portKey{port: ev.DstPort, proto: ev.Protocol}
}

// Observe adds one flow event. Called by the tap hub for every event.
// Ingress is left out: edges are egress, and a container-to-container
// connection is already the sender's edge.
func (g *Graph) Observe(ev types.FlowEvent) {
	if ev.Ingress() {
		return
	}
	src, sn := srcOf(&ev)
	dst, dn := g.dstOf(&ev)
	pk := g.portOf(&ev)
	now := ev.Timestamp
	if now.IsZero() {
		now = g.now()
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	g.rev++
	e, ok := g.edges[[2]string{src, dst}]
	if !ok {
		ds := g.dests[src]
		if _, known := ds[dst]; !known && len(ds) >= g.lim.MaxDestPerContainer {
			dst, dn = "o:"+strings.TrimPrefix(src, "c:"), node{kind: KindOther, label: "other destinations"}
			e, ok = g.edges[[2]string{src, dst}]
		}
	}
	if !ok {
		e = &edge{src: src, dst: dst, ports: map[portKey]*portStat{}, firstSeen: now}
		g.edges[[2]string{src, dst}] = e
		e.elem = g.lru.PushFront(e)
		g.ref(src, sn)
		g.ref(dst, dn)
		if g.dests[src] == nil {
			g.dests[src] = map[string]struct{}{}
		}
		g.dests[src][dst] = struct{}{}
		for len(g.edges) > g.lim.MaxEdges {
			g.remove(g.lru.Back().Value.(*edge))
		}
	} else {
		g.lru.MoveToFront(e.elem)
	}
	if now.After(e.lastSeen) {
		e.lastSeen = now
	}

	ps := e.ports[pk]
	if ps == nil && len(e.ports) >= maxPortsPerEdge {
		pk = portKey{proto: pk.proto}
		ps = e.ports[pk]
	}
	if ps == nil {
		ps = &portStat{}
		e.ports[pk] = ps
	}
	ps.flows++
	if ev.Verdict == types.VerdictDrop {
		ps.dropped++
	} else {
		ps.allowed++
	}
	if !slices.Contains(ps.reasons, ev.Reason) {
		ps.reasons = append(ps.reasons, ev.Reason)
	}
	if now.After(ps.lastSeen) {
		ps.lastSeen = now
	}

	if dn.kind == KindDNS && ev.Name != "" {
		e.queries = mru(e.queries, ev.Name, maxQueries)
	}
	if dn.kind == KindDomain {
		n := g.nodes[dst]
		if !slices.Contains(n.ips, ev.DstIP) {
			n.ips = mru(n.ips, ev.DstIP, maxDomainIPs)
		}
	}
	if sn.containerID != "" {
		g.nodes[src].label = sn.label
	}
}

func mru(list []string, v string, limit int) []string {
	list = slices.DeleteFunc(list, func(s string) bool { return s == v })
	list = append([]string{v}, list...)
	if len(list) > limit {
		list = list[:limit]
	}
	return list
}

func (g *Graph) ref(id string, n node) {
	if cur, ok := g.nodes[id]; ok {
		cur.refs++
		return
	}
	n.refs = 1
	g.nodes[id] = &n
}

func (g *Graph) unref(id string) {
	if n := g.nodes[id]; n != nil {
		if n.refs--; n.refs <= 0 {
			delete(g.nodes, id)
		}
	}
}

func (g *Graph) remove(e *edge) {
	delete(g.edges, [2]string{e.src, e.dst})
	g.lru.Remove(e.elem)
	if ds := g.dests[e.src]; ds != nil {
		delete(ds, e.dst)
		if len(ds) == 0 {
			delete(g.dests, e.src)
		}
	}
	g.unref(e.src)
	g.unref(e.dst)
	g.rev++
}

// Sweep evicts edges idle for longer than the retention.
func (g *Graph) Sweep() {
	cutoff := g.now().Add(-g.lim.Retention)
	g.mu.Lock()
	defer g.mu.Unlock()
	for el := g.lru.Back(); el != nil; el = g.lru.Back() {
		e := el.Value.(*edge)
		if !e.lastSeen.Before(cutoff) {
			return
		}
		g.remove(e)
	}
}

// Purge forgets the flows hidden reports true for. An edge keeps no single
// flows, so each port's allowed and dropped counts are judged as one event
// to the destination (to each IP of a domain, all of which must be hidden),
// and a resolver's queried names one by one.
func (g *Graph) Purge(hidden func(*types.FlowEvent) bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, e := range slices.Collect(maps.Values(g.edges)) {
		src, dst := g.nodes[e.src], g.nodes[e.dst]
		var base types.FlowEvent
		if src.containerID != "" {
			base.ContainerID, base.ContainerName = src.containerID, src.label
		}
		var ips []string
		switch dst.kind {
		case KindDomain:
			base.Name, ips = dst.label, dst.ips
		case KindIP, KindDNS:
			ips = []string{dst.label}
		case KindContainer:
			if c, ok := g.lookup(dst.containerID); ok {
				ips = c.IPs
			}
		default:
			continue
		}
		if len(ips) == 0 {
			ips = []string{""}
		}
		hide := func(pk portKey, v types.Verdict) bool {
			for _, ip := range ips {
				ev := base
				ev.DstIP, ev.Protocol, ev.Verdict = ip, pk.proto, v
				if !pk.reply {
					ev.DstPort = pk.port
				}
				if !hidden(&ev) {
					return false
				}
			}
			return true
		}
		for pk, ps := range e.ports {
			if ps.allowed > 0 && hide(pk, types.VerdictAllow) {
				ps.flows -= ps.allowed
				ps.allowed = 0
			}
			if ps.dropped > 0 && hide(pk, types.VerdictDrop) {
				ps.flows -= ps.dropped
				ps.dropped = 0
			}
			if ps.flows == 0 {
				delete(e.ports, pk)
			}
		}
		if dst.kind == KindDNS {
			e.queries = slices.DeleteFunc(e.queries, func(q string) bool {
				ev := base
				ev.DstIP, ev.DstPort, ev.Protocol, ev.Name, ev.Verdict = dst.label, 53, "udp", q, types.VerdictAllow
				return hidden(&ev)
			})
		}
		if len(e.ports) == 0 {
			g.remove(e)
		}
	}
	g.rev++
}

func (g *Graph) lookup(id string) (types.Container, bool) {
	if g.reg == nil || id == "" {
		return types.Container{}, false
	}
	return g.reg.Get(id)
}

// Run sweeps once a minute until ctx is canceled.
func (g *Graph) Run(ctx context.Context) error {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			g.Sweep()
		}
	}
}

// Filter selects what Snapshot returns.
type Filter struct {
	Window     time.Duration
	Containers []string        // ID prefix or exact name; empty = all
	Verdicts   []types.Verdict // empty = all
	DNS, IP    bool
	Limit      int
}

// Node is one graph vertex.
type Node struct {
	ID     string   `json:"id"`
	Kind   string   `json:"kind" enum:"container,domain,ip,dns,other"`
	Label  string   `json:"label"`
	Image  string   `json:"image,omitempty"`
	Mode   string   `json:"mode,omitempty" enum:"observe,enforce" doc:"Containers only"`
	Status string   `json:"status,omitempty" doc:"Containers only: the container's status, or gone"`
	Scope  string   `json:"scope,omitempty" enum:"private,public,ipv6" doc:"IP nodes only"`
	IPs    []string `json:"ips,omitempty" doc:"Domain nodes only: addresses seen, newest first (at most 16)"`

	containerID string
}

// PortStat counts the flows of one edge to one port.
type PortStat struct {
	Port     uint16         `json:"port" doc:"0: ports beyond the per-edge cap"`
	Proto    string         `json:"proto"`
	Reply    bool           `json:"reply,omitempty" doc:"Replies from this exposed port of the source container, not flows it opened"`
	Flows    uint64         `json:"flows" doc:"Distinct flows (5-tuples), not packets"`
	Allowed  uint64         `json:"allowed"`
	Dropped  uint64         `json:"dropped"`
	Reasons  []types.Reason `json:"reasons"`
	LastSeen time.Time      `json:"last_seen"`
}

// Edge is all flows from one source to one destination.
type Edge struct {
	ID        string     `json:"id"`
	Source    string     `json:"source"`
	Target    string     `json:"target"`
	Verdict   string     `json:"verdict" enum:"allow,drop,mixed"`
	FirstSeen time.Time  `json:"first_seen"`
	LastSeen  time.Time  `json:"last_seen"`
	Ports     []PortStat `json:"ports"`
	Queries   []string   `json:"queries,omitempty" doc:"DNS edges only: names queried, newest first (at most 8)"`
}

// Snapshot is a filtered copy of the graph.
type Snapshot struct {
	Revision  uint64 `json:"revision"`
	Truncated bool   `json:"truncated" doc:"More edges matched than limit"`
	Nodes     []Node `json:"nodes"`
	Edges     []Edge `json:"edges"`
}

func (f Filter) container(n *node, id string) bool {
	if len(f.Containers) == 0 {
		return true
	}
	if n == nil || n.kind != KindContainer {
		return false
	}
	for _, c := range f.Containers {
		if c == n.label || (n.containerID != "" && strings.HasPrefix(n.containerID, c)) || c == id {
			return true
		}
	}
	return false
}

func (f Filter) verdict(v types.Verdict) bool {
	return len(f.Verdicts) == 0 || slices.Contains(f.Verdicts, v)
}

// Snapshot returns the edges active within the window that match f, newest
// first, and the nodes they connect.
func (g *Graph) Snapshot(f Filter) Snapshot {
	cutoff := g.now().Add(-f.Window)
	g.mu.Lock()
	out := Snapshot{Revision: g.rev, Nodes: []Node{}, Edges: []Edge{}}
	seen := map[string]bool{}
	for el := g.lru.Front(); el != nil; el = el.Next() {
		e := el.Value.(*edge)
		if f.Window > 0 && e.lastSeen.Before(cutoff) {
			break
		}
		sn, dn := g.nodes[e.src], g.nodes[e.dst]
		if (!f.DNS && dn.kind == KindDNS) || (!f.IP && dn.kind == KindIP) {
			continue
		}
		if !f.container(sn, e.src) && !f.container(dn, e.dst) {
			continue
		}
		oe := Edge{ID: "e:" + e.src + ">" + e.dst, Source: e.src, Target: e.dst,
			FirstSeen: e.firstSeen, LastSeen: e.lastSeen, Ports: []PortStat{}, Queries: slices.Clone(e.queries)}
		var allowed, dropped uint64
		for k, p := range e.ports {
			if (p.allowed > 0 && f.verdict(types.VerdictAllow)) || (p.dropped > 0 && f.verdict(types.VerdictDrop)) {
				oe.Ports = append(oe.Ports, PortStat{Port: k.port, Proto: k.proto, Reply: k.reply, Flows: p.flows,
					Allowed: p.allowed, Dropped: p.dropped, Reasons: slices.Clone(p.reasons), LastSeen: p.lastSeen})
				allowed += p.allowed
				dropped += p.dropped
			}
		}
		if len(oe.Ports) == 0 {
			continue
		}
		if f.Limit > 0 && len(out.Edges) == f.Limit {
			out.Truncated = true
			break
		}
		sort.Slice(oe.Ports, func(i, j int) bool {
			a, b := oe.Ports[i], oe.Ports[j]
			if a.Port != b.Port {
				return a.Port < b.Port
			}
			return a.Proto < b.Proto || (a.Proto == b.Proto && !a.Reply && b.Reply)
		})
		switch {
		case dropped == 0:
			oe.Verdict = "allow"
		case allowed == 0:
			oe.Verdict = "drop"
		default:
			oe.Verdict = "mixed"
		}
		out.Edges = append(out.Edges, oe)
		for _, id := range []string{e.src, e.dst} {
			if !seen[id] {
				seen[id] = true
				out.Nodes = append(out.Nodes, g.nodeOut(id))
			}
		}
	}
	g.mu.Unlock()

	for i := range out.Nodes {
		g.annotate(&out.Nodes[i])
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].ID < out.Nodes[j].ID })
	return out
}

func (g *Graph) nodeOut(id string) Node {
	n := g.nodes[id]
	out := Node{ID: id, Kind: n.kind, Label: n.label, IPs: slices.Clone(n.ips), containerID: n.containerID}
	switch {
	case id == "ip:ipv6":
		out.Scope = "ipv6"
	case n.kind == KindIP:
		out.Scope = scope(n.label)
	}
	return out
}

func (g *Graph) annotate(n *Node) {
	if n.Kind != KindContainer {
		return
	}
	n.Status = "gone"
	if n.containerID == "" || g.reg == nil {
		return
	}
	c, ok := g.reg.Get(n.containerID)
	if !ok {
		return
	}
	n.Image, n.Status, n.Mode = c.Image, c.Status, "enforce"
	if c.Policy.Observe && !c.Policy.HasRules() {
		n.Mode = "observe"
	}
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func scope(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a) {
		return "private"
	}
	return "public"
}

// Flows returns up to limit events, newest first, from container to node.
func (g *Graph) Flows(events []types.FlowEvent, container, nodeID string, limit int) []types.FlowEvent {
	f := Filter{Containers: []string{container}}
	out := []types.FlowEvent{}
	for i := len(events) - 1; i >= 0 && len(out) < limit; i-- {
		ev := &events[i]
		src, sn := srcOf(ev)
		dst, dn := g.dstOf(ev)
		if container != "" && !f.container(&sn, src) && !f.container(&dn, dst) {
			continue
		}
		if nodeID == "" || dst == nodeID || src == nodeID {
			out = append(out, *ev)
		}
	}
	return out
}
