package history

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"blocky/internal/types"
)

// Range is a history window the API and the dashboard offer.
type Range string

// Ranges.
const (
	Range1h  Range = "1h"
	Range24h Range = "24h"
	Range7d  Range = "7d"
)

// ErrRange is returned for a range other than 1h, 24h or 7d.
var ErrRange = errors.New("range must be 1h, 24h or 7d")

// Counts are flows by verdict class.
type Counts struct {
	Allowed  int64 `json:"allowed"`
	Blocked  int64 `json:"blocked"`
	Observed int64 `json:"observed"`
}

func (c *Counts) add(o Counts) {
	c.Allowed += o.Allowed
	c.Blocked += o.Blocked
	c.Observed += o.Observed
}

// Total is the sum of all classes.
func (c Counts) Total() int64 { return c.Allowed + c.Blocked + c.Observed }

// Point is one bucket of a series.
type Point struct {
	Time time.Time `json:"ts"`
	Counts
	// Containers is the number of containers with a flow in the bucket.
	// Only set for a destination's statistics.
	Containers int `json:"containers,omitempty"`
}

// Series is traffic over a range, oldest bucket first, empty buckets
// included.
type Series struct {
	Bucket time.Duration
	Totals Counts
	Points []Point
}

// window gives the range's bucket count, bucket size and the table holding
// buckets of that size. 1h comes from the minute table, the others from the
// hourly one.
func (r Range) window() (int, time.Duration, string, bool) {
	switch r {
	case Range1h:
		return 60, time.Minute, "minutes", true
	case Range24h:
		return 24, time.Hour, "hours", true
	case Range7d:
		return 7 * 24, time.Hour, "hours", true
	}
	return 0, 0, "", false
}

type span struct {
	start  time.Time
	bucket time.Duration
	table  string
	n      int
}

func (s *Store) span(r Range) (span, error) {
	n, bucket, table, ok := r.window()
	if !ok {
		return span{}, ErrRange
	}
	start := s.now().Truncate(bucket).Add(-time.Duration(n-1) * bucket)
	return span{start: start, bucket: bucket, table: table, n: n}, nil
}

func (sp span) series() Series {
	out := Series{Bucket: sp.bucket, Points: make([]Point, sp.n)}
	for i := range out.Points {
		out.Points[i].Time = sp.start.Add(time.Duration(i) * sp.bucket).UTC()
	}
	return out
}

func (sp span) index(ts int64) (int, bool) {
	i := int((ts - sp.start.Unix()) / int64(sp.bucket/time.Second))
	return i, i >= 0 && i < sp.n
}

// Series returns container's flows per bucket over r. dir filters by
// direction; empty means both.
func (s *Store) Series(ctx context.Context, container, dir string, r Range) (Series, error) {
	sp, err := s.span(r)
	if err != nil {
		return Series{}, err
	}
	out := sp.series()
	rows, err := s.db.QueryContext(ctx, `SELECT t.ts, SUM(t.allowed), SUM(t.blocked), SUM(t.observed)
		FROM `+sp.table+` t JOIN dests d ON d.id = t.dest
		WHERE d.container = ? AND (? = '' OR d.direction = ?) AND t.ts >= ? GROUP BY t.ts`,
		container, dir, dir, sp.start.Unix())
	if err != nil {
		return Series{}, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var ts int64
		var c Counts
		if err := rows.Scan(&ts, &c.Allowed, &c.Blocked, &c.Observed); err != nil {
			return Series{}, err
		}
		if i, ok := sp.index(ts); ok {
			out.Points[i].Counts = c
			out.Totals.add(c)
		}
	}
	return out, rows.Err()
}

// Destination is one destination of a container with its counts over a
// range.
type Destination struct {
	Direction string `json:"direction" enum:"egress,ingress"`
	Host      string `json:"host" doc:"Domain name, IPv4 address, ipv6, or 'other destinations' past the per-container cap"`
	Kind      string `json:"kind" enum:"domain,ip,ipv6,other"`
	Port      uint16 `json:"port"`
	Proto     string `json:"proto"`
	// Reply marks traffic from one of the container's exposed ports (Port):
	// replies to inbound connections judged as new flows.
	Reply     bool      `json:"reply,omitempty"`
	IPs       []string  `json:"ips" doc:"Addresses seen for a domain (at most 8); the resolver for DNS queries (port 53)"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Count     int64     `json:"count" doc:"Flows in the range"`
	Counts
	Verdict string       `json:"verdict" enum:"allowed,blocked,observed" doc:"Verdict of the last flow"`
	Reason  types.Reason `json:"reason" doc:"Kernel reason of the last flow"`
	// NameSource is where the last flow's name came from (empty for an
	// address).
	NameSource types.NameSource `json:"name_source,omitempty" enum:"sni,http-host,dns-query,dns-answer"`
}

// Filter narrows a destination list.
type Filter struct {
	Direction string // "" = both
	Search    string // substring of the host; "" = all
	Limit     int
}

func (f Filter) like() string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(strings.ToLower(f.Search)) + "%"
}

// Destinations returns container's destinations with flows in r, most
// recently seen first.
func (s *Store) Destinations(ctx context.Context, container string, r Range, f Filter) ([]Destination, error) {
	sp, err := s.span(r)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT d.direction, d.host, d.kind, d.port, d.proto, d.reply, d.ips,
		d.first_seen, d.last_seen, d.verdict, d.reason, d.name_source, SUM(t.allowed), SUM(t.blocked), SUM(t.observed)
		FROM dests d JOIN `+sp.table+` t ON t.dest = d.id
		WHERE d.container = ? AND (? = '' OR d.direction = ?) AND d.host LIKE ? ESCAPE '\' AND t.ts >= ?
		GROUP BY d.id ORDER BY d.last_seen DESC, d.host, d.port LIMIT ?`,
		container, f.Direction, f.Direction, f.like(), sp.start.Unix(), f.Limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Destination{}
	for rows.Next() {
		var d Destination
		var ips string
		var first, last int64
		if err := rows.Scan(&d.Direction, &d.Host, &d.Kind, &d.Port, &d.Proto, &d.Reply, &ips, &first, &last,
			&d.Verdict, &d.Reason, &d.NameSource, &d.Allowed, &d.Blocked, &d.Observed); err != nil {
			return nil, err
		}
		d.IPs = fields(ips)
		d.FirstSeen, d.LastSeen = time.Unix(first, 0).UTC(), time.Unix(last, 0).UTC()
		d.Count = d.Total()
		out = append(out, d)
	}
	return out, rows.Err()
}

func fields(s string) []string {
	if f := strings.Fields(s); f != nil {
		return f
	}
	return []string{}
}

// Event builds a flow event for d, for the policy controls and rule lookup.
func (d Destination) Event(container string) types.FlowEvent {
	ev := types.FlowEvent{ContainerName: container, DstPort: d.Port, Protocol: d.Proto}
	switch d.Kind {
	case KindDomain:
		ev.Name = d.Host
		if len(d.IPs) > 0 {
			ev.DstIP = d.IPs[len(d.IPs)-1]
		}
	case KindIP:
		if _, err := netip.ParseAddr(d.Host); err == nil {
			ev.DstIP = d.Host
		}
	default:
		ev.DstPort = 0
	}
	if d.Reply {
		ev.DstPort = 0
	}
	return ev
}

// Host is one destination (host, port, protocol, direction) across every
// container.
type Host struct {
	Direction  string    `json:"direction" enum:"egress,ingress"`
	Host       string    `json:"host"`
	Kind       string    `json:"kind" enum:"domain,ip,ipv6"`
	Port       uint16    `json:"port"`
	Proto      string    `json:"proto"`
	Reply      bool      `json:"reply,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Count      int64     `json:"count" doc:"Flows in the range"`
	Containers int       `json:"containers" doc:"Containers with a flow in the range"`
	Counts
	Verdict string `json:"verdict" enum:"allowed,blocked,observed" doc:"Verdict of the most recent flow"`
}

// Hosts lists destinations across containers with flows in r, most
// recently seen first. A container's "other destinations" row is left out.
func (s *Store) Hosts(ctx context.Context, r Range, f Filter) ([]Host, error) {
	sp, err := s.span(r)
	if err != nil {
		return nil, err
	}
	// The verdict comes from a subquery: SQLite's bare column in an
	// aggregate follows MAX() only when it is the query's sole min/max.
	rows, err := s.db.QueryContext(ctx, `SELECT d.direction, d.host, d.kind, d.port, d.proto, d.reply,
		MIN(d.first_seen), MAX(d.last_seen),
		(SELECT l.verdict FROM dests l WHERE l.host = d.host AND l.direction = d.direction AND l.kind = d.kind
			AND l.port = d.port AND l.proto = d.proto AND l.reply = d.reply ORDER BY l.last_seen DESC, l.id DESC LIMIT 1),
		COUNT(DISTINCT d.container),
		SUM(t.allowed), SUM(t.blocked), SUM(t.observed)
		FROM dests d JOIN `+sp.table+` t ON t.dest = d.id
		WHERE d.kind != ? AND (? = '' OR d.direction = ?) AND d.host LIKE ? ESCAPE '\' AND t.ts >= ?
		GROUP BY d.direction, d.host, d.kind, d.port, d.proto, d.reply
		ORDER BY MAX(d.last_seen) DESC, d.host, d.port LIMIT ?`,
		KindOther, f.Direction, f.Direction, f.like(), sp.start.Unix(), f.Limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Host{}
	for rows.Next() {
		var h Host
		var first, last int64
		if err := rows.Scan(&h.Direction, &h.Host, &h.Kind, &h.Port, &h.Proto, &h.Reply, &first, &last, &h.Verdict,
			&h.Containers, &h.Allowed, &h.Blocked, &h.Observed); err != nil {
			return nil, err
		}
		h.FirstSeen, h.LastSeen = time.Unix(first, 0).UTC(), time.Unix(last, 0).UTC()
		h.Count = h.Total()
		out = append(out, h)
	}
	return out, rows.Err()
}

// PortUse is traffic to a host on one port and protocol.
type PortUse struct {
	Direction string `json:"direction" enum:"egress,ingress"`
	Port      uint16 `json:"port"`
	Proto     string `json:"proto"`
	Reply     bool   `json:"reply,omitempty"`
	Count     int64  `json:"count"`
	Counts
}

// ContainerUse is one container's traffic to a host.
type ContainerUse struct {
	Container string    `json:"container"`
	Direction string    `json:"direction" enum:"egress,ingress"`
	Port      uint16    `json:"port"`
	Proto     string    `json:"proto"`
	Reply     bool      `json:"reply,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Count     int64     `json:"count"`
	Counts
	Verdict string       `json:"verdict" enum:"allowed,blocked,observed"`
	Reason  types.Reason `json:"reason"`
	// NameSource is where the last flow's name came from.
	NameSource types.NameSource `json:"name_source,omitempty" enum:"sni,http-host,dns-query,dns-answer"`
}

// HostStats is one host's traffic over a range, across containers.
type HostStats struct {
	Series
	Ports      []PortUse
	Containers []ContainerUse
	// IPs are the addresses a domain was reached at, as far as blocky saw
	// them (at most 8 per container and port). DNS queries for the name
	// (port 53) went to a resolver, so their addresses are left out.
	IPs []string
}

// HostStats returns host's traffic over r. dir filters by direction; empty
// means both.
func (s *Store) HostStats(ctx context.Context, host, dir string, r Range) (HostStats, error) {
	sp, err := s.span(r)
	if err != nil {
		return HostStats{}, err
	}
	host = strings.ToLower(host)
	out := HostStats{Series: sp.series(), Ports: []PortUse{}, Containers: []ContainerUse{}, IPs: []string{}}
	rows, err := s.db.QueryContext(ctx, `SELECT t.ts, SUM(t.allowed), SUM(t.blocked), SUM(t.observed), COUNT(DISTINCT d.container)
		FROM dests d JOIN `+sp.table+` t ON t.dest = d.id
		WHERE d.host = ? AND d.kind != ? AND (? = '' OR d.direction = ?) AND t.ts >= ? GROUP BY t.ts`,
		host, KindOther, dir, dir, sp.start.Unix())
	if err != nil {
		return HostStats{}, err
	}
	for rows.Next() {
		var ts int64
		var c Counts
		var n int
		if err := rows.Scan(&ts, &c.Allowed, &c.Blocked, &c.Observed, &n); err != nil {
			_ = rows.Close()
			return HostStats{}, err
		}
		if i, ok := sp.index(ts); ok {
			out.Points[i].Counts, out.Points[i].Containers = c, n
			out.Totals.add(c)
		}
	}
	if err := rows.Close(); err != nil {
		return HostStats{}, err
	}

	rows, err = s.db.QueryContext(ctx, `SELECT d.container, d.direction, d.port, d.proto, d.reply, d.ips,
		d.first_seen, d.last_seen, d.verdict, d.reason, d.name_source, SUM(t.allowed), SUM(t.blocked), SUM(t.observed)
		FROM dests d JOIN `+sp.table+` t ON t.dest = d.id
		WHERE d.host = ? AND d.kind != ? AND (? = '' OR d.direction = ?) AND t.ts >= ?
		GROUP BY d.id ORDER BY d.container, d.port, d.proto`,
		host, KindOther, dir, dir, sp.start.Unix())
	if err != nil {
		return HostStats{}, err
	}
	defer func() { _ = rows.Close() }()
	type pk struct {
		dir   string
		port  uint16
		proto string
		reply bool
	}
	ports := map[pk]*PortUse{}
	for rows.Next() {
		var u ContainerUse
		var ips string
		var first, last int64
		if err := rows.Scan(&u.Container, &u.Direction, &u.Port, &u.Proto, &u.Reply, &ips, &first, &last,
			&u.Verdict, &u.Reason, &u.NameSource, &u.Allowed, &u.Blocked, &u.Observed); err != nil {
			return HostStats{}, err
		}
		u.FirstSeen, u.LastSeen = time.Unix(first, 0).UTC(), time.Unix(last, 0).UTC()
		u.Count = u.Total()
		out.Containers = append(out.Containers, u)
		k := pk{u.Direction, u.Port, u.Proto, u.Reply}
		p := ports[k]
		if p == nil {
			p = &PortUse{Direction: u.Direction, Port: u.Port, Proto: u.Proto, Reply: u.Reply}
			ports[k] = p
		}
		p.add(u.Counts)
		p.Count = p.Total()
		for _, ip := range strings.Fields(ips) {
			if u.Port != 53 && !slices.Contains(out.IPs, ip) {
				out.IPs = append(out.IPs, ip)
			}
		}
	}
	for _, p := range ports {
		out.Ports = append(out.Ports, *p)
	}
	slices.SortFunc(out.Ports, func(a, b PortUse) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(a.Port, b.Port)
	})
	slices.Sort(out.IPs)
	return out, rows.Err()
}
