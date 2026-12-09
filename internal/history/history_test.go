package history

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"blocky/internal/types"
	"github.com/rs/zerolog"
)

type fakeReg map[string]types.Container

func (f fakeReg) Get(id string) (types.Container, bool) {
	c, ok := f[id]
	return c, ok
}

var t0 = time.Date(2026, 12, 9, 12, 30, 0, 0, time.UTC)

func open(t *testing.T, path string, opt Options, reg Registry) *Store {
	t.Helper()
	s, err := Open(path, opt, reg, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return t0 }
	return s
}

func newStore(t *testing.T, opt Options, reg Registry) *Store {
	t.Helper()
	s := open(t, filepath.Join(t.TempDir(), "history.db"), opt, reg)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func flow(container, name, ip string, port uint16, v types.Verdict, at time.Time) types.FlowEvent {
	return types.FlowEvent{Timestamp: at, ContainerID: container + "-id", ContainerName: container, Name: name,
		DstIP: ip, DstPort: port, Protocol: "tcp", Verdict: v, Reason: types.ReasonSNIAllowed}
}

func mustFlush(t *testing.T, s *Store) {
	t.Helper()
	if err := s.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSeriesAndDestinations(t *testing.T) {
	reg := fakeReg{"web-id": {ID: "web-id", Name: "web"}, "obs-id": {ID: "obs-id", Name: "obs", Policy: types.Policy{Observe: true}}}
	s := newStore(t, Options{}, reg)
	ctx := context.Background()

	s.Observe(flow("web", "example.com", "1.2.3.4", 443, types.VerdictAllow, t0.Add(-30*time.Minute)))
	s.Observe(flow("web", "Example.com", "1.2.3.5", 443, types.VerdictAllow, t0.Add(-29*time.Minute)))
	s.Observe(flow("web", "", "9.9.9.9", 22, types.VerdictDrop, t0.Add(-2*time.Hour)))
	s.Observe(flow("obs", "example.com", "1.2.3.4", 443, types.VerdictAllow, t0))
	mustFlush(t, s)
	s.Observe(flow("web", "example.com", "1.2.3.4", 443, types.VerdictAllow, t0.Add(-time.Minute)))
	mustFlush(t, s)

	h, err := s.Series(ctx, "web", "", Range1h)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Points) != 60 || h.Bucket != time.Minute || h.Totals != (Counts{Allowed: 3}) {
		t.Fatalf("1h series: %d points, bucket %v, totals %+v", len(h.Points), h.Bucket, h.Totals)
	}
	if p := h.Points[29]; !p.Time.Equal(t0.Add(-30*time.Minute)) || p.Allowed != 1 {
		t.Errorf("point 29 = %+v", p)
	}
	d, err := s.Series(ctx, "web", "", Range24h)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Points) != 24 || d.Totals != (Counts{Allowed: 3, Blocked: 1}) || d.Points[21].Blocked != 1 {
		t.Fatalf("24h series totals %+v, point 21 %+v", d.Totals, d.Points[21])
	}

	dests, err := s.Destinations(ctx, "web", Range24h, Filter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(dests) != 2 {
		t.Fatalf("destinations = %+v", dests)
	}
	ex := dests[0]
	if ex.Host != "example.com" || ex.Kind != KindDomain || ex.Direction != Egress || ex.Count != 3 ||
		ex.Verdict != Allowed || len(ex.IPs) != 2 || !ex.FirstSeen.Equal(t0.Add(-30*time.Minute)) ||
		!ex.LastSeen.Equal(t0.Add(-time.Minute)) {
		t.Errorf("example.com = %+v", ex)
	}
	if ip := dests[1]; ip.Host != "9.9.9.9" || ip.Kind != KindIP || ip.Port != 22 || ip.Blocked != 1 || ip.Verdict != Blocked {
		t.Errorf("9.9.9.9 = %+v", ip)
	}
	if got, _ := s.Destinations(ctx, "web", Range1h, Filter{Limit: 10}); len(got) != 1 {
		t.Errorf("1h keeps only flows in the last hour: %+v", got)
	}
	if got, _ := s.Destinations(ctx, "web", Range24h, Filter{Search: "9.9", Limit: 10}); len(got) != 1 || got[0].Host != "9.9.9.9" {
		t.Errorf("search: %+v", got)
	}
	if got, _ := s.Destinations(ctx, "web", Range24h, Filter{Direction: Ingress, Limit: 10}); len(got) != 0 {
		t.Errorf("no ingress recorded: %+v", got)
	}

	o, _ := s.Series(ctx, "obs", "", Range1h)
	if o.Totals != (Counts{Observed: 1}) {
		t.Errorf("observe-mode container totals = %+v", o.Totals)
	}

	hosts, err := s.Hosts(ctx, Range24h, Filter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 || hosts[0].Host != "example.com" || hosts[0].Containers != 2 || hosts[0].Count != 4 ||
		hosts[0].Verdict != Observed {
		t.Fatalf("hosts = %+v", hosts)
	}
	st, err := s.HostStats(ctx, "example.com", "", Range1h)
	if err != nil {
		t.Fatal(err)
	}
	if st.Totals != (Counts{Allowed: 3, Observed: 1}) || len(st.Containers) != 2 || len(st.Ports) != 1 ||
		st.Ports[0].Count != 4 || len(st.IPs) != 2 || st.Points[59].Containers != 1 || st.Points[29].Containers != 1 {
		t.Fatalf("stats = %+v", st)
	}

	if _, err := s.Series(ctx, "web", "", "2d"); err != ErrRange {
		t.Errorf("bad range: %v", err)
	}
}

func TestRepliesKeyedByExposedPort(t *testing.T) {
	reg := fakeReg{"srv-id": {ID: "srv-id", Name: "srv", Policy: types.Policy{Inbound: []string{"8080/tcp"}}}}
	s := newStore(t, Options{}, reg)
	for port := uint16(40000); port < 40010; port++ {
		ev := flow("srv", "", "10.0.0.2", port, types.VerdictDrop, t0)
		ev.SrcPort = 8080
		s.Observe(ev)
	}
	mustFlush(t, s)
	dests, _ := s.Destinations(context.Background(), "srv", Range1h, Filter{Limit: 100})
	if len(dests) != 1 || !dests[0].Reply || dests[0].Port != 8080 || dests[0].Count != 10 {
		t.Fatalf("replies = %+v", dests)
	}
}

func TestDestinationCapFoldsIntoOther(t *testing.T) {
	s := newStore(t, Options{MaxDestPerContainer: 2}, nil)
	for i, name := range []string{"a.test", "b.test", "c.test", "d.test"} {
		s.Observe(flow("web", name, "", 443, types.VerdictAllow, t0.Add(time.Duration(i)*time.Second)))
		if i == 1 {
			mustFlush(t, s)
		}
	}
	mustFlush(t, s)
	s.Observe(flow("web", "c.test", "", 443, types.VerdictAllow, t0))
	mustFlush(t, s)
	dests, _ := s.Destinations(context.Background(), "web", Range1h, Filter{Limit: 100})
	got := map[string]int64{}
	for _, d := range dests {
		got[d.Host] = d.Count
	}
	if len(dests) != 3 || got[OtherHost] != 3 || got["a.test"] != 1 || got["b.test"] != 1 {
		t.Fatalf("destinations = %v", got)
	}
	if hosts, _ := s.Hosts(context.Background(), Range1h, Filter{Limit: 100}); len(hosts) != 2 {
		t.Errorf("hosts leave out the other row: %+v", hosts)
	}
}

func TestPurgeRemovesHiddenTraffic(t *testing.T) {
	s := newStore(t, Options{}, nil)
	ctx := context.Background()
	s.Observe(flow("web", "noise.test", "1.1.1.1", 443, types.VerdictAllow, t0))
	s.Observe(flow("web", "noise.test", "1.1.1.1", 443, types.VerdictDrop, t0))
	s.Observe(flow("web", "keep.test", "2.2.2.2", 443, types.VerdictAllow, t0))
	mustFlush(t, s)
	s.Observe(flow("web", "noise.test", "1.1.1.1", 443, types.VerdictAllow, t0))
	// Like an exclusion rule without hide-blocked: allowed flows only.
	hidden := func(ev *types.FlowEvent) bool { return ev.Name == "noise.test" && ev.Verdict == types.VerdictAllow }
	if err := s.flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.applyPurge(ctx, hidden); err != nil {
		t.Fatal(err)
	}
	dests, _ := s.Destinations(ctx, "web", Range1h, Filter{Limit: 10})
	got := map[string]Counts{}
	for _, d := range dests {
		got[d.Host] = d.Counts
	}
	if len(got) != 2 || got["noise.test"] != (Counts{Blocked: 1}) || got["keep.test"] != (Counts{Allowed: 1}) {
		t.Fatalf("after purge: %+v", got)
	}
	ser, _ := s.Series(ctx, "web", "", Range24h)
	if ser.Totals != (Counts{Allowed: 1, Blocked: 1}) {
		t.Errorf("series after purge: %+v", ser.Totals)
	}

	all := func(ev *types.FlowEvent) bool { return ev.Name == "noise.test" }
	if err := s.applyPurge(ctx, all); err != nil {
		t.Fatal(err)
	}
	if dests, _ := s.Destinations(ctx, "web", Range24h, Filter{Limit: 10}); len(dests) != 1 {
		t.Fatalf("hide-blocked purge leaves %+v", dests)
	}
	s.Observe(flow("web", "noise2.test", "", 443, types.VerdictAllow, t0))
	mustFlush(t, s)
	if dests, _ := s.Destinations(ctx, "web", Range24h, Filter{Limit: 10}); len(dests) != 2 {
		t.Fatalf("writes after a purge: %+v", dests)
	}
}

func TestPruneAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	s := open(t, path, Options{Retention: 24 * time.Hour}, nil)
	ctx := context.Background()
	s.Observe(flow("web", "old.test", "", 443, types.VerdictAllow, t0.Add(-30*time.Hour)))
	s.Observe(flow("web", "new.test", "", 443, types.VerdictAllow, t0.Add(-3*time.Hour)))
	s.Observe(flow("web", "now.test", "", 443, types.VerdictAllow, t0))
	mustFlush(t, s)
	if err := s.prune(ctx); err != nil {
		t.Fatal(err)
	}
	var minutes int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM minutes`).Scan(&minutes); err != nil || minutes != 1 {
		t.Errorf("minute rows after prune = %d, %v", minutes, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = open(t, path, Options{Retention: 24 * time.Hour}, nil)
	defer func() { _ = s.Close() }()
	dests, err := s.Destinations(ctx, "web", Range7d, Filter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(dests) != 2 || dests[0].Host != "now.test" || dests[1].Host != "new.test" {
		t.Fatalf("after prune and reopen: %+v", dests)
	}
	if s.counts["web"] != 2 {
		t.Errorf("destination count reloaded = %d", s.counts["web"])
	}
}

func TestRunWritesOnShutdown(t *testing.T) {
	s := newStore(t, Options{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- s.Run(ctx) }()
	s.Observe(flow("web", "a.test", "", 443, types.VerdictAllow, t0))
	s.Purge(func(*types.FlowEvent) bool { return false })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if dests, _ := s.Destinations(context.Background(), "web", Range1h, Filter{Limit: 10}); len(dests) != 1 {
		t.Fatalf("pending flows not written on shutdown: %+v", dests)
	}
}

func TestObserveBoundsPending(t *testing.T) {
	s := newStore(t, Options{}, nil)
	for i := range maxPending + 5 {
		s.Observe(flow("web", "", "10.0.0.1", uint16(i%65535+1), types.VerdictAllow, t0.Add(time.Duration(i/65535)*time.Minute)))
	}
	if s.Dropped() != 5 {
		t.Errorf("dropped = %d", s.Dropped())
	}
}

func BenchmarkObserve(b *testing.B) {
	s, err := Open(filepath.Join(b.TempDir(), "h.db"), Options{}, fakeReg{"web-id": {ID: "web-id", Name: "web"}}, zerolog.Nop())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	s.reg = fakeReg{"web-id": {ID: "web-id", Name: "web", Policy: types.Policy{Inbound: []string{"8080/tcp", "53/udp"}}}}
	ev := flow("web", "example.com", "1.2.3.4", 443, types.VerdictAllow, t0)
	ev.SrcPort = 40000
	b.ReportAllocs()
	for b.Loop() {
		s.Observe(ev)
	}
}

func TestHostsVerdictOfLatestFlow(t *testing.T) {
	for _, order := range [][]string{{"a", "b"}, {"b", "a"}} {
		s := newStore(t, Options{}, nil)
		for _, c := range order {
			if c == "a" {
				s.Observe(flow("a", "x.test", "1.2.3.4", 443, types.VerdictAllow, t0.Add(-50*time.Minute)))
			} else {
				s.Observe(flow("b", "x.test", "1.2.3.4", 443, types.VerdictDrop, t0.Add(-10*time.Minute)))
			}
		}
		mustFlush(t, s)
		h, err := s.Hosts(context.Background(), Range1h, Filter{Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		if len(h) != 1 || h[0].Verdict != Blocked || !h[0].FirstSeen.Equal(t0.Add(-50*time.Minute)) {
			t.Errorf("order %v: hosts = %+v", order, h)
		}
	}
}

func TestExposes(t *testing.T) {
	in := []string{"8080/tcp", "53/udp", "bad", "x/tcp"}
	for _, c := range []struct {
		port  uint16
		proto string
		want  bool
	}{{8080, "tcp", true}, {53, "udp", true}, {53, "tcp", false}, {808, "tcp", false}, {80800 % 65536, "tcp", false}} {
		if got := exposes(in, c.port, c.proto); got != c.want {
			t.Errorf("exposes(%d/%s) = %v", c.port, c.proto, got)
		}
	}
}

func TestIngressKeyedByPeerAndLocalPort(t *testing.T) {
	reg := fakeReg{"srv-id": {ID: "srv-id", Name: "srv", Policy: types.Policy{Inbound: []string{"8080/tcp"}}}}
	s := newStore(t, Options{}, reg)
	ctx := context.Background()
	for sport := uint16(40000); sport < 40005; sport++ {
		s.Observe(types.FlowEvent{Timestamp: t0, ContainerID: "srv-id", ContainerName: "srv", SrcPort: sport,
			DstIP: "10.0.0.3", DstPort: 8080, Protocol: "tcp", Verdict: types.VerdictAllow,
			Reason: types.ReasonIngress, Direction: types.DirIngress})
	}
	s.Observe(flow("srv", "api.test", "1.2.3.4", 443, types.VerdictAllow, t0))
	mustFlush(t, s)

	in, err := s.Destinations(ctx, "srv", Range1h, Filter{Direction: Ingress, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(in) != 1 || in[0].Host != "10.0.0.3" || in[0].Kind != KindIP || in[0].Port != 8080 || in[0].Reply ||
		in[0].Count != 5 || in[0].Verdict != Observed {
		t.Fatalf("ingress = %+v", in)
	}
	if out, _ := s.Destinations(ctx, "srv", Range1h, Filter{Direction: Egress, Limit: 10}); len(out) != 1 || out[0].Host != "api.test" {
		t.Errorf("egress = %+v", out)
	}
	if h, _ := s.Hosts(ctx, Range1h, Filter{Direction: Ingress, Limit: 10}); len(h) != 1 || h[0].Direction != Ingress {
		t.Errorf("hosts = %+v", h)
	}
	if st, _ := s.HostStats(ctx, "10.0.0.3", Ingress, Range1h); st.Totals != (Counts{Observed: 5}) || len(st.Containers) != 1 {
		t.Errorf("stats = %+v", st)
	}
	if ser, _ := s.Series(ctx, "srv", Egress, Range1h); ser.Totals != (Counts{Allowed: 1}) {
		t.Errorf("egress series = %+v", ser.Totals)
	}
}

func TestNameSourceOfLatestFlow(t *testing.T) {
	s := newStore(t, Options{}, nil)
	ctx := context.Background()
	at := func(m int, src types.NameSource, port uint16) types.FlowEvent {
		ev := flow("web", "a.test", "1.2.3.4", port, types.VerdictAllow, t0.Add(time.Duration(-m)*time.Minute))
		ev.NameSource = src
		return ev
	}
	s.Observe(at(30, types.NameSourceDNSAnswer, 80))
	mustFlush(t, s)
	s.Observe(at(10, types.NameSourceHTTPHost, 80))
	s.Observe(at(40, types.NameSourceDNSAnswer, 80)) // older: must not win
	s.Observe(at(5, types.NameSourceSNI, 443))
	mustFlush(t, s)
	d, err := s.Destinations(ctx, "web", Range1h, Filter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint16]types.NameSource{}
	for _, x := range d {
		got[x.Port] = x.NameSource
	}
	if got[80] != types.NameSourceHTTPHost || got[443] != types.NameSourceSNI || len(got) != 2 {
		t.Errorf("name sources = %v", got)
	}
	h, err := s.HostStats(ctx, "a.test", "", Range1h)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range h.Containers {
		if want := got[u.Port]; u.NameSource != want {
			t.Errorf("host stats port %d: name source %q, want %q", u.Port, u.NameSource, want)
		}
	}
}
