package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"blocky/internal/configsrc"
	"blocky/internal/docker"
	"blocky/internal/tap"
	"blocky/internal/types"
	"blocky/internal/web/views/components"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog"
)

func policyStore(t *testing.T) *configsrc.Store {
	t.Helper()
	labels := configsrc.NewDockerLabels()
	labels.Set([]docker.Container{{ID: "c1abcdef", Name: "labelled", Labels: map[string]string{"blocky.enabled": "true"}}})
	ui := configsrc.NewLocal(configsrc.OriginUI, filepath.Join(t.TempDir(), "ui.json"))
	_ = ui.Put(context.Background(), configsrc.Object{Name: "web", Domains: []string{"a.test", "c.test"}})
	store, err := configsrc.NewStore(zerolog.Nop(), 16, labels, ui)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestFlowTargets(t *testing.T) {
	for _, c := range []struct {
		ev   types.FlowEvent
		want []string
	}{
		{types.FlowEvent{ContainerName: "web", Name: "a.test", Protocol: "tcp", DstPort: 443}, []string{"domain:a.test"}},
		{types.FlowEvent{ContainerName: "web", Name: "a.test", NameSource: types.NameSourceHTTPHost, Protocol: "tcp", DstPort: 80}, []string{"domain:a.test:80"}},
		{types.FlowEvent{ContainerName: "web", Protocol: "tcp", DstPort: 80, DstIP: "10.0.0.1"}, []string{"port:80", "ip:10.0.0.1:80/tcp"}},
		{types.FlowEvent{ContainerName: "web", Name: "a.test", Protocol: "udp", DstPort: 53}, []string{"domain:a.test", "port:53"}},
		{types.FlowEvent{ContainerName: "web", Name: "a.test", Protocol: "tcp", DstPort: 8080, DstIP: "10.0.0.1"}, []string{"port:8080", "ip:10.0.0.1:8080/tcp"}},
		{types.FlowEvent{ContainerName: "web", Protocol: "tcp", DstPort: 443, DstIP: "10.0.0.1"}, []string{"port:443", "ip:10.0.0.1:443/tcp"}},
		{types.FlowEvent{ContainerName: "web", Protocol: "udp", DstPort: 53, DstIP: "10.0.0.1"}, []string{"port:53"}},
		{types.FlowEvent{ContainerName: "web", Protocol: "tcp", DstPort: 8080, DstIP: "0.0.0.0"}, []string{"port:8080"}},
		{types.FlowEvent{ContainerID: "abc", Name: "a.test", Protocol: "tcp", DstPort: 443}, nil},
		{types.FlowEvent{ContainerName: "web", Protocol: "tcp", DstPort: 8080, DstIP: "10.0.0.1", Direction: types.DirIngress}, nil},
	} {
		var got []string
		for _, tg := range configsrc.FlowTargets(c.ev) {
			got = append(got, tg.String())
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("configsrc.FlowTargets(%+v) = %v, want %v", c.ev, got, c.want)
		}
	}
}

func TestPolicyCtl(t *testing.T) {
	h := &Handler{log: zerolog.Nop(), store: policyStore(t)}
	dom := func(d string) configsrc.Target { return configsrc.Target{Domain: d} }

	c := h.policyCtl("web", dom("a.test"))
	if c.State != "allowed" || c.Allow.On || !c.Block.On || !strings.Contains(c.Block.Confirm, "open HTTPS") {
		t.Errorf("listed name on an enforced policy: %+v", c)
	}
	c = h.policyCtl("web", dom("b.test"))
	if c.State != "blocked" || !c.Allow.On || c.Block.On {
		t.Errorf("unlisted name: %+v", c)
	}
	c = h.policyCtl("web", configsrc.Target{Port: 8080})
	if c.State != "blocked" || c.Allow.On || !strings.Contains(c.Allow.Title, "53 and 443") {
		t.Errorf("port on a DNS+HTTPS policy: %+v", c)
	}
	ctx := context.Background()
	if err := h.store.Create(ctx, configsrc.OriginUI, configsrc.Object{Name: "ports", Domains: []string{"a.test"}, Ports: []int{443}}); err != nil {
		t.Fatal(err)
	}
	c = h.policyCtl("ports", configsrc.Target{Port: 53})
	if c.State != "blocked" || !c.Allow.On {
		t.Errorf("dns on a port list without 53: %+v", c)
	}

	for _, name := range []string{"web", "no-policy"} {
		for _, tg := range []configsrc.Target{dom(types.TruncatedName + "ery.long.name.example.com"),
			{Domain: types.TruncatedName + "ery.long.name.example.com", Port: 80}} {
			c = h.policyCtl(name, tg)
			if c.Allow.On || c.Block.On || !strings.Contains(c.Allow.Title, "invalid") || c.Block.Title != c.Allow.Title {
				t.Errorf("truncated name %v on %s: %+v", tg, name, c)
			}
		}
	}
	c = h.policyCtl("web", configsrc.Target{Domain: "b.test", Port: 80})
	if c.State != "blocked" || !c.Allow.On || c.Block.On || c.Target != "domain:b.test:80" || !strings.Contains(c.Allow.Confirm, "HTTP (tcp/80)") {
		t.Errorf("unlisted http host: %+v", c)
	}

	addr := configsrc.Target{IP: netip.MustParseAddr("10.0.0.9"), Port: 5432, Proto: "tcp"}
	c = h.policyCtl("web", addr)
	if c.State != "blocked" || !c.Allow.On || c.Block.On || c.Label != "10.0.0.9" || c.Target != "ip:10.0.0.9:5432/tcp" {
		t.Errorf("unlisted ip: %+v", c)
	}

	if err := h.store.Create(ctx, configsrc.OriginUI, configsrc.Object{Name: "https", Domains: []string{"a.test"}, Ports: []int{53, 443}}); err != nil {
		t.Fatal(err)
	}
	c = h.policyCtl("https", configsrc.Target{IP: netip.MustParseAddr("10.0.0.9"), Port: 443, Proto: "tcp"})
	if c.State != "blocked" || !c.Allow.On || c.Block.On {
		t.Errorf("sni-less https to an ip on a port list with names: %+v", c)
	}

	c = h.policyCtl("labelled", dom("a.test"))
	if c.State != "observed" || c.Allow.On || c.Block.On || !strings.Contains(c.Allow.Title, "labels on container c1abcdef") {
		t.Errorf("label-owned: %+v", c)
	}
	c = h.policyCtl("new", dom("a.test"))
	if c.State != "observed" || !c.Allow.On || c.Allow.Confirm != "" || !strings.Contains(c.Allow.Title, "observe mode") ||
		!c.Block.On || !strings.Contains(c.Block.Title, "Deny a.test") {
		t.Errorf("no policy: %+v", c)
	}
	if c.Key != h.policyCtl("new", dom("a.test")).Key || c.Key == h.policyCtl("web", dom("a.test")).Key {
		t.Error("keys must identify container and target")
	}
}

func TestPolicyRoutes(t *testing.T) {
	store := policyStore(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := &Handler{log: zerolog.Nop(), store: store}
	h.Register(r)
	post := func(path string, form url.Values, site string) (int, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", site)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	ok := func(path, target string) string {
		t.Helper()
		code, body := post(path, url.Values{"target": {target}}, "same-origin")
		if code != http.StatusOK || strings.Contains(body, "is-error") {
			t.Fatalf("POST %s %s: %d %s", path, target, code, body)
		}
		return body
	}

	if code, _ := post("/rules/web/allow", url.Values{"target": {"domain:b.test"}}, "cross-site"); code != http.StatusForbidden {
		t.Errorf("cross-site allow: %d", code)
	}
	body := ok("/rules/web/allow", "domain:b.test")
	if o, _ := store.Resolve("web"); !slices.Equal(o.Domains, []string{"a.test", "c.test", "b.test"}) || o.Observe {
		t.Fatalf("after allow: %+v", o)
	}
	if !strings.Contains(body, "/rules/web/undo") || !strings.Contains(body, "connections were cut") {
		t.Errorf("allow toast: %s", body)
	}

	ok("/rules/web/block", "domain:a.test")
	ok("/rules/web/block", "domain:c.test")
	if o, _ := store.Resolve("web"); !slices.Equal(o.Domains, []string{"b.test"}) {
		t.Fatalf("after block: %+v", o)
	}
	body = ok("/rules/web/allow", "ip:10.0.0.9:5432/tcp")
	if o, _ := store.Resolve("web"); !slices.Equal(o.CIDRs, []string{"10.0.0.9/32"}) || !strings.Contains(body, "Allowed 10.0.0.9") {
		t.Fatalf("after ip allow: %+v %s", o, body)
	}
	if !strings.Contains(body, `\&#34;c\&#34;:[\&#34;10.0.0.9/32\&#34;]`) {
		t.Errorf("undo must carry the cidrs: %s", body)
	}
	ok("/rules/web/block", "ip:10.0.0.9:5432/tcp")
	if o, _ := store.Resolve("web"); len(o.CIDRs) != 0 || !slices.Equal(o.Domains, []string{"b.test"}) {
		t.Fatalf("after ip block: %+v", o)
	}

	body = ok("/rules/web/block", "domain:b.test")
	if o, _ := store.Resolve("web"); !slices.Equal(o.Domains, []string{"b.test"}) || !slices.Equal(o.DeniedDomains, []string{"b.test"}) ||
		!strings.Contains(body, `\&#34;dd\&#34;:[\&#34;b.test\&#34;]`) {
		t.Fatalf("blocking the last allowed name denies it: %+v %s", o, body)
	}
	if c := h.policyCtl("web", configsrc.Target{Domain: "b.test"}); c.State != "denied" || !c.Allow.On || !strings.Contains(c.Allow.Title, "deny-list") || c.Block.On {
		t.Errorf("denied control: %+v", c)
	}
	ok("/rules/web/allow", "domain:b.test")
	if o, _ := store.Resolve("web"); len(o.DeniedDomains) != 0 || !slices.Equal(o.Domains, []string{"b.test"}) {
		t.Fatalf("allow lifts the deny: %+v", o)
	}

	for target, want := range map[string]string{
		"port:8080":   "53 and 443",
		"ip:10.0.0.1": "target must be",
	} {
		verb := "block"
		if strings.HasPrefix(target, "port") {
			verb = "allow"
		}
		if _, body := post("/rules/web/"+verb, url.Values{"target": {target}}, "same-origin"); !strings.Contains(body, want) {
			t.Errorf("%s %s: %s", verb, target, body)
		}
	}
	if _, body := post("/rules/labelled/allow", url.Values{"target": {"domain:a.test"}}, "same-origin"); !strings.Contains(body, "read-only") {
		t.Errorf("label-owned: %s", body)
	}
	if o, _ := store.Resolve("labelled"); o.Origin != configsrc.OriginDocker || len(store.Entries()) != 2 {
		t.Errorf("a refused edit must not create a shadowed object: %+v", store.Entries())
	}

	body = ok("/rules/new/allow", "domain:a.test")
	if o, _ := store.Resolve("new"); o.Origin != configsrc.OriginUI || !o.Observe || !strings.Contains(body, "Created a dashboard policy") {
		t.Fatalf("allow without a policy: %+v %s", o, body)
	}
	undo := url.Values{"before": {""}, "after": {rulesJSON(&configsrc.Object{Domains: []string{"a.test"}, Observe: true})}}
	if _, body := post("/rules/new/undo", undo, "same-origin"); !strings.Contains(body, "removed the dashboard policy") {
		t.Fatalf("undo create: %s", body)
	}
	if _, found := store.Resolve("new"); found {
		t.Fatal("undo of a create must delete the policy")
	}

	undo = url.Values{"before": {rulesJSON(&configsrc.Object{Domains: []string{"a.test"}})}, "after": {rulesJSON(&configsrc.Object{Domains: []string{"x.test"}})}}
	if _, body := post("/rules/web/undo", undo, "same-origin"); !strings.Contains(body, "changed since") {
		t.Errorf("undo over a newer change: %s", body)
	}
}

func TestWSPushesPolicyControls(t *testing.T) {
	flows := tap.NewFlowCache(10)
	flows.Add(types.FlowEvent{Seq: 1, Timestamp: time.UnixMilli(1), ContainerName: "web", Name: "b.test", Protocol: "tcp", DstPort: 443, Verdict: types.VerdictDrop})
	store := policyStore(t)
	h := &Handler{log: zerolog.Nop(), hub: tap.New(nil, nil, nil, flows, nil, zerolog.Nop()), store: store}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/ws", h.WS)
	srv := httptest.NewServer(r)
	defer srv.Close()

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws?view=traffic", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	read := func() string {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, msg, err := conn.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		return string(msg)
	}
	key := ctlKey("web", configsrc.Target{Domain: "b.test"})
	if row := read(); !strings.Contains(row, key) || !strings.Contains(row, `data-state="blocked"`) {
		t.Fatalf("row: %s", row)
	}
	// A store change that leaves the control as it is sends nothing.
	if err := store.Create(context.Background(), configsrc.OriginUI, configsrc.Object{Name: "other"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, _, err := store.Edit(context.Background(), configsrc.OriginUI, "web", func(o configsrc.Object, _ bool) (*configsrc.Object, error) {
		o, err := o.Allow(configsrc.Target{Domain: "b.test"})
		return &o, err
	}); err != nil {
		t.Fatal(err)
	}
	upd := read()
	if !strings.Contains(upd, `hx-swap-oob="outerHTML:.`+key+`"`) || !strings.Contains(upd, `data-state="allowed"`) {
		t.Fatalf("update: %s", upd)
	}
}

func TestCtlSetKeepsRecentlySent(t *testing.T) {
	s := newCtlSet(2)
	add := func(k string) { s.add(components.PolicyCtl{Key: k}, "web", configsrc.Target{Port: 1}) }
	add("a")
	add("b")
	add("a")
	add("c")
	if !slices.Equal(s.order, []string{"a", "c"}) || len(s.m) != 2 {
		t.Fatalf("order %v, map %v", s.order, s.m)
	}
}
