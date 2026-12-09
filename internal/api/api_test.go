package api

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"blocky/internal/config"
	"blocky/internal/configsrc"
	dnscache "blocky/internal/dns"
	"blocky/internal/exclude"
	"blocky/internal/graph"
	"blocky/internal/history"
	"blocky/internal/reconciler"
	"blocky/internal/tap"
	"blocky/internal/types"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog"
	"golang.org/x/crypto/bcrypt"
)

var update = flag.Bool("update", false, "rewrite docs/openapi.yaml")

type testServer struct {
	t       *testing.T
	h       http.Handler
	store   *configsrc.Store
	graph   *graph.Graph
	flows   *tap.FlowCache
	history *history.Store
}

func newTestServer(t *testing.T, cfg config.Config) *testServer {
	t.Helper()
	dir := t.TempDir()
	labels := configsrc.NewDockerLabels()
	file := filepath.Join(dir, "blocky.yaml")
	if err := os.WriteFile(file, []byte("containers:\n  - container: db\n    allowed-ports: [5432]\nexclusions:\n  - match: 192.168.0.0/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := configsrc.NewStore(zerolog.Nop(), 16, labels,
		configsrc.NewFile(file, time.Hour),
		configsrc.NewLocal(configsrc.OriginAPI, filepath.Join(dir, "api.json")),
		configsrc.NewLocal(configsrc.OriginUI, filepath.Join(dir, "ui.json")))
	if err != nil {
		t.Fatal(err)
	}
	store.LockAPI(cfg.LockAPIObjects)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := store.Start(ctx); err != nil {
		t.Fatal(err)
	}
	exclusions, err := configsrc.NewExclusionStore(zerolog.Nop(),
		configsrc.NewFileExclusions(file, time.Hour),
		configsrc.NewLocalExclusions(configsrc.OriginAPI, filepath.Join(dir, "api-exclusions.json")),
		configsrc.NewLocalExclusions(configsrc.OriginUI, filepath.Join(dir, "ui-exclusions.json")))
	if err != nil {
		t.Fatal(err)
	}
	exclusions.LockAPI(cfg.LockAPIObjects)
	if err := exclusions.Start(ctx); err != nil {
		t.Fatal(err)
	}
	cache := dnscache.New(16)
	flows := tap.NewFlowCache(16)
	cfg.MaxRulesPerContainer = 16
	rec := reconciler.New(cfg, zerolog.Nop(), nil, nil, cache, store, labels)
	hub := tap.New(nil, nil, cache, flows, rec, zerolog.Nop())
	gin.SetMode(gin.TestMode)
	if cfg.DataDir == "" {
		cfg.DataDir = dir
	}
	g := graph.New(graph.Limits{MaxEdges: 100, MaxDestPerContainer: 100, Retention: time.Hour}, rec)
	hist, err := history.Open(filepath.Join(dir, "history.db"), history.Options{}, rec, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hist.Close() })
	s, err := New(cfg, zerolog.Nop(), Deps{Rec: rec, Hub: hub, DNS: cache, FlowCache: flows, Store: store, Graph: g,
		Exclusions: exclusions, Excluded: exclude.NewFilter(nil), History: hist})
	if err != nil {
		t.Fatal(err)
	}
	return &testServer{t: t, h: s.engine, store: store, graph: g, flows: flows, history: hist}
}

func (s *testServer) do(method, path, body string, hdr ...string) *httptest.ResponseRecorder {
	s.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	return w
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return v
}

func TestExclusionCRUD(t *testing.T) {
	s := newTestServer(t, config.Config{})
	file := exclude.ID("", "192.168.0.0/16")
	created := decode[ExclusionObject](t, s.do("POST", "/api/v1/exclusions", `{"match":"10.0.0.1/32"}`))
	if created.Match != "10.0.0.1" || created.Kind != "ip" || created.Origin != "api" || created.ReadOnly || !created.Active {
		t.Fatalf("created = %+v", created)
	}
	cases := []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/api/v1/exclusions", `{"match":"10.0.0.1"}`, 409},
		{"POST", "/api/v1/exclusions", `{"match":"192.168.0.0/16"}`, 409},
		{"POST", "/api/v1/exclusions", `{"match":"fd00::/8"}`, 422},
		{"POST", "/api/v1/exclusions", `{"match":"*.noise.test","container":"bad name"}`, 422},
		{"POST", "/api/v1/exclusions", `{"match":"*.noise.test","container":"web","hide_blocked":true}`, 201},
		{"PUT", "/api/v1/exclusions/" + file, `{"match":"53"}`, 409},
		{"DELETE", "/api/v1/exclusions/" + file, "", 409},
		{"GET", "/api/v1/exclusions/" + file, "", 200},
		{"GET", "/api/v1/exclusions/000000000000", "", 404},
		{"PUT", "/api/v1/exclusions/" + created.ID, `{"match":"8000-9000/tcp"}`, 200},
		{"DELETE", "/api/v1/exclusions/" + created.ID, "", 404},
		{"DELETE", "/api/v1/exclusions/" + exclude.ID("", "8000-9000/tcp"), "", 204},
	}
	for _, c := range cases {
		if w := s.do(c.method, c.path, c.body); w.Code != c.want {
			t.Errorf("%s %s %s: status %d, want %d: %s", c.method, c.path, c.body, w.Code, c.want, w.Body)
		}
	}
	list := decode[struct{ Exclusions []ExclusionObject }](t, s.do("GET", "/api/v1/exclusions", ""))
	if len(list.Exclusions) != 2 {
		t.Fatalf("list = %+v", list.Exclusions)
	}
	for _, e := range list.Exclusions {
		if e.Match == "192.168.0.0/16" && (!e.ReadOnly || e.Origin != "file") {
			t.Errorf("file exclusion = %+v", e)
		}
	}
}

func TestPolicyCRUD(t *testing.T) {
	s := newTestServer(t, config.Config{})

	cases := []struct {
		method, path, body string
		want               int
	}{
		{"GET", "/api/v1/policies/web", "", 404},
		{"PUT", "/api/v1/policies/web", `{"allowed_ports":[443],"allowed_https_domains":["www.google.com"]}`, 201},
		{"PUT", "/api/v1/policies/web", `{"allowed_ports":[443],"allowed_https_domains":["www.google.com"]}`, 200},
		{"POST", "/api/v1/policies", `{"name":"web"}`, 409},
		{"POST", "/api/v1/policies", `{"name":"cache","allowed_ports":[6379]}`, 201},
		{"PUT", "/api/v1/policies/db", `{"allowed_ports":[1]}`, 409},
		{"DELETE", "/api/v1/policies/db", "", 409},
		{"PUT", "/api/v1/policies/web", `{"allowed_https_domains":["*.*.google.com"]}`, 422},
		{"PUT", "/api/v1/policies/web", `{"allowed_ports":[70000]}`, 422},
		{"PUT", "/api/v1/policies/web", `{"unknown":1}`, 422},
		{"PUT", "/api/v1/policies/bad%20name", `{}`, 422},
		{"PUT", "/api/v1/policies/web%20", `{}`, 422},
		{"GET", "/api/v1/policies/web%20", "", 422},
		{"DELETE", "/api/v1/policies/web%20", "", 422},
		{"DELETE", "/api/v1/policies/cache", "", 204},
		{"DELETE", "/api/v1/policies/cache", "", 404},
	}
	for _, c := range cases {
		if w := s.do(c.method, c.path, c.body); w.Code != c.want {
			t.Errorf("%s %s %s: status %d, want %d: %s", c.method, c.path, c.body, w.Code, c.want, w.Body)
		}
	}

	p := decode[PolicyObject](t, s.do("GET", "/api/v1/policies/web", ""))
	if p.Origin != "api" || !p.Active || p.ReadOnly || p.Locked || len(p.AllowedPorts) != 1 {
		t.Errorf("GET web = %+v", p)
	}
	p = decode[PolicyObject](t, s.do("GET", "/api/v1/policies/db", ""))
	if p.Origin != "file" || !p.ReadOnly || p.AllowedHTTPSDomains == nil {
		t.Errorf("GET db = %+v, want read-only file policy with non-null lists", p)
	}
	list := decode[struct{ Policies []PolicyObject }](t, s.do("GET", "/api/v1/policies?origin=api", ""))
	if len(list.Policies) != 1 || list.Policies[0].Name != "web" {
		t.Errorf("list origin=api = %+v", list.Policies)
	}

	if err := s.store.Create(context.Background(), configsrc.OriginUI, configsrc.Object{Name: "ui-made"}); err != nil {
		t.Fatal(err)
	}
	if w := s.do("PUT", "/api/v1/policies/ui-made", `{"allowed_ports":[53]}`); w.Code != 200 {
		t.Errorf("adopting a dashboard policy: status %d: %s", w.Code, w.Body)
	}
	if o, _ := s.store.Resolve("ui-made"); o.Origin != configsrc.OriginAPI {
		t.Errorf("adopted policy origin = %s, want api", o.Origin)
	}

	if w := s.do("PUT", "/api/v1/policies/web", `{"allowed_ports":[443],"observe":true}`); w.Code != 200 {
		t.Fatalf("observe: status %d: %s", w.Code, w.Body)
	}
	if p := decode[PolicyObject](t, s.do("GET", "/api/v1/policies/web", "")); !p.Observe {
		t.Errorf("observe not kept: %+v", p)
	}
	if o, _ := s.store.Resolve("web"); !o.Observe {
		t.Errorf("observe not stored: %+v", o)
	}
}

func TestStatusEndpoints(t *testing.T) {
	s := newTestServer(t, config.Config{LockAPIObjects: true, Scope: config.ScopeAll})
	for _, p := range []string{"/api/v1/health", "/api/v1/containers", "/api/v1/flows", "/api/v1/stats?window=5m",
		"/api/v1/dns/cache", "/api/v1/settings", "/api/v1/graph", "/api/v1/graph/flows", "/api/v1/openapi.json", "/v1/health", "/v1/containers"} {
		if w := s.do("GET", p, ""); w.Code != 200 {
			t.Errorf("GET %s: status %d: %s", p, w.Code, w.Body)
		}
	}
	if w := s.do("GET", "/api/v1/stats?window=2d", ""); w.Code != 422 {
		t.Errorf("bad window: status %d", w.Code)
	}
	st := decode[struct {
		LockAPIObjects bool   `json:"lock_api_objects"`
		AuthEnabled    bool   `json:"auth_enabled"`
		Scope          string `json:"scope"`
	}](t, s.do("GET", "/api/v1/settings", ""))
	if !st.LockAPIObjects || st.AuthEnabled || st.Scope != "all" {
		t.Errorf("settings = %+v", st)
	}
	if w := s.do("POST", "/api/v1/auth/token", ""); w.Code != 404 {
		t.Errorf("token without admin user: status %d, want 404", w.Code)
	}
}

func TestGraph(t *testing.T) {
	s := newTestServer(t, config.Config{})
	now := time.Now()
	for _, ev := range []types.FlowEvent{
		{Timestamp: now, ContainerID: "aaaaaaaaaaaa1", ContainerName: "web", DstIP: "1.2.3.4", DstPort: 443,
			Protocol: "tcp", Name: "api.example.com", Verdict: types.VerdictAllow, Reason: types.ReasonSNIAllowed},
		{Timestamp: now, ContainerID: "aaaaaaaaaaaa1", ContainerName: "web", DstIP: "9.9.9.9", DstPort: 22,
			Protocol: "tcp", Verdict: types.VerdictDrop, Reason: types.ReasonPortBlocked},
	} {
		s.flows.Add(ev)
		s.graph.Observe(ev)
	}

	type snap struct {
		Window string
		Nodes  []graph.Node
		Edges  []graph.Edge
	}
	w := s.do("GET", "/api/v1/graph?window=5m", "")
	g := decode[snap](t, w)
	if g.Window != "5m" || len(g.Nodes) != 3 || len(g.Edges) != 2 {
		t.Fatalf("graph = %+v", g)
	}
	etag := w.Header().Get("ETag")
	if w := s.do("GET", "/api/v1/graph?window=5m", "", "If-None-Match", etag); w.Code != http.StatusNotModified {
		t.Errorf("If-None-Match: status %d", w.Code)
	}
	if w := s.do("GET", "/api/v1/graph?window=5m&verdict=drop", "", "If-None-Match", etag); w.Code != 200 {
		t.Errorf("other filter, same ETag: status %d", w.Code)
	}

	g = decode[snap](t, s.do("GET", "/api/v1/graph?verdict=drop&container=web&container=nope", ""))
	if len(g.Edges) != 1 || g.Edges[0].Target != "ip:9.9.9.9" || g.Edges[0].Verdict != "drop" {
		t.Errorf("drop filter = %+v", g.Edges)
	}
	g = decode[snap](t, s.do("GET", "/api/v1/graph?include_ip=false", ""))
	if len(g.Edges) != 1 || g.Edges[0].Target != "d:api.example.com" {
		t.Errorf("include_ip=false = %+v", g.Edges)
	}
	g = decode[snap](t, s.do("GET", "/api/v1/graph?container=other", ""))
	if g.Nodes == nil || g.Edges == nil || len(g.Edges) != 0 {
		t.Errorf("empty graph must have [] lists: %+v", g)
	}
	for _, bad := range []string{"window=2d", "verdict=audit", "limit=0"} {
		if w := s.do("GET", "/api/v1/graph?"+bad, ""); w.Code != 422 {
			t.Errorf("%s: status %d", bad, w.Code)
		}
	}

	fl := decode[struct{ Flows []types.FlowEvent }](t, s.do("GET", "/api/v1/graph/flows?container=web&node=d:api.example.com", ""))
	if len(fl.Flows) != 1 || fl.Flows[0].Name != "api.example.com" {
		t.Errorf("graph flows = %+v", fl.Flows)
	}
}

func TestHistory(t *testing.T) {
	s := newTestServer(t, config.Config{})
	now := time.Now()
	for _, ev := range []types.FlowEvent{
		{Timestamp: now, ContainerName: "db", Name: "pg.example.com", DstIP: "10.0.0.5", DstPort: 5432, Protocol: "tcp",
			Verdict: types.VerdictAllow, Reason: types.ReasonPortAllowed},
		{Timestamp: now, ContainerName: "db", DstIP: "8.8.8.8", DstPort: 22, Protocol: "tcp",
			Verdict: types.VerdictDrop, Reason: types.ReasonPortBlocked},
		{Timestamp: now, ContainerName: "web", Name: "pg.example.com", DstIP: "10.0.0.6", DstPort: 5432, Protocol: "tcp",
			Verdict: types.VerdictDrop, Reason: types.ReasonPortBlocked},
	} {
		s.history.Observe(ev)
	}
	if err := s.history.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}

	w := s.do("GET", "/api/v1/containers/db/history?range=1h", "")
	if w.Code != 200 {
		t.Fatalf("history: %d %s", w.Code, w.Body)
	}
	h := decode[SeriesBody](t, w)
	if h.BucketSeconds != 60 || len(h.Series) != 60 || h.Totals != (history.Counts{Allowed: 1, Blocked: 1}) {
		t.Errorf("history = %+v", h)
	}
	if w := s.do("GET", "/api/v1/containers/db/history?range=2d", ""); w.Code != 422 {
		t.Errorf("bad range: %d", w.Code)
	}

	w = s.do("GET", "/api/v1/containers/db/destinations?range=1h&direction=egress", "")
	dests := decode[struct {
		Destinations []ContainerDestination `json:"destinations"`
	}](t, w).Destinations
	rules := map[string]string{}
	for _, d := range dests {
		rules[d.Host] = d.Rule
	}
	if len(dests) != 2 || rules["pg.example.com"] != "port 5432" || rules["8.8.8.8"] != "" {
		t.Errorf("destinations = %+v", dests)
	}

	w = s.do("GET", "/api/v1/destinations?range=24h&search=PG.example", "")
	hosts := decode[struct {
		Destinations []history.Host `json:"destinations"`
	}](t, w).Destinations
	if len(hosts) != 1 || hosts[0].Containers != 2 || hosts[0].Count != 2 {
		t.Errorf("hosts = %+v", hosts)
	}

	w = s.do("GET", "/api/v1/destinations/pg.example.com/stats?range=1h", "")
	st := decode[struct {
		SeriesBody
		Ports      []history.PortUse      `json:"ports"`
		IPs        []string               `json:"ips"`
		Containers []history.ContainerUse `json:"containers"`
	}](t, w)
	if st.Totals != (history.Counts{Allowed: 1, Blocked: 1}) || len(st.Containers) != 2 || len(st.Ports) != 1 ||
		len(st.IPs) != 2 || st.Series[59].Containers != 2 {
		t.Errorf("stats = %+v", st)
	}
}

func TestLockAPIObjects(t *testing.T) {
	for _, lock := range []bool{false, true} {
		s := newTestServer(t, config.Config{LockAPIObjects: lock})
		if w := s.do("PUT", "/api/v1/policies/web", `{"allowed_ports":[443]}`); w.Code != 201 {
			t.Fatalf("lock=%v: PUT: %d %s", lock, w.Code, w.Body)
		}
		if p := decode[PolicyObject](t, s.do("GET", "/api/v1/policies/web", "")); p.Locked != lock {
			t.Errorf("lock=%v: policy locked = %v", lock, p.Locked)
		}

		page := s.do("GET", "/rules", "").Body.String()
		if got := strings.Contains(page, "managed by infrastructure as code"); got != lock {
			t.Errorf("lock=%v: rules page shows IaC badge = %v", lock, got)
		}
		if got := strings.Contains(page, `action="/rules/web/delete"`); got == lock {
			t.Errorf("lock=%v: rules page offers delete = %v", lock, got)
		}

		req := httptest.NewRequest("POST", "/rules/web", strings.NewReader("ports=80"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, req)
		loc, _ := url.Parse(w.Header().Get("Location"))
		if failed := loc.Query().Get("error") != ""; failed != lock {
			t.Errorf("lock=%v: dashboard edit error = %q", lock, loc.Query().Get("error"))
		}
		o, _ := s.store.Resolve("web")
		if o.Origin != configsrc.OriginAPI {
			t.Errorf("lock=%v: origin after dashboard edit = %s, want api", lock, o.Origin)
		}
		if w := s.do("PUT", "/api/v1/policies/web", `{"allowed_ports":[8443]}`); w.Code != 200 {
			t.Errorf("lock=%v: API update: %d %s", lock, w.Code, w.Body)
		}
	}
}

func TestAuth(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]config.Config{
		"password": {AdminUsername: "admin", AdminPassword: "s3cret"},
		"hash":     {AdminUsername: "admin", AdminPasswordHash: string(hash)},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestServer(t, cfg)
			basic := func(u, p string) []string {
				req, _ := http.NewRequest("GET", "/", nil)
				req.SetBasicAuth(u, p)
				return []string{"Authorization", req.Header.Get("Authorization")}
			}

			w := s.do("GET", "/api/v1/policies", "")
			if w.Code != 401 || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Basic") {
				t.Errorf("no credentials: %d %v", w.Code, w.Header())
			}
			for _, p := range []string{"/api/v1/health", "/v1/health", "/api/v1/openapi.yaml", "/login"} {
				if w := s.do("GET", p, ""); w.Code != 200 {
					t.Errorf("public %s: status %d", p, w.Code)
				}
			}
			for _, p := range []string{"/v1/containers", "/api/v1/tap", "/ws"} {
				if w := s.do("GET", p, ""); w.Code != 401 {
					t.Errorf("%s without credentials: status %d, want 401", p, w.Code)
				}
			}
			if w := s.do("GET", "/api/v1/policies", "", basic("admin", "wrong")...); w.Code != 401 {
				t.Errorf("wrong password: status %d", w.Code)
			}
			if w := s.do("GET", "/api/v1/policies", "", basic("root", "s3cret")...); w.Code != 401 {
				t.Errorf("wrong user: status %d", w.Code)
			}
			if w := s.do("GET", "/api/v1/policies", "", basic("admin", "s3cret")...); w.Code != 200 {
				t.Errorf("basic: status %d", w.Code)
			}
			if w := s.do("PUT", "/api/v1/policies/web", `{}`, basic("admin", "s3cret")...); w.Code != 201 {
				t.Errorf("basic write: status %d", w.Code)
			}

			tok := decode[struct{ Token string }](t, s.do("POST", "/api/v1/auth/token", "", basic("admin", "s3cret")...)).Token
			if tok == "" {
				t.Fatal("empty token")
			}
			if w := s.do("GET", "/api/v1/policies", "", "Authorization", "Bearer "+tok); w.Code != 200 {
				t.Errorf("bearer: status %d", w.Code)
			}
			if w := s.do("GET", "/api/v1/policies", "", "Authorization", "Bearer "+tok+"x"); w.Code != 401 {
				t.Errorf("bad bearer: status %d", w.Code)
			}

			w = s.do("GET", "/rules?x=1", "")
			if w.Code != 303 || w.Header().Get("Location") != "/login?next=%2Frules%3Fx%3D1" {
				t.Errorf("dashboard without session: %d %s", w.Code, w.Header().Get("Location"))
			}
			req := httptest.NewRequest("POST", "/login", strings.NewReader("username=admin&password=nope&next=/rules"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w = httptest.NewRecorder()
			s.h.ServeHTTP(w, req)
			if !strings.HasPrefix(w.Header().Get("Location"), "/login?error=1") || len(w.Result().Cookies()) != 0 {
				t.Errorf("failed login: %s %v", w.Header().Get("Location"), w.Result().Cookies())
			}
			req = httptest.NewRequest("POST", "/login", strings.NewReader("username=admin&password=s3cret&next=//evil.example"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w = httptest.NewRecorder()
			s.h.ServeHTTP(w, req)
			cookies := w.Result().Cookies()
			if w.Header().Get("Location") != "/" || len(cookies) != 1 || !cookies[0].HttpOnly {
				t.Fatalf("login: %s %v", w.Header().Get("Location"), cookies)
			}
			if w := s.do("GET", "/rules", "", "Cookie", cookies[0].Name+"="+cookies[0].Value); w.Code != 200 {
				t.Errorf("dashboard with session: status %d", w.Code)
			}
			body, _ := io.ReadAll(s.do("GET", "/settings", "", "Cookie", cookies[0].Name+"="+cookies[0].Value).Body)
			if strings.Contains(string(body), "s3cret") || strings.Contains(string(body), string(hash)) {
				t.Error("settings page leaks the admin secret")
			}
		})
	}
}

func TestOpenAPISpecUpToDate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	api := Register(gin.New(), config.Config{}, nil, Deps{})
	got, err := api.OpenAPI().YAML()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", "..", "docs", "openapi.yaml")
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Error("docs/openapi.yaml is stale; run: go test ./internal/api -run TestOpenAPISpecUpToDate -update")
	}
}

// A page on another origin must not be able to open the flow streams: the
// WebSocket handshake isn't covered by CrossOriginProtection (it is a GET).
func TestWebSocketRejectsCrossOrigin(t *testing.T) {
	s := newTestServer(t, config.Config{})
	srv := httptest.NewServer(s.h)
	t.Cleanup(srv.Close)
	base := "ws" + strings.TrimPrefix(srv.URL, "http")
	for _, path := range []string{"/ws", Prefix + "/tap"} {
		for origin, want := range map[string]int{
			"":                    http.StatusSwitchingProtocols,
			srv.URL:               http.StatusSwitchingProtocols,
			"http://evil.example": http.StatusForbidden,
		} {
			h := http.Header{}
			if origin != "" {
				h.Set("Origin", origin)
			}
			conn, resp, err := websocket.DefaultDialer.Dial(base+path, h)
			if conn != nil {
				_ = conn.Close()
			}
			if resp == nil {
				t.Fatalf("%s origin %q: %v", path, origin, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("%s origin %q: status %d, want %d", path, origin, resp.StatusCode, want)
			}
		}
	}
}

func TestLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8080": true, "localhost:8080": true, "[::1]:8080": true,
		"0.0.0.0:8080": false, ":8080": false, "10.0.0.1:8080": false,
	} {
		if got := loopback(addr); got != want {
			t.Errorf("loopback(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestDashboardPolicyRoundTrip(t *testing.T) {
	s := newTestServer(t, config.Config{})
	post := func(path string, form url.Values) url.Values {
		t.Helper()
		req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, req)
		loc, _ := url.Parse(w.Header().Get("Location"))
		return loc.Query()
	}
	editForm := func() string {
		t.Helper()
		page := s.do("GET", "/rules", "").Body.String()
		start := strings.Index(page, `action="/rules/web"`)
		if start < 0 {
			t.Fatalf("no edit form for web")
		}
		return page[start : start+strings.Index(page[start:], "</form>")]
	}

	if q := post("/rules", url.Values{"name": {"web"}, "domains": {"api.example.com, *.github.com"},
		"ports": {"53, 443"}, "cidrs": {"10.0.0.0/8, 192.168.1.10"}, "observe": {"false"},
		"denied_domains": {"gist.github.com"}, "denied_ports": {"25"}, "denied_cidrs": {"10.0.0.0/24"}}); q.Get("ok") == "" {
		t.Fatalf("create: %v", q)
	}
	p := decode[PolicyObject](t, s.do("GET", "/api/v1/policies/web", ""))
	if p.Origin != "ui" || p.Observe || !slices.Equal(p.AllowedHTTPSDomains, []string{"api.example.com", "*.github.com"}) ||
		!slices.Equal(p.AllowedPorts, []int{53, 443}) || !slices.Equal(p.AllowedCIDRs, []string{"10.0.0.0/8", "192.168.1.10"}) ||
		!slices.Equal(p.DeniedHTTPSDomains, []string{"gist.github.com"}) || !slices.Equal(p.DeniedPorts, []int{25}) ||
		!slices.Equal(p.DeniedCIDRs, []string{"10.0.0.0/24"}) {
		t.Fatalf("API sees %+v", p)
	}
	form := editForm()
	for _, want := range []string{`value="api.example.com, *.github.com"`, `value="53, 443"`, `value="10.0.0.0/8, 192.168.1.10"`,
		`value="gist.github.com"`, `value="25"`, `value="10.0.0.0/24"`,
		`value="false" checked`, "Allow HTTPS domains", "Allow ports", "Allow IPs and CIDRs", "Deny HTTPS domains", "Deny ports",
		"Deny IPs and CIDRs", "Default action"} {
		if !strings.Contains(form, want) {
			t.Errorf("edit form missing %q", want)
		}
	}
	if page := s.do("GET", "/rules", "").Body.String(); !strings.Contains(page, "deny · everything not allowed") {
		t.Error("rules page does not show the deny default")
	}

	if w := s.do("PUT", "/api/v1/policies/web", `{"allowed_https_domains":["api.example.com"],"observe":true,"denied_ports":[22]}`); w.Code != 200 {
		t.Fatalf("API update: %d %s", w.Code, w.Body)
	}
	if form := editForm(); !strings.Contains(form, `value="true" checked`) || strings.Contains(form, `value="false" checked`) ||
		!strings.Contains(form, `name="denied_ports" value="22"`) || !strings.Contains(form, `name="denied_domains" value=""`) {
		t.Errorf("API edit not shown in the form: %s", form)
	}
	if w := s.do("PUT", "/api/v1/policies/web", `{"denied_cidrs":["0.0.0.0/0"]}`); w.Code != 422 {
		t.Errorf("deny /0: %d %s", w.Code, w.Body)
	}
	if w := s.do("PUT", "/api/v1/policies/web", `{"allowed_https_domains":["api.example.com"],"observe":true}`); w.Code != 200 {
		t.Fatalf("API update: %d %s", w.Code, w.Body)
	}

	if q := post("/rules/web", url.Values{"domains": {"api.example.com"}, "observe": {"false"}}); q.Get("ok") == "" {
		t.Fatalf("dashboard edit: %v", q)
	}
	if p := decode[PolicyObject](t, s.do("GET", "/api/v1/policies/web", "")); p.Observe || p.Origin != "api" {
		t.Errorf("after switching the default to deny: %+v", p)
	}

	if page := s.do("GET", "/rules", "").Body.String(); strings.Contains(page, `action="/rules/db"`) {
		t.Error("the YAML file's policy is editable in the dashboard")
	}
	if q := post("/rules/db", url.Values{"ports": {"80"}}); !strings.Contains(q.Get("error"), "read-only") {
		t.Errorf("dashboard edit of a file policy: %v", q)
	}
}
