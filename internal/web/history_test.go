package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"blocky/internal/config"
	"blocky/internal/configsrc"
	dnscache "blocky/internal/dns"
	"blocky/internal/history"
	"blocky/internal/reconciler"
	"blocky/internal/types"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog"
)

func historyHandler(t *testing.T, events ...types.FlowEvent) http.Handler {
	t.Helper()
	store := policyStore(t)
	hist, err := history.Open(filepath.Join(t.TempDir(), "history.db"), history.Options{}, nil, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hist.Close() })
	for _, ev := range events {
		hist.Observe(ev)
	}
	if err := hist.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec := reconciler.New(config.Config{MaxRulesPerContainer: 16}, zerolog.Nop(), nil, nil, dnscache.New(4), store, configsrc.NewDockerLabels())
	gin.SetMode(gin.TestMode)
	r := gin.New()
	(&Handler{log: zerolog.Nop(), store: store, rec: rec}).WithHistory(hist).Register(r)
	return r
}

func get(t *testing.T, h http.Handler, path string) string {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s: %d", path, w.Code)
	}
	return w.Body.String()
}

func TestContainerPage(t *testing.T) {
	now := time.Now()
	h := historyHandler(t,
		types.FlowEvent{Timestamp: now, ContainerName: "web", Name: "a.test", DstIP: "1.2.3.4", DstPort: 443, Protocol: "tcp",
			Verdict: types.VerdictAllow, Reason: types.ReasonSNIAllowed},
		types.FlowEvent{Timestamp: now, ContainerName: "web", Name: "b.test", DstIP: "1.2.3.5", DstPort: 443, Protocol: "tcp",
			Verdict: types.VerdictDrop, Reason: types.ReasonSNIBlocked},
		types.FlowEvent{Timestamp: now, ContainerName: "other", Name: "x.test", DstPort: 443, Protocol: "tcp", Verdict: types.VerdictAllow})

	body := get(t, h, "/containers/web?range=1h")
	for _, want := range []string{
		`data-total="allowed">1<`, `data-total="blocked">1<`, `data-total="observed">0<`,
		`data-host="a.test"`, `data-host="b.test"`, "domain a.test", // rule of the ui policy
		`aria-label="block a.test for web"`, `aria-label="allow b.test for web"`,
		`/api/v1/containers/web/history?range=1h`, `href="/map?container=web"`, `href="/traffic?container=web"`,
		"not running or not watched",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "x.test") {
		t.Error("page shows another container's destination")
	}
	if body := get(t, h, "/containers/web/destinations?range=1h&search=b.t"); strings.Contains(body, `data-host="a.test"`) || !strings.Contains(body, `data-host="b.test"`) {
		t.Errorf("filtered fragment: %s", body)
	}
	if body := get(t, h, "/containers/web?range=bogus&direction=sideways"); !strings.Contains(body, `range=24h`) {
		t.Error("an unknown range should fall back to 24h")
	}
	if body := get(t, h, "/containers/nobody"); !strings.Contains(body, "No traffic recorded") {
		t.Error("an unknown container should show an empty history")
	}
}

func TestPolicyToastTriggersRefresh(t *testing.T) {
	store := policyStore(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	(&Handler{log: zerolog.Nop(), store: store}).Register(r)
	req := httptest.NewRequest(http.MethodPost, "/rules/web/allow", strings.NewReader("target=domain%3Ab.test"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Header().Get("HX-Trigger") != "blocky-policy-changed" {
		t.Errorf("HX-Trigger = %q", w.Header().Get("HX-Trigger"))
	}
}

func TestDestinationsPage(t *testing.T) {
	now := time.Now()
	h := historyHandler(t,
		types.FlowEvent{Timestamp: now, ContainerName: "web", Name: "a.test", DstIP: "1.2.3.4", DstPort: 443, Protocol: "tcp",
			Verdict: types.VerdictAllow, Reason: types.ReasonSNIAllowed},
		types.FlowEvent{Timestamp: now, ContainerName: "api", Name: "a.test", DstIP: "1.2.3.5", DstPort: 443, Protocol: "tcp",
			Verdict: types.VerdictDrop, Reason: types.ReasonSNIBlocked},
		types.FlowEvent{Timestamp: now, ContainerName: "api", DstIP: "9.9.9.9", DstPort: 22, Protocol: "tcp",
			Verdict: types.VerdictDrop, Reason: types.ReasonPortBlocked})

	body := get(t, h, "/destinations?range=1h")
	for _, want := range []string{`data-host="a.test"`, `data-host="9.9.9.9"`, `href="/destinations?host=a.test&amp;range=1h"`, `aria-current="page"`} {
		if !strings.Contains(body, want) {
			t.Errorf("list lacks %q", want)
		}
	}
	if body := get(t, h, "/destinations?range=1h&search=9.9"); strings.Contains(body, `data-host="a.test"`) {
		t.Error("search keeps a.test")
	}
	body = get(t, h, "/destinations?range=1h&host=A.test")
	for _, want := range []string{
		`id="host-title">a.test<`, `data-container="web"`, `data-container="api"`, `href="/containers/web?range=1h"`,
		`data-total="allowed">1<`, `data-total="blocked">1<`, `>1.2.3.4<`, `>1.2.3.5<`,
		`/api/v1/destinations/a.test/stats?direction=&amp;range=1h`, `data-containers="true"`, `name="host" value="a.test"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("stats lack %q", want)
		}
	}
}
