package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"blocky/internal/configsrc"
	"blocky/internal/docker"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog"
)

func TestRuleRoutesEnforceOwnership(t *testing.T) {
	labels := configsrc.NewDockerLabels()
	labels.Set([]docker.Container{{ID: "c1", Name: "web", Labels: map[string]string{"blocky.enabled": "true"}}})
	store, err := configsrc.NewStore(zerolog.Nop(), 16, labels,
		configsrc.NewLocal(configsrc.OriginUI, filepath.Join(t.TempDir(), "ui.json")))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := &Handler{log: zerolog.Nop(), store: store}
	writes := r.Group("/rules", sameOrigin(http.NewCrossOriginProtection()))
	writes.POST("", h.CreateRule)
	writes.POST("/:name", h.UpdateRule)
	writes.POST("/:name/delete", h.DeleteRule)

	req := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader("name=evil"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("cross-site post: status %d, want 403", w.Code)
	}

	post := func(path string, form url.Values) url.Values {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusSeeOther {
			t.Fatalf("POST %s: status %d", path, w.Code)
		}
		loc, _ := url.Parse(w.Header().Get("Location"))
		return loc.Query()
	}

	if q := post("/rules/web/delete", nil); !strings.Contains(q.Get("error"), "read-only") {
		t.Errorf("delete docker-owned: %v", q)
	}
	if q := post("/rules", url.Values{"name": {"web"}}); !strings.Contains(q.Get("error"), "read-only") {
		t.Errorf("create over docker-owned: %v", q)
	}
	if q := post("/rules", url.Values{"name": {"db"}, "domains": {"a.com,  b.com"}, "ports": {"53, 443"}}); q.Get("error") != "" {
		t.Fatalf("create db: %v", q)
	}
	o, ok := store.Resolve("db")
	if !ok || o.Origin != configsrc.OriginUI || len(o.Domains) != 2 || len(o.Ports) != 2 {
		t.Fatalf("db = %+v, %v", o, ok)
	}
	if q := post("/rules/db", url.Values{"domains": {"a.com"}, "observe": {"true"}}); q.Get("error") != "" {
		t.Fatalf("update db: %v", q)
	}
	if o, _ := store.Resolve("db"); !o.Observe || len(o.Ports) != 0 {
		t.Fatalf("observe checkbox: %+v", o)
	}
	if q := post("/rules/db", url.Values{"ports": {"x"}}); !strings.Contains(q.Get("error"), "not a number") {
		t.Errorf("bad port: %v", q)
	}
	if q := post("/rules/db", url.Values{"domains": {"*.*.b.com"}}); !strings.Contains(q.Get("error"), "wildcard") {
		t.Errorf("wildcard: %v", q)
	}
	if q := post("/rules/db/delete", nil); q.Get("error") != "" {
		t.Errorf("delete db: %v", q)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/rules?x=1":           "/rules?x=1",
		"":                     "/",
		"//evil.example":       "/",
		"/\\evil.example":      "/",
		"/\t/evil.example":     "/",
		"https://evil.example": "/",
		"rules":                "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}
