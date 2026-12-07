package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"blocky/internal/configsrc"
	"blocky/internal/exclude"
	"blocky/internal/types"
	"blocky/internal/web/views"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog"
)

func exclusionHandler(t *testing.T) (*gin.Engine, *configsrc.ExclusionStore) {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "blocky.yaml")
	if err := os.WriteFile(file, []byte("exclusions:\n  - match: 192.168.0.0/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := configsrc.NewExclusionStore(zerolog.Nop(), configsrc.NewFileExclusions(file, time.Hour),
		configsrc.NewLocalExclusions(configsrc.OriginUI, filepath.Join(dir, "ui.json")))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := (&Handler{log: zerolog.Nop()}).WithExclusions(store, exclude.NewFilter(nil))
	r.POST("/exclude", h.Exclude)
	r.POST("/exclude/undo", h.UndoExclude)
	r.POST("/exclusions", h.CreateExclusion)
	r.POST("/exclusions/:id", h.UpdateExclusion)
	r.POST("/exclusions/:id/delete", h.DeleteExclusion)
	return r, store
}

func postForm(r http.Handler, path string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestExcludeFromLiveTrafficWithUndo(t *testing.T) {
	r, store := exclusionHandler(t)
	w := postForm(r, "/exclude", url.Values{"match": {"Noise.TEST"}})
	id := exclude.ID("", "noise.test")
	if !strings.Contains(w.Body.String(), "Excluded noise.test") || !strings.Contains(w.Body.String(), id) {
		t.Fatalf("toast = %s", w.Body)
	}
	if e, ok := store.Get(id); !ok || e.Origin != configsrc.OriginUI {
		t.Fatalf("stored = %+v, %v", e, ok)
	}
	if w := postForm(r, "/exclude", url.Values{"match": {"192.168.0.0/16"}}); !strings.Contains(w.Body.String(), "already exists") {
		t.Errorf("duplicate of the file's: %s", w.Body)
	}
	if w := postForm(r, "/exclude/undo", url.Values{"id": {id}}); !strings.Contains(w.Body.String(), "Undone") {
		t.Errorf("undo: %s", w.Body)
	}
	if _, ok := store.Get(id); ok {
		t.Error("undo kept the exclusion")
	}
}

func TestExclusionForms(t *testing.T) {
	r, store := exclusionHandler(t)
	q := func(w *httptest.ResponseRecorder) url.Values {
		loc, _ := url.Parse(w.Header().Get("Location"))
		return loc.Query()
	}
	if v := q(postForm(r, "/exclusions", url.Values{"match": {"53"}, "container": {"web"}, "hide_blocked": {"true"}})); v.Get("error") != "" {
		t.Fatalf("create: %v", v)
	}
	id := exclude.ID("web", "53")
	if e, _ := store.Get(id); !e.HideBlocked {
		t.Errorf("hide_blocked not stored: %+v", e)
	}
	if v := q(postForm(r, "/exclusions/"+id, url.Values{"match": {"53/udp"}})); v.Get("error") != "" {
		t.Fatalf("update: %v", v)
	}
	if _, ok := store.Get(exclude.ID("", "53/udp")); !ok {
		t.Error("update did not move the exclusion to its new ID")
	}
	file := exclude.ID("", "192.168.0.0/16")
	if v := q(postForm(r, "/exclusions/"+file+"/delete", nil)); !strings.Contains(v.Get("error"), "read-only") {
		t.Errorf("delete the file's: %v", v)
	}
}

func TestRulesPageListsExclusions(t *testing.T) {
	_, store := exclusionHandler(t)
	var buf bytes.Buffer
	d := views.RulesData{Exclusions: &views.ExclusionsData{Entries: store.Entries(), Writable: true,
		Hits: map[string]uint64{exclude.ID("", "192.168.0.0/16"): 7}}}
	if err := views.Rules(d).Render(t.Context(), &buf); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, want := range []string{`id="exclusions"`, "192.168.0.0/16", "7 hidden", "config file", "edit the file to change it"} {
		if !strings.Contains(html, want) {
			t.Errorf("rules page lacks %q", want)
		}
	}
}

func TestExcludeTargets(t *testing.T) {
	got := excludeTargets(types.FlowEvent{Name: "API.example.com", DstIP: "192.0.2.1", DstPort: 443, Protocol: "tcp"})
	if want := []string{"api.example.com", "192.0.2.1", "443/tcp"}; !slices.Equal(got, want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
	if got := excludeTargets(types.FlowEvent{DstIP: "0.0.0.0", Protocol: "ipv6"}); len(got) != 0 {
		t.Errorf("ipv6 row targets = %v", got)
	}
}
