package configsrc

import (
	"errors"
	"fmt"
	"strings"

	"blocky/internal/exclude"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func newExclusionStore(t *testing.T, yaml string) (*ExclusionStore, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "blocky.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewExclusionStore(zerolog.Nop(),
		NewFileExclusions(path, time.Hour),
		NewLocalExclusions(OriginAPI, filepath.Join(dir, "api.json")),
		NewLocalExclusions(OriginUI, filepath.Join(dir, "ui.json")))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	return s, path
}

func TestExclusionStoreOwnership(t *testing.T) {
	s, _ := newExclusionStore(t, "exclusions:\n  - match: 192.168.0.0/16\n  - match: '*.noise.test'\n    container: web\n")
	ctx := t.Context()
	file := Exclusion{Match: "192.168.0.0/16"}

	if _, err := s.Create(ctx, OriginUI, Exclusion{Match: "192.168.0.0/16"}); !errors.Is(err, ErrExists) {
		t.Errorf("create over the file's: %v, want ErrExists", err)
	}
	var ro *ReadOnlyError
	if _, err := s.Update(ctx, OriginUI, file.ID(), Exclusion{Match: "10.0.0.0/8"}); !errors.As(err, &ro) {
		t.Errorf("ui update of a file exclusion: %v, want ReadOnlyError", err)
	}
	if err := s.Delete(ctx, OriginAPI, file.ID()); !errors.As(err, &ro) {
		t.Errorf("api delete of a file exclusion: %v, want ReadOnlyError", err)
	}

	ui, err := s.Create(ctx, OriginUI, Exclusion{Match: " 10.0.0.1/32 "})
	if err != nil || ui.Match != "10.0.0.1" || ui.Origin != OriginUI {
		t.Fatalf("ui create = %+v, %v", ui, err)
	}
	if _, err := s.Create(ctx, OriginUI, Exclusion{Match: "nope nope"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid match: %v, want ErrInvalid", err)
	}
	// The API adopts a dashboard exclusion; a new match gives a new ID.
	api, err := s.Update(ctx, OriginAPI, ui.ID(), Exclusion{Match: "10.0.0.0/24", HideBlocked: true})
	if err != nil || api.Origin != OriginAPI {
		t.Fatalf("api update = %+v, %v", api, err)
	}
	if _, ok := s.Get(ui.ID()); ok {
		t.Error("old ID still there")
	}
	if e, ok := s.Get(api.ID()); !ok || !e.HideBlocked || e.Origin != OriginAPI || e.Kind != "ip" {
		t.Errorf("Get(new) = %+v, %v", e, ok)
	}
	if n := len(s.Rules()); n != 3 {
		t.Errorf("rules = %d, want 3", n)
	}

	s.LockAPI(true)
	if err := s.Delete(ctx, OriginUI, api.ID()); !errors.As(err, &ro) || !ro.Locked {
		t.Errorf("ui delete of a locked api exclusion: %v", err)
	}
	if err := s.Delete(ctx, OriginAPI, api.ID()); err != nil {
		t.Errorf("api delete: %v", err)
	}
}

func TestExclusionStoreShadowing(t *testing.T) {
	s, path := newExclusionStore(t, "containers: []\n")
	ctx := t.Context()
	e, err := s.Create(ctx, OriginUI, Exclusion{Match: "53"})
	if err != nil {
		t.Fatal(err)
	}
	// The file adds the same exclusion: it wins, the dashboard copy is shadowed.
	if err := os.WriteFile(path, []byte("exclusions:\n  - match: '53'\n    hide-blocked: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fe := s.sources[0]
	s.refresh(ctx, fe)
	entries := s.Entries()
	if len(entries) != 2 || entries[0].Origin != OriginFile || !entries[0].Active() || entries[1].ShadowedBy != OriginFile {
		t.Fatalf("entries = %+v", entries)
	}
	if r := s.Rules(); len(r) != 1 || !r[0].HideBlocked {
		t.Errorf("rules = %+v, want the file's", r)
	}
	if err := s.Delete(ctx, OriginUI, e.ID()); err != nil {
		t.Errorf("deleting the shadowed dashboard copy: %v", err)
	}
}

func TestFileExclusionsReload(t *testing.T) {
	s, path := newExclusionStore(t, "exclusions:\n  - match: 10.0.0.0/8\n")
	write := func(doc string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		s.refresh(t.Context(), s.sources[0])
	}
	for _, doc := range []string{"", "exclusions:\n  - match: bad match\n", "exclusions:\n  - match: '53'\n  - match: 53\n"} {
		write(doc)
		if r := s.Rules(); len(r) != 1 || r[0].Match != "10.0.0.0/8" {
			t.Errorf("after %q: rules = %+v, want the previous ones", doc, r)
		}
	}
	write("containers: []\n")
	if r := s.Rules(); len(r) != 0 {
		t.Errorf("no exclusions list: rules = %+v", r)
	}
}

// The cap counts every source together, not each one alone.
func TestExclusionCapAcrossSources(t *testing.T) {
	var doc strings.Builder
	doc.WriteString("exclusions:\n")
	for i := 1; i <= exclude.MaxRules; i++ {
		fmt.Fprintf(&doc, "  - match: '%d'\n", i)
	}
	s, path := newExclusionStore(t, "containers: []\n")
	if _, err := s.Create(t.Context(), OriginUI, Exclusion{Match: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(doc.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	s.refresh(t.Context(), s.sources[0])
	if n := len(s.Rules()); n != 1 {
		t.Errorf("rules = %d, want the file rejected and 1 left", n)
	}
}
