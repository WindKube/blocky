package configsrc

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"blocky/internal/docker"
	"github.com/rs/zerolog"
)

type staticSource struct {
	origin Origin
	objs   []Object
}

func (s *staticSource) Origin() Origin                         { return s.origin }
func (s *staticSource) Load(context.Context) ([]Object, error) { return s.objs, nil }
func (s *staticSource) Watch(context.Context, func()) error    { return nil }

func newTestStore(t *testing.T, srcs ...Source) *Store {
	t.Helper()
	s, err := NewStore(zerolog.Nop(), 16, srcs...)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func labelled(id, name string, labels map[string]string) docker.Container {
	l := map[string]string{"blocky.enabled": "true"}
	for k, v := range labels {
		l[k] = v
	}
	return docker.Container{ID: id, Name: name, Labels: l}
}

func TestStorePrecedence(t *testing.T) {
	labels := NewDockerLabels()
	labels.Set([]docker.Container{labelled("c1", "web", map[string]string{"blocky.allowed-ports": "443"})})
	file := &staticSource{origin: OriginFile, objs: []Object{
		{Name: "web", Ports: []int{80}},
		{Name: "db", Ports: []int{5432}},
	}}
	ui := NewLocal(OriginUI, filepath.Join(t.TempDir(), "ui.json"))
	_ = ui.Put(context.Background(), Object{Name: "db", Ports: []int{1}})
	_ = ui.Put(context.Background(), Object{Name: "cache"})
	s := newTestStore(t, ui, file, labels)

	for name, want := range map[string]Origin{"web": OriginDocker, "db": OriginFile, "cache": OriginUI} {
		o, ok := s.Resolve(name)
		if !ok || o.Origin != want {
			t.Errorf("Resolve(%q) = %v,%v; want origin %s", name, o.Origin, ok, want)
		}
	}
	if _, ok := s.Resolve("missing"); ok {
		t.Error("Resolve(missing) found an object")
	}

	type row struct {
		name     string
		origin   Origin
		shadowed Origin
		writable bool
	}
	want := []row{
		{"cache", OriginUI, "", true},
		{"db", OriginFile, "", false},
		{"db", OriginUI, OriginFile, true},
		{"web", OriginDocker, "", false},
		{"web", OriginFile, OriginDocker, false},
	}
	got := s.Entries()
	if len(got) != len(want) {
		t.Fatalf("Entries() = %d entries, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		if g.Name != w.name || g.Origin != w.origin || g.ShadowedBy != w.shadowed || g.Writable != w.writable {
			t.Errorf("entry %d = {%s %s %s %v}, want %+v", i, g.Name, g.Origin, g.ShadowedBy, g.Writable, w)
		}
	}
}

func TestStoreOwnership(t *testing.T) {
	ctx := context.Background()
	labels := NewDockerLabels()
	labels.Set([]docker.Container{labelled("c1", "web", nil)})
	file := &staticSource{origin: OriginFile, objs: []Object{{Name: "db", Ref: "/etc/blocky.yaml"}}}
	ui := NewLocal(OriginUI, filepath.Join(t.TempDir(), "ui.json"))
	s := newTestStore(t, labels, file, ui)

	var ro *ReadOnlyError
	for _, name := range []string{"web", "db"} {
		if err := s.Create(ctx, OriginUI, Object{Name: name}); !errors.As(err, &ro) {
			t.Errorf("create %s: err = %v, want ReadOnlyError", name, err)
		}
		if err := s.Update(ctx, OriginUI, Object{Name: name}); !errors.As(err, &ro) {
			t.Errorf("update %s: err = %v, want ReadOnlyError", name, err)
		}
		if err := s.Delete(ctx, OriginUI, name); !errors.As(err, &ro) {
			t.Errorf("delete %s: err = %v, want ReadOnlyError", name, err)
		}
	}
	if !errors.As(s.Delete(ctx, OriginUI, "db"), &ro) || ro.Owner != OriginFile || ro.Ref != "/etc/blocky.yaml" {
		t.Errorf("ReadOnlyError = %+v, want owner file at /etc/blocky.yaml", ro)
	}
	if err := s.Create(ctx, OriginFile, Object{Name: "x"}); !errors.Is(err, ErrNoWriter) {
		t.Errorf("create via file origin: err = %v, want ErrNoWriter", err)
	}
	if err := s.Create(ctx, OriginAPI, Object{Name: "x"}); !errors.Is(err, ErrNoWriter) {
		t.Errorf("create via missing api source: err = %v, want ErrNoWriter", err)
	}

	changes := s.Subscribe()
	if err := s.Create(ctx, OriginUI, Object{Name: "cache", Ports: []int{6379}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changes:
	default:
		t.Error("Create did not notify subscribers")
	}
	if err := s.Create(ctx, OriginUI, Object{Name: "cache"}); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate create: err = %v, want ErrExists", err)
	}
	if err := s.Update(ctx, OriginUI, Object{Name: "cache", Domains: []string{"redis.io"}}); err != nil {
		t.Fatal(err)
	}
	if o, _ := s.Resolve("cache"); len(o.Domains) != 1 || len(o.Ports) != 0 || o.Origin != OriginUI {
		t.Errorf("after update: %+v", o)
	}
	if err := s.Delete(ctx, OriginUI, "cache"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Resolve("cache"); ok {
		t.Error("cache still resolves after delete")
	}
	if err := s.Update(ctx, OriginUI, Object{Name: "nope"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update missing: err = %v, want ErrNotFound", err)
	}
}

func TestStoreUIObjectShadowedLaterStaysEditable(t *testing.T) {
	ctx := context.Background()
	labels := NewDockerLabels()
	ui := NewLocal(OriginUI, filepath.Join(t.TempDir(), "ui.json"))
	s := newTestStore(t, labels, ui)
	if err := s.Create(ctx, OriginUI, Object{Name: "web"}); err != nil {
		t.Fatal(err)
	}
	labels.Upsert(labelled("c1", "web", nil))
	if o, _ := s.Resolve("web"); o.Origin != OriginDocker {
		t.Fatalf("labels should win, got %s", o.Origin)
	}
	if err := s.Delete(ctx, OriginUI, "web"); err != nil {
		t.Errorf("deleting own shadowed object: %v", err)
	}
}

func TestStoreValidation(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t, NewLocal(OriginUI, filepath.Join(t.TempDir(), "ui.json")))
	for _, o := range []Object{
		{Name: ""},
		{Name: "bad name"},
		{Name: "web", Ports: []int{70000}},
		{Name: "web", Domains: []string{"*.*.example.com"}},
		{Name: "web", Domains: []string{"this-name-is-longer-than-31-bytes.example.com"}},
		{Name: "web", DeniedDomains: []string{"*.*.example.com"}},
		{Name: "web", DeniedPorts: []int{70000}},
	} {
		if err := s.Create(ctx, OriginUI, o); !errors.Is(err, ErrInvalid) {
			t.Errorf("Create(%+v): err = %v, want ErrInvalid", o, err)
		}
	}
	if len(s.Entries()) != 0 {
		t.Error("invalid objects were stored")
	}
}

func TestStoreKeepsInvalidSourceObjectsWithError(t *testing.T) {
	labels := NewDockerLabels()
	labels.Set([]docker.Container{labelled("c1", "web", map[string]string{"blocky.allowed-https-domains": "bad host!"})})
	s := newTestStore(t, labels)
	o, ok := s.Resolve("web")
	if !ok || o.Error == "" {
		t.Fatalf("Resolve(web) = %+v, %v; want object with Error", o, ok)
	}
	if _, err := o.Policy(16); err == nil {
		t.Error("Policy() of invalid object succeeded")
	}
}

func TestNewStoreRejectsDuplicateOrigins(t *testing.T) {
	_, err := NewStore(zerolog.Nop(), 16, &staticSource{origin: OriginFile}, &staticSource{origin: OriginFile})
	if err == nil {
		t.Error("expected error for duplicate origin")
	}
	_, err = NewStore(zerolog.Nop(), 16, &staticSource{origin: "ldap"})
	if err == nil {
		t.Error("expected error for unknown origin")
	}
}

func TestObjectPolicy(t *testing.T) {
	p, err := Object{Name: "web", Domains: []string{"WWW.Google.com"}, Ports: []int{443, 53, 443}}.Policy(16)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Exact) != 1 || p.Exact[0] != "www.google.com" || len(p.Ports) != 2 || p.Observe {
		t.Errorf("Policy() = %+v", p)
	}
	p, err = Object{Name: "web", Domains: []string{"*.github.com"}, DeniedDomains: []string{"gist.github.com", "*.evil.com"},
		DeniedPorts: []int{25}, DeniedCIDRs: []string{"10.0.0.5"}}.Policy(16)
	if err != nil || !slices.Equal(p.Suffix, []string{"github.com"}) || !slices.Equal(p.DenyExact, []string{"gist.github.com"}) ||
		!slices.Equal(p.DenySuffix, []string{"evil.com"}) || !slices.Equal(p.DenyPorts, []uint16{25}) ||
		!slices.Equal(p.DenyCIDRs, []string{"10.0.0.5/32"}) || p.Observe {
		t.Errorf("wildcard and deny Policy() = %+v, %v", p, err)
	}
	p, err = Object{Name: "web", DeniedDomains: []string{"evil.com"}}.Policy(16)
	if err != nil || !p.Observe || !slices.Equal(p.DenyExact, []string{"evil.com"}) {
		t.Errorf("deny-only object should observe and keep its denies, got %+v, %v", p, err)
	}
	if _, err := (Object{Name: "web", DeniedPorts: []int{0}}).Policy(16); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Errorf("bad denied port: %v", err)
	}
	p, err = Object{Name: "web"}.Policy(16)
	if err != nil || !p.Observe {
		t.Errorf("empty object should be observe-only, got %+v, %v", p, err)
	}
}

func TestStoreRejectsInvalidNonDockerSourceWholesale(t *testing.T) {
	file := &staticSource{origin: OriginFile, objs: []Object{{Name: "web", Ports: []int{443}}}}
	s := newTestStore(t, file)
	for _, objs := range [][]Object{
		{{Name: "web", Ports: []int{443}}, {Name: "db", Ports: []int{0}}},
		{{Name: "web", Domains: []string{"*.*.example.com"}}},
		{{Name: "web", DeniedCIDRs: []string{"0.0.0.0/0"}}},
		{{Name: "web"}, {Name: "web"}},
		{{Name: ""}},
	} {
		file.objs = objs
		s.refresh(context.Background(), file)
		if o, ok := s.Resolve("web"); !ok || len(o.Ports) != 1 || o.Ports[0] != 443 {
			t.Errorf("after bad reload %+v: web = %+v, %v; want previous object kept", objs, o, ok)
		}
		if _, ok := s.Resolve("db"); ok {
			t.Errorf("after bad reload %+v: db partially applied", objs)
		}
	}

	bad := &staticSource{origin: OriginFile, objs: []Object{{Name: "web", Ports: []int{99999}}}}
	st, _ := NewStore(zerolog.Nop(), 16, bad)
	if err := st.Start(context.Background()); err == nil {
		t.Error("Start with an invalid file should fail")
	}
}

func TestStoreDockerLabelBadNameIsInvalid(t *testing.T) {
	labels := NewDockerLabels()
	labels.Set([]docker.Container{labelled("c1", "web", map[string]string{"blocky.denied-https-domains": "*.*.example.com"})})
	file := &staticSource{origin: OriginFile, objs: []Object{{Name: "web", Ports: []int{443}}}}
	s := newTestStore(t, labels)
	if o, ok := s.Resolve("web"); !ok || o.Error == "" {
		t.Errorf("label wildcard = %+v, %v; want kept with Error set", o, ok)
	}
	s = newTestStore(t, labels, file)
	if o, _ := s.Resolve("web"); o.Origin != OriginFile {
		t.Errorf("label wildcard should fall back to the file policy, got %+v", o)
	}
}

func TestStoreInvalidLabelFallsBackToValidLowerSource(t *testing.T) {
	labels := NewDockerLabels()
	labels.Set([]docker.Container{
		labelled("c1", "web", map[string]string{"blocky.allowed-ports": "44x3"}),
		labelled("c2", "lonely", map[string]string{"blocky.allowed-ports": "44x3"}),
	})
	file := &staticSource{origin: OriginFile, objs: []Object{{Name: "web", Ports: []int{443}}}}
	s := newTestStore(t, labels, file)

	o, ok := s.Resolve("web")
	if !ok || o.Origin != OriginFile || o.Error != "" {
		t.Fatalf("Resolve(web) = %+v, %v; want the valid file policy", o, ok)
	}
	if p, err := o.Policy(16); err != nil || len(p.Ports) != 1 {
		t.Errorf("effective policy = %+v, %v", p, err)
	}
	for _, e := range s.Entries() {
		if e.Name != "web" {
			continue
		}
		switch e.Origin {
		case OriginDocker:
			if e.Active() || e.ShadowedBy != OriginFile || e.Error == "" {
				t.Errorf("invalid label entry = %+v; want inactive, overridden by file", e)
			}
		case OriginFile:
			if !e.Active() {
				t.Errorf("file entry = %+v; want active", e)
			}
		}
	}
	if o, ok := s.Resolve("lonely"); !ok || o.Origin != OriginDocker || o.Error == "" {
		t.Errorf("Resolve(lonely) = %+v, %v; want the invalid label when nothing else exists", o, ok)
	}
}

func TestStoreAPIAndDashboardShareObjects(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	file := &staticSource{origin: OriginFile, objs: []Object{{Name: "db", Ports: []int{5432}}}}
	api := NewLocal(OriginAPI, filepath.Join(dir, "api.json"))
	ui := NewLocal(OriginUI, filepath.Join(dir, "ui.json"))
	s := newTestStore(t, file, api, ui)

	if created, err := s.Upsert(ctx, OriginAPI, Object{Name: "web", Ports: []int{443}}); err != nil || !created {
		t.Fatalf("api upsert web = %v, %v; want created", created, err)
	}
	if created, err := s.Upsert(ctx, OriginAPI, Object{Name: "web", Ports: []int{443}}); err != nil || created {
		t.Fatalf("repeated api upsert web = %v, %v; want updated", created, err)
	}
	if err := s.Update(ctx, OriginUI, Object{Name: "web", Ports: []int{80}}); err != nil {
		t.Fatalf("dashboard edit of api object: %v", err)
	}
	if o, _ := s.Resolve("web"); o.Origin != OriginAPI || o.Ports[0] != 80 {
		t.Errorf("after dashboard edit web = %+v, want api object with port 80", o)
	}

	if err := s.Create(ctx, OriginUI, Object{Name: "cache"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, OriginAPI, Object{Name: "cache", Ports: []int{6379}}); err != nil {
		t.Fatalf("api adopting dashboard object: %v", err)
	}
	if o, _ := s.Resolve("cache"); o.Origin != OriginAPI {
		t.Errorf("adopted cache origin = %s, want api", o.Origin)
	}
	if n := len(s.Entries()); n != 3 {
		t.Errorf("Entries() = %d, want 3 (adopted object must leave the dashboard source)", n)
	}
	if err := s.Create(ctx, OriginAPI, Object{Name: "cache"}); !errors.Is(err, ErrExists) {
		t.Errorf("api create of existing name: err = %v, want ErrExists", err)
	}

	var ro *ReadOnlyError
	if _, err := s.Upsert(ctx, OriginAPI, Object{Name: "db"}); !errors.As(err, &ro) || ro.Owner != OriginFile {
		t.Errorf("api upsert of file object: err = %v, want ReadOnlyError owned by file", err)
	}
	if err := s.Delete(ctx, OriginAPI, "db"); !errors.As(err, &ro) {
		t.Errorf("api delete of file object: err = %v, want ReadOnlyError", err)
	}
	if err := s.Delete(ctx, OriginAPI, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("api delete of missing object: err = %v, want ErrNotFound", err)
	}
	if err := s.Delete(ctx, OriginUI, "web"); err != nil {
		t.Errorf("dashboard delete of api object: %v", err)
	}
}

func TestStoreLockAPI(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	api := NewLocal(OriginAPI, filepath.Join(dir, "api.json"))
	ui := NewLocal(OriginUI, filepath.Join(dir, "ui.json"))
	s, err := NewStore(zerolog.Nop(), 16, api, ui)
	if err != nil {
		t.Fatal(err)
	}
	s.LockAPI(true)
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, OriginAPI, Object{Name: "web"}); err != nil {
		t.Fatal(err)
	}
	if s.CanEdit(OriginUI, OriginAPI) {
		t.Error("CanEdit(ui, api) with lock on")
	}
	var ro *ReadOnlyError
	if err := s.Update(ctx, OriginUI, Object{Name: "web", Ports: []int{80}}); !errors.As(err, &ro) || !ro.Locked {
		t.Errorf("dashboard edit of locked object: err = %v, want locked ReadOnlyError", err)
	}
	if err := s.Delete(ctx, OriginUI, "web"); !errors.As(err, &ro) {
		t.Errorf("dashboard delete of locked object: err = %v, want ReadOnlyError", err)
	}
	if err := s.Create(ctx, OriginUI, Object{Name: "web"}); !errors.As(err, &ro) {
		t.Errorf("dashboard create over locked object: err = %v, want ReadOnlyError", err)
	}
	if e := s.Entries(); len(e) != 1 || !e[0].Locked {
		t.Errorf("Entries() = %+v, want one locked entry", e)
	}
	if err := s.Update(ctx, OriginAPI, Object{Name: "web", Ports: []int{443}}); err != nil {
		t.Errorf("api update of its own locked object: %v", err)
	}
}
