package configsrc

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"blocky/internal/docker"
)

func TestFromLabels(t *testing.T) {
	if _, ok := FromLabels(docker.Container{ID: "c", Name: "web", Labels: map[string]string{"blocky.allowed-ports": "443"}}); ok {
		t.Error("container without blocky.enabled produced an object")
	}
	o, ok := FromLabels(labelled("0123456789abcdef", "web", map[string]string{
		"blocky.allowed-https-domains": " a.com, ,b.com ",
		"blocky.allowed-ports":         "53,443",
	}))
	if !ok || o.Name != "web" || o.Origin != OriginDocker || o.Ref != "0123456789ab" {
		t.Fatalf("FromLabels = %+v, %v", o, ok)
	}
	if len(o.Domains) != 2 || o.Domains[1] != "b.com" || len(o.Ports) != 2 || o.Error != "" {
		t.Errorf("FromLabels = %+v", o)
	}
	o, _ = FromLabels(labelled("c", "web", map[string]string{"blocky.allowed-ports": "http"}))
	if o.Error == "" {
		t.Error("invalid ports label should set Error")
	}
	o, _ = FromLabels(labelled("c", "web", map[string]string{
		"blocky.allowed-https-domains": "a.com,*.b.com",
		"blocky.denied-https-domains":  "gist.b.com, *.evil.com",
		"blocky.denied-ports":          "25",
		"blocky.denied-cidrs":          "10.0.0.5",
	}))
	if o.Error != "" || !slices.Equal(o.Domains, []string{"a.com", "*.b.com"}) || !slices.Equal(o.DeniedDomains, []string{"gist.b.com", "*.evil.com"}) ||
		!slices.Equal(o.DeniedPorts, []int{25}) || !slices.Equal(o.DeniedCIDRs, []string{"10.0.0.5/32"}) {
		t.Errorf("wildcard and deny labels: %+v", o)
	}
	o, _ = FromLabels(labelled("c", "web", map[string]string{"blocky.denied-ports": "smtp"}))
	if !strings.Contains(o.Error, "blocky.denied-ports") {
		t.Errorf("bad denied-ports label: Error = %q", o.Error)
	}
	o, _ = FromLabels(labelled("c", "web", map[string]string{"blocky.allowed-cidrs": "10.0.0.0/8, 1.2.3.4"}))
	if o.Error != "" || !slices.Equal(o.CIDRs, []string{"10.0.0.0/8", "1.2.3.4/32"}) {
		t.Errorf("cidrs label: %+v", o)
	}
	o, _ = FromLabels(labelled("c", "web", map[string]string{"blocky.allowed-cidrs": "0.0.0.0/0"}))
	if !strings.Contains(o.Error, "blocky.allowed-cidrs") {
		t.Errorf("/0 label: Error = %q", o.Error)
	}
}

func TestDockerLabelsNotifiesOnlyOnChange(t *testing.T) {
	d := NewDockerLabels()
	calls := 0
	_ = d.Watch(context.Background(), func() { calls++ })
	d.Upsert(docker.Container{ID: "plain", Name: "plain"})
	if calls != 0 {
		t.Errorf("unlabelled container triggered %d notifications", calls)
	}
	d.Upsert(labelled("c1", "web", nil))
	d.Upsert(labelled("c1", "web", nil))
	if calls != 1 {
		t.Errorf("calls = %d, want 1", calls)
	}
	d.Remove("c1")
	if objs, _ := d.Load(context.Background()); len(objs) != 0 || calls != 2 {
		t.Errorf("after remove: %d objects, %d calls", len(objs), calls)
	}
}

func TestFileLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocky.yaml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := NewFile(path, time.Hour)
	ctx := context.Background()

	if _, err := f.Load(ctx); err == nil {
		t.Error("missing file should be an error")
	}
	for _, empty := range []string{"", "\n  \n", "# no policies yet\n", "---\n# comment\n"} {
		write(empty)
		if objs, err := NewFile(path, time.Hour).Load(ctx); err != nil || len(objs) != 0 {
			t.Errorf("empty file at startup %q: %v, %v", empty, objs, err)
		}
	}
	write(`containers:
  - container: web
    allowed-https-domains: [www.google.com, "*.github.com"]
    allowed-ports: [53, 443]
  - container: observer
`)
	objs, err := f.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 2 || objs[0].Name != "web" || len(objs[0].Domains) != 2 || objs[0].Ports[1] != 443 ||
		objs[0].Origin != OriginFile || objs[0].Ref != path {
		t.Errorf("Load = %+v", objs)
	}
	write("containers:\n  - container: web\n    allowed-domains: [x.com]\n")
	if _, err := f.Load(ctx); err == nil {
		t.Error("unknown field should be rejected")
	}
}

func TestFileWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocky.yaml")
	if err := os.WriteFile(path, []byte("containers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := NewFile(path, 5*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changed := make(chan struct{}, 10)
	if err := f.Watch(ctx, func() { changed <- struct{}{} }); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Load(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
		t.Fatal("notified without a change")
	case <-time.After(30 * time.Millisecond):
	}
	if err := os.WriteFile(path, []byte("containers:\n  - container: web\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	case <-time.After(2 * time.Second):
		t.Fatal("file change not detected")
	}
}

func TestStoreReloadsFileAndKeepsLastGood(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocky.yaml")
	if err := os.WriteFile(path, []byte("containers:\n  - container: web\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestStore(t, NewFile(path, 5*time.Millisecond))
	changes := s.Subscribe()
	if err := os.WriteFile(path, []byte("containers:\n  - container: db\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changes:
	case <-time.After(2 * time.Second):
		t.Fatal("store not notified of file change")
	}
	if _, ok := s.Resolve("db"); !ok {
		t.Error("db not loaded after file change")
	}
	if err := os.WriteFile(path, []byte("containers: [[[\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, ok := s.Resolve("db"); !ok {
		t.Error("broken file should keep previous objects")
	}
}

func TestLocalPersistence(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nested", "ui.json")
	l := NewLocal(OriginUI, path)
	if objs, err := l.Load(ctx); err != nil || len(objs) != 0 {
		t.Fatalf("missing file: %v, %v", objs, err)
	}
	if err := l.Put(ctx, Object{Name: "web", Ports: []int{443}}); err != nil {
		t.Fatal(err)
	}
	if err := l.Put(ctx, Object{Name: "db"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Put(ctx, Object{Name: "web", Ports: []int{80}}); err != nil {
		t.Fatal(err)
	}
	objs, err := NewLocal(OriginUI, path).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 2 || objs[1].Name != "web" || objs[1].Ports[0] != 80 || objs[1].Origin != OriginUI {
		t.Errorf("reloaded = %+v", objs)
	}
	if err := l.Delete(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	if objs, _ := l.Load(ctx); len(objs) != 1 || objs[0].Name != "db" {
		t.Errorf("after delete = %+v", objs)
	}
}

func TestStoreStartsWithCommentOnlyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocky.yaml")
	if err := os.WriteFile(path, []byte("# policies go here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestStore(t, NewFile(path, time.Hour))
	if len(s.Entries()) != 0 {
		t.Errorf("entries = %+v, want none", s.Entries())
	}
}

// Once a file was loaded, a document without a containers list (what a
// reader sees mid-write) is rejected so the previous policies stay.
func TestFileRejectsMissingContainersAfterLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocky.yaml")
	f := NewFile(path, time.Hour)
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("# no policies yet\n")
	if objs, err := f.Load(t.Context()); err != nil || len(objs) != 0 {
		t.Fatalf("startup comment-only file: %v, %v", objs, err)
	}
	for _, doc := range []string{"", "containers:\n", "settings:\n  lock-api-objects: true\n"} {
		write(doc)
		if _, err := f.Load(t.Context()); err == nil {
			t.Errorf("%q accepted after a load", doc)
		}
	}
	for _, doc := range []string{"containers: []\n", "exclusions: []\n"} {
		write(doc)
		if objs, err := f.Load(t.Context()); err != nil || len(objs) != 0 {
			t.Errorf("%q: %v, %v", doc, objs, err)
		}
	}
}
