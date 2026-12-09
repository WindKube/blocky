//go:build e2e

// Package helpers runs blocky and its test peers as containers for the e2e
// suite.
package helpers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"blocky/internal/types"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
)

// Options configures one daemon.
type Options struct {
	// Env is added to the daemon's environment.
	Env map[string]string
	// Config, when set, is written to a host file the daemon watches as its
	// YAML config file (Daemon.ConfigPath).
	Config string
	// DataVolume, when set, is the Docker volume mounted as BLOCKY_DATA_DIR,
	// so a second daemon can start from the first one's state.
	DataVolume string
}

// Daemon is a running blocky container. It shares the host's network and
// PID namespaces, like compose.yaml, so URL is reachable from the test.
type Daemon struct {
	// ID is the daemon's own container ID.
	ID         string
	URL        string
	ConfigPath string
	user, pass string
	http       *http.Client
	c          testcontainers.Container
}

var (
	imageOnce sync.Once
	image     string
	imageErr  error
)

// blockyImage returns $BLOCKY_E2E_IMAGE, or builds the repo's Dockerfile once.
func blockyImage(ctx context.Context) (string, error) {
	if img := os.Getenv("BLOCKY_E2E_IMAGE"); img != "" {
		return img, nil
	}
	imageOnce.Do(func() {
		p, err := testcontainers.NewDockerProvider()
		if err != nil {
			imageErr = err
			return
		}
		defer func() { _ = p.Close() }()
		image, imageErr = p.BuildImage(ctx, &testcontainers.ContainerRequest{FromDockerfile: testcontainers.FromDockerfile{
			Context: repoRoot(), Repo: "blocky", Tag: "e2e", KeepImage: true, BuildLogWriter: os.Stderr,
		}})
	})
	return image, imageErr
}

// StartDaemon starts blocky with the privileges BPF needs and waits for its
// health endpoint. The container is removed when the test ends.
func StartDaemon(t *testing.T, o Options) *Daemon {
	t.Helper()
	ctx := context.Background()
	img, err := blockyImage(ctx)
	if err != nil {
		t.Fatalf("blocky image: %v", err)
	}
	addr := FreeAddr(t)
	env := map[string]string{
		"BLOCKY_API_ADDR":   addr,
		"BLOCKY_LOG_FORMAT": "console",
		"BLOCKY_LOG_LEVEL":  "debug",
	}
	maps.Copy(env, o.Env)
	binds := []string{
		testcontainers.MustExtractDockerSocket(ctx) + ":/var/run/docker.sock",
		"/sys/kernel/btf:/sys/kernel/btf:ro",
		"/sys/fs/bpf:/sys/fs/bpf",
	}
	d := &Daemon{
		URL:  "http://" + addr,
		user: env["BLOCKY_ADMIN_USERNAME"], pass: env["BLOCKY_ADMIN_PASSWORD"],
		http: &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if o.Config != "" {
		dir := t.TempDir()
		d.ConfigPath = filepath.Join(dir, "blocky.yaml")
		d.WriteConfig(t, o.Config)
		binds = append(binds, dir+":/etc/blocky:ro")
		env["BLOCKY_CONFIG_FILE"] = "/etc/blocky/blocky.yaml"
	}
	if o.DataVolume != "" {
		binds = append(binds, o.DataVolume+":/var/lib/blocky")
		env["BLOCKY_DATA_DIR"] = "/var/lib/blocky"
	}

	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image: img,
			Env:   env,
			Cmd:   []string{"run"},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.NetworkMode = "host"
				hc.PidMode = "host"
				hc.Privileged = true
				hc.Binds = binds
			},
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start blocky: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			dumpLogs(t, "blocky", c)
		}
	})
	d.ID, d.c = c.GetContainerID(), c

	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := d.http.Get(d.URL + "/api/v1/health")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return d
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("blocky not healthy on %s: %v", addr, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Stop stops the daemon gracefully (SIGTERM), as docker stop does.
func (d *Daemon) Stop(t *testing.T) {
	t.Helper()
	timeout := 20 * time.Second
	if err := d.c.Stop(context.Background(), &timeout); err != nil {
		t.Fatalf("stop blocky: %v", err)
	}
}

// DataVolume returns the name of a new Docker volume for Options.DataVolume,
// removed when the test ends. Root-owned files in a bind-mounted temp dir
// could not be cleaned up.
func DataVolume(t *testing.T) string {
	t.Helper()
	name := fmt.Sprintf("blocky-e2e-data-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		ctx := context.Background()
		cli, err := testcontainers.NewDockerClientWithOpts(ctx)
		if err != nil {
			t.Logf("docker client: %v", err)
			return
		}
		defer func() { _ = cli.Close() }()
		if _, err := cli.VolumeRemove(ctx, name, client.VolumeRemoveOptions{Force: true}); err != nil {
			t.Logf("remove volume %s: %v", name, err)
		}
	})
	return name
}

// WriteConfig rewrites the YAML config file in place (same inode, so the
// bind mount sees it).
func (d *Daemon) WriteConfig(t *testing.T, yaml string) {
	t.Helper()
	if err := os.WriteFile(d.ConfigPath, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Do sends a request with the admin credentials, if any, and returns the
// status and body. Redirects are not followed.
func (d *Daemon) Do(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, d.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if d.user != "" {
		req.SetBasicAuth(d.user, d.pass)
	}
	return d.Send(t, req)
}

// Send sends req as is.
func (d *Daemon) Send(t *testing.T, req *http.Request) (int, []byte) {
	t.Helper()
	resp, err := d.http.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// Form posts a dashboard form and returns the redirect's query, e.g.
// ok=web+created or error=....
func (d *Daemon) Form(t *testing.T, path string, form url.Values) url.Values {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, d.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if d.user != "" {
		req.SetBasicAuth(d.user, d.pass)
	}
	resp, err := d.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || err != nil {
		t.Fatalf("POST %s: status %d, location %q", path, resp.StatusCode, resp.Header.Get("Location"))
	}
	return loc.Query()
}

// JSON GETs path and decodes the body into v.
func (d *Daemon) JSON(t *testing.T, path string, v any) {
	t.Helper()
	code, b := d.Do(t, http.MethodGet, path, "")
	if code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, code, b)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
}

// Container returns the daemon's record for a container name.
func (d *Daemon) Container(t *testing.T, name string) (types.Container, bool) {
	t.Helper()
	var out struct{ Containers []types.Container }
	d.JSON(t, "/api/v1/containers", &out)
	for _, c := range out.Containers {
		if c.Name == name {
			return c, true
		}
	}
	return types.Container{}, false
}

// WaitContainer waits until the record for name satisfies ok; ok gets
// found=false while the daemon doesn't know the container.
func (d *Daemon) WaitContainer(t *testing.T, name string, ok func(c types.Container, found bool) bool) types.Container {
	t.Helper()
	var c types.Container
	var found bool
	Eventually(t, 20*time.Second, func() bool {
		c, found = d.Container(t, name)
		return ok(c, found)
	}, func() string { return fmt.Sprintf("container %s: found=%v %+v", name, found, c) })
	return c
}

// WaitFlow waits for a flow event from /api/v1/flows that satisfies ok.
func (d *Daemon) WaitFlow(t *testing.T, desc string, ok func(types.FlowEvent) bool) types.FlowEvent {
	t.Helper()
	var hit types.FlowEvent
	Eventually(t, 15*time.Second, func() bool {
		var out struct{ Flows []types.FlowEvent }
		d.JSON(t, "/api/v1/flows", &out)
		for _, ev := range out.Flows {
			if ok(ev) {
				hit = ev
				return true
			}
		}
		return false
	}, func() string { return "no flow event: " + desc })
	return hit
}

// Eventually polls cond until it is true or the timeout expires.
func Eventually(t *testing.T, timeout time.Duration, cond func() bool, msg func() string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s: %s", timeout, msg())
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// FreeAddr returns a loopback address with a port nothing listens on.
func FreeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

func dumpLogs(t *testing.T, name string, c testcontainers.Container) {
	t.Helper()
	r, err := c.Logs(context.Background())
	if err != nil {
		return
	}
	defer func() { _ = r.Close() }()
	b, _ := io.ReadAll(r)
	t.Logf("%s logs:\n%s", name, b)
}

func repoRoot() string {
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			panic("go.mod not found")
		}
		dir = parent
	}
}
