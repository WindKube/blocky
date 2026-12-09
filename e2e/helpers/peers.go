//go:build e2e

package helpers

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Hostnames the target serves over TLS. Policies allow AllowedHost; the
// subdomains exercise wildcard and deny rules.
const (
	AllowedHost = "allowed.test"
	BlockedHost = "blocked.test"
	APIHost     = "api.allowed.test"
	GistHost    = "gist.allowed.test"
)

const caddyfile = `{
	local_certs
	skip_install_trust
	auto_https disable_redirects
	admin off
}
https://allowed.test, https://blocked.test, https://api.allowed.test, https://gist.allowed.test {
	tls internal
	respond "ok"
}
http://:8080, http://:80 {
	respond "ok"
}
`

// Peers are the servers client containers talk to: Caddy answering TLS for
// AllowedHost and BlockedHost on 443 and plain HTTP (any Host) on 80 and
// 8080, and CoreDNS
// resolving both names to it. No test traffic leaves the host.
type Peers struct {
	TargetIP, DNSIP string
}

// StartPeers starts the target and the DNS server.
func StartPeers(t *testing.T) Peers {
	t.Helper()
	target := start(t, testcontainers.ContainerRequest{
		Image:      "caddy:2.10-alpine",
		Files:      []testcontainers.ContainerFile{{Reader: strings.NewReader(caddyfile), ContainerFilePath: "/etc/caddy/Caddyfile", FileMode: 0o644}},
		WaitingFor: wait.ForLog("serving initial configuration"),
	})
	var p Peers
	p.TargetIP = ip(t, target)
	corefile := fmt.Sprintf(".:53 {\n\thosts {\n\t\t%s %s %s %s %s\n\t}\n}\n", p.TargetIP, AllowedHost, BlockedHost, APIHost, GistHost)
	dns := start(t, testcontainers.ContainerRequest{
		Image:      "coredns/coredns:1.12.4",
		Cmd:        []string{"-conf", "/Corefile"},
		Files:      []testcontainers.ContainerFile{{Reader: strings.NewReader(corefile), ContainerFilePath: "/Corefile", FileMode: 0o644}},
		WaitingFor: wait.ForLog("CoreDNS-"),
	})
	p.DNSIP = ip(t, dns)
	return p
}

// Client is a long-running curl container to run requests from.
type Client struct {
	Name  string
	peers Peers
	c     testcontainers.Container
}

// StartClient starts a client named name with the given Docker labels. It
// resolves names through the peers' DNS server.
func StartClient(t *testing.T, p Peers, name string, labels map[string]string) *Client {
	t.Helper()
	dns := netip.MustParseAddr(p.DNSIP)
	c := start(t, testcontainers.ContainerRequest{
		Image:      "curlimages/curl:8.17.0",
		Name:       name,
		Labels:     labels,
		Entrypoint: []string{"sleep", "3600"},
		HostConfigModifier: func(hc *container.HostConfig) {
			hc.DNS = []netip.Addr{dns}
		},
	})
	return &Client{Name: name, peers: p, c: c}
}

// Server is a container serving plain HTTP on its exposed port 8080.
type Server struct {
	Name string
	IP   string
}

// StartServer starts Caddy as name, with 8080/tcp exposed (blocky's
// Policy.Inbound) and serving "ok" there.
func StartServer(t *testing.T, name string) Server {
	t.Helper()
	c := start(t, testcontainers.ContainerRequest{
		Image:        "caddy:2.10-alpine",
		Name:         name,
		ExposedPorts: []string{"8080/tcp"},
		Files:        []testcontainers.ContainerFile{{Reader: strings.NewReader(caddyfile), ContainerFilePath: "/etc/caddy/Caddyfile", FileMode: 0o644}},
		WaitingFor:   wait.ForLog("serving initial configuration"),
	})
	return Server{Name: name, IP: ip(t, c)}
}

// StartNetworkClient starts a client with Docker network mode network
// (host or none) instead of the bridge: blocky can't attach to it.
func StartNetworkClient(t *testing.T, name, network string) *Client {
	t.Helper()
	c := start(t, testcontainers.ContainerRequest{
		Image:      "curlimages/curl:8.17.0",
		Name:       name,
		Entrypoint: []string{"sleep", "3600"},
		HostConfigModifier: func(hc *container.HostConfig) {
			hc.NetworkMode = container.NetworkMode(network)
		},
	})
	return &Client{Name: name, c: c}
}

// Paused reports whether Docker has the container paused.
func (c *Client) Paused(t *testing.T) bool {
	t.Helper()
	st, err := c.c.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st.Paused
}

// Lookup resolves AllowedHost through the DNS server at server and reports
// whether an answer came back.
func (c *Client) Lookup(t *testing.T, server string) bool {
	t.Helper()
	return c.run(t, "nslookup", "-timeout=2", "-retry=1", AllowedHost, server)
}

// HTTPS fetches https://host/ and reports whether it succeeded. With
// resolve, host is pinned to the target's IP and no DNS query is sent.
func (c *Client) HTTPS(t *testing.T, host string, resolve bool) bool {
	t.Helper()
	args := []string{"-k", "https://" + host + "/"}
	if resolve {
		args = append(args, "--resolve", host+":443:"+c.peers.TargetIP)
	}
	return c.curl(t, args...)
}

// HTTP fetches http://<target>:8080/ and reports whether it succeeded.
func (c *Client) HTTP(t *testing.T) bool {
	t.Helper()
	return c.curl(t, "http://"+c.peers.TargetIP+":8080/")
}

// HTTPHost fetches http://host/ (port 80) from the target, so the request
// carries Host: host, and reports whether it succeeded.
func (c *Client) HTTPHost(t *testing.T, host string) bool {
	t.Helper()
	return c.curl(t, "http://"+host+"/", "--resolve", host+":80:"+c.peers.TargetIP)
}

// Curl runs curl with args (quiet, 3 s timeout) and reports whether it
// succeeded.
func (c *Client) Curl(t *testing.T, args ...string) bool {
	t.Helper()
	return c.curl(t, args...)
}

// RawHTTP writes parts to the target's port 80 one second apart, so each
// goes out in its own TCP segment, and reports whether a 200 came back.
// Escapes like \r\n in parts are interpreted.
func (c *Client) RawHTTP(t *testing.T, parts ...string) bool {
	t.Helper()
	script := `(for p; do printf "%b" "$p"; sleep 1; done; sleep 2) | nc -w 4 ` + c.peers.TargetIP + ` 80`
	_, out := c.exec(t, append([]string{"sh", "-c", script, "sh"}, parts...)...)
	return strings.Contains(out, " 200 ")
}

// HTTPTo fetches http://addr/ and reports whether it succeeded.
func (c *Client) HTTPTo(t *testing.T, addr string) bool {
	t.Helper()
	return c.curl(t, "http://"+addr+"/")
}

// IP returns the container's bridge address.
func (c *Client) IP(t *testing.T) string {
	t.Helper()
	return ip(t, c.c)
}

func (c *Client) curl(t *testing.T, args ...string) bool {
	t.Helper()
	return c.run(t, append([]string{"curl", "-sS", "-m", "3", "-o", "/dev/null"}, args...)...)
}

func (c *Client) run(t *testing.T, cmd ...string) bool {
	t.Helper()
	ok, _ := c.exec(t, cmd...)
	return ok
}

func (c *Client) exec(t *testing.T, cmd ...string) (bool, string) {
	t.Helper()
	code, out, err := c.c.Exec(context.Background(), cmd, tcexec.Multiplexed())
	if err != nil {
		t.Fatalf("exec %v: %v", cmd, err)
	}
	b, _ := io.ReadAll(out)
	t.Logf("%s: %s → exit %d %s", c.Name, strings.Join(cmd, " "), code, strings.TrimSpace(string(b)))
	return code == 0, string(b)
}

func start(t *testing.T, req testcontainers.ContainerRequest) testcontainers.Container {
	t.Helper()
	c, err := testcontainers.GenericContainer(context.Background(), testcontainers.GenericContainerRequest{
		ContainerRequest: req, Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start %s: %v", req.Image, err)
	}
	return c
}

func ip(t *testing.T, c testcontainers.Container) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addr, err := c.ContainerIP(ctx)
	if err != nil || addr == "" {
		t.Fatalf("container ip: %q %v", addr, err)
	}
	return addr
}
