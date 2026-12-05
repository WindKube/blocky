//go:build e2e

// Package e2e_test runs blocky in a privileged container against real
// containers and checks what the kernel lets through, Cilium
// connectivity-test style: every case asserts the request outcome and the
// flow event (verdict and reason) blocky reports for it.
//
//	go test -tags e2e -count=1 ./e2e/...
//
// It needs Linux, Docker (rootful: BPF and host networking) and builds the
// image from the Dockerfile unless $BLOCKY_E2E_IMAGE names one.
package e2e_test

import (
	"net/url"
	"testing"
	"time"

	"blocky/e2e/helpers"
	"blocky/internal/types"
	"github.com/gorilla/websocket"
)

const (
	allowed = helpers.AllowedHost
	blocked = helpers.BlockedHost
)

func labels(kv ...string) map[string]string {
	m := map[string]string{"blocky.enabled": "true"}
	for i := 0; i+1 < len(kv); i += 2 {
		m["blocky.allowed-"+kv[i]] = kv[i+1]
	}
	return m
}

func expect(t *testing.T, what string, got, want bool) {
	t.Helper()
	if got != want {
		t.Errorf("%s: reachable=%v, want %v", what, got, want)
	}
}

func active(origin string) func(types.Container, bool) bool {
	return func(c types.Container, found bool) bool {
		return found && c.Status == "active" && c.Origin == origin
	}
}

func unmanaged(c types.Container, found bool) bool { return !found || !c.HasPolicy }

func flow(name string, v types.Verdict, r types.Reason, match func(types.FlowEvent) bool) func(types.FlowEvent) bool {
	return func(ev types.FlowEvent) bool {
		return ev.ContainerName == name && ev.Verdict == v && ev.Reason == r && match(ev)
	}
}

func named(n string) func(types.FlowEvent) bool {
	return func(ev types.FlowEvent) bool { return ev.Name == n }
}

func port(p uint16) func(types.FlowEvent) bool {
	return func(ev types.FlowEvent) bool { return ev.DstPort == p }
}

func TestLabelPolicies(t *testing.T) {
	p := helpers.StartPeers(t)
	// Started before the daemon: picked up by the initial sync.
	sni := helpers.StartClient(t, p, "blocky-e2e-sni", labels("https-domains", allowed))
	plain := helpers.StartClient(t, p, "blocky-e2e-unlabelled", nil)

	d := helpers.StartDaemon(t, helpers.Options{})
	tap := subscribeTap(t, d)

	// Started after: picked up from Docker events.
	ports := helpers.StartClient(t, p, "blocky-e2e-ports", labels("ports", "53,443"))
	noDNS := helpers.StartClient(t, p, "blocky-e2e-no-dns", labels("ports", "443"))
	both := helpers.StartClient(t, p, "blocky-e2e-both", labels("ports", "53,443", "https-domains", allowed))
	observe := helpers.StartClient(t, p, "blocky-e2e-observe", labels())
	invalid := helpers.StartClient(t, p, "blocky-e2e-invalid", labels("ports", "http"))

	for _, c := range []*helpers.Client{sni, ports, noDNS, both, observe} {
		d.WaitContainer(t, c.Name, active("docker"))
	}
	d.WaitContainer(t, invalid.Name, func(c types.Container, found bool) bool {
		return found && c.Status == "quarantined:invalid-label"
	})
	d.WaitContainer(t, plain.Name, unmanaged)

	t.Run("sni allow-list", func(t *testing.T) {
		expect(t, "allowed name", sni.HTTPS(t, allowed, true), true)
		expect(t, "other name", sni.HTTPS(t, blocked, true), false)
		expect(t, "plain http", sni.HTTP(t), false)
		d.WaitFlow(t, "sni-allowed", flow(sni.Name, types.VerdictAllow, types.ReasonSNIAllowed, named(allowed)))
		d.WaitFlow(t, "sni-blocked", flow(sni.Name, types.VerdictDrop, types.ReasonSNIBlocked, named(blocked)))
		d.WaitFlow(t, "non-tls", flow(sni.Name, types.VerdictDrop, types.ReasonNonTLSRestricted, port(8080)))
	})

	t.Run("port allow-list", func(t *testing.T) {
		expect(t, "443 without sni filter", ports.HTTPS(t, blocked, false), true)
		expect(t, "unlisted port", ports.HTTP(t), false)
		d.WaitFlow(t, "port-blocked 8080", flow(ports.Name, types.VerdictDrop, types.ReasonPortBlocked, port(8080)))
		// No SNI parsing in port-only mode: the name comes from the DNS answer.
		d.WaitFlow(t, "tcp/443 named from dns", flow(ports.Name, types.VerdictAllow, types.ReasonPortAllowed,
			func(ev types.FlowEvent) bool { return ev.DstPort == 443 && ev.Name == blocked }))
	})

	t.Run("dns needs port 53", func(t *testing.T) {
		expect(t, "by name", noDNS.HTTPS(t, allowed, false), false)
		expect(t, "pinned ip", noDNS.HTTPS(t, allowed, true), true)
		d.WaitFlow(t, "udp/53 blocked", flow(noDNS.Name, types.VerdictDrop, types.ReasonPortBlocked, port(53)))
	})

	t.Run("ports and sni compose", func(t *testing.T) {
		expect(t, "allowed name", both.HTTPS(t, allowed, false), true)
		expect(t, "other name", both.HTTPS(t, blocked, false), false)
		expect(t, "unlisted port", both.HTTP(t), false)
		d.WaitFlow(t, "dns query name", func(ev types.FlowEvent) bool {
			return ev.ContainerName == both.Name && ev.Verdict == types.VerdictAllow && ev.DstPort == 53 && ev.Name == allowed
		})
	})

	t.Run("observe only", func(t *testing.T) {
		expect(t, "https", observe.HTTPS(t, blocked, false), true)
		expect(t, "http", observe.HTTP(t), true)
		d.WaitFlow(t, "observed flow", func(ev types.FlowEvent) bool {
			return ev.ContainerName == observe.Name && ev.Verdict == types.VerdictAllow && ev.DstPort == 8080
		})
	})

	t.Run("invalid label quarantines", func(t *testing.T) {
		expect(t, "https", invalid.HTTPS(t, allowed, true), false)
		expect(t, "http", invalid.HTTP(t), false)
		d.WaitFlow(t, "quarantined", flow(invalid.Name, types.VerdictDrop, types.ReasonQuarantined,
			func(types.FlowEvent) bool { return true }))
	})

	t.Run("unlabelled container is not touched", func(t *testing.T) {
		expect(t, "https", plain.HTTPS(t, blocked, false), true)
		expect(t, "http", plain.HTTP(t), true)
	})

	t.Run("tap stream", func(t *testing.T) {
		deadline := time.After(10 * time.Second)
		for {
			select {
			case ev := <-tap:
				if ev.ContainerName == sni.Name && ev.Reason == types.ReasonSNIBlocked && ev.Name == blocked {
					return
				}
			case <-deadline:
				t.Fatal("no sni-blocked event on /api/v1/tap")
			}
		}
	})
}

// subscribeTap streams /api/v1/tap for the rest of the test.
func subscribeTap(t *testing.T, d *helpers.Daemon) <-chan types.FlowEvent {
	t.Helper()
	u, _ := url.Parse(d.URL)
	u.Scheme, u.Path = "ws", "/api/v1/tap"
	conn, _, err := websocket.DefaultDialer.Dial(u.String(), nil)
	if err != nil {
		t.Fatalf("dial tap: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ch := make(chan types.FlowEvent, 1024)
	go func() {
		for {
			var ev types.FlowEvent
			if err := conn.ReadJSON(&ev); err != nil {
				return
			}
			select {
			case ch <- ev:
			default:
			}
		}
	}()
	return ch
}
