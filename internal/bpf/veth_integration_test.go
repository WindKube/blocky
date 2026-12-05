//go:build linux && integration

package bpf_test

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"blocky/internal/bpf"
	"blocky/internal/types"
	"github.com/cilium/ebpf"
	"github.com/rs/zerolog"
)

const (
	hostIP  = "10.200.0.1"
	otherIP = "10.200.0.3" // second host address, not a resolver
	nsIP    = "10.200.0.2"
	hostIP6 = "fd00:200::1"
	nsIP6   = "fd00:200::2"
)

func run(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// vethNetns creates a netns with a veth pair to the host and returns the
// host-side interface. Cleanup removes both.
func vethNetns(t *testing.T) (ns string, host *net.Interface) {
	t.Helper()
	ns = fmt.Sprintf("blky%d", os.Getpid())
	hostIf, nsIf := "bh"+ns[4:], "bc"+ns[4:]
	run(t, "ip", "netns", "add", ns)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	run(t, "ip", "link", "add", hostIf, "type", "veth", "peer", "name", nsIf, "netns", ns)
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", hostIf).Run() })
	run(t, "ip", "addr", "add", hostIP+"/24", "dev", hostIf)
	run(t, "ip", "addr", "add", otherIP+"/24", "dev", hostIf)
	run(t, "ip", "addr", "add", hostIP6+"/64", "dev", hostIf, "nodad")
	run(t, "ip", "link", "set", hostIf, "up")
	run(t, "ip", "netns", "exec", ns, "ip", "addr", "add", nsIP+"/24", "dev", nsIf)
	run(t, "ip", "netns", "exec", ns, "ip", "addr", "add", nsIP6+"/64", "dev", nsIf, "nodad")
	run(t, "ip", "netns", "exec", ns, "ip", "link", "set", nsIf, "up")
	run(t, "ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
	h, err := net.InterfaceByName(hostIf)
	if err != nil {
		t.Fatal(err)
	}
	return ns, h
}

// connects reports whether a TCP connect from inside ns to ip:port
// completes. Every address used has a listener, so a failure means a drop.
func connects(ns, ip string, port int) bool {
	script := fmt.Sprintf("exec 3<>/dev/tcp/%s/%d", ip, port)
	return exec.Command("ip", "netns", "exec", ns, "timeout", "2", "bash", "-c", script).Run() == nil
}

func listen(t *testing.T, ip string, port int) {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(ip, fmt.Sprint(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
}

// TestPolicySwapOnVeth loads the program through the verifier, attaches it to
// a real veth and checks allow/drop before and after an atomic policy swap.
func TestPolicySwapOnVeth(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_BPF + CAP_NET_ADMIN); run via task test:integration")
	}
	m, err := bpf.New(zerolog.Nop())
	if err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			t.Fatalf("verifier:\n%+v", verr)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	ns, host := vethNetns(t)
	for _, ip := range []string{hostIP, hostIP6} {
		listen(t, ip, 8080)
		listen(t, ip, 9090)
	}
	listen(t, hostIP, 53)
	listen(t, otherIP, 53)

	check := func(step string, want map[int]bool) {
		t.Helper()
		for port, ok := range want {
			if got := connects(ns, hostIP, port); got != ok {
				t.Errorf("%s: connect to :%d = %v, want %v", step, port, got, ok)
			}
		}
	}
	// IPv4-only policies: IPv6 leaves only without a policy or when observing.
	check6 := func(step string, want bool) {
		t.Helper()
		if got := connects(ns, hostIP6, 8080); got != want {
			t.Errorf("%s: connect to [%s]:8080 = %v, want %v", step, hostIP6, got, want)
		}
	}

	check("no policy", map[int]bool{8080: true, 9090: true})
	check6("no policy", true)

	if err := m.Attach(host.Index, types.Policy{Ports: []uint16{8080}}); err != nil {
		t.Fatal(err)
	}
	check("gen 1 (8080)", map[int]bool{8080: true, 9090: false})
	waitEvent(t, m, "port-blocked :9090", func(ev types.FlowEvent) bool {
		return ev.DstPort == 9090 && ev.Reason == types.ReasonPortBlocked
	})
	check6("gen 1 (8080)", false)
	waitEvent(t, m, "ipv6-blocked :8080", func(ev types.FlowEvent) bool {
		return ev.DstPort == 8080 && ev.Reason == types.ReasonIPv6Blocked
	})

	if err := m.Attach(host.Index, types.Policy{Ports: []uint16{9090}}); err != nil {
		t.Fatal(err)
	}
	check("gen 2 (9090)", map[int]bool{8080: false, 9090: true})

	// No port list: DNS is exempt only towards the container's resolvers.
	if err := m.Attach(host.Index, types.Policy{Exact: []string{"example.com"}, Resolvers: []string{hostIP}}); err != nil {
		t.Fatal(err)
	}
	if !connects(ns, hostIP, 53) {
		t.Errorf("legacy: tcp/53 to the resolver dropped")
	}
	if connects(ns, otherIP, 53) {
		t.Errorf("legacy: tcp/53 to a non-resolver connected")
	}
	waitEvent(t, m, "dns-blocked", func(ev types.FlowEvent) bool {
		return ev.DstIP == otherIP && ev.DstPort == 53 && ev.Reason == types.ReasonDNSBlocked
	})

	if err := m.Attach(host.Index, types.Policy{Observe: true}); err != nil {
		t.Fatal(err)
	}
	check("observe", map[int]bool{8080: true, 9090: true})
	check6("observe", true)

	if err := m.Quarantine(host.Index); err != nil {
		t.Fatal(err)
	}
	check("quarantine", map[int]bool{8080: false, 9090: false})
	waitEvent(t, m, "quarantined connect", func(ev types.FlowEvent) bool {
		return ev.DstIP == hostIP && ev.Reason == types.ReasonQuarantined
	})
	// A truncated IPv4 header (dropped unjudged by the parser in other modes)
	// must still hit the quarantine drop.
	sendTruncatedIPv4(t, ns, host.HardwareAddr)
	waitEvent(t, m, "quarantined truncated frame", func(ev types.FlowEvent) bool {
		return ev.DstIP != hostIP && ev.Reason == types.ReasonQuarantined
	})
	check6("quarantine", false)
	waitEvent(t, m, "quarantined ipv6", func(ev types.FlowEvent) bool {
		return ev.DstPort == 8080 && ev.Protocol == "tcp" && ev.Reason == types.ReasonQuarantined
	})

	if err := m.Detach(host.Index); err != nil {
		t.Fatal(err)
	}
	check("detached", map[int]bool{8080: true, 9090: true})
	check6("detached", true)
}

func waitEvent(t *testing.T, m *bpf.Manager, what string, match func(types.FlowEvent) bool) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-m.Events():
			if match(ev) {
				return
			}
		case <-deadline:
			t.Errorf("no event: %s", what)
			return
		}
	}
}

// sendTruncatedIPv4 sends an Ethernet frame with an IPv4 ethertype and only 3
// bytes of IP header from inside ns to the host veth.
func sendTruncatedIPv4(t *testing.T, ns string, dst net.HardwareAddr) {
	t.Helper()
	script := fmt.Sprintf(`import socket
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("bc%s", 0))
s.send(bytes.fromhex("%s") + s.getsockname()[4] + b"\x08\x00\x45\x00\x00")`,
		ns[4:], strings.ReplaceAll(dst.String(), ":", ""))
	run(t, "ip", "netns", "exec", ns, "python3", "-c", script)
}
