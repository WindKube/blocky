//go:build linux && integration

package bpf_test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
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
	m, err := bpf.New(zerolog.Nop(), bpf.Options{})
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
	listen(t, otherIP, 9090)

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

	// A CIDR rule passes any port to its range; the rest still meets the
	// port gate. Swapping the range must take effect at once.
	cidrCheck := func(step string, host9090, other9090 bool) {
		t.Helper()
		check(step, map[int]bool{8080: true, 9090: host9090})
		if got := connects(ns, otherIP, 9090); got != other9090 {
			t.Errorf("%s: connect to %s:9090 = %v, want %v", step, otherIP, got, other9090)
		}
	}
	if err := m.Attach(host.Index, types.Policy{Ports: []uint16{8080}, CIDRs: []string{otherIP + "/32"}}); err != nil {
		t.Fatal(err)
	}
	cidrCheck("cidr "+otherIP+"/32", false, true)
	waitEvent(t, m, "cidr-allowed", func(ev types.FlowEvent) bool {
		return ev.DstIP == otherIP && ev.DstPort == 9090 && ev.Reason == types.ReasonCIDRAllowed
	})
	if err := m.Attach(host.Index, types.Policy{Ports: []uint16{8080}, CIDRs: []string{"10.200.0.0/30"}}); err != nil {
		t.Fatal(err)
	}
	cidrCheck("cidr 10.200.0.0/30", true, true)
	if err := m.Attach(host.Index, types.Policy{Ports: []uint16{8080}, CIDRs: []string{hostIP + "/32"}}); err != nil {
		t.Fatal(err)
	}
	cidrCheck("cidr "+hostIP+"/32", true, false)
	// Without a port list or names, only DNS to the resolvers and the
	// ranges pass: not tcp/443, not other ports.
	if err := m.Attach(host.Index, types.Policy{CIDRs: []string{otherIP + "/32"}, Resolvers: []string{hostIP}}); err != nil {
		t.Fatal(err)
	}
	check("cidr only", map[int]bool{8080: false, 9090: false, 53: true})
	if !connects(ns, otherIP, 9090) {
		t.Errorf("cidr only: %s:9090 dropped", otherIP)
	}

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

// TestInboundFlowsGetReplies checks that a server inside the netns can answer
// clients under a policy: its replies go to the client's ephemeral port,
// which no policy allows, so they must pass via the ct entry the inbound
// packet created.
func TestInboundFlowsGetReplies(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_BPF + CAP_NET_ADMIN); run via task test:integration")
	}
	m, err := bpf.New(zerolog.Nop(), bpf.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ns, host := vethNetns(t)

	srv := exec.Command("ip", "netns", "exec", ns, "python3", "-c", `
import socket, threading
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind(("0.0.0.0", 7070)); t.listen()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", 7070))
def tcp():
    while True:
        c, _ = t.accept(); c.sendall(b"hi"); c.close()
threading.Thread(target=tcp, daemon=True).start()
while True:
    d, a = u.recvfrom(64); u.sendto(d, a)
`)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })

	server := net.JoinHostPort(nsIP, "7070")
	replies := func(step string) {
		t.Helper()
		var c net.Conn
		var err error
		for range 20 { // the server may still be starting
			if c, err = net.DialTimeout("tcp", server, 2*time.Second); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			t.Errorf("%s: tcp connect: %v", step, err)
		} else {
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			b := make([]byte, 2)
			if _, err := c.Read(b); err != nil || string(b) != "hi" {
				t.Errorf("%s: tcp read %q, %v", step, b, err)
			}
			_ = c.Close()
		}
		u, err := net.Dial("udp", server)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = u.Close() }()
		_ = u.SetDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 4)
		if _, err := u.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if n, err := u.Read(b); err != nil || string(b[:n]) != "ping" {
			t.Errorf("%s: udp echo %q, %v", step, b[:n], err)
		}
	}

	replies("no policy")
	exposed := []string{"7070/tcp", "7070/udp", "7071/tcp", "7073/udp"}
	if err := m.Attach(host.Index, types.Policy{Ports: []uint16{8080}, Inbound: exposed}); err != nil {
		t.Fatal(err)
	}
	replies("port policy")
	if err := m.Attach(host.Index, types.Policy{Exact: []string{"example.com"}, Resolvers: []string{hostIP}, Inbound: exposed}); err != nil {
		t.Fatal(err)
	}
	replies("legacy policy")
	// A remote must not be able to plant an ALLOW for a connection the
	// container then opens itself: a SYN is always judged.
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(otherIP), Port: 9090}, Timeout: time.Second}
	if c, err := d.Dial("tcp", net.JoinHostPort(nsIP, "7071")); err == nil {
		_ = c.Close()
	}
	listen(t, otherIP, 9090)
	script := fmt.Sprintf(`import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("%s", 7071)); s.settimeout(2); s.connect(("%s", 9090))`, nsIP, otherIP)
	if exec.Command("ip", "netns", "exec", ns, "python3", "-c", script).Run() == nil {
		t.Error("legacy policy: outbound connect on a tuple planted by an inbound SYN connected")
	}
	// Outbound is still judged: the container cannot open 9090.
	listen(t, hostIP, 9090)
	if connects(ns, hostIP, 9090) {
		t.Error("legacy policy: outbound :9090 connected")
	}

	// The source of an inbound packet is whatever the sender wrote: a
	// neighbour can claim to be otherIP:4444. Only an exposed port may get
	// the reply path, or a spoofed packet would open any destination.
	sink, err := net.ListenPacket("udp", net.JoinHostPort(otherIP, "4444"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	reachable := func(port int) bool {
		t.Helper()
		if _, err := sink.WriteTo([]byte("x"), &net.UDPAddr{IP: net.ParseIP(nsIP), Port: port}); err != nil {
			t.Fatal(err)
		}
		script := fmt.Sprintf(`import socket
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(("%s", %d)); u.sendto(b"leak%d", ("%s", 4444))`, nsIP, port, port, otherIP)
		run(t, "ip", "netns", "exec", ns, "python3", "-c", script)
		want := fmt.Sprintf("leak%d", port)
		_ = sink.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 16)
		for {
			n, _, err := sink.ReadFrom(b)
			if err != nil {
				return false
			}
			if string(b[:n]) == want {
				return true
			}
		}
	}
	if !reachable(7073) {
		t.Error("legacy policy: udp reply from exposed port 7073 dropped")
	}
	if reachable(7072) {
		t.Error("legacy policy: udp packet to unexposed port 7072 opened a path to its source")
	}
}

// TestPinnedStateSurvivesRestart stops and restarts the manager with a pin
// directory: the policy must stay enforced while no daemon runs, and the new
// manager must adopt the links and keep swapping policies on them.
func TestPinnedStateSurvivesRestart(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_BPF + CAP_NET_ADMIN); run via task test:integration")
	}
	pinDir := fmt.Sprintf("/sys/fs/bpf/blocky-test-%d", os.Getpid())
	t.Cleanup(func() { _ = bpf.Cleanup(pinDir) })
	opts := bpf.Options{PinDir: pinDir}
	m, err := bpf.New(zerolog.Nop(), opts)
	if err != nil {
		t.Fatal(err)
	}
	ns, host := vethNetns(t)
	listen(t, hostIP, 8080)
	listen(t, hostIP, 9090)
	check := func(step string, want map[int]bool) {
		t.Helper()
		for port, ok := range want {
			if got := connects(ns, hostIP, port); got != ok {
				t.Errorf("%s: connect to :%d = %v, want %v", step, port, got, ok)
			}
		}
	}

	pol := types.Policy{Exact: []string{"example.com"}, Suffix: []string{"example.org"}, Ports: []uint16{8080, 53},
		Resolvers: []string{hostIP}, Inbound: []string{"7070/tcp", "7070/udp"}, CIDRs: []string{otherIP + "/32", "10.201.0.0/16"}}
	if err := m.Attach(host.Index, pol); err != nil {
		t.Fatal(err)
	}
	gen := func() uint32 {
		t.Helper()
		mp, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, "policy_meta"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = mp.Close() }()
		var meta [12]byte // policy_meta_t: 6 u8, 2 pad, u32 gen
		if err := mp.Lookup(uint32(host.Index), &meta); err != nil {
			t.Fatal(err)
		}
		return binary.LittleEndian.Uint32(meta[8:])
	}
	before := gen()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	check("daemon stopped", map[int]bool{8080: true, 9090: false})

	m, err = bpf.New(zerolog.Nop(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if got := m.Restored(); len(got) != 1 || got[0] != host.Index {
		t.Fatalf("Restored = %v, want [%d]", got, host.Index)
	}
	check("restarted", map[int]bool{8080: true, 9090: false})
	// The reconciler re-applies every policy after a restart. A new gen
	// would orphan the pinned ct entries and cut open tcp/443 flows.
	if err := m.Attach(host.Index, pol); err != nil {
		t.Fatal(err)
	}
	if after := gen(); after != before {
		t.Errorf("re-applying the restored policy moved gen %d -> %d", before, after)
	}
	// A reused gen would let the swap delete the rule it just rewrote (8080).
	if err := m.Attach(host.Index, types.Policy{Ports: []uint16{8080, 9090}}); err != nil {
		t.Fatal(err)
	}
	check("swapped after restart", map[int]bool{8080: true, 9090: true})
	if err := m.Attach(host.Index, types.Policy{Ports: []uint16{9090}}); err != nil {
		t.Fatal(err)
	}
	check("swapped again", map[int]bool{8080: false, 9090: true})

	if err := m.Detach(host.Index); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = bpf.New(zerolog.Nop(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Restored(); len(got) != 0 {
		t.Errorf("Restored after Detach = %v, want none", got)
	}
	check("detached", map[int]bool{8080: true, 9090: true})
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
