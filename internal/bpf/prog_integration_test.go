//go:build linux && integration

package bpf

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"blocky/internal/types"
	"github.com/cilium/ebpf"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/rs/zerolog"
)

// BPF_PROG_TEST_RUN runs a sched_cls program on the loopback device, so
// skb->ifindex is 1 and policies are written for ifindex 1.
const testIfindex = 1

const (
	actOK   = 0 // TC_ACT_OK
	actShot = 2 // TC_ACT_SHOT
)

var (
	ctrIP   = net.IPv4(10, 0, 0, 2)
	resIP   = net.IPv4(10, 0, 0, 53)
	peerIP  = net.IPv4(198, 51, 100, 7)
	cidrIP  = net.IPv4(192, 0, 2, 7)
	ctrIP6  = net.ParseIP("fd00::2")
	peerIP6 = net.ParseIP("fd00::7")
	ctrMAC  = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	peerMAC = net.HardwareAddr{2, 0, 0, 0, 0, 1}
)

type progKind int

const (
	egress progKind = iota
	response
)

type wantEvent struct {
	verdict types.Verdict
	reason  types.Reason
	name    string
	src     types.NameSource // checked when set
}

// host expects the name to come from the HTTP request.
func (e *wantEvent) host() *wantEvent {
	e.src = types.NameSourceHTTPHost
	return e
}

type step struct {
	name   string
	prog   progKind
	pkt    []byte
	want   uint32
	event  *wantEvent    // flow event; nil: none
	dns    []DNSResolved // dns_resolved events from blocky_response
	policy *types.Policy // rewrite the policy (new gen) before this step
}

func allow(r types.Reason, name ...string) *wantEvent {
	e := &wantEvent{verdict: types.VerdictAllow, reason: r}
	if len(name) > 0 {
		e.name = name[0]
	}
	return e
}

// ingress is the event blocky_response emits for a new inbound flow.
func ingress() *wantEvent { return allow(types.ReasonIngress) }

func drop(r types.Reason, name ...string) *wantEvent {
	e := &wantEvent{verdict: types.VerdictDrop, reason: r}
	if len(name) > 0 {
		e.name = name[0]
	}
	return e
}

// frame prepends an Ethernet header to the serialized layers. gopacket's
// Ethernet layer pads frames to 60 bytes; a veth doesn't, and the program
// takes whatever follows the headers in skb->len for payload.
func frame(t testing.TB, typ layers.EthernetType, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatal(err)
	}
	b := append([]byte{}, peerMAC...)
	b = append(b, ctrMAC...)
	b = binary.BigEndian.AppendUint16(b, uint16(typ))
	return append(b, buf.Bytes()...)
}

func ip4(src, dst net.IP, proto layers.IPProtocol) *layers.IPv4 {
	return &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: proto, SrcIP: src, DstIP: dst}
}

type tcpFlags struct{ syn, ack bool }

var (
	syn    = tcpFlags{syn: true}
	synAck = tcpFlags{syn: true, ack: true}
	ack    = tcpFlags{ack: true}
)

func tcp4(t testing.TB, src, dst net.IP, sport, dport uint16, f tcpFlags, payload []byte) []byte {
	ip := ip4(src, dst, layers.IPProtocolTCP)
	tc := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), SYN: f.syn, ACK: f.ack, PSH: len(payload) > 0, Window: 64240}
	_ = tc.SetNetworkLayerForChecksum(ip)
	return frame(t, layers.EthernetTypeIPv4, ip, tc, gopacket.Payload(payload))
}

func udp4(t testing.TB, src, dst net.IP, sport, dport uint16, payload []byte) []byte {
	ip := ip4(src, dst, layers.IPProtocolUDP)
	u := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	_ = u.SetNetworkLayerForChecksum(ip)
	return frame(t, layers.EthernetTypeIPv4, ip, u, gopacket.Payload(payload))
}

func tcp6(t testing.TB, dport uint16) []byte {
	ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: ctrIP6, DstIP: peerIP6}
	tc := &layers.TCP{SrcPort: 40000, DstPort: layers.TCPPort(dport), SYN: true, Window: 64240}
	_ = tc.SetNetworkLayerForChecksum(ip)
	return frame(t, layers.EthernetTypeIPv6, ip, tc)
}

func icmp6(t testing.TB) []byte {
	ip := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolICMPv6, SrcIP: ctrIP6, DstIP: peerIP6}
	ic := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0)}
	_ = ic.SetNetworkLayerForChecksum(ip)
	return frame(t, layers.EthernetTypeIPv6, ip, ic, gopacket.Payload([]byte{0, 1, 0, 1}))
}

func arp(t testing.TB) []byte {
	a := &layers.ARP{
		AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
		HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPRequest,
		SourceHwAddress: ctrMAC, SourceProtAddress: ctrIP.To4(),
		DstHwAddress: make([]byte, 6), DstProtAddress: peerIP.To4(),
	}
	return frame(t, layers.EthernetTypeARP, a)
}

// badIHL is a TCP SYN whose IPv4 header claims fewer than 5 words.
func badIHL(t testing.TB) []byte {
	b := tcp4(t, ctrIP, peerIP, 40000, 443, syn, nil)
	b[14] = 0x44
	return b
}

// shortTCP is an IPv4 frame cut 8 bytes into its TCP header.
// BPF_PROG_TEST_RUN refuses IPv4 frames without a whole IP header.
func shortTCP(t testing.TB) []byte {
	return tcp4(t, ctrIP, peerIP, 40000, 443, syn, nil)[:14+20+8]
}

// tlsExt is one ClientHello extension.
type tlsExt struct {
	typ  uint16
	body []byte
}

// httpGet is curl's request for http://host/.
func httpGet(host string) []byte {
	return []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: curl/8.17.0\r\nAccept: */*\r\n\r\n")
}

func sniExt(name string) tlsExt {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(name)+3))
	b = append(b, 0) // host_name
	b = binary.BigEndian.AppendUint16(b, uint16(len(name)))
	return tlsExt{0, append(b, name...)}
}

// keyShareExt is an X25519MLKEM768 key share (1216 bytes), as sent by
// current browsers and Go/OpenSSL clients.
func keyShareExt() tlsExt {
	share := make([]byte, 1216)
	b := binary.BigEndian.AppendUint16(nil, uint16(4+len(share)))
	b = binary.BigEndian.AppendUint16(b, 0x11ec)
	b = binary.BigEndian.AppendUint16(b, uint16(len(share)))
	return tlsExt{51, append(b, share...)}
}

func clientHello(exts ...tlsExt) []byte {
	var ext []byte
	for _, e := range exts {
		ext = binary.BigEndian.AppendUint16(ext, e.typ)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(e.body)))
		ext = append(ext, e.body...)
	}
	hs := []byte{3, 3}                      // client_version
	hs = append(hs, make([]byte, 32)...)    // random
	hs = append(hs, 32)                     // session id
	hs = append(hs, make([]byte, 32)...)    //
	hs = append(hs, 0, 4, 0x13, 1, 0x13, 2) // cipher suites
	hs = append(hs, 1, 0)                   // compression: null
	hs = binary.BigEndian.AppendUint16(hs, uint16(len(ext)))
	hs = append(hs, ext...)

	msg := []byte{1, byte(len(hs) >> 16), byte(len(hs) >> 8), byte(len(hs))}
	msg = append(msg, hs...)
	rec := []byte{0x16, 3, 1}
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(msg)))
	return append(rec, msg...)
}

func dnsName(name string) []byte {
	var b []byte
	for len(name) > 0 {
		l := name
		if i := indexByte(name, '.'); i >= 0 {
			l, name = name[:i], name[i+1:]
		} else {
			name = ""
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func indexByte(s string, c byte) int {
	for i := range len(s) {
		if s[i] == c {
			return i
		}
	}
	return -1
}

func dnsQuery(name string) []byte {
	b := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	b = append(b, dnsName(name)...)
	return append(b, 0, 1, 0, 1)
}

// dnsResponse answers name with A records. compress writes each answer's
// NAME as a pointer to the question; otherwise it is written out, as
// CoreDNS and other miekg/dns servers do.
func dnsResponse(name string, compress bool, ips ...net.IP) []byte {
	b := []byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, byte(len(ips)), 0, 0, 0, 0}
	b = append(b, dnsName(name)...)
	b = append(b, 0, 1, 0, 1)
	for _, ip := range ips {
		if compress {
			b = append(b, 0xc0, 12)
		} else {
			b = append(b, dnsName(name)...)
		}
		b = append(b, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		b = append(b, ip.To4()...)
	}
	return b
}

func loadManager(t *testing.T) *Manager {
	t.Helper()
	m, err := New(zerolog.Nop(), Options{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func (m *Manager) testRun(t *testing.T, k progKind, pkt []byte) uint32 {
	t.Helper()
	prog := m.objs.BlockyEgress
	if k == response {
		prog = m.objs.BlockyResponse
	}
	ret, err := prog.Run(&ebpf.RunOptions{Data: pkt})
	if err != nil {
		t.Fatalf("test run: %v", err)
	}
	return ret
}

func drainEvents(m *Manager) {
	for {
		select {
		case <-m.Events():
		case <-m.ResolvedNames():
		case <-time.After(50 * time.Millisecond):
			return
		}
	}
}

func checkEvent(t *testing.T, m *Manager, want *wantEvent) {
	t.Helper()
	if want == nil {
		select {
		case ev := <-m.Events():
			t.Errorf("unexpected event %s/%s %q", ev.Verdict, ev.Reason, ev.Name)
		case <-time.After(50 * time.Millisecond):
		}
		return
	}
	select {
	case ev := <-m.Events():
		if ev.Verdict != want.verdict || ev.Reason != want.reason || ev.Name != want.name {
			t.Errorf("event = %s/%s %q, want %s/%s %q", ev.Verdict, ev.Reason, ev.Name, want.verdict, want.reason, want.name)
		}
		if ev.Ifindex != testIfindex {
			t.Errorf("event ifindex = %d, want %d", ev.Ifindex, testIfindex)
		}
		if in := want.reason == types.ReasonIngress; ev.Ingress() != in {
			t.Errorf("event direction = %q", ev.Direction)
		} else if in && (ev.SrcIP != ctrIP.String() || ev.DstIP == ctrIP.String()) {
			t.Errorf("ingress event %s:%d -> %s:%d, want the container as source", ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort)
		}
		if want.src != "" && ev.NameSource != want.src {
			t.Errorf("event name source = %q, want %q", ev.NameSource, want.src)
		}
	case <-time.After(2 * time.Second):
		t.Errorf("no event, want %s/%s %q", want.verdict, want.reason, want.name)
	}
}

func checkResolved(t *testing.T, m *Manager, want []DNSResolved) {
	t.Helper()
	for _, w := range want {
		select {
		case got := <-m.ResolvedNames():
			if got != w {
				t.Errorf("dns_resolved = %+v, want %+v", got, w)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("no dns_resolved event, want %+v", w)
		}
	}
	select {
	case got := <-m.ResolvedNames():
		t.Errorf("unexpected dns_resolved event %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestProgRun(t *testing.T) {
	m := loadManager(t)

	names := types.Policy{Exact: []string{"allowed.test"}, Resolvers: []string{resIP.String()}}
	ports := types.Policy{Ports: []uint16{80, 443}, Exact: []string{"allowed.test"}}
	portsOnly := types.Policy{Ports: []uint16{80}}
	cidrs := types.Policy{Ports: []uint16{443}, Exact: []string{"allowed.test"}, CIDRs: []string{"192.0.2.0/24", "203.0.113.9/32"}}
	cidrOnly := types.Policy{CIDRs: []string{"192.0.2.0/24"}, Resolvers: []string{resIP.String()}}
	observe := types.Policy{Observe: true}
	observeNames := types.Policy{Observe: true, Exact: []string{"allowed.test"}, Resolvers: []string{resIP.String()}}
	inbound := types.Policy{Exact: []string{"allowed.test"}, Resolvers: []string{resIP.String()}, Inbound: []string{"8080/tcp", "5353/udp"}}

	wildcards := types.Policy{Suffix: []string{"allowed.test"}, DenyExact: []string{"gist.allowed.test"}, DenySuffix: []string{"evil.test"},
		Resolvers: []string{resIP.String()}}
	denyL4 := types.Policy{Ports: []uint16{25, 80, 443}, Exact: []string{"allowed.test"}, DenyPorts: []uint16{25, 8080},
		CIDRs: []string{"192.0.2.0/24", "198.51.100.0/24"}, DenyCIDRs: []string{"192.0.2.0/28"}}
	observeDeny := types.Policy{Observe: true, DenyExact: []string{"blocked.test"}, DenyPorts: []uint16{22}, DenyCIDRs: []string{"192.0.2.0/28"}}
	portsDenyName := types.Policy{Ports: []uint16{443}, DenyExact: []string{"blocked.test"}}
	cidrDenyName := types.Policy{CIDRs: []string{"192.0.2.0/24"}, DenySuffix: []string{"blocked.test"}, Resolvers: []string{resIP.String()}}
	otherCIDRIP := net.IPv4(192, 0, 2, 100)
	long := "release-assets.cdn-host.allowed.test" // longer than the 31-byte buffer
	longDenied := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.evil.test"
	tail := func(s string) string { return types.TruncatedName + s[len(s)-32:] }

	hello := func(name string) []byte { return clientHello(sniExt(name)) }

	web := types.Policy{Ports: []uint16{53, 80, 443}, Exact: []string{"allowed.test"}, Suffix: []string{"wild.test"}, DenyExact: []string{"gist.wild.test"}}
	portsDenyHost := types.Policy{Ports: []uint16{80}, DenyExact: []string{"blocked.test"}}
	longHost := "release-assets.cdn-host.wild.test"
	req := func(lines ...string) []byte { return []byte(strings.Join(lines, "\r\n") + "\r\n\r\n") }

	tests := []struct {
		name       string
		policy     types.Policy
		quarantine bool
		exclusions []Exclusion
		hits       []uint64 // per exclusion after the steps
		steps      []step
	}{
		{
			name:   "wildcards, and a deny beats a broader allow",
			policy: wildcards,
			steps: []step{
				{name: "subdomain", pkt: tcp4(t, ctrIP, peerIP, 60000, 443, ack, hello("api.allowed.test")), want: actOK, event: allow(types.ReasonSNIAllowed, "api.allowed.test")},
				{name: "apex", pkt: tcp4(t, ctrIP, peerIP, 60001, 443, ack, hello("allowed.test")), want: actOK, event: allow(types.ReasonSNIAllowed, "allowed.test")},
				{name: "no dot boundary", pkt: tcp4(t, ctrIP, peerIP, 60002, 443, ack, hello("notallowed.test")), want: actShot, event: drop(types.ReasonSNIBlocked, "notallowed.test")},
				{name: "denied exact name under an allowed wildcard", pkt: tcp4(t, ctrIP, peerIP, 60003, 443, ack, hello("Gist.Allowed.Test")), want: actShot, event: drop(types.ReasonSNIDenied, "gist.allowed.test")},
				{name: "denied wildcard", pkt: tcp4(t, ctrIP, peerIP, 60004, 443, ack, hello("x.evil.test")), want: actShot, event: drop(types.ReasonSNIDenied, "x.evil.test")},
				{name: "long name matches a wildcard by its tail", pkt: tcp4(t, ctrIP, peerIP, 60005, 443, ack, hello(long)), want: actOK, event: allow(types.ReasonSNIAllowed, tail(long))},
				{name: "long name under a denied wildcard", pkt: tcp4(t, ctrIP, peerIP, 60006, 443, ack, hello(longDenied)), want: actShot, event: drop(types.ReasonSNIDenied, tail(longDenied))},
				{name: "long unlisted name", pkt: tcp4(t, ctrIP, peerIP, 60007, 443, ack, hello("aaaaaaaaaaaaaaaaaaaaaaaaaaaaa.other.test")), want: actShot, event: drop(types.ReasonSNIBlocked, tail("aaaaaaaaaaaaaaaaaaaaaaaaaaaaa.other.test"))},
				{name: "dns still exempt", pkt: udp4(t, ctrIP, resIP, 60008, 53, dnsQuery("gist.allowed.test")), want: actOK, event: allow(types.ReasonDNSExempt, "gist.allowed.test")},
			},
		},
		{
			name:   "http host on tcp/80",
			policy: web,
			steps: []step{
				{name: "syn passes pending", pkt: tcp4(t, ctrIP, peerIP, 61000, 80, syn, nil), want: actOK},
				{name: "allowed host", pkt: tcp4(t, ctrIP, peerIP, 61000, 80, ack, httpGet("allowed.test")), want: actOK, event: allow(types.ReasonHostAllowed, "allowed.test").host()},
				{name: "rest of the flow via ct", pkt: tcp4(t, ctrIP, peerIP, 61000, 80, ack, req("GET /next HTTP/1.1", "Host: blocked.test")), want: actOK},
				{name: "case, whitespace and a port", pkt: tcp4(t, ctrIP, peerIP, 61001, 80, ack, req("GET / HTTP/1.1", "hOsT: \t Allowed.TEST:8080")), want: actOK, event: allow(types.ReasonHostAllowed, "allowed.test").host()},
				{name: "host after other headers", pkt: tcp4(t, ctrIP, peerIP, 61002, 80, ack, req("POST /x?y=1 HTTP/1.1", "User-Agent: curl/8", "X-Host: blocked.test", "Accept: */*", "Host: api.wild.test")), want: actOK, event: allow(types.ReasonHostAllowed, "api.wild.test").host()},
				{name: "denied host under the wildcard", pkt: tcp4(t, ctrIP, peerIP, 61003, 80, ack, httpGet("gist.wild.test")), want: actShot, event: drop(types.ReasonHostDenied, "gist.wild.test").host()},
				{name: "unlisted host", pkt: tcp4(t, ctrIP, peerIP, 61004, 80, ack, httpGet("blocked.test")), want: actShot, event: drop(types.ReasonHostBlocked, "blocked.test").host()},
				{name: "absolute-form target beats host", pkt: tcp4(t, ctrIP, peerIP, 61005, 80, ack, req("GET http://blocked.test/p HTTP/1.1", "Host: allowed.test")), want: actShot, event: drop(types.ReasonHostBlocked, "blocked.test").host()},
				{name: "absolute-form userinfo is not the host", pkt: tcp4(t, ctrIP, peerIP, 61006, 80, ack, req("GET http://allowed.test:x@blocked.test/ HTTP/1.1", "Host: allowed.test")), want: actShot, event: drop(types.ReasonHostBlocked, "blocked.test").host()},
				{name: "absolute-form https with a port", pkt: tcp4(t, ctrIP, peerIP, 61007, 80, ack, req("GET HTTPS://Allowed.Test:443?q HTTP/1.1", "Host: blocked.test")), want: actOK, event: allow(types.ReasonHostAllowed, "allowed.test").host()},
				{name: "connect authority", pkt: tcp4(t, ctrIP, peerIP, 61008, 80, ack, req("CONNECT host.wild.test:443 HTTP/1.1", "Host: blocked.test:443")), want: actOK, event: allow(types.ReasonHostAllowed, "host.wild.test").host()},
				{name: "bare lf line ends", pkt: tcp4(t, ctrIP, peerIP, 61009, 80, ack, []byte("GET / HTTP/1.1\nHost: allowed.test\n\n")), want: actOK, event: allow(types.ReasonHostAllowed, "allowed.test").host()},
				{name: "long host matches a wildcard by its tail", pkt: tcp4(t, ctrIP, peerIP, 61010, 80, ack, httpGet(longHost)), want: actOK, event: allow(types.ReasonHostAllowed, tail(longHost)).host()},
				{name: "no host header", pkt: tcp4(t, ctrIP, peerIP, 61011, 80, ack, req("GET / HTTP/1.1", "Accept: */*")), want: actShot, event: drop(types.ReasonHTTPParseFailed)},
				{name: "empty host", pkt: tcp4(t, ctrIP, peerIP, 61012, 80, ack, req("GET / HTTP/1.1", "Host: ")), want: actShot, event: drop(types.ReasonHTTPParseFailed)},
				{name: "non-ascii byte in the host", pkt: tcp4(t, ctrIP, peerIP, 61023, 80, ack, req("GET / HTTP/1.1", "Host: allowed.test\x80.evil.test")), want: actShot, event: drop(types.ReasonHTTPParseFailed)},
				{name: "ipv6 literal host", pkt: tcp4(t, ctrIP, peerIP, 61013, 80, ack, req("GET / HTTP/1.1", "Host: [fd00::7]:80")), want: actShot, event: drop(types.ReasonHTTPParseFailed)},
				{name: "split request: host in a later segment", pkt: tcp4(t, ctrIP, peerIP, 61014, 80, ack, []byte("GET / HTTP/1.1\r\nUser-Agent: x\r\n")), want: actShot, event: drop(types.ReasonHTTPParseFailed)},
				{name: "split request: host cut off", pkt: tcp4(t, ctrIP, peerIP, 61015, 80, ack, []byte("GET / HTTP/1.1\r\nHost: allowed.te")), want: actShot, event: drop(types.ReasonHTTPParseFailed)},
				{name: "oversize: host past the scan window", pkt: tcp4(t, ctrIP, peerIP, 61016, 80, ack, req("GET /"+strings.Repeat("a", 1100)+" HTTP/1.1", "Host: allowed.test")), want: actShot, event: drop(types.ReasonHTTPParseFailed)},
				{name: "host just inside the scan window", pkt: tcp4(t, ctrIP, peerIP, 61017, 80, ack, req("GET /"+strings.Repeat("a", 960)+" HTTP/1.1", "Host: allowed.test")), want: actOK, event: allow(types.ReasonHostAllowed, "allowed.test").host()},
				{name: "tls on 80", pkt: tcp4(t, ctrIP, peerIP, 61018, 80, ack, hello("allowed.test")), want: actShot, event: drop(types.ReasonHTTPParseFailed)},
				{name: "h2c prior knowledge", pkt: tcp4(t, ctrIP, peerIP, 61019, 80, ack, []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")), want: actShot, event: drop(types.ReasonHTTPParseFailed)},
				{name: "lowercase method is not http", pkt: tcp4(t, ctrIP, peerIP, 61020, 80, ack, req("get / HTTP/1.1", "Host: allowed.test")), want: actShot, event: drop(types.ReasonHTTPParseFailed)},
				{name: "tcp/8080 is not inspected", pkt: tcp4(t, ctrIP, peerIP, 61021, 8080, syn, nil), want: actShot, event: drop(types.ReasonPortBlocked)},
				{name: "sni still matched on 443", pkt: tcp4(t, ctrIP, peerIP, 61022, 443, ack, hello("api.wild.test")), want: actOK, event: allow(types.ReasonSNIAllowed, "api.wild.test")},
			},
		},
		{
			name:   "a denied host under a port list",
			policy: portsDenyHost,
			steps: []step{
				{name: "other host passes by its port", pkt: tcp4(t, ctrIP, peerIP, 61100, 80, ack, httpGet("other.test")), want: actOK, event: allow(types.ReasonPortAllowed, "other.test").host()},
				{name: "denied host", pkt: tcp4(t, ctrIP, peerIP, 61101, 80, ack, httpGet("Blocked.Test")), want: actShot, event: drop(types.ReasonHostDenied, "blocked.test").host()},
				{name: "no host keeps the port verdict", pkt: tcp4(t, ctrIP, peerIP, 61102, 80, ack, []byte("\x00\x01binary")), want: actOK, event: allow(types.ReasonPortAllowed)},
			},
		},
		{
			name:   "denied ports and ranges beat allowed ones",
			policy: denyL4,
			steps: []step{
				{name: "allowed port", pkt: tcp4(t, ctrIP, peerIP, 60100, 80, syn, nil), want: actOK, event: allow(types.ReasonCIDRAllowed)},
				{name: "port both allowed and denied", pkt: tcp4(t, ctrIP, net.IPv4(203, 0, 113, 1), 60101, 25, syn, nil), want: actShot, event: drop(types.ReasonPortDenied)},
				{name: "denied port to an allowed range", pkt: tcp4(t, ctrIP, peerIP, 60102, 8080, syn, nil), want: actShot, event: drop(types.ReasonPortDenied)},
				{name: "denied range inside an allowed one", pkt: tcp4(t, ctrIP, cidrIP, 60103, 80, syn, nil), want: actShot, event: drop(types.ReasonCIDRDenied)},
				{name: "rest of the allowed range", pkt: tcp4(t, ctrIP, otherCIDRIP, 60104, 5432, syn, nil), want: actOK, event: allow(types.ReasonCIDRAllowed)},
				{name: "denied range, dns too", pkt: udp4(t, ctrIP, cidrIP, 60105, 53, dnsQuery("allowed.test")), want: actShot, event: drop(types.ReasonCIDRDenied)},
				{name: "denied verdict cached in ct", pkt: tcp4(t, ctrIP, cidrIP, 60103, 80, ack, []byte("x")), want: actShot},
			},
		},
		{
			name:   "observe mode still enforces denies",
			policy: observeDeny,
			steps: []step{
				{name: "denied name", pkt: tcp4(t, ctrIP, peerIP, 60200, 443, ack, hello("blocked.test")), want: actShot, event: drop(types.ReasonSNIDenied, "blocked.test")},
				{name: "other name", pkt: tcp4(t, ctrIP, peerIP, 60201, 443, ack, hello("other.test")), want: actOK, event: allow(types.ReasonSNIAllowed, "other.test")},
				{name: "denied port", pkt: tcp4(t, ctrIP, peerIP, 60202, 22, syn, nil), want: actShot, event: drop(types.ReasonPortDenied)},
				{name: "denied range", pkt: udp4(t, ctrIP, cidrIP, 60203, 123, []byte{0x1b}), want: actShot, event: drop(types.ReasonCIDRDenied)},
				{name: "anything else", pkt: tcp4(t, ctrIP, peerIP, 60204, 8080, syn, nil), want: actOK, event: allow(types.ReasonPortAllowed)},
				{name: "denied http host", pkt: tcp4(t, ctrIP, peerIP, 60205, 80, ack, httpGet("blocked.test")), want: actShot, event: drop(types.ReasonHostDenied, "blocked.test").host()},
				{name: "other http host", pkt: tcp4(t, ctrIP, peerIP, 60206, 80, ack, httpGet("other.test")), want: actOK, event: allow(types.ReasonHostAllowed, "other.test").host()},
			},
		},
		{
			name:   "a denied name under a port list",
			policy: portsDenyName,
			steps: []step{
				{name: "other name passes by its port", pkt: tcp4(t, ctrIP, peerIP, 60300, 443, ack, hello("other.test")), want: actOK, event: allow(types.ReasonPortAllowed, "other.test")},
				{name: "denied name", pkt: tcp4(t, ctrIP, peerIP, 60301, 443, ack, hello("blocked.test")), want: actShot, event: drop(types.ReasonSNIDenied, "blocked.test")},
				{name: "no sni keeps the port verdict", pkt: tcp4(t, ctrIP, peerIP, 60302, 443, ack, []byte("GET / HTTP/1.1\r\n\r\n")), want: actOK, event: allow(types.ReasonPortAllowed)},
				{name: "unlisted port", pkt: tcp4(t, ctrIP, peerIP, 60303, 80, syn, nil), want: actShot, event: drop(types.ReasonPortBlocked)},
			},
		},
		{
			name:   "a denied name on an allowed range",
			policy: cidrDenyName,
			steps: []step{
				{name: "syn passes pending", pkt: tcp4(t, ctrIP, cidrIP, 60400, 443, syn, nil), want: actOK},
				{name: "denied name", pkt: tcp4(t, ctrIP, cidrIP, 60400, 443, ack, hello("www.blocked.test")), want: actShot, event: drop(types.ReasonSNIDenied, "www.blocked.test")},
				{name: "other name", pkt: tcp4(t, ctrIP, cidrIP, 60401, 443, ack, hello("other.test")), want: actOK, event: allow(types.ReasonCIDRAllowed, "other.test")},
				{name: "other port", pkt: tcp4(t, ctrIP, cidrIP, 60402, 22, syn, nil), want: actOK, event: allow(types.ReasonCIDRAllowed)},
				{name: "https elsewhere", pkt: tcp4(t, ctrIP, peerIP, 60403, 443, syn, nil), want: actShot, event: drop(types.ReasonNonTLSRestricted)},
				{name: "denied http host in the range", pkt: tcp4(t, ctrIP, cidrIP, 60404, 80, ack, httpGet("www.blocked.test")), want: actShot, event: drop(types.ReasonHostDenied, "www.blocked.test").host()},
				{name: "other http host in the range", pkt: tcp4(t, ctrIP, cidrIP, 60405, 80, ack, httpGet("other.test")), want: actOK, event: allow(types.ReasonCIDRAllowed, "other.test").host()},
			},
		},
		{
			name:   "port allowlist",
			policy: portsOnly,
			steps: []step{
				{name: "tcp/80 syn", pkt: tcp4(t, ctrIP, peerIP, 41000, 80, syn, nil), want: actOK, event: allow(types.ReasonPortAllowed)},
				{name: "tcp/80 data via ct", pkt: tcp4(t, ctrIP, peerIP, 41000, 80, ack, []byte("GET /")), want: actOK},
				{name: "tcp/22", pkt: tcp4(t, ctrIP, peerIP, 41001, 22, syn, nil), want: actShot, event: drop(types.ReasonPortBlocked)},
				{name: "tcp/22 retransmit via ct", pkt: tcp4(t, ctrIP, peerIP, 41001, 22, ack, nil), want: actShot},
				{name: "udp/123", pkt: udp4(t, ctrIP, peerIP, 41002, 123, []byte{0x1b}), want: actShot, event: drop(types.ReasonPortBlocked)},
				{name: "dns not listed", pkt: udp4(t, ctrIP, resIP, 41003, 53, dnsQuery("allowed.test")), want: actShot, event: drop(types.ReasonPortBlocked)},
				{name: "tcp/443 without names", pkt: tcp4(t, ctrIP, peerIP, 41004, 443, syn, nil), want: actShot, event: drop(types.ReasonPortBlocked)},
			},
		},
		{
			name:   "sni with a port list",
			policy: ports,
			steps: []step{
				{name: "syn passes pending", pkt: tcp4(t, ctrIP, peerIP, 42000, 443, syn, nil), want: actOK},
				{name: "allowed sni", pkt: tcp4(t, ctrIP, peerIP, 42000, 443, ack, hello("allowed.test")), want: actOK, event: allow(types.ReasonSNIAllowed, "allowed.test")},
				{name: "rest of the flow via ct", pkt: tcp4(t, ctrIP, peerIP, 42000, 443, ack, []byte{0x17, 3, 3, 0, 1, 0}), want: actOK},
				{name: "sni is lowercased", pkt: tcp4(t, ctrIP, peerIP, 42001, 443, ack, hello("Allowed.TEST")), want: actOK, event: allow(types.ReasonSNIAllowed, "allowed.test")},
				{name: "blocked sni", pkt: tcp4(t, ctrIP, peerIP, 42002, 443, ack, hello("blocked.test")), want: actShot, event: drop(types.ReasonSNIBlocked, "blocked.test")},
				{name: "subdomain of an exact name", pkt: tcp4(t, ctrIP, peerIP, 42003, 443, ack, hello("www.allowed.test")), want: actShot, event: drop(types.ReasonSNIBlocked, "www.allowed.test")},
				{name: "not tls", pkt: tcp4(t, ctrIP, peerIP, 42004, 443, ack, []byte("GET / HTTP/1.1\r\n\r\n")), want: actShot, event: drop(types.ReasonTLSParseFailed)},
				{name: "no sni extension", pkt: tcp4(t, ctrIP, peerIP, 42005, 443, ack, clientHello(tlsExt{10, []byte{0, 2, 0, 29}})), want: actShot, event: drop(types.ReasonTLSParseFailed)},
				{name: "sni after a post-quantum key share", pkt: tcp4(t, ctrIP, peerIP, 42006, 443, ack, clientHello(keyShareExt(), sniExt("allowed.test"))), want: actOK, event: allow(types.ReasonSNIAllowed, "allowed.test")},
				{name: "tcp/80 syn passes pending", pkt: tcp4(t, ctrIP, peerIP, 42007, 80, syn, nil), want: actOK},
				{name: "tcp/80 allowed host", pkt: tcp4(t, ctrIP, peerIP, 42007, 80, ack, httpGet("allowed.test")), want: actOK, event: allow(types.ReasonHostAllowed, "allowed.test").host()},
				{name: "tcp/80 blocked host", pkt: tcp4(t, ctrIP, peerIP, 42008, 80, ack, httpGet("blocked.test")), want: actShot, event: drop(types.ReasonHostBlocked, "blocked.test").host()},
				{name: "syn re-judged after deny", pkt: tcp4(t, ctrIP, peerIP, 42002, 443, syn, nil), want: actOK},
			},
		},
		{
			name:   "legacy mode: names, dns to resolvers only",
			policy: names,
			steps: []step{
				{name: "query to resolver", pkt: udp4(t, ctrIP, resIP, 43000, 53, dnsQuery("Allowed.Test")), want: actOK, event: allow(types.ReasonDNSExempt, "allowed.test")},
				{name: "same tuple, another query", pkt: udp4(t, ctrIP, resIP, 43000, 53, dnsQuery("other.test")), want: actOK, event: allow(types.ReasonDNSExempt, "other.test")},
				{name: "query to another server", pkt: udp4(t, ctrIP, peerIP, 43001, 53, dnsQuery("allowed.test")), want: actShot, event: drop(types.ReasonDNSBlocked)},
				{name: "tcp/53 to resolver", pkt: tcp4(t, ctrIP, resIP, 43002, 53, syn, nil), want: actOK, event: allow(types.ReasonDNSExempt)},
				{name: "tcp/53 to another server", pkt: tcp4(t, ctrIP, peerIP, 43003, 53, syn, nil), want: actShot, event: drop(types.ReasonDNSBlocked)},
				{name: "allowed sni", pkt: tcp4(t, ctrIP, peerIP, 43004, 443, ack, hello("allowed.test")), want: actOK, event: allow(types.ReasonSNIAllowed, "allowed.test")},
				{name: "blocked sni", pkt: tcp4(t, ctrIP, peerIP, 43005, 443, ack, hello("blocked.test")), want: actShot, event: drop(types.ReasonSNIBlocked, "blocked.test")},
				{name: "tcp/80 syn passes pending", pkt: tcp4(t, ctrIP, peerIP, 43006, 80, syn, nil), want: actOK},
				{name: "tcp/80 allowed host", pkt: tcp4(t, ctrIP, peerIP, 43006, 80, ack, httpGet("allowed.test")), want: actOK, event: allow(types.ReasonHostAllowed, "allowed.test").host()},
				{name: "tcp/80 blocked host", pkt: tcp4(t, ctrIP, peerIP, 43008, 80, ack, httpGet("blocked.test")), want: actShot, event: drop(types.ReasonHostBlocked, "blocked.test").host()},
				{name: "tcp/8080", pkt: tcp4(t, ctrIP, peerIP, 43009, 8080, syn, nil), want: actShot, event: drop(types.ReasonNonTLSRestricted)},
				{name: "udp/443", pkt: udp4(t, ctrIP, peerIP, 43007, 443, []byte{0}), want: actShot, event: drop(types.ReasonNonTLSRestricted)},
			},
		},
		{
			name:   "cidr lpm with a port list",
			policy: cidrs,
			steps: []step{
				{name: "in range, any port", pkt: tcp4(t, ctrIP, cidrIP, 44000, 5432, syn, nil), want: actOK, event: allow(types.ReasonCIDRAllowed)},
				{name: "in range, ct", pkt: tcp4(t, ctrIP, cidrIP, 44000, 5432, ack, []byte("x")), want: actOK},
				{name: "in range, udp", pkt: udp4(t, ctrIP, net.IPv4(192, 0, 2, 255), 44001, 9999, []byte{0}), want: actOK, event: allow(types.ReasonCIDRAllowed)},
				{name: "in range, tls without sni check", pkt: tcp4(t, ctrIP, cidrIP, 44002, 443, ack, hello("blocked.test")), want: actOK, event: allow(types.ReasonCIDRAllowed)},
				{name: "/32", pkt: tcp4(t, ctrIP, net.IPv4(203, 0, 113, 9), 44003, 22, syn, nil), want: actOK, event: allow(types.ReasonCIDRAllowed)},
				{name: "next to /32", pkt: tcp4(t, ctrIP, net.IPv4(203, 0, 113, 10), 44004, 22, syn, nil), want: actShot, event: drop(types.ReasonPortBlocked)},
				{name: "out of range", pkt: tcp4(t, ctrIP, net.IPv4(192, 0, 3, 1), 44005, 5432, syn, nil), want: actShot, event: drop(types.ReasonPortBlocked)},
				{name: "dns into range is parsed", pkt: udp4(t, ctrIP, net.IPv4(192, 0, 2, 53), 44006, 53, dnsQuery("allowed.test")), want: actOK, event: allow(types.ReasonDNSExempt, "allowed.test")},
			},
		},
		{
			name:   "cidr only: https is not exempt",
			policy: cidrOnly,
			steps: []step{
				{name: "in range", pkt: tcp4(t, ctrIP, cidrIP, 45000, 443, syn, nil), want: actOK, event: allow(types.ReasonCIDRAllowed)},
				{name: "https elsewhere", pkt: tcp4(t, ctrIP, peerIP, 45001, 443, syn, nil), want: actShot, event: drop(types.ReasonNonTLSRestricted)},
				{name: "dns to resolver", pkt: udp4(t, ctrIP, resIP, 45002, 53, dnsQuery("a.test")), want: actOK, event: allow(types.ReasonDNSExempt, "a.test")},
			},
		},
		{
			name:   "ipv6 and other non-ipv4 frames",
			policy: names,
			steps: []step{
				{name: "ipv6 tcp", pkt: tcp6(t, 443), want: actShot, event: drop(types.ReasonIPv6Blocked)},
				{name: "icmpv6 dropped silently", pkt: icmp6(t), want: actShot},
				{name: "arp passes", pkt: arp(t), want: actOK},
			},
		},
		{
			name:       "quarantine",
			quarantine: true,
			steps: []step{
				{name: "tcp", pkt: tcp4(t, ctrIP, peerIP, 46000, 443, syn, nil), want: actShot, event: drop(types.ReasonQuarantined)},
				{name: "dns to anyone", pkt: udp4(t, ctrIP, resIP, 46001, 53, dnsQuery("a.test")), want: actShot, event: drop(types.ReasonQuarantined)},
				{name: "ihl below 5", pkt: badIHL(t), want: actShot, event: drop(types.ReasonQuarantined)},
				{name: "short tcp header", pkt: shortTCP(t), want: actShot, event: drop(types.ReasonQuarantined)},
				{name: "ipv6", pkt: tcp6(t, 80), want: actShot, event: drop(types.ReasonQuarantined)},
				{name: "arp", pkt: arp(t), want: actOK},
				{name: "ingress is still recorded", prog: response, pkt: tcp4(t, peerIP, ctrIP, 46002, 80, syn, nil), want: actOK, event: ingress()},
			},
		},
		{
			name:   "malformed headers outside quarantine pass to the stack",
			policy: names,
			steps: []step{
				{name: "ihl below 5", pkt: badIHL(t), want: actOK},
				{name: "short tcp header", pkt: shortTCP(t), want: actOK},
			},
		},
		{
			name:   "observe only",
			policy: observe,
			steps: []step{
				{name: "tcp/22", pkt: tcp4(t, ctrIP, peerIP, 47000, 22, syn, nil), want: actOK, event: allow(types.ReasonPortAllowed)},
				{name: "dns anywhere", pkt: udp4(t, ctrIP, peerIP, 47001, 53, dnsQuery("a.test")), want: actOK, event: allow(types.ReasonDNSExempt, "a.test")},
				{name: "tls sni is reported", pkt: tcp4(t, ctrIP, peerIP, 47002, 443, ack, hello("any.test")), want: actOK, event: allow(types.ReasonSNIAllowed, "any.test")},
				{name: "not tls on 443", pkt: tcp4(t, ctrIP, peerIP, 47003, 443, ack, []byte("hello")), want: actOK, event: allow(types.ReasonPortAllowed)},
				{name: "ipv6 passes", pkt: tcp6(t, 443), want: actOK},
				{name: "ingress", prog: response, pkt: udp4(t, peerIP, ctrIP, 47004, 9999, []byte{0}), want: actOK, event: ingress()},
			},
		},
		{
			name:   "observe with names",
			policy: observeNames,
			steps: []step{
				{name: "unlisted sni still passes", pkt: tcp4(t, ctrIP, peerIP, 48000, 443, ack, hello("blocked.test")), want: actOK, event: allow(types.ReasonSNIAllowed, "blocked.test")},
				{name: "tcp/80 syn passes pending", pkt: tcp4(t, ctrIP, peerIP, 48001, 80, syn, nil), want: actOK},
				{name: "unlisted http host still passes", pkt: tcp4(t, ctrIP, peerIP, 48001, 80, ack, httpGet("blocked.test")), want: actOK, event: allow(types.ReasonHostAllowed, "blocked.test").host()},
				{name: "not http on 80", pkt: tcp4(t, ctrIP, peerIP, 48002, 80, ack, []byte("SSH-2.0-x\r\n")), want: actOK, event: allow(types.ReasonPortAllowed)},
				{name: "tcp/8080", pkt: tcp4(t, ctrIP, peerIP, 48003, 8080, syn, nil), want: actOK, event: allow(types.ReasonPortAllowed)},
			},
		},
		{
			name:   "inbound flows to exposed ports",
			policy: inbound,
			steps: []step{
				{name: "inbound syn to 8080", prog: response, pkt: tcp4(t, peerIP, ctrIP, 50000, 8080, syn, nil), want: actOK, event: ingress()},
				{name: "syn retransmit is not a new flow", prog: response, pkt: tcp4(t, peerIP, ctrIP, 50000, 8080, syn, nil), want: actOK},
				{name: "reply passes via ct", pkt: tcp4(t, ctrIP, peerIP, 8080, 50000, synAck, nil), want: actOK},
				{name: "reply data", pkt: tcp4(t, ctrIP, peerIP, 8080, 50000, ack, []byte("HTTP/1.1 200 OK")), want: actOK},
				{name: "own syn on that tuple is judged", pkt: tcp4(t, ctrIP, peerIP, 8080, 50000, syn, nil), want: actShot, event: drop(types.ReasonNonTLSRestricted)},
				{name: "inbound syn to 9090", prog: response, pkt: tcp4(t, peerIP, ctrIP, 50001, 9090, syn, nil), want: actOK, event: ingress()},
				{name: "unexposed port reply", pkt: tcp4(t, ctrIP, peerIP, 9090, 50001, synAck, nil), want: actShot, event: drop(types.ReasonNonTLSRestricted)},
				{name: "inbound ack does not plant", prog: response, pkt: tcp4(t, peerIP, ctrIP, 50002, 8080, ack, nil), want: actOK},
				{name: "so its reply is judged", pkt: tcp4(t, ctrIP, peerIP, 8080, 50002, ack, nil), want: actShot, event: drop(types.ReasonNonTLSRestricted)},
				{name: "inbound udp to 5353", prog: response, pkt: udp4(t, peerIP, ctrIP, 50003, 5353, []byte{0}), want: actOK, event: ingress()},
				{name: "next udp packet is known", prog: response, pkt: udp4(t, peerIP, ctrIP, 50003, 5353, []byte{1}), want: actOK},
				{name: "udp reply", pkt: udp4(t, ctrIP, peerIP, 5353, 50003, []byte{0}), want: actOK},
				{name: "inbound udp to 5354", prog: response, pkt: udp4(t, peerIP, ctrIP, 50004, 5354, []byte{0}), want: actOK, event: ingress()},
				{name: "unexposed udp reply", pkt: udp4(t, ctrIP, peerIP, 5354, 50004, []byte{0}), want: actShot, event: drop(types.ReasonNonTLSRestricted)},
			},
		},
		{
			name:   "outbound flow is not taken for inbound",
			policy: inbound,
			steps: []step{
				{name: "own syn to 443", pkt: tcp4(t, ctrIP, peerIP, 8080, 443, syn, nil), want: actOK},
				{name: "simultaneous-open syn back is no ingress", prog: response, pkt: tcp4(t, peerIP, ctrIP, 443, 8080, syn, nil), want: actOK},
				{name: "blocked hello still judged", pkt: tcp4(t, ctrIP, peerIP, 8080, 443, ack, hello("blocked.test")), want: actShot, event: drop(types.ReasonSNIBlocked, "blocked.test")},
			},
		},
		{
			name:   "dns answers feed the ip to name cache",
			policy: names,
			steps: []step{
				{name: "compressed", prog: response, pkt: udp4(t, resIP, ctrIP, 53, 43000, dnsResponse("Allowed.Test", true, net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2))), want: actOK,
					dns: []DNSResolved{{Ifindex: testIfindex, IP: "192.0.2.1", Name: "allowed.test"}, {Ifindex: testIfindex, IP: "192.0.2.2", Name: "allowed.test"}}},
				{name: "uncompressed (coredns)", prog: response, pkt: udp4(t, resIP, ctrIP, 53, 43000, dnsResponse("cdn.allowed.test", false, net.IPv4(192, 0, 2, 3))), want: actOK,
					dns: []DNSResolved{{Ifindex: testIfindex, IP: "192.0.2.3", Name: "cdn.allowed.test"}}},
				{name: "query, not an answer", prog: response, pkt: udp4(t, resIP, ctrIP, 53, 43000, dnsQuery("allowed.test")), want: actOK},
				{name: "a response never drops", prog: response, pkt: udp4(t, peerIP, ctrIP, 53, 43000, []byte{1, 2, 3}), want: actOK},
			},
		},
		{
			name:   "exclusions hide events, never change a verdict",
			policy: cidrs,
			exclusions: []Exclusion{
				{Prefix: netip.MustParsePrefix("192.0.2.0/24")},
				{PortLo: 22, PortHi: 23, Proto: "tcp"},
				{PortLo: 3000, PortHi: 3001, HideBlocked: true},
			},
			hits: []uint64{3, 0, 3},
			steps: []step{
				{name: "excluded range, allowed silently", pkt: tcp4(t, ctrIP, cidrIP, 53000, 5432, syn, nil), want: actOK},
				{name: "excluded range, ct", pkt: tcp4(t, ctrIP, cidrIP, 53000, 5432, ack, []byte("x")), want: actOK},
				{name: "dns into excluded range", pkt: udp4(t, ctrIP, net.IPv4(192, 0, 2, 53), 53001, 53, dnsQuery("allowed.test")), want: actOK},
				{name: "excluded port, blocked stays visible", pkt: tcp4(t, ctrIP, peerIP, 53002, 22, syn, nil), want: actShot, event: drop(types.ReasonPortBlocked)},
				{name: "tcp-only rule, udp", pkt: udp4(t, ctrIP, peerIP, 53003, 23, []byte{0}), want: actShot, event: drop(types.ReasonPortBlocked)},
				{name: "hide-blocked range, tcp", pkt: tcp4(t, ctrIP, peerIP, 53004, 3000, syn, nil), want: actShot},
				{name: "hide-blocked range, udp", pkt: udp4(t, ctrIP, peerIP, 53005, 3001, []byte{0}), want: actShot},
				{name: "next to the range", pkt: tcp4(t, ctrIP, peerIP, 53006, 3002, syn, nil), want: actShot, event: drop(types.ReasonPortBlocked)},
				{name: "allowed sni elsewhere", pkt: tcp4(t, ctrIP, peerIP, 53007, 443, ack, hello("allowed.test")), want: actOK, event: allow(types.ReasonSNIAllowed, "allowed.test")},
				{name: "ingress from an excluded range", prog: response, pkt: tcp4(t, cidrIP, ctrIP, 53008, 8080, syn, nil), want: actOK},
				{name: "ingress to an excluded port", prog: response, pkt: udp4(t, peerIP, ctrIP, 53009, 3000, []byte{0}), want: actOK},
				{name: "ingress elsewhere", prog: response, pkt: tcp4(t, peerIP, ctrIP, 53010, 8080, syn, nil), want: actOK, event: ingress()},
			},
		},
		{
			name:   "policy swap moves to a new gen",
			policy: portsOnly,
			steps: []step{
				{name: "tcp/80 allowed", pkt: tcp4(t, ctrIP, peerIP, 51000, 80, syn, nil), want: actOK, event: allow(types.ReasonPortAllowed)},
				{name: "established", pkt: tcp4(t, ctrIP, peerIP, 51000, 80, ack, []byte("x")), want: actOK},
				{name: "after swap the ct entry misses", policy: &types.Policy{Ports: []uint16{8080}}, pkt: tcp4(t, ctrIP, peerIP, 51000, 80, ack, []byte("x")), want: actShot, event: drop(types.ReasonPortBlocked)},
				{name: "new policy applies", pkt: tcp4(t, ctrIP, peerIP, 51001, 8080, syn, nil), want: actOK, event: allow(types.ReasonPortAllowed)},
				{name: "swap back, fresh verdict", policy: &portsOnly, pkt: tcp4(t, ctrIP, peerIP, 51000, 80, ack, []byte("x")), want: actOK, event: allow(types.ReasonPortAllowed)},
				{name: "same policy keeps the gen", policy: &portsOnly, pkt: tcp4(t, ctrIP, peerIP, 51000, 80, ack, []byte("y")), want: actOK},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := m.policies.write(testIfindex, tt.policy, tt.quarantine); err != nil {
				t.Fatalf("write policy: %v", err)
			}
			if _, err := m.SetExclusions(tt.exclusions); err != nil {
				t.Fatalf("write exclusions: %v", err)
			}
			drainEvents(m)
			for _, s := range tt.steps {
				if s.policy != nil {
					if err := m.policies.write(testIfindex, *s.policy, false); err != nil {
						t.Fatalf("%s: write policy: %v", s.name, err)
					}
				}
				if got := m.testRun(t, s.prog, s.pkt); got != s.want {
					t.Errorf("%s: verdict = %d, want %d", s.name, got, s.want)
				}
				t.Run(s.name, func(t *testing.T) {
					checkEvent(t, m, s.event)
					checkResolved(t, m, s.dns)
				})
			}
			if tt.hits != nil {
				got, err := m.ExclusionHits()
				if err != nil || !slices.Equal(got, tt.hits) {
					t.Errorf("exclusion hits = %v, %v; want %v", got, err, tt.hits)
				}
			}
		})
	}

	t.Run("no policy passes everything", func(t *testing.T) {
		if err := m.policies.clear(testIfindex); err != nil {
			t.Fatal(err)
		}
		drainEvents(m)
		for _, pkt := range [][]byte{tcp4(t, ctrIP, peerIP, 52000, 22, syn, nil), tcp6(t, 443), badIHL(t)} {
			if got := m.testRun(t, egress, pkt); got != actOK {
				t.Errorf("verdict = %d, want %d", got, actOK)
			}
		}
		checkEvent(t, m, nil)
	})
}
