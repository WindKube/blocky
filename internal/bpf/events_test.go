package bpf

import (
	"testing"

	"blocky/internal/types"
)

func TestToFlowEventNameSource(t *testing.T) {
	name := func(s string) (b [nameProbeBytes]byte) {
		copy(b[:], s)
		return b
	}
	for _, c := range []struct {
		ev     kernelFlowEvent
		name   string
		src    types.NameSource
		reason types.Reason
	}{
		{kernelFlowEvent{Dport: 443, Reason: reasonSNIAllowed, NameLen: 6, Name: name("a.test")}, "a.test", types.NameSourceSNI, types.ReasonSNIAllowed},
		{kernelFlowEvent{Dport: 80, Reason: reasonHostDenied, NameLen: 6 | nameHTTP, Name: name("a.test")}, "a.test", types.NameSourceHTTPHost, types.ReasonHostDenied},
		{kernelFlowEvent{Dport: 80, Reason: reasonHostAllowed, NameLen: 32 | nameHTTP | sniTrunc, Name: name("0123456789abcdef0123456789abcdef")}, types.TruncatedName + "0123456789abcdef0123456789abcdef", types.NameSourceHTTPHost, types.ReasonHostAllowed},
		{kernelFlowEvent{Dport: 53, Proto: protoUDP, Reason: reasonDNSExempt, NameLen: 6, Name: name("a.test")}, "a.test", types.NameSourceDNSQuery, types.ReasonDNSExempt},
		{kernelFlowEvent{Dport: 80, Reason: reasonHTTPParseFailed}, "", "", types.ReasonHTTPParseFailed},
		{kernelFlowEvent{Dport: 80, Reason: reasonHostBlocked, NameLen: 1 | nameHTTP, Name: name("x")}, "x", types.NameSourceHTTPHost, types.ReasonHostBlocked},
	} {
		got := toFlowEvent(&c.ev)
		if got.Name != c.name || got.NameSource != c.src || got.Reason != c.reason {
			t.Errorf("toFlowEvent(%+v) = %q %q %q, want %q %q %q", c.ev, got.Name, got.NameSource, got.Reason, c.name, c.src, c.reason)
		}
	}
}
