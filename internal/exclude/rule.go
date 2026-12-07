// Package exclude decides which flows are left out of everything blocky
// collects (live traffic, flow cache, stats, graph). Exclusions never change
// a verdict: they only stop a flow from being recorded.
package exclude

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"blocky/internal/types"
)

// Kinds of exclusion.
const (
	KindIP     = "ip"
	KindPort   = "port"
	KindDomain = "domain"
)

// Rule is one compiled exclusion.
type Rule struct {
	// Match is the canonical form: "10.0.0.0/8", "1.2.3.4", "443/tcp",
	// "8000-9000", "example.com" or "*.example.com".
	Match string
	// Container limits the rule to one container name; empty = every one.
	Container string
	// HideBlocked also hides dropped flows. By default they stay visible:
	// a blocked connection is a security signal, not noise.
	HideBlocked bool

	Kind   string
	Prefix netip.Prefix
	PortLo uint16
	PortHi uint16
	Proto  string // tcp, udp or "" for both
	Domain string
	// Wildcard matches subdomains of Domain, not Domain itself.
	Wildcard bool
}

var (
	portRe   = regexp.MustCompile(`^(\d{1,5})(?:-(\d{1,5}))?(?:/(tcp|udp))?$`)
	domainRe = regexp.MustCompile(`^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
)

// Parse compiles match: an IPv4 address or CIDR range, a port or port range
// with an optional /tcp or /udp, or a domain (*.example.com for its
// subdomains).
func Parse(match string) (Rule, error) {
	s := strings.ToLower(strings.TrimSpace(match))
	if s == "" {
		return Rule{}, errors.New("empty exclusion")
	}
	if m := portRe.FindStringSubmatch(s); m != nil {
		return parsePorts(match, m)
	}
	if pfx, ok, err := parseIP(s); ok {
		if err != nil {
			return Rule{}, fmt.Errorf("%q: %w", match, err)
		}
		r := Rule{Kind: KindIP, Prefix: pfx, Match: pfx.String()}
		if pfx.IsSingleIP() {
			r.Match = pfx.Addr().String()
		}
		return r, nil
	}
	if len(s) <= 253 && domainRe.MatchString(s) && strings.ContainsAny(strings.TrimPrefix(s, "*."), "abcdefghijklmnopqrstuvwxyz") {
		wild := strings.HasPrefix(s, "*.")
		return Rule{Kind: KindDomain, Match: s, Domain: strings.TrimPrefix(s, "*."), Wildcard: wild}, nil
	}
	return Rule{}, fmt.Errorf("%q is not an IPv4 address or range, a port (443, 8000-9000/tcp) or a domain (example.com, *.example.com)", match)
}

func parsePorts(match string, m []string) (Rule, error) {
	lo, _ := strconv.Atoi(m[1])
	hi := lo
	if m[2] != "" {
		hi, _ = strconv.Atoi(m[2])
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return Rule{}, fmt.Errorf("%q: ports must be 1-65535, low to high", match)
	}
	r := Rule{Kind: KindPort, PortLo: uint16(lo), PortHi: uint16(hi), Proto: m[3]} //nolint:gosec // checked above
	r.Match = strconv.Itoa(lo)
	if hi != lo {
		r.Match += "-" + strconv.Itoa(hi)
	}
	if r.Proto != "" {
		r.Match += "/" + r.Proto
	}
	return r, nil
}

// parseIP reports ok when s looks like an address or range at all.
func parseIP(s string) (netip.Prefix, bool, error) {
	var pfx netip.Prefix
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return pfx, strings.ContainsAny(s, ".:"), errors.New("not a CIDR range")
		}
		pfx = p
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return pfx, strings.Contains(s, ":"), errors.New("not an IP address")
		}
		pfx = netip.PrefixFrom(a, a.BitLen())
	}
	switch {
	case !pfx.Addr().Is4():
		return pfx, true, errors.New("only IPv4 can be excluded (IPv6 flows carry no addresses)")
	case pfx.Bits() == 0:
		return pfx, true, errors.New("excludes every destination")
	case pfx.Masked() != pfx:
		return pfx, true, fmt.Errorf("host bits set, did you mean %s?", pfx.Masked())
	}
	return pfx, true, nil
}

// ID is the rule's stable identifier: it follows the match and container.
func ID(container, match string) string {
	sum := sha256.Sum256([]byte(container + "\x00" + match))
	return hex.EncodeToString(sum[:6])
}

// ID returns the rule's identifier.
func (r Rule) ID() string { return ID(r.Container, r.Match) }

// Global reports whether the rule applies to every container.
func (r Rule) Global() bool { return r.Container == "" }

// Matches reports whether the rule hides ev.
func (r Rule) Matches(ev *types.FlowEvent) bool {
	dst, _ := netip.ParseAddr(ev.DstIP)
	return r.matches(ev, dst)
}

func (r Rule) matches(ev *types.FlowEvent, dst netip.Addr) bool {
	if r.Container != "" && r.Container != ev.ContainerName {
		return false
	}
	if ev.Verdict == types.VerdictDrop && !r.HideBlocked {
		return false
	}
	switch r.Kind {
	case KindIP:
		return dst.IsValid() && r.Prefix.Contains(dst)
	case KindPort:
		return ev.DstPort >= r.PortLo && ev.DstPort <= r.PortHi && (r.Proto == "" || r.Proto == ev.Protocol)
	case KindDomain:
		name := strings.ToLower(ev.Name)
		if r.Wildcard {
			return strings.HasSuffix(name, "."+r.Domain)
		}
		return name == r.Domain
	}
	return false
}
