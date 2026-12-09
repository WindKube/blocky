package configsrc

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"blocky/internal/types"
)

// Target is a destination a policy can name: a name (the TLS SNI on tcp/443,
// or with Port 80 the HTTP Host on tcp/80), a destination port, or a flow to
// an IPv4 address, port and protocol. Allowing an IP target adds the address
// as a /32 CIDR rule, for every port; Port and Proto only tell whether the
// flow passes by its port anyway.
type Target struct {
	Domain string
	Port   int // for a domain: 0 or 443 (HTTPS), or 80 (HTTP)
	IP     netip.Addr
	Proto  string // tcp or udp, IP targets only
}

// NamedPort is the tcp port a domain target is matched on: 443 for the SNI,
// 80 for the HTTP Host.
func (t Target) NamedPort() int {
	if t.Port == 80 {
		return 80
	}
	return 443
}

// ParseTarget reads "domain:NAME", "domain:NAME:80", "port:N" or
// "ip:A.B.C.D:N/PROTO".
func ParseTarget(s string) (Target, error) {
	kind, v, _ := strings.Cut(s, ":")
	switch kind {
	case "domain":
		v, p, hasPort := strings.Cut(strings.ToLower(strings.TrimSpace(v)), ":")
		switch {
		case v == "":
		case !hasPort || p == "443":
			return Target{Domain: v}, nil
		case p == "80":
			return Target{Domain: v, Port: 80}, nil
		}
	case "port":
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
			return Target{Port: n}, nil
		}
	case "ip":
		v, proto, _ := strings.Cut(v, "/")
		ap, err := netip.ParseAddrPort(v)
		if err == nil && ap.Addr().Is4() && ap.Port() > 0 && (proto == "tcp" || proto == "udp") {
			return Target{IP: ap.Addr(), Port: int(ap.Port()), Proto: proto}, nil
		}
	}
	return Target{}, errors.New("target must be domain:NAME[:80], port:N or ip:A.B.C.D:N/tcp|udp")
}

func (t Target) String() string {
	switch {
	case t.Domain != "" && t.NamedPort() == 80:
		return "domain:" + t.Domain + ":80"
	case t.Domain != "":
		return "domain:" + t.Domain
	case t.IP.IsValid():
		return "ip:" + netip.AddrPortFrom(t.IP, uint16(t.Port)).String() + "/" + t.Proto //nolint:gosec // 1..65535
	}
	return "port:" + strconv.Itoa(t.Port)
}

// CIDR is the rule an IP target adds: the address as a /32.
func (t Target) CIDR() string { return netip.PrefixFrom(t.IP, 32).String() }

// Errors returned by Allow.
var (
	ErrModeChange = errors.New("this policy has no port list (DNS, HTTPS by name and CIDRs only); a port list must also name 53 and 443, so add ports on the Rules page")
	ErrDenied     = errors.New("denied by a broader deny rule (a wildcard name, a CIDR range or a port); change it on the Rules page")
)

// HasRules reports whether the object allows any domain, port or CIDR.
func (o Object) HasRules() bool { return len(o.Domains)+len(o.Ports)+len(o.CIDRs) > 0 }

// HasDeny reports whether the object denies any domain, port or CIDR.
func (o Object) HasDeny() bool { return len(o.DeniedDomains)+len(o.DeniedPorts)+len(o.DeniedCIDRs) > 0 }

// Enforced reports whether the object's allow rules drop traffic.
func (o Object) Enforced() bool { return o.HasRules() && !o.Observe }

// SameRules reports whether o and p compile to the same policy inputs.
func (o Object) SameRules(p Object) bool {
	return o.Observe == p.Observe && slices.Equal(o.Domains, p.Domains) && slices.Equal(o.Ports, p.Ports) &&
		slices.Equal(o.CIDRs, p.CIDRs) && slices.Equal(o.DeniedDomains, p.DeniedDomains) &&
		slices.Equal(o.DeniedPorts, p.DeniedPorts) && slices.Equal(o.DeniedCIDRs, p.DeniedCIDRs)
}

// Lists reports whether t is on the object's allow-list as its own entry. An
// IP target is listed only as its own /32, not by a wider range, and a
// domain only by its exact name, not by a wildcard.
func (o Object) Lists(t Target) bool {
	switch {
	case t.Domain != "":
		return slices.ContainsFunc(o.Domains, func(d string) bool { return strings.EqualFold(d, t.Domain) })
	case t.IP.IsValid():
		return slices.ContainsFunc(o.CIDRs, func(c string) bool { return sameCIDR(c, t.CIDR()) })
	}
	return slices.Contains(o.Ports, t.Port)
}

// nameMatches mirrors the datapath: "*.example.com" matches example.com and
// every name under it.
func nameMatches(rule, host string) bool {
	rule, host = strings.ToLower(strings.TrimSpace(rule)), strings.ToLower(host)
	if base, ok := strings.CutPrefix(rule, "*."); ok {
		return host == base || strings.HasSuffix(host, "."+base)
	}
	return rule == host
}

func anyName(rules []string, host string) bool {
	return slices.ContainsFunc(rules, func(r string) bool { return nameMatches(r, host) })
}

// prefix reads a CIDR rule as Object.Policy does: a bare address is a /32.
func prefix(s string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	return p, err == nil
}

func sameCIDR(a, b string) bool {
	pa, ok1 := prefix(a)
	pb, ok2 := prefix(b)
	return ok1 && ok2 && pa == pb
}

func inCIDRs(cidrs []string, ip netip.Addr) bool {
	return slices.ContainsFunc(cidrs, func(c string) bool {
		p, ok := prefix(c)
		return ok && p.Contains(ip)
	})
}

// Denies reports whether a deny rule drops a new flow to t, in any mode. A
// domain target is HTTPS (or HTTP, on port 80) to that name.
func (o Object) Denies(t Target) bool {
	switch {
	case t.Domain != "":
		return anyName(o.DeniedDomains, t.Domain) || slices.Contains(o.DeniedPorts, t.NamedPort())
	case t.IP.IsValid() && inCIDRs(o.DeniedCIDRs, t.IP):
		return true
	}
	return slices.Contains(o.DeniedPorts, t.Port)
}

// Rule names the deny entry that drops a new flow to t ("deny domain
// *.example.com", "deny cidr 10.0.0.0/8", "deny port 22") or the rule that
// lets it through ("domain example.com", "cidr 10.0.0.0/8", "port 443",
// "dns resolvers"), or "" when neither does or the object has no rules.
func (o Object) Rule(t Target) string {
	if r := o.denyRule(t); r != "" {
		return r
	}
	if !o.HasRules() {
		return ""
	}
	if t.IP.IsValid() {
		for _, c := range o.CIDRs {
			if p, ok := prefix(c); ok && p.Contains(t.IP) {
				return "cidr " + c
			}
		}
	}
	if !o.passesRules(t) {
		return ""
	}
	switch {
	case t.Domain != "" && len(o.Domains) > 0:
		i := slices.IndexFunc(o.Domains, func(d string) bool { return nameMatches(d, t.Domain) })
		return "domain " + o.Domains[i]
	case len(o.Ports) > 0 && t.Domain != "":
		return "port " + strconv.Itoa(t.NamedPort())
	case len(o.Ports) > 0:
		return "port " + strconv.Itoa(t.Port)
	}
	return "dns resolvers"
}

func (o Object) denyRule(t Target) string {
	if t.Domain != "" {
		if i := slices.IndexFunc(o.DeniedDomains, func(d string) bool { return nameMatches(d, t.Domain) }); i >= 0 {
			return "deny domain " + o.DeniedDomains[i]
		}
		if slices.Contains(o.DeniedPorts, t.NamedPort()) {
			return "deny port " + strconv.Itoa(t.NamedPort())
		}
		return ""
	}
	if t.IP.IsValid() {
		for _, c := range o.DeniedCIDRs {
			if p, ok := prefix(c); ok && p.Contains(t.IP) {
				return "deny cidr " + c
			}
		}
	}
	if slices.Contains(o.DeniedPorts, t.Port) {
		return "deny port " + strconv.Itoa(t.Port)
	}
	return ""
}

// RuleFor is Rule for the first of FlowTargets(ev) a rule lets through.
func (o Object) RuleFor(ev types.FlowEvent) string {
	for _, t := range FlowTargets(ev) {
		if r := o.Rule(t); r != "" {
			return r
		}
	}
	return ""
}

// FlowTargets lists what a policy could allow or block for ev: the name of
// an HTTPS (SNI) or HTTP (Host) flow, the destination port and IP of the
// others. A DNS flow gets both its queried name (for HTTPS to it) and port
// 53, which a port list gates, but not the resolver's IP. A flow with a name
// gets no IP target: a name rule covers every IP the name resolves to.
// Ingress gets none: it is never enforced.
func FlowTargets(ev types.FlowEvent) []Target {
	if ev.ContainerName == "" || !ValidName(ev.ContainerName) || ev.DstPort == 0 || ev.Ingress() {
		return nil
	}
	port := Target{Port: int(ev.DstPort)}
	web := ev.Protocol == "tcp" && (ev.DstPort == 443 || ev.DstPort == 80)
	named := web || ev.DstPort == 53
	t, err := ParseTarget("domain:" + ev.Name)
	if web && ev.DstPort == 80 {
		t.Port = 80
	}
	switch {
	case named && err == nil && ev.DstPort == 53:
		return []Target{t, port}
	case named && err == nil:
		return []Target{t}
	case ev.DstPort == 53:
		return []Target{port}
	}
	ip, err := netip.ParseAddr(ev.DstIP)
	if err == nil && ip.Is4() && !ip.IsUnspecified() && (ev.Protocol == "tcp" || ev.Protocol == "udp") {
		return []Target{port, {IP: ip, Port: port.Port, Proto: ev.Protocol}}
	}
	return []Target{port}
}

// Passes reports whether the rules let a new flow to t through, mirroring
// blocky_egress: a deny rule drops it, a CIDR rule allows any flow to its
// range, otherwise the port list (or, without one, DNS and HTTPS by name)
// decides. DNS in DNS+HTTPS mode is counted as passing: it is checked
// against the container's resolvers, which the object does not hold.
func (o Object) Passes(t Target) bool {
	switch {
	case o.Denies(t):
		return false
	case !o.HasRules():
		return true
	case t.IP.IsValid() && inCIDRs(o.CIDRs, t.IP):
		return true
	}
	return o.passesRules(t)
}

// passesRules is Passes without the CIDR and deny rules.
func (o Object) passesRules(t Target) bool {
	switch {
	case len(o.Ports) > 0 && t.Domain != "":
		return slices.Contains(o.Ports, t.NamedPort()) && (len(o.Domains) == 0 || anyName(o.Domains, t.Domain))
	case len(o.Ports) > 0 && t.IP.IsValid() && t.Proto == "tcp" && (t.Port == 443 || t.Port == 80) && len(o.Domains) > 0:
		return false // a flow without a name: the SNI or Host check drops it
	case len(o.Ports) > 0:
		return slices.Contains(o.Ports, t.Port)
	case t.Domain != "":
		return anyName(o.Domains, t.Domain)
	}
	return t.Port == 53
}

// undeny returns the object without t's own deny entry.
func (o Object) undeny(t Target) Object {
	switch {
	case t.Domain != "":
		o.DeniedDomains = slices.DeleteFunc(slices.Clone(o.DeniedDomains), func(d string) bool { return strings.EqualFold(d, t.Domain) })
	case t.IP.IsValid():
		o.DeniedCIDRs = slices.DeleteFunc(slices.Clone(o.DeniedCIDRs), func(c string) bool { return sameCIDR(c, t.CIDR()) })
	default:
		o.DeniedPorts = slices.DeleteFunc(slices.Clone(o.DeniedPorts), func(p int) bool { return p == t.Port })
	}
	return o
}

// Allow returns the object with t allowed: its own deny entry is removed,
// and t is added to the allow-list unless that already lets it through. A
// domain also needs its port (443, or 80 for HTTP) on a port list; an IP is
// added as a /32. An object
// with no rules becomes an observe-mode one: allowing one destination never
// starts blocking the others. A broader deny rule can't be lifted here.
func (o Object) Allow(t Target) (Object, error) {
	if o.Denies(t) {
		o = o.undeny(t)
		if o.Denies(t) {
			return o, ErrDenied
		}
		if o.Passes(t) {
			return o, nil
		}
	}
	if !o.HasRules() {
		o.Observe = true
	} else if o.Passes(t) {
		return o, nil
	}
	switch {
	case t.IP.IsValid():
		o.CIDRs = append(slices.Clone(o.CIDRs), t.CIDR())
	case t.Domain != "":
		if !o.Lists(t) {
			o.Domains = append(slices.Clone(o.Domains), t.Domain)
		}
		if len(o.Ports) > 0 && !slices.Contains(o.Ports, t.NamedPort()) {
			o.Ports = append(slices.Clone(o.Ports), t.NamedPort())
		}
	case len(o.Ports) == 0 && o.HasRules():
		return o, ErrModeChange
	default:
		o.Ports = append(slices.Clone(o.Ports), t.Port)
	}
	return o, nil
}

// Block returns the object with t blocked. On an enforced object an allow
// entry of its own is removed when that is enough (removing the last domain
// also removes the target's port, 443 or 80, which would otherwise pass any
// SNI or Host); otherwise, and in
// observe mode, t gets a deny entry: a domain by name, an IP as a /32 (every
// port), a port for every destination.
func (o Object) Block(t Target) (Object, error) {
	switch {
	case o.Denies(t):
		return o, nil
	case o.Enforced() && !o.Passes(t):
		return o, nil
	case o.Enforced() && o.Lists(t):
		if next := o.unlist(t); next.HasRules() && !next.Passes(t) {
			return next, nil
		}
	}
	switch {
	case t.Domain != "":
		o.DeniedDomains = append(slices.Clone(o.DeniedDomains), t.Domain)
	case t.IP.IsValid():
		o.DeniedCIDRs = append(slices.Clone(o.DeniedCIDRs), t.CIDR())
	default:
		o.DeniedPorts = append(slices.Clone(o.DeniedPorts), t.Port)
	}
	return o, nil
}

// unlist returns the object without t's own allow entry.
func (o Object) unlist(t Target) Object {
	switch {
	case t.IP.IsValid():
		o.CIDRs = slices.DeleteFunc(slices.Clone(o.CIDRs), func(c string) bool { return sameCIDR(c, t.CIDR()) })
		return o
	case t.Domain != "":
		o.Domains = slices.DeleteFunc(slices.Clone(o.Domains), func(d string) bool { return strings.EqualFold(d, t.Domain) })
		if len(o.Domains) > 0 {
			return o
		}
		t = Target{Port: t.NamedPort()}
	}
	o.Ports = slices.DeleteFunc(slices.Clone(o.Ports), func(p int) bool { return p == t.Port })
	return o
}
