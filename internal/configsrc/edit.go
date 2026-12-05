package configsrc

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Target is a destination a policy can name: a TLS SNI name (on tcp/443) or
// a destination port. Policies hold no IP rules, so an IP is never a target.
type Target struct {
	Domain string
	Port   int
}

// ParseTarget reads "domain:NAME" or "port:N".
func ParseTarget(s string) (Target, error) {
	kind, v, _ := strings.Cut(s, ":")
	switch kind {
	case "domain":
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			return Target{Domain: v}, nil
		}
	case "port":
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
			return Target{Port: n}, nil
		}
	}
	return Target{}, errors.New("target must be domain:NAME or port:N")
}

func (t Target) String() string {
	if t.Domain != "" {
		return "domain:" + t.Domain
	}
	return "port:" + strconv.Itoa(t.Port)
}

// Errors returned by Allow and Block.
var (
	ErrModeChange = errors.New("this policy allows only DNS and HTTPS; a port list must also name 53 and 443, so add ports on the Rules page")
	ErrLastRule   = errors.New("removing the last rule would make the policy observe-only and allow everything; delete the policy on the Rules page instead")
	ErrNotListed  = errors.New("allowed by a broader rule (a port, or DNS to the container's resolvers), not by this entry; narrow the policy on the Rules page")
	ErrNoRules    = errors.New("nothing is enforced yet, so there is nothing to remove; allow what the container needs, then switch the policy to enforce on the Rules page")
)

// HasRules reports whether the object lists any domain or port.
func (o Object) HasRules() bool { return len(o.Domains)+len(o.Ports) > 0 }

// Enforced reports whether the object's rules drop traffic.
func (o Object) Enforced() bool { return o.HasRules() && !o.Observe }

// SameRules reports whether o and p compile to the same policy inputs.
func (o Object) SameRules(p Object) bool {
	return o.Observe == p.Observe && slices.Equal(o.Domains, p.Domains) && slices.Equal(o.Ports, p.Ports)
}

// Lists reports whether t is on the object's allow-list.
func (o Object) Lists(t Target) bool {
	if t.Domain != "" {
		return slices.ContainsFunc(o.Domains, func(d string) bool { return strings.EqualFold(d, t.Domain) })
	}
	return slices.Contains(o.Ports, t.Port)
}

// Passes reports whether the rules let a new flow to t through, mirroring
// blocky_egress. DNS in DNS+HTTPS mode is counted as passing: it is checked
// against the container's resolvers, which the object does not hold.
func (o Object) Passes(t Target) bool {
	switch {
	case !o.HasRules():
		return true
	case len(o.Ports) > 0 && t.Domain != "":
		return slices.Contains(o.Ports, 443) && (len(o.Domains) == 0 || o.Lists(t))
	case len(o.Ports) > 0:
		return o.Lists(t)
	case t.Domain != "":
		return o.Lists(t)
	}
	return t.Port == 53
}

// Allow returns the object with t added. A domain also needs 443 on a port
// list. An object with no rules becomes an observe-mode one: allowing one
// destination never starts blocking the others.
func (o Object) Allow(t Target) (Object, error) {
	if !o.HasRules() {
		o.Observe = true
	} else if o.Passes(t) {
		return o, nil
	}
	switch {
	case t.Domain != "":
		if !o.Lists(t) {
			o.Domains = append(slices.Clone(o.Domains), t.Domain)
		}
		if len(o.Ports) > 0 && !slices.Contains(o.Ports, 443) {
			o.Ports = append(slices.Clone(o.Ports), 443)
		}
	case len(o.Domains) > 0 && len(o.Ports) == 0:
		return o, ErrModeChange
	default:
		o.Ports = append(slices.Clone(o.Ports), t.Port)
	}
	return o, nil
}

// Block returns the object with t removed. Removing the last domain also
// removes 443, which would otherwise pass any SNI. An enforced object is
// never emptied, since no rules means allow everything.
func (o Object) Block(t Target) (Object, error) {
	switch {
	case !o.HasRules():
		return o, ErrNoRules
	case !o.Passes(t):
		return o, nil
	case !o.Lists(t):
		return o, ErrNotListed
	}
	if t.Domain != "" {
		o.Domains = slices.DeleteFunc(slices.Clone(o.Domains), func(d string) bool { return strings.EqualFold(d, t.Domain) })
		if len(o.Domains) == 0 {
			t = Target{Port: 443}
		}
	}
	if t.Port != 0 {
		o.Ports = slices.DeleteFunc(slices.Clone(o.Ports), func(p int) bool { return p == t.Port })
	}
	if !o.Observe && !o.HasRules() {
		return o, ErrLastRule
	}
	return o, nil
}
