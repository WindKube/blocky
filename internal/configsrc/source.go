// Package configsrc merges per-container policy objects from pluggable
// sources (Docker labels, a YAML file, the dashboard, the REST API) into one
// effective configuration and enforces which source may change which object.
package configsrc

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"blocky/internal/policy"
	"blocky/internal/types"
)

// Origin names the source an object came from.
type Origin string

// Origins, listed in precedence order (see Precedence).
const (
	OriginDocker Origin = "docker"
	OriginFile   Origin = "file"
	OriginAPI    Origin = "api"
	OriginUI     Origin = "ui"
)

// Precedence orders origins from highest to lowest. When several sources
// define an object with the same name, the highest one wins as a whole (no
// field-level merging) and the others are reported as shadowed.
var Precedence = []Origin{OriginDocker, OriginFile, OriginAPI, OriginUI}

func rank(o Origin) int {
	for i, p := range Precedence {
		if p == o {
			return i
		}
	}
	return -1
}

// Object is one container's policy as declared by a source. Name is the
// Docker container name the policy applies to.
type Object struct {
	Name    string   `json:"name" yaml:"container"`
	Domains []string `json:"allowed_https_domains,omitempty" yaml:"allowed-https-domains"`
	Ports   []int    `json:"allowed_ports,omitempty" yaml:"allowed-ports"`
	CIDRs   []string `json:"allowed_cidrs,omitempty" yaml:"allowed-cidrs"`
	// Denied entries beat every allowed one, in observe mode too.
	DeniedDomains []string `json:"denied_https_domains,omitempty" yaml:"denied-https-domains"`
	DeniedPorts   []int    `json:"denied_ports,omitempty" yaml:"denied-ports"`
	DeniedCIDRs   []string `json:"denied_cidrs,omitempty" yaml:"denied-cidrs"`
	// Observe keeps the allow rules from being enforced: every flow that no
	// deny rule matches is allowed and the dashboard shows which ones the
	// allow rules would block.
	Observe bool   `json:"observe,omitempty" yaml:"observe"`
	Origin  Origin `json:"origin" yaml:"-"`
	// Ref locates the object inside its source: a file path or a container ID.
	Ref string `json:"ref,omitempty" yaml:"-"`
	// Error is set when the object cannot be compiled into a policy.
	Error string `json:"error,omitempty" yaml:"-"`
}

// Policy compiles the object with the same rules the Docker labels use. An
// object with no allow rules is observe-only, as is one with Observe; its
// deny rules are enforced either way.
func (o Object) Policy(maxRules int) (types.Policy, error) {
	if o.Error != "" {
		return types.Policy{}, errors.New(o.Error)
	}
	p, err := policy.ParseDomains(strings.Join(o.Domains, ","), maxRules)
	if err != nil {
		return types.Policy{}, err
	}
	deny, err := policy.ParseDomains(strings.Join(o.DeniedDomains, ","), maxRules)
	if err != nil {
		return types.Policy{}, fmt.Errorf("denied: %w", err)
	}
	p.DenyExact, p.DenySuffix = deny.Exact, deny.Suffix
	if p.Ports, err = parsePorts(o.Ports); err != nil {
		return types.Policy{}, err
	}
	if p.DenyPorts, err = parsePorts(o.DeniedPorts); err != nil {
		return types.Policy{}, fmt.Errorf("denied: %w", err)
	}
	if p.CIDRs, err = policy.ParseCIDRs(o.CIDRs); err != nil {
		return types.Policy{}, err
	}
	if p.DenyCIDRs, err = policy.ParseCIDRs(o.DeniedCIDRs); err != nil {
		return types.Policy{}, fmt.Errorf("denied: %w", err)
	}
	p.Observe = o.Observe || !p.HasRules()
	return p, nil
}

func parsePorts(ns []int) ([]uint16, error) {
	ports := make([]string, len(ns))
	for i, n := range ns {
		ports[i] = strconv.Itoa(n)
	}
	return policy.ParsePorts(strings.Join(ports, ","))
}

var nameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

// ValidName reports whether name is a valid Docker container name.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// Source supplies objects of a single origin.
type Source interface {
	Origin() Origin
	// Load returns the source's current objects.
	Load(ctx context.Context) ([]Object, error)
	// Watch registers changed, to be called whenever the source changes on
	// its own (not through Put/Delete), until ctx is done. It must return
	// promptly; long-running watchers start their own goroutine.
	Watch(ctx context.Context, changed func()) error
}

// Writer is a Source whose objects can be changed through the Store.
type Writer interface {
	Source
	Put(ctx context.Context, o Object) error
	Delete(ctx context.Context, name string) error
}
