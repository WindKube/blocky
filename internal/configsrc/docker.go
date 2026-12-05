package configsrc

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"sync"

	"blocky/internal/docker"
	"blocky/internal/policy"
)

// DockerLabels exposes blocky.* container labels as read-only objects. It
// does not talk to Docker itself: the reconciler, which already lists
// containers and follows the event stream, feeds it via Set/Upsert/Remove.
type DockerLabels struct {
	mu      sync.RWMutex
	byID    map[string]Object
	changed func()
}

// NewDockerLabels returns an empty Docker label source.
func NewDockerLabels() *DockerLabels {
	return &DockerLabels{byID: map[string]Object{}}
}

// Origin implements Source.
func (d *DockerLabels) Origin() Origin { return OriginDocker }

// Load implements Source.
func (d *DockerLabels) Load(context.Context) ([]Object, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]Object, 0, len(d.byID))
	for _, o := range d.byID {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Watch implements Source.
func (d *DockerLabels) Watch(_ context.Context, changed func()) error {
	d.mu.Lock()
	d.changed = changed
	d.mu.Unlock()
	return nil
}

// Set replaces the full set of known containers.
func (d *DockerLabels) Set(cs []docker.Container) {
	next := map[string]Object{}
	for _, c := range cs {
		if o, ok := FromLabels(c); ok {
			next[c.ID] = o
		}
	}
	d.update(func(m map[string]Object) map[string]Object { return next })
}

// Upsert records a started or updated container.
func (d *DockerLabels) Upsert(c docker.Container) {
	d.update(func(m map[string]Object) map[string]Object {
		if o, ok := FromLabels(c); ok {
			m[c.ID] = o
		} else {
			delete(m, c.ID)
		}
		return m
	})
}

// Remove forgets a container that died or was destroyed.
func (d *DockerLabels) Remove(id string) {
	d.update(func(m map[string]Object) map[string]Object {
		delete(m, id)
		return m
	})
}

func (d *DockerLabels) update(fn func(map[string]Object) map[string]Object) {
	d.mu.Lock()
	before := make(map[string]Object, len(d.byID))
	for k, v := range d.byID {
		before[k] = v
	}
	d.byID = fn(d.byID)
	changed := d.changed
	diff := !reflect.DeepEqual(before, d.byID)
	d.mu.Unlock()
	if diff && changed != nil {
		changed()
	}
}

// FromLabels builds an object from a container's blocky.* labels. ok is
// false when the container has not opted in with blocky.enabled.
func FromLabels(c docker.Container) (Object, bool) {
	if !policy.IsEnabled(c.Labels[policy.LabelKeyEnabled]) {
		return Object{}, false
	}
	o := Object{Name: c.Name, Origin: OriginDocker, Ref: shortID(c.ID)}
	for _, d := range strings.Split(c.Labels[policy.LabelKeyDomains], ",") {
		if d = strings.TrimSpace(d); d != "" {
			o.Domains = append(o.Domains, d)
			if strings.Contains(d, "*") {
				o.Error = policy.LabelKeyDomains + ": " + ErrWildcard.Error()
			}
		}
	}
	ports, err := policy.ParsePorts(c.Labels[policy.LabelKeyPorts])
	if err != nil && o.Error == "" {
		o.Error = policy.LabelKeyPorts + ": " + err.Error()
	}
	for _, p := range ports {
		o.Ports = append(o.Ports, int(p))
	}
	cidrs := strings.Split(c.Labels[policy.LabelKeyCIDRs], ",")
	if o.CIDRs, err = policy.ParseCIDRs(cidrs); err != nil && o.Error == "" {
		o.Error = policy.LabelKeyCIDRs + ": " + err.Error()
	}
	return o, true
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
