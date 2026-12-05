// Package docker wraps the Docker SDK with a small interface tailored to blocky.
//
// Only three operations are needed:
//   - List currently running containers (used at startup to seed the reconciler)
//   - Inspect a single container by ID (used to read labels + PID for netns lookup)
//   - Stream container start/die/destroy/update events
package docker

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/events"
	"github.com/docker/docker/api/types/filters"
	dockerclient "github.com/docker/docker/client"
)

// Client is the blocky-facing API surface. Tests implement this with fakes.
type Client interface {
	List(ctx context.Context) ([]Container, error)
	Inspect(ctx context.Context, id string) (Container, error)
	Events(ctx context.Context) (<-chan Event, <-chan error)
	Pause(ctx context.Context, id string) error
	Unpause(ctx context.Context, id string) error
	Close() error
}

// Container is the slice of Docker info blocky needs.
type Container struct {
	ID      string
	Name    string
	Image   string
	PID     int
	Labels  map[string]string
	Status  string // running|paused|exited|...
	Created time.Time
	// NetworkMode is HostConfig.NetworkMode: bridge, host, none, container:<id>
	// or a network name.
	NetworkMode string
	// ExposedPorts are Config.ExposedPorts ("80/tcp"), sorted; published
	// ports are always among them.
	ExposedPorts []string
	// IPs are the container's IPv4 addresses on its Docker networks.
	IPs []string
}

// Event is a container lifecycle transition we care about.
type Event struct {
	Action string // start|unpause|die|destroy|update|network-connect|network-disconnect
	ID     string
	Name   string
	Labels map[string]string
}

type sdkClient struct {
	c *dockerclient.Client
}

// New connects to dockerHost (e.g. "unix:///var/run/docker.sock").
func New(dockerHost string) (Client, error) {
	c, err := dockerclient.NewClientWithOpts(
		dockerclient.WithHost(dockerHost),
		dockerclient.WithAPIVersionNegotiation(),
	)
	if err != nil {
		return nil, fmt.Errorf("docker client: %w", err)
	}
	return &sdkClient{c: c}, nil
}

func (s *sdkClient) Close() error { return s.c.Close() }

func (s *sdkClient) List(ctx context.Context) ([]Container, error) {
	cs, err := s.c.ContainerList(ctx, container.ListOptions{All: false})
	if err != nil {
		return nil, fmt.Errorf("container list: %w", err)
	}
	out := make([]Container, 0, len(cs))
	for _, c := range cs {
		full, err := s.Inspect(ctx, c.ID)
		if err != nil {
			// Container may have died between list and inspect; skip.
			continue
		}
		out = append(out, full)
	}
	return out, nil
}

func (s *sdkClient) Inspect(ctx context.Context, id string) (Container, error) {
	info, err := s.c.ContainerInspect(ctx, id)
	if err != nil {
		return Container{}, fmt.Errorf("inspect %s: %w", id, err)
	}
	name := strings.TrimPrefix(info.Name, "/")
	var created time.Time
	if info.Created != "" {
		// Docker emits RFC3339Nano; ignore parse errors so a malformed value
		// just leaves Created zero.
		created, _ = time.Parse(time.RFC3339Nano, info.Created)
	}
	image := ""
	if info.Config != nil {
		image = info.Config.Image
	}
	var exposed []string
	if info.Config != nil {
		for p := range info.Config.ExposedPorts {
			exposed = append(exposed, string(p))
		}
		slices.Sort(exposed)
	}
	networkMode := ""
	if info.HostConfig != nil {
		networkMode = string(info.HostConfig.NetworkMode)
	}
	var ips []string
	if info.NetworkSettings != nil {
		for _, n := range info.NetworkSettings.Networks {
			if n != nil && n.IPAddress != "" {
				ips = append(ips, n.IPAddress)
			}
		}
	}
	return Container{
		ID:           info.ID,
		Name:         name,
		Image:        image,
		PID:          info.State.Pid,
		Labels:       info.Config.Labels,
		Status:       info.State.Status,
		Created:      created,
		NetworkMode:  networkMode,
		ExposedPorts: exposed,
		IPs:          ips,
	}, nil
}

// IsNotFound reports whether err says the container does not exist.
func IsNotFound(err error) bool { return cerrdefs.IsNotFound(err) }

func (s *sdkClient) Pause(ctx context.Context, id string) error {
	if err := s.c.ContainerPause(ctx, id); err != nil {
		return fmt.Errorf("pause %s: %w", id, err)
	}
	return nil
}

func (s *sdkClient) Unpause(ctx context.Context, id string) error {
	if err := s.c.ContainerUnpause(ctx, id); err != nil {
		return fmt.Errorf("unpause %s: %w", id, err)
	}
	return nil
}

func (s *sdkClient) Events(ctx context.Context) (<-chan Event, <-chan error) {
	out := make(chan Event, 32)
	errCh := make(chan error, 1)

	f := filters.NewArgs()
	f.Add("type", "container")
	f.Add("event", "start")
	f.Add("event", "unpause")
	f.Add("event", "die")
	f.Add("event", "destroy")
	f.Add("event", "update")
	f.Add("type", "network")
	f.Add("event", "connect")
	f.Add("event", "disconnect")

	go func() {
		defer close(out)
		defer close(errCh)

		msgs, errs := s.c.Events(ctx, events.ListOptions{Filters: f})
		for {
			select {
			case <-ctx.Done():
				return
			case m, ok := <-msgs:
				if !ok {
					return
				}
				ev := Event{
					Action: string(m.Action),
					ID:     m.Actor.ID,
					Name:   m.Actor.Attributes["name"],
					Labels: m.Actor.Attributes,
				}
				if m.Type == events.NetworkEventType {
					if m.Action != events.ActionConnect && m.Action != events.ActionDisconnect {
						continue
					}
					ev = Event{Action: "network-" + string(m.Action), ID: m.Actor.Attributes["container"]}
				}
				select {
				case out <- ev:
				case <-ctx.Done():
					return
				}
			case e, ok := <-errs:
				if !ok || e == nil {
					return
				}
				errCh <- e
				return
			}
		}
	}()
	return out, errCh
}
