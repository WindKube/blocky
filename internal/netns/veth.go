// Package netns finds the host-side veth peers of a container's interfaces.
//
// Discovery is done from a goroutine locked to a single OS thread, so the
// thread's netns swap stays scoped to that thread.
package netns

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// ErrUnfilterable is returned for a container with an interface whose
// traffic does not cross a host-side veth (macvlan, ipvlan, ...), or that
// shares the host's network namespace.
var ErrUnfilterable = errors.New("interface cannot be filtered")

// FindHostVeths returns the host-side ifindex of every veth in the network
// namespace of pid whose peer is in the host namespace. Loopback, veth
// pairs inside the container and virtual interfaces whose traffic leaves
// through a veth (tun, wireguard, ...) are ignored.
func FindHostVeths(pid int) ([]int, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid pid %d", pid)
	}
	type result struct {
		ifindexes []int
		err       error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		ifindexes, err := hostVeths(pid)
		done <- result{ifindexes, err}
	}()
	r := <-done
	if r.err != nil {
		return nil, fmt.Errorf("find host veths for pid %d: %w", pid, r.err)
	}
	return r.ifindexes, nil
}

func hostVeths(pid int) ([]int, error) {
	host, err := netns.Get()
	if err != nil {
		return nil, fmt.Errorf("get host netns: %w", err)
	}
	defer func() { _ = host.Close() }()
	target, err := netns.GetFromPid(pid)
	if err != nil {
		return nil, fmt.Errorf("get netns: %w", err)
	}
	defer func() { _ = target.Close() }()
	if host.Equal(target) {
		return nil, fmt.Errorf("%w: host network namespace", ErrUnfilterable)
	}
	if err := netns.Set(target); err != nil {
		return nil, fmt.Errorf("enter netns: %w", err)
	}
	defer func() { _ = netns.Set(host) }()

	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	// The id this namespace knows the host namespace by; a veth whose peer
	// is in the host carries it as its link netnsid. Read it after the link
	// dump, which is what allocates it.
	hostID, err := netlink.GetNetNsIdByFd(int(host))
	if err != nil {
		return nil, fmt.Errorf("host netnsid: %w", err)
	}
	var out []int
	for _, l := range links {
		a := l.Attrs()
		switch l.Type() {
		case "veth":
			switch {
			case a.NetNsID == -1:
				// Both ends in the container: its traffic leaves through
				// another veth.
			case a.NetNsID != hostID || hostID < 0 || a.ParentIndex == 0:
				return nil, fmt.Errorf("%w: peer of %s is not in the host namespace", ErrUnfilterable, a.Name)
			default:
				out = append(out, a.ParentIndex)
			}
		case "macvlan", "macvtap", "ipvlan", "ipvtap":
			return nil, fmt.Errorf("%w: %s is %s", ErrUnfilterable, a.Name, l.Type())
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no veth found")
	}
	return out, nil
}
