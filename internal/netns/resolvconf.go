package netns

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
)

// MaxResolvers caps the DNS servers allowed per container (resolv.conf
// itself honours three).
const MaxResolvers = 8

// dockerEmbeddedDNS is the resolver Docker puts in containers on user-defined
// networks. It lives inside the container's netns; its upstream queries leave
// through the veth to the servers listed in the "# ExtServers:" comment.
var dockerEmbeddedDNS = netip.MustParseAddr("127.0.0.11")

// Resolvers returns the IPv4 DNS servers a container's queries leave its
// netns for, read from its /etc/resolv.conf.
func Resolvers(pid int) ([]netip.Addr, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid pid %d", pid)
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/root/etc/resolv.conf", pid))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, err
	}
	return parseResolvConf(data), nil
}

// parseResolvConf keeps non-loopback IPv4 nameservers. Loopback servers never
// cross the veth, except that Docker's embedded DNS forwards to its
// ExtServers from the container's netns; "host(...)" ExtServers are queried
// from the host's netns and are skipped too.
func parseResolvConf(data []byte) []netip.Addr {
	var servers, ext []netip.Addr
	embedded := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if rest, ok := strings.CutPrefix(line, "# ExtServers:"); ok {
			rest = strings.Trim(strings.TrimSpace(rest), "[]")
			for _, tok := range strings.Fields(rest) {
				if a, err := netip.ParseAddr(tok); err == nil {
					ext = append(ext, a)
				}
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		if a == dockerEmbeddedDNS {
			embedded = true
		}
		servers = append(servers, a)
	}
	if embedded {
		servers = append(servers, ext...)
	}
	var out []netip.Addr
	for _, a := range servers {
		a = a.Unmap()
		if !a.Is4() || a.IsLoopback() || a.IsUnspecified() {
			continue
		}
		dup := false
		for _, o := range out {
			dup = dup || o == a
		}
		if !dup && len(out) < MaxResolvers {
			out = append(out, a)
		}
	}
	return out
}
