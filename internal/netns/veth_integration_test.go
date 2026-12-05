//go:build linux && integration

package netns_test

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"blocky/internal/netns"
)

func run(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func TestFindHostVeths(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	ns := fmt.Sprintf("blkn%d", os.Getpid())
	sfx := ns[4:]
	run(t, "ip", "netns", "add", ns)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	for _, n := range []string{"a", "b"} {
		run(t, "ip", "link", "add", "h"+n+sfx, "type", "veth", "peer", "name", "c"+n+sfx, "netns", ns)
		t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "h"+n+sfx).Run() })
	}
	// A veth pair with both ends inside is not a way out of the netns.
	run(t, "ip", "netns", "exec", ns, "ip", "link", "add", "x"+sfx, "type", "veth", "peer", "name", "y"+sfx)

	sleep := exec.Command("ip", "netns", "exec", ns, "sleep", "60")
	if err := sleep.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sleep.Process.Kill(); _ = sleep.Wait() })
	pid := sleep.Process.Pid
	// ip netns exec execs sleep in place; wait until it is in the netns.
	for i := 0; i < 50; i++ {
		if l, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); strings.HasSuffix(l, "/sleep") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	var want []int
	for _, n := range []string{"a", "b"} {
		i, err := net.InterfaceByName("h" + n + sfx)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, i.Index)
	}
	got, err := netns.FindHostVeths(pid)
	slices.Sort(got)
	slices.Sort(want)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("FindHostVeths = %v, %v; want %v", got, err, want)
	}

	run(t, "ip", "netns", "exec", ns, "ip", "link", "add", "m"+sfx, "link", "x"+sfx, "type", "macvlan")
	if _, err := netns.FindHostVeths(pid); !errors.Is(err, netns.ErrUnfilterable) {
		t.Errorf("with a macvlan: err = %v, want ErrUnfilterable", err)
	}
	if _, err := netns.FindHostVeths(os.Getpid()); !errors.Is(err, netns.ErrUnfilterable) {
		t.Errorf("host netns: err = %v, want ErrUnfilterable", err)
	}
}
