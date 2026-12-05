package docker

import (
	"os"
	"regexp"
)

var containerDirRe = regexp.MustCompile(`/containers/([0-9a-f]{64})/(?:hostname|hosts|resolv\.conf) `)

// SelfID returns the ID of the container this process runs in, read from
// the files Docker bind-mounts into it, or "" outside a container.
func SelfID() string {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	return selfID(b)
}

func selfID(mountinfo []byte) string {
	if m := containerDirRe.FindSubmatch(mountinfo); m != nil {
		return string(m[1])
	}
	return ""
}
