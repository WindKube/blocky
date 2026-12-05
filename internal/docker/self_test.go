package docker

import "testing"

func TestSelfID(t *testing.T) {
	id := "3f1c2a7e9b0d4c6f8a1e2d3c4b5a69788796a5b4c3d2e1f0a9b8c7d6e5f4a3b2"
	in := "1268 1250 0:43 / / rw,relatime - overlay overlay rw\n" +
		"1290 1268 259:2 /var/lib/docker/containers/" + id + "/resolv.conf /etc/resolv.conf rw,relatime - ext4 /dev/root rw\n"
	if got := selfID([]byte(in)); got != id {
		t.Fatalf("selfID = %q", got)
	}
	if got := selfID([]byte("22 1 259:2 / / rw - ext4 /dev/root rw\n")); got != "" {
		t.Fatalf("selfID on the host = %q", got)
	}
}
