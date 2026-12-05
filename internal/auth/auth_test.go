package auth

import (
	"os"
	"path/filepath"
	"testing"

	"blocky/internal/config"
	"golang.org/x/crypto/bcrypt"
)

func TestTokenKey(t *testing.T) {
	dir := t.TempDir()
	hash, err := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{DataDir: dir, AdminUsername: "admin", AdminPasswordHash: string(hash)}
	token := func(cfg config.Config) string {
		t.Helper()
		a, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return a.Token()
	}

	first := token(cfg)
	fi, err := os.Stat(filepath.Join(dir, KeyFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if token(cfg) != first {
		t.Error("token changed across restarts")
	}
	other := cfg
	other.DataDir = t.TempDir()
	if token(other) == first {
		t.Error("token does not depend on the key: the hash alone would be enough to compute it")
	}
	changed, _ := bcrypt.GenerateFromPassword([]byte("new"), bcrypt.MinCost)
	cfg.AdminPasswordHash = string(changed)
	if token(cfg) == first {
		t.Error("changing the password did not revoke the token")
	}
	if err := os.Remove(filepath.Join(dir, KeyFile)); err != nil {
		t.Fatal(err)
	}
	cfg.AdminPasswordHash = string(hash)
	if token(cfg) == first {
		t.Error("deleting the key file did not revoke the token")
	}
}

func TestDisabled(t *testing.T) {
	a, err := New(config.Config{})
	if err != nil || a.Enabled() || !a.Verify("", "") {
		t.Errorf("New without admin = %v, %v", a, err)
	}
}
