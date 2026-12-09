package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadSettingsFromFileAndEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocky.yaml")
	doc := "settings:\n  lock-api-objects: true\n  scope: all\n  admin:\n    username: admin\n    password: from-file\ncontainers:\n  - container: web\n"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.LockAPIObjects || cfg.Scope != ScopeAll || cfg.AdminUsername != "admin" || cfg.AdminPassword != "from-file" || cfg.ConfigFile != path {
		t.Errorf("file settings = %+v", cfg)
	}

	t.Setenv("BLOCKY_LOCK_API_OBJECTS", "false")
	t.Setenv("BLOCKY_SCOPE", "labeled")
	t.Setenv("BLOCKY_ADMIN_PASSWORD", "from-env")
	if cfg, err = Load(path); err != nil {
		t.Fatal(err)
	}
	if cfg.LockAPIObjects || cfg.Scope != ScopeLabeled || cfg.AdminPassword != "from-env" {
		t.Errorf("env must win over the file: %+v", cfg)
	}
}

func TestEnvAdminSecretReplacesFileSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocky.yaml")
	doc := "settings:\n  admin:\n    username: admin\n    password-hash: \"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy\"\n"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BLOCKY_ADMIN_PASSWORD", "from-env")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminPassword != "from-env" || cfg.AdminPasswordHash != "" {
		t.Errorf("env password over file hash: password=%q hash=%q", cfg.AdminPassword, cfg.AdminPasswordHash)
	}
}

func TestLoadRejectsBadAdminSettings(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"password without user": {"BLOCKY_ADMIN_PASSWORD": "x"},
		"user without password": {"BLOCKY_ADMIN_USERNAME": "admin"},
		"both secrets":          {"BLOCKY_ADMIN_USERNAME": "admin", "BLOCKY_ADMIN_PASSWORD": "x", "BLOCKY_ADMIN_PASSWORD_HASH": "$2a$10$abc"},
		"hash not bcrypt":       {"BLOCKY_ADMIN_USERNAME": "admin", "BLOCKY_ADMIN_PASSWORD_HASH": "plaintext"},
	} {
		t.Run(name, func(t *testing.T) {
			for k, v := range env {
				t.Setenv(k, v)
			}
			_, err := Load("")
			if err == nil {
				t.Fatal("Load succeeded")
			}
			if strings.Contains(err.Error(), "plaintext") {
				t.Errorf("error leaks the secret: %v", err)
			}
		})
	}
}

func TestScopeDefaultsToLabeled(t *testing.T) {
	cfg, err := Load("")
	if err != nil || cfg.Scope != ScopeLabeled {
		t.Fatalf("Scope = %q, err = %v", cfg.Scope, err)
	}
	t.Setenv("BLOCKY_SCOPE", "everything")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted an unknown scope")
	}
}

func TestScopeSelectedObserveList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocky.yaml")
	doc := "settings:\n  scope: selected\n  observe: [atlantis, \" /db \", \"\"]\n"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Scope != ScopeSelected || strings.Join(cfg.Observe, ",") != "atlantis,db" {
		t.Errorf("file settings: scope %q, observe %q", cfg.Scope, cfg.Observe)
	}

	t.Setenv("BLOCKY_OBSERVE", "web,api")
	if cfg, err = Load(path); err != nil || strings.Join(cfg.Observe, ",") != "web,api" {
		t.Errorf("env must win over the file: observe %q, err %v", cfg.Observe, err)
	}

	t.Setenv("BLOCKY_SCOPE", "all")
	if _, err := Load(path); err == nil {
		t.Error("Load accepted an observe list outside scope selected")
	}
	t.Setenv("BLOCKY_OBSERVE", "")
	if cfg, err = Load(""); err != nil || len(cfg.Observe) != 0 {
		t.Errorf("empty BLOCKY_OBSERVE: observe %q, err %v", cfg.Observe, err)
	}
}

func TestHistoryRetention(t *testing.T) {
	cfg, err := Load("")
	if err != nil || cfg.HistoryRetention != DefaultHistoryRetention {
		t.Fatalf("default retention = %v, err = %v", cfg.HistoryRetention, err)
	}
	path := filepath.Join(t.TempDir(), "blocky.yaml")
	if err := os.WriteFile(path, []byte("settings:\n  history-retention: 72h\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err = Load(path); err != nil || cfg.HistoryRetention != 72*time.Hour {
		t.Fatalf("file retention = %v, err = %v", cfg.HistoryRetention, err)
	}
	t.Setenv("BLOCKY_HISTORY_RETENTION", "24h")
	if cfg, err = Load(path); err != nil || cfg.HistoryRetention != 24*time.Hour {
		t.Fatalf("env retention = %v, err = %v", cfg.HistoryRetention, err)
	}
	t.Setenv("BLOCKY_HISTORY_RETENTION", "5m")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted a retention under 1h")
	}
}
