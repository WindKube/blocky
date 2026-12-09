// Package config loads all runtime configuration from environment variables.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"blocky/internal/policy"
	"github.com/caarlos0/env/v11"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

// Config holds blocky daemon and client configuration.
type Config struct {
	APIAddr              string `env:"BLOCKY_API_ADDR" envDefault:"127.0.0.1:8080"`
	LogLevel             string `env:"BLOCKY_LOG_LEVEL" envDefault:"info"`
	LogFormat            string `env:"BLOCKY_LOG_FORMAT" envDefault:"json"`
	DockerHost           string `env:"BLOCKY_DOCKER_HOST" envDefault:"unix:///var/run/docker.sock"`
	MaxRulesPerContainer int    `env:"BLOCKY_MAX_RULES_PER_CONTAINER" envDefault:"16"`
	CTMapSize            uint32 `env:"BLOCKY_CT_MAP_SIZE" envDefault:"16384"`
	// BPFPinDir keeps BPF maps and links across restarts; empty disables.
	BPFPinDir            string `env:"BLOCKY_BPF_PIN_DIR" envDefault:"/sys/fs/bpf/blocky"`
	DNSCachePerContainer int    `env:"BLOCKY_DNS_CACHE_PER_CONTAINER" envDefault:"1024"`
	// FlowCacheSize bounds the in-memory ring of recent flow events. The
	// /v1/flows endpoint and dashboard WS replay read from it; at 5000
	// entries memory cost is roughly 1.3 MB.
	FlowCacheSize int `env:"BLOCKY_FLOW_CACHE_SIZE" envDefault:"5000"`
	// The connection graph keeps at most GraphMaxEdges edges, folds a
	// container's destinations beyond GraphMaxDestPerContainer into one
	// "other" node, and forgets edges idle for GraphRetention.
	GraphMaxEdges            int           `env:"BLOCKY_GRAPH_MAX_EDGES" envDefault:"20000"`
	GraphMaxDestPerContainer int           `env:"BLOCKY_GRAPH_MAX_DEST_PER_CONTAINER" envDefault:"1000"`
	GraphRetention           time.Duration `env:"BLOCKY_GRAPH_RETENTION" envDefault:"24h"`
	// HistoryMaxDestPerContainer caps the destinations the traffic history
	// keeps per container; the rest are counted as "other destinations".
	HistoryMaxDestPerContainer int `env:"BLOCKY_HISTORY_MAX_DEST_PER_CONTAINER" envDefault:"1000"`
	// ConfigFile is an optional YAML policy file, polled for changes.
	ConfigFile string `env:"BLOCKY_CONFIG_FILE"`
	// DataDir holds state blocky writes itself, e.g. dashboard-created policies.
	DataDir string `env:"BLOCKY_DATA_DIR" envDefault:"/var/lib/blocky"`

	// The settings below can also come from the config file's settings
	// block; the environment wins.

	// LockAPIObjects makes policies created or updated through the REST API
	// read-only in the dashboard.
	LockAPIObjects bool `env:"BLOCKY_LOCK_API_OBJECTS"`
	// Scope picks the containers blocky watches: ScopeLabeled only those with
	// a policy, ScopeAll every container (observe-only until it has one),
	// ScopeSelected those with a policy plus the selected ones observe-only.
	Scope string `env:"BLOCKY_SCOPE"`
	// Observe names the containers ScopeSelected observes, besides those
	// labelled blocky.observe=true.
	Observe []string `env:"BLOCKY_OBSERVE"`
	// HistoryRetention is how long the traffic history keeps hourly counts
	// ($BLOCKY_DATA_DIR/history.db). Default 168h.
	HistoryRetention time.Duration `env:"BLOCKY_HISTORY_RETENTION"`
	// With AdminUsername set, the API and the dashboard require credentials:
	// AdminPassword or a bcrypt AdminPasswordHash.
	AdminUsername     string `env:"BLOCKY_ADMIN_USERNAME"`
	AdminPassword     string `env:"BLOCKY_ADMIN_PASSWORD" json:"-"`
	AdminPasswordHash string `env:"BLOCKY_ADMIN_PASSWORD_HASH" json:"-"`
}

// DefaultHistoryRetention is the traffic history's retention when neither
// the environment nor the config file sets one.
const DefaultHistoryRetention = 7 * 24 * time.Hour

// Scope values.
const (
	ScopeLabeled  = "labeled"
	ScopeAll      = "all"
	ScopeSelected = "selected"
)

type fileSettings struct {
	Settings struct {
		LockAPIObjects bool     `yaml:"lock-api-objects"`
		Scope          string   `yaml:"scope"`
		Observe        []string `yaml:"observe"`
		// HistoryRetention is a Go duration ("72h").
		HistoryRetention time.Duration `yaml:"history-retention"`
		Admin            struct {
			Username     string `yaml:"username"`
			Password     string `yaml:"password"`
			PasswordHash string `yaml:"password-hash"`
		} `yaml:"admin"`
	} `yaml:"settings"`
	Containers yaml.Node `yaml:"containers"`
	Exclusions yaml.Node `yaml:"exclusions"`
}

// Load parses configuration from the environment and validates basic
// invariants. configFile, when set, overrides BLOCKY_CONFIG_FILE; the file's
// settings block is read once here, policies in it are watched separately.
func Load(configFile string) (Config, error) {
	cfg, err := env.ParseAs[Config]()
	if err != nil {
		return Config{}, fmt.Errorf("parse env: %w", err)
	}
	if configFile != "" {
		cfg.ConfigFile = configFile
	}
	if cfg.ConfigFile != "" {
		if cfg, err = withFileSettings(cfg); err != nil {
			return Config{}, err
		}
	}
	if cfg.Scope == "" {
		cfg.Scope = ScopeLabeled
	}
	if cfg.Scope != ScopeLabeled && cfg.Scope != ScopeAll && cfg.Scope != ScopeSelected {
		return Config{}, fmt.Errorf("BLOCKY_SCOPE=%q must be labeled|all|selected", cfg.Scope)
	}
	observe := []string{}
	for _, name := range cfg.Observe {
		if name = strings.TrimPrefix(strings.TrimSpace(name), "/"); name != "" {
			observe = append(observe, name)
		}
	}
	cfg.Observe = observe
	if len(cfg.Observe) > 0 && cfg.Scope != ScopeSelected {
		return Config{}, fmt.Errorf("BLOCKY_OBSERVE is set but BLOCKY_SCOPE=%s, not selected", cfg.Scope)
	}
	if cfg.HistoryRetention == 0 {
		cfg.HistoryRetention = DefaultHistoryRetention
	}
	if cfg.HistoryRetention < time.Hour {
		return Config{}, fmt.Errorf("BLOCKY_HISTORY_RETENTION=%s must be at least 1h", cfg.HistoryRetention)
	}
	if cfg.HistoryMaxDestPerContainer < 1 {
		return Config{}, fmt.Errorf("BLOCKY_HISTORY_MAX_DEST_PER_CONTAINER=%d must be ≥ 1", cfg.HistoryMaxDestPerContainer)
	}
	if cfg.MaxRulesPerContainer < 1 || cfg.MaxRulesPerContainer > policy.MaxRulesPerKind {
		return Config{}, fmt.Errorf("BLOCKY_MAX_RULES_PER_CONTAINER=%d outside [1,%d]",
			cfg.MaxRulesPerContainer, policy.MaxRulesPerKind)
	}
	if cfg.LogFormat != "json" && cfg.LogFormat != "console" {
		return Config{}, fmt.Errorf("BLOCKY_LOG_FORMAT=%q must be json|console", cfg.LogFormat)
	}
	if cfg.CTMapSize < 1 {
		return Config{}, fmt.Errorf("BLOCKY_CT_MAP_SIZE=%d must be ≥ 1", cfg.CTMapSize)
	}
	if cfg.DNSCachePerContainer < 1 {
		return Config{}, fmt.Errorf("BLOCKY_DNS_CACHE_PER_CONTAINER=%d must be ≥ 1", cfg.DNSCachePerContainer)
	}
	if cfg.FlowCacheSize < 1 {
		return Config{}, fmt.Errorf("BLOCKY_FLOW_CACHE_SIZE=%d must be ≥ 1", cfg.FlowCacheSize)
	}
	if cfg.GraphMaxEdges < 1 || cfg.GraphMaxDestPerContainer < 1 || cfg.GraphRetention <= 0 {
		return Config{}, errors.New("BLOCKY_GRAPH_MAX_EDGES, BLOCKY_GRAPH_MAX_DEST_PER_CONTAINER and BLOCKY_GRAPH_RETENTION must be positive")
	}
	if err := cfg.checkAdmin(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// withFileSettings fills settings from the config file, then re-applies the
// environment on top so it wins.
func withFileSettings(cfg Config) (Config, error) {
	b, err := os.ReadFile(cfg.ConfigFile)
	if err != nil {
		return Config{}, fmt.Errorf("read config file: %w", err)
	}
	var doc fileSettings
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("parse %s: %w", cfg.ConfigFile, err)
	}
	s := doc.Settings
	cfg.LockAPIObjects, cfg.Scope, cfg.Observe = s.LockAPIObjects, s.Scope, s.Observe
	cfg.HistoryRetention = s.HistoryRetention
	cfg.AdminUsername, cfg.AdminPassword, cfg.AdminPasswordHash = s.Admin.Username, s.Admin.Password, s.Admin.PasswordHash
	path := cfg.ConfigFile
	if _, ok := os.LookupEnv("BLOCKY_ADMIN_PASSWORD"); ok {
		cfg.AdminPasswordHash = ""
	}
	if _, ok := os.LookupEnv("BLOCKY_ADMIN_PASSWORD_HASH"); ok {
		cfg.AdminPassword = ""
	}
	if err := env.Parse(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse env: %w", err)
	}
	cfg.ConfigFile = path
	return cfg, nil
}

func (c Config) checkAdmin() error {
	secrets := 0
	if c.AdminPassword != "" {
		secrets++
	}
	if c.AdminPasswordHash != "" {
		secrets++
		if _, err := bcrypt.Cost([]byte(c.AdminPasswordHash)); err != nil {
			return errors.New("BLOCKY_ADMIN_PASSWORD_HASH is not a bcrypt hash")
		}
	}
	switch {
	case c.AdminUsername == "" && secrets > 0:
		return errors.New("an admin password is set but BLOCKY_ADMIN_USERNAME is empty")
	case c.AdminUsername != "" && secrets != 1:
		return errors.New("BLOCKY_ADMIN_USERNAME needs exactly one of BLOCKY_ADMIN_PASSWORD and BLOCKY_ADMIN_PASSWORD_HASH")
	}
	return nil
}

// AuthEnabled reports whether an admin user is configured.
func (c Config) AuthEnabled() bool { return c.AdminUsername != "" }
