// Package auth checks the optional admin credentials for the REST API and
// the dashboard.
//
// Clients send HTTP Basic credentials or a bearer token. The token is an
// HMAC of the username and the configured password (or its hash), keyed with
// a random secret kept in the data dir: it is stateless, survives restarts,
// and is revoked by changing the password or deleting the key file. Knowing
// the bcrypt hash alone is not enough to compute it. The dashboard keeps the
// same token in an HttpOnly cookie.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"blocky/internal/config"
	"golang.org/x/crypto/bcrypt"
)

// CookieName is the dashboard session cookie.
const CookieName = "blocky_session"

// Auth verifies credentials. A nil or zero Auth accepts every request.
type Auth struct {
	user     string
	password []byte // sha256 of the plain password
	hash     []byte // bcrypt hash
	token    string

	// bcrypt is deliberately slow; remember the last password that matched
	// so Basic auth on every API call stays cheap.
	mu   sync.Mutex
	good []byte
}

// KeyFile is the token signing key, relative to the data dir.
const KeyFile = "api-token.key"

// New returns nil when no admin user is configured. Otherwise it loads the
// token key from cfg.DataDir, creating it on first use.
func New(cfg config.Config) (*Auth, error) {
	if !cfg.AuthEnabled() {
		return nil, nil
	}
	key, err := loadKey(filepath.Join(cfg.DataDir, KeyFile))
	if err != nil {
		return nil, err
	}
	a := &Auth{user: cfg.AdminUsername}
	secret := cfg.AdminPasswordHash
	if cfg.AdminPassword != "" {
		sum := sha256.Sum256([]byte(cfg.AdminPassword))
		a.password, secret = sum[:], cfg.AdminPassword
	} else {
		a.hash = []byte(secret)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("blocky api token\x00" + a.user + "\x00" + secret))
	a.token = "blk_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return a, nil
}

func loadKey(path string) ([]byte, error) {
	key, err := os.ReadFile(path)
	if err == nil && len(key) == 32 {
		return key, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read token key: %w", err)
	}
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, fmt.Errorf("write token key: %w", err)
	}
	return key, nil
}

// Enabled reports whether requests need credentials.
func (a *Auth) Enabled() bool { return a != nil }

// Token returns the bearer token for the admin user.
func (a *Auth) Token() string { return a.token }

// Verify checks a username and password.
func (a *Auth) Verify(user, password string) bool {
	if a == nil {
		return true
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(a.user)) == 1
	sum := sha256.Sum256([]byte(password))
	if a.hash == nil {
		return userOK && subtle.ConstantTimeCompare(sum[:], a.password) == 1
	}
	a.mu.Lock()
	cached := a.good != nil && subtle.ConstantTimeCompare(sum[:], a.good) == 1
	a.mu.Unlock()
	if cached {
		return userOK
	}
	if bcrypt.CompareHashAndPassword(a.hash, []byte(password)) != nil {
		return false
	}
	a.mu.Lock()
	a.good = sum[:]
	a.mu.Unlock()
	return userOK
}

// Request reports whether r carries valid credentials: Basic, a bearer
// token, or the dashboard cookie.
func (a *Auth) Request(r *http.Request) bool {
	if a == nil {
		return true
	}
	if user, pass, ok := r.BasicAuth(); ok {
		return a.Verify(user, pass)
	}
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return a.validToken(tok)
	}
	if c, err := r.Cookie(CookieName); err == nil {
		return a.validToken(c.Value)
	}
	return false
}

func (a *Auth) validToken(tok string) bool {
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(tok)), []byte(a.token)) == 1
}
