// Package auth checks the optional admin credentials for the REST API and
// the dashboard.
//
// Clients send HTTP Basic credentials or a bearer token. The token is an
// HMAC of the username keyed with the configured password (or its hash), so
// it is stateless, survives restarts and is revoked by changing the
// password. The dashboard keeps the same token in an HttpOnly cookie.
package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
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

// New returns nil when no admin user is configured.
func New(cfg config.Config) *Auth {
	if !cfg.AuthEnabled() {
		return nil
	}
	a := &Auth{user: cfg.AdminUsername}
	key := []byte(cfg.AdminPasswordHash)
	if cfg.AdminPassword != "" {
		sum := sha256.Sum256([]byte(cfg.AdminPassword))
		a.password, key = sum[:], []byte(cfg.AdminPassword)
	} else {
		a.hash = key
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("blocky api token\x00" + a.user))
	a.token = "blk_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return a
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
