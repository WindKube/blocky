//go:build e2e

package e2e_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"blocky/e2e/helpers"
	pw "github.com/mxschmitt/playwright-go"
)

func TestAdminAuth(t *testing.T) {
	p := helpers.StartPeers(t)
	c := helpers.StartClient(t, p, "blocky-e2e-auth", nil)
	d := helpers.StartDaemon(t, helpers.Options{Env: map[string]string{
		"BLOCKY_ADMIN_USERNAME": "admin",
		"BLOCKY_ADMIN_PASSWORD": "e2e-secret",
	}})

	get := func(path string, auth func(*http.Request)) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, d.URL+path, nil)
		if auth != nil {
			auth(req)
		}
		resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}
	basic := func(user, pass string) func(*http.Request) {
		return func(r *http.Request) { r.SetBasicAuth(user, pass) }
	}
	bearer := func(tok string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
	}
	wantCode := func(path string, auth func(*http.Request), want int) *http.Response {
		t.Helper()
		resp := get(path, auth)
		if resp.StatusCode != want {
			t.Errorf("GET %s: %d, want %d", path, resp.StatusCode, want)
		}
		return resp
	}

	t.Run("api", func(t *testing.T) {
		wantCode("/api/v1/health", nil, http.StatusOK)
		wantCode("/api/v1/openapi.json", nil, http.StatusOK)
		if r := wantCode("/api/v1/policies", nil, http.StatusUnauthorized); !strings.HasPrefix(r.Header.Get("WWW-Authenticate"), "Basic") {
			t.Errorf("401 without a Basic challenge: %v", r.Header)
		}
		wantCode("/api/v1/policies", basic("admin", "wrong"), http.StatusUnauthorized)
		wantCode("/api/v1/policies", basic("admin", "e2e-secret"), http.StatusOK)

		var tok struct{ Token string }
		if err := json.Unmarshal(wantStatus(t, d, http.MethodPost, "/api/v1/auth/token", "", http.StatusOK), &tok); err != nil || tok.Token == "" {
			t.Fatalf("token: %+v %v", tok, err)
		}
		wantCode("/api/v1/containers", bearer(tok.Token), http.StatusOK)
		wantCode("/api/v1/containers", bearer(tok.Token+"x"), http.StatusUnauthorized)
		wantCode("/v1/containers", nil, http.StatusUnauthorized)

		// Policies written with credentials are enforced as usual.
		wantStatus(t, d, http.MethodPut, "/api/v1/policies/"+c.Name, `{"allowed_https_domains":["allowed.test"]}`, http.StatusCreated)
		d.WaitContainer(t, c.Name, active("api"))
		expect(t, "allowed name", c.HTTPS(t, allowed, true), true)
		expect(t, "other name", c.HTTPS(t, blocked, true), false)
	})

	t.Run("dashboard", func(t *testing.T) {
		r := wantCode("/rules", nil, http.StatusSeeOther)
		if loc := r.Header.Get("Location"); loc != "/login?next=%2Frules" {
			t.Errorf("redirect to %q", loc)
		}
		wantCode("/static/app.js", nil, http.StatusOK)
		wantCode("/ws", nil, http.StatusUnauthorized)

		req, _ := http.NewRequest(http.MethodPost, d.URL+"/rules", strings.NewReader(url.Values{"name": {"x"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if code, _ := d.Send(t, req); code != http.StatusUnauthorized {
			t.Errorf("anonymous form post: %d", code)
		}
	})

	t.Run("browser login", func(t *testing.T) {
		page := newPage(t, helpers.StartBrowser(t))
		goTo(t, page, d.URL+"/settings")
		if !strings.Contains(page.URL(), "/login?next=") {
			t.Fatalf("not sent to login: %s", page.URL())
		}
		login := func(pass string) {
			must(t, page.GetByLabel("Username").Fill("admin"))
			must(t, page.GetByLabel("Password").Fill(pass))
			must(t, page.GetByRole("button", pw.PageGetByRoleOptions{Name: "Sign in"}).Click())
			must(t, page.WaitForLoadState())
		}
		login("wrong")
		must(t, expectVisible(page.GetByText("wrong username or password")))
		login("e2e-secret")
		if !strings.HasSuffix(page.URL(), "/settings") {
			t.Fatalf("after login at %s, want /settings", page.URL())
		}
		must(t, expectVisible(page.GetByText("BLOCKY_ADMIN_USERNAME")))
		must(t, page.GetByRole("button", pw.PageGetByRoleOptions{Name: "Sign out admin"}).Click())
		must(t, page.WaitForURL("**/login"))
		goTo(t, page, d.URL+"/")
		if !strings.Contains(page.URL(), "/login") {
			t.Fatalf("still signed in after sign out: %s", page.URL())
		}
	})
}
