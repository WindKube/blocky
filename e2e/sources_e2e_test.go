//go:build e2e

package e2e_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"blocky/e2e/helpers"
	"blocky/internal/types"
)

type policy struct {
	Name          string   `json:"name"`
	Domains       []string `json:"allowed_https_domains"`
	Ports         []int    `json:"allowed_ports"`
	CIDRs         []string `json:"allowed_cidrs"`
	DeniedDomains []string `json:"denied_https_domains"`
	DeniedPorts   []int    `json:"denied_ports"`
	DeniedCIDRs   []string `json:"denied_cidrs"`
	Observe       bool     `json:"observe"`
	Origin        string   `json:"origin"`
	Active        bool     `json:"active"`
	ShadowedBy    string   `json:"shadowed_by"`
	ReadOnly      bool     `json:"read_only"`
	Locked        bool     `json:"locked"`
}

func getPolicy(t *testing.T, d *helpers.Daemon, path string) policy {
	t.Helper()
	var p policy
	d.JSON(t, path, &p)
	return p
}

func wantStatus(t *testing.T, d *helpers.Daemon, method, path, body string, want int) []byte {
	t.Helper()
	code, b := d.Do(t, method, path, body)
	if code != want {
		t.Fatalf("%s %s: %d %s, want %d", method, path, code, b, want)
	}
	return b
}

func wantFormError(t *testing.T, d *helpers.Daemon, path string, form url.Values) {
	t.Helper()
	if q := d.Form(t, path, form); q.Get("error") == "" {
		t.Fatalf("POST %s %v: %v, want an error", path, form, q)
	}
}

func wantFormOK(t *testing.T, d *helpers.Daemon, path string, form url.Values) {
	t.Helper()
	if q := d.Form(t, path, form); q.Get("ok") == "" {
		t.Fatalf("POST %s %v: %v, want ok", path, form, q)
	}
}

func ports(ps ...uint16) func(types.Container, bool) bool {
	return func(c types.Container, found bool) bool {
		return found && c.Status == "active" && slices.Equal(c.Policy.Ports, ps)
	}
}

func TestConfigSources(t *testing.T) {
	p := helpers.StartPeers(t)
	yamlC := helpers.StartClient(t, p, "blocky-e2e-yaml", nil)
	apiC := helpers.StartClient(t, p, "blocky-e2e-api", nil)
	uiC := helpers.StartClient(t, p, "blocky-e2e-ui", nil)
	labelled := helpers.StartClient(t, p, "blocky-e2e-labelled", labels("ports", "443"))

	d := helpers.StartDaemon(t, helpers.Options{Config: `containers:
  - container: blocky-e2e-yaml
    allowed-https-domains: [allowed.test]
`})

	d.WaitContainer(t, labelled.Name, active("docker"))

	t.Run("yaml file", func(t *testing.T) {
		d.WaitContainer(t, yamlC.Name, active("file"))
		expect(t, "allowed name", yamlC.HTTPS(t, allowed, true), true)
		expect(t, "other name", yamlC.HTTPS(t, blocked, true), false)

		d.WriteConfig(t, "containers:\n  - container: blocky-e2e-yaml\n    allowed-ports: [8080]\n")
		d.WaitContainer(t, yamlC.Name, ports(8080))
		expect(t, "newly allowed port", yamlC.HTTP(t), true)
		expect(t, "443 now unlisted", yamlC.HTTPS(t, allowed, true), false)

		// An invalid file keeps the last good policies.
		d.WriteConfig(t, "containers:\n  - container: blocky-e2e-yaml\n    allowed-ports: [99999]\n")
		time.Sleep(3 * time.Second) // the file is polled every 2s
		if pol := getPolicy(t, d, "/api/v1/policies/"+yamlC.Name); !slices.Equal(pol.Ports, []int{8080}) || !pol.ReadOnly {
			t.Fatalf("after invalid file: %+v", pol)
		}

		wantStatus(t, d, http.MethodPut, "/api/v1/policies/"+yamlC.Name, `{"allowed_ports":[443]}`, http.StatusConflict)
		wantStatus(t, d, http.MethodDelete, "/api/v1/policies/"+yamlC.Name, "", http.StatusConflict)
		wantFormError(t, d, "/rules/"+yamlC.Name, url.Values{"ports": {"443"}})
		wantFormError(t, d, "/rules/"+yamlC.Name+"/delete", nil)
		expect(t, "still the file's policy", yamlC.HTTP(t), true)

		d.WriteConfig(t, "containers: []\n")
		d.WaitContainer(t, yamlC.Name, unmanaged)
		expect(t, "after removal", yamlC.HTTPS(t, blocked, true), true)
	})

	t.Run("rest api", func(t *testing.T) {
		d.WaitContainer(t, apiC.Name, unmanaged)
		expect(t, "before any policy", apiC.HTTPS(t, blocked, true), true)

		b := wantStatus(t, d, http.MethodPut, "/api/v1/policies/"+apiC.Name, `{"allowed_https_domains":["allowed.test"]}`, http.StatusCreated)
		var pol policy
		if err := json.Unmarshal(b, &pol); err != nil || pol.Origin != "api" || !pol.Active || pol.ReadOnly {
			t.Fatalf("created: %s %v", b, err)
		}
		d.WaitContainer(t, apiC.Name, active("api"))
		expect(t, "allowed name", apiC.HTTPS(t, allowed, true), true)
		expect(t, "other name", apiC.HTTPS(t, blocked, true), false)

		wantStatus(t, d, http.MethodPost, "/api/v1/policies", `{"name":"blocky-e2e-api"}`, http.StatusConflict)
		wantStatus(t, d, http.MethodPut, "/api/v1/policies/"+apiC.Name, `{"allowed_ports":[8080]}`, http.StatusOK)
		d.WaitContainer(t, apiC.Name, ports(8080))
		expect(t, "replaced policy", apiC.HTTP(t), true)
		expect(t, "443 now unlisted", apiC.HTTPS(t, allowed, true), false)

		wantStatus(t, d, http.MethodDelete, "/api/v1/policies/"+apiC.Name, "", http.StatusNoContent)
		d.WaitContainer(t, apiC.Name, unmanaged)
		expect(t, "after delete", apiC.HTTPS(t, blocked, true), true)
		wantStatus(t, d, http.MethodDelete, "/api/v1/policies/"+apiC.Name, "", http.StatusNotFound)
	})

	t.Run("dashboard", func(t *testing.T) {
		wantFormOK(t, d, "/rules", url.Values{"name": {uiC.Name}, "domains": {"allowed.test"}})
		d.WaitContainer(t, uiC.Name, active("ui"))
		expect(t, "allowed name", uiC.HTTPS(t, allowed, true), true)
		expect(t, "other name", uiC.HTTPS(t, blocked, true), false)

		wantFormError(t, d, "/rules", url.Values{"name": {uiC.Name}})
		wantFormError(t, d, "/rules/"+uiC.Name, url.Values{"ports": {"http"}})
		wantFormError(t, d, "/rules/"+uiC.Name, url.Values{"domains": {"*.*.allowed.test"}})
		wantFormOK(t, d, "/rules/"+uiC.Name, url.Values{"ports": {"8080"}})
		d.WaitContainer(t, uiC.Name, ports(8080))
		expect(t, "edited policy", uiC.HTTP(t), true)

		// The API adopts dashboard policies; the dashboard may still edit them.
		wantStatus(t, d, http.MethodPut, "/api/v1/policies/"+uiC.Name, `{"allowed_ports":[443]}`, http.StatusOK)
		d.WaitContainer(t, uiC.Name, active("api"))
		wantFormOK(t, d, "/rules/"+uiC.Name, url.Values{"ports": {"443, 8080"}})
		d.WaitContainer(t, uiC.Name, ports(443, 8080))
		if pol := getPolicy(t, d, "/api/v1/policies/"+uiC.Name); pol.Origin != "api" || pol.Locked {
			t.Fatalf("after dashboard edit of an api policy: %+v", pol)
		}

		wantFormOK(t, d, "/rules/"+uiC.Name+"/delete", nil)
		d.WaitContainer(t, uiC.Name, unmanaged)
		expect(t, "after delete", uiC.HTTPS(t, blocked, true), true)
	})

	t.Run("labels shadow other sources", func(t *testing.T) {
		// The API refuses names labels define, so the API policy comes first.
		wantStatus(t, d, http.MethodPut, "/api/v1/policies/blocky-e2e-shadow", `{"allowed_https_domains":["allowed.test"]}`, http.StatusCreated)
		shadow := helpers.StartClient(t, p, "blocky-e2e-shadow", labels("ports", "8080"))
		d.WaitContainer(t, shadow.Name, active("docker"))
		if pol := getPolicy(t, d, "/api/v1/policies/"+shadow.Name+"?origin=api"); pol.Active || pol.ShadowedBy != "docker" {
			t.Fatalf("api policy under a label: %+v", pol)
		}
		expect(t, "label's port", shadow.HTTP(t), true)
		expect(t, "api's name", shadow.HTTPS(t, allowed, true), false)
		if pol := getPolicy(t, d, "/api/v1/policies/"+shadow.Name+"?origin=docker"); !pol.Active || !pol.ReadOnly {
			t.Fatalf("label policy: %+v", pol)
		}
		wantStatus(t, d, http.MethodPut, "/api/v1/policies/blocky-e2e-labelled", `{}`, http.StatusConflict)
		wantFormError(t, d, "/rules", url.Values{"name": {shadow.Name}, "ports": {"443"}})
		wantStatus(t, d, http.MethodDelete, "/api/v1/policies/"+shadow.Name, "", http.StatusNoContent)
	})

	t.Run("no admin user", func(t *testing.T) {
		wantStatus(t, d, http.MethodPost, "/api/v1/auth/token", "", http.StatusNotFound)
		req, _ := http.NewRequest(http.MethodGet, d.URL+"/login", nil)
		if code, _ := d.Send(t, req); code != http.StatusSeeOther {
			t.Fatalf("/login without auth: %d, want redirect", code)
		}
	})
}

func TestLockAPIObjects(t *testing.T) {
	p := helpers.StartPeers(t)
	c := helpers.StartClient(t, p, "blocky-e2e-locked", nil)
	d := helpers.StartDaemon(t, helpers.Options{Env: map[string]string{"BLOCKY_LOCK_API_OBJECTS": "true"}})

	wantStatus(t, d, http.MethodPut, "/api/v1/policies/"+c.Name, `{"allowed_https_domains":["allowed.test"]}`, http.StatusCreated)
	d.WaitContainer(t, c.Name, active("api"))
	if pol := getPolicy(t, d, "/api/v1/policies/"+c.Name); !pol.Locked || pol.ReadOnly {
		t.Fatalf("api policy: %+v", pol)
	}
	wantFormError(t, d, "/rules/"+c.Name, url.Values{"ports": {"8080"}})
	wantFormError(t, d, "/rules/"+c.Name+"/delete", nil)
	expect(t, "api policy still applies", c.HTTPS(t, blocked, true), false)
	expect(t, "allowed name", c.HTTPS(t, allowed, true), true)

	// Dashboard policies stay editable, until the API adopts them.
	wantFormOK(t, d, "/rules", url.Values{"name": {"blocky-e2e-ui-only"}, "ports": {"443"}})
	wantFormOK(t, d, "/rules/blocky-e2e-ui-only", url.Values{"ports": {"8080"}})
	wantStatus(t, d, http.MethodPut, "/api/v1/policies/blocky-e2e-ui-only", `{"allowed_ports":[443]}`, http.StatusOK)
	wantFormError(t, d, "/rules/blocky-e2e-ui-only", url.Values{"ports": {"8080"}})
}
