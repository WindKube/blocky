//go:build e2e

package e2e_test

import (
	"net/http"
	"testing"

	"blocky/e2e/helpers"
	"blocky/internal/types"
)

func TestDenyAndWildcard(t *testing.T) {
	p := helpers.StartPeers(t)
	wild := helpers.StartClient(t, p, "blocky-e2e-wildcard-deny", map[string]string{
		"blocky.enabled":               "true",
		"blocky.allowed-https-domains": "*.allowed.test",
		"blocky.denied-https-domains":  helpers.GistHost,
	})
	observe := helpers.StartClient(t, p, "blocky-e2e-observe-deny", map[string]string{
		"blocky.enabled":      "true",
		"blocky.denied-ports": "8080",
	})
	cidr := helpers.StartClient(t, p, "blocky-e2e-deny-cidr", nil)

	d := helpers.StartDaemon(t, helpers.Options{})
	d.WaitContainer(t, wild.Name, active("docker"))
	d.WaitContainer(t, observe.Name, active("docker"))

	t.Run("wildcard with a denied subdomain", func(t *testing.T) {
		expect(t, "subdomain", wild.HTTPS(t, helpers.APIHost, true), true)
		expect(t, "apex", wild.HTTPS(t, allowed, true), true)
		expect(t, "denied subdomain", wild.HTTPS(t, helpers.GistHost, true), false)
		expect(t, "other name", wild.HTTPS(t, blocked, true), false)
		d.WaitFlow(t, "wildcard allow", flow(wild.Name, types.VerdictAllow, types.ReasonSNIAllowed, named(helpers.APIHost)))
		d.WaitFlow(t, "deny beats the wildcard", flow(wild.Name, types.VerdictDrop, types.ReasonSNIDenied, named(helpers.GistHost)))
		d.WaitFlow(t, "unlisted name", flow(wild.Name, types.VerdictDrop, types.ReasonSNIBlocked, named(blocked)))
	})

	t.Run("observe policy still enforces denies", func(t *testing.T) {
		expect(t, "unlisted https", observe.HTTPS(t, blocked, true), true)
		expect(t, "denied port", observe.HTTP(t), false)
		d.WaitFlow(t, "port deny", flow(observe.Name, types.VerdictDrop, types.ReasonPortDenied, port(8080)))
	})

	t.Run("denied cidr beats an allowed port", func(t *testing.T) {
		wantStatus(t, d, http.MethodPut, "/api/v1/policies/"+cidr.Name,
			`{"allowed_ports":[53,443,8080],"denied_cidrs":["`+p.TargetIP+`"]}`, http.StatusCreated)
		d.WaitContainer(t, cidr.Name, active("api"))
		expect(t, "denied address", cidr.HTTP(t), false)
		expect(t, "other address", cidr.Lookup(t, p.DNSIP), true)
		d.WaitFlow(t, "cidr deny", flow(cidr.Name, types.VerdictDrop, types.ReasonCIDRDenied, port(8080)))

		wantStatus(t, d, http.MethodPut, "/api/v1/policies/"+cidr.Name, `{"allowed_ports":[53,443,8080]}`, http.StatusOK)
		d.WaitContainer(t, cidr.Name, func(c types.Container, found bool) bool { return found && len(c.Policy.DenyCIDRs) == 0 })
		expect(t, "deny removed", cidr.HTTP(t), true)
	})
}
