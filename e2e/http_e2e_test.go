//go:build e2e

package e2e_test

import (
	"testing"

	"blocky/e2e/helpers"
	"blocky/internal/types"
	pw "github.com/mxschmitt/playwright-go"
)

func hostFlow(name string, v types.Verdict, r types.Reason, host string) func(types.FlowEvent) bool {
	return flow(name, v, r, func(ev types.FlowEvent) bool {
		return ev.Name == host && ev.NameSource == types.NameSourceHTTPHost && ev.DstPort == 80
	})
}

// Names are matched on the Host of plain HTTP (tcp/80) like on the SNI of
// HTTPS: allow list, wildcard and deny.
func TestHTTPHost(t *testing.T) {
	p := helpers.StartPeers(t)
	c := helpers.StartClient(t, p, "blocky-e2e-http-host", map[string]string{
		"blocky.enabled":               "true",
		"blocky.allowed-https-domains": "*.allowed.test",
		"blocky.denied-https-domains":  helpers.GistHost,
	})
	d := helpers.StartDaemon(t, helpers.Options{})
	d.WaitContainer(t, c.Name, active("docker"))

	expect(t, "allowed apex", c.HTTPHost(t, allowed), true)
	expect(t, "wildcard subdomain", c.HTTPHost(t, helpers.APIHost), true)
	expect(t, "denied subdomain", c.HTTPHost(t, helpers.GistHost), false)
	expect(t, "unlisted host", c.HTTPHost(t, blocked), false)
	expect(t, "other port, no name check", c.HTTP(t), false)
	expect(t, "https still by sni", c.HTTPS(t, helpers.APIHost, true), true)

	d.WaitFlow(t, "host allowed", hostFlow(c.Name, types.VerdictAllow, types.ReasonHostAllowed, allowed))
	d.WaitFlow(t, "wildcard", hostFlow(c.Name, types.VerdictAllow, types.ReasonHostAllowed, helpers.APIHost))
	d.WaitFlow(t, "deny beats the wildcard", hostFlow(c.Name, types.VerdictDrop, types.ReasonHostDenied, helpers.GistHost))
	d.WaitFlow(t, "unlisted", hostFlow(c.Name, types.VerdictDrop, types.ReasonHostBlocked, blocked))

	t.Run("name source badge", func(t *testing.T) {
		page := newPage(t, helpers.StartBrowser(t))
		goTo(t, page, d.URL+"/traffic")
		rows := page.Locator("#flow-rows tr[data-container='" + c.Name + "']")
		host := rows.Filter(pw.LocatorFilterOptions{HasText: helpers.GistHost}).First().Locator(".name-src")
		must(t, expectPW.Locator(host).ToHaveText("host"))
		must(t, expectPW.Locator(host).ToHaveAttribute("data-source", string(types.NameSourceHTTPHost)))
		sni := rows.Filter(pw.LocatorFilterOptions{HasText: helpers.APIHost}).
			Filter(pw.LocatorFilterOptions{Has: page.Locator(".name-src[data-source=sni]")})
		must(t, expectPW.Locator(sni).Not().ToHaveCount(0))

		// A denied Host's − is off (already denied), its + lifts the deny.
		ctl := rows.Locator(".pctl[data-target='domain:" + helpers.GistHost + ":80']").First()
		must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "denied"))
	})
}
