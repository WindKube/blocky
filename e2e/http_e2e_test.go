//go:build e2e

package e2e_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"blocky/e2e/helpers"
	"blocky/internal/types"
	pw "github.com/mxschmitt/playwright-go"
)

// longHost is longer than the kernel's 31-byte name buffer: it is matched
// and shown by its last 32 bytes.
const longHost = "release-assets.cdn-host.allowed.test"

func hostFlow(name string, v types.Verdict, r types.Reason, host string) func(types.FlowEvent) bool {
	return flow(name, v, r, func(ev types.FlowEvent) bool {
		return ev.Name == host && ev.NameSource == types.NameSourceHTTPHost && ev.DstPort == 80
	})
}

func unnamed80(name string, v types.Verdict, r types.Reason) func(types.FlowEvent) bool {
	return flow(name, v, r, func(ev types.FlowEvent) bool { return ev.DstPort == 80 && ev.Name == "" })
}

// TestHTTPHost checks name rules on plain HTTP (tcp/80) end to end. Every
// blocked request is paired with an allowed one from the same client.
func TestHTTPHost(t *testing.T) {
	p := helpers.StartPeers(t)
	c := helpers.StartClient(t, p, "blocky-e2e-http-host", map[string]string{
		"blocky.enabled":               "true",
		"blocky.allowed-https-domains": "*.allowed.test",
		"blocky.denied-https-domains":  helpers.GistHost + ",*.bad.allowed.test",
	})
	obs := helpers.StartClient(t, p, "blocky-e2e-http-observe", nil)
	d := helpers.StartDaemon(t, helpers.Options{})
	d.WaitContainer(t, c.Name, active("docker"))
	wantStatus(t, d, http.MethodPut, "/api/v1/policies/"+obs.Name,
		`{"allowed_https_domains":["*.allowed.test"],"denied_https_domains":["`+blocked+`"],"observe":true}`, http.StatusCreated)
	d.WaitContainer(t, obs.Name, active("api"))
	target := "http://" + p.TargetIP + "/"

	t.Run("allow and deny by host", func(t *testing.T) {
		expect(t, "allowed apex", c.HTTPHost(t, allowed), true)
		expect(t, "unlisted host", c.HTTPHost(t, blocked), false)
		d.WaitFlow(t, "host allowed", hostFlow(c.Name, types.VerdictAllow, types.ReasonHostAllowed, allowed))
		d.WaitFlow(t, "host blocked", hostFlow(c.Name, types.VerdictDrop, types.ReasonHostBlocked, blocked))
	})

	t.Run("wildcard allow, wildcard deny, deny beats allow", func(t *testing.T) {
		expect(t, "wildcard subdomain", c.HTTPHost(t, helpers.APIHost), true)
		expect(t, "denied name under the allowed wildcard", c.HTTPHost(t, helpers.GistHost), false)
		expect(t, "denied wildcard", c.HTTPHost(t, "x.bad.allowed.test"), false)
		expect(t, "denied wildcard apex", c.HTTPHost(t, "bad.allowed.test"), false)
		d.WaitFlow(t, "wildcard", hostFlow(c.Name, types.VerdictAllow, types.ReasonHostAllowed, helpers.APIHost))
		d.WaitFlow(t, "exact deny", hostFlow(c.Name, types.VerdictDrop, types.ReasonHostDenied, helpers.GistHost))
		d.WaitFlow(t, "wildcard deny", hostFlow(c.Name, types.VerdictDrop, types.ReasonHostDenied, "x.bad.allowed.test"))
		d.WaitFlow(t, "wildcard deny apex", hostFlow(c.Name, types.VerdictDrop, types.ReasonHostDenied, "bad.allowed.test"))
	})

	t.Run("host with a port, upper and mixed case", func(t *testing.T) {
		expect(t, "port", c.Curl(t, "-H", "Host: "+allowed+":8080", target), true)
		expect(t, "upper case", c.Curl(t, "-H", "Host: ALLOWED.TEST", target), true)
		expect(t, "mixed case", c.Curl(t, "-H", "Host: Api.ALLOWED.Test", target), true)
		expect(t, "mixed case, denied", c.Curl(t, "-H", "Host: Gist.Allowed.TEST:80", target), false)
		d.WaitFlow(t, "lowercased api", hostFlow(c.Name, types.VerdictAllow, types.ReasonHostAllowed, helpers.APIHost))
		d.WaitFlow(t, "lowercased gist", hostFlow(c.Name, types.VerdictDrop, types.ReasonHostDenied, helpers.GistHost))
	})

	t.Run("absolute-form target beats the host header", func(t *testing.T) {
		expect(t, "allowed target, unlisted host", c.Curl(t, "--request-target", "http://"+helpers.APIHost+"/x", "-H", "Host: "+blocked, target), true)
		expect(t, "unlisted target, allowed host", c.Curl(t, "--request-target", "http://"+blocked+"/x", "-H", "Host: "+allowed, target), false)
		d.WaitFlow(t, "target judged", hostFlow(c.Name, types.VerdictDrop, types.ReasonHostBlocked, blocked))
	})

	t.Run("request split across segments", func(t *testing.T) {
		expect(t, "one segment", c.RawHTTP(t, `GET / HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n`), true)
		expect(t, "host in the second segment", c.RawHTTP(t, `GET / HTTP/1.1\r\n`, `Host: allowed.test\r\nConnection: close\r\n\r\n`), false)
		d.WaitFlow(t, "split", unnamed80(c.Name, types.VerdictDrop, types.ReasonHTTPParseFailed))
	})

	t.Run("oversized, missing host, not http/1", func(t *testing.T) {
		expect(t, "long path inside the scan window", c.Curl(t, "--resolve", allowed+":80:"+p.TargetIP, "http://"+allowed+"/"+strings.Repeat("a", 900)), true)
		expect(t, "host past the scan window", c.Curl(t, "--resolve", allowed+":80:"+p.TargetIP, "http://"+allowed+"/"+strings.Repeat("a", 1100)), false)
		expect(t, "no host header", c.Curl(t, "-H", "Host:", target), false)
		expect(t, "h2c prior knowledge", c.Curl(t, "--http2-prior-knowledge", "--resolve", allowed+":80:"+p.TargetIP, "http://"+allowed+"/"), false)
		d.WaitFlow(t, "parse failed", unnamed80(c.Name, types.VerdictDrop, types.ReasonHTTPParseFailed))
	})

	t.Run("dns answer labels a flow but never allows it", func(t *testing.T) {
		// No name rules outside tcp/80 and tcp/443: the name the container
		// resolved only labels the flow (the documented fallback for
		// DNS-answer correlation, which is design only).
		expect(t, "lookup", c.Lookup(t, p.DNSIP), true)
		expect(t, "allowed name on 8080", c.Curl(t, "http://"+allowed+":8080/"), false)
		d.WaitFlow(t, "dns query", flow(c.Name, types.VerdictAllow, types.ReasonDNSExempt, func(ev types.FlowEvent) bool {
			return ev.Name == allowed && ev.NameSource == types.NameSourceDNSQuery
		}))
		d.WaitFlow(t, "dns-answer label", flow(c.Name, types.VerdictDrop, types.ReasonNonTLSRestricted, func(ev types.FlowEvent) bool {
			return ev.Name == allowed && ev.NameSource == types.NameSourceDNSAnswer && ev.DstPort == 8080
		}))
	})

	t.Run("https still by sni", func(t *testing.T) {
		expect(t, "https", c.HTTPS(t, helpers.APIHost, true), true)
		d.WaitFlow(t, "sni", flow(c.Name, types.VerdictAllow, types.ReasonSNIAllowed, named(helpers.APIHost)))
	})

	t.Run("observe mode", func(t *testing.T) {
		expect(t, "unlisted host passes", obs.HTTPHost(t, "unlisted.test"), true)
		expect(t, "listed host", obs.HTTPHost(t, allowed), true)
		expect(t, "long host", obs.HTTPHost(t, longHost), true)
		expect(t, "deny still enforced", obs.HTTPHost(t, blocked), false)
		expect(t, "no host passes", obs.Curl(t, "-H", "Host:", target), true)
		d.WaitFlow(t, "observed unlisted", hostFlow(obs.Name, types.VerdictAllow, types.ReasonHostAllowed, "unlisted.test"))
		d.WaitFlow(t, "observed long", hostFlow(obs.Name, types.VerdictAllow, types.ReasonHostAllowed, types.TruncatedName+longHost[len(longHost)-32:]))
		d.WaitFlow(t, "observe deny", hostFlow(obs.Name, types.VerdictDrop, types.ReasonHostDenied, blocked))
		d.WaitFlow(t, "observed without host", unnamed80(obs.Name, types.VerdictAllow, types.ReasonPortAllowed))
	})

	t.Run("live traffic", func(t *testing.T) {
		page := newPage(t, helpers.StartBrowser(t))
		goTo(t, page, d.URL+"/traffic")
		rows := page.Locator("#flow-rows tr[data-container='" + c.Name + "']")
		badge := func(name, src string) pw.Locator {
			return rows.Filter(pw.LocatorFilterOptions{HasText: name}).Locator(".name-src[data-source='" + src + "']")
		}
		host := badge(helpers.GistHost, string(types.NameSourceHTTPHost)).First()
		must(t, expectPW.Locator(host).ToHaveText("host"))
		must(t, expectPW.Locator(host).ToHaveAttribute("title", "Name from the HTTP request (Host header or absolute URL); domain rules apply to it"))
		must(t, expectPW.Locator(badge(helpers.APIHost, string(types.NameSourceSNI)).First()).ToHaveText("sni"))
		must(t, expectPW.Locator(badge(allowed, string(types.NameSourceDNSQuery)).First()).ToHaveText("dns"))
		must(t, expectPW.Locator(badge(allowed, string(types.NameSourceDNSAnswer)).First()).ToHaveText("dns"))

		ctl := rows.Locator(".pctl[data-target='domain:" + helpers.GistHost + ":80']").First()
		must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "denied"))

		obsRows := page.Locator("#flow-rows tr[data-container='" + obs.Name + "']")
		unlisted := obsRows.Locator(".pctl[data-target='domain:unlisted.test:80']").First()
		must(t, expectPW.Locator(unlisted).ToHaveAttribute("data-state", "would-block"))

		// #48 review: a kernel-shortened name can't be saved, so neither
		// button is offered, deny included.
		tail := types.TruncatedName + longHost[len(longHost)-32:]
		long := obsRows.Locator(".pctl[data-target='domain:" + tail + ":80']").First()
		for _, verb := range []string{"allow", "block"} {
			btn := long.Locator(".pctl__btn.is-" + verb)
			must(t, expectPW.Locator(btn).ToHaveAttribute("aria-disabled", "true"))
			must(t, expectPW.Locator(btn).ToHaveAttribute("title", regexp.MustCompile("invalid hostname")))
		}
		must(t, long.Locator(".pctl__btn.is-block").Click(pw.LocatorClickOptions{Force: pw.Bool(true)}))
		must(t, expectPW.Locator(page.Locator("#policy-toast")).ToBeEmpty())

		// − on an HTTP row denies the name, and the next request is dropped.
		must(t, unlisted.Locator(".pctl__btn.is-block").Click())
		must(t, expectPW.Locator(page.Locator("#policy-toast")).ToContainText("Blocked unlisted.test"))
		d.WaitContainer(t, obs.Name, func(ct types.Container, found bool) bool {
			return found && len(ct.Policy.DenyExact) == 2
		})
		expect(t, "denied from live traffic", obs.HTTPHost(t, "unlisted.test"), false)
		expect(t, "other host still passes", obs.HTTPHost(t, "other.test"), true)
		d.WaitFlow(t, "deny from the dashboard", hostFlow(obs.Name, types.VerdictDrop, types.ReasonHostDenied, "unlisted.test"))
	})

	t.Run("history", func(t *testing.T) {
		want := map[string]types.NameSource{
			helpers.GistHost + ":80": types.NameSourceHTTPHost,
			helpers.APIHost + ":443": types.NameSourceSNI,
			allowed + ":53":          types.NameSourceDNSQuery,
			allowed + ":8080":        types.NameSourceDNSAnswer,
		}
		waitDests(t, d, c.Name, "name sources", func(m map[string]containerDest) bool {
			for k, src := range want {
				if m[k].NameSource != src {
					return false
				}
			}
			return true
		})
		page := newPage(t, helpers.StartBrowser(t))
		goTo(t, page, d.URL+"/containers/"+c.Name+"?range=1h")
		for _, r := range []struct{ host, port, src, text string }{
			{helpers.GistHost, "80/tcp", "http-host", "host"},
			{helpers.APIHost, "443/tcp", "sni", "sni"},
			{allowed, "53/udp", "dns-query", "dns"},
			{allowed, "8080/tcp", "dns-answer", "dns"},
		} {
			b := page.Locator("#dest-rows tr[data-host='" + r.host + "'][data-port='" + r.port + "'] .name-src")
			must(t, expectPW.Locator(b).ToHaveAttribute("data-source", r.src))
			must(t, expectPW.Locator(b).ToHaveText(r.text))
		}
	})
}
