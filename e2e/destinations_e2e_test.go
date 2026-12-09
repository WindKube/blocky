//go:build e2e

package e2e_test

import (
	"testing"

	"blocky/e2e/helpers"
	pw "github.com/mxschmitt/playwright-go"
)

func TestDestinationsView(t *testing.T) {
	p := helpers.StartPeers(t)
	a := helpers.StartClient(t, p, "blocky-e2e-dest-a", nil)
	b := helpers.StartClient(t, p, "blocky-e2e-dest-b", nil)
	policy := "containers:\n  - container: blocky-e2e-dest-a\n    allowed-https-domains: [allowed.test]\n" +
		"  - container: blocky-e2e-dest-b\n    allowed-https-domains: [allowed.test]\n"
	d := helpers.StartDaemon(t, helpers.Options{Config: policy})
	d.WaitContainer(t, a.Name, active("file"))
	d.WaitContainer(t, b.Name, active("file"))
	expect(t, "allowed from a", a.HTTPS(t, allowed, true), true)
	expect(t, "allowed from b", b.HTTPS(t, allowed, true), true)
	expect(t, "blocked from a", a.HTTPS(t, blocked, true), false)
	waitDests(t, d, a.Name, "a recorded", func(m map[string]containerDest) bool {
		return m[allowedTLS].Allowed > 0 && m[blockedTLS].Blocked > 0
	})
	waitDests(t, d, b.Name, "b recorded", func(m map[string]containerDest) bool { return m[allowedTLS].Allowed > 0 })

	page := newPage(t, helpers.StartBrowser(t))
	problems := watch(page, d.URL)
	t.Cleanup(func() {
		if t.Failed() {
			problems.mu.Lock()
			t.Logf("page problems: %q", problems.list)
			problems.mu.Unlock()
		}
	})
	hostRow := func(host string) pw.Locator {
		return page.Locator("#host-rows tr[data-host='" + host + "'][data-port='443/tcp']")
	}
	chart := page.Locator("#history-chart")

	// Top destinations on the dashboard open the view filtered to the name.
	goTo(t, page, d.URL+"/")
	top := page.GetByRole("link", pw.PageGetByRoleOptions{Name: allowed, Exact: pw.Bool(true)})
	must(t, top.First().Click())
	must(t, expectPW.Page(page).ToHaveURL(d.URL+"/destinations?host="+allowed))
	must(t, expectPW.Locator(page.Locator("#host-title")).ToHaveText(allowed))
	must(t, expectPW.Locator(page.GetByLabel("Totals").Locator("[data-total=allowed]")).Not().ToHaveText("0"))
	must(t, expectPW.Locator(chart).ToHaveAttribute("data-points", "24"))
	containers := page.Locator("#host-containers tr")
	must(t, expectPW.Locator(containers).ToHaveCount(2))
	must(t, expectVisible(containers.Filter(pw.LocatorFilterOptions{HasText: a.Name})))
	must(t, expectVisible(containers.Filter(pw.LocatorFilterOptions{HasText: b.Name})))
	must(t, expectPW.Locator(page.GetByRole("list", pw.PageGetByRoleOptions{Name: "Ports and protocols"})).ToContainText("443/tcp"))
	must(t, expectPW.Locator(page.GetByRole("list", pw.PageGetByRoleOptions{Name: "Addresses"})).ToContainText(p.TargetIP))
	must(t, expectPW.Locator(hostRow(allowed).Locator("td").Nth(5)).ToHaveText("2")) // containers

	// The range tabs keep the selected destination.
	must(t, page.GetByRole("navigation", pw.PageGetByRoleOptions{Name: "History range"}).
		GetByRole("link", pw.LocatorGetByRoleOptions{Name: "1h", Exact: pw.Bool(true)}).Click())
	must(t, expectPW.Page(page).ToHaveURL(d.URL+"/destinations?host="+allowed+"&range=1h"))
	must(t, expectPW.Locator(chart).ToHaveAttribute("data-points", "60"))

	// Each container links to its page.
	must(t, containers.Filter(pw.LocatorFilterOptions{HasText: b.Name}).GetByRole("link").Click())
	must(t, expectPW.Page(page).ToHaveURL(d.URL+"/containers/"+b.Name+"?range=1h"))

	// Sidebar entry, then search down to one destination.
	must(t, page.GetByRole("navigation", pw.PageGetByRoleOptions{Name: "Main"}).
		GetByRole("link", pw.LocatorGetByRoleOptions{Name: "Destinations", Exact: pw.Bool(true)}).Click())
	must(t, expectPW.Page(page).ToHaveURL(d.URL+"/destinations"))
	must(t, expectVisible(hostRow(allowed)))
	must(t, expectPW.Locator(hostRow(blocked)).ToContainText("blocked"))
	must(t, page.GetByLabel("Search", pw.PageGetByLabelOptions{Exact: pw.Bool(true)}).Fill("blocked"))
	must(t, page.GetByRole("button", pw.PageGetByRoleOptions{Name: "Filter", Exact: pw.Bool(true)}).Click())
	must(t, expectPW.Locator(hostRow(allowed)).ToHaveCount(0))
	must(t, hostRow(blocked).GetByRole("link", pw.LocatorGetByRoleOptions{Name: blocked}).Click())
	must(t, expectPW.Locator(page.Locator("#host-title")).ToHaveText(blocked))
	must(t, expectPW.Locator(containers).ToHaveCount(1))
	must(t, expectPW.Locator(containers.First()).ToContainText(a.Name))
	must(t, expectPW.Locator(containers.First()).ToContainText("blocked"))
	must(t, expectPW.Locator(page.GetByLabel("Totals").Locator("[data-total=blocked]")).Not().ToHaveText("0"))

	problems.mu.Lock()
	defer problems.mu.Unlock()
	for _, p := range problems.list {
		t.Error(p)
	}
}
