//go:build e2e

package e2e_test

import (
	"net/url"
	"strings"
	"sync"
	"testing"

	"blocky/e2e/helpers"
	"blocky/internal/types"
	pw "github.com/mxschmitt/playwright-go"
)

func TestContainerPage(t *testing.T) {
	p := helpers.StartPeers(t)
	c := helpers.StartClient(t, p, "blocky-e2e-page", nil)
	d := helpers.StartDaemon(t, helpers.Options{})
	wantFormOK(t, d, "/rules", url.Values{"name": {c.Name}, "domains": {allowed}})
	d.WaitContainer(t, c.Name, func(ct types.Container, found bool) bool {
		return found && ct.Status == "active" && !ct.Policy.Observe
	})
	expect(t, "allowed name", c.HTTPS(t, allowed, true), true)
	expect(t, "blocked name", c.HTTPS(t, blocked, true), false)
	waitDests(t, d, c.Name, "recorded", func(m map[string]containerDest) bool {
		return m[allowedTLS].Allowed > 0 && m[blockedTLS].Blocked > 0
	})

	page := newPage(t, helpers.StartBrowser(t))
	problems := watch(page, d.URL)
	var dialogs []string
	var mu sync.Mutex
	page.On("dialog", func(dl pw.Dialog) {
		mu.Lock()
		dialogs = append(dialogs, dl.Message())
		mu.Unlock()
		_ = dl.Accept()
	})
	t.Cleanup(func() {
		if t.Failed() {
			problems.mu.Lock()
			t.Logf("page problems: %q", problems.list)
			problems.mu.Unlock()
		}
	})

	// From the container list to the container's page.
	goTo(t, page, d.URL+"/containers")
	must(t, page.GetByRole("link", pw.PageGetByRoleOptions{Name: c.Name, Exact: pw.Bool(true)}).Click())
	must(t, expectPW.Page(page).ToHaveURL(d.URL+"/containers/"+c.Name))

	totals := page.GetByLabel("Totals")
	must(t, expectPW.Locator(totals.Locator("[data-total=allowed]")).Not().ToHaveText("0"))
	must(t, expectPW.Locator(totals.Locator("[data-total=blocked]")).Not().ToHaveText("0"))
	chart := page.Locator("#history-chart")
	must(t, expectVisible(chart.Locator("canvas")))
	must(t, expectPW.Locator(chart).ToHaveAttribute("data-points", "24"))

	row := func(host string) pw.Locator {
		return page.Locator("#dest-rows tr[data-host='" + host + "'][data-port='443/tcp']")
	}
	must(t, expectPW.Locator(row(allowed)).ToContainText("allowed"))
	must(t, expectPW.Locator(row(allowed)).ToContainText("domain " + allowed))
	must(t, expectPW.Locator(row(allowed)).ToContainText("egress"))
	must(t, expectPW.Locator(row(blocked)).ToContainText("blocked"))

	// Range tabs switch to minute buckets.
	must(t, page.GetByRole("navigation", pw.PageGetByRoleOptions{Name: "History range"}).
		GetByRole("link", pw.LocatorGetByRoleOptions{Name: "1h", Exact: pw.Bool(true)}).Click())
	must(t, expectPW.Page(page).ToHaveURL(d.URL+"/containers/"+c.Name+"?range=1h"))
	must(t, expectPW.Locator(chart).ToHaveAttribute("data-points", "60"))

	// The live-traffic allow/block controls work here too.
	ctl := row(blocked).Locator(".pctl[data-target='domain:" + blocked + "']")
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "blocked"))
	must(t, ctl.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "allow " + blocked + " for " + c.Name, Exact: pw.Bool(true)}).Click())
	must(t, expectPW.Locator(page.Locator("#policy-toast")).ToContainText("Allowed " + blocked))
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "allowed"))
	must(t, expectPW.Locator(row(blocked)).ToContainText("domain " + blocked))
	d.WaitContainer(t, c.Name, exact(allowed, blocked))
	expect(t, "allowed from the container page", c.HTTPS(t, blocked, true), true)

	// Search and direction filters.
	must(t, page.GetByLabel("Search", pw.PageGetByLabelOptions{Exact: pw.Bool(true)}).Fill("allowed"))
	must(t, page.GetByRole("button", pw.PageGetByRoleOptions{Name: "Filter", Exact: pw.Bool(true)}).Click())
	must(t, expectPW.Locator(row(blocked)).ToHaveCount(0))
	must(t, expectVisible(row(allowed)))
	_, err := page.Locator("#hist-direction").SelectOption(pw.SelectOptionValues{Values: &[]string{"ingress"}})
	must(t, err)
	must(t, expectPW.Page(page).ToHaveURL(d.URL+"/containers/"+c.Name+"?range=1h&search=allowed&direction=ingress"))
	must(t, expectVisible(page.GetByText("No traffic recorded in this range.")))

	// The map and live traffic open filtered to the container.
	views := func() pw.Locator {
		return page.GetByRole("navigation", pw.PageGetByRoleOptions{Name: "Container views"})
	}
	must(t, views().GetByRole("link", pw.LocatorGetByRoleOptions{Name: "Map", Exact: pw.Bool(true)}).Click())
	must(t, expectPW.Locator(page.Locator("#map-container")).ToHaveValue(c.Name))
	_, err = page.GoBack()
	must(t, err)
	must(t, views().GetByRole("link", pw.LocatorGetByRoleOptions{Name: "Live traffic", Exact: pw.Bool(true)}).Click())
	must(t, expectPW.Locator(page.Locator("#filters input[name=container]")).ToHaveValue(c.Name))
	must(t, expectVisible(page.Locator("#flow-rows tr", pw.PageLocatorOptions{HasText: blocked}).First()))

	mu.Lock()
	if len(dialogs) != 1 || !strings.Contains(dialogs[0], "open HTTPS") {
		t.Errorf("confirmations: %q", dialogs)
	}
	mu.Unlock()
	problems.mu.Lock()
	defer problems.mu.Unlock()
	for _, p := range problems.list {
		t.Error(p)
	}
}
