//go:build e2e

package e2e_test

import (
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"blocky/e2e/helpers"
	"blocky/internal/types"
	pw "github.com/mxschmitt/playwright-go"
)

func exact(names ...string) func(types.Container, bool) bool {
	return func(c types.Container, found bool) bool {
		return found && c.Status == "active" && slices.Equal(c.Policy.Exact, names)
	}
}

func TestAllowBlockFromLiveTraffic(t *testing.T) {
	p := helpers.StartPeers(t)
	c := helpers.StartClient(t, p, "blocky-e2e-live", nil)
	d := helpers.StartDaemon(t, helpers.Options{})

	wantFormOK(t, d, "/rules", url.Values{"name": {c.Name}, "domains": {allowed}, "observe": {"true"}})
	d.WaitContainer(t, c.Name, func(ct types.Container, found bool) bool {
		return found && ct.Status == "active" && ct.Policy.Observe
	})
	expect(t, "observe mode", c.HTTPS(t, blocked, true), true)
	d.WaitFlow(t, "observed flow", flow(c.Name, types.VerdictAllow, types.ReasonSNIAllowed, named(blocked)))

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
			mu.Lock()
			t.Logf("dialogs: %q", dialogs)
			mu.Unlock()
			trace, _ := page.Evaluate("() => window.__trace")
			t.Logf("page trace: %v", trace)
			problems.mu.Lock()
			t.Logf("page problems: %q", problems.list)
			problems.mu.Unlock()
		}
	})
	goTo(t, page, d.URL+"/traffic")
	_, err := page.Evaluate(`() => {
		window.__trace = [];
		const log = s => window.__trace.push(s);
		document.addEventListener('click', e => log('click ' + e.target.outerHTML.slice(0, 160)), true);
		for (const n of ['htmx:confirm', 'htmx:beforeRequest', 'htmx:afterRequest', 'htmx:sendError', 'htmx:responseError', 'htmx:swapError'])
			document.addEventListener(n, e => log(n + ' ' + (e.detail.xhr ? e.detail.xhr.status : '')));
		const c = window.confirm;
		window.confirm = q => { log('confirm'); const r = c(q); log('confirm -> ' + r); return r; };
	}`)
	must(t, err)
	must(t, page.GetByLabel("Container", pw.PageGetByLabelOptions{Exact: pw.Bool(true)}).Fill(c.Name))

	ctl := page.Locator("#flow-rows .pctl[data-target='domain:" + blocked + "']").First()
	button := func(verb string) pw.Locator {
		return ctl.GetByRole("button", pw.LocatorGetByRoleOptions{Name: verb + " " + blocked + " for " + c.Name, Exact: pw.Bool(true)})
	}
	toast := page.Locator("#policy-toast")
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "would-block"))

	// Enforcing on the Rules page reaches the open live view.
	wantFormOK(t, d, "/rules/"+c.Name, url.Values{"domains": {allowed}})
	d.WaitContainer(t, c.Name, func(ct types.Container, found bool) bool { return found && !ct.Policy.Observe })
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "blocked"))
	expect(t, "enforced", c.HTTPS(t, blocked, true), false)
	expect(t, "allowed name", c.HTTPS(t, allowed, true), true)

	must(t, button("allow").Click())
	must(t, expectPW.Locator(toast).ToContainText("Allowed "+blocked))
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "allowed"))
	d.WaitContainer(t, c.Name, exact(allowed, blocked))
	expect(t, "allowed from the live view", c.HTTPS(t, blocked, true), true)
	if pol := getPolicy(t, d, "/api/v1/policies/"+c.Name); pol.Origin != "ui" {
		t.Fatalf("after allow: %+v", pol)
	}

	must(t, button("block").Click())
	must(t, expectPW.Locator(toast).ToContainText("Blocked "+blocked))
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "blocked"))
	d.WaitContainer(t, c.Name, exact(allowed))
	expect(t, "blocked from the live view", c.HTTPS(t, blocked, true), false)
	expect(t, "other name still allowed", c.HTTPS(t, allowed, true), true)

	must(t, toast.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Undo"}).Click())
	must(t, expectPW.Locator(toast).ToContainText("Undone"))
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "allowed"))
	d.WaitContainer(t, c.Name, exact(allowed, blocked))
	expect(t, "after undo", c.HTTPS(t, blocked, true), true)

	mu.Lock()
	if len(dialogs) != 2 || !strings.Contains(dialogs[0], "open HTTPS") || !strings.Contains(dialogs[1], "will be dropped") {
		t.Errorf("confirmations: %q", dialogs)
	}
	mu.Unlock()
	problems.mu.Lock()
	defer problems.mu.Unlock()
	for _, p := range problems.list {
		t.Error(p)
	}
}
