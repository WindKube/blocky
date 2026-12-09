//go:build e2e

package e2e_test

import (
	"net/http"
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
			problems.mu.Lock()
			t.Logf("page problems: %q", problems.list)
			problems.mu.Unlock()
		}
	})
	goTo(t, page, d.URL+"/traffic")
	must(t, page.GetByLabel("Container", pw.PageGetByLabelOptions{Exact: pw.Bool(true)}).Fill(c.Name))

	ctl := page.Locator("#flow-rows .pctl[data-target='domain:" + blocked + "']").First()
	button := func(verb string) pw.Locator {
		return ctl.GetByRole("button", pw.LocatorGetByRoleOptions{Name: verb + " " + blocked + " for " + c.Name, Exact: pw.Bool(true)})
	}
	toast := page.Locator("#policy-toast")
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "would-block"))

	// Blocking in observe mode adds a deny entry, which the datapath enforces.
	must(t, button("block").Click())
	must(t, expectPW.Locator(toast).ToContainText("Blocked "+blocked))
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "denied"))
	d.WaitContainer(t, c.Name, func(ct types.Container, found bool) bool {
		return found && ct.Policy.Observe && slices.Equal(ct.Policy.DenyExact, []string{blocked})
	})
	expect(t, "denied in observe mode", c.HTTPS(t, blocked, true), false)
	expect(t, "observe mode passes the rest", c.HTTPS(t, allowed, true), true)
	d.WaitFlow(t, "denied flow", flow(c.Name, types.VerdictDrop, types.ReasonSNIDenied, named(blocked)))
	must(t, button("allow").Click())
	must(t, expectPW.Locator(toast).ToContainText("Allowed "+blocked))
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "allowed"))
	d.WaitContainer(t, c.Name, func(ct types.Container, found bool) bool {
		return found && len(ct.Policy.DenyExact) == 0 && slices.Equal(ct.Policy.Exact, []string{allowed, blocked})
	})
	expect(t, "deny lifted", c.HTTPS(t, blocked, true), true)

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

func cidrs(want ...string) func(types.Container, bool) bool {
	return func(c types.Container, found bool) bool {
		return found && c.Status == "active" && slices.Equal(c.Policy.CIDRs, want)
	}
}

// TestAllowBlockByIP sets CIDR rules through the API, then allows and blocks
// the target's IP from the live view. The target serves HTTPS on 443 and
// plain HTTP on 8080 from one IP, so an IP rule also opens HTTPS to any SNI.
func TestAllowBlockByIP(t *testing.T) {
	p := helpers.StartPeers(t)
	c := helpers.StartClient(t, p, "blocky-e2e-ip", nil)
	d := helpers.StartDaemon(t, helpers.Options{})
	path := "/api/v1/policies/" + c.Name

	wantStatus(t, d, http.MethodPut, path, `{"allowed_https_domains":["`+allowed+`"]}`, http.StatusCreated)
	d.WaitContainer(t, c.Name, cidrs())
	expect(t, "no cidr: http", c.HTTP(t), false)
	expect(t, "no cidr: allowed name", c.HTTPS(t, allowed, true), true)

	wantStatus(t, d, http.MethodPut, path, `{"allowed_https_domains":["`+allowed+`"],"allowed_cidrs":["`+p.TargetIP+`"]}`, http.StatusOK)
	d.WaitContainer(t, c.Name, cidrs(p.TargetIP+"/32"))
	expect(t, "api cidr: http", c.HTTP(t), true)
	expect(t, "api cidr: any name to the ip", c.HTTPS(t, blocked, true), true)
	d.WaitFlow(t, "cidr-allowed", flow(c.Name, types.VerdictAllow, types.ReasonCIDRAllowed, port(8080)))
	if pol := getPolicy(t, d, path); !slices.Equal(pol.CIDRs, []string{p.TargetIP}) {
		t.Fatalf("api policy: %+v", pol)
	}
	for _, bad := range []string{"0.0.0.0/0", "10.0.0.1/8", "fd00::/8"} {
		wantStatus(t, d, http.MethodPut, path, `{"allowed_cidrs":["`+bad+`"]}`, http.StatusUnprocessableEntity)
	}

	wantStatus(t, d, http.MethodPut, path, `{"allowed_https_domains":["`+allowed+`"]}`, http.StatusOK)
	d.WaitContainer(t, c.Name, cidrs())
	expect(t, "cidr removed: http", c.HTTP(t), false)
	expect(t, "cidr removed: blocked name", c.HTTPS(t, blocked, true), false)
	expect(t, "cidr removed: allowed name", c.HTTPS(t, allowed, true), true)
	d.WaitFlow(t, "http drop", flow(c.Name, types.VerdictDrop, types.ReasonNonTLSRestricted, port(8080)))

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
	goTo(t, page, d.URL+"/traffic")
	must(t, page.GetByLabel("Container", pw.PageGetByLabelOptions{Exact: pw.Bool(true)}).Fill(c.Name))

	ctl := page.Locator("#flow-rows .pctl[data-target='ip:" + p.TargetIP + ":8080/tcp']").First()
	button := func(verb string) pw.Locator {
		return ctl.GetByRole("button", pw.LocatorGetByRoleOptions{Name: verb + " " + p.TargetIP + " for " + c.Name, Exact: pw.Bool(true)})
	}
	toast := page.Locator("#policy-toast")
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "blocked"))

	must(t, button("allow").Click())
	must(t, expectPW.Locator(toast).ToContainText("Allowed "+p.TargetIP))
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "allowed"))
	d.WaitContainer(t, c.Name, cidrs(p.TargetIP+"/32"))
	expect(t, "allowed from the live view", c.HTTP(t), true)
	if pol := getPolicy(t, d, path); pol.Origin != "api" || !slices.Equal(pol.CIDRs, []string{p.TargetIP + "/32"}) {
		t.Fatalf("after allow, the api policy keeps its origin: %+v", pol)
	}

	must(t, button("block").Click())
	must(t, expectPW.Locator(toast).ToContainText("Blocked "+p.TargetIP))
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "blocked"))
	d.WaitContainer(t, c.Name, cidrs())
	expect(t, "blocked from the live view", c.HTTP(t), false)
	expect(t, "name still allowed", c.HTTPS(t, allowed, true), true)

	must(t, toast.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Undo"}).Click())
	must(t, expectPW.Locator(toast).ToContainText("Undone"))
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "allowed"))
	d.WaitContainer(t, c.Name, cidrs(p.TargetIP+"/32"))
	expect(t, "after undo", c.HTTP(t), true)

	mu.Lock()
	if len(dialogs) != 2 || !strings.Contains(dialogs[1], "will be dropped") {
		t.Errorf("confirmations: %q", dialogs)
	}
	mu.Unlock()
	problems.mu.Lock()
	defer problems.mu.Unlock()
	for _, p := range problems.list {
		t.Error(p)
	}
}
