//go:build e2e

package e2e_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"blocky/e2e/helpers"
	"blocky/internal/types"
	pw "github.com/mxschmitt/playwright-go"
)

func observed(c types.Container, found bool) bool {
	return found && c.Status == "observed" && !c.HasPolicy && c.Policy.Observe
}

// BLOCKY_SCOPE=labeled (the default) leaves a container without a policy
// alone; TestLabelPolicies covers the labeled ones.
func TestScopeLabeledSkipsUnlabeled(t *testing.T) {
	p := helpers.StartPeers(t)
	plain := helpers.StartClient(t, p, "blocky-e2e-scope-plain", nil)
	web := helpers.StartClient(t, p, "blocky-e2e-scope-web", labels("https-domains", allowed))
	d := helpers.StartDaemon(t, helpers.Options{})
	d.WaitContainer(t, web.Name, active("docker"))
	if c, found := d.Container(t, plain.Name); found {
		t.Fatalf("unlabeled container recorded in scope labeled: %+v", c)
	}
	expect(t, "unlabeled", plain.HTTP(t), true)
}

// BLOCKY_SCOPE=all observes every container without a policy and never
// blocks or pauses it; label policies are enforced as before.
func TestScopeAll(t *testing.T) {
	p := helpers.StartPeers(t)
	plain := helpers.StartClient(t, p, "blocky-e2e-scope-plain", nil)
	ignored := helpers.StartClient(t, p, "blocky-e2e-scope-ignored", map[string]string{"blocky.ignore": "true"})
	web := helpers.StartClient(t, p, "blocky-e2e-scope-web", labels("https-domains", allowed))
	hostNet := helpers.StartNetworkClient(t, "blocky-e2e-scope-hostnet", "host")
	d := helpers.StartDaemon(t, helpers.Options{Env: map[string]string{"BLOCKY_SCOPE": "all"}})

	d.WaitContainer(t, plain.Name, observed)
	d.WaitContainer(t, web.Name, active("docker"))
	d.WaitContainer(t, hostNet.Name, func(c types.Container, found bool) bool {
		return found && c.Status == "unobservable:unfilterable-interface" && !c.HasPolicy
	})
	if hostNet.Paused(t) {
		t.Fatal("observed host-network container was paused")
	}
	var out struct{ Containers []types.Container }
	d.JSON(t, "/api/v1/containers", &out)
	for _, c := range out.Containers {
		if c.Name == ignored.Name || c.ID == d.ID {
			t.Errorf("excluded container recorded: %+v", c)
		}
	}
	var st struct{ Scope string }
	d.JSON(t, "/api/v1/settings", &st)
	if st.Scope != "all" {
		t.Errorf("settings scope = %q", st.Scope)
	}

	expect(t, "observed https", plain.HTTPS(t, blocked, true), true)
	expect(t, "observed http", plain.HTTP(t), true)
	d.WaitFlow(t, "observed sni", flow(plain.Name, types.VerdictAllow, types.ReasonSNIAllowed, named(blocked)))
	d.WaitFlow(t, "observed 8080", flow(plain.Name, types.VerdictAllow, types.ReasonPortAllowed, port(8080)))
	// Caddy is observed too and exposes 443: its replies pass via ct. On the
	// map, plain's flows to it end at Caddy's container node, not a domain.
	var flows struct{ Flows []types.FlowEvent }
	d.JSON(t, "/api/v1/flows", &flows)
	for _, ev := range flows.Flows {
		if ev.SrcPort == 443 {
			t.Errorf("reply from an exposed port emitted a flow: %+v", ev)
		}
	}
	var g mapGraph
	helpers.Eventually(t, 15*time.Second, func() bool {
		d.JSON(t, "/api/v1/graph?window=5m&container="+plain.Name, &g)
		for _, n := range g.Nodes {
			if n.Label == plain.Name && n.Mode == "observe" && n.Status == "observed" {
				for _, e := range g.Edges {
					if e.Source == n.ID && e.Verdict == "allow" {
						return true
					}
				}
			}
		}
		return false
	}, func() string { return fmt.Sprintf("graph: %+v", g) })
	expect(t, "label policy enforced", web.HTTPS(t, blocked, true), false)
	expect(t, "label policy allows", web.HTTPS(t, allowed, true), true)

	wantStatus(t, d, http.MethodPut, "/api/v1/policies/"+plain.Name, `{"allowed_https_domains":["`+allowed+`"]}`, http.StatusCreated)
	d.WaitContainer(t, plain.Name, active("api"))
	expect(t, "api policy enforced", plain.HTTPS(t, blocked, true), false)
	expect(t, "api policy allows", plain.HTTPS(t, allowed, true), true)
	wantStatus(t, d, http.MethodDelete, "/api/v1/policies/"+plain.Name, "", http.StatusNoContent)
	d.WaitContainer(t, plain.Name, observed)
	expect(t, "observed again", plain.HTTPS(t, blocked, true), true)

	page := newPage(t, helpers.StartBrowser(t))
	problems := watch(page, d.URL)

	goTo(t, page, d.URL+"/rules")
	must(t, expectPW.Locator(page.GetByTestId("scope")).ToHaveText("scope: all"))
	goTo(t, page, d.URL+"/settings")
	must(t, expectPW.Locator(page.Locator("dl.kv")).ToContainText("BLOCKY_SCOPE"))

	goTo(t, page, d.URL+"/map?range=5m&container="+plain.Name)
	plainNode := page.Locator("#map .node--container", pw.PageLocatorOptions{HasText: plain.Name})
	must(t, expectVisible(plainNode))
	must(t, expectPW.Locator(plainNode).ToContainText("observe"))
	plainID, err := plainNode.GetAttribute("data-id")
	must(t, err)
	must(t, expectPW.Locator(page.Locator("#map .edge[data-source='"+plainID+"']")).Not().ToHaveCount(0))

	goTo(t, page, d.URL+"/containers")
	row := page.Locator("tr", pw.PageLocatorOptions{HasText: plain.Name})
	must(t, expectPW.Locator(row).ToContainText("observed"))
	must(t, expectPW.Locator(page.Locator("tr", pw.PageLocatorOptions{HasText: hostNet.Name})).ToContainText("not observable"))

	// A first allow from live traffic creates an observe-mode dashboard policy.
	goTo(t, page, d.URL+"/traffic")
	must(t, page.GetByLabel("Container", pw.PageGetByLabelOptions{Exact: pw.Bool(true)}).Fill(plain.Name))
	plain.HTTPS(t, blocked, true)
	ctl := page.Locator("#flow-rows .pctl[data-target='domain:" + blocked + "']").First()
	must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "observed"))
	must(t, ctl.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "allow " + blocked + " for " + plain.Name, Exact: pw.Bool(true)}).Click())
	must(t, expectPW.Locator(page.Locator("#policy-toast")).ToContainText("Allowed "+blocked))
	d.WaitContainer(t, plain.Name, func(c types.Container, found bool) bool {
		return found && c.Status == "active" && c.Origin == "ui" && c.Policy.Observe
	})
	expect(t, "observe-mode policy", plain.HTTP(t), true)

	problems.mu.Lock()
	defer problems.mu.Unlock()
	for _, p := range problems.list {
		t.Error(p)
	}
}

// BLOCKY_SCOPE=selected observes only the containers named in
// BLOCKY_OBSERVE or labelled blocky.observe=true, fail-open: one blocky
// can't attach to is never paused. Everything else is left alone, and a
// selected container with a policy is enforced as usual.
func TestScopeSelected(t *testing.T) {
	p := helpers.StartPeers(t)
	byName := helpers.StartClient(t, p, "blocky-e2e-selected-name", nil)
	byLabel := helpers.StartClient(t, p, "blocky-e2e-selected-label", map[string]string{"blocky.observe": "true"})
	plain := helpers.StartClient(t, p, "blocky-e2e-selected-plain", nil)
	webLabels := labels("https-domains", allowed)
	webLabels["blocky.observe"] = "true"
	web := helpers.StartClient(t, p, "blocky-e2e-selected-web", webLabels)
	hostNet := helpers.StartNetworkClient(t, "blocky-e2e-selected-hostnet", "host")
	d := helpers.StartDaemon(t, helpers.Options{Env: map[string]string{
		"BLOCKY_SCOPE":   "selected",
		"BLOCKY_OBSERVE": byName.Name + "," + hostNet.Name,
	}})

	d.WaitContainer(t, byName.Name, observed)
	d.WaitContainer(t, byLabel.Name, observed)
	d.WaitContainer(t, web.Name, active("docker"))
	d.WaitContainer(t, hostNet.Name, func(c types.Container, found bool) bool {
		return found && c.Status == "unobservable:unfilterable-interface" && !c.HasPolicy
	})
	if hostNet.Paused(t) {
		t.Fatal("selected host-network container was paused")
	}
	if c, found := d.Container(t, plain.Name); found {
		t.Fatalf("unselected container recorded: %+v", c)
	}
	var st struct {
		Scope   string
		Observe []string
	}
	d.JSON(t, "/api/v1/settings", &st)
	if st.Scope != "selected" || strings.Join(st.Observe, ",") != byName.Name+","+hostNet.Name {
		t.Errorf("settings = %+v", st)
	}

	expect(t, "unselected", plain.HTTPS(t, blocked, true), true)
	expect(t, "selected by name", byName.HTTPS(t, blocked, true), true)
	expect(t, "selected by label", byLabel.HTTP(t), true)
	d.WaitFlow(t, "by name sni", flow(byName.Name, types.VerdictAllow, types.ReasonSNIAllowed, named(blocked)))
	d.WaitFlow(t, "by label 8080", flow(byLabel.Name, types.VerdictAllow, types.ReasonPortAllowed, port(8080)))
	expect(t, "selected policy enforced", web.HTTPS(t, blocked, true), false)
	expect(t, "selected policy allows", web.HTTPS(t, allowed, true), true)

	var flows struct{ Flows []types.FlowEvent }
	d.JSON(t, "/api/v1/flows", &flows)
	for _, ev := range flows.Flows {
		if ev.ContainerName == plain.Name {
			t.Errorf("unselected container emitted a flow: %+v", ev)
		}
	}
}
