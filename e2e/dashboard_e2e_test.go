//go:build e2e

package e2e_test

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"blocky/e2e/helpers"
	"blocky/internal/types"
	pw "github.com/mxschmitt/playwright-go"
)

var expectPW = pw.NewPlaywrightAssertions(15000)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func expectVisible(l pw.Locator) error { return expectPW.Locator(l).ToBeVisible() }

func newPage(t *testing.T, b pw.Browser) pw.Page {
	t.Helper()
	ctx, err := b.NewContext()
	must(t, err)
	t.Cleanup(func() { _ = ctx.Close() })
	page, err := ctx.NewPage()
	must(t, err)
	return page
}

func goTo(t *testing.T, page pw.Page, u string) {
	t.Helper()
	if _, err := page.Goto(u); err != nil {
		t.Fatalf("goto %s: %v", u, err)
	}
}

// pageProblems collects what a page should never do: script errors, failed
// requests and requests to other hosts.
type pageProblems struct {
	mu   sync.Mutex
	list []string
}

func (p *pageProblems) add(s string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.list = append(p.list, s)
}

func watch(page pw.Page, origin string) *pageProblems {
	p := &pageProblems{}
	page.On("pageerror", func(err error) { p.add("page error: " + err.Error()) })
	page.On("console", func(m pw.ConsoleMessage) {
		if m.Type() == "error" {
			p.add("console error: " + m.Text())
		}
	})
	page.On("request", func(r pw.Request) {
		if !strings.HasPrefix(r.URL(), origin) && !strings.HasPrefix(r.URL(), "data:") {
			p.add("off-site request: " + r.URL())
		}
	})
	page.On("requestfailed", func(r pw.Request) {
		// Navigating away aborts in-flight polls.
		if f := r.Failure(); f != nil && !strings.Contains(f.Error(), "ERR_ABORTED") {
			p.add("failed request: " + r.URL() + ": " + f.Error())
		}
	})
	page.On("response", func(r pw.Response) {
		u, _ := url.Parse(r.URL())
		if strings.HasPrefix(u.Path, "/static/") && !strings.Contains(r.Headers()["cache-control"], "immutable") {
			p.add("static asset not cacheable: " + r.URL())
		}
	})
	return p
}

type mapGraph struct {
	Nodes []struct{ ID, Kind, Label, Mode, Status string }
	Edges []struct{ Source, Target, Verdict string }
}

// edge returns the verdict of the edge from the node labelled from to the
// node labelled to, or "" if there is none.
func (g mapGraph) edge(from, to string) string {
	ids := map[string]string{}
	for _, n := range g.Nodes {
		ids[n.ID] = n.Label
	}
	for _, e := range g.Edges {
		if ids[e.Source] == from && ids[e.Target] == to {
			return e.Verdict
		}
	}
	return ""
}

func TestDashboard(t *testing.T) {
	p := helpers.StartPeers(t)
	web := helpers.StartClient(t, p, "blocky-e2e-web", labels("ports", "53,443", "https-domains", allowed))
	peer := helpers.StartClient(t, p, "blocky-e2e-peer", labels())
	d := helpers.StartDaemon(t, helpers.Options{Config: `containers:
  - container: blocky-e2e-from-file
    allowed-ports: [5432]
`})
	wantStatus(t, d, http.MethodPut, "/api/v1/policies/blocky-e2e-from-api", `{"allowed_ports":[443]}`, http.StatusCreated)
	d.WaitContainer(t, web.Name, active("docker"))
	d.WaitContainer(t, peer.Name, func(c types.Container, found bool) bool { return found && c.Status == "active" && len(c.IPs) > 0 })
	traffic := func() {
		web.HTTPS(t, allowed, false)
		web.HTTPS(t, blocked, false)
	}
	traffic()
	d.WaitFlow(t, "web drop", flow(web.Name, types.VerdictDrop, types.ReasonSNIBlocked, named(blocked)))

	page := newPage(t, helpers.StartBrowser(t))
	problems := watch(page, d.URL)
	rows := page.Locator("#flow-rows tr")
	webRows := page.Locator("#flow-rows tr[data-container='" + web.Name + "']")

	t.Run("navigation and page basics", func(t *testing.T) {
		goTo(t, page, d.URL+"/")
		for _, nav := range []struct{ link, title string }{
			{"Containers", "Containers"}, {"Live traffic", "Live traffic"}, {"Map", "Map"}, {"DNS", "DNS"},
			{"Rules", "Rules"}, {"Settings", "Settings"}, {"Dashboard", "Overview"},
		} {
			link := page.GetByRole("navigation", pw.PageGetByRoleOptions{Name: "Main"}).
				GetByRole("link", pw.LocatorGetByRoleOptions{Name: regexp.MustCompile("^" + nav.link)})
			must(t, link.Click())
			must(t, expectPW.Locator(page.Locator("h1")).ToHaveText(nav.title))
			must(t, expectPW.Locator(link).ToHaveAttribute("aria-current", "page"))
			unlabelled, err := page.Evaluate(`() => [...document.querySelectorAll('input:not([type=hidden]), select, textarea')]
				.filter(e => !e.labels.length && !e.getAttribute('aria-label')).map(e => e.outerHTML)`)
			must(t, err)
			if l := unlabelled.([]any); len(l) > 0 {
				t.Errorf("%s: form controls without a label: %v", nav.title, l)
			}
		}
	})

	t.Run("overview", func(t *testing.T) {
		goTo(t, page, d.URL+"/?range=5m")
		must(t, expectPW.Locator(webRows.Filter(pw.LocatorFilterOptions{HasText: blocked})).Not().ToHaveCount(0))
		must(t, expectPW.Locator(page.Locator("#flow-rows")).Not().ToContainText(":53"))
		must(t, expectPW.Locator(page.Locator("#containers-frag")).ToContainText(web.Name))
		must(t, expectPW.Locator(page.Locator("#top-dest-frag")).ToContainText(allowed))
		must(t, expectPW.Locator(page.Locator("#chart .u-legend")).ToContainText(web.Name))

		_, err := page.Locator("#chart-group").SelectOption(pw.SelectOptionValues{Values: &[]string{"verdict"}})
		must(t, err)
		must(t, expectPW.Locator(page.Locator("#chart .u-legend")).ToContainText("drop"))

		// The KPI poll picks up new traffic.
		before, err := page.Locator("#donut-sub").TextContent()
		must(t, err)
		traffic()
		must(t, expectPW.Locator(page.Locator("#donut-sub")).Not().ToHaveText(before))

		must(t, page.GetByRole("navigation", pw.PageGetByRoleOptions{Name: "Time range"}).
			GetByRole("link", pw.LocatorGetByRoleOptions{Name: "15m"}).Click())
		must(t, expectPW.Page(page).ToHaveURL(regexp.MustCompile(`\?range=15m$`)))
		must(t, expectPW.Locator(page.Locator("[aria-current=true]")).ToHaveText("15m"))
	})

	t.Run("pause and resume", func(t *testing.T) {
		goTo(t, page, d.URL+"/traffic")
		must(t, expectPW.Locator(rows).Not().ToHaveCount(0))
		pause := page.Locator("#flow-pause")
		must(t, pause.Click())
		must(t, expectPW.Locator(pause).ToHaveAttribute("aria-pressed", "true"))
		n, err := rows.Count()
		must(t, err)
		traffic()
		time.Sleep(2 * time.Second)
		must(t, expectPW.Locator(rows).ToHaveCount(n))
		must(t, pause.Click())
		traffic()
		must(t, expectPW.Locator(rows).Not().ToHaveCount(n))

		// A filter change while paused resumes and shows the replayed rows.
		must(t, pause.Click())
		must(t, page.GetByLabel("Container", pw.PageGetByLabelOptions{Exact: pw.Bool(true)}).Fill(web.Name))
		must(t, expectPW.Locator(pause).ToHaveText("PAUSE"))
		must(t, expectPW.Locator(pause).ToHaveAttribute("aria-pressed", "false"))
		must(t, expectPW.Locator(webRows).Not().ToHaveCount(0))
		must(t, expectPW.Locator(page.Locator("#flow-rows tr:not([data-container='"+web.Name+"'])")).ToHaveCount(0))
	})

	t.Run("live traffic filters", func(t *testing.T) {
		exact := pw.PageGetByLabelOptions{Exact: pw.Bool(true)}
		goTo(t, page, d.URL+"/traffic")
		must(t, expectPW.Locator(page.Locator("#flow-rows tr[data-verdict=allow]")).Not().ToHaveCount(0))
		must(t, page.GetByLabel("drop", exact).Check())
		must(t, expectPW.Locator(page.Locator("#flow-rows tr[data-verdict=allow]")).ToHaveCount(0))
		must(t, expectPW.Locator(page.Locator("#flow-rows tr[data-verdict=drop]")).Not().ToHaveCount(0))
		must(t, page.GetByLabel("drop", exact).Uncheck())
		must(t, page.GetByLabel("Container", exact).Fill("no-such-container"))
		must(t, expectPW.Locator(rows).ToHaveCount(0))
		must(t, page.GetByLabel("Container", exact).Fill(""))
		must(t, page.GetByLabel("Name", exact).Fill(blocked))
		must(t, expectPW.Locator(rows).Not().ToHaveCount(0))
		must(t, expectPW.Locator(rows.Filter(pw.LocatorFilterOptions{HasNotText: blocked})).ToHaveCount(0))
	})

	t.Run("policy controls of a label-owned container", func(t *testing.T) {
		goTo(t, page, d.URL+"/traffic")
		ctl := webRows.Locator(".pctl[data-target='domain:" + blocked + "']").First()
		must(t, expectPW.Locator(ctl).ToHaveAttribute("data-state", "blocked"))
		allow := ctl.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "allow " + blocked + " for " + web.Name, Exact: pw.Bool(true)})
		must(t, expectPW.Locator(allow).ToHaveAttribute("aria-disabled", "true"))
		must(t, expectPW.Locator(allow).ToHaveAttribute("title", regexp.MustCompile("labels on container")))
		must(t, allow.Click(pw.LocatorClickOptions{Force: pw.Bool(true)}))
		must(t, expectPW.Locator(page.Locator("#policy-toast")).ToBeEmpty())
		goTo(t, page, d.URL+"/")
		must(t, expectPW.Locator(webRows).Not().ToHaveCount(0))
		must(t, expectPW.Locator(page.Locator("#flow-rows .pctl")).ToHaveCount(0))
	})

	t.Run("map", func(t *testing.T) {
		// Port 8080 is not in web's allowed ports: dropped at the SYN, so the
		// peer needs no listener.
		expect(t, "web to peer:8080", web.HTTPTo(t, peer.IP(t)+":8080"), false)
		traffic()
		var g mapGraph
		helpers.Eventually(t, 15*time.Second, func() bool {
			d.JSON(t, "/api/v1/graph?window=5m&container="+web.Name, &g)
			return g.edge(web.Name, allowed) == "allow" && g.edge(web.Name, blocked) == "drop" && g.edge(web.Name, peer.Name) == "drop"
		}, func() string { return fmt.Sprintf("graph: %+v", g) })
		d.JSON(t, "/api/v1/graph?window=5m&verdict=drop&container="+web.Name, &g)
		if g.edge(web.Name, allowed) != "" || g.edge(web.Name, blocked) != "drop" {
			t.Errorf("verdict=drop: %+v", g)
		}
		d.JSON(t, "/api/v1/graph?window=5m&include_dns=true&container="+web.Name, &g)
		if g.edge(web.Name, p.DNSIP) != "allow" {
			t.Errorf("include_dns: %+v", g)
		}

		goTo(t, page, d.URL+"/map?range=5m")
		edges := page.Locator("#map .edge")
		drop := page.Locator("#map .edge.edge--drop[data-target='d:" + blocked + "']")
		allow := page.Locator("#map .edge.edge--allow[data-target='d:" + allowed + "']")
		must(t, expectVisible(page.Locator("#map .node[data-id='d:"+allowed+"']")))
		must(t, expectPW.Locator(drop).ToHaveCount(1))
		must(t, expectPW.Locator(allow).ToHaveCount(1))
		peerNode := page.Locator("#map .node--container", pw.PageLocatorOptions{HasText: peer.Name})
		must(t, expectVisible(peerNode))
		peerID, err := peerNode.GetAttribute("data-id")
		must(t, err)
		must(t, expectPW.Locator(page.Locator("#map .edge.edge--drop[data-target='"+peerID+"']")).ToHaveCount(1))

		must(t, drop.Click())
		detail := page.Locator("#map-detail")
		must(t, expectPW.Locator(detail).ToContainText(web.Name+" → "+blocked))
		must(t, expectPW.Locator(detail).ToContainText("sni-blocked"))
		must(t, expectPW.Locator(detail.Locator("#map-flows tr")).Not().ToHaveCount(0))
		must(t, expectPW.Locator(page.Locator("#map .node.is-dim[data-id='d:"+allowed+"']")).ToHaveCount(1))

		exact := pw.PageGetByLabelOptions{Exact: pw.Bool(true)}
		must(t, page.GetByLabel("drop", exact).Uncheck())
		must(t, expectPW.Locator(drop).ToHaveCount(0))
		must(t, expectPW.Locator(allow).ToHaveCount(1))
		must(t, expectPW.Page(page).ToHaveURL(regexp.MustCompile(`verdict=allow`)))
		must(t, page.GetByLabel("drop", exact).Check())
		must(t, page.GetByLabel("DNS resolvers", exact).Check())
		must(t, expectPW.Locator(page.Locator("#map .node[data-id='dns:"+p.DNSIP+"']")).ToHaveCount(1))

		_, err = page.GetByLabel("Container", exact).SelectOption(pw.SelectOptionValues{Values: &[]string{peer.Name}})
		must(t, err)
		must(t, expectPW.Locator(edges).ToHaveCount(1))
		must(t, expectPW.Locator(page.Locator("#map .edge[data-target='"+peerID+"']")).ToHaveCount(1))
		_, err = page.Reload()
		must(t, err)
		must(t, expectPW.Locator(page.GetByLabel("Container", exact)).ToHaveValue(peer.Name))
		must(t, expectPW.Locator(edges).ToHaveCount(1))
		must(t, expectPW.Locator(page.GetByRole("navigation", pw.PageGetByRoleOptions{Name: "Time range"}).
			GetByRole("link", pw.LocatorGetByRoleOptions{Name: "15m"})).ToHaveAttribute("href", regexp.MustCompile(`container=`+peer.Name)))
	})

	t.Run("dns", func(t *testing.T) {
		goTo(t, page, d.URL+"/dns")
		must(t, expectPW.Locator(rows).Not().ToHaveCount(0))
		must(t, expectPW.Locator(rows.Filter(pw.LocatorFilterOptions{HasNotText: ":53"})).ToHaveCount(0))
		cache := page.Locator("#cache-tbody")
		// Keyed by IP: both names share the target's IP, the last one wins.
		must(t, expectPW.Locator(cache).ToContainText(regexp.MustCompile(`(allowed|blocked)\.test`)))
		must(t, expectPW.Locator(cache).ToContainText(p.TargetIP))
		must(t, expectPW.Locator(cache).ToContainText(web.Name))
	})

	t.Run("containers", func(t *testing.T) {
		goTo(t, page, d.URL+"/containers")
		must(t, expectPW.Locator(page.Locator("#containers-tbody")).ToContainText(web.Name))
		tabs := page.GetByRole("navigation", pw.PageGetByRoleOptions{Name: "Status filter"})
		must(t, tabs.GetByRole("link", pw.LocatorGetByRoleOptions{Name: "active"}).Click())
		must(t, expectPW.Page(page).ToHaveURL(regexp.MustCompile(`status=active`)))
		must(t, expectPW.Locator(page.Locator("#containers-tbody")).ToContainText(web.Name))
		must(t, tabs.GetByRole("link", pw.LocatorGetByRoleOptions{Name: "skipped"}).Click())
		must(t, expectPW.Locator(page.Locator("#containers-tbody")).Not().ToContainText(web.Name))
	})

	t.Run("rules", func(t *testing.T) {
		goTo(t, page, d.URL+"/rules")
		group := func(name string) pw.Locator {
			return page.Locator(".rule-group").Filter(pw.LocatorFilterOptions{Has: page.Locator(".cont__name", pw.PageLocatorOptions{HasText: regexp.MustCompile("^" + name + "$")})})
		}
		edit := func(name string) pw.Locator {
			t.Helper()
			must(t, group(name).Locator("details.policy-edit > summary").Click())
			return group(name).Locator("form.policy-form")
		}
		must(t, expectPW.Locator(group("blocky-e2e-from-file")).ToContainText("edit the file to change it"))
		must(t, expectPW.Locator(group("blocky-e2e-from-file").Locator("form.policy-form")).ToHaveCount(0))
		must(t, expectPW.Locator(group(web.Name)).ToContainText("change the labels"))
		must(t, expectPW.Locator(group(web.Name).Locator("form.policy-form")).ToHaveCount(0))
		must(t, expectVisible(edit("blocky-e2e-from-api").GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Save"})))

		newForm := page.Locator("form[action='/rules']")
		must(t, newForm.GetByLabel("Container name").Fill("blocky-e2e-new"))
		must(t, newForm.GetByLabel("Allow ports").Fill("443, http"))
		must(t, newForm.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Save"}).Click())
		must(t, expectVisible(page.GetByText(`port "http" is not a number`)))

		must(t, newForm.GetByLabel("Container name").Fill("blocky-e2e-new"))
		must(t, newForm.GetByLabel("Allow ports").Fill("443"))
		must(t, newForm.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Save"}).Click())
		must(t, expectVisible(page.GetByText("blocky-e2e-new created")))
		must(t, expectPW.Locator(group("blocky-e2e-new")).ToContainText("dashboard"))
		if pol := getPolicy(t, d, "/api/v1/policies/blocky-e2e-new"); pol.Origin != "ui" {
			t.Fatalf("created in the dashboard: %+v", pol)
		}

		must(t, edit("blocky-e2e-new").GetByLabel("Allow ports").Fill("8080"))
		must(t, group("blocky-e2e-new").GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Save"}).Click())
		must(t, expectVisible(page.GetByText("blocky-e2e-new updated")))
		must(t, expectPW.Locator(group("blocky-e2e-new").Locator(".label-chip")).ToHaveText("8080"))

		must(t, edit("blocky-e2e-new").GetByLabel("Allow IPs and CIDRs").Fill("10.0.0.1/8"))
		must(t, group("blocky-e2e-new").GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Save"}).Click())
		must(t, expectVisible(page.GetByText("did you mean 10.0.0.0/8")))
		must(t, edit("blocky-e2e-new").GetByLabel("Allow IPs and CIDRs").Fill("10.0.0.0/8, 192.168.1.10"))
		must(t, group("blocky-e2e-new").GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Save"}).Click())
		must(t, expectVisible(page.GetByText("blocky-e2e-new updated")))
		must(t, expectPW.Locator(group("blocky-e2e-new").Locator(".label-chip")).ToHaveText([]string{"8080", "10.0.0.0/8", "192.168.1.10"}))

		page.Once("dialog", func(d pw.Dialog) { _ = d.Accept() })
		must(t, group("blocky-e2e-new").GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Delete"}).Click())
		must(t, expectVisible(page.GetByText("blocky-e2e-new deleted")))
		must(t, expectPW.Locator(group("blocky-e2e-new")).ToHaveCount(0))

		// A new policy holds allow and deny lists of every kind and its default
		// action, and all of them survive a reload and the API.
		const name = "blocky-e2e-editor"
		const observeLabel = "Allow everything not denied, report what the allow lists would block (observe)"
		must(t, newForm.GetByLabel("Container name").Fill(name))
		must(t, newForm.GetByLabel("Deny everything not allowed").Check())
		must(t, newForm.GetByLabel("Allow HTTPS domains").Fill("allowed.test, *.allowed.test"))
		must(t, newForm.GetByLabel("Allow ports").Fill("53, 443"))
		must(t, newForm.GetByLabel("Allow IPs and CIDRs").Fill("10.10.0.0/16"))
		must(t, newForm.GetByLabel("Deny HTTPS domains").Fill("gist.allowed.test"))
		must(t, newForm.GetByLabel("Deny ports").Fill("8443"))
		must(t, newForm.GetByLabel("Deny IPs and CIDRs").Fill("10.10.5.0/24"))
		must(t, newForm.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Save"}).Click())
		must(t, expectVisible(page.GetByText(name+" created")))
		_, err := page.Reload()
		must(t, err)
		chips := []string{"allowed.test", "*.allowed.test", "53", "443", "10.10.0.0/16", "gist.allowed.test", "8443", "10.10.5.0/24"}
		must(t, expectPW.Locator(group(name).Locator(".label-chip")).ToHaveText(chips))
		must(t, expectPW.Locator(group(name).Locator(".label-chip.is-deny")).ToHaveText([]string{"gist.allowed.test", "8443", "10.10.5.0/24"}))
		must(t, expectPW.Locator(group(name).GetByTestId("deny-row")).ToHaveCount(3))
		must(t, expectPW.Locator(group(name).GetByTestId("default-action")).ToContainText("deny · everything not allowed"))
		form := edit(name)
		must(t, expectPW.Locator(form.GetByLabel("Allow HTTPS domains")).ToHaveValue("allowed.test, *.allowed.test"))
		must(t, expectPW.Locator(form.GetByLabel("Allow ports")).ToHaveValue("53, 443"))
		must(t, expectPW.Locator(form.GetByLabel("Allow IPs and CIDRs")).ToHaveValue("10.10.0.0/16"))
		must(t, expectPW.Locator(form.GetByLabel("Deny HTTPS domains")).ToHaveValue("gist.allowed.test"))
		must(t, expectPW.Locator(form.GetByLabel("Deny ports")).ToHaveValue("8443"))
		must(t, expectPW.Locator(form.GetByLabel("Deny IPs and CIDRs")).ToHaveValue("10.10.5.0/24"))
		must(t, expectPW.Locator(form.GetByLabel("Deny everything not allowed")).ToBeChecked())
		pol := getPolicy(t, d, "/api/v1/policies/"+name)
		if pol.Origin != "ui" || pol.Observe || !slices.Equal(pol.Domains, []string{"allowed.test", "*.allowed.test"}) ||
			!slices.Equal(pol.Ports, []int{53, 443}) || !slices.Equal(pol.CIDRs, []string{"10.10.0.0/16"}) ||
			!slices.Equal(pol.DeniedDomains, []string{"gist.allowed.test"}) || !slices.Equal(pol.DeniedPorts, []int{8443}) ||
			!slices.Equal(pol.DeniedCIDRs, []string{"10.10.5.0/24"}) {
			t.Fatalf("API sees %+v", pol)
		}

		must(t, form.GetByLabel(observeLabel).Check())
		must(t, form.GetByLabel("Deny HTTPS domains").Fill("*.*.allowed.test"))
		must(t, form.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Save"}).Click())
		must(t, expectVisible(page.GetByText("wildcard must be exactly one")))
		form = edit(name)
		must(t, form.GetByLabel(observeLabel).Check())
		must(t, form.GetByLabel("Deny HTTPS domains").Fill(""))
		must(t, form.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Save"}).Click())
		must(t, expectVisible(page.GetByText(name+" updated")))
		_, err = page.Reload()
		must(t, err)
		must(t, expectPW.Locator(group(name).GetByTestId("default-action")).ToContainText("would-be blocks are reported"))
		must(t, expectPW.Locator(edit(name).GetByLabel(observeLabel)).ToBeChecked())
		must(t, expectPW.Locator(group(name).GetByTestId("deny-row")).ToHaveCount(2))
		if pol := getPolicy(t, d, "/api/v1/policies/"+name); !pol.Observe || len(pol.CIDRs) != 1 || len(pol.DeniedDomains) != 0 || len(pol.DeniedPorts) != 1 {
			t.Fatalf("after switching to observe: %+v", pol)
		}
		wantStatus(t, d, http.MethodDelete, "/api/v1/policies/"+name, "", http.StatusNoContent)

		exForm := page.Locator("form[action='/exclusions']")
		must(t, exForm.GetByLabel("Exclusion match").Fill("10.9.0.1/16"))
		must(t, exForm.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Add"}).Click())
		must(t, expectVisible(page.GetByText("did you mean 10.9.0.0/16")))
		must(t, exForm.GetByLabel("Exclusion match").Fill("10.9.0.0/16"))
		must(t, exForm.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Add"}).Click())
		must(t, expectVisible(page.GetByText("10.9.0.0/16 excluded")))
		ex := page.Locator("#exclusions .rule-group[data-exclusion='10.9.0.0/16']")
		must(t, expectPW.Locator(ex).ToContainText("dashboard"))
		must(t, expectPW.Locator(ex.GetByTestId("exclusion-hits")).ToHaveText("0 hidden"))
		must(t, ex.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Delete exclusion 10.9.0.0/16"}).Click())
		must(t, expectVisible(page.GetByText("exclusion deleted")))
		must(t, expectPW.Locator(ex).ToHaveCount(0))
	})

	t.Run("settings and theme", func(t *testing.T) {
		goTo(t, page, d.URL+"/settings")
		must(t, expectPW.Locator(page.Locator("dl.kv")).ToContainText("/etc/blocky/blocky.yaml"))
		must(t, expectPW.Locator(page.GetByRole("button", pw.PageGetByRoleOptions{Name: regexp.MustCompile("^Sign out")})).ToHaveCount(0))
		must(t, page.GetByRole("button", pw.PageGetByRoleOptions{Name: "Toggle theme"}).Click())
		must(t, expectPW.Locator(page.Locator("html")).ToHaveAttribute("data-theme", "light"))
		_, err := page.Reload()
		must(t, err)
		must(t, expectPW.Locator(page.Locator("html")).ToHaveAttribute("data-theme", "light"))
	})

	t.Run("export", func(t *testing.T) {
		resp, err := page.Request().Get(d.URL + "/api/v1/flows")
		must(t, err)
		body, err := resp.Text()
		must(t, err)
		if resp.Status() != http.StatusOK || !strings.Contains(body, web.Name) {
			t.Fatalf("export: %d %.200s", resp.Status(), body)
		}
	})

	problems.mu.Lock()
	defer problems.mu.Unlock()
	for _, p := range problems.list {
		t.Error(p)
	}
}
