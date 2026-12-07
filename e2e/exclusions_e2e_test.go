//go:build e2e

package e2e_test

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"blocky/e2e/helpers"
	"blocky/internal/types"
	pw "github.com/mxschmitt/playwright-go"
)

type exclusion struct {
	Container string `json:"container"`
	ID        string `json:"id"`
	Match     string `json:"match"`
	Origin    string `json:"origin"`
	ReadOnly  bool   `json:"read_only"`
	Hits      uint64 `json:"hits"`
}

// findExclusion returns the exclusion in effect for match and container.
func findExclusion(t *testing.T, d *helpers.Daemon, container, match string) exclusion {
	t.Helper()
	var out struct{ Exclusions []exclusion }
	d.JSON(t, "/api/v1/exclusions", &out)
	for _, e := range out.Exclusions {
		if e.Match == match && e.Container == container {
			return e
		}
	}
	t.Fatalf("no exclusion %q for %q in %+v", match, container, out.Exclusions)
	return exclusion{}
}

// noFlow fails if /api/v1/flows holds an event matching ok.
func noFlow(t *testing.T, d *helpers.Daemon, desc string, ok func(types.FlowEvent) bool) {
	t.Helper()
	var out struct{ Flows []types.FlowEvent }
	d.JSON(t, "/api/v1/flows", &out)
	for _, ev := range out.Flows {
		if ok(ev) {
			t.Fatalf("%s: excluded flow collected: %+v", desc, ev)
		}
	}
}

// waitNoFlow waits until /api/v1/flows holds no event matching ok: a purge
// runs after the write that triggers it returns.
func waitNoFlow(t *testing.T, d *helpers.Daemon, desc string, ok func(types.FlowEvent) bool) {
	t.Helper()
	helpers.Eventually(t, 10*time.Second, func() bool {
		var out struct{ Flows []types.FlowEvent }
		d.JSON(t, "/api/v1/flows", &out)
		for _, ev := range out.Flows {
			if ok(ev) {
				return false
			}
		}
		return true
	}, func() string { return desc + ": excluded flows still collected" })
}

func toTarget(ip string) func(types.FlowEvent) bool {
	return func(ev types.FlowEvent) bool { return ev.DstIP == ip }
}

func graphEdge(t *testing.T, d *helpers.Daemon, from, to string) string {
	t.Helper()
	var g mapGraph
	d.JSON(t, "/api/v1/graph?window=1h", &g)
	return g.edge(from, to)
}

func TestExclusions(t *testing.T) {
	p := helpers.StartPeers(t)
	c := helpers.StartClient(t, p, "blocky-e2e-excl", nil)
	policy := "containers:\n  - container: blocky-e2e-excl\n    allowed-https-domains: [allowed.test]\n"
	d := helpers.StartDaemon(t, helpers.Options{Config: policy + fmt.Sprintf("exclusions:\n  - match: %s/32\n", p.TargetIP)})
	d.WaitContainer(t, c.Name, active("file"))

	t.Run("yaml cidr", func(t *testing.T) {
		expect(t, "allowed name", c.HTTPS(t, allowed, true), true)
		expect(t, "blocking still works", c.HTTPS(t, blocked, true), false)
		// Blocked flows to an excluded destination stay visible by default.
		d.WaitFlow(t, "blocked flow", flow(c.Name, types.VerdictDrop, types.ReasonSNIBlocked, named(blocked)))
		noFlow(t, d, "allowed flow to the target", func(ev types.FlowEvent) bool {
			return ev.ContainerName == c.Name && ev.Verdict == types.VerdictAllow && ev.DstIP == p.TargetIP
		})
		if v := graphEdge(t, d, c.Name, allowed); v != "" {
			t.Errorf("map edge to %s: %q, want none", allowed, v)
		}
		e := findExclusion(t, d, "", p.TargetIP)
		if e.Origin != "file" || !e.ReadOnly || e.Hits == 0 {
			t.Errorf("file exclusion = %+v, want read-only with hits", e)
		}
		wantStatus(t, d, http.MethodDelete, "/api/v1/exclusions/"+e.ID, "", http.StatusConflict)
		wantFormError(t, d, "/exclusions/"+e.ID+"/delete", nil)

		d.WriteConfig(t, policy)
		helpers.Eventually(t, 10*time.Second, func() bool {
			var out struct{ Exclusions []exclusion }
			d.JSON(t, "/api/v1/exclusions", &out)
			return len(out.Exclusions) == 0
		}, func() string { return "file exclusion still listed" })
		expect(t, "allowed name", c.HTTPS(t, allowed, true), true)
		d.WaitFlow(t, "allowed flow once the exclusion is gone", flow(c.Name, types.VerdictAllow, types.ReasonSNIAllowed, toTarget(p.TargetIP)))
	})

	t.Run("live traffic exclude with undo", func(t *testing.T) {
		page := newPage(t, helpers.StartBrowser(t))
		problems := watch(page, d.URL)
		t.Cleanup(func() {
			if t.Failed() {
				problems.mu.Lock()
				t.Logf("page problems: %q", problems.list)
				problems.mu.Unlock()
			}
		})
		goTo(t, page, d.URL+"/traffic")
		must(t, page.GetByLabel("Container", pw.PageGetByLabelOptions{Exact: pw.Bool(true)}).Fill(c.Name))
		rows := page.Locator("#flow-rows tr", pw.PageLocatorOptions{HasText: allowed})
		must(t, expectPW.Locator(rows.First()).ToBeVisible())

		menu := rows.First().Locator("details.xmenu")
		must(t, menu.Locator("summary").Click())
		must(t, menu.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "exclude " + allowed, Exact: pw.Bool(true)}).Click())
		toast := page.Locator("#policy-toast")
		must(t, expectPW.Locator(toast).ToContainText("Excluded "+allowed))
		// Purged at once from the open page and from the API.
		must(t, expectPW.Locator(rows).ToHaveCount(0))
		noFlow(t, d, "after exclude", flow(c.Name, types.VerdictAllow, types.ReasonSNIAllowed, named(allowed)))
		expect(t, "excluded name still allowed", c.HTTPS(t, allowed, true), true)
		expect(t, "blocking still works", c.HTTPS(t, blocked, true), false)
		d.WaitFlow(t, "blocked flow still shown", flow(c.Name, types.VerdictDrop, types.ReasonSNIBlocked, named(blocked)))
		time.Sleep(time.Second)
		noFlow(t, d, "new excluded flow", flow(c.Name, types.VerdictAllow, types.ReasonSNIAllowed, named(allowed)))
		if v := graphEdge(t, d, c.Name, allowed); v != "" {
			t.Errorf("map edge to %s after exclude: %q", allowed, v)
		}

		must(t, toast.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Undo"}).Click())
		must(t, expectPW.Locator(toast).ToContainText("Undone"))
		expect(t, "allowed name", c.HTTPS(t, allowed, true), true)
		must(t, expectPW.Locator(rows.First()).ToBeVisible())
		problems.mu.Lock()
		defer problems.mu.Unlock()
		if len(problems.list) > 0 {
			t.Errorf("page problems: %q", problems.list)
		}
	})

	t.Run("rules page and api", func(t *testing.T) {
		wantFormOK(t, d, "/exclusions", url.Values{"match": {"*.test"}, "container": {c.Name}})
		waitNoFlow(t, d, "after the dashboard exclusion", func(ev types.FlowEvent) bool {
			return ev.ContainerName == c.Name && ev.Verdict == types.VerdictAllow && ev.Name == allowed
		})
		e := findExclusion(t, d, c.Name, "*.test")
		id := e.ID
		if e.Origin != "ui" || e.ReadOnly {
			t.Errorf("dashboard exclusion = %+v", e)
		}
		// The API adopts it and may delete it.
		wantStatus(t, d, http.MethodPut, "/api/v1/exclusions/"+id, `{"match":"*.test","container":"`+c.Name+`","hide_blocked":true}`, http.StatusOK)
		expect(t, "hidden blocked flow is still blocked", c.HTTPS(t, blocked, true), false)
		time.Sleep(time.Second)
		noFlow(t, d, "hide_blocked", flow(c.Name, types.VerdictDrop, types.ReasonSNIBlocked, named(blocked)))
		wantStatus(t, d, http.MethodDelete, "/api/v1/exclusions/"+id, "", http.StatusNoContent)
		wantStatus(t, d, http.MethodPost, "/api/v1/exclusions", `{"match":"fd00::/8"}`, http.StatusUnprocessableEntity)
	})
}
