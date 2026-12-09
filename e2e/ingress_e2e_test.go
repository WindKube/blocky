//go:build e2e

package e2e_test

import (
	"testing"

	"blocky/e2e/helpers"
	"blocky/internal/history"
	pw "github.com/mxschmitt/playwright-go"
)

// TestIngress: a client calls a server on its exposed port. The server
// records the client as an ingress peer on 8080, the client records the
// server as an egress destination, and the dashboard labels and filters
// both directions.
func TestIngress(t *testing.T) {
	p := helpers.StartPeers(t)
	srv := helpers.StartServer(t, "blocky-e2e-ingress-srv")
	cli := helpers.StartClient(t, p, "blocky-e2e-ingress-cli", nil)
	policy := "containers:\n  - container: " + srv.Name + "\n    allowed-https-domains: [allowed.test]\n" +
		"  - container: " + cli.Name + "\n    allowed-ports: [8080]\n"
	d := helpers.StartDaemon(t, helpers.Options{Config: policy})
	d.WaitContainer(t, srv.Name, active("file"))
	d.WaitContainer(t, cli.Name, active("file"))
	cliIP := cli.IP(t)
	peerKey := cliIP + ":8080"
	srvKey := srv.IP + ":8080"

	expect(t, "client to server", cli.HTTPTo(t, srv.IP+":8080"), true)
	expect(t, "client https is blocked", cli.HTTPS(t, allowed, true), false)

	waitDests(t, d, srv.Name, "server ingress", func(m map[string]containerDest) bool { return m[peerKey].Count > 0 })
	in := containerDests(t, d, srv.Name, "range=1h&direction=ingress")[peerKey]
	if in.Direction != history.Ingress || in.Kind != history.KindIP || in.Proto != "tcp" || in.Reply ||
		in.Verdict != history.Observed || in.Rule != "" {
		t.Errorf("server ingress = %+v", in)
	}
	if _, found := containerDests(t, d, srv.Name, "range=1h&direction=egress")[peerKey]; found {
		t.Error("the server's replies were recorded as egress")
	}
	out := waitDests(t, d, cli.Name, "client egress", func(m map[string]containerDest) bool { return m[srvKey].Allowed > 0 })[srvKey]
	if out.Direction != history.Egress || out.Verdict != history.Allowed {
		t.Errorf("client egress = %+v", out)
	}
	if _, found := containerDests(t, d, cli.Name, "range=1h&direction=ingress")[srvKey]; found {
		t.Error("the client recorded ingress from the server")
	}

	page := newPage(t, helpers.StartBrowser(t))
	problems := watch(page, d.URL)
	t.Cleanup(func() {
		if t.Failed() {
			problems.mu.Lock()
			t.Logf("page problems: %q", problems.list)
			problems.mu.Unlock()
		}
	})

	// Container page: the client is a peer, labelled ingress, not enforced.
	goTo(t, page, d.URL+"/containers/"+srv.Name)
	peerRow := page.Locator("#dest-rows tr[data-host='" + cliIP + "'][data-port='8080/tcp']")
	must(t, expectPW.Locator(peerRow).ToContainText("ingress"))
	must(t, expectPW.Locator(peerRow).ToContainText("not enforced"))
	must(t, expectPW.Locator(page.GetByLabel("Totals").Locator("[data-total=observed]")).Not().ToHaveText("0"))
	_, err := page.Locator("#hist-direction").SelectOption(pw.SelectOptionValues{Values: &[]string{"egress"}})
	must(t, err)
	must(t, expectPW.Page(page).ToHaveURL(d.URL+"/containers/"+srv.Name+"?range=24h&search=&direction=egress"))
	must(t, expectPW.Locator(peerRow).ToHaveCount(0))
	_, err = page.Locator("#hist-direction").SelectOption(pw.SelectOptionValues{Values: &[]string{"ingress"}})
	must(t, err)
	must(t, expectVisible(peerRow))
	must(t, expectPW.Locator(page.Locator("#dest-table th").First()).ToHaveText("Peer"))

	// The peer opens the Destinations view as an ingress peer.
	must(t, peerRow.GetByRole("link", pw.LocatorGetByRoleOptions{Name: cliIP, Exact: pw.Bool(true)}).Click())
	must(t, expectPW.Page(page).ToHaveURL(d.URL+"/destinations?direction=ingress&host="+cliIP))
	must(t, expectPW.Locator(page.Locator("#host-title")).ToHaveText(cliIP))
	must(t, expectPW.Locator(page.Locator("#history-chart")).ToHaveAttribute("aria-label", "Traffic from peer "+cliIP))
	containers := page.Locator("#host-containers tr")
	must(t, expectPW.Locator(containers).ToHaveCount(1))
	must(t, expectPW.Locator(containers.First()).ToContainText(srv.Name))
	must(t, expectPW.Locator(containers.First()).ToContainText("ingress"))
	must(t, expectPW.Locator(page.Locator("table[aria-label=Destinations] th").First()).ToHaveText("Peer"))

	// Destinations list, both directions, then only egress.
	goTo(t, page, d.URL+"/destinations")
	hostRow := func(host string) pw.Locator {
		return page.Locator("#host-rows tr[data-host='" + host + "'][data-port='8080/tcp']")
	}
	must(t, expectPW.Locator(hostRow(cliIP)).ToContainText("ingress"))
	must(t, expectPW.Locator(hostRow(srv.IP)).ToContainText("egress"))
	_, err = page.Locator("#hist-direction").SelectOption(pw.SelectOptionValues{Values: &[]string{"egress"}})
	must(t, err)
	must(t, expectPW.Locator(hostRow(cliIP)).ToHaveCount(0))
	must(t, expectVisible(hostRow(srv.IP)))

	// Top destinations: the direction filter shows the peer.
	goTo(t, page, d.URL+"/")
	_, err = page.Locator("#top-dest-direction").SelectOption(pw.SelectOptionValues{Values: &[]string{"ingress"}})
	must(t, err)
	top := page.Locator("#top-dest-frag").GetByRole("link", pw.LocatorGetByRoleOptions{Name: cliIP, Exact: pw.Bool(true)})
	must(t, expectVisible(top))
	must(t, expectPW.Locator(page.Locator("#top-dest-frag")).Not().ToContainText("egress"))
	must(t, top.Click())
	must(t, expectPW.Page(page).ToHaveURL(d.URL+"/destinations?direction=ingress&host="+cliIP))

	// Live traffic: rows carry their direction and filter by it.
	goTo(t, page, d.URL+"/traffic")
	// Filters typed before the WebSocket opens are lost: wait for the replay.
	must(t, expectVisible(page.Locator("#flow-rows tr").First()))
	must(t, page.Locator("#filters input[name=container]").Fill("blocky-e2e-ingress"))
	must(t, page.Locator("#filters input[name=direction][value=ingress]").Check())
	inRows := page.Locator("#flow-rows tr[data-direction=ingress][data-container='" + srv.Name + "']")
	must(t, expectVisible(inRows.First()))
	must(t, expectPW.Locator(inRows.First()).ToContainText(cliIP))
	must(t, expectPW.Locator(inRows.First()).ToContainText("peer"))
	must(t, expectPW.Locator(page.Locator("#flow-rows tr[data-direction=egress]")).ToHaveCount(0))
	must(t, page.Locator("#filters input[name=direction][value=ingress]").Uncheck())
	must(t, page.Locator("#filters input[name=direction][value=egress]").Check())
	must(t, expectVisible(page.Locator("#flow-rows tr[data-direction=egress][data-container='"+cli.Name+"']").First()))
	must(t, expectPW.Locator(page.Locator("#flow-rows tr[data-direction=ingress]")).ToHaveCount(0))

	problems.mu.Lock()
	defer problems.mu.Unlock()
	for _, p := range problems.list {
		t.Error(p)
	}
}
