//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"blocky/e2e/helpers"
	"blocky/internal/history"
)

type containerDest struct {
	history.Destination
	Rule string `json:"rule"`
}

func containerDests(t *testing.T, d *helpers.Daemon, name, query string) map[string]containerDest {
	t.Helper()
	var out struct{ Destinations []containerDest }
	d.JSON(t, "/api/v1/containers/"+name+"/destinations?"+query, &out)
	m := map[string]containerDest{}
	for _, x := range out.Destinations {
		m[fmt.Sprintf("%s:%d", x.Host, x.Port)] = x
	}
	return m
}

// waitDests waits until the container's 1h destinations satisfy ok: the
// history is written every few seconds.
func waitDests(t *testing.T, d *helpers.Daemon, name, desc string, ok func(map[string]containerDest) bool) map[string]containerDest {
	t.Helper()
	var last map[string]containerDest
	helpers.Eventually(t, 20*time.Second, func() bool {
		last = containerDests(t, d, name, "range=1h")
		return ok(last)
	}, func() string { return desc + ": " + toJSON(last) })
	return last
}

const (
	allowedTLS = allowed + ":443"
	blockedTLS = blocked + ":443"
)

func TestTrafficHistory(t *testing.T) {
	p := helpers.StartPeers(t)
	c := helpers.StartClient(t, p, "blocky-e2e-history", nil)
	other := helpers.StartClient(t, p, "blocky-e2e-history-2", nil)
	policy := "containers:\n  - container: blocky-e2e-history\n    allowed-https-domains: [allowed.test]\n" +
		"  - container: blocky-e2e-history-2\n    allowed-https-domains: [allowed.test]\n"
	vol := helpers.DataVolume(t)
	d := helpers.StartDaemon(t, helpers.Options{Config: policy, DataVolume: vol})
	d.WaitContainer(t, c.Name, active("file"))
	d.WaitContainer(t, other.Name, active("file"))

	expect(t, "allowed name", c.HTTPS(t, allowed, true), true)
	expect(t, "blocked name", c.HTTPS(t, blocked, true), false)
	expect(t, "allowed name from the second client", other.HTTPS(t, allowed, true), true)

	dests := waitDests(t, d, c.Name, "allowed and blocked destinations", func(m map[string]containerDest) bool {
		return m[allowedTLS].Allowed > 0 && m[blockedTLS].Blocked > 0
	})
	if a := dests[allowedTLS]; a.Verdict != history.Allowed || a.Rule != "domain allowed.test" || a.Port != 443 ||
		a.Proto != "tcp" || a.Direction != history.Egress || len(a.IPs) == 0 || a.IPs[0] != p.TargetIP {
		t.Errorf("allowed destination = %+v", a)
	}
	if b := dests[blockedTLS]; b.Verdict != history.Blocked || b.Rule != "" || b.Reason != "sni-blocked" {
		t.Errorf("blocked destination = %+v", b)
	}

	var series struct {
		BucketSeconds int `json:"bucket_seconds"`
		Totals        history.Counts
		Series        []history.Point
	}
	d.JSON(t, "/api/v1/containers/"+c.Name+"/history?range=1h", &series)
	if series.BucketSeconds != 60 || len(series.Series) != 60 || series.Totals.Allowed == 0 || series.Totals.Blocked == 0 {
		t.Errorf("1h history = %+v", series)
	}
	cont, _ := d.Container(t, c.Name)
	var byID struct{ Container string }
	d.JSON(t, "/api/v1/containers/"+cont.ID[:12]+"/history?range=7d", &byID)
	if byID.Container != c.Name {
		t.Errorf("history by ID prefix is for %q", byID.Container)
	}

	var hosts struct{ Destinations []history.Host }
	d.JSON(t, "/api/v1/destinations?range=1h&search="+url.QueryEscape(allowed), &hosts)
	var tls *history.Host
	for i, h := range hosts.Destinations {
		if h.Host != allowed {
			t.Errorf("search %q returned %+v", allowed, h)
		}
		if h.Port == 443 {
			tls = &hosts.Destinations[i]
		}
	}
	if tls == nil || tls.Containers != 2 || tls.Verdict != history.Allowed {
		t.Errorf("destinations matching %s = %+v", allowed, hosts.Destinations)
	}
	var stats struct {
		Totals     history.Counts
		Ports      []history.PortUse
		IPs        []string
		Containers []history.ContainerUse
	}
	d.JSON(t, "/api/v1/destinations/"+allowed+"/stats?range=24h", &stats)
	https := 0
	for _, u := range stats.Containers {
		if u.Port == 443 {
			https++
		}
	}
	// DNS queries for the name are recorded on port 53; the resolver is not
	// one of the name's addresses.
	if https != 2 || len(stats.Ports) == 0 || stats.Ports[0].Port != 443 || len(stats.IPs) != 1 || stats.IPs[0] != p.TargetIP {
		t.Errorf("stats for %s = %+v", allowed, stats)
	}

	// An exclusion removes what it matches from the history, blocked flows
	// included with hide_blocked.
	wantStatus(t, d, http.MethodPost, "/api/v1/exclusions", `{"match":"blocked.test","hide_blocked":true}`, http.StatusCreated)
	waitDests(t, d, c.Name, "excluded destination purged", func(m map[string]containerDest) bool {
		_, found := m[blockedTLS]
		return !found && m[allowedTLS].Allowed > 0
	})
	expect(t, "excluded name still blocked", c.HTTPS(t, blocked, true), false)
	expect(t, "allowed name", c.HTTPS(t, allowed, true), true)
	before := waitDests(t, d, c.Name, "new flows recorded", func(m map[string]containerDest) bool {
		return m[allowedTLS].Allowed >= 2
	})
	if _, found := before[blockedTLS]; found {
		t.Errorf("excluded flow recorded: %+v", before[blockedTLS])
	}

	// The history survives a restart.
	d.Stop(t)
	d2 := helpers.StartDaemon(t, helpers.Options{Config: policy, DataVolume: vol})
	after := containerDests(t, d2, c.Name, "range=24h")
	if after[allowedTLS].Allowed < before[allowedTLS].Allowed || !after[allowedTLS].FirstSeen.Equal(before[allowedTLS].FirstSeen) {
		t.Errorf("after restart %+v, before %+v", after[allowedTLS], before[allowedTLS])
	}
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
