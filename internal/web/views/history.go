package views

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"blocky/internal/history"
	"github.com/a-h/templ"
)

func formatCount(n int64) string {
	switch {
	case n >= 10_000_000:
		return fmt.Sprintf("%.0fM", float64(n)/1e6)
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 100_000:
		return fmt.Sprintf("%.0fk", float64(n)/1e3)
	}
	s := strconv.FormatInt(n, 10)
	if len(s) > 3 {
		s = s[:len(s)-3] + "," + s[len(s)-3:]
	}
	return s
}

func portText(d history.Destination) string {
	if d.Kind == history.KindOther {
		return "—"
	}
	return portOf(d.Port, d.Proto, d.Reply)
}

func portOf(port uint16, proto string, reply bool) string {
	if reply {
		return fmt.Sprintf("%d/%s reply", port, proto)
	}
	return fmt.Sprintf("%d/%s", port, proto)
}

// peerHeader names the first column of a table of destinations and peers.
func peerHeader(dir string) string {
	switch dir {
	case history.Egress:
		return "Destination"
	case history.Ingress:
		return "Peer"
	}
	return "Destination / peer"
}

// hostLink opens a destination's (or, for ingress, a peer's) statistics.
func hostLink(host, dir string) templ.SafeURL {
	q := url.Values{"host": {host}}
	if dir != "" {
		q.Set("direction", dir)
	}
	return templ.SafeURL("/destinations?" + q.Encode())
}

func joinIPs(ips []string) string { return strings.Join(ips, ", ") }

func countsTitle(c history.Counts) string {
	return fmt.Sprintf("%d allowed · %d blocked · %d observed", c.Allowed, c.Blocked, c.Observed)
}

var now = time.Now

// ago is a short relative time ("3m ago").
func ago(t time.Time) string {
	d := now().Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func seenTitle(first, last time.Time) string {
	const layout = "2006-01-02 15:04:05 MST"
	return "first seen " + first.Format(layout) + ", last seen " + last.Format(layout)
}
