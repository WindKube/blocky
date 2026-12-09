package web

import (
	"context"
	"net/url"
	"strings"

	"blocky/internal/configsrc"
	"blocky/internal/history"
	"blocky/internal/types"
	"blocky/internal/web/views"
	"github.com/gin-gonic/gin"
)

const maxDestRows = 500

// WithHistory enables the history pages. s is nil when the history is
// disabled; the pages then say so.
func (h *Handler) WithHistory(s *history.Store) *Handler {
	h.hist = s
	return h
}

// historyOf reads range, direction and search from the query string.
// Unknown values fall back to the defaults.
func historyOf(c *gin.Context) views.History {
	v := views.History{Range: c.DefaultQuery("range", "24h"), Direction: c.Query("direction"), Search: c.Query("search")}
	switch history.Range(v.Range) {
	case history.Range1h, history.Range24h, history.Range7d:
	default:
		v.Range = "24h"
	}
	if v.Direction != history.Egress && v.Direction != history.Ingress {
		v.Direction = ""
	}
	if len(v.Search) > 253 {
		v.Search = v.Search[:253]
	}
	return v
}

func (h *Handler) containerNamed(name string) (types.Container, bool) {
	for _, c := range h.rec.Snapshot() {
		if c.Name == name {
			return c, true
		}
	}
	return types.Container{}, false
}

// ContainerPage serves /containers/:name: the container's past traffic.
func (h *Handler) ContainerPage(c *gin.Context) {
	name := c.Param("name")
	ct, known := h.containerNamed(name)
	d := views.ContainerDetailData{
		Meta:      views.PageMeta{View: "containers", Title: name, Crumbs: "containers / " + name, Charts: true},
		Name:      name,
		Container: ct,
		Known:     known,
		History:   historyOf(c),
	}
	d.History.SeriesURL = "/api/v1/containers/" + url.PathEscape(name) + "/history?" + d.History.Query(d.History.Range)
	if h.hist == nil {
		d.History.Disabled = true
		render(c, views.ContainerDetail(d))
		return
	}
	ctx := c.Request.Context()
	s, err := h.hist.Series(ctx, name, d.History.Direction, history.Range(d.History.Range))
	if err == nil {
		d.History.Totals = s.Totals
		d.Rows, err = h.destRows(ctx, name, d.History)
	}
	if err != nil {
		h.log.Error().Err(err).Str("container", name).Msg("traffic history read failed")
		d.History.Error = "Could not read the traffic history: " + err.Error()
	}
	render(c, views.ContainerDetail(d))
}

// ContainerDestinations returns the destination table of /containers/:name,
// refreshed after a policy change.
func (h *Handler) ContainerDestinations(c *gin.Context) {
	name := c.Param("name")
	var rows []views.DestRow
	v := historyOf(c)
	if h.hist != nil {
		var err error
		if rows, err = h.destRows(c.Request.Context(), name, v); err != nil {
			h.log.Error().Err(err).Str("container", name).Msg("traffic history read failed")
		}
	}
	render(c, views.DestTable(v.Direction, rows))
}

func (h *Handler) destRows(ctx context.Context, name string, v views.History) ([]views.DestRow, error) {
	dests, err := h.hist.Destinations(ctx, name, history.Range(v.Range),
		history.Filter{Direction: v.Direction, Search: v.Search, Limit: maxDestRows})
	if err != nil {
		return nil, err
	}
	var cur configsrc.Object
	if h.store != nil {
		cur, _ = h.store.Resolve(name)
	}
	rows := make([]views.DestRow, 0, len(dests))
	for _, d := range dests {
		r := views.DestRow{Destination: d}
		ev := d.Event(name)
		if cur.Error == "" {
			r.Rule = cur.RuleFor(ev)
		}
		if h.store != nil && d.Direction == history.Egress {
			for _, t := range configsrc.FlowTargets(ev) {
				r.Ctls = append(r.Ctls, h.policyCtl(name, t))
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}

// DestinationsPage serves /destinations: every domain and IP containers
// reached, and with ?host= that destination's statistics.
func (h *Handler) DestinationsPage(c *gin.Context) {
	d := views.DestinationsData{
		Meta:    views.PageMeta{View: "destinations", Title: "Destinations", Crumbs: h.crumbs(), Charts: true},
		History: historyOf(c),
	}
	d.Host = strings.ToLower(strings.TrimSpace(c.Query("host")))
	if len(d.Host) > 253 {
		d.Host = ""
	}
	d.History.Host = d.Host
	if h.hist == nil {
		d.History.Disabled = true
		render(c, views.Destinations(d))
		return
	}
	ctx := c.Request.Context()
	rng := history.Range(d.History.Range)
	var err error
	d.Hosts, err = h.hist.Hosts(ctx, rng, history.Filter{Direction: d.History.Direction, Search: d.History.Search, Limit: maxDestRows})
	if err == nil && d.Host != "" {
		d.Meta.Title = d.Host
		d.History.SeriesURL = "/api/v1/destinations/" + url.PathEscape(d.Host) + "/stats?" +
			url.Values{"range": {d.History.Range}, "direction": {d.History.Direction}}.Encode()
		d.Stats, err = h.hist.HostStats(ctx, d.Host, d.History.Direction, rng)
	}
	if err != nil {
		h.log.Error().Err(err).Msg("traffic history read failed")
		d.History.Error = "Could not read the traffic history: " + err.Error()
	}
	render(c, views.Destinations(d))
}
