// Package web serves the blocky dashboard at `/`.
//
// The dashboard is a small templ-rendered HTML page driven by HTMX over a
// WebSocket. It surfaces:
//
//   - Dashboard at  `/`              — KPI tiles + chart + donut + container
//     list + live recent traffic + top destinations.
//   - Containers at `/containers`    — focused container list with status
//     filter; polled every 10s. `/containers/:name` is one container's
//     traffic history: totals, chart and destinations.
//   - Live traffic  `/traffic`       — full-screen chart + recent table +
//     filter rail.
//   - Destinations  `/destinations`  — every domain and IP from the traffic
//     history across containers; ?host= shows one destination's statistics.
//   - Map at        `/map`           — connection graph from /api/v1/graph.
//   - DNS at        `/dns`           — chart + UDP/53 live table + IP→domain
//     cache snapshot.
//   - Rules at      `/rules`         — policies from every config source,
//     with create/edit/delete for dashboard-owned ones. Live traffic rows
//     can allow or block their destination through the same store.
//   - Settings at   `/settings`      — read-only environment configuration.
//
// All live updates flow through one `/ws` endpoint that subscribes to the
// tap.Hub and writes pre-rendered HTML fragments (htmx OOB swap targets) for
// each passing event. Filters are applied server-side per WS connection so the
// browser only sees what the user asked for.
package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"blocky/internal/auth"
	"blocky/internal/config"
	"blocky/internal/configsrc"
	dnscache "blocky/internal/dns"
	"blocky/internal/exclude"
	"blocky/internal/history"
	"blocky/internal/reconciler"
	"blocky/internal/tap"
	"blocky/internal/types"
	"blocky/internal/web/static"
	"blocky/internal/web/views"
	"blocky/internal/web/views/components"
	"github.com/a-h/templ"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog"
)

// Handler owns the dashboard's HTTP handlers. One instance per daemon.
type Handler struct {
	log   zerolog.Logger
	hub   *tap.Hub
	rec   *reconciler.Reconciler
	cache *dnscache.Cache
	cfg   config.Config
	store *configsrc.Store
	auth  *auth.Auth
	excl  *configsrc.ExclusionStore
	exf   *exclude.Filter
	hist  *history.Store
}

// New builds a Handler. All collaborators are required except a, which is
// nil when no admin user is configured.
func New(log zerolog.Logger, hub *tap.Hub, rec *reconciler.Reconciler, cache *dnscache.Cache,
	cfg config.Config, store *configsrc.Store, a *auth.Auth) *Handler {
	return &Handler{log: log, hub: hub, rec: rec, cache: cache, cfg: cfg, store: store, auth: a}
}

// Register mounts the dashboard routes on the gin engine.
func (h *Handler) Register(r *gin.Engine) {
	r.GET("/", h.Index)
	r.GET("/containers", h.ContainersPage)
	r.GET("/containers/fragment", h.ContainersFragment)
	r.GET("/containers/:name", h.ContainerPage)
	r.GET("/containers/:name/destinations", h.ContainerDestinations)
	r.GET("/traffic", h.TrafficPage)
	r.GET("/destinations", h.DestinationsPage)
	r.GET("/map", h.MapPage)
	r.GET("/dns", h.DNSPage)
	r.GET("/dns/cache", h.CacheSnapshot)
	r.GET("/rules", h.RulesPage)
	writes := r.Group("/rules", sameOrigin(http.NewCrossOriginProtection()))
	writes.POST("", h.CreateRule)
	writes.POST("/:name", h.UpdateRule)
	writes.POST("/:name/delete", h.DeleteRule)
	writes.POST("/:name/allow", h.AllowTarget)
	writes.POST("/:name/block", h.BlockTarget)
	writes.POST("/:name/undo", h.UndoTarget)
	if h.excl != nil {
		ex := r.Group("/exclusions", sameOrigin(http.NewCrossOriginProtection()))
		ex.POST("", h.CreateExclusion)
		ex.POST("/:id", h.UpdateExclusion)
		ex.POST("/:id/delete", h.DeleteExclusion)
		quick := r.Group("/exclude", sameOrigin(http.NewCrossOriginProtection()))
		quick.POST("", h.Exclude)
		quick.POST("/undo", h.UndoExclude)
	}
	r.GET("/settings", h.SettingsPage)
	r.GET("/login", h.LoginPage)
	r.POST("/login", h.Login)
	r.POST("/logout", h.Logout)
	r.GET("/overview", h.Overview)
	r.GET("/ws", h.WS)
	r.GET("/static/*path", gin.WrapH(static.Handler()))
	r.HEAD("/static/*path", gin.WrapH(static.Handler()))
}

// ─────────────────────────── Page renderers ──────────────────────────────

// Index serves the / dashboard.
func (h *Handler) Index(c *gin.Context) {
	rng := rangeOf(c)
	agg := h.hub.Aggregate(tap.AggregateOptions{Window: rangeWindow(rng), ExcludeDNS: true})
	containers := h.containerRows(agg)
	render(c, views.Dashboard(views.DashboardData{
		Meta: views.PageMeta{
			View:   "dashboard",
			Title:  "Overview",
			Crumbs: h.crumbs(),
			Range:  rng,
			Live:   true,
		},
		Agg:        agg,
		Containers: containers,
	}))
}

// ContainersPage serves /containers.
func (h *Handler) ContainersPage(c *gin.Context) {
	filter := c.DefaultQuery("status", "all")
	rng := rangeOf(c)
	rows := h.filteredContainers(filter, rangeWindow(rng))
	render(c, views.Containers(views.ContainersData{
		Meta: views.PageMeta{
			View:   "containers",
			Title:  "Containers",
			Crumbs: h.crumbs(),
			Range:  rng,
		},
		Containers: rows,
		Filter:     filter,
	}))
}

// ContainersFragment returns just the container list <div> body for the
// /containers page's HTMX poll.
func (h *Handler) ContainersFragment(c *gin.Context) {
	filter := c.DefaultQuery("status", "all")
	rows := h.filteredContainers(filter, rangeWindow(rangeOf(c)))
	render(c, components.ContainerList(rows))
}

// TrafficPage serves /traffic.
func (h *Handler) TrafficPage(c *gin.Context) {
	render(c, views.TrafficLive(views.PageMeta{
		View:   "traffic",
		Title:  "Live traffic",
		Crumbs: h.crumbs(),
		Range:  rangeOf(c),
		Live:   true,
	}))
}

// MapPage serves /map.
func (h *Handler) MapPage(c *gin.Context) {
	var names []string
	for _, ct := range h.rec.Snapshot() {
		if ct.Name != "" {
			names = append(names, ct.Name)
		}
	}
	sort.Strings(names)
	render(c, views.Map(views.MapData{
		Meta: views.PageMeta{
			View:   "map",
			Title:  "Map",
			Crumbs: h.crumbs(),
			Range:  rangeOf(c),
		},
		Containers: names,
	}))
}

// DNSPage serves /dns.
func (h *Handler) DNSPage(c *gin.Context) {
	render(c, views.DNS(views.PageMeta{
		View:   "dns",
		Title:  "DNS",
		Crumbs: h.crumbs(),
		Range:  rangeOf(c),
		Live:   true,
	}))
}

// RulesPage serves /rules.
func (h *Handler) RulesPage(c *gin.Context) {
	status := map[string]string{}
	for _, ct := range h.rec.Snapshot() {
		status[ct.Name] = ct.Status
	}
	d := views.RulesData{
		Meta: views.PageMeta{
			View:   "rules",
			Title:  "Rules",
			Crumbs: h.crumbs(),
		},
		Entries:  h.store.Entries(),
		Status:   status,
		Writable: h.store.Writable(configsrc.OriginUI),
		Scope:    h.cfg.Scope,
		Editable: map[configsrc.Origin]bool{
			configsrc.OriginUI:  h.store.CanEdit(configsrc.OriginUI, configsrc.OriginUI),
			configsrc.OriginAPI: h.store.CanEdit(configsrc.OriginUI, configsrc.OriginAPI),
		},
		Notice: c.Query("ok"),
		Error:  c.Query("error"),
	}
	if h.excl != nil {
		d.Exclusions = &views.ExclusionsData{
			Entries:  h.excl.Entries(),
			Writable: h.excl.Writable(configsrc.OriginUI),
			Editable: map[configsrc.Origin]bool{
				configsrc.OriginUI:  h.excl.CanEdit(configsrc.OriginUI, configsrc.OriginUI),
				configsrc.OriginAPI: h.excl.CanEdit(configsrc.OriginUI, configsrc.OriginAPI),
			},
		}
		if h.exf != nil {
			d.Exclusions.Hits = h.exf.Hits()
		}
	}
	render(c, views.Rules(d))
}

// CreateRule handles the dashboard's "new policy" form.
func (h *Handler) CreateRule(c *gin.Context) {
	o, err := ruleFromForm(c, c.PostForm("name"))
	if err == nil {
		err = h.store.Create(c.Request.Context(), configsrc.OriginUI, o)
	}
	h.ruleRedirect(c, o.Name, "created", err)
}

// UpdateRule handles the edit form of a policy the dashboard may edit.
func (h *Handler) UpdateRule(c *gin.Context) {
	o, err := ruleFromForm(c, c.Param("name"))
	if err == nil {
		err = h.store.Update(c.Request.Context(), configsrc.OriginUI, o)
	}
	h.ruleRedirect(c, o.Name, "updated", err)
}

// DeleteRule deletes a policy the dashboard may edit.
func (h *Handler) DeleteRule(c *gin.Context) {
	name := c.Param("name")
	err := h.store.Delete(c.Request.Context(), configsrc.OriginUI, name)
	h.ruleRedirect(c, name, "deleted", err)
}

func (h *Handler) ruleRedirect(c *gin.Context, name, verb string, err error) {
	q := url.Values{}
	if err != nil {
		var ro *configsrc.ReadOnlyError
		if !errors.As(err, &ro) && !errors.Is(err, configsrc.ErrInvalid) &&
			!errors.Is(err, configsrc.ErrExists) && !errors.Is(err, configsrc.ErrNotFound) {
			h.log.Error().Err(err).Str("name", name).Msg("rule write failed")
		}
		q.Set("error", err.Error())
	} else {
		q.Set("ok", fmt.Sprintf("%s %s", name, verb))
	}
	c.Redirect(http.StatusSeeOther, "/rules?"+q.Encode())
}

// sameOrigin rejects cross-site form posts so another web page can't change
// policies through the user's browser.
func sameOrigin(cop *http.CrossOriginProtection) gin.HandlerFunc {
	return func(c *gin.Context) {
		if err := cop.Check(c.Request); err != nil {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Next()
	}
}

// ruleFromForm reads the allowed and denied domains, ports and CIDRs as comma/whitespace-separated
// lists.
func ruleFromForm(c *gin.Context, name string) (configsrc.Object, error) {
	o := configsrc.Object{Name: strings.TrimSpace(name), Domains: splitList(c.PostForm("domains")),
		CIDRs: splitList(c.PostForm("cidrs")), DeniedDomains: splitList(c.PostForm("denied_domains")),
		DeniedCIDRs: splitList(c.PostForm("denied_cidrs")), Observe: c.PostForm("observe") == "true"}
	var err error
	if o.Ports, err = formPorts(c.PostForm("ports")); err != nil {
		return o, err
	}
	o.DeniedPorts, err = formPorts(c.PostForm("denied_ports"))
	return o, err
}

func formPorts(s string) ([]int, error) {
	var out []int
	for _, p := range splitList(s) {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("%w: port %q is not a number", configsrc.ErrInvalid, p)
		}
		out = append(out, n)
	}
	return out, nil
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	})
}

// SettingsPage serves /settings.
func (h *Handler) SettingsPage(c *gin.Context) {
	render(c, views.Settings(views.SettingsData{
		Meta: views.PageMeta{
			View:   "settings",
			Title:  "Settings",
			Crumbs: h.crumbs(),
		},
		Cfg: h.cfg,
	}))
}

// LoginPage serves the admin login form.
func (h *Handler) LoginPage(c *gin.Context) {
	if !h.auth.Enabled() {
		c.Redirect(http.StatusSeeOther, "/")
		return
	}
	render(c, views.Login(safeNext(c.Query("next")), c.Query("error") != ""))
}

// Login checks the admin credentials and sets the session cookie.
func (h *Handler) Login(c *gin.Context) {
	next := safeNext(c.PostForm("next"))
	if !h.auth.Verify(c.PostForm("username"), c.PostForm("password")) {
		c.Redirect(http.StatusSeeOther, "/login?error=1&next="+url.QueryEscape(next))
		return
	}
	if h.auth.Enabled() {
		h.setSession(c, h.auth.Token(), 30*24*3600)
	}
	c.Redirect(http.StatusSeeOther, next)
}

// Logout clears the session cookie.
func (h *Handler) Logout(c *gin.Context) {
	h.setSession(c, "", -1)
	c.Redirect(http.StatusSeeOther, "/login")
}

func (h *Handler) setSession(c *gin.Context, value string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name: auth.CookieName, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: c.Request.TLS != nil, SameSite: http.SameSiteStrictMode,
	})
}

// safeNext keeps post-login redirects on this site. Browsers drop control
// characters and treat backslashes as slashes, so reject both.
func safeNext(next string) string {
	if strings.IndexFunc(next, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) >= 0 {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil ||
		!strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	return u.RequestURI()
}

// Overview returns the polled OOB-swap fragment that refreshes the dashboard's
// KPIs / donut / containers list / top destinations.
func (h *Handler) Overview(c *gin.Context) {
	rng := rangeOf(c)
	agg := h.hub.Aggregate(tap.AggregateOptions{Window: rangeWindow(rng), ExcludeDNS: true, Direction: directionOf(c)})
	containers := h.containerRows(agg)
	render(c, views.OverviewFragment(views.DashboardData{
		Agg:        agg,
		Containers: containers,
	}))
}

// CacheSnapshot returns the rendered rows for the IP→domain cache table.
// Raw cache entries are keyed by (ifindex, ip) → name; one DNS query often
// returns several A records for the same name, so the table groups by
// (container, name) and shows the list of IPs to avoid the appearance of
// duplicate rows.
func (h *Handler) CacheSnapshot(c *gin.Context) {
	snap := h.cache.SnapshotAll()
	type key struct{ container, name string }
	grouped := map[key]*components.CacheEntry{}
	order := []key{}
	for _, e := range snap {
		k := key{container: h.containerLabelFor(e.Ifindex), name: e.Name}
		if h.hidden(&types.FlowEvent{ContainerName: k.container, Name: e.Name, DstIP: e.IP, Verdict: types.VerdictAllow}) {
			continue
		}
		if existing, ok := grouped[k]; ok {
			existing.IPs = append(existing.IPs, e.IP)
			continue
		}
		grouped[k] = &components.CacheEntry{
			Container: k.container,
			Name:      k.name,
			IPs:       []string{e.IP},
		}
		order = append(order, k)
	}
	entries := make([]components.CacheEntry, 0, len(order))
	for _, k := range order {
		entries = append(entries, *grouped[k])
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Container != entries[j].Container {
			return entries[i].Container < entries[j].Container
		}
		return entries[i].Name < entries[j].Name
	})
	for i := range entries {
		sort.Strings(entries[i].IPs)
	}
	render(c, components.CacheTBody(entries))
}

// ─────────────────────────── Helpers ─────────────────────────────────────

func (h *Handler) containerRows(agg tap.Aggregate) []components.ContainerRow {
	return components.JoinContainers(h.rec.Snapshot(), agg.PerContainer)
}

// rangeOf reads the ?range= query param, falling back to "1h". Unknown values
// also fall back so a typo in a bookmarked URL doesn't break the page.
func rangeOf(c *gin.Context) string {
	r := c.DefaultQuery("range", "1h")
	if _, ok := rangeWindows[r]; !ok {
		return "1h"
	}
	return r
}

// directionOf reads ?direction=, empty unless egress or ingress.
func directionOf(c *gin.Context) types.Direction {
	switch d := types.Direction(c.Query("direction")); d {
	case types.DirEgress, types.DirIngress:
		return d
	}
	return ""
}

var rangeWindows = map[string]time.Duration{
	"5m":  5 * time.Minute,
	"15m": 15 * time.Minute,
	"1h":  time.Hour,
	"6h":  6 * time.Hour,
	"24h": 24 * time.Hour,
}

// rangeWindow maps a range label to the corresponding aggregator window.
func rangeWindow(r string) time.Duration {
	if d, ok := rangeWindows[r]; ok {
		return d
	}
	return time.Hour
}

func (h *Handler) filteredContainers(filter string, window time.Duration) []components.ContainerRow {
	agg := h.hub.Aggregate(tap.AggregateOptions{Window: window, ExcludeDNS: true})
	rows := h.containerRows(agg)
	if filter == "" || filter == "all" {
		return rows
	}
	out := rows[:0]
	for _, r := range rows {
		switch filter {
		case "active":
			if r.Container.Status == "active" || r.Container.Status == "observed" {
				out = append(out, r)
			}
		case "failed":
			if st := r.Container.Status; strings.HasPrefix(st, "failed") || strings.HasPrefix(st, "quarantined") || strings.HasPrefix(st, "paused") {
				out = append(out, r)
			}
		case "skipped":
			if strings.HasPrefix(r.Container.Status, "skipped") {
				out = append(out, r)
			}
		}
	}
	return out
}

func (h *Handler) containerLabelFor(ifindex int) string {
	c, ok := h.rec.LookupByIfindex(ifindex)
	if !ok {
		return fmt.Sprintf("if%d", ifindex)
	}
	if c.Name != "" {
		return c.Name
	}
	if len(c.ID) >= 12 {
		return c.ID[:12]
	}
	return c.ID
}

// crumbs builds the monospace breadcrumb shown under each page title.
// "docker.host.local · N containers · monitoring" matches the design.
func (h *Handler) crumbs() string {
	cs := h.rec.Snapshot()
	monitored := 0
	for _, c := range cs {
		if c.Status == "active" || c.Status == "observed" {
			monitored++
		}
	}
	return fmt.Sprintf("docker.host.local · %d containers · monitoring", monitored)
}

func render(c *gin.Context, comp templ.Component) {
	c.Writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	c.Status(http.StatusOK)
	_ = comp.Render(c.Request.Context(), c.Writer)
}
