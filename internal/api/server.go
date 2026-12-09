// Package api wires the HTTP/WebSocket surface using gin + huma.
//
// Typed REST endpoints live under /api/v1 and are registered via huma so they
// generate OpenAPI (served at /api/v1/openapi.json, committed as
// docs/openapi.yaml). The /api/v1/tap WebSocket route is a plain gin handler
// because huma's request/response model does not fit a streaming upgrade.
// The pre-/api paths (/v1/...) are rewritten to /api/v1/... for old clients.
package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"blocky/internal/auth"
	"blocky/internal/config"
	"blocky/internal/configsrc"
	dnscache "blocky/internal/dns"
	"blocky/internal/exclude"
	"blocky/internal/graph"
	"blocky/internal/history"
	"blocky/internal/reconciler"
	"blocky/internal/tap"
	"blocky/internal/web"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humagin"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog"
)

// Server bundles the gin engine + http.Server lifecycle.
type Server struct {
	cfg    config.Config
	log    zerolog.Logger
	engine *gin.Engine
	srv    *http.Server
}

// Deps are the collaborators the HTTP handlers read from. The reconciler is
// the source for containers; the hub powers the tap and the dashboard WS; the
// dns cache backs the DNS view; the flow cache backs flows and WS replay.
type Deps struct {
	Rec        *reconciler.Reconciler
	Hub        *tap.Hub
	DNS        *dnscache.Cache
	FlowCache  *tap.FlowCache
	Store      *configsrc.Store
	Graph      *graph.Graph
	Exclusions *configsrc.ExclusionStore
	Excluded   *exclude.Filter
	// History is nil when the traffic history is disabled.
	History *history.Store
}

// Prefix is the versioned REST API root.
const Prefix = "/api/v1"

// New builds a Server.
func New(cfg config.Config, log zerolog.Logger, d Deps) (*Server, error) {
	a, err := auth.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	if !a.Enabled() && !loopback(cfg.APIAddr) {
		log.Warn().Str("addr", cfg.APIAddr).
			Msg("no admin user configured: anyone who can reach this address can read all flows and edit policies")
	}
	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()
	engine.Use(gin.Recovery())
	cop := http.NewCrossOriginProtection()
	engine.Use(func(c *gin.Context) {
		if err := cop.Check(c.Request); err != nil {
			c.AbortWithStatus(http.StatusForbidden)
		}
	}, requireAuth(a))

	Register(engine, cfg, a, d)
	engine.GET(Prefix+"/tap", gin.WrapF(tap.Handler(d.Hub, log)))
	engine.Any("/v1/*rest", func(c *gin.Context) {
		c.Request.URL.Path = "/api" + c.Request.URL.Path
		engine.HandleContext(c)
	})

	web.New(log, d.Hub, d.Rec, d.DNS, cfg, d.Store, a).WithExclusions(d.Exclusions, d.Excluded).
		WithHistory(d.History).Register(engine)

	return &Server{
		cfg:    cfg,
		log:    log,
		engine: engine,
		srv: &http.Server{
			Addr:              cfg.APIAddr,
			Handler:           engine,
			ReadHeaderTimeout: 5 * time.Second,
		},
	}, nil
}

// Run blocks until ctx is canceled, then shuts the server down with a 5s grace.
func (s *Server) Run(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		s.log.Info().Str("addr", s.cfg.APIAddr).Msg("http server listening")
		err := s.srv.ListenAndServe()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

// Register mounts the huma operations on engine and returns the API, whose
// OpenAPI document is the committed docs/openapi.yaml.
func Register(engine *gin.Engine, cfg config.Config, a *auth.Auth, d Deps) huma.API {
	hc := huma.DefaultConfig("blocky", "1")
	hc.OpenAPIPath = Prefix + "/openapi"
	hc.DocsPath = Prefix + "/docs"
	hc.SchemasPath = Prefix + "/schemas"
	hc.Info.Description = "Manage blocky policies and read what the dashboard shows. " +
		"When an admin user is configured, every operation except health needs HTTP Basic " +
		"credentials or the bearer token from POST /api/v1/auth/token."
	hc.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"basic":  {Type: "http", Scheme: "basic"},
		"bearer": {Type: "http", Scheme: "bearer"},
	}
	hc.Security = []map[string][]string{{"basic": {}}, {"bearer": {}}, {}}
	api := humagin.New(engine, hc)
	g := huma.NewGroup(api, Prefix)
	registerHealth(g)
	registerContainers(g, d.Rec)
	registerFlows(g, d.FlowCache)
	registerGraph(g, d.Graph, d.FlowCache)
	registerPolicies(g, d.Store, d.Rec)
	registerExclusions(g, d.Exclusions, d.Excluded)
	registerHistory(g, d.History, d.Rec, d.Store)
	registerStatus(g, cfg, d.Hub, d.DNS, d.Rec, d.Excluded)
	registerAuth(g, a)
	return api
}

// requireAuth guards everything except the login page, static assets, the
// health probe and the API description. API clients get 401 with a Basic
// challenge; browsers are sent to /login.
func requireAuth(a *auth.Auth) gin.HandlerFunc {
	return func(c *gin.Context) {
		p := c.Request.URL.Path
		if !a.Enabled() || public(p) || a.Request(c.Request) {
			c.Next()
			return
		}
		if strings.HasPrefix(p, "/api/") || p == "/ws" || c.Request.Method != http.MethodGet {
			c.Header("WWW-Authenticate", `Basic realm="blocky", charset="UTF-8"`)
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"title": "Unauthorized", "status": http.StatusUnauthorized,
				"detail": "admin credentials required",
			})
			return
		}
		c.Redirect(http.StatusSeeOther, "/login?next="+url.QueryEscape(c.Request.URL.RequestURI()))
		c.Abort()
	}
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func public(p string) bool {
	switch {
	case p == "/login", p == Prefix+"/health", p == Prefix+"/docs",
		strings.HasPrefix(p, "/static/"), strings.HasPrefix(p, "/v1/"),
		strings.HasPrefix(p, Prefix+"/openapi"), strings.HasPrefix(p, Prefix+"/schemas/"):
		return true
	}
	return false
}
