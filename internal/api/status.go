package api

import (
	"context"
	"net/http"
	"sort"
	"time"

	"blocky/internal/auth"
	"blocky/internal/config"
	dnscache "blocky/internal/dns"
	"blocky/internal/exclude"
	"blocky/internal/reconciler"
	"blocky/internal/tap"
	"blocky/internal/types"
	"github.com/danielgtaylor/huma/v2"
)

type destStat struct {
	Name  string `json:"name" doc:"SNI or DNS name"`
	Total int    `json:"total"`
	Allow int    `json:"allow"`
	Drop  int    `json:"drop"`
}

type containerStat struct {
	Container string `json:"container" doc:"Container name, or ID when unnamed"`
	Allow     int    `json:"allow"`
	Drop      int    `json:"drop"`
}

type statsOutput struct {
	Body struct {
		Window          string          `json:"window"`
		Total           int             `json:"total" doc:"Non-DNS flows in the window"`
		Allow           int             `json:"allow"`
		Drop            int             `json:"drop"`
		DNS             int             `json:"dns" doc:"DNS queries (udp/53) in the window"`
		TopDestinations []destStat      `json:"top_destinations"`
		Containers      []containerStat `json:"containers"`
	}
}

type dnsEntry struct {
	Container string `json:"container"`
	IP        string `json:"ip"`
	Name      string `json:"name"`
}

type settingsOutput struct {
	Body struct {
		AuthEnabled          bool     `json:"auth_enabled" doc:"An admin user is configured"`
		LockAPIObjects       bool     `json:"lock_api_objects" doc:"API policies are read-only in the dashboard"`
		Scope                string   `json:"scope" enum:"labeled,all,selected" doc:"Containers blocky watches: labeled (only those with a policy), all (the rest observe-only) or selected (those with a policy, plus the selected ones observe-only)"`
		Observe              []string `json:"observe" doc:"Container names scope selected observes, besides those labelled blocky.observe=true"`
		MaxRulesPerContainer int      `json:"max_rules_per_container"`
		FlowCacheSize        int      `json:"flow_cache_size"`
		ConfigFile           string   `json:"config_file,omitempty"`
	}
}

func registerStatus(api huma.API, cfg config.Config, hub *tap.Hub, cache *dnscache.Cache, rec *reconciler.Reconciler, excluded *exclude.Filter) {
	huma.Register(api, huma.Operation{
		OperationID: "get-stats",
		Method:      http.MethodGet,
		Path:        "/stats",
		Summary:     "Flow counts the dashboard overview shows",
		Tags:        []string{"status"},
	}, func(_ context.Context, in *struct {
		Window string `query:"window" enum:"5m,15m,1h,6h,24h" default:"1h"`
	}) (*statsOutput, error) {
		w, _ := time.ParseDuration(in.Window)
		agg := hub.Aggregate(tap.AggregateOptions{Window: w, ExcludeDNS: true})
		out := &statsOutput{}
		b := &out.Body
		b.Window, b.Total, b.Allow, b.Drop, b.DNS = in.Window, agg.Totals.Total, agg.Totals.Allow, agg.Totals.Block, agg.Totals.DNS
		b.TopDestinations = []destStat{}
		for _, d := range agg.TopDest {
			b.TopDestinations = append(b.TopDestinations, destStat{d.Name, d.Count, d.Allow, d.Block})
		}
		b.Containers = []containerStat{}
		for k, c := range agg.PerContainer {
			b.Containers = append(b.Containers, containerStat{k, c.Allow, c.Block})
		}
		sort.Slice(b.Containers, func(i, j int) bool { return b.Containers[i].Container < b.Containers[j].Container })
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-dns-cache",
		Method:      http.MethodGet,
		Path:        "/dns/cache",
		Summary:     "IP to name mappings learned from DNS responses",
		Tags:        []string{"status"},
	}, func(context.Context, *struct{}) (*struct {
		Body struct {
			Entries []dnsEntry `json:"entries"`
		}
	}, error) {
		out := &struct {
			Body struct {
				Entries []dnsEntry `json:"entries"`
			}
		}{}
		out.Body.Entries = []dnsEntry{}
		for _, e := range cache.SnapshotAll() {
			name := ""
			if c, ok := rec.LookupByIfindex(e.Ifindex); ok {
				name = c.Name
			}
			ev := types.FlowEvent{ContainerName: name, DstIP: e.IP, Name: e.Name, Verdict: types.VerdictAllow}
			if excluded != nil && excluded.Hidden(&ev) {
				continue
			}
			out.Body.Entries = append(out.Body.Entries, dnsEntry{name, e.IP, e.Name})
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-settings",
		Method:      http.MethodGet,
		Path:        "/settings",
		Summary:     "Daemon settings that change API behaviour",
		Tags:        []string{"status"},
	}, func(context.Context, *struct{}) (*settingsOutput, error) {
		out := &settingsOutput{}
		b := &out.Body
		b.AuthEnabled, b.LockAPIObjects, b.Scope = cfg.AuthEnabled(), cfg.LockAPIObjects, cfg.Scope
		b.Observe = append([]string{}, cfg.Observe...)
		b.MaxRulesPerContainer, b.FlowCacheSize, b.ConfigFile = cfg.MaxRulesPerContainer, cfg.FlowCacheSize, cfg.ConfigFile
		return out, nil
	})
}

func registerAuth(api huma.API, a *auth.Auth) {
	huma.Register(api, huma.Operation{
		OperationID: "create-token",
		Method:      http.MethodPost,
		Path:        "/auth/token",
		Summary:     "Get the bearer token for the admin user",
		Description: "Needs HTTP Basic credentials. The token is derived from the credentials: " +
			"it does not expire and is revoked by changing the admin password. 404 when no admin user is configured.",
		Tags:   []string{"auth"},
		Errors: []int{http.StatusUnauthorized, http.StatusNotFound},
	}, func(context.Context, *struct{}) (*struct {
		Body struct {
			Token string `json:"token"`
		}
	}, error) {
		if !a.Enabled() {
			return nil, huma.Error404NotFound("no admin user is configured")
		}
		out := &struct {
			Body struct {
				Token string `json:"token"`
			}
		}{}
		out.Body.Token = a.Token()
		return out, nil
	})
}
