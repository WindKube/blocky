package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"blocky/internal/configsrc"
	"blocky/internal/history"
	"blocky/internal/reconciler"
	"github.com/danielgtaylor/huma/v2"
)

// huma ignores parameters declared in an embedded struct, so every input
// spells them out.

type containerHistoryInput struct {
	ID        string `path:"id" doc:"Container name, ID or ID prefix"`
	Range     string `query:"range" enum:"1h,24h,7d" default:"24h" doc:"1h in minute buckets, 24h and 7d in hourly buckets"`
	Direction string `query:"direction" enum:"egress,ingress" doc:"Default both"`
}

type containerDestinationsInput struct {
	ID        string `path:"id" doc:"Container name, ID or ID prefix"`
	Range     string `query:"range" enum:"1h,24h,7d" default:"24h" doc:"Only destinations with a flow in this range; counts cover it"`
	Direction string `query:"direction" enum:"egress,ingress" doc:"Default both"`
	Search    string `query:"search" maxLength:"253" doc:"Substring of the domain or IP"`
	Limit     int    `query:"limit" default:"500" minimum:"1" maximum:"5000"`
}

type destinationsInput struct {
	Range     string `query:"range" enum:"1h,24h,7d" default:"24h" doc:"Only destinations with a flow in this range; counts cover it"`
	Direction string `query:"direction" enum:"egress,ingress" doc:"Default both"`
	Search    string `query:"search" maxLength:"253" doc:"Substring of the domain or IP"`
	Limit     int    `query:"limit" default:"500" minimum:"1" maximum:"5000"`
}

type destinationStatsInput struct {
	Host      string `path:"host" maxLength:"253" doc:"Domain name or IPv4 address"`
	Range     string `query:"range" enum:"1h,24h,7d" default:"24h" doc:"1h in minute buckets, 24h and 7d in hourly buckets"`
	Direction string `query:"direction" enum:"egress,ingress" doc:"Default both"`
}

// SeriesBody is a traffic series over a range.
type SeriesBody struct {
	Range         string          `json:"range"`
	BucketSeconds int             `json:"bucket_seconds"`
	Totals        history.Counts  `json:"totals"`
	Series        []history.Point `json:"series" doc:"Oldest bucket first, empty buckets included"`
}

func seriesBody(r string, s history.Series) SeriesBody {
	return SeriesBody{Range: r, BucketSeconds: int(s.Bucket / time.Second), Totals: s.Totals, Series: s.Points}
}

type containerHistoryOutput struct {
	Body struct {
		Container string `json:"container"`
		SeriesBody
	}
}

// ContainerDestination is a destination of one container with the rule
// that lets it through.
type ContainerDestination struct {
	history.Destination
	Rule string `json:"rule,omitempty" doc:"Rule of the container's current policy that lets this destination through, e.g. 'domain example.com', 'cidr 10.0.0.0/8', 'port 443'"`
}

type containerDestinationsOutput struct {
	Body struct {
		Container    string                 `json:"container"`
		Range        string                 `json:"range"`
		Destinations []ContainerDestination `json:"destinations" doc:"Most recently seen first"`
	}
}

type destinationsOutput struct {
	Body struct {
		Range        string         `json:"range"`
		Destinations []history.Host `json:"destinations" doc:"Destinations across containers, most recently seen first"`
	}
}

type destinationStatsOutput struct {
	Body struct {
		Host string `json:"host"`
		SeriesBody
		Ports      []history.PortUse      `json:"ports" doc:"Ports and protocols, most flows first"`
		IPs        []string               `json:"ips" doc:"Addresses the domain was reached at, as far as blocky saw them"`
		Containers []history.ContainerUse `json:"containers" doc:"Each container's traffic to this host, per port"`
	}
}

// containerName maps a container ID, ID prefix or name to the name history
// is keyed by. Unknown values are taken as the name of a container that is
// gone: its history is kept.
func containerName(rec *reconciler.Reconciler, id string) string {
	if c, ok := rec.Get(id); ok {
		return c.Name
	}
	var match string
	for _, c := range rec.Snapshot() {
		if c.Name == id {
			return id
		}
		if len(id) >= 4 && strings.HasPrefix(c.ID, id) {
			if match != "" {
				return id
			}
			match = c.Name
		}
	}
	if match != "" {
		return match
	}
	return id
}

func historyErr(err error) error {
	if err == history.ErrRange {
		return huma.Error422UnprocessableEntity(err.Error())
	}
	return huma.Error500InternalServerError("traffic history", err)
}

func registerHistory(api huma.API, h *history.Store, rec *reconciler.Reconciler, store *configsrc.Store) {
	disabled := func() error {
		return huma.Error503ServiceUnavailable("traffic history is disabled: the database could not be opened, see the daemon log")
	}
	huma.Register(api, huma.Operation{
		OperationID: "get-container-history",
		Method:      http.MethodGet,
		Path:        "/containers/{id}/history",
		Summary:     "A container's flows over time, by verdict",
		Description: "From the traffic history ($BLOCKY_DATA_DIR/history.db), kept for BLOCKY_HISTORY_RETENTION. " +
			"observed counts flows of an observe-mode container. The container may be gone.",
		Tags: []string{"history"},
	}, func(ctx context.Context, in *containerHistoryInput) (*containerHistoryOutput, error) {
		if h == nil {
			return nil, disabled()
		}
		name := containerName(rec, in.ID)
		s, err := h.Series(ctx, name, in.Direction, history.Range(in.Range))
		if err != nil {
			return nil, historyErr(err)
		}
		out := &containerHistoryOutput{}
		out.Body.Container, out.Body.SeriesBody = name, seriesBody(in.Range, s)
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-container-destinations",
		Method:      http.MethodGet,
		Path:        "/containers/{id}/destinations",
		Summary:     "Domains and IPs a container reached or tried to reach",
		Description: "One row per destination (host, port, protocol, direction) with flows in the range: " +
			"first and last seen, counts by verdict, the last verdict and kernel reason, and the rule of the " +
			"current policy that lets it through.",
		Tags: []string{"history"},
	}, func(ctx context.Context, in *containerDestinationsInput) (*containerDestinationsOutput, error) {
		if h == nil {
			return nil, disabled()
		}
		name := containerName(rec, in.ID)
		dests, err := h.Destinations(ctx, name, history.Range(in.Range),
			history.Filter{Direction: in.Direction, Search: in.Search, Limit: in.Limit})
		if err != nil {
			return nil, historyErr(err)
		}
		cur, _ := store.Resolve(name)
		out := &containerDestinationsOutput{}
		out.Body.Container, out.Body.Range = name, in.Range
		out.Body.Destinations = make([]ContainerDestination, 0, len(dests))
		for _, d := range dests {
			cd := ContainerDestination{Destination: d}
			if cur.Error == "" {
				cd.Rule = cur.RuleFor(d.Event(name))
			}
			out.Body.Destinations = append(out.Body.Destinations, cd)
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-destinations",
		Method:      http.MethodGet,
		Path:        "/destinations",
		Summary:     "Every domain and IP containers reached or tried to reach",
		Description: "One row per host, port, protocol and direction across containers, with the number of " +
			"containers, counts by verdict and the verdict of the most recent flow.",
		Tags: []string{"history"},
	}, func(ctx context.Context, in *destinationsInput) (*destinationsOutput, error) {
		if h == nil {
			return nil, disabled()
		}
		hosts, err := h.Hosts(ctx, history.Range(in.Range),
			history.Filter{Direction: in.Direction, Search: in.Search, Limit: in.Limit})
		if err != nil {
			return nil, historyErr(err)
		}
		out := &destinationsOutput{}
		out.Body.Range, out.Body.Destinations = in.Range, hosts
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-destination-stats",
		Method:      http.MethodGet,
		Path:        "/destinations/{host}/stats",
		Summary:     "One domain's or IP's traffic over time, across containers",
		Description: "Flows per bucket by verdict and the number of containers with a flow in each bucket, " +
			"the ports and protocols used, the IPs a domain was reached at, and each container's share.",
		Tags: []string{"history"},
	}, func(ctx context.Context, in *destinationStatsInput) (*destinationStatsOutput, error) {
		if h == nil {
			return nil, disabled()
		}
		st, err := h.HostStats(ctx, in.Host, in.Direction, history.Range(in.Range))
		if err != nil {
			return nil, historyErr(err)
		}
		out := &destinationStatsOutput{}
		out.Body.Host, out.Body.SeriesBody = strings.ToLower(in.Host), seriesBody(in.Range, st.Series)
		out.Body.Ports, out.Body.IPs, out.Body.Containers = st.Ports, st.IPs, st.Containers
		return out, nil
	})
}
