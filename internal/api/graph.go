package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"blocky/internal/graph"
	"blocky/internal/tap"
	"blocky/internal/types"
	"github.com/danielgtaylor/huma/v2"
)

type graphInput struct {
	Window      string   `query:"window" enum:"5m,15m,1h,6h,24h" default:"1h" doc:"Only edges with a flow in this window"`
	Container   []string `query:"container,explode" doc:"Container name or ID prefix; repeatable. Keeps edges from or to it."`
	Verdict     []string `query:"verdict,explode" enum:"allow,drop" doc:"Repeatable; default all"`
	IncludeDNS  bool     `query:"include_dns" default:"false" doc:"Include DNS resolver nodes (port 53)"`
	IncludeIP   bool     `query:"include_ip" default:"true" doc:"Include destinations known only by IP"`
	Limit       int      `query:"limit" default:"500" minimum:"1" maximum:"5000" doc:"Most recently seen edges returned"`
	IfNoneMatch string   `header:"If-None-Match"`
}

type graphOutput struct {
	ETag string `header:"ETag"`
	Body struct {
		Window      string    `json:"window"`
		GeneratedAt time.Time `json:"generated_at"`
		graph.Snapshot
	}
}

type graphFlowsOutput struct {
	Body struct {
		Flows []types.FlowEvent `json:"flows" doc:"Newest first, from the in-memory flow ring (BLOCKY_FLOW_CACHE_SIZE)"`
	}
}

func registerGraph(api huma.API, g *graph.Graph, cache *tap.FlowCache) {
	huma.Register(api, huma.Operation{
		OperationID: "get-graph",
		Method:      http.MethodGet,
		Path:        "/graph",
		Summary:     "Connection graph: containers, the destinations they reach and the verdicts",
		Description: "Edges aggregate flows from one container to one destination (domain, IP, DNS resolver " +
			"or another blocky container), with per-port counts since the edge was first seen. " +
			"Supports If-None-Match with the returned ETag.",
		Tags: []string{"status"},
	}, func(_ context.Context, in *graphInput) (*graphOutput, error) {
		w, _ := time.ParseDuration(in.Window)
		f := graph.Filter{Window: w, Containers: in.Container, DNS: in.IncludeDNS, IP: in.IncludeIP, Limit: in.Limit}
		for _, v := range in.Verdict {
			f.Verdicts = append(f.Verdicts, types.Verdict(v))
		}
		snap := g.Snapshot(f)
		b, _ := json.Marshal([]any{snap.Truncated, snap.Nodes, snap.Edges})
		sum := sha256.Sum256(b)
		etag := `"` + hex.EncodeToString(sum[:8]) + `"`
		if in.IfNoneMatch == etag {
			return nil, huma.Status304NotModified()
		}
		out := &graphOutput{ETag: etag}
		out.Body.Window, out.Body.GeneratedAt, out.Body.Snapshot = in.Window, time.Now().UTC(), snap
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-graph-flows",
		Method:      http.MethodGet,
		Path:        "/graph/flows",
		Summary:     "Recent flows behind a graph node or edge",
		Tags:        []string{"status"},
	}, func(_ context.Context, in *struct {
		Container string `query:"container" doc:"Container name or ID prefix"`
		Node      string `query:"node" doc:"Node ID from GET /graph, e.g. d:example.com"`
		Limit     int    `query:"limit" default:"50" minimum:"1" maximum:"500"`
	}) (*graphFlowsOutput, error) {
		out := &graphFlowsOutput{}
		out.Body.Flows = g.Flows(cache.Snapshot(), in.Container, in.Node, in.Limit)
		return out, nil
	})
}
