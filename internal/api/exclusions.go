package api

import (
	"context"
	"net/http"

	"blocky/internal/configsrc"
	"blocky/internal/exclude"
	"github.com/danielgtaylor/huma/v2"
)

// ExclusionSpec is the writable part of an exclusion.
type ExclusionSpec struct {
	Match       string `json:"match" minLength:"1" doc:"What to hide: an IPv4 address or CIDR range (192.168.0.0/16), a port or port range with an optional protocol (53, 8000-9000/tcp), or a domain (example.com; *.example.com for its subdomains). IPv6 is rejected." example:"192.168.0.0/16"`
	Container   string `json:"container,omitempty" doc:"Only hide flows of the container with this name. Empty: every container." pattern:"^([a-zA-Z0-9][a-zA-Z0-9_.-]*)?$"`
	HideBlocked bool   `json:"hide_blocked,omitempty" doc:"Also hide dropped flows. By default they stay visible: a blocked connection is a security signal."`
}

// ExclusionObject is one exclusion as held by one config source.
type ExclusionObject struct {
	ID          string `json:"id" doc:"Stable ID, derived from match and container: changing either gives a new ID."`
	Match       string `json:"match" doc:"Canonical form of the match."`
	Kind        string `json:"kind" enum:"ip,port,domain"`
	Container   string `json:"container,omitempty"`
	HideBlocked bool   `json:"hide_blocked"`
	Origin      string `json:"origin" enum:"file,api,ui" doc:"Source holding the exclusion: the YAML file, this API, or the dashboard (ui)."`
	Ref         string `json:"ref,omitempty" doc:"Where the source keeps it."`
	Active      bool   `json:"active" doc:"This copy is the one in effect."`
	ShadowedBy  string `json:"shadowed_by,omitempty" doc:"Origin of the higher-precedence copy in effect instead."`
	ReadOnly    bool   `json:"read_only" doc:"The API cannot change or delete it (the YAML file)."`
	Locked      bool   `json:"locked" doc:"The dashboard cannot change it (BLOCKY_LOCK_API_OBJECTS)."`
	Hits        uint64 `json:"hits" doc:"Flows hidden by it since the daemon started."`
}

type exclusionOutput struct {
	Body ExclusionObject
}

type exclusionIDInput struct {
	ID string `path:"id" doc:"Exclusion ID" pattern:"^[0-9a-f]{12}$"`
}

func registerExclusions(api huma.API, store *configsrc.ExclusionStore, filter *exclude.Filter) {
	view := func(e configsrc.ExclusionEntry, hits map[string]uint64) ExclusionObject {
		o := ExclusionObject{
			ID: e.ID, Match: e.Match, Kind: e.Kind, Container: e.Container, HideBlocked: e.HideBlocked,
			Origin: string(e.Origin), Ref: e.Ref, Active: e.Active(), ShadowedBy: string(e.ShadowedBy),
			ReadOnly: !store.CanEdit(configsrc.OriginAPI, e.Origin), Locked: e.Locked,
		}
		if e.Active() {
			o.Hits = hits[e.ID]
		}
		return o
	}
	hits := func() map[string]uint64 {
		if filter == nil {
			return nil
		}
		return filter.Hits()
	}
	find := func(id string) (*exclusionOutput, error) {
		e, ok := store.Get(id)
		if !ok {
			return nil, huma.Error404NotFound("exclusion not found")
		}
		return &exclusionOutput{Body: view(e, hits())}, nil
	}
	toExclusion := func(s ExclusionSpec) configsrc.Exclusion {
		return configsrc.Exclusion{Match: s.Match, Container: s.Container, HideBlocked: s.HideBlocked}
	}

	huma.Register(api, huma.Operation{
		OperationID: "list-exclusions",
		Method:      http.MethodGet,
		Path:        "/exclusions",
		Summary:     "List traffic exclusions from every config source",
		Description: "Excluded flows are not collected: not in live traffic, flows, stats, DNS or the graph. " +
			"They are still allowed or blocked exactly as the policy says.",
		Tags: []string{"exclusions"},
	}, func(_ context.Context, in *struct {
		Origin string `query:"origin" enum:"file,api,ui" doc:"Only exclusions from this source"`
	}) (*struct {
		Body struct {
			Exclusions []ExclusionObject `json:"exclusions"`
		}
	}, error) {
		out := &struct {
			Body struct {
				Exclusions []ExclusionObject `json:"exclusions"`
			}
		}{}
		out.Body.Exclusions = []ExclusionObject{}
		h := hits()
		for _, e := range store.Entries() {
			if in.Origin == "" || string(e.Origin) == in.Origin {
				out.Body.Exclusions = append(out.Body.Exclusions, view(e, h))
			}
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-exclusion",
		Method:      http.MethodGet,
		Path:        "/exclusions/{id}",
		Summary:     "Get the exclusion in effect with an ID",
		Tags:        []string{"exclusions"},
	}, func(_ context.Context, in *exclusionIDInput) (*exclusionOutput, error) {
		return find(in.ID)
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-exclusion",
		Method:        http.MethodPost,
		Path:          "/exclusions",
		Summary:       "Create an exclusion",
		Description:   "Already collected flows it matches are removed. 409 if any source holds the same match and container.",
		Tags:          []string{"exclusions"},
		DefaultStatus: http.StatusCreated,
		Errors:        []int{http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *struct{ Body ExclusionSpec }) (*exclusionOutput, error) {
		e, err := store.Create(ctx, configsrc.OriginAPI, toExclusion(in.Body))
		if err != nil {
			return nil, writeError(err)
		}
		return find(e.ID())
	})

	huma.Register(api, huma.Operation{
		OperationID: "put-exclusion",
		Method:      http.MethodPut,
		Path:        "/exclusions/{id}",
		Summary:     "Replace an exclusion",
		Description: "A dashboard exclusion is adopted: it becomes an API one. A new match or container " +
			"gives it a new ID, returned in the response. 404 if there is none, 409 if the YAML file defines it.",
		Tags:   []string{"exclusions"},
		Errors: []int{http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *struct {
		ID   string `path:"id" doc:"Exclusion ID" pattern:"^[0-9a-f]{12}$"`
		Body ExclusionSpec
	}) (*exclusionOutput, error) {
		e, err := store.Update(ctx, configsrc.OriginAPI, in.ID, toExclusion(in.Body))
		if err != nil {
			return nil, writeError(err)
		}
		return find(e.ID())
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-exclusion",
		Method:        http.MethodDelete,
		Path:          "/exclusions/{id}",
		Summary:       "Delete an exclusion",
		Description:   "404 if there is none, 409 if only the YAML file defines it.",
		Tags:          []string{"exclusions"},
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusNotFound, http.StatusConflict},
	}, func(ctx context.Context, in *exclusionIDInput) (*struct{}, error) {
		if err := store.Delete(ctx, configsrc.OriginAPI, in.ID); err != nil {
			return nil, writeError(err)
		}
		return nil, nil
	})
}
