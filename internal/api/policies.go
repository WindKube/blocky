package api

import (
	"context"
	"errors"
	"net/http"

	"blocky/internal/configsrc"
	"blocky/internal/reconciler"
	"github.com/danielgtaylor/huma/v2"
)

// PolicySpec is the writable part of a policy.
type PolicySpec struct {
	AllowedHTTPSDomains []string `json:"allowed_https_domains,omitempty" doc:"Names allowed by TLS SNI on tcp/443 and by HTTP Host on tcp/80: exact names, or *.example.com for example.com and every name under it. Empty: no name filtering." example:"www.google.com"`
	AllowedPorts        []int    `json:"allowed_ports,omitempty" doc:"Destination ports allowed (tcp and udp). Empty: no port filtering." minimum:"1" maximum:"65535"`
	AllowedCIDRs        []string `json:"allowed_cidrs,omitempty" doc:"IPv4 addresses or CIDR ranges any flow to which is allowed, whatever the port or SNI. A bare address is a /32. Host bits must be zero; 0.0.0.0/0 and IPv6 are rejected." example:"10.0.0.0/8"`
	DeniedHTTPSDomains  []string `json:"denied_https_domains,omitempty" doc:"Names denied by TLS SNI on tcp/443 and by HTTP Host on tcp/80, exact or *.example.com. A deny beats any allow and applies in observe mode too." example:"gist.github.com"`
	DeniedPorts         []int    `json:"denied_ports,omitempty" doc:"Destination ports denied (tcp and udp), whatever the other rules allow." minimum:"1" maximum:"65535"`
	DeniedCIDRs         []string `json:"denied_cidrs,omitempty" doc:"IPv4 addresses or CIDR ranges denied, whatever the other rules allow." example:"10.0.0.0/24"`
	Observe             bool     `json:"observe,omitempty" doc:"Emit the flows the allow rules would drop instead of dropping them; deny rules still drop. A policy with no allow rules is always observe-only."`
}

// PolicyObject is one container's policy as held by one config source.
type PolicyObject struct {
	Name                string   `json:"name" doc:"Container name; the policy's stable ID."`
	AllowedHTTPSDomains []string `json:"allowed_https_domains"`
	AllowedPorts        []int    `json:"allowed_ports"`
	AllowedCIDRs        []string `json:"allowed_cidrs"`
	DeniedHTTPSDomains  []string `json:"denied_https_domains"`
	DeniedPorts         []int    `json:"denied_ports"`
	DeniedCIDRs         []string `json:"denied_cidrs"`
	Observe             bool     `json:"observe" doc:"The allow rules are not enforced: every flow no deny rule drops is allowed and emitted. Policies with no allow rules behave this way whatever this says."`
	Origin              string   `json:"origin" enum:"docker,file,api,ui" doc:"Source holding the policy: Docker labels, the YAML file, this API, or the dashboard (ui)."`
	Ref                 string   `json:"ref,omitempty" doc:"Where the source keeps it: a file path or a container ID."`
	Error               string   `json:"error,omitempty" doc:"Why the policy cannot be applied (only Docker labels can hold an invalid policy)."`
	Active              bool     `json:"active" doc:"This is the policy in effect for the name."`
	ShadowedBy          string   `json:"shadowed_by,omitempty" doc:"Origin of the higher-precedence policy in effect instead."`
	ReadOnly            bool     `json:"read_only" doc:"The API cannot change or delete it (Docker labels and the YAML file)."`
	Locked              bool     `json:"locked" doc:"The dashboard cannot change it (BLOCKY_LOCK_API_OBJECTS)."`
	Status              string   `json:"status,omitempty" doc:"Status of the running container with this name, if any."`
}

type policyOutput struct {
	Body PolicyObject
}

type createdPolicyOutput struct {
	Status int
	Body   PolicyObject
}

type nameInput struct {
	Name string `path:"name" doc:"Container name" pattern:"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$"`
}

func registerPolicies(api huma.API, store *configsrc.Store, rec *reconciler.Reconciler) {
	view := func(e configsrc.Entry) PolicyObject {
		p := PolicyObject{
			Name:                e.Name,
			AllowedHTTPSDomains: append([]string{}, e.Domains...),
			AllowedPorts:        append([]int{}, e.Ports...),
			AllowedCIDRs:        append([]string{}, e.CIDRs...),
			DeniedHTTPSDomains:  append([]string{}, e.DeniedDomains...),
			DeniedPorts:         append([]int{}, e.DeniedPorts...),
			DeniedCIDRs:         append([]string{}, e.DeniedCIDRs...),
			Observe:             e.Observe,
			Origin:              string(e.Origin),
			Ref:                 e.Ref,
			Error:               e.Error,
			Active:              e.Active(),
			ShadowedBy:          string(e.ShadowedBy),
			ReadOnly:            !store.CanEdit(configsrc.OriginAPI, e.Origin),
			Locked:              e.Locked,
		}
		if e.Active() {
			for _, c := range rec.Snapshot() {
				if c.Name == e.Name {
					p.Status = c.Status
				}
			}
		}
		return p
	}
	// find returns the entry for name from origin, or the active one.
	find := func(name, origin string) (PolicyObject, error) {
		for _, e := range store.Entries() {
			if e.Name == name && (string(e.Origin) == origin || origin == "" && e.Active()) {
				return view(e), nil
			}
		}
		return PolicyObject{}, huma.Error404NotFound("policy not found")
	}

	huma.Register(api, huma.Operation{
		OperationID: "list-policies",
		Method:      http.MethodGet,
		Path:        "/policies",
		Summary:     "List policies from every config source",
		Description: "Includes shadowed policies; filter on active to get only those in effect.",
		Tags:        []string{"policies"},
	}, func(_ context.Context, in *struct {
		Origin string `query:"origin" enum:"docker,file,api,ui" doc:"Only policies from this source"`
	}) (*struct {
		Body struct {
			Policies []PolicyObject `json:"policies"`
		}
	}, error) {
		out := &struct {
			Body struct {
				Policies []PolicyObject `json:"policies"`
			}
		}{}
		out.Body.Policies = []PolicyObject{}
		for _, e := range store.Entries() {
			if in.Origin == "" || string(e.Origin) == in.Origin {
				out.Body.Policies = append(out.Body.Policies, view(e))
			}
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-policy",
		Method:      http.MethodGet,
		Path:        "/policies/{name}",
		Summary:     "Get the policy in effect for a container name",
		Description: "With origin, returns that source's policy even if it is shadowed. 404 if there is none.",
		Tags:        []string{"policies"},
	}, func(_ context.Context, in *struct {
		Name   string `path:"name" doc:"Container name" pattern:"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$"`
		Origin string `query:"origin" enum:"docker,file,api,ui"`
	}) (*policyOutput, error) {
		p, err := find(in.Name, in.Origin)
		if err != nil {
			return nil, err
		}
		return &policyOutput{Body: p}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "create-policy",
		Method:        http.MethodPost,
		Path:          "/policies",
		Summary:       "Create a policy",
		Description:   "409 if any source already defines the name.",
		Tags:          []string{"policies"},
		DefaultStatus: http.StatusCreated,
		Errors:        []int{http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *struct {
		Body struct {
			Name string `json:"name" doc:"Container name" pattern:"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$"`
			PolicySpec
		}
	}) (*policyOutput, error) {
		o := object(in.Body.Name, in.Body.PolicySpec)
		if err := store.Create(ctx, configsrc.OriginAPI, o); err != nil {
			return nil, writeError(err)
		}
		p, err := find(o.Name, string(configsrc.OriginAPI))
		return &policyOutput{Body: p}, err
	})

	huma.Register(api, huma.Operation{
		OperationID: "put-policy",
		Method:      http.MethodPut,
		Path:        "/policies/{name}",
		Summary:     "Create or replace a policy",
		Description: "Idempotent. 201 when created, 200 when replaced. A dashboard policy is " +
			"adopted: it becomes an API policy. 409 if Docker labels or the YAML file define the name.",
		Tags:   []string{"policies"},
		Errors: []int{http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *struct {
		Name string `path:"name" doc:"Container name" pattern:"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$"`
		Body PolicySpec
	}) (*createdPolicyOutput, error) {
		o := object(in.Name, in.Body)
		created, err := store.Upsert(ctx, configsrc.OriginAPI, o)
		if err != nil {
			return nil, writeError(err)
		}
		out := &createdPolicyOutput{Status: http.StatusOK}
		if created {
			out.Status = http.StatusCreated
		}
		out.Body, err = find(o.Name, string(configsrc.OriginAPI))
		return out, err
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-policy",
		Method:        http.MethodDelete,
		Path:          "/policies/{name}",
		Summary:       "Delete a policy",
		Description:   "Deletes the API (or dashboard) policy for the name. 404 if there is none, 409 if only Docker labels or the YAML file define it.",
		Tags:          []string{"policies"},
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusNotFound, http.StatusConflict},
	}, func(ctx context.Context, in *nameInput) (*struct{}, error) {
		if err := store.Delete(ctx, configsrc.OriginAPI, in.Name); err != nil {
			return nil, writeError(err)
		}
		return nil, nil
	})
}

func object(name string, s PolicySpec) configsrc.Object {
	return configsrc.Object{Name: name, Domains: s.AllowedHTTPSDomains, Ports: s.AllowedPorts, CIDRs: s.AllowedCIDRs,
		DeniedDomains: s.DeniedHTTPSDomains, DeniedPorts: s.DeniedPorts, DeniedCIDRs: s.DeniedCIDRs, Observe: s.Observe}
}

func writeError(err error) error {
	var ro *configsrc.ReadOnlyError
	switch {
	case errors.As(err, &ro), errors.Is(err, configsrc.ErrExists):
		return huma.Error409Conflict(err.Error())
	case errors.Is(err, configsrc.ErrNotFound):
		return huma.Error404NotFound(err.Error())
	case errors.Is(err, configsrc.ErrInvalid):
		return huma.Error422UnprocessableEntity(err.Error())
	}
	return err
}
