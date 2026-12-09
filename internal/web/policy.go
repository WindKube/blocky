package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/netip"
	"strconv"

	"blocky/internal/configsrc"
	"blocky/internal/policy"
	"blocky/internal/types"
	"blocky/internal/web/views"
	"blocky/internal/web/views/components"
	"github.com/gin-gonic/gin"
)

// flowTargets lists what a policy could allow or block for ev: the SNI of
// an HTTPS flow, the destination port and IP of the others. A DNS flow gets
// both its queried name (for HTTPS to it) and port 53, which a port list
// gates, but not the resolver's IP. A flow with an SNI gets no IP target: a
// name rule covers every IP the name resolves to.
func flowTargets(ev types.FlowEvent) []configsrc.Target {
	if ev.ContainerName == "" || !configsrc.ValidName(ev.ContainerName) || ev.DstPort == 0 {
		return nil
	}
	port := configsrc.Target{Port: int(ev.DstPort)}
	named := ev.DstPort == 443 && ev.Protocol == "tcp" || ev.DstPort == 53
	t, err := configsrc.ParseTarget("domain:" + ev.Name)
	switch {
	case named && err == nil && ev.DstPort == 53:
		return []configsrc.Target{t, port}
	case named && err == nil:
		return []configsrc.Target{t}
	case ev.DstPort == 53:
		return []configsrc.Target{port}
	}
	ip, err := netip.ParseAddr(ev.DstIP)
	if err == nil && ip.Is4() && !ip.IsUnspecified() && (ev.Protocol == "tcp" || ev.Protocol == "udp") {
		return []configsrc.Target{port, {IP: ip, Port: port.Port, Proto: ev.Protocol}}
	}
	return []configsrc.Target{port}
}

func ctlKey(container string, t configsrc.Target) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(container + "\x00" + t.String()))
	return fmt.Sprintf("pc-%x", h.Sum64())
}

// policyCtl describes the allow/block control for t on container's policy
// as the store holds it now. The buttons run the same Allow/Block the write
// does, so a button is only on when the write would change something.
func (h *Handler) policyCtl(container string, t configsrc.Target) components.PolicyCtl {
	c := components.PolicyCtl{Key: ctlKey(container, t), Container: container, Target: t.String(), Label: targetLabel(t)}
	cur, found := h.store.Resolve(container)
	passes := cur.Passes(t)
	switch {
	case cur.Error != "":
		c.State = "invalid"
	case cur.Denies(t):
		c.State = "denied"
	case !cur.HasRules():
		c.State = "observed"
	case passes:
		c.State = "allowed"
	case cur.Observe:
		c.State = "would-block"
	default:
		c.State = "blocked"
	}

	if found && !h.store.CanEdit(configsrc.OriginUI, cur.Origin) {
		why := "Read-only: " + views.ReadOnlyReason(cur)
		c.Allow.Title, c.Block.Title = why, why
		return c
	}
	if !h.store.Writable(configsrc.OriginUI) {
		c.Allow.Title, c.Block.Title = "The dashboard cannot store policies", "The dashboard cannot store policies"
		return c
	}
	c.Allow = h.action(cur, found, t, true, c.Label)
	c.Block = h.action(cur, found, t, false, c.Label)
	return c
}

func (h *Handler) action(cur configsrc.Object, found bool, t configsrc.Target, allow bool, label string) components.CtlAction {
	next, err := edit(cur, t, allow)
	if err == nil && t.Domain != "" && allow {
		_, err = policy.ParseDomains(t.Domain, 1)
	}
	switch {
	case err != nil:
		return components.CtlAction{Title: err.Error()}
	case found && next.SameRules(cur) && allow:
		return components.CtlAction{Title: label + " is already allowed"}
	case found && next.SameRules(cur):
		return components.CtlAction{Title: label + " is not allowed"}
	}
	a := components.CtlAction{On: true}
	switch {
	case !found && allow:
		a.Title = "Allow " + label + ": creates a dashboard policy in observe mode, so nothing is blocked yet"
	case !found:
		a.Title = "Deny " + label + ": creates a dashboard policy in observe mode that blocks only what it denies"
	case denyCount(next) > denyCount(cur):
		a.Title = "Add " + label + " to the deny-list"
	case denyCount(next) < denyCount(cur):
		a.Title = "Remove " + label + " from the deny-list"
	case allow:
		a.Title = "Add " + label + " to the allow-list"
	default:
		a.Title = "Remove " + label + " from the allow-list"
	}
	if cur.Enforced() {
		a.Confirm = cur.Name + "'s policy is enforced: changing it cuts the container's open HTTPS (tcp/443) connections."
		if !allow {
			a.Confirm += " New connections to " + label + " will be dropped."
		}
		a.Confirm += " Continue?"
	}
	return a
}

// targetLabel names t in the controls; an IP control stands for its /32.
func targetLabel(t configsrc.Target) string {
	switch {
	case t.Domain != "":
		return t.Domain
	case t.IP.IsValid():
		return t.IP.String()
	}
	return ":" + strconv.Itoa(t.Port)
}

func denyCount(o configsrc.Object) int {
	return len(o.DeniedDomains) + len(o.DeniedPorts) + len(o.DeniedCIDRs)
}

func edit(cur configsrc.Object, t configsrc.Target, allow bool) (configsrc.Object, error) {
	if allow {
		return cur.Allow(t)
	}
	return cur.Block(t)
}

// ruleSet is a policy's rules as carried by the undo button.
type ruleSet struct {
	Domains []string `json:"d,omitempty"`
	Ports   []int    `json:"p,omitempty"`
	CIDRs   []string `json:"c,omitempty"`
	Observe bool     `json:"o,omitempty"`

	DeniedDomains []string `json:"dd,omitempty"`
	DeniedPorts   []int    `json:"dp,omitempty"`
	DeniedCIDRs   []string `json:"dc,omitempty"`
}

func rulesJSON(o *configsrc.Object) string {
	if o == nil {
		return ""
	}
	b, _ := json.Marshal(ruleSet{Domains: o.Domains, Ports: o.Ports, CIDRs: o.CIDRs, Observe: o.Observe,
		DeniedDomains: o.DeniedDomains, DeniedPorts: o.DeniedPorts, DeniedCIDRs: o.DeniedCIDRs})
	return string(b)
}

func parseRules(s string) (*configsrc.Object, error) {
	if s == "" {
		return nil, nil
	}
	var r ruleSet
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		return nil, fmt.Errorf("%w: %v", configsrc.ErrInvalid, err)
	}
	return &configsrc.Object{Domains: r.Domains, Ports: r.Ports, CIDRs: r.CIDRs, Observe: r.Observe,
		DeniedDomains: r.DeniedDomains, DeniedPorts: r.DeniedPorts, DeniedCIDRs: r.DeniedCIDRs}, nil
}

// AllowTarget adds the posted target to a container's policy.
func (h *Handler) AllowTarget(c *gin.Context) { h.editTarget(c, true) }

// BlockTarget removes the posted target from a container's allow-list or
// denies it.
func (h *Handler) BlockTarget(c *gin.Context) { h.editTarget(c, false) }

func (h *Handler) editTarget(c *gin.Context, allow bool) {
	name, verb := c.Param("name"), "block"
	if allow {
		verb = "allow"
	}
	t, err := configsrc.ParseTarget(c.PostForm("target"))
	if err != nil {
		h.toast(c, components.Toast{Error: err.Error()})
		return
	}
	var before *configsrc.Object
	after, _, err := h.store.Edit(c.Request.Context(), configsrc.OriginUI, name,
		func(cur configsrc.Object, found bool) (*configsrc.Object, error) {
			if found {
				before = &cur
			}
			next, err := edit(cur, t, allow)
			return &next, err
		})
	if err != nil {
		h.toastError(c, name, err)
		return
	}
	label := targetLabel(t)
	if t.Domain == "" && !t.IP.IsValid() {
		label = "port " + strconv.Itoa(t.Port)
	}
	if before != nil && before.SameRules(after) {
		h.toast(c, components.Toast{Text: fmt.Sprintf("Nothing to change: %s's policy already %ss %s.", name, verb, label)})
		return
	}
	h.audit(c, name, verb+" "+t.String(), after)
	text := fmt.Sprintf("%s %s for %s.", map[bool]string{true: "Allowed", false: "Blocked"}[allow], label, name)
	h.toast(c, components.Toast{Text: text + changeNote(before, after),
		Undo: &components.Undo{URL: "/rules/" + name + "/undo", Vals: map[string]string{"before": rulesJSON(before), "after": rulesJSON(&after)}}})
}

func changeNote(before *configsrc.Object, after configsrc.Object) string {
	note := ""
	switch {
	case before == nil:
		note = " Created a dashboard policy."
	case after.Origin == configsrc.OriginAPI:
		note = " Saved in its API policy."
	}
	switch {
	case after.Enforced():
		return note + " Enforced now: its open HTTPS connections were cut."
	case after.HasDeny():
		return note + " Observe mode: only its deny rules block; switch it to enforce on the Rules page."
	}
	return note + " Observe mode: nothing is blocked; switch it to enforce on the Rules page."
}

// UndoTarget puts a policy back as it was before a change from the live
// view, unless it has changed again since.
func (h *Handler) UndoTarget(c *gin.Context) {
	name := c.Param("name")
	before, err := parseRules(c.PostForm("before"))
	var want *configsrc.Object
	if err == nil {
		want, err = parseRules(c.PostForm("after"))
	}
	if err == nil && want == nil {
		err = fmt.Errorf("%w: nothing to undo", configsrc.ErrInvalid)
	}
	if err != nil {
		h.toastError(c, name, err)
		return
	}
	after, found, err := h.store.Edit(c.Request.Context(), configsrc.OriginUI, name,
		func(cur configsrc.Object, found bool) (*configsrc.Object, error) {
			if !found || !cur.SameRules(*want) {
				return nil, errChanged
			}
			return before, nil
		})
	if err != nil {
		h.toastError(c, name, err)
		return
	}
	h.audit(c, name, "undo", after)
	text := "Undone: " + name + "'s policy is back as it was."
	if !found {
		text = "Undone: removed the dashboard policy for " + name + "."
	}
	h.toast(c, components.Toast{Text: text})
}

var errChanged = errors.New("the policy has changed since; review it on the Rules page")

// toastError reports a refused edit. Like the rule forms' redirects, it is
// a 200: the toast is the answer, and htmx swaps only 2xx responses.
func (h *Handler) toastError(c *gin.Context, name string, err error) {
	var ro *configsrc.ReadOnlyError
	switch {
	case errors.As(err, &ro), errors.Is(err, errChanged), errors.Is(err, configsrc.ErrInvalid),
		errors.Is(err, configsrc.ErrModeChange), errors.Is(err, configsrc.ErrDenied):
	default:
		h.log.Error().Err(err).Str("name", name).Msg("policy edit from live traffic failed")
	}
	h.toast(c, components.Toast{Error: err.Error()})
}

func (h *Handler) toast(c *gin.Context, t components.Toast) {
	c.Writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	c.Status(http.StatusOK)
	_ = components.PolicyToast(t).Render(c.Request.Context(), c.Writer)
}

// audit logs who changed a policy from the dashboard, and what it became.
func (h *Handler) audit(c *gin.Context, name, change string, after configsrc.Object) {
	user := "anonymous"
	if h.auth.Enabled() {
		user = h.cfg.AdminUsername
	}
	h.log.Info().Str("actor", string(configsrc.OriginUI)).Str("user", user).Str("remote", c.ClientIP()).
		Str("container", name).Str("change", change).Str("origin", string(after.Origin)).
		Strs("domains", after.Domains).Ints("ports", after.Ports).Strs("cidrs", after.CIDRs).Bool("observe", after.Observe).
		Msg("policy changed from the dashboard")
}
