package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"

	"blocky/internal/configsrc"
	"blocky/internal/exclude"
	"blocky/internal/types"
	"blocky/internal/web/views/components"
	"github.com/gin-gonic/gin"
)

// WithExclusions serves the exclusions of store; hits come from f. Either
// may be nil.
func (h *Handler) WithExclusions(store *configsrc.ExclusionStore, f *exclude.Filter) *Handler {
	h.excl, h.exf = store, f
	return h
}

func (h *Handler) canExclude() bool { return h.excl != nil && h.excl.Writable(configsrc.OriginUI) }

func (h *Handler) hidden(ev *types.FlowEvent) bool { return h.exf != nil && h.exf.Hidden(ev) }

// excludeTargets lists what a row can be excluded by: its name, its IPv4
// destination and its destination port.
func excludeTargets(ev types.FlowEvent) []string {
	var out []string
	add := func(m string) {
		if r, err := exclude.Parse(m); err == nil {
			out = append(out, r.Match)
		}
	}
	if ev.Name != "" {
		add(ev.Name)
	}
	if a, err := netip.ParseAddr(ev.DstIP); err == nil && a.Is4() && !a.IsUnspecified() {
		add(a.String())
	}
	if ev.DstPort > 0 && (ev.Protocol == "tcp" || ev.Protocol == "udp") {
		add(strconv.Itoa(int(ev.DstPort)) + "/" + ev.Protocol)
	}
	return out
}

// Exclude adds a dashboard exclusion for every container from a live row.
func (h *Handler) Exclude(c *gin.Context) {
	if h.excl == nil {
		h.toast(c, components.Toast{Error: "exclusions are not available"})
		return
	}
	e, err := h.excl.Create(c.Request.Context(), configsrc.OriginUI, configsrc.Exclusion{Match: c.PostForm("match")})
	if err != nil {
		h.exclusionToastError(c, err)
		return
	}
	h.log.Info().Str("actor", string(configsrc.OriginUI)).Str("remote", c.ClientIP()).
		Str("match", e.Match).Msg("exclusion added from live traffic")
	h.toast(c, components.Toast{
		Text: fmt.Sprintf("Excluded %s: its flows are no longer collected or shown (blocked ones still are). Enforcement is unchanged.", e.Match),
		Undo: &components.Undo{URL: "/exclude/undo", Vals: map[string]string{"id": e.ID()}},
	})
}

// UndoExclude removes an exclusion added from a live row.
func (h *Handler) UndoExclude(c *gin.Context) {
	if h.excl == nil {
		h.toast(c, components.Toast{Error: "exclusions are not available"})
		return
	}
	if err := h.excl.Delete(c.Request.Context(), configsrc.OriginUI, c.PostForm("id")); err != nil {
		h.exclusionToastError(c, err)
		return
	}
	h.toast(c, components.Toast{Text: "Undone: the exclusion is removed; new flows show up again."})
}

func (h *Handler) exclusionToastError(c *gin.Context, err error) {
	if !userError(err) {
		h.log.Error().Err(err).Msg("exclusion write from live traffic failed")
	}
	h.toast(c, components.Toast{Error: err.Error()})
}

func userError(err error) bool {
	var ro *configsrc.ReadOnlyError
	return errors.As(err, &ro) || errors.Is(err, configsrc.ErrInvalid) ||
		errors.Is(err, configsrc.ErrExists) || errors.Is(err, configsrc.ErrNotFound)
}

func exclusionFromForm(c *gin.Context) configsrc.Exclusion {
	return configsrc.Exclusion{Match: c.PostForm("match"), Container: c.PostForm("container"),
		HideBlocked: c.PostForm("hide_blocked") == "true"}
}

// CreateExclusion handles the Rules page's new exclusion form.
func (h *Handler) CreateExclusion(c *gin.Context) {
	e, err := h.excl.Create(c.Request.Context(), configsrc.OriginUI, exclusionFromForm(c))
	h.exclusionRedirect(c, e.Match, "excluded", err)
}

// UpdateExclusion handles an exclusion's edit form.
func (h *Handler) UpdateExclusion(c *gin.Context) {
	e, err := h.excl.Update(c.Request.Context(), configsrc.OriginUI, c.Param("id"), exclusionFromForm(c))
	h.exclusionRedirect(c, e.Match, "updated", err)
}

// DeleteExclusion deletes an exclusion the dashboard may edit.
func (h *Handler) DeleteExclusion(c *gin.Context) {
	err := h.excl.Delete(c.Request.Context(), configsrc.OriginUI, c.Param("id"))
	h.exclusionRedirect(c, "exclusion", "deleted", err)
}

func (h *Handler) exclusionRedirect(c *gin.Context, what, verb string, err error) {
	q := url.Values{}
	if err != nil {
		if !userError(err) {
			h.log.Error().Err(err).Msg("exclusion write failed")
		}
		q.Set("error", err.Error())
	} else {
		q.Set("ok", what+" "+verb)
	}
	c.Redirect(http.StatusSeeOther, "/rules?"+q.Encode()+"#exclusions")
}
