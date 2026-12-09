package web

import (
	"bytes"
	"context"
	"slices"
	"time"

	"blocky/internal/configsrc"
	"blocky/internal/tap"
	"blocky/internal/types"
	"blocky/internal/web/views/components"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// maxReplayRows matches MAX_ROWS in app.js: the browser keeps no more rows
// than this, so replaying the rest of the flow cache is wasted bandwidth.
const maxReplayRows = 500

// resetMessage tells app.js to clear the table and the chart before a replay
// (after an exclusion or filter change).
const resetMessage = "<!--blocky:reset-->"

// maxTrackedCtls bounds the policy controls a connection keeps up to date.
const maxTrackedCtls = 500

// The default CheckOrigin refuses browser requests from another origin.
var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 8192,
}

// WS upgrades to a WebSocket and streams pre-rendered <tr> HTML fragments for
// each FlowEvent that passes the per-connection filter. The filter starts at
// DefaultFilterFor(view) and is replaced each time the client posts a filter
// update over the same connection (htmx-ws's ws-send pattern).
//
// On connect and after every filter change the handler replays the newest
// matching events from the flow cache (the browser clears its table when it
// sends a filter), then streams live events newer than the replay.
func (h *Handler) WS(c *gin.Context) {
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		h.log.Warn().Err(err).Msg("dashboard ws upgrade failed")
		return
	}
	defer func() { _ = conn.Close() }()

	filter := DefaultFilterFor(c.Query("view"))
	sub, snapshot, lastSeq := h.hub.SubscribeWithSnapshot(tap.SubscriberFilter{})
	defer h.hub.Unsubscribe(sub)

	ctx, cancel := context.WithCancel(c.Request.Context())
	defer cancel()

	// On the traffic view rows carry allow/block controls; every change in
	// the store re-renders the ones already sent.
	withPolicy := c.Query("view") == "traffic" && h.store != nil
	var policyChanged <-chan struct{}
	ctls := newCtlSet(maxTrackedCtls)
	if withPolicy {
		ch := h.store.Subscribe()
		defer h.store.Unsubscribe(ch)
		policyChanged = ch
	}

	filters := make(chan Filter, 1)
	go h.readFilterMessages(ctx, cancel, conn, filters)

	const writeWait = 5 * time.Second
	var buf bytes.Buffer
	write := func() error {
		_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
		return conn.WriteMessage(websocket.TextMessage, buf.Bytes())
	}
	writeRow := func(ev types.FlowEvent) error {
		buf.Reset()
		var row []components.PolicyCtl
		var excl []string
		if withPolicy {
			for _, t := range configsrc.FlowTargets(ev) {
				pc := h.policyCtl(ev.ContainerName, t)
				row = append(row, pc)
				ctls.add(pc, ev.ContainerName, t)
			}
			if h.canExclude() {
				excl = excludeTargets(ev)
			}
		}
		if err := components.FlowRow(ev, withPolicy, row, excl).Render(ctx, &buf); err != nil {
			h.log.Warn().Err(err).Msg("render flow row")
			return err
		}
		return write()
	}
	writeCtls := func() error {
		buf.Reset()
		for _, k := range ctls.order {
			e := ctls.m[k]
			cur := h.policyCtl(e.container, e.target)
			if cur == e.sent {
				continue
			}
			e.sent = cur
			if err := components.PolicyCtlUpdate(cur).Render(ctx, &buf); err != nil {
				return err
			}
		}
		if buf.Len() == 0 {
			return nil
		}
		return write()
	}
	// Rows are prepended (afterbegin), so send oldest first.
	replay := func(events []types.FlowEvent) error {
		var match []types.FlowEvent
		for i := len(events) - 1; i >= 0 && len(match) < maxReplayRows; i-- {
			if filter.Matches(&events[i]) {
				match = append(match, events[i])
			}
		}
		for i := len(match) - 1; i >= 0; i-- {
			if err := writeRow(match[i]); err != nil {
				return err
			}
		}
		return nil
	}

	// restart replays the cache after the page cleared its table.
	restart := func() error {
		ctls.reset()
		recent := h.hub.Recent()
		if n := len(recent); n > 0 && recent[n-1].Seq > lastSeq {
			lastSeq = recent[n-1].Seq
		}
		return replay(recent)
	}

	if err := replay(snapshot); err != nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-policyChanged:
			if err := writeCtls(); err != nil {
				return
			}
		case <-sub.Reset():
			// Exclusions changed: rows on the page may be hidden now.
			buf.Reset()
			buf.WriteString(resetMessage)
			if err := write(); err != nil || restart() != nil {
				return
			}
		case filter = <-filters:
			// The page clears its table when it sends a filter, but a replay
			// for an earlier filter may still be on its way: clear again in
			// stream order.
			buf.Reset()
			buf.WriteString(resetMessage)
			if err := write(); err != nil || restart() != nil {
				return
			}
		case ev, ok := <-sub.Channel():
			if !ok {
				return
			}
			if ev.Seq != 0 && ev.Seq <= lastSeq {
				continue
			}
			if !filter.Matches(&ev) || h.hidden(&ev) {
				continue
			}
			if err := writeRow(ev); err != nil {
				return
			}
		}
	}
}

// readFilterMessages drains incoming WS frames. Each frame is a JSON object
// posted by the filter form (htmx-ws). Anything that doesn't parse is logged
// at debug level and ignored.
func (h *Handler) readFilterMessages(ctx context.Context, cancel context.CancelFunc,
	conn *websocket.Conn, filters chan<- Filter) {
	defer cancel()
	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		f, err := ParseFilterMessage(msg)
		if err != nil {
			h.log.Debug().Err(err).Msg("bad filter message")
			continue
		}
		select {
		case filters <- f:
		case <-ctx.Done():
			return
		}
	}
}

// ctlEntry is a control sent on a connection. Only a change from sent is
// pushed: the store notifies on every Docker event, and replacing a button
// between mousedown and mouseup swallows the click.
type ctlEntry struct {
	container string
	target    configsrc.Target
	sent      components.PolicyCtl
}

// ctlSet remembers the controls sent on a connection, least recently sent
// first, dropping the oldest beyond max (the browser trims old rows too).
type ctlSet struct {
	max   int
	m     map[string]*ctlEntry
	order []string
}

func newCtlSet(max int) *ctlSet { return &ctlSet{max: max, m: map[string]*ctlEntry{}} }

// add records a control rendered in a row. A known key keeps its sent state,
// so copies rendered before a change still get the update.
func (s *ctlSet) add(pc components.PolicyCtl, container string, t configsrc.Target) {
	key := pc.Key
	if _, ok := s.m[key]; ok {
		i := slices.Index(s.order, key)
		s.order = append(slices.Delete(s.order, i, i+1), key)
		return
	}
	s.m[key] = &ctlEntry{container, t, pc}
	s.order = append(s.order, key)
	if len(s.order) > s.max {
		delete(s.m, s.order[0])
		s.order = s.order[1:]
	}
}

func (s *ctlSet) reset() {
	s.m = map[string]*ctlEntry{}
	s.order = nil
}
