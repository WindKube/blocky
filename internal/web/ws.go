package web

import (
	"bytes"
	"context"
	"time"

	"blocky/internal/tap"
	"blocky/internal/types"
	"blocky/internal/web/views/components"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// maxReplayRows matches MAX_ROWS in app.js: the browser keeps no more rows
// than this, so replaying the rest of the flow cache is wasted bandwidth.
const maxReplayRows = 500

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

	filters := make(chan Filter, 1)
	go h.readFilterMessages(ctx, cancel, conn, filters)

	const writeWait = 5 * time.Second
	var buf bytes.Buffer
	writeRow := func(ev types.FlowEvent) error {
		buf.Reset()
		if err := components.FlowRow(ev).Render(ctx, &buf); err != nil {
			h.log.Warn().Err(err).Msg("render flow row")
			return err
		}
		_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
		return conn.WriteMessage(websocket.TextMessage, buf.Bytes())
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

	if err := replay(snapshot); err != nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case filter = <-filters:
			recent := h.hub.Recent()
			if n := len(recent); n > 0 && recent[n-1].Seq > lastSeq {
				lastSeq = recent[n-1].Seq
			}
			if err := replay(recent); err != nil {
				return
			}
		case ev, ok := <-sub.Channel():
			if !ok {
				return
			}
			if ev.Seq != 0 && ev.Seq <= lastSeq {
				continue
			}
			if !filter.Matches(&ev) {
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
