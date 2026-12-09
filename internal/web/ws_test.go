package web

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"blocky/internal/tap"
	"blocky/internal/types"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog"
)

func TestWSReplaysNewestMatchingRows(t *testing.T) {
	flows := tap.NewFlowCache(2000)
	for i := 1; i <= 1200; i++ {
		v := types.VerdictAllow
		if i%10 == 0 {
			v = types.VerdictDrop
		}
		flows.Add(types.FlowEvent{Seq: uint64(i), Timestamp: time.UnixMilli(int64(i)), ContainerName: "web", Verdict: v, Protocol: "tcp", DstPort: 443})
	}
	h := &Handler{log: zerolog.Nop(), hub: tap.New(nil, nil, nil, flows, nil, zerolog.Nop())}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/ws", h.WS)
	srv := httptest.NewServer(r)
	defer srv.Close()

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws?view=traffic", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// A read that hits its deadline breaks a gorilla conn, so only the last
	// read checks that nothing else arrives.
	read := func(n int, last bool) []string {
		var out []string
		for len(out) < n {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, msg, err := conn.ReadMessage()
			if err != nil {
				t.Fatalf("after %d messages: %v", len(out), err)
			}
			out = append(out, string(msg))
		}
		if last {
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, msg, err := conn.ReadMessage(); err == nil {
				t.Fatalf("unexpected extra message %q", msg)
			}
		}
		return out
	}

	rows := read(maxReplayRows, false)
	if !strings.Contains(rows[0], `data-ts="701"`) || !strings.Contains(rows[len(rows)-1], `data-ts="1200"`) {
		t.Fatalf("want rows 701..1200 oldest first, got %.80q … %.80q", rows[0], rows[len(rows)-1])
	}

	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"verdict":"drop"}`)); err != nil {
		t.Fatal(err)
	}
	replay := read(121, true)
	if replay[0] != resetMessage {
		t.Fatalf("filter replay starts with %.80q, want the reset marker", replay[0])
	}
	for _, row := range replay[1:] {
		if !strings.Contains(row, `data-verdict="drop"`) {
			t.Fatalf("filter replay sent %q", row)
		}
	}
}
