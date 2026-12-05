package static

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerCaching(t *testing.T) {
	url := URL("app.js")
	get := func(u string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, u, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		Handler().ServeHTTP(w, r)
		return w
	}

	w := get(url, "Accept-Encoding", "gzip, br")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") ||
		w.Header().Get("Content-Encoding") != "gzip" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("versioned: %d %v", w.Code, w.Header())
	}
	if w := get("/static/app.js"); w.Header().Get("Cache-Control") != "no-cache" || w.Header().Get("Content-Encoding") != "" {
		t.Fatalf("unversioned: %v", w.Header())
	}
	if w := get(url, "If-None-Match", w.Header().Get("ETag")); w.Code != http.StatusNotModified {
		t.Fatalf("revalidate: %d", w.Code)
	}
	if w := get("/static/tailwind.src.css"); w.Code != http.StatusNotFound {
		t.Fatalf("source css served: %d", w.Code)
	}
}
