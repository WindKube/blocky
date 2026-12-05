//go:build e2e

package helpers

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	pw "github.com/mxschmitt/playwright-go"
	"github.com/testcontainers/testcontainers-go"
)

// StartBrowser starts headless Chromium in a host-network container, so it
// reaches the daemon at 127.0.0.1, and connects Playwright to it over CDP.
// Only the Playwright driver is installed on the host, no browser.
func StartBrowser(t *testing.T) pw.Browser {
	t.Helper()
	if err := pw.Install(&pw.RunOptions{SkipInstallBrowsers: true}); err != nil {
		t.Fatalf("install playwright driver: %v", err)
	}
	p, err := pw.Run()
	if err != nil {
		t.Fatalf("start playwright: %v", err)
	}
	t.Cleanup(func() { _ = p.Stop() })

	addr := FreeAddr(t)
	host, port, _ := strings.Cut(addr, ":")
	start(t, testcontainers.ContainerRequest{
		Image:      "chromedp/headless-shell:159.0.8154.59",
		Entrypoint: []string{"/headless-shell/headless-shell"},
		Cmd:        []string{"--no-sandbox", "--remote-debugging-address=" + host, "--remote-debugging-port=" + port},
		HostConfigModifier: func(hc *container.HostConfig) {
			hc.NetworkMode = "host"
		},
	})
	endpoint := "http://" + addr
	Eventually(t, 20*time.Second, func() bool {
		resp, err := http.Get(endpoint + "/json/version")
		if err == nil {
			_ = resp.Body.Close()
		}
		return err == nil && resp.StatusCode == http.StatusOK
	}, func() string { return "chromium did not open " + endpoint })
	b, err := p.Chromium.ConnectOverCDP(endpoint)
	if err != nil {
		t.Fatalf("connect to chromium: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}
