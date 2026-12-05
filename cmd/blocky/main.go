// Command blocky is the per-container egress firewall daemon and CLI.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"blocky/internal/bpf"
	"blocky/internal/config"
	"blocky/internal/daemon"
	"blocky/internal/logging"
	"blocky/internal/tapclient"
	"github.com/spf13/cobra"
)

// Build-time variables; set with -ldflags="-X main.version=..."
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "blocky",
		Short:         "Per-container egress firewall using eBPF",
		SilenceUsage:  true,
		SilenceErrors: false,
	}
	root.AddCommand(newRunCmd(), newTapCmd(), newCleanupCmd(), newVersionCmd())
	return root
}

func newRunCmd() *cobra.Command {
	var configFile string
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Start the blocky daemon",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(configFile)
			if err != nil {
				return err
			}
			log := logging.New(cfg)
			ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()
			return daemon.Run(ctx, cfg, log)
		},
	}
	cmd.Flags().StringVar(&configFile, "config", "", "YAML policy file (overrides $BLOCKY_CONFIG_FILE)")
	return cmd
}

func newTapCmd() *cobra.Command {
	var (
		addr      string
		container string
		verdict   string
		format    string
		token     string
	)
	cmd := &cobra.Command{
		Use:   "tap",
		Short: "Stream live flow events from a running blocky daemon",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load("")
			if err != nil {
				return err
			}
			if addr == "" {
				addr = cfg.APIAddr
			}
			ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()
			return tapclient.Run(ctx, tapclient.Options{
				Addr:      addr,
				Container: container,
				Verdict:   verdict,
				Format:    format,
				Stdout:    cmd.OutOrStdout(),
				Token:     token,
				Username:  cfg.AdminUsername,
				Password:  cfg.AdminPassword,
			})
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "", "daemon address host:port (defaults to $BLOCKY_API_ADDR)")
	cmd.Flags().StringVar(&container, "container", "", "filter by container ID or name")
	cmd.Flags().StringVar(&verdict, "verdict", "", "filter by verdict: allow|drop")
	cmd.Flags().StringVar(&format, "format", "pretty", "output format: pretty|json")
	cmd.Flags().StringVar(&token, "token", os.Getenv("BLOCKY_API_TOKEN"),
		"API bearer token (defaults to $BLOCKY_API_TOKEN; else $BLOCKY_ADMIN_USERNAME/$BLOCKY_ADMIN_PASSWORD are used, so a daemon set up with BLOCKY_ADMIN_PASSWORD_HASH needs the token)")
	return cmd
}

func newCleanupCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "cleanup",
		Short: "Detach the BPF programs a stopped daemon left attached",
		Long: "A stopped daemon leaves its programs attached (pinned in $BLOCKY_BPF_PIN_DIR) so\n" +
			"containers stay filtered until it starts again. cleanup removes the pins,\n" +
			"which detaches them and lifts every policy. Run it with the daemon stopped.",
		RunE: func(_ *cobra.Command, _ []string) error {
			cfg, err := config.Load("")
			if err != nil {
				return err
			}
			return bpf.Cleanup(cfg.BPFPinDir)
		},
	}
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print build information",
		Run: func(cmd *cobra.Command, _ []string) {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "blocky %s (commit %s, built %s)\n", version, commit, date)
		},
	}
}

func init() {
	cobra.EnableCommandSorting = false
}
