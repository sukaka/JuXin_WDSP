package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jiuzhang-waf/gateway/xdpguard"
)

func main() {
	// Tighten default file mode creation mask so the Unix socket never opens world-accessible.
	syscall.Umask(0o007)

	if hasHealthcheckFlag(os.Args[1:]) {
		if err := maybeDropHealthcheckPrivileges(); err != nil {
			fmt.Fprintf(os.Stderr, "xdpguard healthcheck privilege drop error: %v\n", err)
			os.Exit(1)
		}
		if err := runHealthcheck(os.Args[1:], os.Stderr); err != nil {
			fmt.Fprintf(os.Stderr, "xdpguard healthcheck failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if err := maybeDropPrivileges(); err != nil {
		fmt.Fprintf(os.Stderr, "xdpguard privilege drop error: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "xdpguard error: %v\n", err)
		os.Exit(1)
	}
}

func hasHealthcheckFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "--healthcheck" || arg == "-healthcheck" || arg == "--healthcheck=true" || arg == "--healthcheck=1" {
			return true
		}
	}
	return false
}

func runHealthcheck(args []string, logOut io.Writer) error {
	fs := flag.NewFlagSet("xdpguard", flag.ContinueOnError)
	fs.SetOutput(logOut)

	hc := fs.Bool("healthcheck", false, "Probe running xdpguard Unix socket /healthz endpoint and exit")
	socketPath := fs.String("socket", envOrDefault("XDPGUARD_SOCKET", xdpguard.DefaultSocketPath), "Unix Domain Socket path (zero TCP ports)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if !*hc {
		return errors.New("--healthcheck flag is required")
	}
	return probeHealthz(strings.TrimSpace(*socketPath))
}

func probeHealthz(socketPath string) error {
	if err := xdpguard.ValidateSocketPath(socketPath); err != nil {
		return err
	}
	fi, err := os.Lstat(socketPath)
	if err != nil {
		return fmt.Errorf("stat socket %q: %w", socketPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("socket path %q must not be a symlink", socketPath)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("socket path %q is not a Unix socket", socketPath)
	}

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/healthz", nil)
	if err != nil {
		return fmt.Errorf("build healthz request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GET /healthz on %q: %w", socketPath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected /healthz status %d", resp.StatusCode)
	}

	var hz xdpguard.HealthzResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&hz); err != nil {
		return fmt.Errorf("decode /healthz JSON: %w", err)
	}
	if hz.Status != xdpguard.StatusOK && hz.Status != xdpguard.StatusDegraded {
		return fmt.Errorf("unhealthy /healthz status %q (mode=%q error=%q)", hz.Status, hz.Mode, hz.Error)
	}
	return nil
}

func run(ctx context.Context, args []string, logOut io.Writer) error {
	fs := flag.NewFlagSet("xdpguard", flag.ContinueOnError)
	fs.SetOutput(logOut)

	_ = fs.Bool("healthcheck", false, "Probe running xdpguard Unix socket /healthz endpoint and exit")
	socketPath := fs.String("socket", envOrDefault("XDPGUARD_SOCKET", xdpguard.DefaultSocketPath), "Unix Domain Socket path (zero TCP ports)")
	interfacesRaw := fs.String("interfaces", os.Getenv("XDPGUARD_INTERFACES"), "Optional comma-separated default physical interfaces")
	excludeRaw := fs.String("exclude-interfaces", os.Getenv("XDPGUARD_EXCLUDE_INTERFACES"), "Comma-separated management interfaces strictly excluded from XDP")
	attachMode := fs.String("attach-mode", envOrDefault("XDPGUARD_ATTACH_MODE", xdpguard.AttachModeAuto), "Default XDP attach mode: auto|native|generic")
	bpfObj := fs.String("bpf-obj", os.Getenv("XDPGUARD_BPF_OBJ"), "Optional path to pre-compiled CO-RE eBPF ELF object (.o)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	logger := log.New(logOut, "xdpguard: ", log.LstdFlags)

	backend, err := xdpguard.NewBackend(xdpguard.BackendOptions{
		BPFObjPath:         strings.TrimSpace(*bpfObj),
		DefaultInterfaces:  parseCSV(*interfacesRaw),
		ExcludedInterfaces: parseCSV(*excludeRaw),
		DefaultAttachMode:  strings.TrimSpace(*attachMode),
	})
	if err != nil {
		return fmt.Errorf("initialize backend: %w", err)
	}
	defer func() {
		if cerr := backend.Close(); cerr != nil {
			logger.Printf("backend close warning: %v", cerr)
		}
	}()

	srv, err := xdpguard.NewServer(strings.TrimSpace(*socketPath), backend)
	if err != nil {
		return fmt.Errorf("initialize unix server: %w", err)
	}
	if err := srv.Listen(); err != nil {
		return fmt.Errorf("listen unix socket: %w", err)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve()
	}()

	logger.Printf("started unix_socket=%s default_attach_mode=%s excluded_interfaces=%v",
		srv.SocketPath(), strings.TrimSpace(*attachMode), parseCSV(*excludeRaw))

	select {
	case serveErr := <-errCh:
		_ = srv.Shutdown(context.Background())
		return serveErr
	case <-ctx.Done():
		logger.Printf("shutdown signal received; detaching XDP links and removing socket")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Printf("http server shutdown warning: %v", err)
		}
		if err := backend.Close(); err != nil {
			logger.Printf("xdp detach warning: %v", err)
		}
		<-errCh
		logger.Printf("stopped cleanly (fail-open detached)")
		return nil
	}
}

func parseCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
