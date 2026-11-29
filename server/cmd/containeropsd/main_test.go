package main

import (
	"bytes"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "comain")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startUnixHTTPServer(t *testing.T, sockPath string, handler http.Handler) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen %s: %v", sockPath, err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

func TestRunHealthcheckFlag(t *testing.T) {
	dir := shortTempDir(t)
	opsSock := filepath.Join(dir, "containerops.sock")
	dockerSock := filepath.Join(dir, "docker.sock")

	startUnixHTTPServer(t, opsSock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	startUnixHTTPServer(t, dockerSock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_ping" {
			_, _ = w.Write([]byte("OK"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))

	getenv := func(k string) string {
		switch k {
		case "CONTAINEROPS_SOCKET":
			return opsSock
		case "DOCKER_HOST":
			return "unix://" + dockerSock
		default:
			return ""
		}
	}

	var stderr bytes.Buffer
	if err := run([]string{"--healthcheck"}, getenv, &stderr); err != nil {
		t.Fatalf("expected healthy --healthcheck to succeed, got: %v (stderr=%s)", err, stderr.String())
	}
}

func TestRunHealthcheckFailuresAndInvalidFlags(t *testing.T) {
	dir := shortTempDir(t)
	getenvMissing := func(k string) string {
		switch k {
		case "CONTAINEROPS_SOCKET":
			return filepath.Join(dir, "missing.sock")
		case "DOCKER_HOST":
			return "unix://" + filepath.Join(dir, "docker.sock")
		default:
			return ""
		}
	}

	var stderr bytes.Buffer
	if err := run([]string{"--healthcheck"}, getenvMissing, &stderr); err == nil {
		t.Fatal("expected --healthcheck with missing socket to fail")
	}

	stderr.Reset()
	if err := run([]string{"--unknown-flag"}, getenvMissing, &stderr); err == nil {
		t.Fatal("expected unknown flag to fail")
	}

	stderr.Reset()
	if err := run([]string{"--healthcheck", "extra-arg"}, getenvMissing, &stderr); err == nil || !strings.Contains(err.Error(), "位置参数") {
		t.Fatalf("expected unexpected positional arg error, got: %v", err)
	}
}
