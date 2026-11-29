package containeropsd

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func listenDummyUnixSocket(t *testing.T, sockPath string) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
		ReadHeaderTimeout: 2 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

func TestCheckHealthSuccess(t *testing.T) {
	_, dc := newFakeEngine(t)
	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "containerops.sock")
	listenDummyUnixSocket(t, sockPath)

	cfg := Config{
		SocketPath: sockPath,
		DockerHost: "unix://" + dc.socketPath,
	}
	if err := CheckHealth(context.Background(), cfg); err != nil {
		t.Fatalf("CheckHealth should succeed: %v", err)
	}
}

func TestCheckHealthSocketValidation(t *testing.T) {
	_, dc := newFakeEngine(t)
	dockerHost := "unix://" + dc.socketPath

	t.Run("missing_socket", func(t *testing.T) {
		dir := shortTempDir(t)
		err := CheckHealth(context.Background(), Config{
			SocketPath: filepath.Join(dir, "missing.sock"),
			DockerHost: dockerHost,
		})
		if err == nil || !strings.Contains(err.Error(), "socket") {
			t.Fatalf("expected missing socket error, got: %v", err)
		}
	})

	t.Run("symlink_socket", func(t *testing.T) {
		dir := shortTempDir(t)
		realSock := filepath.Join(dir, "real.sock")
		listenDummyUnixSocket(t, realSock)
		symSock := filepath.Join(dir, "sym.sock")
		if err := os.Symlink(realSock, symSock); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		err := CheckHealth(context.Background(), Config{
			SocketPath: symSock,
			DockerHost: dockerHost,
		})
		if err == nil || !strings.Contains(err.Error(), "符号链接") {
			t.Fatalf("expected symlink socket error, got: %v", err)
		}
	})

	t.Run("non_socket_file", func(t *testing.T) {
		dir := shortTempDir(t)
		regFile := filepath.Join(dir, "not-a-socket")
		if err := os.WriteFile(regFile, []byte("plain"), 0o600); err != nil {
			t.Fatalf("write file: %v", err)
		}
		err := CheckHealth(context.Background(), Config{
			SocketPath: regFile,
			DockerHost: dockerHost,
		})
		if err == nil || !strings.Contains(err.Error(), "Unix Socket") {
			t.Fatalf("expected non-socket error, got: %v", err)
		}
	})

	t.Run("stale_non_listening_socket", func(t *testing.T) {
		dir := shortTempDir(t)
		staleSock := filepath.Join(dir, "stale.sock")
		ln, err := net.Listen("unix", staleSock)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		if ul, ok := ln.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
		_ = ln.Close()
		err = CheckHealth(context.Background(), Config{
			SocketPath: staleSock,
			DockerHost: dockerHost,
		})
		if err == nil || !strings.Contains(err.Error(), "无法连接") {
			t.Fatalf("expected stale socket dial error, got: %v", err)
		}
	})
}

func TestCheckHealthDockerUnreachableAndPermissionDenied(t *testing.T) {
	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "containerops.sock")
	listenDummyUnixSocket(t, sockPath)

	t.Run("docker_socket_missing", func(t *testing.T) {
		err := CheckHealth(context.Background(), Config{
			SocketPath: sockPath,
			DockerHost: "unix://" + filepath.Join(dir, "missing-docker.sock"),
		})
		if err == nil || !strings.Contains(err.Error(), "Docker Engine 不可达") || !strings.Contains(err.Error(), "socket_not_found") {
			t.Fatalf("expected docker socket_not_found error, got: %v", err)
		}
	})

	t.Run("docker_socket_permission_denied", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses filesystem permission checks")
		}
		permDir := filepath.Join(dir, "locked")
		if err := os.Mkdir(permDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		lockedSock := filepath.Join(permDir, "docker.sock")
		listenDummyUnixSocket(t, lockedSock)
		if err := os.Chmod(lockedSock, 0o000); err != nil {
			t.Fatalf("chmod sock: %v", err)
		}
		if err := os.Chmod(permDir, 0o000); err != nil {
			t.Fatalf("chmod dir: %v", err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(permDir, 0o700)
			_ = os.Chmod(lockedSock, 0o600)
		})

		err := CheckHealth(context.Background(), Config{
			SocketPath: sockPath,
			DockerHost: "unix://" + lockedSock,
		})
		if err == nil || !strings.Contains(err.Error(), "CONTAINEROPS_DOCKER_GID") || !strings.Contains(err.Error(), "SELinux") {
			t.Fatalf("expected permission denied diagnostic with CONTAINEROPS_DOCKER_GID/SELinux hint, got: %v", err)
		}
	})
}

func TestClassifyUnreachableCause(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{name: "perm_os", err: os.ErrPermission, want: "permission_denied"},
		{name: "perm_eacces", err: syscall.EACCES, want: "permission_denied"},
		{name: "perm_msg", err: errors.New("connect: permission denied"), want: "permission_denied"},
		{name: "not_exist", err: os.ErrNotExist, want: "socket_not_found"},
		{name: "conn_refused", err: syscall.ECONNREFUSED, want: "connection_refused"},
		{name: "timeout", err: context.DeadlineExceeded, want: "timeout"},
		{name: "fallback", err: errors.New("unexpected eof"), want: "unreachable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyUnreachableCause(tc.err); got != tc.want {
				t.Fatalf("classifyUnreachableCause(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}
