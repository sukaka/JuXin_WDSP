package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jiuzhang-waf/gateway/xdpguard"
)

func shortTempSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "xdpcmd-*")
	if err != nil {
		t.Fatalf("create short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestRunRejectsInvalidFlagsAndForbiddenInterfaces(t *testing.T) {
	tmpDir := shortTempSocketDir(t)
	sock := filepath.Join(tmpDir, "xdp.sock")
	var logBuf bytes.Buffer

	if err := run(context.Background(), []string{"--socket", sock, "--attach-mode", "bogus"}, &logBuf); err == nil {
		t.Fatal("expected error for invalid attach-mode")
	}
	if err := run(context.Background(), []string{"--socket", sock, "--interfaces", "lo"}, &logBuf); err == nil {
		t.Fatal("expected error for forbidden loopback interface")
	}
	if err := run(context.Background(), []string{"--socket", sock, "--interfaces", "eth0", "--exclude-interfaces", "eth0"}, &logBuf); err == nil {
		t.Fatal("expected error when default interface is excluded")
	}
	if err := run(context.Background(), []string{"--socket", "relative.sock"}, &logBuf); err == nil {
		t.Fatal("expected error for relative socket path")
	}
}

func TestRunServesUnixSocketAndCleansUpOnCancel(t *testing.T) {
	tmpDir := shortTempSocketDir(t)
	sock := filepath.Join(tmpDir, "xdp.sock")
	var logBuf bytes.Buffer

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"--socket", sock,
			"--attach-mode", "auto",
			"--exclude-interfaces", "eno1",
		}, &logBuf)
	}()

	// Wait for Unix socket to come up.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if fi, err := os.Lstat(sock); err == nil && fi.Mode()&os.ModeSocket != 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "unix", sock)
			},
		},
	}

	resp, err := client.Get("http://unix/healthz")
	if err != nil {
		cancel()
		t.Fatalf("GET /healthz failed: %v (logs: %s)", err, logBuf.String())
	}
	var hz xdpguard.HealthzResponse
	if err := json.NewDecoder(resp.Body).Decode(&hz); err != nil {
		resp.Body.Close()
		cancel()
		t.Fatalf("decode healthz failed: %v", err)
	}
	resp.Body.Close()
	if hz.Status != xdpguard.StatusOK || hz.Mode != xdpguard.ModeFallbackUserspace || hz.KernelAttached {
		cancel()
		t.Fatalf("unexpected healthz response: %+v", hz)
	}

	if err := runHealthcheck([]string{"--healthcheck", "--socket", sock}, &logBuf); err != nil {
		cancel()
		t.Fatalf("runHealthcheck against live server failed: %v", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned unexpected error on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for xdpguard graceful shutdown")
	}

	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("expected socket to be cleaned up on exit, err=%v", err)
	}
}

func TestHasHealthcheckFlag(t *testing.T) {
	if !hasHealthcheckFlag([]string{"--healthcheck"}) {
		t.Fatal("expected true for --healthcheck")
	}
	if !hasHealthcheckFlag([]string{"--socket", "/tmp/x.sock", "--healthcheck"}) {
		t.Fatal("expected true when --healthcheck is present")
	}
	if !hasHealthcheckFlag([]string{"--healthcheck=true"}) {
		t.Fatal("expected true for --healthcheck=true")
	}
	if hasHealthcheckFlag([]string{"--", "--healthcheck"}) {
		t.Fatal("expected false after -- terminator")
	}
	if hasHealthcheckFlag([]string{"--socket", "/tmp/x.sock"}) || hasHealthcheckFlag(nil) {
		t.Fatal("expected false when --healthcheck is absent")
	}
}

func TestSplitCapMask(t *testing.T) {
	mask := (uint64(1) << uint(capNetAdmin)) | (uint64(1) << uint(capBPF))
	lo, hi := splitCapMask(mask)
	if lo != (1 << 12) {
		t.Fatalf("lo = %#x, want %#x (CAP_NET_ADMIN=12)", lo, 1<<12)
	}
	if hi != (1 << 7) {
		t.Fatalf("hi = %#x, want %#x (CAP_BPF=39 -> bit 7 of data[1])", hi, 1<<7)
	}
}

func TestBuildExecEnv(t *testing.T) {
	env := buildExecEnv([]string{"PATH=/usr/bin", "XDPGUARD_DROP_PRIVS_DONE=0", "FOO=bar"})
	want := []string{"PATH=/usr/bin", "XDPGUARD_DROP_PRIVS_DONE=1", "FOO=bar"}
	if !reflect.DeepEqual(env, want) {
		t.Fatalf("buildExecEnv = %v, want %v", env, want)
	}
	env2 := buildExecEnv([]string{"PATH=/usr/bin"})
	want2 := []string{"PATH=/usr/bin", "XDPGUARD_DROP_PRIVS_DONE=1"}
	if !reflect.DeepEqual(env2, want2) {
		t.Fatalf("buildExecEnv append = %v, want %v", env2, want2)
	}
}

type fakeHealthcheckPrivOps struct {
	euid             int
	capPrm           uint64
	readCapPrmErr    error
	setNoNewPrivsErr error
	clearGroupsErr   error
	dropBSetErr      error
	setresgidErr     error
	setresuidErr     error
	clearCapsErr     error
	calls            []string
}

func (f *fakeHealthcheckPrivOps) Geteuid() int { return f.euid }
func (f *fakeHealthcheckPrivOps) ReadCapPrm() (uint64, error) {
	f.calls = append(f.calls, "read_cap_prm")
	return f.capPrm, f.readCapPrmErr
}
func (f *fakeHealthcheckPrivOps) SetNoNewPrivs() error {
	f.calls = append(f.calls, "no_new_privs")
	return f.setNoNewPrivsErr
}
func (f *fakeHealthcheckPrivOps) ClearGroups() error {
	f.calls = append(f.calls, "clear_groups")
	return f.clearGroupsErr
}
func (f *fakeHealthcheckPrivOps) DropAllBoundingCaps() error {
	f.calls = append(f.calls, "drop_bset")
	return f.dropBSetErr
}
func (f *fakeHealthcheckPrivOps) Setresgid(gid int) error {
	if gid != xdpTargetGID {
		return errors.New("unexpected gid")
	}
	f.calls = append(f.calls, "setresgid:1000")
	return f.setresgidErr
}
func (f *fakeHealthcheckPrivOps) Setresuid(uid int) error {
	if uid != xdpTargetUID {
		return errors.New("unexpected uid")
	}
	f.calls = append(f.calls, "setresuid:1000")
	return f.setresuidErr
}
func (f *fakeHealthcheckPrivOps) ClearCapabilities() error {
	f.calls = append(f.calls, "clear_caps")
	return f.clearCapsErr
}

func TestDropHealthcheckPrivilegesWith(t *testing.T) {
	t.Run("root with CAP_SETPCAP drops bounding caps", func(t *testing.T) {
		t.Setenv(dropPrivsEnv, "1")
		ops := &fakeHealthcheckPrivOps{euid: 0, capPrm: uint64(1) << uint(capSetPCap)}
		if err := dropHealthcheckPrivilegesWith(ops); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{
			"no_new_privs",
			"clear_groups",
			"read_cap_prm",
			"drop_bset",
			"setresgid:1000",
			"setresuid:1000",
			"clear_caps",
		}
		if !reflect.DeepEqual(ops.calls, want) {
			t.Fatalf("calls = %v, want %v", ops.calls, want)
		}
	})

	t.Run("root without CAP_SETPCAP skips bounding drop", func(t *testing.T) {
		t.Setenv(dropPrivsEnv, "true")
		ops := &fakeHealthcheckPrivOps{euid: 0, capPrm: 0}
		if err := dropHealthcheckPrivilegesWith(ops); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{
			"no_new_privs",
			"clear_groups",
			"read_cap_prm",
			"setresgid:1000",
			"setresuid:1000",
			"clear_caps",
		}
		if !reflect.DeepEqual(ops.calls, want) {
			t.Fatalf("calls = %v, want %v", ops.calls, want)
		}
	})

	t.Run("skips when disabled or non-root", func(t *testing.T) {
		t.Setenv(dropPrivsEnv, "0")
		ops := &fakeHealthcheckPrivOps{euid: 0, capPrm: uint64(1) << uint(capSetPCap)}
		if err := dropHealthcheckPrivilegesWith(ops); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(ops.calls) != 0 {
			t.Fatalf("expected no calls when disabled, got %v", ops.calls)
		}

		t.Setenv(dropPrivsEnv, "1")
		ops2 := &fakeHealthcheckPrivOps{euid: 1000}
		if err := dropHealthcheckPrivilegesWith(ops2); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(ops2.calls) != 0 {
			t.Fatalf("expected no calls for non-root, got %v", ops2.calls)
		}
	})

	t.Run("fails closed on error", func(t *testing.T) {
		t.Setenv(dropPrivsEnv, "1")
		boom := errors.New("eperm")
		cases := []struct {
			name string
			ops  *fakeHealthcheckPrivOps
			want string
		}{
			{"no_new_privs", &fakeHealthcheckPrivOps{euid: 0, setNoNewPrivsErr: boom}, "PR_SET_NO_NEW_PRIVS"},
			{"clear_groups", &fakeHealthcheckPrivOps{euid: 0, clearGroupsErr: boom}, "Setgroups"},
			{"read_cap_prm", &fakeHealthcheckPrivOps{euid: 0, readCapPrmErr: boom}, "CapPrm"},
			{"drop_bset", &fakeHealthcheckPrivOps{euid: 0, capPrm: 1 << uint(capSetPCap), dropBSetErr: boom}, "bounding caps"},
			{"setresgid", &fakeHealthcheckPrivOps{euid: 0, setresgidErr: boom}, "Setresgid"},
			{"setresuid", &fakeHealthcheckPrivOps{euid: 0, setresuidErr: boom}, "Setresuid"},
			{"clear_caps", &fakeHealthcheckPrivOps{euid: 0, clearCapsErr: boom}, "clear caps"},
		}
		for _, tc := range cases {
			if err := dropHealthcheckPrivilegesWith(tc.ops); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: err = %v, want substring %q", tc.name, err, tc.want)
			}
		}
	})
}

type fakeDaemonPrivOps struct {
	euid             int
	exePath          string
	exeErr           error
	capPrm           uint64
	readCapPrmErr    error
	setNoNewPrivsErr error
	clearGroupsErr   error
	setKeepCapsErr   error
	dropBSetErr      error
	setresgidErr     error
	setresuidErr     error
	setCapsErr       error
	raiseAmbientErr  error
	execErr          error
	gotKeepMask      uint64
	gotBSetMask      uint64
	raisedCaps       []int
	calls            []string
}

func (f *fakeDaemonPrivOps) Geteuid() int { return f.euid }
func (f *fakeDaemonPrivOps) Executable() (string, error) {
	f.calls = append(f.calls, "executable")
	return f.exePath, f.exeErr
}
func (f *fakeDaemonPrivOps) ReadCapPrm() (uint64, error) {
	f.calls = append(f.calls, "read_cap_prm")
	return f.capPrm, f.readCapPrmErr
}
func (f *fakeDaemonPrivOps) SetNoNewPrivs() error {
	f.calls = append(f.calls, "no_new_privs")
	return f.setNoNewPrivsErr
}
func (f *fakeDaemonPrivOps) ClearGroups() error {
	f.calls = append(f.calls, "clear_groups")
	return f.clearGroupsErr
}
func (f *fakeDaemonPrivOps) SetKeepCaps() error {
	f.calls = append(f.calls, "keep_caps")
	return f.setKeepCapsErr
}
func (f *fakeDaemonPrivOps) DropOtherBoundingCaps(mask uint64) error {
	f.gotBSetMask = mask
	f.calls = append(f.calls, fmt.Sprintf("drop_bset:%016x", mask))
	return f.dropBSetErr
}
func (f *fakeDaemonPrivOps) Setresgid(gid int) error {
	if gid != xdpTargetGID {
		return errors.New("unexpected gid")
	}
	f.calls = append(f.calls, "setresgid:1000")
	return f.setresgidErr
}
func (f *fakeDaemonPrivOps) Setresuid(uid int) error {
	if uid != xdpTargetUID {
		return errors.New("unexpected uid")
	}
	f.calls = append(f.calls, "setresuid:1000")
	return f.setresuidErr
}
func (f *fakeDaemonPrivOps) SetCapabilities(mask uint64) error {
	f.gotKeepMask = mask
	f.calls = append(f.calls, fmt.Sprintf("set_caps:%016x", mask))
	return f.setCapsErr
}
func (f *fakeDaemonPrivOps) RaiseAmbientCap(capID int) error {
	f.raisedCaps = append(f.raisedCaps, capID)
	f.calls = append(f.calls, fmt.Sprintf("raise_ambient:%d", capID))
	return f.raiseAmbientErr
}
func (f *fakeDaemonPrivOps) ExecSelf(exePath string, keepMask uint64) error {
	f.calls = append(f.calls, fmt.Sprintf("exec:%s:%016x", exePath, keepMask))
	return f.execErr
}

func TestMaybeDropPrivilegesWith(t *testing.T) {
	fullMask := (uint64(1) << uint(capNetAdmin)) | (uint64(1) << uint(capBPF))

	t.Run("full caps with CAP_SETPCAP keeps BPF and NET_ADMIN", func(t *testing.T) {
		t.Setenv(dropPrivsEnv, "1")
		ops := &fakeDaemonPrivOps{
			euid:    0,
			exePath: "/usr/local/bin/xdpguard",
			capPrm:  fullMask | (uint64(1) << uint(capSetPCap)),
		}
		if err := maybeDropPrivilegesWith(ops, false); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ops.gotKeepMask != fullMask || ops.gotBSetMask != fullMask {
			t.Fatalf("got masks keep=%#x bset=%#x, want %#x", ops.gotKeepMask, ops.gotBSetMask, fullMask)
		}
		if !reflect.DeepEqual(ops.raisedCaps, []int{capNetAdmin, capBPF}) {
			t.Fatalf("raisedCaps = %v, want [12 39]", ops.raisedCaps)
		}
		want := []string{
			"executable",
			"read_cap_prm",
			"no_new_privs",
			"clear_groups",
			"keep_caps",
			fmt.Sprintf("drop_bset:%016x", fullMask),
			"setresgid:1000",
			"setresuid:1000",
			fmt.Sprintf("set_caps:%016x", fullMask),
			"raise_ambient:12",
			"raise_ambient:39",
			fmt.Sprintf("exec:/usr/local/bin/xdpguard:%016x", fullMask),
		}
		if !reflect.DeepEqual(ops.calls, want) {
			t.Fatalf("calls = %v, want %v", ops.calls, want)
		}
	})

	t.Run("cap_drop ALL without CAP_SETPCAP fails open and drops to 1000:1000", func(t *testing.T) {
		t.Setenv(dropPrivsEnv, "1")
		ops := &fakeDaemonPrivOps{
			euid:    0,
			exePath: "/usr/local/bin/xdpguard",
			capPrm:  0,
		}
		if err := maybeDropPrivilegesWith(ops, false); err != nil {
			t.Fatalf("expected fail-open privilege drop without caps, got: %v", err)
		}
		if ops.gotKeepMask != 0 || len(ops.raisedCaps) != 0 {
			t.Fatalf("expected zero caps raised, got mask=%#x raised=%v", ops.gotKeepMask, ops.raisedCaps)
		}
		want := []string{
			"executable",
			"read_cap_prm",
			"no_new_privs",
			"clear_groups",
			"keep_caps",
			"setresgid:1000",
			"setresuid:1000",
			"set_caps:0000000000000000",
			"exec:/usr/local/bin/xdpguard:0000000000000000",
		}
		if !reflect.DeepEqual(ops.calls, want) {
			t.Fatalf("calls = %v, want %v", ops.calls, want)
		}
	})

	t.Run("partial cap (CAP_BPF only) without CAP_SETPCAP", func(t *testing.T) {
		t.Setenv(dropPrivsEnv, "true")
		ops := &fakeDaemonPrivOps{
			euid:    0,
			exePath: "/usr/local/bin/xdpguard",
			capPrm:  uint64(1) << uint(capBPF),
		}
		if err := maybeDropPrivilegesWith(ops, false); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ops.gotKeepMask != (uint64(1)<<uint(capBPF)) || !reflect.DeepEqual(ops.raisedCaps, []int{capBPF}) {
			t.Fatalf("unexpected keepMask=%#x raisedCaps=%v", ops.gotKeepMask, ops.raisedCaps)
		}
	})

	t.Run("skips when disabled, done, or non-root", func(t *testing.T) {
		t.Setenv(dropPrivsEnv, "0")
		ops := &fakeDaemonPrivOps{euid: 0, exePath: "/usr/local/bin/xdpguard"}
		if err := maybeDropPrivilegesWith(ops, false); err != nil || len(ops.calls) != 0 {
			t.Fatalf("expected no-op when disabled, err=%v calls=%v", err, ops.calls)
		}

		t.Setenv(dropPrivsEnv, "1")
		if err := maybeDropPrivilegesWith(ops, true); err != nil || len(ops.calls) != 0 {
			t.Fatalf("expected no-op when isDone=true, err=%v calls=%v", err, ops.calls)
		}

		ops.euid = 1000
		if err := maybeDropPrivilegesWith(ops, false); err != nil || len(ops.calls) != 0 {
			t.Fatalf("expected no-op when non-root, err=%v calls=%v", err, ops.calls)
		}
	})
}

func TestRunHealthcheckAndProbeHealthz(t *testing.T) {
	tmpDir := shortTempSocketDir(t)

	t.Run("rejects positional args", func(t *testing.T) {
		var buf bytes.Buffer
		if err := runHealthcheck([]string{"--healthcheck", "extra"}, &buf); err == nil {
			t.Fatal("expected error for extra positional args")
		}
	})

	t.Run("rejects missing socket", func(t *testing.T) {
		err := probeHealthz(filepath.Join(tmpDir, "missing.sock"))
		if err == nil {
			t.Fatal("expected error for missing socket")
		}
	})

	t.Run("rejects regular file and symlink", func(t *testing.T) {
		regFile := filepath.Join(tmpDir, "regular.sock")
		if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := probeHealthz(regFile); err == nil || !strings.Contains(err.Error(), "not a Unix socket") {
			t.Fatalf("expected non-socket error, got: %v", err)
		}

		symFile := filepath.Join(tmpDir, "link.sock")
		if err := os.Symlink(regFile, symFile); err != nil {
			t.Fatal(err)
		}
		if err := probeHealthz(symFile); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink error, got: %v", err)
		}
	})

	t.Run("accepts ok and degraded, rejects unhealthy", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			status string
			code   int
			wantOK bool
		}{
			{"ok", xdpguard.StatusOK, http.StatusOK, true},
			{"degraded", xdpguard.StatusDegraded, http.StatusOK, true},
			{"unknown_status", "error", http.StatusOK, false},
			{"http_500", xdpguard.StatusOK, http.StatusInternalServerError, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sock := filepath.Join(tmpDir, tc.name+".sock")
				ln, err := net.Listen("unix", sock)
				if err != nil {
					t.Fatal(err)
				}
				srv := &http.Server{
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.code)
						_ = json.NewEncoder(w).Encode(xdpguard.HealthzResponse{
							Status: tc.status,
							Mode:   xdpguard.ModeFallbackUserspace,
						})
					}),
				}
				go func() { _ = srv.Serve(ln) }()
				t.Cleanup(func() {
					_ = srv.Close()
					_ = os.Remove(sock)
				})

				t.Setenv("XDPGUARD_SOCKET", sock)
				var buf bytes.Buffer
				err = runHealthcheck([]string{"--healthcheck"}, &buf)
				if tc.wantOK && err != nil {
					t.Fatalf("expected healthcheck OK, got: %v", err)
				}
				if !tc.wantOK && err == nil {
					t.Fatal("expected healthcheck failure")
				}
			})
		}
	})
}
