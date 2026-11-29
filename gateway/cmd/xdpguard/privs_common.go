package main

import (
	"fmt"
	"os"
	"strings"
)

const (
	xdpTargetUID     = 1000
	xdpTargetGID     = 1000
	capSetPCap       = 8
	capNetAdmin      = 12
	capBPF           = 39
	dropPrivsEnv     = "XDPGUARD_DROP_PRIVS"
	dropPrivsDoneEnv = "XDPGUARD_DROP_PRIVS_DONE"
)

func shouldDropPrivileges() bool {
	v := strings.TrimSpace(os.Getenv(dropPrivsEnv))
	return strings.EqualFold(v, "1") || strings.EqualFold(v, "true")
}

func isDropPrivilegesDone() bool {
	v := strings.TrimSpace(os.Getenv(dropPrivsDoneEnv))
	return strings.EqualFold(v, "1") || strings.EqualFold(v, "true")
}

func splitCapMask(mask uint64) (lo, hi uint32) {
	return uint32(mask), uint32(mask >> 32)
}

func buildExecEnv(environ []string) []string {
	out := make([]string, 0, len(environ)+1)
	replaced := false
	prefix := dropPrivsDoneEnv + "="
	for _, entry := range environ {
		if strings.HasPrefix(entry, prefix) {
			if !replaced {
				out = append(out, prefix+"1")
				replaced = true
			}
			continue
		}
		out = append(out, entry)
	}
	if !replaced {
		out = append(out, prefix+"1")
	}
	return out
}

type healthcheckPrivOps interface {
	Geteuid() int
	ReadCapPrm() (uint64, error)
	SetNoNewPrivs() error
	ClearGroups() error
	DropAllBoundingCaps() error
	Setresgid(gid int) error
	Setresuid(uid int) error
	ClearCapabilities() error
}

type daemonPrivOps interface {
	Geteuid() int
	Executable() (string, error)
	ReadCapPrm() (uint64, error)
	SetNoNewPrivs() error
	ClearGroups() error
	SetKeepCaps() error
	DropOtherBoundingCaps(keepMask uint64) error
	Setresgid(gid int) error
	Setresuid(uid int) error
	SetCapabilities(keepMask uint64) error
	RaiseAmbientCap(capID int) error
	ExecSelf(exePath string, keepMask uint64) error
}

func dropHealthcheckPrivilegesWith(ops healthcheckPrivOps) error {
	if !shouldDropPrivileges() || ops.Geteuid() != 0 {
		return nil
	}
	if err := ops.SetNoNewPrivs(); err != nil {
		return fmt.Errorf("healthcheck drop-privs PR_SET_NO_NEW_PRIVS: %w", err)
	}
	if err := ops.ClearGroups(); err != nil {
		return fmt.Errorf("healthcheck drop-privs Setgroups: %w", err)
	}
	perm, err := ops.ReadCapPrm()
	if err != nil {
		return fmt.Errorf("healthcheck drop-privs read CapPrm: %w", err)
	}
	if perm&(uint64(1)<<uint(capSetPCap)) != 0 {
		if err := ops.DropAllBoundingCaps(); err != nil {
			return fmt.Errorf("healthcheck drop-privs drop bounding caps: %w", err)
		}
	}
	if err := ops.Setresgid(xdpTargetGID); err != nil {
		return fmt.Errorf("healthcheck drop-privs Setresgid(%d): %w", xdpTargetGID, err)
	}
	if err := ops.Setresuid(xdpTargetUID); err != nil {
		return fmt.Errorf("healthcheck drop-privs Setresuid(%d): %w", xdpTargetUID, err)
	}
	if err := ops.ClearCapabilities(); err != nil {
		return fmt.Errorf("healthcheck drop-privs clear caps: %w", err)
	}
	return nil
}

func maybeDropPrivilegesWith(ops daemonPrivOps, isDone bool) error {
	if !shouldDropPrivileges() || isDone || ops.Geteuid() != 0 {
		return nil
	}
	exePath, err := ops.Executable()
	if err != nil {
		return fmt.Errorf("drop-privs resolve executable: %w", err)
	}
	permitted, err := ops.ReadCapPrm()
	if err != nil {
		return fmt.Errorf("drop-privs read CapPrm: %w", err)
	}

	var wantCaps []int
	var keepMask uint64
	for _, c := range []int{capNetAdmin, capBPF} {
		if permitted&(uint64(1)<<uint(c)) != 0 {
			wantCaps = append(wantCaps, c)
			keepMask |= uint64(1) << uint(c)
		}
	}

	if err := ops.SetNoNewPrivs(); err != nil {
		return fmt.Errorf("drop-privs PR_SET_NO_NEW_PRIVS: %w", err)
	}
	if err := ops.ClearGroups(); err != nil {
		return fmt.Errorf("drop-privs Setgroups: %w", err)
	}
	if err := ops.SetKeepCaps(); err != nil {
		return fmt.Errorf("drop-privs PR_SET_KEEPCAPS: %w", err)
	}
	if permitted&(uint64(1)<<uint(capSetPCap)) != 0 {
		if err := ops.DropOtherBoundingCaps(keepMask); err != nil {
			return fmt.Errorf("drop-privs drop bounding caps: %w", err)
		}
	}
	if err := ops.Setresgid(xdpTargetGID); err != nil {
		return fmt.Errorf("drop-privs Setresgid(%d): %w", xdpTargetGID, err)
	}
	if err := ops.Setresuid(xdpTargetUID); err != nil {
		return fmt.Errorf("drop-privs Setresuid(%d): %w", xdpTargetUID, err)
	}
	if err := ops.SetCapabilities(keepMask); err != nil {
		return fmt.Errorf("drop-privs capset: %w", err)
	}
	for _, c := range wantCaps {
		if err := ops.RaiseAmbientCap(c); err != nil {
			return fmt.Errorf("drop-privs PR_CAP_AMBIENT_RAISE(%d): %w", c, err)
		}
	}
	if err := ops.ExecSelf(exePath, keepMask); err != nil {
		return fmt.Errorf("drop-privs exec %s: %w", exePath, err)
	}
	return nil
}
