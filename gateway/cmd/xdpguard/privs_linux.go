//go:build linux

package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	prSetKeepCaps    = 8
	prCapBSetDrop    = 24
	prSetNoNewPrivs  = 38
	prCapAmbient     = 47
	prAmbientRaise   = 2
	capabilityVers3  = 0x20080522
	capabilityLast   = "/proc/sys/kernel/cap_last_cap"
	processStatusRef = "/proc/self/status"
)

type capHeader struct {
	version uint32
	pid     int32
}

type capData struct {
	effective   uint32
	permitted   uint32
	inheritable uint32
}

type linuxHealthcheckPrivOps struct{}

func (linuxHealthcheckPrivOps) Geteuid() int                { return syscall.Geteuid() }
func (linuxHealthcheckPrivOps) ReadCapPrm() (uint64, error) { return readCapPrm() }
func (linuxHealthcheckPrivOps) SetNoNewPrivs() error        { return prctl(prSetNoNewPrivs, 1, 0, 0, 0) }
func (linuxHealthcheckPrivOps) ClearGroups() error          { return syscall.Setgroups(nil) }
func (linuxHealthcheckPrivOps) DropAllBoundingCaps() error  { return dropOtherBoundingCaps(0) }
func (linuxHealthcheckPrivOps) Setresgid(gid int) error     { return syscall.Setresgid(gid, gid, gid) }
func (linuxHealthcheckPrivOps) Setresuid(uid int) error     { return syscall.Setresuid(uid, uid, uid) }
func (linuxHealthcheckPrivOps) ClearCapabilities() error    { return setCapabilitiesMask(0) }

type linuxDaemonPrivOps struct{}

func (linuxDaemonPrivOps) Geteuid() int                  { return syscall.Geteuid() }
func (linuxDaemonPrivOps) Executable() (string, error)   { return os.Executable() }
func (linuxDaemonPrivOps) ReadCapPrm() (uint64, error)   { return readCapPrm() }
func (linuxDaemonPrivOps) SetNoNewPrivs() error          { return prctl(prSetNoNewPrivs, 1, 0, 0, 0) }
func (linuxDaemonPrivOps) ClearGroups() error            { return syscall.Setgroups(nil) }
func (linuxDaemonPrivOps) SetKeepCaps() error            { return prctl(prSetKeepCaps, 1, 0, 0, 0) }
func (linuxDaemonPrivOps) DropOtherBoundingCaps(m uint64) error {
	return dropOtherBoundingCaps(m)
}
func (linuxDaemonPrivOps) Setresgid(gid int) error       { return syscall.Setresgid(gid, gid, gid) }
func (linuxDaemonPrivOps) Setresuid(uid int) error       { return syscall.Setresuid(uid, uid, uid) }
func (linuxDaemonPrivOps) SetCapabilities(m uint64) error { return setCapabilitiesMask(m) }
func (linuxDaemonPrivOps) RaiseAmbientCap(capID int) error {
	return prctl(prCapAmbient, prAmbientRaise, uintptr(capID), 0, 0)
}
func (linuxDaemonPrivOps) ExecSelf(exePath string, keepMask uint64) error {
	log.Printf("[xdpguard] privilege transition verified uid=%d gid=%d cap_mask=%016X; re-execing %s",
		xdpTargetUID, xdpTargetGID, keepMask, exePath)
	return syscall.Exec(exePath, os.Args, buildExecEnv(os.Environ()))
}

func maybeDropHealthcheckPrivileges() error {
	if !shouldDropPrivileges() || syscall.Geteuid() != 0 {
		return nil
	}
	runtime.LockOSThread()
	return dropHealthcheckPrivilegesWith(linuxHealthcheckPrivOps{})
}

func maybeDropPrivileges() error {
	if !shouldDropPrivileges() || isDropPrivilegesDone() || syscall.Geteuid() != 0 {
		return nil
	}
	runtime.LockOSThread()
	return maybeDropPrivilegesWith(linuxDaemonPrivOps{}, isDropPrivilegesDone())
}

func setCapabilitiesMask(keepMask uint64) error {
	hdr := capHeader{version: capabilityVers3}
	lo, hi := splitCapMask(keepMask)
	var data [2]capData
	data[0].effective, data[0].permitted, data[0].inheritable = lo, lo, lo
	data[1].effective, data[1].permitted, data[1].inheritable = hi, hi, hi
	if _, _, errno := syscall.Syscall(syscall.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
		return errno
	}
	return nil
}

func readCapPrm() (uint64, error) {
	f, err := os.Open(processStatusRef)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "CapPrm:") {
			raw := strings.TrimSpace(strings.TrimPrefix(line, "CapPrm:"))
			return strconv.ParseUint(raw, 16, 64)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("CapPrm not found in %s", processStatusRef)
}

func dropOtherBoundingCaps(keepMask uint64) error {
	raw, err := os.ReadFile(capabilityLast)
	if err != nil {
		return err
	}
	last, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return err
	}
	for c := 0; c <= last; c++ {
		if c < 64 && keepMask&(uint64(1)<<uint(c)) != 0 {
			continue
		}
		if err := prctl(prCapBSetDrop, uintptr(c), 0, 0, 0); err != nil {
			return fmt.Errorf("cap %d: %w", c, err)
		}
	}
	return nil
}

func prctl(option, arg2, arg3, arg4, arg5 uintptr) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, option, arg2, arg3, arg4, arg5, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
