//go:build linux

package tunnel

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// DropEdgeLiteCaps permanently drops CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH,
// CAP_CHOWN, CAP_FOWNER, and CAP_SYS_PTRACE across every OS thread in the Go
// process using syscall.AllThreadsSyscall, preserving network forwarding caps
// (CAP_NET_BIND_SERVICE, CAP_NET_ADMIN, CAP_NET_RAW). When host file decoys
// are enabled, it leaves capabilities unchanged.
func DropEdgeLiteCaps(fileDecoysEnabled bool) error {
	if fileDecoysEnabled {
		return nil
	}
	hdr := unix.CapUserHeader{
		Version: unix.LINUX_CAPABILITY_VERSION_3,
		Pid:     0,
	}
	var current [2]unix.CapUserData
	if err := unix.Capget(&hdr, &current[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	portable := [2]CapData{
		{
			Effective:   current[0].Effective,
			Permitted:   current[0].Permitted,
			Inheritable: current[0].Inheritable,
		},
		{
			Effective:   current[1].Effective,
			Permitted:   current[1].Permitted,
			Inheritable: current[1].Inheritable,
		},
	}
	dropped := ApplyCapMaskDrop(portable, edgeLiteDroppedCapNums)
	next := [2]unix.CapUserData{
		{
			Effective:   dropped[0].Effective,
			Permitted:   dropped[0].Permitted,
			Inheritable: dropped[0].Inheritable,
		},
		{
			Effective:   dropped[1].Effective,
			Permitted:   dropped[1].Permitted,
			Inheritable: dropped[1].Inheritable,
		},
	}
	_, _, errno := syscall.AllThreadsSyscall(
		unix.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&next[0])),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("all-threads capset drop: %w", errno)
	}
	return nil
}
