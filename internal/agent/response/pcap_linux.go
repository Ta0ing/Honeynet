//go:build linux

package response

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

const ethProtoAll = 0x0003

func pcapCaptureSupported() bool {
	_, raw := probeLinuxResponseCaps()
	return raw
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// captureAttackerPCAP opens a pure-Go AF_PACKET raw socket with an attached
// Classic BPF filter matching ONLY bidirectional traffic for attackerIP
// (excluding excludeControlPort) and writes a bounded libpcap stream (<= 16 MiB).
// Zero external tcpdump binary is invoked.
func captureAttackerPCAP(ctx context.Context, attackerIP netip.Addr, excludeControlPort uint16, maxBytes int64, dst io.Writer) error {
	rawProg, err := BuildAttackerPCAPFilter(attackerIP, excludeControlPort)
	if err != nil {
		return err
	}
	filters := make([]unix.SockFilter, len(rawProg))
	for i, inst := range rawProg {
		filters[i] = unix.SockFilter{
			Code: inst.Code,
			Jt:   inst.Jt,
			Jf:   inst.Jf,
			K:    inst.K,
		}
	}

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(ethProtoAll)))
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	fprog := unix.SockFprog{
		Len:    uint16(len(filters)),
		Filter: &filters[0],
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return err
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})

	pw, err := NewPCAPWriter(dst, maxBytes, PCAPSnapLen)
	if err != nil {
		return err
	}

	buf := make([]byte, PCAPSnapLen)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				continue
			}
			if ctx.Err() != nil || errors.Is(err, unix.EBADF) {
				return ctx.Err()
			}
			return err
		}
		if n <= 0 {
			continue
		}
		if err := pw.WritePacket(time.Now(), buf[:n]); err != nil {
			return err
		}
	}
}
