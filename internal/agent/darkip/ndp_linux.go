//go:build linux

package darkip

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"golang.org/x/sys/unix"
)

func startLinuxL2IPv6Claim(
	parent context.Context,
	target protocol.DarkIPTarget,
	prefix netip.Prefix,
	onYield func(peerMAC, trigger string, latency time.Duration),
) (*l2Watcher, error) {
	if !prefix.Addr().Is6() || prefix.Bits() != 128 {
		return nil, errors.New("IPv6 L2 guarded claim requires a single /128 host address")
	}
	if target.Interface == "" {
		return nil, errors.New("IPv6 L2 guarded claim requires an explicit interface")
	}
	iface, err := net.InterfaceByName(target.Interface)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %s: %w", target.Interface, err)
	}
	if iface.Flags&net.FlagUp == 0 || len(iface.HardwareAddr) < 6 {
		return nil, fmt.Errorf("interface %s is down or has no Ethernet MAC", target.Interface)
	}

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(etherTypeIPv6)))
	if err != nil {
		return nil, fmt.Errorf("open IPv6 NDP socket on %s: %w", target.Interface, err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200_000})
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(etherTypeIPv6), Ifindex: iface.Index}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind IPv6 NDP socket to %s: %w", target.Interface, err)
	}

	claimedIP := prefix.Addr().As16()
	solNodeMAC := multicastMACForIPv6(solicitedNodeMulticastAddr(claimedIP))
	var mreqAddr [8]byte
	copy(mreqAddr[:6], solNodeMAC[:6])
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &unix.PacketMreq{
		Ifindex: int32(iface.Index),
		Type:    unix.PACKET_MR_MULTICAST,
		Alen:    6,
		Address: mreqAddr,
	}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("join solicited-node multicast on %s: %w", target.Interface, err)
	}

	// Step 1: Mandatory RFC 4862 pre-bind DAD probe (3x Neighbor Solicitation).
	if err := runNDPPreBindProbe(parent, fd, iface.Index, iface.HardwareAddr, claimedIP, solNodeMAC); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	// Step 2: Start passive NDP conflict watcher BEFORE binding IPv6 /128.
	ctx, cancel := context.WithCancel(parent)
	watcher := &l2Watcher{
		ifIndex: iface.Index,
		prefix:  prefix,
		cancel:  cancel,
		fd:      fd,
		done:    make(chan struct{}),
	}
	ready := make(chan struct{})
	go func() {
		defer close(watcher.done)
		close(ready)
		buf := make([]byte, 2048)
		oob := make([]byte, 256)
		for {
			if ctx.Err() != nil {
				return
			}
			n, pkttype, auxVLAN, err := recvPacketWithAuxVLAN(fd, buf, oob)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
					continue
				}
				log.Printf("darkip: IPv6 NDP conflict watcher fatal recv error on %s for %s: %v; yielding claimed IP", target.Interface, prefix, err)
				started := time.Now()
				removeSecondaryAddrWithRetry(iface.Index, prefix, target.Interface)
				latency := time.Since(started)
				if onYield != nil {
					onYield("", "ndp_watcher_error: "+err.Error(), latency)
				}
				return
			}
			if pkttype == unix.PACKET_OUTGOING {
				continue
			}
			peerMAC, trigger, _, conflict := parseNDPConflictWithAuxVLAN(buf[:n], iface.HardwareAddr, claimedIP, auxVLAN)
			if !conflict {
				continue
			}
			// Step 3: Instant local yield without waiting for Server roundtrip.
			started := time.Now()
			removeSecondaryAddrWithRetry(iface.Index, prefix, target.Interface)
			latency := time.Since(started)
			if onYield != nil {
				onYield(peerMAC.String(), trigger, latency)
			}
			return
		}
	}()
	<-ready

	// Step 4: Bind IPv6 /128 with IFA_F_NODAD | IFA_F_NOPREFIXROUTE.
	if err := nlAddSecondaryAddr(iface.Index, prefix); err != nil {
		watcher.stop()
		return nil, fmt.Errorf("add guarded IPv6 /128 on %s: %w", target.Interface, err)
	}
	return watcher, nil
}

func runNDPPreBindProbe(ctx context.Context, fd, ifIndex int, srcMAC net.HardwareAddr, targetIP [16]byte, dstMAC net.HardwareAddr) error {
	probe := buildNDPDADProbe(srcMAC, targetIP)
	var dstAddr [8]byte
	copy(dstAddr[:6], dstMAC[:6])
	sll := &unix.SockaddrLinklayer{
		Protocol: htons(etherTypeIPv6),
		Ifindex:  ifIndex,
		Halen:    6,
		Addr:     dstAddr,
	}
	buf := make([]byte, 2048)
	oob := make([]byte, 256)
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := unix.Sendto(fd, probe, 0, sll); err != nil {
			return fmt.Errorf("send RFC 4862 NDP DAD probe: %w", err)
		}
		deadline := time.Now().Add(350 * time.Millisecond)
		for time.Now().Before(deadline) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			n, pkttype, auxVLAN, err := recvPacketWithAuxVLAN(fd, buf, oob)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
					continue
				}
				return err
			}
			if pkttype == unix.PACKET_OUTGOING {
				continue
			}
			if peerMAC, trigger, _, conflict := parseNDPConflictWithAuxVLAN(buf[:n], srcMAC, targetIP, auxVLAN); conflict {
				return fmt.Errorf("%w (%s from %s)", ErrConflictDetected, trigger, peerMAC.String())
			}
		}
	}
	return nil
}
