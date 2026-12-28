//go:build linux

package darkip

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
	"golang.org/x/sys/unix"
)

type l2Watcher struct {
	ifIndex int
	prefix  netip.Prefix
	cancel  context.CancelFunc
	fd      int
	done    chan struct{}
	once    sync.Once
}

func (w *l2Watcher) stop() {
	w.once.Do(func() {
		w.cancel()
		_ = unix.Close(w.fd)
		<-w.done
	})
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func recvPacketWithAuxVLAN(fd int, buf, oob []byte) (n int, pkttype uint8, auxVLAN uint16, err error) {
	n, oobn, _, from, err := unix.Recvmsg(fd, buf, oob, 0)
	if err != nil {
		return 0, 0, 0, err
	}
	if sll, ok := from.(*unix.SockaddrLinklayer); ok {
		pkttype = sll.Pkttype
	}
	if oobn > 0 {
		if msgs, parseErr := unix.ParseSocketControlMessage(oob[:oobn]); parseErr == nil {
			for _, msg := range msgs {
				if msg.Header.Level == unix.SOL_PACKET && msg.Header.Type == unix.PACKET_AUXDATA {
					if vlanID, ok := parseTPacketAuxdataVLAN(msg.Data, binary.NativeEndian); ok {
						auxVLAN = vlanID
						break
					}
				}
			}
		}
	}
	return n, pkttype, auxVLAN, nil
}

func removeSecondaryAddrWithRetry(ifIndex int, prefix netip.Prefix, ifaceName string) {
	backoffs := []time.Duration{10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond}
	var lastErr error
	for attempt := 0; attempt < len(backoffs)+1; attempt++ {
		if err := nlDelSecondaryAddr(ifIndex, prefix); err == nil {
			return
		} else {
			lastErr = err
			log.Printf("darkip: failed to remove guarded address %s on %s (attempt %d/%d): %v", prefix, ifaceName, attempt+1, len(backoffs)+1, err)
		}
		if attempt < len(backoffs) {
			time.Sleep(backoffs[attempt])
		}
	}
	if lastErr != nil {
		log.Printf("darkip: exhausted retries removing guarded address %s on %s: %v", prefix, ifaceName, lastErr)
	}
}

func startLinuxL2Claim(
	parent context.Context,
	target protocol.DarkIPTarget,
	prefix netip.Prefix,
	onYield func(peerMAC, trigger string, latency time.Duration),
) (*l2Watcher, error) {
	if prefix.Addr().Is6() && prefix.Bits() == 128 {
		return startLinuxL2IPv6Claim(parent, target, prefix, onYield)
	}
	if !prefix.Addr().Is4() || prefix.Bits() != 32 {
		return nil, errors.New("L2 guarded claim supports single IPv4 /32 or IPv6 /128 hosts only")
	}
	if target.Interface == "" {
		return nil, errors.New("L2 guarded claim requires an explicit interface")
	}
	iface, err := net.InterfaceByName(target.Interface)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %s: %w", target.Interface, err)
	}
	if iface.Flags&net.FlagUp == 0 || len(iface.HardwareAddr) < 6 {
		return nil, fmt.Errorf("interface %s is down or has no Ethernet MAC", target.Interface)
	}

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(etherTypeARP)))
	if err != nil {
		return nil, fmt.Errorf("open ARP socket on %s: %w", target.Interface, err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200_000})
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(etherTypeARP), Ifindex: iface.Index}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind ARP socket to %s: %w", target.Interface, err)
	}

	claimedIP := prefix.Addr().As4()

	// Step 1: Mandatory RFC 5227 Pre-Bind Conflict Check (3x ARP probes).
	if err := runARPPreBindProbe(parent, fd, iface.Index, iface.HardwareAddr, claimedIP); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	// Step 2: Start passive conflict watcher BEFORE adding secondary IP so
	// no real-host ARP frame (including 802.1Q VLAN-tagged frames) can be
	// missed in the activation window.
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
				log.Printf("darkip: ARP conflict watcher fatal recv error on %s for %s: %v; yielding claimed IP", target.Interface, prefix, err)
				started := time.Now()
				removeSecondaryAddrWithRetry(iface.Index, prefix, target.Interface)
				latency := time.Since(started)
				if onYield != nil {
					onYield("", "arp_watcher_error: "+err.Error(), latency)
				}
				return
			}
			if pkttype == unix.PACKET_OUTGOING {
				continue
			}
			peerMAC, trigger, _, conflict := parseARPConflictWithAuxVLAN(buf[:n], iface.HardwareAddr, claimedIP, auxVLAN)
			if !conflict {
				continue
			}
			// Step 3: Instant local yield (<50ms) WITHOUT waiting for Server!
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

	// Step 4: Bind secondary IP with IFA_F_SECONDARY | IFA_F_NOPREFIXROUTE.
	if err := nlAddSecondaryAddr(iface.Index, prefix); err != nil {
		watcher.stop()
		return nil, fmt.Errorf("add guarded secondary IP on %s: %w", target.Interface, err)
	}
	return watcher, nil
}

func runARPPreBindProbe(ctx context.Context, fd int, ifIndex int, srcMAC net.HardwareAddr, targetIP [4]byte) error {
	probe := buildARPProbe(srcMAC, targetIP)
	sll := &unix.SockaddrLinklayer{
		Protocol: htons(etherTypeARP),
		Ifindex:  ifIndex,
		Halen:    6,
		Addr:     [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}
	buf := make([]byte, 2048)
	oob := make([]byte, 256)
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := unix.Sendto(fd, probe, 0, sll); err != nil {
			return fmt.Errorf("send RFC 5227 ARP probe: %w", err)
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
			if peerMAC, trigger, _, conflict := parseARPConflictWithAuxVLAN(buf[:n], srcMAC, targetIP, auxVLAN); conflict {
				return fmt.Errorf("%w (%s from %s)", ErrConflictDetected, trigger, peerMAC.String())
			}
		}
	}
	return nil
}
