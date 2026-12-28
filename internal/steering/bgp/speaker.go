package bgp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	StateIdle        = "idle"
	StateConnect     = "connect"
	StateActive      = "active"
	StateOpenSent    = "opensent"
	StateOpenConfirm = "openconfirm"
	StateEstablished = "established"
	StateDisabled    = "disabled"
	StateError       = "error"

	maxPrefixesPerUpdate   = 128
	maxV6PrefixesPerUpdate = 64
)

// ErrMD5Unavailable is returned when md5_password is configured and kernel
// RFC 2385 TCP_MD5SIG cannot be enforced, preventing plaintext BGP fallback.
var ErrMD5Unavailable = errors.New("BGP TCP_MD5SIG required but unavailable")

type sockoptOutcome struct {
	TTLEnforced          bool
	AppliedTTL           int
	MD5Enforced          bool
	MD5UnsupportedReason string
}

// MD5UnsupportedReason returns a truthful explanation when an MD5 password is
// configured on an OS platform whose kernel lacks RFC 2385 TCP_MD5SIG support.
func MD5UnsupportedReason(md5Password string) string {
	if md5Password == "" {
		return ""
	}
	if len(md5Password) > TCPMD5SigMaxKeyLen {
		return ErrMD5KeyTooLong.Error()
	}
	supported, reason := PlatformTCPMD5Support()
	if supported {
		return ""
	}
	return reason
}

// PeerConfig holds validated parameters for one RFC 4271 / RFC 4760 BGP speaker peer.
type PeerConfig struct {
	ID               string
	Name             string
	DomainID         string
	Enabled          bool
	PeerIP           netip.Addr
	PeerPort         int
	PeerASN          uint32
	LocalASN         uint32
	RouterID         netip.Addr
	HoldTimeSeconds  int
	KeepaliveSeconds int
	EBGPMultihopTTL  int
	Communities      []uint32
	LocalPref        uint32
	MD5Password      string
}

// HostRoute represents one single-host (/32 IPv4 or /128 IPv6) sinkhole route and its next-hop.
type HostRoute struct {
	Prefix  netip.Prefix
	NextHop netip.Addr
}

// StatusSnapshot reports live session state, socket security telemetry, and RIB-Out for a peer.
type StatusSnapshot struct {
	PeerID               string     `json:"peer_id"`
	Name                 string     `json:"name"`
	DomainID             string     `json:"network_domain_id"`
	PeerIP               string     `json:"peer_ip"`
	PeerASN              uint32     `json:"peer_asn"`
	EBGPMultihopTTL      int        `json:"ebgp_multihop_ttl,omitempty"`
	MD5Enforced          bool       `json:"md5_enforced"`
	MD5UnsupportedReason string     `json:"md5_unsupported_reason,omitempty"`
	Warnings             []string   `json:"warnings,omitempty"`
	SessionState         string     `json:"session_state"`
	AnnouncedCount       int        `json:"announced_count"`
	AnnouncedPrefixes    []string   `json:"announced_prefixes"`
	UptimeSeconds        int64      `json:"uptime_seconds"`
	LastKeepaliveAt      *time.Time `json:"last_keepalive_at,omitempty"`
	LastError            string     `json:"last_error"`
	ObservedAt           time.Time  `json:"observed_at"`
}

// Session manages the RFC 4271 / RFC 4760 FSM and RIB-Out synchronization for a single BGP peer.
type Session struct {
	mu                   sync.Mutex
	cfg                  PeerConfig
	state                string
	conn                 net.Conn
	fourBytePeer         bool
	ipv6UnicastPeer      bool
	appliedTTL           int
	md5Enforced          bool
	md5UnsupportedReason string
	establishedAt        time.Time
	lastKeepaliveAt      *time.Time
	lastError            string
	desired              map[netip.Prefix]netip.Addr
	ribOut               map[netip.Prefix]netip.Addr
	onStatus             func(StatusSnapshot)
	dialTimeout          time.Duration
	reconnectMin         time.Duration
	reconnectMax         time.Duration

	cancel context.CancelFunc
	done   chan struct{}
}

func NewSession(cfg PeerConfig, onStatus func(StatusSnapshot)) *Session {
	if cfg.PeerPort <= 0 {
		cfg.PeerPort = 179
	}
	if cfg.HoldTimeSeconds <= 0 {
		cfg.HoldTimeSeconds = 90
	}
	if cfg.KeepaliveSeconds <= 0 {
		cfg.KeepaliveSeconds = max(1, cfg.HoldTimeSeconds/3)
	}
	initialState := StateIdle
	if !cfg.Enabled {
		initialState = StateDisabled
	}
	return &Session{
		cfg:                  cfg,
		state:                initialState,
		md5UnsupportedReason: MD5UnsupportedReason(cfg.MD5Password),
		desired:              map[netip.Prefix]netip.Addr{},
		ribOut:               map[netip.Prefix]netip.Addr{},
		onStatus:             onStatus,
		dialTimeout:          4 * time.Second,
		reconnectMin:         250 * time.Millisecond,
		reconnectMax:         15 * time.Second,
	}
}

func (s *Session) Start(parent context.Context) {
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	done := make(chan struct{})
	s.done = done
	enabled := s.cfg.Enabled
	s.mu.Unlock()

	if !enabled {
		s.emitStatus()
		close(done)
		return
	}
	go s.runLoop(ctx, done)
}

func (s *Session) Status() StatusSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked()
}

// ActiveSocketHopLimit inspects the kernel IP_TTL / IPV6_UNICAST_HOPS option on
// the active Established TCP socket (primarily for verification & diagnostics).
func (s *Session) ActiveSocketHopLimit() (int, error) {
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	if conn == nil {
		return 0, errors.New("BGP session is not connected")
	}
	return readSocketHopLimit(conn)
}

func (s *Session) snapshotLocked() StatusSnapshot {
	now := time.Now().UTC()
	prefixes := make([]string, 0, len(s.ribOut))
	for pfx := range s.ribOut {
		prefixes = append(prefixes, pfx.String())
	}
	slices.Sort(prefixes)
	var uptime int64
	if s.state == StateEstablished && !s.establishedAt.IsZero() {
		uptime = max(0, int64(now.Sub(s.establishedAt).Seconds()))
	}
	var warnings []string
	if s.md5UnsupportedReason != "" {
		warnings = append(warnings, s.md5UnsupportedReason)
	}
	if s.state == StateEstablished && !s.ipv6UnicastPeer {
		for pfx := range s.desired {
			if pfx.Addr().Is6() {
				warnings = append(warnings, "peer did not negotiate MP-BGP IPv6 Unicast (AFI=2 SAFI=1); IPv6 /128 routes withheld")
				break
			}
		}
	}
	return StatusSnapshot{
		PeerID:               s.cfg.ID,
		Name:                 s.cfg.Name,
		DomainID:             s.cfg.DomainID,
		PeerIP:               s.cfg.PeerIP.String(),
		PeerASN:              s.cfg.PeerASN,
		EBGPMultihopTTL:      s.cfg.EBGPMultihopTTL,
		MD5Enforced:          s.md5Enforced,
		MD5UnsupportedReason: s.md5UnsupportedReason,
		Warnings:             warnings,
		SessionState:         s.state,
		AnnouncedCount:       len(prefixes),
		AnnouncedPrefixes:    prefixes,
		UptimeSeconds:        uptime,
		LastKeepaliveAt:      s.lastKeepaliveAt,
		LastError:            s.lastError,
		ObservedAt:           now,
	}
}

func (s *Session) emitStatus() {
	if s.onStatus == nil {
		return
	}
	s.mu.Lock()
	snap := s.snapshotLocked()
	s.mu.Unlock()
	s.onStatus(snap)
}

// SetDesiredRoutes updates the target /32 and /128 host routes and immediately
// synchronizes differential UPDATE announcements/withdrawals if Established.
func (s *Session) SetDesiredRoutes(routes []HostRoute) (announced int, withdrawn int, prefixes []string, err error) {
	return s.syncRoutes(routes, false)
}

// Resync forces reconciliation (and re-advertisement of any missing or forced
// /32 or /128 prefixes) on an Established session.
func (s *Session) Resync(routes []HostRoute) (announced int, withdrawn int, prefixes []string, err error) {
	return s.syncRoutes(routes, true)
}

func (s *Session) syncRoutes(routes []HostRoute, forceReannounce bool) (int, int, []string, error) {
	validated := make(map[netip.Prefix]netip.Addr, len(routes))
	for _, rt := range routes {
		if err := ValidateHostRoutePrefix(rt.Prefix); err != nil {
			return 0, 0, nil, err
		}
		if err := validateNextHopForFamily(rt.NextHop, rt.Prefix.Addr().Is4()); err != nil {
			return 0, 0, nil, err
		}
		validated[rt.Prefix] = rt.NextHop
	}

	s.mu.Lock()
	s.desired = validated
	if s.state != StateEstablished || s.conn == nil {
		snap := s.snapshotLocked()
		s.mu.Unlock()
		return 0, 0, snap.AnnouncedPrefixes, nil
	}
	ann, wdr, syncErr := s.reconcileLocked(forceReannounce)
	snap := s.snapshotLocked()
	onStatus := s.onStatus
	s.mu.Unlock()

	if (ann > 0 || wdr > 0 || syncErr != nil) && onStatus != nil {
		onStatus(snap)
	}
	return ann, wdr, snap.AnnouncedPrefixes, syncErr
}

// WithdrawAll immediately withdraws every prefix in RIB-Out, clears desired
// routes, and optionally disables the peer.
func (s *Session) WithdrawAll(disable bool) (int, StatusSnapshot, error) {
	s.mu.Lock()
	s.desired = map[netip.Prefix]netip.Addr{}
	toWithdraw := make([]netip.Prefix, 0, len(s.ribOut))
	for pfx := range s.ribOut {
		toWithdraw = append(toWithdraw, pfx)
	}
	slices.SortFunc(toWithdraw, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })

	var writeErr error
	if s.state == StateEstablished && s.conn != nil && len(toWithdraw) > 0 {
		writeErr = s.sendWithdrawalsLocked(toWithdraw)
	}
	clear(s.ribOut)

	if disable {
		s.cfg.Enabled = false
		if s.conn != nil {
			_ = s.writeFrameLocked(mustNotification(ErrCease, SubAdminShutdown))
			_ = s.conn.Close()
			s.conn = nil
		}
		s.state = StateDisabled
		s.lastError = ""
		if s.cancel != nil {
			s.cancel()
		}
	}
	snap := s.snapshotLocked()
	onStatus := s.onStatus
	s.mu.Unlock()

	if onStatus != nil {
		onStatus(snap)
	}
	return len(toWithdraw), snap, writeErr
}

// Stop withdraws all active routes, sends RFC 4271 NOTIFICATION (Cease), and
// terminates the background session goroutine cleanly.
func (s *Session) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	done := s.done
	if s.conn != nil {
		if s.state == StateEstablished && len(s.ribOut) > 0 {
			toWithdraw := make([]netip.Prefix, 0, len(s.ribOut))
			for pfx := range s.ribOut {
				toWithdraw = append(toWithdraw, pfx)
			}
			_ = s.sendWithdrawalsLocked(toWithdraw)
			clear(s.ribOut)
		}
		_ = s.writeFrameLocked(mustNotification(ErrCease, SubPeerDeconfig))
		_ = s.conn.Close()
		s.conn = nil
	}
	if cancel != nil {
		cancel()
	}
	s.mu.Unlock()

	if done != nil {
		<-done
	}
}

func mustNotification(code, sub uint8) []byte {
	frame, _ := EncodeNotification(code, sub, nil)
	return frame
}

func (s *Session) writeFrameLocked(frame []byte) error {
	if s.conn == nil {
		return errors.New("BGP connection closed")
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := s.conn.Write(frame)
	return err
}

func (s *Session) sendWithdrawalsLocked(prefixes []netip.Prefix) error {
	var v4, v6 []netip.Prefix
	for _, pfx := range prefixes {
		if pfx.Addr().Is4() {
			v4 = append(v4, pfx)
		} else if pfx.Addr().Is6() && s.ipv6UnicastPeer {
			v6 = append(v6, pfx)
		}
	}
	for start := 0; start < len(v4); start += maxPrefixesPerUpdate {
		end := min(len(v4), start+maxPrefixesPerUpdate)
		frame, err := EncodeUpdate(UpdateSpec{Withdrawn: v4[start:end]})
		if err != nil {
			return err
		}
		if err := s.writeFrameLocked(frame); err != nil {
			return err
		}
	}
	for start := 0; start < len(v6); start += maxV6PrefixesPerUpdate {
		end := min(len(v6), start+maxV6PrefixesPerUpdate)
		frame, err := EncodeUpdate(UpdateSpec{Withdrawn: v6[start:end]})
		if err != nil {
			return err
		}
		if err := s.writeFrameLocked(frame); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) reconcileLocked(forceReannounce bool) (int, int, error) {
	var toWithdraw []netip.Prefix
	for pfx := range s.ribOut {
		if _, wanted := s.desired[pfx]; !wanted {
			toWithdraw = append(toWithdraw, pfx)
		}
	}
	slices.SortFunc(toWithdraw, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })

	byNextHop := map[netip.Addr][]netip.Prefix{}
	announcedCount := 0
	for pfx, nh := range s.desired {
		if pfx.Addr().Is6() && !s.ipv6UnicastPeer {
			continue
		}
		curNH, exists := s.ribOut[pfx]
		if !forceReannounce && exists && curNH == nh {
			continue
		}
		byNextHop[nh] = append(byNextHop[nh], pfx)
		announcedCount++
	}

	if len(toWithdraw) > 0 {
		if err := s.sendWithdrawalsLocked(toWithdraw); err != nil {
			s.lastError = err.Error()
			return 0, 0, err
		}
		for _, pfx := range toWithdraw {
			delete(s.ribOut, pfx)
		}
	}

	nextHops := make([]netip.Addr, 0, len(byNextHop))
	for nh := range byNextHop {
		nextHops = append(nextHops, nh)
	}
	slices.SortFunc(nextHops, func(a, b netip.Addr) int { return a.Compare(b) })

	isIBGP := s.cfg.LocalASN == s.cfg.PeerASN
	for _, nh := range nextHops {
		list := byNextHop[nh]
		slices.SortFunc(list, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
		chunkLimit := maxPrefixesPerUpdate
		if nh.Is6() {
			chunkLimit = maxV6PrefixesPerUpdate
		}
		for start := 0; start < len(list); start += chunkLimit {
			end := min(len(list), start+chunkLimit)
			chunk := list[start:end]
			frame, err := EncodeUpdate(UpdateSpec{
				Announced:   chunk,
				NextHop:     nh,
				LocalASN:    s.cfg.LocalASN,
				IsIBGP:      isIBGP,
				FourOctetAS: s.fourBytePeer,
				LocalPref:   s.cfg.LocalPref,
				Communities: s.cfg.Communities,
			})
			if err != nil {
				s.lastError = err.Error()
				return 0, len(toWithdraw), err
			}
			if err := s.writeFrameLocked(frame); err != nil {
				s.lastError = err.Error()
				return 0, len(toWithdraw), err
			}
			for _, pfx := range chunk {
				s.ribOut[pfx] = nh
			}
		}
	}
	return announcedCount, len(toWithdraw), nil
}

func (s *Session) setState(state, errMsg string) {
	s.mu.Lock()
	changed := s.state != state || s.lastError != errMsg
	s.state = state
	if errMsg != "" {
		s.lastError = errMsg
	} else if state == StateEstablished || state == StateDisabled {
		s.lastError = ""
	}
	if state != StateEstablished {
		s.conn = nil
		clear(s.ribOut)
	}
	snap := s.snapshotLocked()
	onStatus := s.onStatus
	s.mu.Unlock()

	if changed && onStatus != nil {
		onStatus(snap)
	}
}

func (s *Session) runLoop(ctx context.Context, done chan struct{}) {
	defer close(done)
	backoff := s.reconnectMin
	for {
		if ctx.Err() != nil {
			return
		}
		established, err := s.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if established {
			backoff = s.reconnectMin
		}
		errText := ""
		if err != nil {
			errText = err.Error()
		}
		s.setState(StateError, errText)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff = min(s.reconnectMax, backoff*2)
	}
}

func (s *Session) runOnce(ctx context.Context) (bool, error) {
	s.mu.Lock()
	cfg := s.cfg
	dialTimeout := s.dialTimeout
	s.mu.Unlock()

	s.setState(StateConnect, "")
	network := "tcp4"
	if cfg.PeerIP.Unmap().Is6() {
		network = "tcp6"
	}
	target := net.JoinHostPort(cfg.PeerIP.String(), strconv.Itoa(cfg.PeerPort))
	var sockOut sockoptOutcome
	dialer := net.Dialer{
		Timeout: dialTimeout,
		Control: func(netw, _ string, rawConn syscall.RawConn) error {
			return applyDialerSockopts(netw, cfg, rawConn, &sockOut)
		},
	}
	conn, err := dialer.DialContext(ctx, network, target)
	s.mu.Lock()
	s.appliedTTL = sockOut.AppliedTTL
	if cfg.MD5Password != "" {
		s.md5Enforced = sockOut.MD5Enforced
		if sockOut.MD5Enforced {
			s.md5UnsupportedReason = ""
		} else if sockOut.MD5UnsupportedReason != "" {
			s.md5UnsupportedReason = sockOut.MD5UnsupportedReason
		}
	} else {
		s.md5Enforced = false
		s.md5UnsupportedReason = ""
	}
	s.mu.Unlock()
	if err != nil {
		return false, fmt.Errorf("dial BGP peer %s: %w", target, err)
	}
	defer func() { _ = conn.Close() }()

	// Send OPEN
	openFrame, err := EncodeOpen(cfg.LocalASN, uint16(cfg.HoldTimeSeconds), cfg.RouterID)
	if err != nil {
		return false, err
	}
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	if _, err := conn.Write(openFrame); err != nil {
		return false, fmt.Errorf("send BGP OPEN: %w", err)
	}
	s.setState(StateOpenSent, "")

	// Expect peer OPEN
	msgType, payload, err := ReadMessage(conn)
	if err != nil {
		return false, fmt.Errorf("read peer OPEN: %w", err)
	}
	if msgType == MsgNotification {
		notif, _ := DecodeNotification(payload)
		return false, fmt.Errorf("peer rejected OPEN (code=%d subcode=%d)", notif.ErrorCode, notif.ErrorSubcode)
	}
	if msgType != MsgOpen {
		return false, fmt.Errorf("expected BGP OPEN, got message type %d", msgType)
	}
	peerOpen, err := DecodeOpen(payload)
	if err != nil {
		return false, err
	}
	if peerOpen.ASN != cfg.PeerASN {
		_, _ = conn.Write(mustNotification(ErrOpen, SubBadPeerAS))
		return false, fmt.Errorf("peer ASN mismatch: got %d, expected %d", peerOpen.ASN, cfg.PeerASN)
	}

	negotiatedHold := int(peerOpen.HoldTime)
	if negotiatedHold == 0 || (cfg.HoldTimeSeconds > 0 && cfg.HoldTimeSeconds < negotiatedHold) {
		if peerOpen.HoldTime != 0 {
			negotiatedHold = cfg.HoldTimeSeconds
		}
	}

	// Send initial KEEPALIVE -> OpenConfirm
	if _, err := conn.Write(EncodeKeepalive()); err != nil {
		return false, fmt.Errorf("send initial KEEPALIVE: %w", err)
	}
	s.setState(StateOpenConfirm, "")

	// Wait for peer KEEPALIVE -> Established
	msgType, payload, err = ReadMessage(conn)
	if err != nil {
		return false, fmt.Errorf("read OpenConfirm KEEPALIVE: %w", err)
	}
	if msgType == MsgNotification {
		notif, _ := DecodeNotification(payload)
		return false, fmt.Errorf("peer sent NOTIFICATION (code=%d subcode=%d)", notif.ErrorCode, notif.ErrorSubcode)
	}
	if msgType != MsgKeepalive {
		return false, fmt.Errorf("expected KEEPALIVE in OpenConfirm, got type %d", msgType)
	}
	_ = conn.SetDeadline(time.Time{})

	now := time.Now().UTC()
	s.mu.Lock()
	s.conn = conn
	s.fourBytePeer = peerOpen.HasFourOctetASN
	s.ipv6UnicastPeer = peerOpen.HasIPv6Unicast
	s.state = StateEstablished
	s.establishedAt = now
	s.lastKeepaliveAt = &now
	s.lastError = ""
	clear(s.ribOut)
	_, _, initErr := s.reconcileLocked(true)
	snap := s.snapshotLocked()
	onStatus := s.onStatus
	s.mu.Unlock()

	if onStatus != nil {
		onStatus(snap)
	}
	if initErr != nil {
		return true, initErr
	}

	readErrCh := make(chan error, 1)
	go func() {
		for {
			mType, mPayload, rErr := ReadMessage(conn)
			if rErr != nil {
				readErrCh <- rErr
				return
			}
			switch mType {
			case MsgKeepalive, MsgUpdate:
				ts := time.Now().UTC()
				s.mu.Lock()
				s.lastKeepaliveAt = &ts
				s.mu.Unlock()
			case MsgNotification:
				notif, _ := DecodeNotification(mPayload)
				readErrCh <- fmt.Errorf("peer NOTIFICATION code=%d subcode=%d", notif.ErrorCode, notif.ErrorSubcode)
				return
			}
		}
	}()

	kaInterval := time.Duration(max(1, cfg.KeepaliveSeconds)) * time.Second
	if negotiatedHold > 0 && time.Duration(negotiatedHold)*time.Second/3 < kaInterval {
		kaInterval = max(time.Second, time.Duration(negotiatedHold)*time.Second/3)
	}
	kaTicker := time.NewTicker(kaInterval)
	defer kaTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return true, nil
		case rErr := <-readErrCh:
			return true, rErr
		case <-kaTicker.C:
			s.mu.Lock()
			if s.conn != conn {
				s.mu.Unlock()
				return true, nil
			}
			wErr := s.writeFrameLocked(EncodeKeepalive())
			if negotiatedHold > 0 && s.lastKeepaliveAt != nil && time.Since(*s.lastKeepaliveAt) > time.Duration(negotiatedHold)*time.Second {
				_ = s.writeFrameLocked(mustNotification(ErrHoldTimerExp, 0))
				s.mu.Unlock()
				return true, errors.New("BGP hold timer expired")
			}
			s.mu.Unlock()
			if wErr != nil {
				return true, fmt.Errorf("send KEEPALIVE: %w", wErr)
			}
		}
	}
}
