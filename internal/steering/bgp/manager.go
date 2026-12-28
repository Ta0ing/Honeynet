package bgp

import (
	"context"
	"errors"
	"sync"
)

var ErrPeerNotFound = errors.New("BGP peer session not found")

// Manager coordinates multiple concurrent RFC 4271 BGP-4 peer sessions across
// network domains and shuts them down cleanly with route withdrawal on exit.
type Manager struct {
	mu           sync.RWMutex
	ctx          context.Context
	cancel       context.CancelFunc
	watchStarted bool
	sessions     map[string]*Session
	routes       map[string][]HostRoute
	onStatus     func(StatusSnapshot)
}

func NewManager(onStatus func(StatusSnapshot)) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		ctx:      ctx,
		cancel:   cancel,
		sessions: map[string]*Session{},
		routes:   map[string][]HostRoute{},
		onStatus: onStatus,
	}
}

// Start binds the manager's lifecycle to parent so all active BGP sessions
// withdraw routes and close cleanly when the Server context terminates.
// It is idempotent across repeated leadership acquisitions.
func (m *Manager) Start(parent context.Context) {
	if parent == nil {
		return
	}
	m.mu.Lock()
	if m.watchStarted || m.ctx.Err() != nil {
		m.mu.Unlock()
		return
	}
	m.watchStarted = true
	m.mu.Unlock()
	go func() {
		select {
		case <-parent.Done():
			m.Close()
		case <-m.ctx.Done():
		}
	}()
}

// UpsertPeer starts or replaces a peer session and seeds its desired /32 routes.
func (m *Manager) UpsertPeer(cfg PeerConfig, initialRoutes []HostRoute) StatusSnapshot {
	m.mu.Lock()
	old := m.sessions[cfg.ID]
	delete(m.sessions, cfg.ID)
	m.mu.Unlock()
	if old != nil {
		old.Stop()
	}

	sess := NewSession(cfg, m.onStatus)
	if len(initialRoutes) > 0 {
		_, _, _, _ = sess.SetDesiredRoutes(initialRoutes)
	}

	m.mu.Lock()
	if m.ctx.Err() != nil {
		m.mu.Unlock()
		return sess.Status()
	}
	m.sessions[cfg.ID] = sess
	m.routes[cfg.ID] = append([]HostRoute(nil), initialRoutes...)
	ctx := m.ctx
	m.mu.Unlock()

	sess.Start(ctx)
	return sess.Status()
}

// RemovePeer withdraws all active /32 routes, sends NOTIFICATION Cease, and removes the peer.
func (m *Manager) RemovePeer(peerID string) {
	m.mu.Lock()
	old := m.sessions[peerID]
	delete(m.sessions, peerID)
	delete(m.routes, peerID)
	m.mu.Unlock()
	if old != nil {
		old.Stop()
	}
}

// Status returns the live snapshot for one peer.
func (m *Manager) Status(peerID string) (StatusSnapshot, bool) {
	m.mu.RLock()
	sess := m.sessions[peerID]
	m.mu.RUnlock()
	if sess == nil {
		return StatusSnapshot{}, false
	}
	return sess.Status(), true
}

// ActiveSocketHopLimit reads the kernel IP_TTL / IPV6_UNICAST_HOPS socket option
// from an established peer session.
func (m *Manager) ActiveSocketHopLimit(peerID string) (int, error) {
	m.mu.RLock()
	sess := m.sessions[peerID]
	m.mu.RUnlock()
	if sess == nil {
		return 0, ErrPeerNotFound
	}
	return sess.ActiveSocketHopLimit()
}

// AllStatuses returns snapshots for all registered peers.
func (m *Manager) AllStatuses() map[string]StatusSnapshot {
	m.mu.RLock()
	list := make([]*Session, 0, len(m.sessions))
	for _, sess := range m.sessions {
		list = append(list, sess)
	}
	m.mu.RUnlock()

	out := make(map[string]StatusSnapshot, len(list))
	for _, sess := range list {
		st := sess.Status()
		out[st.PeerID] = st
	}
	return out
}

// SyncPeer updates or force-resyncs desired /32 routes on a single peer.
func (m *Manager) SyncPeer(peerID string, routes []HostRoute, force bool) (int, int, StatusSnapshot, error) {
	m.mu.RLock()
	sess := m.sessions[peerID]
	m.mu.RUnlock()
	if sess == nil {
		return 0, 0, StatusSnapshot{}, ErrPeerNotFound
	}
	var (
		ann int
		wdr int
		err error
	)
	if force {
		ann, wdr, _, err = sess.Resync(routes)
	} else {
		ann, wdr, _, err = sess.SetDesiredRoutes(routes)
	}
	m.mu.Lock()
	if m.sessions[peerID] == sess {
		m.routes[peerID] = append([]HostRoute(nil), routes...)
	}
	m.mu.Unlock()
	return ann, wdr, sess.Status(), err
}

// WithdrawAll triggers immediate emergency withdrawal of all /32 prefixes on peerID.
func (m *Manager) WithdrawAll(peerID string, disable bool) (int, StatusSnapshot, error) {
	m.mu.RLock()
	sess := m.sessions[peerID]
	m.mu.RUnlock()
	if sess == nil {
		return 0, StatusSnapshot{}, ErrPeerNotFound
	}
	count, snap, err := sess.WithdrawAll(disable)
	m.mu.Lock()
	if m.sessions[peerID] == sess {
		m.routes[peerID] = nil
	}
	m.mu.Unlock()
	return count, snap, err
}

// Close gracefully withdraws routes and closes every active BGP session.
func (m *Manager) Close() {
	m.mu.Lock()
	list := make([]*Session, 0, len(m.sessions))
	for _, sess := range m.sessions {
		list = append(list, sess)
	}
	clear(m.sessions)
	clear(m.routes)
	cancel := m.cancel
	m.mu.Unlock()

	for _, sess := range list {
		sess.Stop()
	}
	if cancel != nil {
		cancel()
	}
}
