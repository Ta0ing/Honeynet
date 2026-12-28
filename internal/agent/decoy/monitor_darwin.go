//go:build darwin

package decoy

import (
	"errors"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	darwinVnodeFlags = unix.NOTE_WRITE | unix.NOTE_EXTEND | unix.NOTE_ATTRIB | unix.NOTE_DELETE | unix.NOTE_RENAME | unix.NOTE_LINK
	darwinWakeIdent  = 1
	darwinPollEvery  = 150 * time.Millisecond
)

// MonitorCapability reports the truthful macOS decoy file-monitoring backend.
func MonitorCapability() string { return "decoy.monitor.kqueue" }

type darwinWatch struct {
	path       string
	fd         int
	callback   func(string)
	lastIno    uint64
	lastAtime  unix.Timespec
	lastMtime  unix.Timespec
	lastMode   uint16
	lastAction string
	lastEmit   time.Time
}

// darwinKqueueMonitor watches one or more files on macOS via kqueue EVFILT_VNODE
// plus a non-intrusive Lstat Atimespec poll fallback that never modifies atime
// or file contents.
type darwinKqueueMonitor struct {
	kq       int
	mu       sync.Mutex
	byPath   map[string]*darwinWatch
	byFD     map[int]*darwinWatch
	closed   bool
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func newDarwinMonitor() (*darwinKqueueMonitor, error) {
	kq, err := unix.Kqueue()
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(kq)

	// Register a user event so Close() wakes Kevent immediately.
	reg := []unix.Kevent_t{{
		Ident:  darwinWakeIdent,
		Filter: unix.EVFILT_USER,
		Flags:  unix.EV_ADD | unix.EV_CLEAR,
	}}
	if _, err := unix.Kevent(kq, reg, nil, nil); err != nil {
		_ = unix.Close(kq)
		return nil, err
	}

	m := &darwinKqueueMonitor{
		kq:     kq,
		byPath: make(map[string]*darwinWatch),
		byFD:   make(map[int]*darwinWatch),
		stopCh: make(chan struct{}),
	}
	m.wg.Add(1)
	go m.loop()
	return m, nil
}

func newFileMonitor(path string, callback func(string, *AccessActor)) (fileMonitor, error) {
	if callback == nil {
		return nil, errors.New("decoy callback is required")
	}
	m, err := newDarwinMonitor()
	if err != nil {
		return nil, err
	}
	if err := m.Add(path, func(action string) { callback(action, nil) }); err != nil {
		_ = m.Close()
		return nil, err
	}
	return &darwinSingleMonitor{monitor: m}, nil
}

type darwinSingleMonitor struct {
	monitor *darwinKqueueMonitor
}

func (s *darwinSingleMonitor) Stop() error {
	return s.monitor.Close()
}

// Add begins monitoring path for vnode events and atime changes.
func (m *darwinKqueueMonitor) Add(path string, callback func(string)) error {
	clean := filepath.Clean(path)
	if callback == nil {
		return errors.New("decoy callback is required")
	}

	var st unix.Stat_t
	if err := unix.Lstat(clean, &st); err != nil {
		return err
	}
	fd, err := unix.Open(clean, unix.O_EVTONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = unix.Close(fd)
		return errors.New("darwin file monitor is closed")
	}
	if existing, ok := m.byPath[clean]; ok {
		delete(m.byPath, clean)
		delete(m.byFD, existing.fd)
		_ = unix.Close(existing.fd)
	}

	change := []unix.Kevent_t{{
		Ident:  uint64(fd),
		Filter: unix.EVFILT_VNODE,
		Flags:  unix.EV_ADD | unix.EV_CLEAR,
		Fflags: darwinVnodeFlags,
	}}
	if _, err := unix.Kevent(m.kq, change, nil, nil); err != nil {
		m.mu.Unlock()
		_ = unix.Close(fd)
		return err
	}

	watch := &darwinWatch{
		path:      clean,
		fd:        fd,
		callback:  callback,
		lastIno:   st.Ino,
		lastAtime: st.Atim,
		lastMtime: st.Mtim,
		lastMode:  st.Mode,
	}
	m.byPath[clean] = watch
	m.byFD[fd] = watch
	m.mu.Unlock()
	return nil
}

// Remove stops monitoring path and closes its event-only descriptor.
func (m *darwinKqueueMonitor) Remove(path string) error {
	clean := filepath.Clean(path)
	m.mu.Lock()
	watch, ok := m.byPath[clean]
	if !ok {
		m.mu.Unlock()
		return nil
	}
	delete(m.byPath, clean)
	delete(m.byFD, watch.fd)
	fd := watch.fd
	m.mu.Unlock()

	// Closing the fd automatically removes its EVFILT_VNODE registration in kqueue.
	return unix.Close(fd)
}

// Close shuts down the kqueue loop and releases all watched descriptors.
func (m *darwinKqueueMonitor) Close() error {
	var closeErr error
	m.stopOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		fds := make([]int, 0, len(m.byFD))
		for fd := range m.byFD {
			fds = append(fds, fd)
		}
		m.byPath = make(map[string]*darwinWatch)
		m.byFD = make(map[int]*darwinWatch)
		m.mu.Unlock()

		close(m.stopCh)
		// Trigger EVFILT_USER to wake Kevent immediately.
		wake := []unix.Kevent_t{{
			Ident:  darwinWakeIdent,
			Filter: unix.EVFILT_USER,
			Fflags: unix.NOTE_TRIGGER,
		}}
		_, _ = unix.Kevent(m.kq, wake, nil, nil)
		m.wg.Wait()

		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		closeErr = unix.Close(m.kq)
	})
	return closeErr
}

type pendingCallback struct {
	fn     func(string)
	action string
}

func (m *darwinKqueueMonitor) loop() {
	defer m.wg.Done()
	events := make([]unix.Kevent_t, 32)
	timeout := unix.NsecToTimespec(int64(darwinPollEvery))

	for {
		select {
		case <-m.stopCh:
			return
		default:
		}

		n, err := unix.Kevent(m.kq, nil, events, &timeout)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}

		select {
		case <-m.stopCh:
			return
		default:
		}

		now := time.Now()
		var callbacks []pendingCallback

		m.mu.Lock()
		for i := 0; i < n; i++ {
			ev := events[i]
			if ev.Filter == unix.EVFILT_USER && ev.Ident == darwinWakeIdent {
				continue
			}
			if ev.Filter != unix.EVFILT_VNODE {
				continue
			}
			watch := m.byFD[int(ev.Ident)]
			if watch == nil {
				continue
			}
			action := darwinVnodeAction(ev.Fflags)
			if action == "" {
				continue
			}
			// Inspect current metadata via non-intrusive Lstat.
			// If NOTE_ATTRIB fired solely because atime advanced (mtime and mode
			// unchanged), classify as "read". For writes/extends, refresh cached
			// atime so a write is not followed by a duplicate "read".
			var st unix.Stat_t
			if unix.Lstat(watch.path, &st) == nil {
				if st.Mode&unix.S_IFMT == unix.S_IFREG && st.Ino != watch.lastIno {
					m.rebindWatchLocked(watch, st)
				} else {
					if action == "metadata_changed" && timespecAfter(st.Atim, watch.lastAtime) && st.Mtim == watch.lastMtime && st.Mode == watch.lastMode {
						action = "read"
					}
					watch.lastAtime = st.Atim
					watch.lastMtime = st.Mtim
					watch.lastMode = st.Mode
				}
			}
			if shouldEmit(watch, action, now) {
				watch.lastAction = action
				watch.lastEmit = now
				callbacks = append(callbacks, pendingCallback{fn: watch.callback, action: action})
			}
		}

		// Lightweight non-intrusive Atimespec + atomic-replace inode poll fallback:
		// uses Lstat only, never mutates atime or content, and self-heals kqueue watch
		// if an atomic rename/recreate swapped the file's inode at watch.path.
		for _, watch := range m.byPath {
			var st unix.Stat_t
			if unix.Lstat(watch.path, &st) != nil {
				continue
			}
			if st.Mode&unix.S_IFMT == unix.S_IFREG && st.Ino != watch.lastIno {
				if m.rebindWatchLocked(watch, st) && shouldEmit(watch, "modified", now) {
					watch.lastAction = "modified"
					watch.lastEmit = now
					callbacks = append(callbacks, pendingCallback{fn: watch.callback, action: "modified"})
				}
				continue
			}
			if timespecAfter(st.Atim, watch.lastAtime) {
				watch.lastAtime = st.Atim
				if shouldEmit(watch, "read", now) {
					watch.lastAction = "read"
					watch.lastEmit = now
					callbacks = append(callbacks, pendingCallback{fn: watch.callback, action: "read"})
				}
			}
		}
		m.mu.Unlock()

		for _, cb := range callbacks {
			cb.fn(cb.action)
		}
	}
}

func (m *darwinKqueueMonitor) rebindWatchLocked(watch *darwinWatch, st unix.Stat_t) bool {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false
	}
	newFD, err := unix.Open(watch.path, unix.O_EVTONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	change := []unix.Kevent_t{{
		Ident:  uint64(newFD),
		Filter: unix.EVFILT_VNODE,
		Flags:  unix.EV_ADD | unix.EV_CLEAR,
		Fflags: darwinVnodeFlags,
	}}
	if _, err := unix.Kevent(m.kq, change, nil, nil); err != nil {
		_ = unix.Close(newFD)
		return false
	}
	oldFD := watch.fd
	if oldFD >= 0 && oldFD != newFD {
		delete(m.byFD, oldFD)
		_ = unix.Close(oldFD)
	}
	watch.fd = newFD
	watch.lastIno = st.Ino
	watch.lastAtime = st.Atim
	watch.lastMtime = st.Mtim
	watch.lastMode = st.Mode
	m.byFD[newFD] = watch
	return true
}

func shouldEmit(w *darwinWatch, action string, now time.Time) bool {
	if w.lastAction == action && now.Sub(w.lastEmit) < 250*time.Millisecond {
		return false
	}
	return true
}

func timespecAfter(a, b unix.Timespec) bool {
	if a.Sec != b.Sec {
		return a.Sec > b.Sec
	}
	return a.Nsec > b.Nsec
}

func darwinVnodeAction(fflags uint32) string {
	switch {
	case fflags&unix.NOTE_DELETE != 0:
		return "deleted"
	case fflags&unix.NOTE_RENAME != 0:
		return "moved"
	case fflags&(unix.NOTE_WRITE|unix.NOTE_EXTEND) != 0:
		return "modified"
	case fflags&(unix.NOTE_ATTRIB|unix.NOTE_LINK) != 0:
		return "metadata_changed"
	default:
		return ""
	}
}
