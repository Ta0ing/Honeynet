//go:build linux

package decoy

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const linuxInotifyMask = uint32(
	unix.IN_OPEN |
		unix.IN_ACCESS |
		unix.IN_MODIFY |
		unix.IN_ATTRIB |
		unix.IN_CLOSE_WRITE |
		unix.IN_DELETE_SELF |
		unix.IN_MOVE_SELF |
		unix.IN_DONT_FOLLOW,
)

// MonitorCapability reports the truthful Linux decoy file-monitoring backend.
func MonitorCapability() string { return "decoy.monitor.inotify" }

type linuxFileMonitor struct {
	fd   int
	wd   int
	path string
	once sync.Once
	stop chan struct{}
	wg   sync.WaitGroup
}

func newFileMonitor(path string, callback func(string, *AccessActor)) (fileMonitor, error) {
	clean := filepath.Clean(path)
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	wd, err := unix.InotifyAddWatch(fd, clean, linuxInotifyMask)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	monitor := &linuxFileMonitor{fd: fd, wd: wd, path: clean, stop: make(chan struct{})}
	monitor.wg.Add(1)
	go monitor.run(callback)
	return monitor, nil
}

func (m *linuxFileMonitor) tryRearm() bool {
	info, err := os.Lstat(m.path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false
	}
	newWD, err := unix.InotifyAddWatch(m.fd, m.path, linuxInotifyMask)
	if err != nil {
		return false
	}
	if m.wd > 0 && m.wd != newWD {
		_, _ = unix.InotifyRmWatch(m.fd, uint32(m.wd))
	}
	m.wd = newWD
	return true
}

func (m *linuxFileMonitor) run(callback func(string, *AccessActor)) {
	defer m.wg.Done()
	buffer := make([]byte, 16<<10)
	selfPID := os.Getpid()
	var (
		lastAction string
		lastEvent  time.Time
		needsRearm bool
	)
	shouldEmit := func(action string, now time.Time) bool {
		if action == "" {
			return false
		}
		return !(action == lastAction && now.Sub(lastEvent) < 250*time.Millisecond)
	}
	emit := func(action string, now time.Time, actor *AccessActor) {
		lastAction = action
		lastEvent = now
		callback(action, actor)
	}

	for {
		select {
		case <-m.stop:
			return
		default:
		}
		if needsRearm && m.tryRearm() {
			needsRearm = false
			now := time.Now()
			if shouldEmit("modified", now) {
				emit("modified", now, identifyProcActor("/proc", m.path, selfPID))
			}
		}
		count, err := unix.Read(m.fd, buffer)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) {
				select {
				case <-m.stop:
					return
				case <-time.After(100 * time.Millisecond):
					continue
				}
			}
			return
		}
		for offset := 0; offset+unix.SizeofInotifyEvent <= count; {
			event := (*unix.InotifyEvent)(unsafe.Pointer(&buffer[offset]))
			mask := event.Mask
			action := inotifyAction(mask)
			now := time.Now()
			willEmit := shouldEmit(action, now)
			var actor *AccessActor
			if willEmit && (action == "opened" || action == "read" || action == "modified") {
				actor = identifyProcActor("/proc", m.path, selfPID)
			}
			if mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_IGNORED) != 0 {
				if mask&unix.IN_IGNORED != 0 {
					m.wd = 0
				}
				if m.tryRearm() {
					needsRearm = false
					if willEmit && (action == "deleted" || action == "moved") {
						// Atomic editor rename/replace (e.g. vim, sed -i) replaced the inode in place.
						if actor == nil {
							actor = identifyProcActor("/proc", m.path, selfPID)
						}
					}
				} else {
					needsRearm = true
				}
			}
			if willEmit {
				emit(action, now, actor)
			}
			offset += unix.SizeofInotifyEvent + int(event.Len)
		}
	}
}

func (m *linuxFileMonitor) Stop() error {
	var err error
	m.once.Do(func() {
		close(m.stop)
		m.wg.Wait()
		err = unix.Close(m.fd)
	})
	return err
}

func inotifyAction(mask uint32) string {
	switch {
	case mask&unix.IN_DELETE_SELF != 0:
		return "deleted"
	case mask&unix.IN_MOVE_SELF != 0:
		return "moved"
	case mask&unix.IN_MODIFY != 0 || mask&unix.IN_CLOSE_WRITE != 0:
		return "modified"
	case mask&unix.IN_ATTRIB != 0:
		return "metadata_changed"
	case mask&unix.IN_OPEN != 0:
		return "opened"
	case mask&unix.IN_ACCESS != 0:
		return "read"
	default:
		return ""
	}
}
