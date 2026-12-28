//go:build windows

package decoy

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winNotifyFilter = windows.FILE_NOTIFY_CHANGE_FILE_NAME |
		windows.FILE_NOTIFY_CHANGE_LAST_WRITE |
		windows.FILE_NOTIFY_CHANGE_LAST_ACCESS |
		windows.FILE_NOTIFY_CHANGE_ATTRIBUTES |
		windows.FILE_NOTIFY_CHANGE_SIZE |
		windows.FILE_NOTIFY_CHANGE_SECURITY
	winDirBufferBytes = 16 << 10
)

// MonitorCapability reports the truthful Windows decoy file-monitoring backend.
func MonitorCapability() string { return "decoy.monitor.win32_fs" }

type winFileWatch struct {
	id         uint64
	nameLower  string
	callback   func(string)
	lastAction string
	lastEmit   time.Time
}

type winDirWatcher struct {
	dir       string
	dirHandle windows.Handle
	ioEvent   windows.Handle
	stopEvent windows.Handle

	mu      sync.Mutex
	watches map[uint64]*winFileWatch

	stopOnce sync.Once
	wg       sync.WaitGroup
}

type windowsMonitorHub struct {
	mu     sync.Mutex
	nextID uint64
	dirs   map[string]*winDirWatcher
}

var defaultWinHub = &windowsMonitorHub{
	dirs: make(map[string]*winDirWatcher),
}

type winSingleMonitor struct {
	hub     *windowsMonitorHub
	dirKey  string
	watchID uint64
	once    sync.Once
}

func newFileMonitor(path string, callback func(string, *AccessActor)) (fileMonitor, error) {
	if callback == nil {
		return nil, errors.New("decoy callback is required")
	}
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return nil, errors.New("invalid decoy file path")
	}
	dirKey, watchID, err := defaultWinHub.add(dir, base, func(action string) { callback(action, nil) })
	if err != nil {
		return nil, err
	}
	return &winSingleMonitor{hub: defaultWinHub, dirKey: dirKey, watchID: watchID}, nil
}

func (m *winSingleMonitor) Stop() error {
	var err error
	m.once.Do(func() {
		err = m.hub.remove(m.dirKey, m.watchID)
	})
	return err
}

func (h *windowsMonitorHub) add(dir, baseName string, callback func(string)) (string, uint64, error) {
	cleanDir := filepath.Clean(dir)
	dirKey := strings.ToLower(cleanDir)

	h.mu.Lock()
	defer h.mu.Unlock()

	watcher := h.dirs[dirKey]
	if watcher == nil {
		var err error
		watcher, err = startWinDirWatcher(cleanDir)
		if err != nil {
			return "", 0, err
		}
		h.dirs[dirKey] = watcher
	}

	h.nextID++
	id := h.nextID
	watcher.mu.Lock()
	watcher.watches[id] = &winFileWatch{
		id:        id,
		nameLower: strings.ToLower(baseName),
		callback:  callback,
	}
	watcher.mu.Unlock()
	return dirKey, id, nil
}

func (h *windowsMonitorHub) remove(dirKey string, watchID uint64) error {
	h.mu.Lock()
	watcher := h.dirs[dirKey]
	if watcher == nil {
		h.mu.Unlock()
		return nil
	}
	watcher.mu.Lock()
	delete(watcher.watches, watchID)
	empty := len(watcher.watches) == 0
	watcher.mu.Unlock()
	if empty {
		delete(h.dirs, dirKey)
	}
	h.mu.Unlock()

	if empty {
		return watcher.close()
	}
	return nil
}

func startWinDirWatcher(dir string) (*winDirWatcher, error) {
	dirPtr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, err
	}
	// Open ONLY the parent directory with FILE_LIST_DIRECTORY and full share
	// flags so managed decoy files are NEVER locked against reading/writing.
	dirHandle, err := windows.CreateFile(
		dirPtr,
		windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OVERLAPPED,
		0,
	)
	if err != nil {
		return nil, err
	}

	ioEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(dirHandle)
		return nil, err
	}
	stopEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(ioEvent)
		_ = windows.CloseHandle(dirHandle)
		return nil, err
	}

	w := &winDirWatcher{
		dir:       dir,
		dirHandle: dirHandle,
		ioEvent:   ioEvent,
		stopEvent: stopEvent,
		watches:   make(map[uint64]*winFileWatch),
	}
	w.wg.Add(1)
	go w.loop()
	return w, nil
}

func (w *winDirWatcher) close() error {
	var firstErr error
	w.stopOnce.Do(func() {
		_ = windows.SetEvent(w.stopEvent)
		w.wg.Wait()
		if err := windows.CloseHandle(w.ioEvent); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := windows.CloseHandle(w.stopEvent); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := windows.CloseHandle(w.dirHandle); err != nil && firstErr == nil {
			firstErr = err
		}
	})
	return firstErr
}

func (w *winDirWatcher) loop() {
	defer w.wg.Done()
	buf := make([]byte, winDirBufferBytes)
	handles := []windows.Handle{w.stopEvent, w.ioEvent}

	for {
		_ = windows.ResetEvent(w.ioEvent)
		overlapped := windows.Overlapped{HEvent: w.ioEvent}
		err := windows.ReadDirectoryChanges(
			w.dirHandle,
			&buf[0],
			uint32(len(buf)),
			false,
			winNotifyFilter,
			nil,
			&overlapped,
			0,
		)
		if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
			return
		}

		waitRes, waitErr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if waitErr != nil {
			_ = windows.CancelIoEx(w.dirHandle, &overlapped)
			return
		}
		if waitRes == windows.WAIT_OBJECT_0 {
			// stopEvent signaled: cancel pending overlapped read and wait for
			// kernel to finish touching buf before returning.
			_ = windows.CancelIoEx(w.dirHandle, &overlapped)
			var ignored uint32
			_ = windows.GetOverlappedResult(w.dirHandle, &overlapped, &ignored, true)
			return
		}
		if waitRes != windows.WAIT_OBJECT_0+1 {
			_ = windows.CancelIoEx(w.dirHandle, &overlapped)
			return
		}

		var bytesReturned uint32
		if err := windows.GetOverlappedResult(w.dirHandle, &overlapped, &bytesReturned, false); err != nil {
			if errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
				return
			}
			continue
		}
		if bytesReturned == 0 {
			continue
		}
		w.dispatch(buf[:bytesReturned])
	}
}

type winPendingCallback struct {
	fn     func(string)
	action string
}

func (w *winDirWatcher) dispatch(raw []byte) {
	now := time.Now()
	var callbacks []winPendingCallback

	w.mu.Lock()
	for offset := uint32(0); int(offset)+int(unsafe.Sizeof(windows.FileNotifyInformation{})) <= len(raw); {
		info := (*windows.FileNotifyInformation)(unsafe.Pointer(&raw[offset]))
		nameBytes := info.FileNameLength
		nameStart := offset + uint32(unsafe.Offsetof(info.FileName))
		if int(nameStart+nameBytes) > len(raw) {
			break
		}
		nameUTF16 := unsafe.Slice((*uint16)(unsafe.Pointer(&info.FileName)), nameBytes/2)
		changedName := strings.ToLower(windows.UTF16ToString(nameUTF16))
		action := windowsNotifyAction(info.Action)
		if action != "" {
			for _, watch := range w.watches {
				if watch.nameLower == changedName {
					if watch.lastAction != action || now.Sub(watch.lastEmit) >= 250*time.Millisecond {
						watch.lastAction = action
						watch.lastEmit = now
						callbacks = append(callbacks, winPendingCallback{fn: watch.callback, action: action})
					}
				}
			}
		}
		if info.NextEntryOffset == 0 {
			break
		}
		offset += info.NextEntryOffset
	}
	w.mu.Unlock()

	for _, cb := range callbacks {
		cb.fn(cb.action)
	}
}

func windowsNotifyAction(action uint32) string {
	switch action {
	case windows.FILE_ACTION_ADDED:
		return "recreated"
	case windows.FILE_ACTION_REMOVED:
		return "deleted"
	case windows.FILE_ACTION_MODIFIED:
		return "modified"
	case windows.FILE_ACTION_RENAMED_OLD_NAME, windows.FILE_ACTION_RENAMED_NEW_NAME:
		return "moved"
	default:
		return ""
	}
}
