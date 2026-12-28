//go:build !linux && !darwin && !windows

package decoy

// MonitorCapability reports no native filesystem monitor on unsupported OSes.
func MonitorCapability() string { return "" }

type noopFileMonitor struct{}

func newFileMonitor(string, func(string, *AccessActor)) (fileMonitor, error) {
	return noopFileMonitor{}, nil
}

func (noopFileMonitor) Stop() error { return nil }
