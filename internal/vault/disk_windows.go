//go:build windows

package vault

import "golang.org/x/sys/windows"

func diskFreeRatio(dir string) (freeBytes, totalBytes uint64, ratio float64, err error) {
	ptr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, 0, 0, err
	}
	var freeAvail, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(ptr, &freeAvail, &total, &totalFree); err != nil {
		return 0, 0, 0, err
	}
	if total == 0 {
		return 0, 0, 0, nil
	}
	return freeAvail, total, float64(freeAvail) / float64(total), nil
}
