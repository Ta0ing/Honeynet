//go:build !unix && !darwin && !linux && !freebsd && !openbsd && !netbsd && !windows

package vault

import "errors"

func diskFreeRatio(_ string) (freeBytes, totalBytes uint64, ratio float64, err error) {
	return 0, 0, 0, errors.New("disk free space query unsupported on this platform")
}
