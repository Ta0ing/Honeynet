//go:build unix || darwin || linux || freebsd || openbsd || netbsd

package vault

import "golang.org/x/sys/unix"

func diskFreeRatio(dir string) (freeBytes, totalBytes uint64, ratio float64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, 0, 0, err
	}
	bsize := uint64(st.Bsize)
	freeBytes = uint64(st.Bavail) * bsize
	totalBytes = uint64(st.Blocks) * bsize
	if totalBytes == 0 {
		return 0, 0, 0, nil
	}
	return freeBytes, totalBytes, float64(freeBytes) / float64(totalBytes), nil
}
