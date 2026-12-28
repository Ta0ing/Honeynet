//go:build linux

package observability

import (
	"os"
	"strconv"
	"strings"
)

func readProcessRSSBytes() (int64, bool) {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, false
	}
	pages, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || pages < 0 {
		return 0, false
	}
	pageSize := int64(os.Getpagesize())
	if pageSize <= 0 {
		return 0, false
	}
	return pages * pageSize, true
}
