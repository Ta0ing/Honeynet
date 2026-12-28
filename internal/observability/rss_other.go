//go:build !linux

package observability

func readProcessRSSBytes() (int64, bool) {
	return 0, false
}
