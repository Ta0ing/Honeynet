//go:build windows

package main

import (
	"fmt"
	"os"
)

func acquireActivateLock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock already held or inaccessible: %w", err)
	}
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	_ = f.Close()
	return func() {
		_ = os.Remove(path)
	}, nil
}
