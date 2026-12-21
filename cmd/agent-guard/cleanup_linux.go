//go:build linux

package main

import (
	"fmt"
	"os"

	"github.com/honeynet/honeynet/internal/agent/darkip"
)

func cleanupDarkIPState(stateDir string) {
	if stateDir == "" {
		return
	}
	if err := darkip.CleanupStateDir(stateDir); err != nil {
		fmt.Fprintf(os.Stderr, "honeynet-agent-guard: dark-IP cleanup warning: %v\n", err)
	}
}
