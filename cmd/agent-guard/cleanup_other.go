//go:build !linux

package main

import (
	"fmt"
	"os"

	"github.com/honeynet/honeynet/internal/agent/darkip"
	"github.com/honeynet/honeynet/internal/agent/response"
)

func cleanupDarkIPState(stateDir string) {
	if stateDir == "" {
		return
	}
	if err := darkip.CleanupStateDir(stateDir); err != nil {
		fmt.Fprintf(os.Stderr, "honeynet-agent-guard: dark-IP cleanup warning: %v\n", err)
	}
}

// cleanupResponseState flushes the isolated active-response firewall ruleset,
// clears <stateDir>/response-leases.json, and sweeps stale <stateDir>/pcap-tmp files.
func cleanupResponseState(stateDir string) {
	if stateDir == "" {
		return
	}
	if err := response.CleanupStateDir(stateDir); err != nil {
		fmt.Fprintf(os.Stderr, "honeynet-agent-guard: response cleanup warning: %v\n", err)
	}
}
