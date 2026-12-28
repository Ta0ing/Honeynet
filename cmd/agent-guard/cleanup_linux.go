//go:build linux

package main

import (
	"fmt"
	"os"

	"github.com/honeynet/honeynet/internal/agent/darkip"
	"github.com/honeynet/honeynet/internal/agent/response"
)

// cleanupDarkIPState flushes any leftover Honeynet-owned Dark-IP routes
// (strictly rtm_table == RT_TABLE_LOCAL (255) && rtm_protocol == 190 &&
// rtm_type == RTN_LOCAL, plus defensive legacy table 190 / rule 19000 cleanup),
// any isolated catch-all nftables table (inet honeynet_darkip_catchall),
// and any secondary L2 addresses recorded in <stateDir>/darkip-leases.json.
// System RTPROT_KERNEL routes in RT_TABLE_LOCAL are never touched.
func cleanupDarkIPState(stateDir string) {
	if stateDir == "" {
		return
	}
	if err := darkip.CleanupStateDir(stateDir); err != nil {
		fmt.Fprintf(os.Stderr, "honeynet-agent-guard: dark-IP cleanup warning: %v\n", err)
	}
}

// cleanupResponseState removes the isolated active-response nftables table
// (inet honeynet_guard_response), clears <stateDir>/response-leases.json, and
// sweeps stale <stateDir>/pcap-tmp files without touching any host system tables.
func cleanupResponseState(stateDir string) {
	if stateDir == "" {
		return
	}
	if err := response.CleanupStateDir(stateDir); err != nil {
		fmt.Fprintf(os.Stderr, "honeynet-agent-guard: response cleanup warning: %v\n", err)
	}
}
