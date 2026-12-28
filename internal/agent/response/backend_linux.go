//go:build linux

package response

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	capNetAdmin = 12
	capNetRaw   = 13
)

type linuxBackend struct {
	nftPath  string
	netAdmin bool
	netRaw   bool
}

func newPlatformBackend() Backend {
	nftPath, _ := exec.LookPath("nft")
	admin, raw := probeLinuxResponseCaps()
	return &linuxBackend{
		nftPath:  nftPath,
		netAdmin: admin,
		netRaw:   raw,
	}
}

func probeLinuxResponseCaps() (netAdmin bool, netRaw bool) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false, false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "CapEff:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(rest), 16, 64)
			if err == nil {
				return (mask & (1 << capNetAdmin)) != 0, (mask & (1 << capNetRaw)) != 0
			}
			break
		}
	}
	return false, false
}

func (b *linuxBackend) Capabilities() []string {
	var out []string
	if b.nftPath != "" && b.netAdmin {
		out = append(out, protocol.ResponseBlockCapability, protocol.ResponseRateCapability)
	}
	if b.netRaw {
		out = append(out, protocol.ResponsePCAPCapability)
	}
	return out
}

func (b *linuxBackend) Reconcile(protected []netip.Prefix, active []protocol.ResponseLease, now time.Time) error {
	if b.nftPath == "" || !b.netAdmin {
		if len(active) == 0 {
			return nil
		}
		return fmt.Errorf("%w: Linux nft binary and CAP_NET_ADMIN are required", ErrUnsupported)
	}
	// Replace the isolated table atomically in a single nft transaction.
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n%s",
		NftTableName, NftTableName, BuildNftRuleset(protected, active, now))
	cmd := exec.Command(b.nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("apply nftables table inet %s: %w (%s)", NftTableName, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (b *linuxBackend) FlushAll() error {
	if b.nftPath == "" {
		return nil
	}
	cmd := exec.Command(b.nftPath, "delete", "table", "inet", NftTableName)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.ToLower(stderr.String())
		if strings.Contains(msg, "no such file") ||
			strings.Contains(msg, "does not exist") ||
			strings.Contains(msg, "operation not permitted") ||
			strings.Contains(msg, "permission denied") {
			return nil
		}
		return fmt.Errorf("delete nft table inet %s: %w (%s)", NftTableName, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
