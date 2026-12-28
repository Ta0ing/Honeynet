package response

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type rateKey struct {
	isV6  bool
	rate  int
	burst int
}

// BuildNftRuleset renders the isolated Linux nftables ruleset for
// `table inet honeynet_guard_response`.
// Invariants:
//   - The first rules in chain input are ALWAYS `ip saddr @protected_v4 accept`
//     and `ip6 saddr @protected_v6 accept`.
//   - Every block and rate-limit set uses `flags timeout` and every element
//     carries an explicit remaining `timeout <rem>s` so the kernel expires
//     entries even if both Agent and Guard die.
func BuildNftRuleset(protected []netip.Prefix, active []protocol.ResponseLease, now time.Time) string {
	var protV4, protV6 []string
	for _, pfx := range protected {
		if !pfx.IsValid() {
			continue
		}
		if pfx.Addr().Is4() {
			protV4 = append(protV4, pfx.Masked().String())
		} else if pfx.Addr().Is6() {
			protV6 = append(protV6, pfx.Masked().String())
		}
	}
	protV4 = uniqueSorted(protV4)
	protV6 = uniqueSorted(protV6)

	var blockV4, blockV6 []string
	rateSets := make(map[rateKey][]string)

	for _, lease := range active {
		if lease.Action != protocol.ResponseActionBlock && lease.Action != protocol.ResponseActionRateLimit {
			continue
		}
		addr, err := ParseCanonicalHostIP(lease.AttackerIP)
		if err != nil {
			continue
		}
		rem := lease.ExpiresAtUnix - now.Unix()
		if rem < 1 {
			continue
		}
		elem := fmt.Sprintf("%s timeout %ds", addr.String(), rem)
		switch lease.Action {
		case protocol.ResponseActionBlock:
			if addr.Is4() {
				blockV4 = append(blockV4, elem)
			} else {
				blockV6 = append(blockV6, elem)
			}
		case protocol.ResponseActionRateLimit:
			rate := lease.RatePerSec
			if rate < 1 {
				rate = 10
			}
			burst := lease.Burst
			if burst < 1 {
				burst = 20
			}
			key := rateKey{isV6: addr.Is6(), rate: rate, burst: burst}
			rateSets[key] = append(rateSets[key], elem)
		}
	}
	slices.Sort(blockV4)
	slices.Sort(blockV6)

	rateKeys := make([]rateKey, 0, len(rateSets))
	for k := range rateSets {
		slices.Sort(rateSets[k])
		rateKeys = append(rateKeys, k)
	}
	sort.Slice(rateKeys, func(i, j int) bool {
		if rateKeys[i].isV6 != rateKeys[j].isV6 {
			return !rateKeys[i].isV6
		}
		if rateKeys[i].rate != rateKeys[j].rate {
			return rateKeys[i].rate < rateKeys[j].rate
		}
		return rateKeys[i].burst < rateKeys[j].burst
	})

	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", NftTableName)

	fmt.Fprintf(&b, "    set protected_v4 {\n")
	fmt.Fprintf(&b, "        type ipv4_addr\n")
	fmt.Fprintf(&b, "        flags interval\n")
	fmt.Fprintf(&b, "        auto-merge\n")
	if len(protV4) > 0 {
		fmt.Fprintf(&b, "        elements = { %s }\n", strings.Join(protV4, ", "))
	}
	fmt.Fprintf(&b, "    }\n")

	fmt.Fprintf(&b, "    set protected_v6 {\n")
	fmt.Fprintf(&b, "        type ipv6_addr\n")
	fmt.Fprintf(&b, "        flags interval\n")
	fmt.Fprintf(&b, "        auto-merge\n")
	if len(protV6) > 0 {
		fmt.Fprintf(&b, "        elements = { %s }\n", strings.Join(protV6, ", "))
	}
	fmt.Fprintf(&b, "    }\n")

	if len(blockV4) > 0 {
		fmt.Fprintf(&b, "    set blocked_v4 {\n")
		fmt.Fprintf(&b, "        type ipv4_addr\n")
		fmt.Fprintf(&b, "        flags timeout\n")
		fmt.Fprintf(&b, "        elements = { %s }\n", strings.Join(blockV4, ", "))
		fmt.Fprintf(&b, "    }\n")
	}
	if len(blockV6) > 0 {
		fmt.Fprintf(&b, "    set blocked_v6 {\n")
		fmt.Fprintf(&b, "        type ipv6_addr\n")
		fmt.Fprintf(&b, "        flags timeout\n")
		fmt.Fprintf(&b, "        elements = { %s }\n", strings.Join(blockV6, ", "))
		fmt.Fprintf(&b, "    }\n")
	}
	for _, k := range rateKeys {
		setName := rateSetName(k)
		addrType := "ipv4_addr"
		if k.isV6 {
			addrType = "ipv6_addr"
		}
		fmt.Fprintf(&b, "    set %s {\n", setName)
		fmt.Fprintf(&b, "        type %s\n", addrType)
		fmt.Fprintf(&b, "        flags timeout\n")
		fmt.Fprintf(&b, "        elements = { %s }\n", strings.Join(rateSets[k], ", "))
		fmt.Fprintf(&b, "    }\n")
	}

	fmt.Fprintf(&b, "    chain input {\n")
	fmt.Fprintf(&b, "        type filter hook input priority -10; policy accept;\n")
	// Highest-priority unbypassable accept rules for protected infrastructure.
	fmt.Fprintf(&b, "        ip saddr @protected_v4 accept\n")
	fmt.Fprintf(&b, "        ip6 saddr @protected_v6 accept\n")
	if len(blockV4) > 0 {
		fmt.Fprintf(&b, "        ip saddr @blocked_v4 drop\n")
	}
	if len(blockV6) > 0 {
		fmt.Fprintf(&b, "        ip6 saddr @blocked_v6 drop\n")
	}
	for _, k := range rateKeys {
		setName := rateSetName(k)
		meterName := rateMeterName(k)
		if !k.isV6 {
			fmt.Fprintf(&b, "        ip saddr @%s meter %s { ip saddr limit rate over %d/second burst %d packets } drop\n", setName, meterName, k.rate, k.burst)
		} else {
			fmt.Fprintf(&b, "        ip6 saddr @%s meter %s { ip6 saddr limit rate over %d/second burst %d packets } drop\n", setName, meterName, k.rate, k.burst)
		}
	}
	fmt.Fprintf(&b, "    }\n")
	fmt.Fprintf(&b, "}\n")
	return b.String()
}

// BuildPfAnchorRuleset renders an isolated macOS pf anchor ruleset scoped to
// com.honeynet.response with protected addresses accepted first and a declared
// <honeynet_ratelimit> persist table + drop rule whenever rate limits apply.
func BuildPfAnchorRuleset(protected []netip.Prefix, active []protocol.ResponseLease, now time.Time) string {
	var protList []string
	for _, pfx := range protected {
		if pfx.IsValid() {
			protList = append(protList, pfx.Masked().String())
		}
	}
	protList = uniqueSorted(protList)

	sorted := append([]protocol.ResponseLease(nil), active...)
	slices.SortFunc(sorted, func(a, b protocol.ResponseLease) int {
		return strings.Compare(a.LeaseID, b.LeaseID)
	})
	type pfEntry struct {
		lease protocol.ResponseLease
		addr  netip.Addr
		rem   int64
	}
	entries := make([]pfEntry, 0, len(sorted))
	hasRateLimit := false
	for _, lease := range sorted {
		addr, err := ParseCanonicalHostIP(lease.AttackerIP)
		if err != nil {
			continue
		}
		rem := lease.ExpiresAtUnix - now.Unix()
		if rem < 1 {
			continue
		}
		if lease.Action == protocol.ResponseActionRateLimit {
			hasRateLimit = true
		}
		entries = append(entries, pfEntry{lease: lease, addr: addr, rem: rem})
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Honeynet isolated pf anchor: %s\n", PfAnchorName)
	if len(protList) > 0 {
		fmt.Fprintf(&b, "table <honeynet_protected> const { %s }\n", strings.Join(protList, ", "))
	}
	if hasRateLimit {
		fmt.Fprintf(&b, "table <honeynet_ratelimit> persist\n")
	}
	if len(protList) > 0 {
		fmt.Fprintf(&b, "pass in quick from <honeynet_protected> to any\n")
	}
	if hasRateLimit {
		fmt.Fprintf(&b, "block drop quick from <honeynet_ratelimit> to any\n")
	}
	for _, item := range entries {
		switch item.lease.Action {
		case protocol.ResponseActionBlock:
			fmt.Fprintf(&b, "block drop in quick from %s to any label \"hn:%s:%ds\"\n", item.addr.String(), sanitizePFLabel(item.lease.LeaseID), item.rem)
		case protocol.ResponseActionRateLimit:
			rate := item.lease.RatePerSec
			if rate < 1 {
				rate = 10
			}
			burst := item.lease.Burst
			if burst < 1 {
				burst = 20
			}
			fmt.Fprintf(&b, "pass in quick from %s to any keep state (max-src-conn-rate %d/1, overload <honeynet_ratelimit> flush) label \"hn:%s:b%d:%ds\"\n", item.addr.String(), rate, sanitizePFLabel(item.lease.LeaseID), burst, item.rem)
		}
	}
	return b.String()
}

func rateSetName(k rateKey) string {
	fam := "v4"
	if k.isV6 {
		fam = "v6"
	}
	return fmt.Sprintf("ratelimit_%s_%d_%d", fam, k.rate, k.burst)
}

func rateMeterName(k rateKey) string {
	fam := "v4"
	if k.isV6 {
		fam = "v6"
	}
	return fmt.Sprintf("rl_meter_%s_%d_%d", fam, k.rate, k.burst)
}

func sanitizePFLabel(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw) && i < 32; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func uniqueSorted(items []string) []string {
	slices.Sort(items)
	return slices.Compact(items)
}
