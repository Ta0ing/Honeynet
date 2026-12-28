package darkip

import (
	"fmt"
	"strings"
)

// evaluateSysctlPreflightWarnings produces non-fatal operational warnings for
// Linux IPv4 sysctl settings that commonly interfere with dark-IP L2/L3 safety.
func evaluateSysctlPreflightWarnings(iface, arpIgnore, arpAnnounce, rpFilter string) []string {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		iface = "host"
	}
	var warnings []string
	if strings.TrimSpace(arpIgnore) == "0" {
		warnings = append(warnings, fmt.Sprintf("arp_ignore=0 on %s; Linux may answer ARP for secondary dark IPs from unrelated interfaces (recommended: 1 or 2)", iface))
	}
	if strings.TrimSpace(arpAnnounce) == "0" {
		warnings = append(warnings, fmt.Sprintf("arp_announce=0 on %s; Linux may announce unrelated source IPs in ARP requests (recommended: 2)", iface))
	}
	if strings.TrimSpace(rpFilter) == "1" {
		warnings = append(warnings, fmt.Sprintf("strict rp_filter=1 detected on %s; asymmetric PBR return traffic may be dropped unless set to 2 (loose) or 0", iface))
	}
	return warnings
}
