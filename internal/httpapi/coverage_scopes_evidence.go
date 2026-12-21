package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
)

// Counts of instances across all managed nodes. None of these counters is an
// inventory numerator: several instances can listen on the same address.
type scopeListeners struct {
	Loopback   int `json:"loopback"`
	Wildcard   int `json:"wildcard"`
	Explicit   int `json:"explicit"`
	Unknown    int `json:"unknown"`
	Unverified int `json:"unverified"`
}

type scopeAddress struct {
	IP         netip.Addr `json:"ip"`
	Status     string     `json:"status"`
	Reason     string     `json:"reason,omitempty"`
	NodeID     string     `json:"node_id,omitempty"`
	NodeName   string     `json:"node_name,omitempty"`
	Matches    int        `json:"matches,omitempty"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
}

type domainAddr struct {
	DomainID string
	Addr     netip.Addr
}

func compareDomainAddr(a, b domainAddr) int {
	if c := strings.Compare(a.DomainID, b.DomainID); c != 0 {
		return c
	}
	return a.Addr.Compare(b.Addr)
}

type scopeNode struct {
	*nodePosture
	domains  []string
	loopback int
	wildcard bool
	unknown  bool
}

type scopeOwner struct {
	node               *scopeNode
	primary, ambiguous bool
	matches            int
	vlans              []int
}

// Reported addresses, NAT candidates and configured binds can conflict with
// a selected address. Only the selected address can establish ownership.
func (o *scopeOwner) claim(node *scopeNode, primary bool) {
	if o.node != nil && o.node != node {
		o.ambiguous = true
		return
	}
	o.node, o.primary = node, o.primary || primary
}

func (o *scopeOwner) classify(ip netip.Addr) scopeAddress {
	v := scopeAddress{IP: ip, Status: "unmanaged"}
	switch {
	case len(o.vlans) > 1:
		v.Status, v.Reason = "ambiguous", "vlan_conflict"
		return v
	case o.ambiguous:
		v.Status = "ambiguous"
		return v
	case o.node == nil:
		return v
	}
	n := o.node
	v.NodeID, v.NodeName = n.ID, n.Name
	switch {
	case !o.primary:
		v.Status = "candidate"
	case n.Status != "online" && n.Status != "degraded" || n.Health.Reason == "offline":
		v.Status = "offline"
	case n.Coverage == "stopped" || n.Coverage == "not_deployed":
		v.Status = "no_target"
	case n.Coverage != "confirmed":
		v.Status, v.Reason = "unverified", n.Health.Reason
	case o.matches > 0:
		v.Status, v.Matches, v.ObservedAt = "confirmed", o.matches, n.Health.ObservedAt
	default:
		v.Status = "no_binding"
		switch {
		case n.unknown:
			v.Reason = "unknown_bind"
		case n.wildcard:
			v.Reason = "wildcard"
		case n.loopback == n.Running:
			v.Reason = "loopback_only"
		}
	}
	return v
}

// A paged detail needs off-page conflicting VLANs for its IPs. A briefing
// needs all distinct IPs, including declarations without VLANs, in one pass.
func scanScopeInventory(tx *gorm.DB, owners map[domainAddr]*scopeOwner, all bool) error {
	query := tx.Model(&store.CoverageScope{}).Select("domain_id, cidr, vlan, addresses")
	if !all {
		query = query.Where("vlan IS NOT NULL")
	}
	rows, err := query.Rows()
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var rawDomain, cidr string
		var vlan *int
		var raw []byte
		if err := rows.Scan(&rawDomain, &cidr, &vlan, &raw); err != nil {
			return err
		}
		if vlan != nil && (*vlan < 1 || *vlan > 4094) {
			return errors.New("invalid stored VLAN")
		}
		ips, err := inventoryAddresses(cidr, raw)
		if err != nil {
			return err
		}
		dID := store.EffectiveDomainID(rawDomain)
		for _, ip := range ips {
			key := domainAddr{DomainID: dID, Addr: ip}
			o := owners[key]
			if o == nil && all {
				o = &scopeOwner{}
				owners[key] = o
			}
			if o != nil && vlan != nil && !slices.Contains(o.vlans, *vlan) {
				o.vlans = append(o.vlans, *vlan)
			}
		}
	}
	return rows.Err()
}

type addressCoverage struct {
	count, confirmed int
	listeners        scopeListeners
	scope            string // local follow-up comparison only
}

func readAddressCoverage(tx *gorm.DB, nodes []nodePosture, interactions *piInteractionCoverage) (*addressCoverage, error) {
	owners := make(map[domainAddr]*scopeOwner)
	if err := scanScopeInventory(tx, owners, true); err != nil {
		// Only pre-inventory installations may omit this projection. A malformed
		// row, permission error or broken schema must never look like zero gaps.
		var my *mysql.MySQLError
		if err.Error() == "no such table: coverage_scopes" ||
			errors.As(err, &my) && my.Number == 1146 && strings.Contains(my.Message, ".coverage_scopes'") {
			return nil, nil
		}
		return nil, err
	}
	listeners, err := matchScopeAddresses(tx, nodes, owners, interactions)
	if err != nil {
		return nil, err
	}
	result := &addressCoverage{count: len(owners), listeners: listeners}
	// Labels, page order and repeated declarations do not change scope.
	// Removing a conflicting VLAN does, even if the IP count stays equal.
	hash := sha256.New()
	for _, key := range slices.SortedFunc(maps.Keys(owners), compareDomainAddr) {
		o := owners[key]
		slices.Sort(o.vlans)
		if key.DomainID == store.DefaultNetworkDomainID {
			fmt.Fprintf(hash, "%s/%v\n", key.Addr, o.vlans)
		} else {
			fmt.Fprintf(hash, "%s@%s/%v\n", key.Addr, key.DomainID, o.vlans)
		}
		if o.classify(key.Addr).Status == "confirmed" {
			result.confirmed++
		}
	}
	result.scope = hex.EncodeToString(hash.Sum(nil))
	return result, nil
}

func matchScopeCandidates(tx *gorm.DB, nodes map[string]*scopeNode, owners map[domainAddr]*scopeOwner) error {
	var records []store.Node
	if err := tx.Select("id", "primary_domain_id", "ip", "public_ip", "public_ips", "private_ips", "interfaces").
		Where("status <> ?", "revoked").Find(&records).Error; err != nil {
		return err
	}
	bindingsByNode := map[string][]store.NodeDomainBinding{}
	var bindings []store.NodeDomainBinding
	if err := tx.Find(&bindings).Error; err == nil {
		for _, b := range bindings {
			bindingsByNode[b.NodeID] = append(bindingsByNode[b.NodeID], b)
		}
	} else if !isMissingTableError(err) {
		return err
	}

	for _, n := range records {
		node := nodes[n.ID]
		if node == nil {
			continue
		}
		primaryDomain := store.EffectiveDomainID(n.PrimaryDomainID)
		node.domains = []string{primaryDomain}
		for _, b := range bindingsByNode[n.ID] {
			dID := store.EffectiveDomainID(b.DomainID)
			if !slices.Contains(node.domains, dID) {
				node.domains = append(node.domains, dID)
			}
			for _, rawIP := range decodeStringArray(b.BindIPs) {
				addr, _ := netip.ParseAddr(strings.TrimSpace(rawIP))
				if o := owners[domainAddr{DomainID: dID, Addr: addr}]; o != nil {
					o.claim(node, true)
				}
			}
		}

		candidates := append([]string{n.IP, n.PublicIP}, decodeNodeIPs(n.PrivateIPs)...)
		candidates = append(candidates, decodePublicNodeIPs(n.PublicIPs)...)
		for _, nic := range decodeNodeInterfaces(n.Interfaces) {
			for _, cidr := range append(nic.IPv4CIDRs, nic.IPv6CIDRs...) {
				if pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil {
					candidates = append(candidates, pfx.Addr().String())
				}
			}
		}
		for i, raw := range candidates {
			addr, _ := netip.ParseAddr(strings.TrimSpace(raw))
			for _, dID := range node.domains {
				if o := owners[domainAddr{DomainID: dID, Addr: addr}]; o != nil {
					o.claim(node, i == 0 && dID == primaryDomain)
				}
			}
		}
	}
	return nil
}

func matchScopeAddresses(tx *gorm.DB, nodes []nodePosture, owners map[domainAddr]*scopeOwner, interactions *piInteractionCoverage) (scopeListeners, error) {
	var counts scopeListeners
	posture := make(map[string]*scopeNode, len(nodes))
	for i := range nodes {
		posture[nodes[i].ID] = &scopeNode{nodePosture: &nodes[i]}
	}
	if len(owners) != 0 {
		if err := matchScopeCandidates(tx, posture, owners); err != nil {
			return counts, err
		}
	}

	// Match the Agent's listenAddress default only for a missing key in a
	// valid object. Return just the bind, leaving null or malformed data unknown.
	bindColumn := `CASE WHEN json_valid(config) THEN CASE
		WHEN json_type(config) = 'object' AND json_type(config, '$.bind') IS NULL THEN '0.0.0.0'
		WHEN json_type(config, '$.bind') = 'text' THEN json_extract(config, '$.bind')
		END END`
	if tx.Dialector.Name() == "mysql" {
		bindColumn = `CASE WHEN JSON_VALID(config) THEN CASE
			WHEN JSON_TYPE(config) = 'OBJECT' AND JSON_CONTAINS_PATH(config, 'one', '$.bind') = 0 THEN '0.0.0.0'
			WHEN JSON_TYPE(JSON_EXTRACT(config, '$.bind')) = 'STRING' THEN JSON_UNQUOTE(JSON_EXTRACT(config, '$.bind'))
			END END`
	}
	columns := "node_id, desired_status, actual_status"
	var id, desired, actual string
	var bind *string
	var target piInteractionTarget
	var keys []string
	fields := []any{&id, &desired, &actual}
	// A nil inventory requests only the interaction flags. Even an empty
	// (non-nil) inventory still needs the listener breakdown.
	if owners != nil {
		columns += ", " + bindColumn
		fields = append(fields, &bind)
	}
	if interactions != nil {
		columns += piInteractionColumns(tx.Dialector.Name() == "mysql")
		fields = append(fields, &target.id, &target.service, &target.defense, &target.interaction, &target.chat, &target.terminal)
	}
	rows, err := tx.Model(&store.PotInstance{}).Select(columns).
		Where("desired_status = 'running' OR actual_status = 'running'").Rows()
	if err != nil {
		return counts, err
	}
	defer rows.Close()
	for rows.Next() {
		if err := rows.Scan(fields...); err != nil {
			return counts, err
		}
		node := posture[id]
		if node == nil {
			continue
		}
		verified := node.Coverage == "confirmed" && desired == "running" && actual == "running"
		if interactions != nil && desired == "running" {
			if key := interactions.observe(node.nodePosture, target, verified); key != "" {
				keys = append(keys, key)
			}
		}
		if owners == nil {
			continue
		}
		var ip netip.Addr
		if bind != nil {
			ip, _ = netip.ParseAddr(strings.TrimSpace(*bind))
		}
		domains := node.domains
		if len(domains) == 0 {
			domains = []string{store.DefaultNetworkDomainID}
		}
		for _, dID := range domains {
			if owner := owners[domainAddr{DomainID: dID, Addr: ip}]; owner != nil {
				owner.claim(node, false)
			}
		}
		switch {
		case !verified:
			counts.Unverified++
		case !ip.IsValid() || ip.Zone() != "" || ip.Is4In6():
			counts.Unknown++
			node.unknown = true
		case ip.IsLoopback():
			counts.Loopback++
			node.loopback++
		case ip.IsUnspecified():
			counts.Wildcard++
			node.wildcard = true
		case ip.IsGlobalUnicast():
			counts.Explicit++
			for _, dID := range domains {
				if owner := owners[domainAddr{DomainID: dID, Addr: ip}]; owner != nil {
					owner.matches++
				}
			}
		default:
			counts.Unknown++
			node.unknown = true
		}
	}
	if interactions != nil {
		interactions.scope = scopeDigest(keys)
	}
	return counts, rows.Err()
}
