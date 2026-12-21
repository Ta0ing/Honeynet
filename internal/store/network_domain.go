package store

import (
	"strings"

	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	DefaultNetworkDomainID   = "00000000-0000-4000-8300-000000000001"
	DefaultNetworkDomainSlug = "default"
	DefaultNetworkDomainName = "默认网络域"
)

// EffectiveDomainID normalizes an empty or legacy domain reference to the
// built-in default network domain without rewriting historical rows.
func EffectiveDomainID(domainID string) string {
	trimmed := strings.TrimSpace(domainID)
	if trimmed == "" {
		return DefaultNetworkDomainID
	}
	return trimmed
}

// DomainRelayMeta holds optional proxy, relay and NAT egress hints for nodes
// enrolled inside an isolated VLAN, DMZ, VRF or VPC.
type DomainRelayMeta struct {
	AgentPublicURL string   `json:"agent_public_url,omitempty"`
	ProxyURL       string   `json:"proxy_url,omitempty"`
	NATEgressIPs   []string `json:"nat_egress_ips,omitempty"`
	Notes          string   `json:"notes,omitempty"`
}

// NetworkDomain scopes CIDR inventories, protected addresses and steering
// policies to an explicit addressing domain (flat, VLAN, VRF, VPC, DMZ, OT).
type NetworkDomain struct {
	Base
	Slug             string         `json:"slug" gorm:"size:64;not null"`
	SlugKey          *string        `json:"-" gorm:"size:64;uniqueIndex"` // cleared on soft deletion
	Name             string         `json:"name" gorm:"size:128;not null"`
	Kind             string         `json:"kind" gorm:"size:32;not null;default:vlan"`
	VLAN             *int           `json:"vlan,omitempty" gorm:"column:vlan"`
	VRF              string         `json:"vrf,omitempty" gorm:"column:vrf;size:64"`
	CIDRs            datatypes.JSON `json:"cidrs" gorm:"column:cidrs;type:json;not null"`
	ProtectedAddrs   datatypes.JSON `json:"protected_addrs,omitempty" gorm:"column:protected_addrs;type:json;not null"`
	KnownActiveAddrs datatypes.JSON `json:"known_active_addrs,omitempty" gorm:"column:known_active_addrs;type:json;not null"`
	RelayMeta        datatypes.JSON `json:"relay_meta" gorm:"column:relay_meta;type:json;not null"`
	Revision         int64          `json:"revision" gorm:"not null;default:1"`
}

// NodeDomainBinding maps a multi-NIC node's specific interface and local IPs
// to a network domain. Single-domain nodes may omit explicit bindings and use
// Node.PrimaryDomainID (defaulting to DefaultNetworkDomainID).
type NodeDomainBinding struct {
	Base
	NodeID        string         `json:"node_id" gorm:"type:char(36);not null;uniqueIndex:idx_node_domain_if,priority:1;index"`
	DomainID      string         `json:"domain_id" gorm:"type:char(36);not null;uniqueIndex:idx_node_domain_if,priority:2;index"`
	InterfaceName string         `json:"interface_name" gorm:"size:64;not null;default:'';uniqueIndex:idx_node_domain_if,priority:3"`
	BindIPs       datatypes.JSON `json:"bind_ips" gorm:"column:bind_ips;type:json;not null"`
}

// EnsureDefaultNetworkDomain idempotently seeds the built-in default network
// domain so single-network deployments require zero domain configuration.
func EnsureDefaultNetworkDomain(db *gorm.DB) error {
	slugKey := DefaultNetworkDomainSlug
	item := NetworkDomain{
		Base:             Base{ID: DefaultNetworkDomainID},
		Slug:             DefaultNetworkDomainSlug,
		SlugKey:          &slugKey,
		Name:             DefaultNetworkDomainName,
		Kind:             "flat",
		CIDRs:            datatypes.JSON("[]"),
		ProtectedAddrs:   datatypes.JSON("[]"),
		KnownActiveAddrs: datatypes.JSON("[]"),
		RelayMeta:        datatypes.JSON("{}"),
		Revision:         1,
	}
	return db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoNothing: true}).Create(&item).Error
}
