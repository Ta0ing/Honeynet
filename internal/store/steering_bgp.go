package store

import "gorm.io/datatypes"

// BGPPeer configures a pure-Go RFC 4271 BGP-4 speaker session that dynamically
// advertises /32 Dark-IP sinkhole host routes for one network domain.
type BGPPeer struct {
	Base
	Name                string         `json:"name" gorm:"size:128;not null"`
	DomainID            string         `json:"network_domain_id" gorm:"column:domain_id;type:char(36);not null;index"`
	Enabled             bool           `json:"enabled" gorm:"not null;default:true"`
	PeerIP              string         `json:"peer_ip" gorm:"size:64;not null;index"`
	PeerPort            int            `json:"peer_port" gorm:"not null;default:179"`
	PeerASN             uint32         `json:"peer_asn" gorm:"not null"`
	LocalASN            uint32         `json:"local_asn" gorm:"not null"`
	RouterID            string         `json:"router_id" gorm:"size:64;not null"`
	NextHopMode         string         `json:"next_hop_mode" gorm:"size:32;not null;default:node_ip"`
	ExplicitNextHop     string         `json:"explicit_next_hop,omitempty" gorm:"size:64"`
	HoldTimeSeconds     int            `json:"hold_time_seconds" gorm:"not null;default:90"`
	KeepaliveSeconds    int            `json:"keepalive_seconds" gorm:"not null;default:30"`
	EBGPMultihopTTL     int            `json:"ebgp_multihop_ttl" gorm:"not null;default:1"`
	Communities         datatypes.JSON `json:"communities" gorm:"type:json;not null"`
	LocalPref           uint32         `json:"local_pref" gorm:"not null;default:200"`
	MD5Password         string         `json:"-" gorm:"size:256"`
	AutoAnnounceDarkIPs bool           `json:"auto_announce_dark_ips" gorm:"not null;default:true"`
	Revision            int64          `json:"revision" gorm:"not null;default:1"`
}
