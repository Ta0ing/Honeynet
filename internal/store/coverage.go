package store

import "gorm.io/datatypes"

// CoverageScope is an explicit inventory. VLAN is an operator's label and
// Addresses contains only the canonical host addresses they supplied.
type CoverageScope struct {
	Base
	DomainID  string         `json:"network_domain_id" gorm:"column:domain_id;size:36;not null;default:'';index"`
	Name      string         `json:"name" gorm:"size:64;not null"`
	NameKey   *string        `json:"-" gorm:"size:64;uniqueIndex"` // cleared on soft deletion
	CIDR      string         `json:"cidr" gorm:"column:cidr;size:64;not null"`
	VLAN      *int           `json:"vlan"`
	Addresses datatypes.JSON `json:"addresses" gorm:"type:json;not null"`
	Revision  int64          `json:"revision" gorm:"not null;default:1"`
}
