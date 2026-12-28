package protocol

// HelloMessage is sent by Agent when opening the mTLS WebSocket control channel.
type HelloMessage struct {
	Version           string             `json:"version"`
	Role              string             `json:"role,omitempty"`
	Hostname          string             `json:"hostname"`
	OS                string             `json:"os"`
	Arch              string             `json:"arch"`
	Interfaces        []NetworkInterface `json:"interfaces,omitempty"`
	TransportMode     string             `json:"transport_mode,omitempty"`
	Capabilities      []string           `json:"capabilities,omitempty"`
	RuleRevision      int64              `json:"rule_revision,omitempty"`
	RuleCount         int                `json:"rule_count,omitempty"`
	QueuedEvents      int                `json:"queued_events,omitempty"`
	NetworkDomainHint string             `json:"network_domain_hint,omitempty"`
}

// HeartbeatMessage is sent periodically by Agent over the control channel.
type HeartbeatMessage struct {
	Version           string              `json:"version"`
	Role              string              `json:"role,omitempty"`
	IP                string              `json:"ip,omitempty"`
	IPs               []string            `json:"ips,omitempty"`
	Interfaces        []NetworkInterface  `json:"interfaces,omitempty"`
	TransportMode     string              `json:"transport_mode,omitempty"`
	OS                string              `json:"os"`
	Arch              string              `json:"arch"`
	Capabilities      []string            `json:"capabilities,omitempty"`
	Healthy           bool                `json:"healthy"`
	Upgrade           any                 `json:"upgrade,omitempty"`
	QueuedEvents      int                 `json:"queued_events,omitempty"`
	Delivery          DeliveryStatus      `json:"delivery"`
	PotRevision       int64               `json:"pot_revision"`
	PotRefID          string              `json:"pot_ref_id"`
	Pots              []map[string]string `json:"pots"`
	Decoys            []DecoyStatus       `json:"decoys"`
	Sense             SenseStatus         `json:"sense"`
	DarkIPRevision    int64               `json:"darkip_revision"`
	DarkIP            []DarkIPObservation `json:"darkip"`
	ResponseRevision  int64               `json:"response_revision"`
	RuleRevision      int64               `json:"rule_revision"`
	RuleCount         int                 `json:"rule_count"`
	NetworkDomainHint string              `json:"network_domain_hint,omitempty"`
}
