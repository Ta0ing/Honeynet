package store

import (
	"time"

	"gorm.io/datatypes"
)

// ServerInstance tracks active honeynet-server replicas sharing the MySQL control plane.
type ServerInstance struct {
	ID              string    `json:"id" gorm:"type:char(36);size:36;primaryKey"`
	Addr            string    `json:"addr" gorm:"size:255;not null"`
	LastHeartbeatAt time.Time `json:"last_heartbeat_at" gorm:"not null;index"`
}

// ServerLease provides CAS-backed singleton leader election for stateful controllers
// such as BGP peering and upgrade orchestration without external coordination services.
type ServerLease struct {
	LeaseKey  string    `json:"lease_key" gorm:"size:64;primaryKey"`
	HolderID  string    `json:"holder_id" gorm:"type:char(36);size:36;not null;index"`
	ExpiresAt time.Time `json:"expires_at" gorm:"not null;index"`
	UpdatedAt time.Time `json:"updated_at" gorm:"not null"`
}

// ServerCommandOutbox routes control-plane sync notifications to the server replica
// currently holding a target node's mTLS gateway connection.
type ServerCommandOutbox struct {
	ID             uint64    `json:"id" gorm:"primaryKey;autoIncrement"`
	TargetServerID string    `json:"target_server_id" gorm:"type:char(36);size:36;not null;index"`
	NodeID         string    `json:"node_id" gorm:"type:char(36);size:36;not null;index"`
	CmdType        string    `json:"cmd_type" gorm:"size:48;not null"`
	MinRevision    int64     `json:"min_revision" gorm:"not null;default:0"`
	CreatedAt      time.Time `json:"created_at" gorm:"not null;index"`
}

// ConsoleBroadcastLog replicates short-lived WebSocket console events across replicas.
type ConsoleBroadcastLog struct {
	Seq       uint64         `json:"seq" gorm:"primaryKey;autoIncrement"`
	Topic     string         `json:"topic" gorm:"size:64;not null;index"`
	Payload   datatypes.JSON `json:"payload" gorm:"type:json"`
	CreatedAt time.Time      `json:"created_at" gorm:"not null;index"`
}
