package store

import (
	"time"

	"gorm.io/datatypes"
)

// SecurityReport stores a generated executive report snapshot and its compact
// list summary. Captured credential passwords and auth responses inside
// Snapshot are always stored masked; privileged explicit exports hydrate live
// values transiently in memory.
type SecurityReport struct {
	Base
	Title           string         `json:"title" gorm:"size:191;not null"`
	PeriodType      string         `json:"period_type" gorm:"size:24;not null;index;index:idx_report_period_start,priority:1"`
	PeriodStart     time.Time      `json:"period_start" gorm:"not null;index;index:idx_report_period_start,priority:2"`
	PeriodEnd       time.Time      `json:"period_end" gorm:"not null"`
	Timezone        string         `json:"timezone" gorm:"size:64;not null;default:'Asia/Shanghai'"`
	NetworkDomainID string         `json:"network_domain_id" gorm:"type:char(36);size:36;not null;default:'';index"`
	ScheduleID      string         `json:"schedule_id" gorm:"type:char(36);size:36;not null;default:'';index"`
	Status          string         `json:"status" gorm:"size:24;not null;default:'ready';index"`
	PartialData     bool           `json:"partial_data" gorm:"not null;default:false"`
	DataWarnings    datatypes.JSON `json:"data_warnings" gorm:"type:json"`
	Summary         datatypes.JSON `json:"summary" gorm:"type:json"`
	Snapshot        datatypes.JSON `json:"snapshot,omitempty" gorm:"type:json"`
	CreatedBy       string         `json:"created_by" gorm:"type:char(36);size:36;not null;default:''"`
	CreatedByName   string         `json:"created_by_name" gorm:"size:64;not null;default:''"`
	GeneratedAt     time.Time      `json:"generated_at" gorm:"not null;index"`
}

// ReportSchedule stores a recurring report generation rule evaluated in
// Timezone (default Asia/Shanghai) with CAS revision protection against
// duplicate execution across HA replicas.
type ReportSchedule struct {
	Base
	Name             string     `json:"name" gorm:"size:128;not null"`
	PeriodType       string     `json:"period_type" gorm:"size:24;not null;index"`
	Timezone         string     `json:"timezone" gorm:"size:64;not null;default:'Asia/Shanghai'"`
	RunHour          int        `json:"run_hour" gorm:"not null;default:8"`
	RunMinute        int        `json:"run_minute" gorm:"not null;default:0"`
	RunWeekday       int        `json:"run_weekday" gorm:"not null;default:1"`
	RunDay           int        `json:"run_day" gorm:"not null;default:1"`
	RunMonth         int        `json:"run_month" gorm:"not null;default:1"`
	NetworkDomainID  string         `json:"network_domain_id" gorm:"type:char(36);size:36;not null;default:'';index"`
	Enabled          bool           `json:"enabled" gorm:"not null;default:true;index"`
	IncludeSensitive bool           `json:"include_sensitive" gorm:"not null;default:false"`
	ChannelIDs       datatypes.JSON `json:"channel_ids" gorm:"type:json"`
	NextRunAt        *time.Time     `json:"next_run_at,omitempty" gorm:"index"`
	LastRunAt        *time.Time `json:"last_run_at,omitempty"`
	LastReportID     string     `json:"last_report_id" gorm:"type:char(36);size:36;not null;default:''"`
	LastStatus       string     `json:"last_status" gorm:"size:24;not null;default:''"`
	LastError        string     `json:"last_error" gorm:"size:1024;not null;default:''"`
	CreatedBy        string     `json:"created_by" gorm:"type:char(36);size:36;not null;default:''"`
	Revision         int64      `json:"revision" gorm:"not null;default:1"`
}
