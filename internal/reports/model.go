package reports

import "time"

const (
	PeriodDaily     = "daily"
	PeriodWeekly    = "weekly"
	PeriodMonthly   = "monthly"
	PeriodQuarterly = "quarterly"
	PeriodYearly    = "yearly"
	PeriodCustom    = "custom"

	StatusReady   = "ready"
	StatusPartial = "partial"
	StatusFailed  = "failed"

	DefaultTimezone = "Asia/Shanghai"
	MaskedValue     = "••••••••"
)

type Branding struct {
	SystemName     string `json:"system_name"`
	SystemVersion  string `json:"system_version"`
	Copyright      string `json:"copyright"`
	CompanyWebsite string `json:"company_website"`
	AccentColor    string `json:"accent_color,omitempty"`
	SystemLogoURL  string `json:"system_logo_url,omitempty"`
}

type KPIDelta struct {
	Current  int64    `json:"current"`
	Previous int64    `json:"previous"`
	Delta    int64    `json:"delta"`
	Pct      *float64 `json:"pct,omitempty"`
}

type PeriodDeltas struct {
	Label            string   `json:"label"`
	TotalEvents      KPIDelta `json:"total_events"`
	TotalAlerts      KPIDelta `json:"total_alerts"`
	PendingAlerts    KPIDelta `json:"pending_alerts"`
	EpisodeCount     KPIDelta `json:"episode_count"`
	HighRiskEpisodes KPIDelta `json:"high_risk_episodes"`
	DossierCount     KPIDelta `json:"dossier_count"`
	CredentialCount  KPIDelta `json:"credential_count"`
}

type PeriodWindow struct {
	PeriodType   string    `json:"period_type"`
	Start        time.Time `json:"start"`
	End          time.Time `json:"end"`
	Timezone     string    `json:"timezone"`
	Label        string    `json:"label"`
	DisplayStart string    `json:"display_start"`
	DisplayEnd   string    `json:"display_end"`
}

type ReportKPIs struct {
	TotalEvents            int64 `json:"total_events"`
	TotalAlerts            int64 `json:"total_alerts"`
	PendingAlerts          int64 `json:"pending_alerts"`
	UrgentAlerts           int64 `json:"urgent_alerts"`
	CriticalAlerts         int64 `json:"critical_alerts"`
	HighAlerts             int64 `json:"high_alerts"`
	AckedAlerts            int64 `json:"acked_alerts"`
	IncidentCount          int64 `json:"incident_count"`
	EpisodeCount           int64 `json:"episode_count"`
	ActiveEpisodes         int64 `json:"active_episodes"`
	HighRiskEpisodes       int64 `json:"high_risk_episodes"`
	DossierCount           int64 `json:"dossier_count"`
	ConfirmedDossiers      int64 `json:"confirmed_dossiers"`
	CredentialCount        int64 `json:"credential_count"`
	CanaryCount            int64 `json:"canary_count"`
	CanaryHits             int64 `json:"canary_hits"`
	CanaryPeriodTriggered  int64 `json:"canary_period_triggered"`
	TotalNodes             int64 `json:"total_nodes"`
	OnlineNodes            int64 `json:"online_nodes"`
	TotalPots              int64 `json:"total_pots"`
	RunningPots            int64 `json:"running_pots"`
	DecoyCount             int64 `json:"decoy_count"`
	DarkIPActiveLeases     int64 `json:"darkip_active_leases"`
	BGPPeersEnabled        int64 `json:"bgp_peers_enabled"`
	ResponseActiveLeases   int64 `json:"response_active_leases"`
	MITRECoveredTechniques int64 `json:"mitre_covered_techniques"`
	MITRETotalTechniques   int64 `json:"mitre_total_techniques"`
}

type TrendPoint struct {
	Day   string `json:"day"`
	Count int64  `json:"count"`
}

type LabelCount struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

type AttackerRow struct {
	SourceIP     string    `json:"source_ip"`
	Geo          string    `json:"geo"`
	EventCount   int64     `json:"event_count"`
	NodeCount    int64     `json:"node_count"`
	ServiceCount int64     `json:"service_count"`
	PotCount     int64     `json:"pot_count"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
}

type AlertRow struct {
	ID        string     `json:"id"`
	CreatedAt time.Time  `json:"created_at"`
	Level     string     `json:"level"`
	Status    string     `json:"status"`
	Title     string     `json:"title"`
	SourceIP  string     `json:"source_ip"`
	Service   string     `json:"service"`
	NodeID    string     `json:"node_id"`
	NodeName  string     `json:"node_name"`
	RuleID    string     `json:"rule_id"`
	AckedAt   *time.Time `json:"acked_at,omitempty"`
}

type EpisodeRow struct {
	ID               string    `json:"id"`
	SourceIP         string    `json:"source_ip"`
	Stage            string    `json:"stage"`
	Status           string    `json:"status"`
	RiskScore        int       `json:"risk_score"`
	ActorClass       string    `json:"actor_class"`
	RawEventCount    int64     `json:"raw_event_count"`
	AlertCount       int       `json:"alert_count"`
	DistinctServices int       `json:"distinct_services"`
	DistinctTargets  int       `json:"distinct_targets"`
	FirstSeen        time.Time `json:"first_seen"`
	LastSeen         time.Time `json:"last_seen"`
	MITRETechniques  []string  `json:"mitre_techniques"`
}

type DossierRow struct {
	ID              string    `json:"id"`
	Status          string    `json:"status"`
	MaxStage        string    `json:"max_stage"`
	MaxRiskScore    int       `json:"max_risk_score"`
	ActorClass      string    `json:"actor_class"`
	EpisodeCount    int       `json:"episode_count"`
	TotalEvents     int64     `json:"total_events"`
	ObservedIPs     []string  `json:"observed_ips"`
	ConfirmedReason string    `json:"confirmed_reason"`
	LastSeen        time.Time `json:"last_seen"`
}

type CredentialRow struct {
	EventID      string    `json:"event_id"`
	Timestamp    time.Time `json:"ts"`
	SourceIP     string    `json:"source_ip"`
	Geo          string    `json:"geo"`
	Service      string    `json:"service"`
	Username     string    `json:"username"`
	Password     string    `json:"password"`
	AuthResponse string    `json:"auth_response"`
	Mechanism    string    `json:"mechanism"`
}

type CanaryRow struct {
	Name            string     `json:"name"`
	TokenKind       string     `json:"token_kind"`
	SourceNodeName  string     `json:"source_node_name"`
	SourceIP        string     `json:"source_ip"`
	TargetService   string     `json:"target_service"`
	Status          string     `json:"status"`
	HitCount        int64      `json:"hit_count"`
	LastAttackerIP  string     `json:"last_attacker_ip"`
	LastTriggeredAt *time.Time `json:"last_triggered_at,omitempty"`
}

type MITRERow struct {
	TechniqueID  string `json:"technique_id"`
	NameZH       string `json:"name_zh"`
	TacticID     string `json:"tactic_id"`
	TacticNameZH string `json:"tactic_name_zh"`
	RuleCount    int    `json:"rule_count"`
	EpisodeHits  int    `json:"episode_hits"`
	DossierHits  int    `json:"dossier_hits"`
}

type NodeRow struct {
	Name        string `json:"name"`
	Group       string `json:"group"`
	Status      string `json:"status"`
	IP          string `json:"ip"`
	Version     string `json:"version"`
	RunningPots int64  `json:"running_pots"`
	TotalPots   int64  `json:"total_pots"`
}

type ReportData struct {
	Title               string          `json:"title"`
	Period              PeriodWindow    `json:"period"`
	PreviousPeriod      *PeriodWindow   `json:"previous_period,omitempty"`
	Deltas              *PeriodDeltas   `json:"deltas,omitempty"`
	PostureSnapshotAt   *time.Time      `json:"posture_snapshot_at,omitempty"`
	Branding            Branding        `json:"branding"`
	NetworkDomainID     string          `json:"network_domain_id"`
	NetworkDomainName   string          `json:"network_domain_name"`
	GeneratedAt         time.Time       `json:"generated_at"`
	PartialData         bool            `json:"partial_data"`
	DataWarnings        []string        `json:"data_warnings"`
	KPIs                ReportKPIs      `json:"kpis"`
	EventTrends         []TrendPoint    `json:"event_trends"`
	AlertSeverity       []LabelCount    `json:"alert_severity"`
	AlertStatus         []LabelCount    `json:"alert_status"`
	EpisodeStages       []LabelCount    `json:"episode_stages"`
	ServiceDistribution []LabelCount    `json:"service_distribution"`
	TopAttackers        []AttackerRow   `json:"top_attackers"`
	TopAlerts           []AlertRow      `json:"top_alerts"`
	TopEpisodes         []EpisodeRow    `json:"top_episodes"`
	TopDossiers         []DossierRow    `json:"top_dossiers"`
	Credentials         []CredentialRow `json:"credentials"`
	TopUsernames        []LabelCount    `json:"top_usernames"`
	TopPasswords        []LabelCount    `json:"top_passwords"`
	CanarySummary       []CanaryRow     `json:"canary_summary"`
	MITRECoverage       []MITRERow      `json:"mitre_coverage"`
	NodeHealth          []NodeRow       `json:"node_health"`
	Recommendations     []string        `json:"recommendations"`
}

type CompactSummary struct {
	PeriodType          string        `json:"period_type"`
	PreviousPeriodLabel string        `json:"previous_period_label,omitempty"`
	TotalEvents         int64         `json:"total_events"`
	TotalAlerts         int64         `json:"total_alerts"`
	PendingAlerts       int64         `json:"pending_alerts"`
	EpisodeCount        int64         `json:"episode_count"`
	HighRiskEpisodes    int64         `json:"high_risk_episodes"`
	DossierCount        int64         `json:"dossier_count"`
	CredentialCount     int64         `json:"credential_count"`
	CanaryHits          int64         `json:"canary_hits"`
	OnlineNodes         int64         `json:"online_nodes"`
	TotalNodes          int64         `json:"total_nodes"`
	PartialData         bool          `json:"partial_data"`
	WarningCount        int           `json:"warning_count"`
	Deltas              *PeriodDeltas `json:"deltas,omitempty"`
}

func (d ReportData) Summary() CompactSummary {
	prevLabel := ""
	if d.PreviousPeriod != nil {
		prevLabel = d.PreviousPeriod.Label
	}
	return CompactSummary{
		PeriodType:          d.Period.PeriodType,
		PreviousPeriodLabel: prevLabel,
		TotalEvents:         d.KPIs.TotalEvents,
		TotalAlerts:         d.KPIs.TotalAlerts,
		PendingAlerts:       d.KPIs.PendingAlerts,
		EpisodeCount:        d.KPIs.EpisodeCount,
		HighRiskEpisodes:    d.KPIs.HighRiskEpisodes,
		DossierCount:        d.KPIs.DossierCount,
		CredentialCount:     d.KPIs.CredentialCount,
		CanaryHits:          d.KPIs.CanaryHits,
		OnlineNodes:         d.KPIs.OnlineNodes,
		TotalNodes:          d.KPIs.TotalNodes,
		PartialData:         d.PartialData,
		WarningCount:        len(d.DataWarnings),
		Deltas:              d.Deltas,
	}
}

func ScrubSensitive(d ReportData) ReportData {
	out := d
	if len(d.Credentials) > 0 {
		creds := make([]CredentialRow, len(d.Credentials))
		for i, c := range d.Credentials {
			if c.Password != "" {
				c.Password = MaskedValue
			}
			if c.AuthResponse != "" {
				c.AuthResponse = MaskedValue
			}
			creds[i] = c
		}
		out.Credentials = creds
	}
	if len(d.TopPasswords) > 0 {
		pw := make([]LabelCount, len(d.TopPasswords))
		for i, item := range d.TopPasswords {
			label := item.Label
			if label != "" {
				label = MaskedValue
			}
			pw[i] = LabelCount{Label: label, Count: item.Count}
		}
		out.TopPasswords = pw
	}
	return out
}

func PeriodTypeLabelZH(periodType string) string {
	switch periodType {
	case PeriodDaily:
		return "安全日报"
	case PeriodWeekly:
		return "安全周报"
	case PeriodMonthly:
		return "安全月报"
	case PeriodQuarterly:
		return "安全季报"
	case PeriodYearly:
		return "安全年报"
	case PeriodCustom:
		return "自定义周期报告"
	default:
		return "安全运营报告"
	}
}

func StageLabelZH(stage string) string {
	switch stage {
	case "recon":
		return "侦察扫描"
	case "probing":
		return "漏洞探测"
	case "credential_access":
		return "凭据窃取"
	case "lateral_pivot":
		return "横向移动"
	case "payload_staging":
		return "载荷投递"
	default:
		return stage
	}
}

func LevelLabelZH(level string) string {
	switch level {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	case "info":
		return "提示"
	default:
		return level
	}
}

func StatusLabelZH(status string) string {
	switch status {
	case "new":
		return "待处置"
	case "acked":
		return "已确认"
	case "active":
		return "活跃"
	case "closed":
		return "已结束"
	case "promoted_incident":
		return "已升格事件"
	case "confirmed":
		return "已确认"
	case "tracking":
		return "追踪中"
	case "online":
		return "在线"
	case "degraded":
		return "降级"
	case "offline":
		return "离线"
	case "triggered":
		return "已触发"
	case "revoked":
		return "已撤销"
	case "expired":
		return "已过期"
	default:
		return status
	}
}

func ActorLabelZH(actor string) string {
	switch actor {
	case "interactive_human", "human":
		return "交互式人工"
	case "headless_browser":
		return "无头浏览器"
	case "autonomous_crawler":
		return "自动化爬虫"
	case "spoofed_tool":
		return "伪造工具"
	case "mass_scanner":
		return "批量扫描器"
	default:
		return actor
	}
}
