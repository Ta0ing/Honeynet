package reports

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
	"time"
)

type svgBar struct {
	Label   string
	Display string
	Count   int64
	X       int
	Y       int
	W       int
	H       int
	Color   string
}

type htmlViewModel struct {
	Data              ReportData
	PeriodLabelZH     string
	GeneratedAtStr    string
	PostureAtStr      string
	AccentColor       string
	HeroGradientEnd   string
	LogoDataURL       template.URL
	TrendTitle        string
	TrendBars         []svgBar
	TrendWidth        int
	SeverityBars      []svgBar
	StatusBars        []svgBar
	StageBars         []svgBar
	ServiceBars       []svgBar
	CoveragePct       string
	DeltaLabel        string
	DeltaEvents       string
	DeltaAlerts       string
	DeltaEpisodes     string
	DeltaDossiers     string
	DeltaCredentials  string
	HasDeltas         bool
}

var htmlReportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"levelZH":  LevelLabelZH,
	"stageZH":  StageLabelZH,
	"statusZH": StatusLabelZH,
	"actorZH":  ActorLabelZH,
	"joinStr":  func(items []string) string { return strings.Join(items, ", ") },
	"fmtTime": func(t time.Time, tz string) string {
		if t.IsZero() {
			return "-"
		}
		loc, _ := LoadLocation(tz)
		return t.In(loc).Format(displayTimeLayout)
	},
	"fmtTimePtr": func(t *time.Time, tz string) string {
		if t == nil || t.IsZero() {
			return "-"
		}
		loc, _ := LoadLocation(tz)
		return t.In(loc).Format(displayTimeLayout)
	},
	"add1": func(i int) int { return i + 1 },
	"levelBadgeClass": func(level string) string {
		switch level {
		case "critical":
			return "badge badge-critical"
		case "high":
			return "badge badge-high"
		case "medium":
			return "badge badge-medium"
		case "low":
			return "badge badge-low"
		default:
			return "badge"
		}
	},
}).Parse(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Data.Title}}</title>
<style>
  :root {
    --ink: #0f172a;
    --muted: #475569;
    --line: #e2e8f0;
    --bg: #f8fafc;
    --card: #ffffff;
    --accent: {{.AccentColor}};
    --accent-soft: #fef2f2;
    --warn-bg: #fffbeb;
    --warn-border: #f59e0b;
    --warn-text: #92400e;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans CJK SC", "Source Han Sans SC", "WenQuanYi Micro Hei", system-ui, -apple-system, sans-serif;
    color: var(--ink);
    background: var(--bg);
    line-height: 1.5;
    font-size: 13px;
  }
  .page { max-width: 1080px; margin: 0 auto; padding: 24px 28px 40px; }
  .hero {
    background: linear-gradient(135deg, #111827 0%, #1e293b 65%, {{.HeroGradientEnd}} 100%);
    color: #ffffff;
    padding: 28px 32px;
    border-radius: 12px;
    margin-bottom: 18px;
  }
  .hero-brand { display: flex; align-items: center; gap: 10px; font-size: 12px; letter-spacing: 0.08em; text-transform: uppercase; opacity: 0.88; margin-bottom: 6px; }
  .hero-logo { height: 22px; max-width: 120px; object-fit: contain; border-radius: 4px; background: rgba(255,255,255,0.92); padding: 2px 4px; }
  .hero h1 { margin: 0 0 10px; font-size: 24px; font-weight: 700; }
  .hero-meta { display: flex; flex-wrap: wrap; gap: 18px; font-size: 12px; opacity: 0.92; }
  .warn-box {
    background: var(--warn-bg);
    border: 1px solid var(--warn-border);
    border-left: 4px solid var(--warn-border);
    color: var(--warn-text);
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 18px;
  }
  .warn-box ul { margin: 6px 0 0 18px; padding: 0; }
  .toc {
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 14px 18px;
    margin-bottom: 20px;
  }
  .toc-title { font-weight: 700; font-size: 13px; margin-bottom: 8px; color: var(--ink); }
  .toc-links { display: flex; flex-wrap: wrap; gap: 8px 16px; }
  .toc-links a { color: var(--accent); text-decoration: none; font-size: 12px; }
  .toc-links a:hover { text-decoration: underline; }
  section {
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 18px 20px;
    margin-bottom: 18px;
    break-inside: avoid;
  }
  section h2 {
    margin: 0 0 14px;
    font-size: 16px;
    padding-bottom: 8px;
    border-bottom: 2px solid var(--accent-soft);
    display: flex;
    align-items: center;
    gap: 8px;
  }
  section h2::before { content: ""; width: 4px; height: 16px; background: var(--accent); border-radius: 2px; display: inline-block; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
  .kpi-card {
    border: 1px solid var(--line);
    border-top: 3px solid var(--accent);
    border-radius: 8px;
    padding: 12px 14px;
    background: #fcfcfd;
  }
  .kpi-label { font-size: 11px; color: var(--muted); }
  .kpi-value { font-size: 22px; font-weight: 700; margin-top: 4px; color: var(--ink); font-variant-numeric: tabular-nums; }
  .kpi-sub { font-size: 11px; color: var(--muted); margin-top: 2px; }
  .kpi-delta { font-size: 11px; color: var(--accent); margin-top: 3px; font-variant-numeric: tabular-nums; }
  .chart-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
  .two-col { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; margin-bottom: 14px; }
  .chart-box { border: 1px solid var(--line); border-radius: 8px; padding: 12px; background: #fcfcfd; }
  .chart-box h3 { margin: 0 0 8px; font-size: 13px; color: var(--ink); }
  .chart-empty { color: var(--muted); font-size: 12px; padding: 24px 0; text-align: center; }
  .section-note { font-size: 11px; color: var(--muted); margin: -6px 0 10px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th { background: #f1f5f9; color: #334155; font-weight: 600; text-align: left; padding: 8px 10px; border-bottom: 1px solid #cbd5e1; white-space: nowrap; }
  td { padding: 7px 10px; border-bottom: 1px solid var(--line); vertical-align: top; word-break: break-word; }
  tr:last-child td { border-bottom: none; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 11px; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .badge { display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; background: #e2e8f0; color: #334155; }
  .badge-critical { background: #fee2e2; color: #991b1b; }
  .badge-high { background: #ffedd5; color: #9a3412; }
  .badge-medium { background: #fef3c7; color: #92400e; }
  .badge-low { background: #dcfce7; color: #166534; }
  .rec-list { margin: 0; padding-left: 20px; }
  .rec-list li { margin-bottom: 6px; }
  .empty { color: var(--muted); font-size: 12px; padding: 12px 0; }
  footer { text-align: center; color: var(--muted); font-size: 11px; margin-top: 22px; padding-top: 12px; border-top: 1px solid var(--line); }
  @media (max-width: 760px) { .kpi-grid, .chart-grid, .two-col { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @page { size: A4; margin: 12mm; }
  @media print {
    body { background: #ffffff; font-size: 11px; }
    .page { max-width: none; padding: 0; }
    .hero { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    section { break-inside: auto; page-break-inside: auto; }
    tr, .kpi-card, .chart-box { break-inside: avoid; page-break-inside: avoid; }
    .toc { break-after: auto; }
  }
</style>
</head>
<body>
<div class="page">
  <header class="hero">
    <div class="hero-brand">{{if .LogoDataURL}}<img class="hero-logo" src="{{.LogoDataURL}}" alt="logo">{{end}}<span>{{.Data.Branding.SystemName}} · {{.Data.Branding.SystemVersion}} · {{.PeriodLabelZH}}</span></div>
    <h1>{{.Data.Title}}</h1>
    <div class="hero-meta">
      <span>统计周期：{{.Data.Period.DisplayStart}} ~ {{.Data.Period.DisplayEnd}} ({{.Data.Period.Timezone}})</span>
      <span>生成时间：{{.GeneratedAtStr}}</span>
      {{if .Data.NetworkDomainName}}<span>网络域：{{.Data.NetworkDomainName}}</span>{{else if .Data.NetworkDomainID}}<span>网络域 ID：{{.Data.NetworkDomainID}}</span>{{else}}<span>范围：全平台</span>{{end}}
    </div>
  </header>

  {{if .Data.PartialData}}
  <div class="warn-box">
    <strong>部分数据提示：</strong>本次报告生成时存在子查询受限、采样或列表截断，缺失指标未以 0 伪造，请结合以下说明审阅：
    <ul>{{range .Data.DataWarnings}}<li>{{.}}</li>{{end}}</ul>
  </div>
  {{end}}

  <nav class="toc" aria-label="报告目录">
    <div class="toc-title">报告目录</div>
    <div class="toc-links">
      <a href="#sec-overview">1. 概览摘要</a>
      <a href="#sec-trends">2. 趋势与分布</a>
      <a href="#sec-alerts">3. 重点告警</a>
      <a href="#sec-episodes">4. 攻击事件链</a>
      <a href="#sec-dossiers">5. 攻击者画像与来源</a>
      <a href="#sec-credentials">6. 捕获凭据</a>
      <a href="#sec-canaries">7. 蜜饵追踪</a>
      <a href="#sec-mitre">8. ATT&amp;CK 覆盖</a>
      <a href="#sec-nodes">9. 节点健康与建议</a>
    </div>
  </nav>

  <section id="sec-overview">
    <h2>1. 概览摘要</h2>
    {{if .HasDeltas}}<div class="section-note">对比基准：{{.DeltaLabel}}{{if .Data.PreviousPeriod}}（{{.Data.PreviousPeriod.Label}}）{{end}}</div>{{end}}
    <div class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">攻击事件总数</div><div class="kpi-value">{{.Data.KPIs.TotalEvents}}</div><div class="kpi-sub">覆盖全周期真实落库数据</div>{{if .HasDeltas}}<div class="kpi-delta">{{.DeltaEvents}}</div>{{end}}</div>
      <div class="kpi-card"><div class="kpi-label">告警总数</div><div class="kpi-value">{{.Data.KPIs.TotalAlerts}}</div><div class="kpi-sub">待处置 {{.Data.KPIs.PendingAlerts}} · 严重/高危待处置 {{.Data.KPIs.UrgentAlerts}}</div>{{if .HasDeltas}}<div class="kpi-delta">{{.DeltaAlerts}}</div>{{end}}</div>
      <div class="kpi-card"><div class="kpi-label">攻击事件链</div><div class="kpi-value">{{.Data.KPIs.EpisodeCount}}</div><div class="kpi-sub">活跃 {{.Data.KPIs.ActiveEpisodes}} · 高风险 {{.Data.KPIs.HighRiskEpisodes}}</div>{{if .HasDeltas}}<div class="kpi-delta">{{.DeltaEpisodes}}</div>{{end}}</div>
      <div class="kpi-card"><div class="kpi-label">攻击者档案</div><div class="kpi-value">{{.Data.KPIs.DossierCount}}</div><div class="kpi-sub">已确认 {{.Data.KPIs.ConfirmedDossiers}} · 事件档案 {{.Data.KPIs.IncidentCount}}</div>{{if .HasDeltas}}<div class="kpi-delta">{{.DeltaDossiers}}</div>{{end}}</div>
      <div class="kpi-card"><div class="kpi-label">捕获凭据尝试</div><div class="kpi-value">{{.Data.KPIs.CredentialCount}}</div><div class="kpi-sub">口令默认脱敏保护</div>{{if .HasDeltas}}<div class="kpi-delta">{{.DeltaCredentials}}</div>{{end}}</div>
      <div class="kpi-card"><div class="kpi-label">蜜饵累计命中</div><div class="kpi-value">{{.Data.KPIs.CanaryHits}}</div><div class="kpi-sub">令牌 {{.Data.KPIs.CanaryCount}} · 本周期触发 {{.Data.KPIs.CanaryPeriodTriggered}} · 诱饵 {{.Data.KPIs.DecoyCount}}</div></div>
      <div class="kpi-card"><div class="kpi-label">节点与蜜罐健康</div><div class="kpi-value">{{.Data.KPIs.OnlineNodes}} / {{.Data.KPIs.TotalNodes}}</div><div class="kpi-sub">运行蜜罐 {{.Data.KPIs.RunningPots}} / {{.Data.KPIs.TotalPots}}{{if .PostureAtStr}}（实时快照）{{end}}</div></div>
      <div class="kpi-card"><div class="kpi-label">ATT&amp;CK 技术覆盖</div><div class="kpi-value">{{.Data.KPIs.MITRECoveredTechniques}} / {{.Data.KPIs.MITRETotalTechniques}}</div><div class="kpi-sub">覆盖率 {{.CoveragePct}} · 暗网租约 {{.Data.KPIs.DarkIPActiveLeases}} · BGP {{.Data.KPIs.BGPPeersEnabled}}</div></div>
    </div>
  </section>

  <section id="sec-trends">
    <h2>2. 趋势与分布</h2>
    <div class="chart-grid">
      <div class="chart-box">
        <h3>{{.TrendTitle}}</h3>
        {{if .TrendBars}}
        <svg viewBox="0 0 {{.TrendWidth}} 190" width="100%" height="190" role="img" aria-label="事件趋势柱状图">
          <line x1="28" y1="152" x2="{{.TrendWidth}}" y2="152" stroke="#cbd5e1" stroke-width="1"/>
          {{range .TrendBars}}
          <rect x="{{.X}}" y="{{.Y}}" width="{{.W}}" height="{{.H}}" rx="2" fill="{{.Color}}"/>
          {{if .Display}}<text x="{{.X}}" y="170" font-size="9" fill="#475569">{{.Display}}</text>{{end}}
          {{end}}
        </svg>
        {{else}}<div class="chart-empty">当前周期无趋势数据</div>{{end}}
      </div>
      <div class="chart-box">
        <h3>告警级别与状态分布</h3>
        {{if .SeverityBars}}
        <svg viewBox="0 0 420 140" width="100%" height="140" role="img" aria-label="告警级别分布">
          {{range .SeverityBars}}
          <text x="4" y="{{.Y}}" font-size="11" fill="#334155">{{.Label}}</text>
          <rect x="86" y="{{.H}}" width="{{.W}}" height="16" rx="3" fill="{{.Color}}"/>
          <text x="94" y="{{.Y}}" font-size="11" fill="#0f172a">{{.Display}}</text>
          {{end}}
        </svg>
        {{else}}<div class="chart-empty">当前周期无告警分布数据</div>{{end}}
        {{if .StatusBars}}
        <div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:6px;">
          {{range .StatusBars}}<span class="badge">{{.Label}}: {{.Display}}</span>{{end}}
        </div>
        {{end}}
      </div>
      <div class="chart-box">
        <h3>攻击链阶段分布</h3>
        {{if .StageBars}}
        <svg viewBox="0 0 420 175" width="100%" height="175" role="img" aria-label="攻击链阶段分布">
          {{range .StageBars}}
          <text x="4" y="{{.Y}}" font-size="11" fill="#334155">{{.Label}}</text>
          <rect x="86" y="{{.H}}" width="{{.W}}" height="18" rx="3" fill="{{.Color}}"/>
          <text x="94" y="{{.Y}}" font-size="11" fill="#0f172a">{{.Display}}</text>
          {{end}}
        </svg>
        {{else}}<div class="chart-empty">当前周期无攻击事件链</div>{{end}}
      </div>
      <div class="chart-box">
        <h3>受攻击服务分布</h3>
        {{if .ServiceBars}}
        <svg viewBox="0 0 420 175" width="100%" height="175" role="img" aria-label="受攻击服务分布">
          {{range .ServiceBars}}
          <text x="4" y="{{.Y}}" font-size="11" fill="#334155">{{.Label}}</text>
          <rect x="116" y="{{.H}}" width="{{.W}}" height="16" rx="3" fill="{{.Color}}"/>
          <text x="124" y="{{.Y}}" font-size="10" fill="#0f172a">{{.Display}}</text>
          {{end}}
        </svg>
        {{else}}<div class="chart-empty">当前周期无服务分布数据</div>{{end}}
      </div>
    </div>
  </section>

  <section id="sec-alerts">
    <h2>3. 重点告警（共 {{.Data.KPIs.TotalAlerts}} 条，展示 Top {{len .Data.TopAlerts}} 条）</h2>
    {{if .Data.TopAlerts}}
    <table>
      <thead><tr><th>时间</th><th>级别</th><th>状态</th><th>标题</th><th>来源 IP</th><th>服务</th><th>节点</th></tr></thead>
      <tbody>
      {{range .Data.TopAlerts}}
      <tr>
        <td class="mono">{{fmtTime .CreatedAt $.Data.Period.Timezone}}</td>
        <td><span class="{{levelBadgeClass .Level}}">{{levelZH .Level}}</span></td>
        <td>{{statusZH .Status}}</td>
        <td>{{.Title}}</td>
        <td class="mono">{{.SourceIP}}</td>
        <td>{{.Service}}</td>
        <td>{{if .NodeName}}{{.NodeName}}{{else}}{{.NodeID}}{{end}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}<div class="empty">本周期暂无告警记录</div>{{end}}
  </section>

  <section id="sec-episodes">
    <h2>4. 攻击事件链（共 {{.Data.KPIs.EpisodeCount}} 条，展示 Top {{len .Data.TopEpisodes}} 条）</h2>
    {{if .Data.TopEpisodes}}
    <table>
      <thead><tr><th>来源 IP</th><th>阶段</th><th>状态</th><th class="num">风险分</th><th>行为主体</th><th class="num">事件数</th><th class="num">目标数</th><th>ATT&amp;CK 技术</th><th>最近活跃</th></tr></thead>
      <tbody>
      {{range .Data.TopEpisodes}}
      <tr>
        <td class="mono">{{.SourceIP}}</td>
        <td>{{stageZH .Stage}}</td>
        <td>{{statusZH .Status}}</td>
        <td class="num">{{.RiskScore}}</td>
        <td>{{actorZH .ActorClass}}</td>
        <td class="num">{{.RawEventCount}}</td>
        <td class="num">{{.DistinctTargets}}</td>
        <td class="mono">{{joinStr .MITRETechniques}}</td>
        <td class="mono">{{fmtTime .LastSeen $.Data.Period.Timezone}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}<div class="empty">本周期暂无收敛的攻击事件链</div>{{end}}
  </section>

  <section id="sec-dossiers">
    <h2>5. 攻击者画像与来源排行</h2>
    <h3 style="margin:0 0 8px;font-size:13px;">攻击源排行（Top {{len .Data.TopAttackers}}）</h3>
    {{if .Data.TopAttackers}}
    <table style="margin-bottom:14px;">
      <thead><tr><th>#</th><th>来源 IP</th><th>地理位置</th><th class="num">事件数</th><th class="num">涉及节点</th><th class="num">涉及服务</th><th>最近活跃</th></tr></thead>
      <tbody>
      {{range $idx, $item := .Data.TopAttackers}}
      <tr>
        <td class="num">{{add1 $idx}}</td>
        <td class="mono">{{$item.SourceIP}}</td>
        <td>{{if $item.Geo}}{{$item.Geo}}{{else}}-{{end}}</td>
        <td class="num">{{$item.EventCount}}</td>
        <td class="num">{{$item.NodeCount}}</td>
        <td class="num">{{$item.ServiceCount}}</td>
        <td class="mono">{{fmtTime $item.LastSeen $.Data.Period.Timezone}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}<div class="empty">本周期暂无攻击源排行数据</div>{{end}}

    <h3 style="margin:12px 0 8px;font-size:13px;">攻击者档案（共 {{.Data.KPIs.DossierCount}} 份，展示 Top {{len .Data.TopDossiers}} 份）</h3>
    {{if .Data.TopDossiers}}
    <table>
      <thead><tr><th>档案 ID</th><th>状态</th><th>最高阶段</th><th class="num">最高风险</th><th>主体</th><th class="num">事件链</th><th class="num">总事件</th><th>关联 IP</th><th>最近活跃</th></tr></thead>
      <tbody>
      {{range .Data.TopDossiers}}
      <tr>
        <td class="mono">{{.ID}}</td>
        <td>{{statusZH .Status}}</td>
        <td>{{stageZH .MaxStage}}</td>
        <td class="num">{{.MaxRiskScore}}</td>
        <td>{{actorZH .ActorClass}}</td>
        <td class="num">{{.EpisodeCount}}</td>
        <td class="num">{{.TotalEvents}}</td>
        <td class="mono">{{joinStr .ObservedIPs}}</td>
        <td class="mono">{{fmtTime .LastSeen $.Data.Period.Timezone}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}<div class="empty">本周期暂无攻击者档案</div>{{end}}
  </section>

  <section id="sec-credentials">
    <h2>6. 捕获凭据（共 {{.Data.KPIs.CredentialCount}} 条，展示 {{len .Data.Credentials}} 条）</h2>
    {{if or .Data.TopUsernames .Data.TopPasswords}}
    <div class="two-col">
      <div>
        <h3 style="margin:0 0 6px;font-size:13px;">高频用户名 Top {{len .Data.TopUsernames}}</h3>
        {{if .Data.TopUsernames}}
        <table>
          <thead><tr><th>用户名</th><th class="num">次数</th></tr></thead>
          <tbody>{{range .Data.TopUsernames}}<tr><td class="mono">{{.Label}}</td><td class="num">{{.Count}}</td></tr>{{end}}</tbody>
        </table>
        {{else}}<div class="empty">暂无数据</div>{{end}}
      </div>
      <div>
        <h3 style="margin:0 0 6px;font-size:13px;">高频口令 Top {{len .Data.TopPasswords}}</h3>
        {{if .Data.TopPasswords}}
        <table>
          <thead><tr><th>口令（默认脱敏）</th><th class="num">次数</th></tr></thead>
          <tbody>{{range .Data.TopPasswords}}<tr><td class="mono">{{.Label}}</td><td class="num">{{.Count}}</td></tr>{{end}}</tbody>
        </table>
        {{else}}<div class="empty">暂无数据</div>{{end}}
      </div>
    </div>
    {{end}}
    {{if .Data.Credentials}}
    <table>
      <thead><tr><th>时间</th><th>来源 IP</th><th>服务</th><th>用户名</th><th>密码 / 凭据</th><th>认证机制</th></tr></thead>
      <tbody>
      {{range .Data.Credentials}}
      <tr>
        <td class="mono">{{fmtTime .Timestamp $.Data.Period.Timezone}}</td>
        <td class="mono">{{.SourceIP}}</td>
        <td>{{.Service}}</td>
        <td class="mono">{{.Username}}</td>
        <td class="mono">{{if .Password}}{{.Password}}{{else if .AuthResponse}}{{.AuthResponse}}{{else}}-{{end}}</td>
        <td>{{.Mechanism}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}<div class="empty">本周期暂无捕获凭据记录</div>{{end}}
  </section>

  <section id="sec-canaries">
    <h2>7. 蜜饵追踪（令牌 {{.Data.KPIs.CanaryCount}}，历史累计命中 {{.Data.KPIs.CanaryHits}}，本周期触发 {{.Data.KPIs.CanaryPeriodTriggered}} 个令牌）</h2>
    <div class="section-note">说明：蜜饵令牌仅存储累计命中次数与最近触发时间；本周期触发数按 last_triggered_at 落在统计窗口内计算。</div>
    {{if .Data.CanarySummary}}
    <table>
      <thead><tr><th>名称</th><th>类型</th><th>投放节点</th><th>目标服务</th><th>状态</th><th class="num">累计命中</th><th>最近攻击源</th><th>最近触发</th></tr></thead>
      <tbody>
      {{range .Data.CanarySummary}}
      <tr>
        <td>{{.Name}}</td>
        <td>{{.TokenKind}}</td>
        <td>{{.SourceNodeName}}</td>
        <td>{{.TargetService}}</td>
        <td>{{statusZH .Status}}</td>
        <td class="num">{{.HitCount}}</td>
        <td class="mono">{{if .LastAttackerIP}}{{.LastAttackerIP}}{{else}}-{{end}}</td>
        <td class="mono">{{fmtTimePtr .LastTriggeredAt $.Data.Period.Timezone}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}<div class="empty">当前范围暂无蜜饵追踪令牌</div>{{end}}
  </section>

  <section id="sec-mitre">
    <h2>8. MITRE ATT&amp;CK 覆盖（{{.Data.KPIs.MITRECoveredTechniques}} / {{.Data.KPIs.MITRETotalTechniques}}）</h2>
    {{if .Data.MITRECoverage}}
    <table>
      <thead><tr><th>技术编号</th><th>技术名称</th><th>战术</th><th class="num">规则数</th><th class="num">事件链命中</th><th class="num">档案命中</th></tr></thead>
      <tbody>
      {{range .Data.MITRECoverage}}
      <tr>
        <td class="mono">{{.TechniqueID}}</td>
        <td>{{.NameZH}}</td>
        <td>{{.TacticNameZH}}</td>
        <td class="num">{{.RuleCount}}</td>
        <td class="num">{{.EpisodeHits}}</td>
        <td class="num">{{.DossierHits}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}<div class="empty">当前无已覆盖的 ATT&amp;CK 技术映射</div>{{end}}
  </section>

  <section id="sec-nodes">
    <h2>9. 节点健康与处置建议</h2>
    {{if .PostureAtStr}}<div class="section-note">实时态势快照时间：{{.PostureAtStr}}（节点、蜜罐、诱饵、暗网租约与 BGP 状态反映生成时刻现状）</div>{{end}}
    {{if .Data.NodeHealth}}
    <table>
      <thead><tr><th>节点名称</th><th>分组</th><th>状态</th><th>IP</th><th>版本</th><th class="num">蜜罐运行</th></tr></thead>
      <tbody>
      {{range .Data.NodeHealth}}
      <tr>
        <td>{{.Name}}</td>
        <td>{{.Group}}</td>
        <td>{{statusZH .Status}}</td>
        <td class="mono">{{.IP}}</td>
        <td class="mono">{{.Version}}</td>
        <td class="num">{{.RunningPots}} / {{.TotalPots}}</td>
      </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}<div class="empty">当前暂无注册节点</div>{{end}}
    <h3 style="margin:16px 0 8px;font-size:14px;">运维处置建议</h3>
    <ul class="rec-list">
      {{range .Data.Recommendations}}<li>{{.}}</li>{{end}}
    </ul>
  </section>

  <footer>{{.Data.Branding.Copyright}} · {{.Data.Branding.SystemName}} {{.Data.Branding.SystemVersion}} · 本报告仅基于平台真实落库数据自动生成</footer>
</div>
</body>
</html>
`))

func RenderHTML(data ReportData) ([]byte, error) {
	loc, _ := LoadLocation(data.Period.Timezone)
	accent := normalizeAccentColor(data.Branding.AccentColor)
	r, g, b := accentRGB(accent)
	heroEnd := fmt.Sprintf("#%02x%02x%02x", int(r*170), int(g*170), int(b*170))

	vm := htmlViewModel{
		Data:            data,
		PeriodLabelZH:   PeriodTypeLabelZH(data.Period.PeriodType),
		GeneratedAtStr:  data.GeneratedAt.In(loc).Format(displayTimeLayout) + " (" + data.Period.Timezone + ")",
		PostureAtStr:    formatPostureTime(data.PostureSnapshotAt, data.Period.Timezone),
		AccentColor:     accent,
		HeroGradientEnd: heroEnd,
		TrendWidth:      420,
	}
	logo := strings.TrimSpace(data.Branding.SystemLogoURL)
	if strings.HasPrefix(logo, "https://") || strings.HasPrefix(logo, "data:image/") {
		vm.LogoDataURL = template.URL(logo)
	}
	if data.Deltas != nil {
		vm.HasDeltas = true
		vm.DeltaLabel = data.Deltas.Label
		vm.DeltaEvents = formatKPIDeltaShort(data.Deltas.TotalEvents)
		vm.DeltaAlerts = formatKPIDeltaShort(data.Deltas.TotalAlerts)
		vm.DeltaEpisodes = formatKPIDeltaShort(data.Deltas.EpisodeCount)
		vm.DeltaDossiers = formatKPIDeltaShort(data.Deltas.DossierCount)
		vm.DeltaCredentials = formatKPIDeltaShort(data.Deltas.CredentialCount)
	}
	if data.KPIs.MITRETotalTechniques > 0 {
		pct := float64(data.KPIs.MITRECoveredTechniques) * 100 / float64(data.KPIs.MITRETotalTechniques)
		vm.CoveragePct = fmt.Sprintf("%.1f%%", pct)
	} else {
		vm.CoveragePct = "0.0%"
	}

	trendPts, granularity := downsampleTrends(data.EventTrends, 100)
	vm.TrendTitle = fmt.Sprintf("事件趋势（%s）", granularity)
	if n := len(trendPts); n > 0 {
		maxVal := int64(1)
		for _, pt := range trendPts {
			if pt.Count > maxVal {
				maxVal = pt.Count
			}
		}
		plotW := 380
		barW := plotW/n - 2
		if barW < 2 {
			barW = 2
		}
		if barW > 28 {
			barW = 28
		}
		step := 1
		if n > 8 {
			step = (n + 6) / 7
		}
		for i, pt := range trendPts {
			x := 32 + (i*plotW)/n
			h := int((pt.Count * 126) / maxVal)
			if pt.Count > 0 && h < 3 {
				h = 3
			}
			disp := ""
			if i == 0 || i == n-1 || i%step == 0 {
				if len(pt.Day) >= 10 {
					disp = pt.Day[5:]
				} else {
					disp = pt.Day
				}
			}
			vm.TrendBars = append(vm.TrendBars, svgBar{
				Label:   pt.Day,
				Display: disp,
				Count:   pt.Count,
				X:       x,
				Y:       152 - h,
				W:       barW,
				H:       h,
				Color:   accent,
			})
		}
	}

	vm.SeverityBars = buildHorizBars(data.AlertSeverity, LevelLabelZH, 260, map[string]string{
		"critical": accent, "high": "#ea580c", "medium": "#d97706", "low": "#16a34a", "info": "#64748b",
	}, "#475569", 5)
	for _, st := range data.AlertStatus {
		vm.StatusBars = append(vm.StatusBars, svgBar{
			Label:   StatusLabelZH(st.Label),
			Display: fmt.Sprintf("%d", st.Count),
			Count:   st.Count,
		})
	}
	vm.StageBars = buildHorizBars(data.EpisodeStages, StageLabelZH, 260, map[string]string{
		"recon": "#64748b", "probing": "#0284c7", "credential_access": "#d97706", "lateral_pivot": "#ea580c", "payload_staging": accent,
	}, "#0f172a", 5)
	vm.ServiceBars = buildHorizBars(data.ServiceDistribution, func(s string) string { return truncateRunes(s, 10) }, 230, nil, "#1e293b", 6)

	var buf bytes.Buffer
	if err := htmlReportTmpl.Execute(&buf, vm); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildHorizBars(items []LabelCount, labelFn func(string) string, maxW int, palette map[string]string, fallbackColor string, maxItems int) []svgBar {
	if len(items) == 0 {
		return nil
	}
	if len(items) > maxItems {
		items = items[:maxItems]
	}
	maxVal := int64(1)
	for _, it := range items {
		if it.Count > maxVal {
			maxVal = it.Count
		}
	}
	out := make([]svgBar, 0, len(items))
	for i, it := range items {
		w := int((it.Count * int64(maxW)) / maxVal)
		if it.Count > 0 && w < 4 {
			w = 4
		}
		color := fallbackColor
		if palette != nil {
			if c, ok := palette[it.Label]; ok {
				color = c
			}
		}
		rowY := 12 + i*25
		out = append(out, svgBar{
			Label:   labelFn(it.Label),
			Display: fmt.Sprintf("%d", it.Count),
			Count:   it.Count,
			W:       w,
			H:       rowY,      // rect y
			Y:       rowY + 12, // text baseline y
			Color:   color,
		})
	}
	return out
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
