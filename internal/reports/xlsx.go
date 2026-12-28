package reports

import (
	"encoding/xml"
	"fmt"
	"strings"
)

type xlsxWorkbook struct {
	XMLName xml.Name        `xml:"workbook"`
	Xmlns   string          `xml:"xmlns,attr"`
	XmlnsR  string          `xml:"xmlns:r,attr"`
	Sheets  []xlsxSheetMeta `xml:"sheets>sheet"`
}

type xlsxSheetMeta struct {
	Name    string `xml:"name,attr"`
	SheetID int    `xml:"sheetId,attr"`
	RID     string `xml:"r:id,attr"`
}

type xlsxWorksheet struct {
	XMLName   xml.Name `xml:"worksheet"`
	Xmlns     string   `xml:"xmlns,attr"`
	Cols      *xlsxCols `xml:"cols,omitempty"`
	SheetData xlsxData `xml:"sheetData"`
}

type xlsxCols struct {
	Col []xlsxCol `xml:"col"`
}

type xlsxCol struct {
	Min         int     `xml:"min,attr"`
	Max         int     `xml:"max,attr"`
	Width       float64 `xml:"width,attr"`
	CustomWidth int     `xml:"customWidth,attr"`
}

type xlsxData struct {
	Rows []xlsxRow `xml:"row"`
}

type xlsxRow struct {
	R     int        `xml:"r,attr"`
	Cells []xlsxCell `xml:"c"`
}

type xlsxCell struct {
	R  string  `xml:"r,attr"`
	S  int     `xml:"s,attr,omitempty"`
	T  string  `xml:"t,attr,omitempty"`
	IS *xlsxIS `xml:"is,omitempty"`
	V  string  `xml:"v,omitempty"`
}

type xlsxIS struct {
	T xlsxT `xml:"t"`
}

type xlsxT struct {
	Space string `xml:"xml:space,attr,omitempty"`
	Value string `xml:",chardata"`
}

type xlsxSheetSpec struct {
	Name   string
	Widths []float64
	Rows   [][]xlsxCellVal
	HdrRow int
}

type xlsxCellVal struct {
	IsNum bool
	Num   int64
	Text  string
	Style int
}

func strCell(s string) xlsxCellVal   { return xlsxCellVal{Text: s} }
func hdrCell(s string) xlsxCellVal   { return xlsxCellVal{Text: s, Style: 1} }
func numCell(n int64) xlsxCellVal    { return xlsxCellVal{IsNum: true, Num: n, Style: 2} }
func warnCell(s string) xlsxCellVal  { return xlsxCellVal{Text: s, Style: 3} }
func titleCell(s string) xlsxCellVal { return xlsxCellVal{Text: s, Style: 4} }

func colName(idx int) string {
	var buf [8]byte
	pos := len(buf)
	n := idx + 1
	for n > 0 {
		n--
		pos--
		buf[pos] = byte('A' + n%26)
		n /= 26
	}
	return string(buf[pos:])
}

func marshalSheet(spec xlsxSheetSpec) ([]byte, error) {
	ws := xlsxWorksheet{
		Xmlns: "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
	}
	if len(spec.Widths) > 0 {
		cols := make([]xlsxCol, 0, len(spec.Widths))
		for i, w := range spec.Widths {
			cols = append(cols, xlsxCol{Min: i + 1, Max: i + 1, Width: w, CustomWidth: 1})
		}
		ws.Cols = &xlsxCols{Col: cols}
	}
	for rIdx, rowVals := range spec.Rows {
		rNum := rIdx + 1
		cells := make([]xlsxCell, 0, len(rowVals))
		for cIdx, cv := range rowVals {
			ref := fmt.Sprintf("%s%d", colName(cIdx), rNum)
			style := cv.Style
			if style == 0 && spec.HdrRow == rNum {
				style = 1
			}
			if cv.IsNum {
				cells = append(cells, xlsxCell{R: ref, S: style, T: "n", V: fmt.Sprintf("%d", cv.Num)})
			} else {
				cells = append(cells, xlsxCell{
					R: ref,
					S: style,
					T: "inlineStr",
					IS: &xlsxIS{
						T: xlsxT{Space: "preserve", Value: neutralizeSpreadsheetCell(cv.Text)},
					},
				})
			}
		}
		ws.SheetData.Rows = append(ws.SheetData.Rows, xlsxRow{R: rNum, Cells: cells})
	}
	return marshalXML(ws)
}

const xlsxStylesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="4">
    <font><sz val="10"/><name val="Microsoft YaHei"/><family val="2"/><charset val="134"/></font>
    <font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Microsoft YaHei"/><family val="2"/><charset val="134"/></font>
    <font><b/><sz val="10"/><color rgb="FF92400E"/><name val="Microsoft YaHei"/><family val="2"/><charset val="134"/></font>
    <font><b/><sz val="13"/><color rgb="FF0F172A"/><name val="Microsoft YaHei"/><family val="2"/><charset val="134"/></font>
  </fonts>
  <fills count="4">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF1E293B"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFFFBEB"/></patternFill></fill>
  </fills>
  <borders count="2">
    <border><left/><right/><top/><bottom/><diagonal/></border>
    <border>
      <left style="thin"><color rgb="FFCBD5E1"/></left>
      <right style="thin"><color rgb="FFCBD5E1"/></right>
      <top style="thin"><color rgb="FFCBD5E1"/></top>
      <bottom style="thin"><color rgb="FFCBD5E1"/></bottom>
      <diagonal/>
    </border>
  </borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="5">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>
    <xf numFmtId="3" fontId="0" fillId="0" borderId="1" applyNumberFormat="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="2" fillId="3" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="3" fillId="0" borderId="0" applyFont="1" applyAlignment="1"><alignment vertical="center"/></xf>
  </cellXfs>
</styleSheet>
`

func RenderXLSX(data ReportData) ([]byte, error) {
	loc, _ := LoadLocation(data.Period.Timezone)
	genStr := data.GeneratedAt.In(loc).Format(displayTimeLayout) + " (" + data.Period.Timezone + ")"
	postureStr := formatPostureTime(data.PostureSnapshotAt, data.Period.Timezone)

	// Sheet 1: 概览汇总 (fixed 5 columns)
	s1Rows := [][]xlsxCellVal{
		{titleCell(data.Title)},
		{hdrCell("属性"), strCell(fmt.Sprintf("%s %s · %s", data.Branding.SystemName, data.Branding.SystemVersion, PeriodTypeLabelZH(data.Period.PeriodType)))},
		{hdrCell("统计周期"), strCell(fmt.Sprintf("%s ~ %s (%s)", data.Period.DisplayStart, data.Period.DisplayEnd, data.Period.Timezone))},
		{hdrCell("生成时间"), strCell(genStr)},
		{hdrCell("统计范围"), strCell(func() string {
			if data.NetworkDomainName != "" {
				return data.NetworkDomainName
			}
			if data.NetworkDomainID != "" {
				return data.NetworkDomainID
			}
			return "全平台"
		}())},
	}
	if postureStr != "" {
		s1Rows = append(s1Rows, []xlsxCellVal{hdrCell("实时态势快照"), strCell(postureStr)})
	}
	if data.PartialData {
		s1Rows = append(s1Rows, []xlsxCellVal{warnCell("部分数据提示"), warnCell(strings.Join(data.DataWarnings, "；"))})
	}
	if data.Deltas != nil {
		label := data.Deltas.Label
		if data.PreviousPeriod != nil {
			label += " (" + data.PreviousPeriod.Label + ")"
		}
		s1Rows = append(s1Rows,
			[]xlsxCellVal{},
			[]xlsxCellVal{hdrCell("核心指标"), hdrCell("本期数值"), hdrCell("上期数值"), hdrCell("变化量"), hdrCell("说明 (" + label + ")")},
			[]xlsxCellVal{strCell("攻击事件总数"), numCell(data.KPIs.TotalEvents), numCell(data.Deltas.TotalEvents.Previous), numCell(data.Deltas.TotalEvents.Delta), strCell(formatKPIDeltaShort(data.Deltas.TotalEvents))},
			[]xlsxCellVal{strCell("告警总数"), numCell(data.KPIs.TotalAlerts), numCell(data.Deltas.TotalAlerts.Previous), numCell(data.Deltas.TotalAlerts.Delta), strCell(formatKPIDeltaShort(data.Deltas.TotalAlerts))},
			[]xlsxCellVal{strCell("待处置告警"), numCell(data.KPIs.PendingAlerts), numCell(data.Deltas.PendingAlerts.Previous), numCell(data.Deltas.PendingAlerts.Delta), strCell("status=new")},
			[]xlsxCellVal{strCell("严重/高危待处置"), numCell(data.KPIs.UrgentAlerts), strCell("-"), strCell("-"), strCell("critical/high 且未处置")},
			[]xlsxCellVal{strCell("攻击事件链总数"), numCell(data.KPIs.EpisodeCount), numCell(data.Deltas.EpisodeCount.Previous), numCell(data.Deltas.EpisodeCount.Delta), strCell(formatKPIDeltaShort(data.Deltas.EpisodeCount))},
			[]xlsxCellVal{strCell("高风险事件链"), numCell(data.KPIs.HighRiskEpisodes), numCell(data.Deltas.HighRiskEpisodes.Previous), numCell(data.Deltas.HighRiskEpisodes.Delta), strCell("risk_score >= 70")},
			[]xlsxCellVal{strCell("攻击者档案总数"), numCell(data.KPIs.DossierCount), numCell(data.Deltas.DossierCount.Previous), numCell(data.Deltas.DossierCount.Delta), strCell(formatKPIDeltaShort(data.Deltas.DossierCount))},
			[]xlsxCellVal{strCell("捕获凭据尝试"), numCell(data.KPIs.CredentialCount), numCell(data.Deltas.CredentialCount.Previous), numCell(data.Deltas.CredentialCount.Delta), strCell("敏感字段默认脱敏")},
		)
	} else {
		s1Rows = append(s1Rows,
			[]xlsxCellVal{},
			[]xlsxCellVal{hdrCell("核心指标"), hdrCell("数值"), hdrCell("说明")},
			[]xlsxCellVal{strCell("攻击事件总数"), numCell(data.KPIs.TotalEvents), strCell("全周期真实落库事件")},
			[]xlsxCellVal{strCell("告警总数"), numCell(data.KPIs.TotalAlerts), strCell("本周期产生告警")},
			[]xlsxCellVal{strCell("待处置告警"), numCell(data.KPIs.PendingAlerts), strCell("status=new")},
			[]xlsxCellVal{strCell("严重/高危待处置"), numCell(data.KPIs.UrgentAlerts), strCell("critical/high 且未处置")},
			[]xlsxCellVal{strCell("攻击事件链总数"), numCell(data.KPIs.EpisodeCount), strCell("含活跃与历史结束")},
			[]xlsxCellVal{strCell("高风险事件链"), numCell(data.KPIs.HighRiskEpisodes), strCell("risk_score >= 70")},
			[]xlsxCellVal{strCell("攻击者档案总数"), numCell(data.KPIs.DossierCount), strCell("非归档档案")},
			[]xlsxCellVal{strCell("捕获凭据尝试"), numCell(data.KPIs.CredentialCount), strCell("敏感字段默认脱敏")},
		)
	}
	s1Rows = append(s1Rows,
		[]xlsxCellVal{strCell("蜜饵累计命中"), numCell(data.KPIs.CanaryHits), strCell(fmt.Sprintf("历史累计命中；本周期新触发 %d 个令牌", data.KPIs.CanaryPeriodTriggered))},
		[]xlsxCellVal{strCell("在线节点数"), numCell(data.KPIs.OnlineNodes), strCell(fmt.Sprintf("总节点 %d（实时快照）", data.KPIs.TotalNodes))},
		[]xlsxCellVal{strCell("运行蜜罐数"), numCell(data.KPIs.RunningPots), strCell(fmt.Sprintf("总蜜罐 %d（实时快照）", data.KPIs.TotalPots))},
		[]xlsxCellVal{strCell("诱饵数量"), numCell(data.KPIs.DecoyCount), strCell("实时快照")},
		[]xlsxCellVal{strCell("暗网活跃租约"), numCell(data.KPIs.DarkIPActiveLeases), strCell("实时快照")},
		[]xlsxCellVal{strCell("启用 BGP 对等体"), numCell(data.KPIs.BGPPeersEnabled), strCell("实时快照")},
		[]xlsxCellVal{strCell("ATT&CK 已覆盖技术"), numCell(data.KPIs.MITRECoveredTechniques), strCell(fmt.Sprintf("总技术 %d", data.KPIs.MITRETotalTechniques))},
	)
	if len(data.AlertSeverity) > 0 || len(data.AlertStatus) > 0 || len(data.EpisodeStages) > 0 || len(data.ServiceDistribution) > 0 {
		s1Rows = append(s1Rows, []xlsxCellVal{}, []xlsxCellVal{hdrCell("分布维度"), hdrCell("分类"), hdrCell("数量")})
		for _, item := range data.AlertSeverity {
			s1Rows = append(s1Rows, []xlsxCellVal{strCell("告警级别"), strCell(LevelLabelZH(item.Label)), numCell(item.Count)})
		}
		for _, item := range data.AlertStatus {
			s1Rows = append(s1Rows, []xlsxCellVal{strCell("告警状态"), strCell(StatusLabelZH(item.Label)), numCell(item.Count)})
		}
		for _, item := range data.EpisodeStages {
			s1Rows = append(s1Rows, []xlsxCellVal{strCell("攻击链阶段"), strCell(StageLabelZH(item.Label)), numCell(item.Count)})
		}
		for _, item := range data.ServiceDistribution {
			s1Rows = append(s1Rows, []xlsxCellVal{strCell("受攻击服务"), strCell(item.Label), numCell(item.Count)})
		}
	}
	if len(data.EventTrends) > 0 {
		s1Rows = append(s1Rows, []xlsxCellVal{}, []xlsxCellVal{hdrCell("日期"), hdrCell("事件数量")})
		for _, pt := range data.EventTrends {
			s1Rows = append(s1Rows, []xlsxCellVal{strCell(pt.Day), numCell(pt.Count)})
		}
	}
	if len(data.Recommendations) > 0 {
		s1Rows = append(s1Rows, []xlsxCellVal{}, []xlsxCellVal{hdrCell("运维处置建议")})
		for _, rec := range data.Recommendations {
			s1Rows = append(s1Rows, []xlsxCellVal{strCell(rec)})
		}
	}

	// Sheet 2: 告警明细 (8 cols)
	s2Rows := [][]xlsxCellVal{{hdrCell("时间"), hdrCell("级别"), hdrCell("状态"), hdrCell("标题"), hdrCell("来源 IP"), hdrCell("服务"), hdrCell("节点"), hdrCell("规则 ID")}}
	for _, a := range data.TopAlerts {
		node := a.NodeName
		if node == "" {
			node = a.NodeID
		}
		s2Rows = append(s2Rows, []xlsxCellVal{
			strCell(a.CreatedAt.In(loc).Format(displayTimeLayout)),
			strCell(LevelLabelZH(a.Level)),
			strCell(StatusLabelZH(a.Status)),
			strCell(a.Title),
			strCell(a.SourceIP),
			strCell(a.Service),
			strCell(node),
			strCell(a.RuleID),
		})
	}

	// Sheet 3: 攻击事件 (12 cols)
	s3Rows := [][]xlsxCellVal{{hdrCell("来源 IP"), hdrCell("阶段"), hdrCell("状态"), hdrCell("风险分"), hdrCell("行为主体"), hdrCell("原始事件数"), hdrCell("告警数"), hdrCell("涉及服务数"), hdrCell("涉及目标数"), hdrCell("ATT&CK 技术"), hdrCell("首次发现"), hdrCell("最近活跃")}}
	for _, e := range data.TopEpisodes {
		s3Rows = append(s3Rows, []xlsxCellVal{
			strCell(e.SourceIP),
			strCell(StageLabelZH(e.Stage)),
			strCell(StatusLabelZH(e.Status)),
			numCell(int64(e.RiskScore)),
			strCell(ActorLabelZH(e.ActorClass)),
			numCell(e.RawEventCount),
			numCell(int64(e.AlertCount)),
			numCell(int64(e.DistinctServices)),
			numCell(int64(e.DistinctTargets)),
			strCell(strings.Join(e.MITRETechniques, ", ")),
			strCell(e.FirstSeen.In(loc).Format(displayTimeLayout)),
			strCell(e.LastSeen.In(loc).Format(displayTimeLayout)),
		})
	}

	// Sheet 4: 攻击源排行 (8 cols — separated from TopDossiers to fix mixed 8/9-col layout)
	s4Rows := [][]xlsxCellVal{{hdrCell("来源 IP"), hdrCell("地理位置"), hdrCell("事件总数"), hdrCell("涉及节点"), hdrCell("涉及服务"), hdrCell("涉及蜜罐"), hdrCell("首次发现"), hdrCell("最近活跃")}}
	for _, a := range data.TopAttackers {
		s4Rows = append(s4Rows, []xlsxCellVal{
			strCell(a.SourceIP),
			strCell(a.Geo),
			numCell(a.EventCount),
			numCell(a.NodeCount),
			numCell(a.ServiceCount),
			numCell(a.PotCount),
			strCell(a.FirstSeen.In(loc).Format(displayTimeLayout)),
			strCell(a.LastSeen.In(loc).Format(displayTimeLayout)),
		})
	}

	// Sheet 5: 捕获凭据 (8 cols — index preserved for compatibility)
	s5Rows := [][]xlsxCellVal{{hdrCell("时间"), hdrCell("来源 IP"), hdrCell("地理位置"), hdrCell("服务"), hdrCell("用户名"), hdrCell("密码"), hdrCell("认证响应"), hdrCell("认证机制")}}
	for _, c := range data.Credentials {
		s5Rows = append(s5Rows, []xlsxCellVal{
			strCell(c.Timestamp.In(loc).Format(displayTimeLayout)),
			strCell(c.SourceIP),
			strCell(c.Geo),
			strCell(c.Service),
			strCell(c.Username),
			strCell(c.Password),
			strCell(c.AuthResponse),
			strCell(c.Mechanism),
		})
	}

	// Sheet 6: ATT&CK 覆盖 (7 cols)
	s6Rows := [][]xlsxCellVal{{hdrCell("技术编号"), hdrCell("技术名称"), hdrCell("战术编号"), hdrCell("战术名称"), hdrCell("规则数"), hdrCell("事件链命中"), hdrCell("档案命中")}}
	for _, m := range data.MITRECoverage {
		s6Rows = append(s6Rows, []xlsxCellVal{
			strCell(m.TechniqueID),
			strCell(m.NameZH),
			strCell(m.TacticID),
			strCell(m.TacticNameZH),
			numCell(int64(m.RuleCount)),
			numCell(int64(m.EpisodeHits)),
			numCell(int64(m.DossierHits)),
		})
	}

	// Sheet 7: 攻击者画像 (9 cols — exact width parity)
	s7Rows := [][]xlsxCellVal{{hdrCell("档案 ID"), hdrCell("状态"), hdrCell("最高阶段"), hdrCell("最高风险分"), hdrCell("主体"), hdrCell("事件链数"), hdrCell("总事件数"), hdrCell("关联 IP"), hdrCell("确认依据")}}
	for _, d := range data.TopDossiers {
		s7Rows = append(s7Rows, []xlsxCellVal{
			strCell(d.ID),
			strCell(StatusLabelZH(d.Status)),
			strCell(StageLabelZH(d.MaxStage)),
			numCell(int64(d.MaxRiskScore)),
			strCell(ActorLabelZH(d.ActorClass)),
			numCell(int64(d.EpisodeCount)),
			numCell(d.TotalEvents),
			strCell(strings.Join(d.ObservedIPs, ", ")),
			strCell(d.ConfirmedReason),
		})
	}

	// Sheet 8: 凭据统计 (3 cols)
	s8Rows := [][]xlsxCellVal{{hdrCell("类别"), hdrCell("值（口令默认脱敏）"), hdrCell("出现次数")}}
	for _, u := range data.TopUsernames {
		s8Rows = append(s8Rows, []xlsxCellVal{strCell("高频用户名"), strCell(u.Label), numCell(u.Count)})
	}
	for _, p := range data.TopPasswords {
		s8Rows = append(s8Rows, []xlsxCellVal{strCell("高频口令"), strCell(p.Label), numCell(p.Count)})
	}

	// Sheet 9: 蜜饵追踪 (9 cols)
	s9Rows := [][]xlsxCellVal{{hdrCell("名称"), hdrCell("类型"), hdrCell("投放节点"), hdrCell("来源 IP"), hdrCell("目标服务"), hdrCell("状态"), hdrCell("累计命中（历史全量）"), hdrCell("最近攻击源"), hdrCell("最近触发时间")}}
	for _, c := range data.CanarySummary {
		trig := "-"
		if c.LastTriggeredAt != nil && !c.LastTriggeredAt.IsZero() {
			trig = c.LastTriggeredAt.In(loc).Format(displayTimeLayout)
		}
		s9Rows = append(s9Rows, []xlsxCellVal{
			strCell(c.Name),
			strCell(c.TokenKind),
			strCell(c.SourceNodeName),
			strCell(c.SourceIP),
			strCell(c.TargetService),
			strCell(StatusLabelZH(c.Status)),
			numCell(c.HitCount),
			strCell(c.LastAttackerIP),
			strCell(trig),
		})
	}

	// Sheet 10: 节点健康 (7 cols)
	s10Rows := [][]xlsxCellVal{{hdrCell("节点名称"), hdrCell("分组"), hdrCell("状态"), hdrCell("IP"), hdrCell("版本"), hdrCell("运行蜜罐"), hdrCell("蜜罐总数")}}
	for _, n := range data.NodeHealth {
		s10Rows = append(s10Rows, []xlsxCellVal{
			strCell(n.Name),
			strCell(n.Group),
			strCell(StatusLabelZH(n.Status)),
			strCell(n.IP),
			strCell(n.Version),
			numCell(n.RunningPots),
			numCell(n.TotalPots),
		})
	}

	sheets := []xlsxSheetSpec{
		{Name: "概览汇总", Widths: []float64{26, 16, 16, 14, 38}, Rows: s1Rows},
		{Name: "告警明细", Widths: []float64{20, 10, 10, 38, 18, 14, 18, 28}, Rows: s2Rows, HdrRow: 1},
		{Name: "攻击事件", Widths: []float64{18, 14, 12, 10, 14, 12, 10, 12, 12, 24, 20, 20}, Rows: s3Rows, HdrRow: 1},
		{Name: "攻击源排行", Widths: []float64{18, 22, 12, 10, 10, 10, 20, 20}, Rows: s4Rows, HdrRow: 1},
		{Name: "捕获凭据", Widths: []float64{20, 18, 18, 18, 20, 20, 24, 16}, Rows: s5Rows, HdrRow: 1},
		{Name: "ATT&CK 覆盖", Widths: []float64{14, 28, 12, 18, 10, 12, 10}, Rows: s6Rows, HdrRow: 1},
		{Name: "攻击者画像", Widths: []float64{30, 12, 14, 12, 14, 10, 12, 26, 28}, Rows: s7Rows, HdrRow: 1},
		{Name: "凭据统计", Widths: []float64{16, 30, 12}, Rows: s8Rows, HdrRow: 1},
		{Name: "蜜饵追踪", Widths: []float64{24, 14, 18, 16, 14, 10, 18, 18, 20}, Rows: s9Rows, HdrRow: 1},
		{Name: "节点健康", Widths: []float64{24, 16, 12, 18, 14, 12, 12}, Rows: s10Rows, HdrRow: 1},
	}

	entries := make([]zipEntry, 0, len(sheets)+5)
	overrides := []ooxmlOverride{
		{PartName: "/xl/workbook.xml", ContentType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"},
		{PartName: "/xl/styles.xml", ContentType: "application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"},
	}
	wbSheets := make([]xlsxSheetMeta, 0, len(sheets))
	wbRels := []ooxmlRel{
		{ID: fmt.Sprintf("rId%d", len(sheets)+1), Type: "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles", Target: "styles.xml"},
	}

	for i, spec := range sheets {
		idx := i + 1
		part := fmt.Sprintf("worksheets/sheet%d.xml", idx)
		sheetXML, err := marshalSheet(spec)
		if err != nil {
			return nil, err
		}
		entries = append(entries, zipEntry{"xl/" + part, sheetXML})
		overrides = append(overrides, ooxmlOverride{
			PartName:    "/xl/" + part,
			ContentType: "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml",
		})
		rid := fmt.Sprintf("rId%d", idx)
		wbSheets = append(wbSheets, xlsxSheetMeta{Name: spec.Name, SheetID: idx, RID: rid})
		wbRels = append(wbRels, ooxmlRel{
			ID:     rid,
			Type:   "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet",
			Target: part,
		})
	}

	wbXML, err := marshalXML(xlsxWorkbook{
		Xmlns:  "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
		XmlnsR: "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
		Sheets: wbSheets,
	})
	if err != nil {
		return nil, err
	}
	wbRelsXML, err := marshalXML(ooxmlRels{
		Xmlns:         "http://schemas.openxmlformats.org/package/2006/relationships",
		Relationships: wbRels,
	})
	if err != nil {
		return nil, err
	}
	contentTypesXML, err := marshalXML(ooxmlTypes{
		Xmlns: "http://schemas.openxmlformats.org/package/2006/content-types",
		Defaults: []ooxmlDefault{
			{Extension: "rels", ContentType: "application/vnd.openxmlformats-package.relationships+xml"},
			{Extension: "xml", ContentType: "application/xml"},
		},
		Overrides: overrides,
	})
	if err != nil {
		return nil, err
	}
	rootRelsXML, err := marshalXML(ooxmlRels{
		Xmlns: "http://schemas.openxmlformats.org/package/2006/relationships",
		Relationships: []ooxmlRel{
			{ID: "rId1", Type: "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument", Target: "xl/workbook.xml"},
		},
	})
	if err != nil {
		return nil, err
	}

	entries = append(entries,
		zipEntry{"[Content_Types].xml", contentTypesXML},
		zipEntry{"_rels/.rels", rootRelsXML},
		zipEntry{"xl/workbook.xml", wbXML},
		zipEntry{"xl/_rels/workbook.xml.rels", wbRelsXML},
		zipEntry{"xl/styles.xml", []byte(xlsxStylesXML)},
	)
	return buildZip(entries)
}
