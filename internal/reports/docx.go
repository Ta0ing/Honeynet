package reports

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
)

type ooxmlTypes struct {
	XMLName   xml.Name        `xml:"Types"`
	Xmlns     string          `xml:"xmlns,attr"`
	Defaults  []ooxmlDefault  `xml:"Default"`
	Overrides []ooxmlOverride `xml:"Override"`
}

type ooxmlDefault struct {
	Extension   string `xml:"Extension,attr"`
	ContentType string `xml:"ContentType,attr"`
}

type ooxmlOverride struct {
	PartName    string `xml:"PartName,attr"`
	ContentType string `xml:"ContentType,attr"`
}

type ooxmlRels struct {
	XMLName       xml.Name   `xml:"Relationships"`
	Xmlns         string     `xml:"xmlns,attr"`
	Relationships []ooxmlRel `xml:"Relationship"`
}

type ooxmlRel struct {
	ID     string `xml:"Id,attr"`
	Type   string `xml:"Type,attr"`
	Target string `xml:"Target,attr"`
}

type docxStyles struct {
	XMLName     xml.Name        `xml:"w:styles"`
	XmlnsW      string          `xml:"xmlns:w,attr"`
	DocDefaults docxDocDefaults `xml:"w:docDefaults"`
	Styles      []docxStyle     `xml:"w:style"`
}

type docxDocDefaults struct {
	RPrDefault struct {
		RPr docxRPr `xml:"w:rPr"`
	} `xml:"w:rPrDefault"`
}

type docxStyle struct {
	Type    string    `xml:"w:type,attr"`
	StyleID string    `xml:"w:styleId,attr"`
	Default string    `xml:"w:default,attr,omitempty"`
	Name    docxVal   `xml:"w:name"`
	PPr     *docxPPr  `xml:"w:pPr,omitempty"`
	RPr     *docxRPr  `xml:"w:rPr,omitempty"`
	TblPr   *docxTblP `xml:"w:tblPr,omitempty"`
}

type docxDocument struct {
	XMLName xml.Name `xml:"w:document"`
	XmlnsW  string   `xml:"xmlns:w,attr"`
	XmlnsR  string   `xml:"xmlns:r,attr"`
	Body    docxBody `xml:"w:body"`
}

type docxBody struct {
	Elements []any      `xml:",any"`
	SectPr   docxSectPr `xml:"w:sectPr"`
}

type docxSectPr struct {
	HeaderRef *docxHeaderFooterRef `xml:"w:headerReference,omitempty"`
	FooterRef *docxHeaderFooterRef `xml:"w:footerReference,omitempty"`
	PgSz      docxPgSz             `xml:"w:pgSz"`
	PgMar     docxPgMar            `xml:"w:pgMar"`
}

type docxHeaderFooterRef struct {
	Type string `xml:"w:type,attr"`
	RID  string `xml:"r:id,attr"`
}

type docxPgSz struct {
	W int `xml:"w:w,attr"`
	H int `xml:"w:h,attr"`
}

type docxPgMar struct {
	Top    int `xml:"w:top,attr"`
	Right  int `xml:"w:right,attr"`
	Bottom int `xml:"w:bottom,attr"`
	Left   int `xml:"w:left,attr"`
	Header int `xml:"w:header,attr"`
	Footer int `xml:"w:footer,attr"`
}

type docxHeader struct {
	XMLName xml.Name `xml:"w:hdr"`
	XmlnsW  string   `xml:"xmlns:w,attr"`
	P       []docxP  `xml:"w:p"`
}

type docxFooter struct {
	XMLName xml.Name `xml:"w:ftr"`
	XmlnsW  string   `xml:"xmlns:w,attr"`
	P       []docxP  `xml:"w:p"`
}

type docxP struct {
	XMLName xml.Name `xml:"w:p"`
	PPr     *docxPPr `xml:"w:pPr,omitempty"`
	Runs    []docxR  `xml:"w:r"`
}

type docxPPr struct {
	PStyle  *docxVal     `xml:"w:pStyle,omitempty"`
	Spacing *docxSpacing `xml:"w:spacing,omitempty"`
	Shd     *docxShd     `xml:"w:shd,omitempty"`
	PBdr    *docxPBdr    `xml:"w:pBdr,omitempty"`
	JC      *docxVal     `xml:"w:jc,omitempty"`
}

type docxSpacing struct {
	Before int `xml:"w:before,attr,omitempty"`
	After  int `xml:"w:after,attr,omitempty"`
	Line   int `xml:"w:line,attr,omitempty"`
}

type docxPBdr struct {
	Bottom *docxBorder `xml:"w:bottom,omitempty"`
	Left   *docxBorder `xml:"w:left,omitempty"`
}

type docxR struct {
	RPr  *docxRPr `xml:"w:rPr,omitempty"`
	Text docxT    `xml:"w:t"`
}

type docxRPr struct {
	RFonts *docxFonts `xml:"w:rFonts,omitempty"`
	Bold   *struct{}  `xml:"w:b,omitempty"`
	Color  *docxVal   `xml:"w:color,omitempty"`
	Sz     *docxVal   `xml:"w:sz,omitempty"`
	SzCs   *docxVal   `xml:"w:szCs,omitempty"`
}

type docxFonts struct {
	ASCII    string `xml:"w:ascii,attr,omitempty"`
	HAnsi    string `xml:"w:hAnsi,attr,omitempty"`
	EastAsia string `xml:"w:eastAsia,attr,omitempty"`
	Cs       string `xml:"w:cs,attr,omitempty"`
}

type docxT struct {
	Space string `xml:"xml:space,attr,omitempty"`
	Value string `xml:",chardata"`
}

type docxVal struct {
	Val string `xml:"w:val,attr"`
}

type docxTbl struct {
	XMLName xml.Name   `xml:"w:tbl"`
	TblPr   docxTblP   `xml:"w:tblPr"`
	Rows    []docxTblR `xml:"w:tr"`
}

type docxTblP struct {
	TblStyle   *docxVal     `xml:"w:tblStyle,omitempty"`
	TblW       *docxTblW    `xml:"w:tblW,omitempty"`
	TblBorders *docxBorders `xml:"w:tblBorders,omitempty"`
}

type docxTblW struct {
	W    int    `xml:"w:w,attr"`
	Type string `xml:"w:type,attr"`
}

type docxBorders struct {
	Top     *docxBorder `xml:"w:top,omitempty"`
	Left    *docxBorder `xml:"w:left,omitempty"`
	Bottom  *docxBorder `xml:"w:bottom,omitempty"`
	Right   *docxBorder `xml:"w:right,omitempty"`
	InsideH *docxBorder `xml:"w:insideH,omitempty"`
	InsideV *docxBorder `xml:"w:insideV,omitempty"`
}

type docxBorder struct {
	Val   string `xml:"w:val,attr"`
	Sz    int    `xml:"w:sz,attr"`
	Space int    `xml:"w:space,attr"`
	Color string `xml:"w:color,attr"`
}

type docxTblR struct {
	TrPr  *docxTrPr  `xml:"w:trPr,omitempty"`
	Cells []docxTblC `xml:"w:tc"`
}

type docxTrPr struct {
	TblHeader *struct{} `xml:"w:tblHeader,omitempty"`
}

type docxTblC struct {
	TcPr *docxTcPr `xml:"w:tcPr,omitempty"`
	P    []docxP   `xml:"w:p"`
}

type docxTcPr struct {
	Shd   *docxShd   `xml:"w:shd,omitempty"`
	TcMar *docxTcMar `xml:"w:tcMar,omitempty"`
}

type docxShd struct {
	Val   string `xml:"w:val,attr"`
	Color string `xml:"w:color,attr"`
	Fill  string `xml:"w:fill,attr"`
}

type docxTcMar struct {
	Top    *docxMarCell `xml:"w:top,omitempty"`
	Bottom *docxMarCell `xml:"w:bottom,omitempty"`
	Left   *docxMarCell `xml:"w:left,omitempty"`
	Right  *docxMarCell `xml:"w:right,omitempty"`
}

type docxMarCell struct {
	W    int    `xml:"w:w,attr"`
	Type string `xml:"w:type,attr"`
}

const docxFontTableXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:fonts xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:font w:name="SimSun">
    <w:altName w:val="Noto Sans CJK SC"/>
    <w:charset w:val="86"/>
    <w:family w:val="roman"/>
  </w:font>
  <w:font w:name="Microsoft YaHei">
    <w:altName w:val="PingFang SC"/>
    <w:charset w:val="86"/>
    <w:family w:val="swiss"/>
  </w:font>
  <w:font w:name="Noto Sans CJK SC">
    <w:altName w:val="WenQuanYi Micro Hei"/>
    <w:charset w:val="86"/>
    <w:family w:val="swiss"/>
  </w:font>
</w:fonts>
`

func cjkDocxFonts() *docxFonts {
	return &docxFonts{ASCII: "Calibri", HAnsi: "Calibri", EastAsia: "SimSun", Cs: "Microsoft YaHei"}
}

func docxPara(text, style string, sizeHalfPt int, bold bool, color string) docxP {
	var ppr *docxPPr
	if style != "" {
		ppr = &docxPPr{PStyle: &docxVal{Val: style}, Spacing: &docxSpacing{Before: 120, After: 60}}
	} else {
		ppr = &docxPPr{Spacing: &docxSpacing{After: 40}}
	}
	rpr := &docxRPr{RFonts: cjkDocxFonts()}
	if bold {
		rpr.Bold = &struct{}{}
	}
	if sizeHalfPt > 0 {
		sz := fmt.Sprintf("%d", sizeHalfPt)
		rpr.Sz = &docxVal{Val: sz}
		rpr.SzCs = &docxVal{Val: sz}
	}
	if color != "" {
		rpr.Color = &docxVal{Val: color}
	}
	return docxP{
		PPr: ppr,
		Runs: []docxR{{
			RPr:  rpr,
			Text: docxT{Space: "preserve", Value: sanitizeXMLText(text, false)},
		}},
	}
}

func docxTable(headers []string, rows [][]string) docxTbl {
	bdr := &docxBorder{Val: "single", Sz: 4, Space: 0, Color: "CBD5E1"}
	cellMar := &docxTcMar{
		Top:    &docxMarCell{W: 70, Type: "dxa"},
		Bottom: &docxMarCell{W: 70, Type: "dxa"},
		Left:   &docxMarCell{W: 90, Type: "dxa"},
		Right:  &docxMarCell{W: 90, Type: "dxa"},
	}
	tbl := docxTbl{
		TblPr: docxTblP{
			TblStyle: &docxVal{Val: "TableGrid"},
			TblW:     &docxTblW{W: 5000, Type: "pct"},
			TblBorders: &docxBorders{
				Top: bdr, Left: bdr, Bottom: bdr, Right: bdr, InsideH: bdr, InsideV: bdr,
			},
		},
	}
	hCells := make([]docxTblC, 0, len(headers))
	for _, h := range headers {
		p := docxPara(h, "", 18, true, "FFFFFF")
		p.PPr = &docxPPr{Spacing: &docxSpacing{After: 0}}
		hCells = append(hCells, docxTblC{
			TcPr: &docxTcPr{Shd: &docxShd{Val: "clear", Color: "auto", Fill: "1E293B"}, TcMar: cellMar},
			P:    []docxP{p},
		})
	}
	tbl.Rows = append(tbl.Rows, docxTblR{TrPr: &docxTrPr{TblHeader: &struct{}{}}, Cells: hCells})
	for rIdx, row := range rows {
		fill := "FFFFFF"
		if rIdx%2 == 1 {
			fill = "F8FAFC"
		}
		cells := make([]docxTblC, 0, len(headers))
		for cIdx := range headers {
			val := ""
			if cIdx < len(row) {
				val = row[cIdx]
			}
			p := docxPara(val, "", 17, false, "0F172A")
			p.PPr = &docxPPr{Spacing: &docxSpacing{After: 0}}
			cells = append(cells, docxTblC{
				TcPr: &docxTcPr{Shd: &docxShd{Val: "clear", Color: "auto", Fill: fill}, TcMar: cellMar},
				P:    []docxP{p},
			})
		}
		tbl.Rows = append(tbl.Rows, docxTblR{Cells: cells})
	}
	return tbl
}

func RenderDOCX(data ReportData) ([]byte, error) {
	loc, _ := LoadLocation(data.Period.Timezone)
	genStr := data.GeneratedAt.In(loc).Format(displayTimeLayout) + " (" + data.Period.Timezone + ")"
	accent := accentHexNoHash(data.Branding.AccentColor)

	stylesXML, err := marshalXML(docxStyles{
		XmlnsW: "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
		DocDefaults: docxDocDefaults{
			RPrDefault: struct {
				RPr docxRPr `xml:"w:rPr"`
			}{
				RPr: docxRPr{RFonts: cjkDocxFonts(), Sz: &docxVal{Val: "20"}, SzCs: &docxVal{Val: "20"}},
			},
		},
		Styles: []docxStyle{
			{Type: "paragraph", StyleID: "Normal", Default: "1", Name: docxVal{Val: "Normal"}, RPr: &docxRPr{RFonts: cjkDocxFonts(), Sz: &docxVal{Val: "20"}, SzCs: &docxVal{Val: "20"}}},
			{Type: "paragraph", StyleID: "Heading1", Name: docxVal{Val: "heading 1"}, PPr: &docxPPr{Spacing: &docxSpacing{Before: 240, After: 100}, PBdr: &docxPBdr{Bottom: &docxBorder{Val: "single", Sz: 12, Space: 4, Color: accent}}}, RPr: &docxRPr{RFonts: cjkDocxFonts(), Bold: &struct{}{}, Sz: &docxVal{Val: "32"}, SzCs: &docxVal{Val: "32"}, Color: &docxVal{Val: "0F172A"}}},
			{Type: "paragraph", StyleID: "Heading2", Name: docxVal{Val: "heading 2"}, PPr: &docxPPr{Spacing: &docxSpacing{Before: 200, After: 80}}, RPr: &docxRPr{RFonts: cjkDocxFonts(), Bold: &struct{}{}, Sz: &docxVal{Val: "24"}, SzCs: &docxVal{Val: "24"}, Color: &docxVal{Val: accent}}},
			{Type: "table", StyleID: "TableGrid", Name: docxVal{Val: "Table Grid"}, TblPr: &docxTblP{TblW: &docxTblW{W: 5000, Type: "pct"}}},
		},
	})
	if err != nil {
		return nil, err
	}

	elements := make([]any, 0, 96)
	elements = append(elements,
		docxPara(fmt.Sprintf("%s %s · %s", data.Branding.SystemName, data.Branding.SystemVersion, PeriodTypeLabelZH(data.Period.PeriodType)), "", 20, true, accent),
		docxPara(data.Title, "Heading1", 34, true, "0F172A"),
		docxPara(fmt.Sprintf("统计周期：%s ~ %s (%s)    生成时间：%s", data.Period.DisplayStart, data.Period.DisplayEnd, data.Period.Timezone, genStr), "", 18, false, "475569"),
	)
	if data.NetworkDomainName != "" {
		elements = append(elements, docxPara("统计范围：网络域 "+data.NetworkDomainName, "", 18, false, "475569"))
	} else if data.NetworkDomainID != "" {
		elements = append(elements, docxPara("统计范围：网络域 ID "+data.NetworkDomainID, "", 18, false, "475569"))
	} else {
		elements = append(elements, docxPara("统计范围：全平台", "", 18, false, "475569"))
	}
	if data.PartialData {
		warnP := docxPara("部分数据提示："+strings.Join(data.DataWarnings, "；"), "", 18, true, "92400E")
		warnP.PPr = &docxPPr{
			Shd:     &docxShd{Val: "clear", Color: "auto", Fill: "FFFBEB"},
			PBdr:    &docxPBdr{Left: &docxBorder{Val: "single", Sz: 18, Space: 6, Color: "F59E0B"}},
			Spacing: &docxSpacing{Before: 100, After: 100},
		}
		elements = append(elements, warnP)
	}

	elements = append(elements, docxPara("1. 概览摘要", "Heading2", 24, true, accent))
	if data.Deltas != nil {
		label := data.Deltas.Label
		if data.PreviousPeriod != nil {
			label += "（" + data.PreviousPeriod.Label + "）"
		}
		elements = append(elements, docxPara("对比基准："+label, "", 17, false, "475569"))
		elements = append(elements, docxTable([]string{"核心指标", "本期数值", "上期数值", "变化量 / 比例"}, [][]string{
			{"攻击事件总数", fmt.Sprintf("%d", data.KPIs.TotalEvents), fmt.Sprintf("%d", data.Deltas.TotalEvents.Previous), formatKPIDeltaShort(data.Deltas.TotalEvents)},
			{"告警总数", fmt.Sprintf("%d", data.KPIs.TotalAlerts), fmt.Sprintf("%d", data.Deltas.TotalAlerts.Previous), formatKPIDeltaShort(data.Deltas.TotalAlerts)},
			{"待处置告警", fmt.Sprintf("%d", data.KPIs.PendingAlerts), fmt.Sprintf("%d", data.Deltas.PendingAlerts.Previous), formatKPIDeltaShort(data.Deltas.PendingAlerts)},
			{"攻击事件链", fmt.Sprintf("%d", data.KPIs.EpisodeCount), fmt.Sprintf("%d", data.Deltas.EpisodeCount.Previous), formatKPIDeltaShort(data.Deltas.EpisodeCount)},
			{"高风险事件链 (≥70)", fmt.Sprintf("%d", data.KPIs.HighRiskEpisodes), fmt.Sprintf("%d", data.Deltas.HighRiskEpisodes.Previous), formatKPIDeltaShort(data.Deltas.HighRiskEpisodes)},
			{"攻击者档案", fmt.Sprintf("%d", data.KPIs.DossierCount), fmt.Sprintf("%d", data.Deltas.DossierCount.Previous), formatKPIDeltaShort(data.Deltas.DossierCount)},
			{"捕获凭据尝试", fmt.Sprintf("%d", data.KPIs.CredentialCount), fmt.Sprintf("%d", data.Deltas.CredentialCount.Previous), formatKPIDeltaShort(data.Deltas.CredentialCount)},
			{"蜜饵累计命中 / 本期触发令牌", fmt.Sprintf("%d / %d", data.KPIs.CanaryHits, data.KPIs.CanaryPeriodTriggered), "-", "累计计数"},
			{"在线节点 / 总数", fmt.Sprintf("%d / %d", data.KPIs.OnlineNodes, data.KPIs.TotalNodes), "-", "实时态势"},
			{"运行蜜罐 / 总数", fmt.Sprintf("%d / %d", data.KPIs.RunningPots, data.KPIs.TotalPots), "-", "实时态势"},
			{"ATT&CK 技术覆盖", fmt.Sprintf("%d / %d", data.KPIs.MITRECoveredTechniques, data.KPIs.MITRETotalTechniques), "-", fmt.Sprintf("暗网租约 %d / BGP %d", data.KPIs.DarkIPActiveLeases, data.KPIs.BGPPeersEnabled)},
		}))
	} else {
		kpiRows := [][]string{
			{"攻击事件总数", fmt.Sprintf("%d", data.KPIs.TotalEvents), "告警总数", fmt.Sprintf("%d", data.KPIs.TotalAlerts)},
			{"待处置告警", fmt.Sprintf("%d", data.KPIs.PendingAlerts), "严重/高危待处置", fmt.Sprintf("%d", data.KPIs.UrgentAlerts)},
			{"攻击事件链", fmt.Sprintf("%d", data.KPIs.EpisodeCount), "高风险事件链 (≥70)", fmt.Sprintf("%d", data.KPIs.HighRiskEpisodes)},
			{"攻击者档案", fmt.Sprintf("%d", data.KPIs.DossierCount), "已确认档案", fmt.Sprintf("%d", data.KPIs.ConfirmedDossiers)},
			{"捕获凭据尝试", fmt.Sprintf("%d", data.KPIs.CredentialCount), "蜜饵累计命中 / 本期触发", fmt.Sprintf("%d / %d", data.KPIs.CanaryHits, data.KPIs.CanaryPeriodTriggered)},
			{"在线节点 / 总数", fmt.Sprintf("%d / %d", data.KPIs.OnlineNodes, data.KPIs.TotalNodes), "运行蜜罐 / 总数", fmt.Sprintf("%d / %d", data.KPIs.RunningPots, data.KPIs.TotalPots)},
			{"ATT&CK 技术覆盖", fmt.Sprintf("%d / %d", data.KPIs.MITRECoveredTechniques, data.KPIs.MITRETotalTechniques), "暗网活跃租约 / BGP", fmt.Sprintf("%d / %d", data.KPIs.DarkIPActiveLeases, data.KPIs.BGPPeersEnabled)},
		}
		elements = append(elements, docxTable([]string{"核心指标", "数值", "核心指标", "数值"}, kpiRows))
	}

	elements = append(elements, docxPara("2. 趋势与分布", "Heading2", 24, true, accent))
	if len(data.EventTrends) > 0 {
		pts, granularity := downsampleTrends(data.EventTrends, 45)
		elements = append(elements, docxPara(fmt.Sprintf("事件趋势（%s）：", granularity), "", 18, true, "334155"))
		rows := make([][]string, 0, len(pts))
		for _, pt := range pts {
			rows = append(rows, []string{pt.Day, fmt.Sprintf("%d", pt.Count)})
		}
		elements = append(elements, docxTable([]string{"时间桶", "事件数"}, rows))
	}
	if len(data.AlertSeverity) > 0 {
		elements = append(elements, docxPara("告警级别与状态分布：", "", 18, true, "334155"))
		rows := [][]string{}
		for _, s := range data.AlertSeverity {
			rows = append(rows, []string{"告警级别", LevelLabelZH(s.Label), fmt.Sprintf("%d", s.Count)})
		}
		for _, s := range data.AlertStatus {
			rows = append(rows, []string{"告警状态", StatusLabelZH(s.Label), fmt.Sprintf("%d", s.Count)})
		}
		elements = append(elements, docxTable([]string{"维度", "分类", "数量"}, rows))
	}
	if len(data.EpisodeStages) > 0 {
		rows := make([][]string, 0, len(data.EpisodeStages))
		for _, s := range data.EpisodeStages {
			rows = append(rows, []string{StageLabelZH(s.Label), fmt.Sprintf("%d", s.Count)})
		}
		elements = append(elements, docxPara("攻击链阶段分布：", "", 18, true, "334155"))
		elements = append(elements, docxTable([]string{"阶段", "事件链数"}, rows))
	}
	if len(data.ServiceDistribution) > 0 {
		rows := make([][]string, 0, len(data.ServiceDistribution))
		for _, s := range data.ServiceDistribution {
			rows = append(rows, []string{s.Label, fmt.Sprintf("%d", s.Count)})
		}
		elements = append(elements, docxPara("受攻击服务分布：", "", 18, true, "334155"))
		elements = append(elements, docxTable([]string{"服务", "事件数"}, rows))
	}

	elements = append(elements, docxPara("3. 重点告警", "Heading2", 24, true, accent))
	if len(data.TopAlerts) > 0 {
		rows := make([][]string, 0, len(data.TopAlerts))
		for _, a := range data.TopAlerts {
			node := a.NodeName
			if node == "" {
				node = a.NodeID
			}
			rows = append(rows, []string{a.CreatedAt.In(loc).Format(displayTimeLayout), LevelLabelZH(a.Level), StatusLabelZH(a.Status), a.Title, a.SourceIP, a.Service, node})
		}
		elements = append(elements, docxTable([]string{"时间", "级别", "状态", "标题", "来源 IP", "服务", "节点"}, rows))
	} else {
		elements = append(elements, docxPara("本周期暂无告警记录。", "", 18, false, "64748B"))
	}

	elements = append(elements, docxPara("4. 攻击事件链", "Heading2", 24, true, accent))
	if len(data.TopEpisodes) > 0 {
		rows := make([][]string, 0, len(data.TopEpisodes))
		for _, e := range data.TopEpisodes {
			rows = append(rows, []string{e.SourceIP, StageLabelZH(e.Stage), StatusLabelZH(e.Status), fmt.Sprintf("%d", e.RiskScore), ActorLabelZH(e.ActorClass), fmt.Sprintf("%d", e.RawEventCount), strings.Join(e.MITRETechniques, ", ")})
		}
		elements = append(elements, docxTable([]string{"来源 IP", "阶段", "状态", "风险分", "主体", "事件数", "ATT&CK"}, rows))
	} else {
		elements = append(elements, docxPara("本周期暂无收敛的攻击事件链。", "", 18, false, "64748B"))
	}

	elements = append(elements, docxPara("5. 攻击者画像与来源排行", "Heading2", 24, true, accent))
	if len(data.TopAttackers) > 0 {
		rows := make([][]string, 0, len(data.TopAttackers))
		for _, a := range data.TopAttackers {
			rows = append(rows, []string{a.SourceIP, a.Geo, fmt.Sprintf("%d", a.EventCount), fmt.Sprintf("%d", a.NodeCount), fmt.Sprintf("%d", a.ServiceCount), a.LastSeen.In(loc).Format(displayTimeLayout)})
		}
		elements = append(elements, docxTable([]string{"来源 IP", "地理位置", "事件数", "涉及节点", "涉及服务", "最近活跃"}, rows))
	} else {
		elements = append(elements, docxPara("本周期暂无攻击源排行数据。", "", 18, false, "64748B"))
	}
	if len(data.TopDossiers) > 0 {
		elements = append(elements, docxPara("攻击者档案明细：", "", 18, true, "334155"))
		rows := make([][]string, 0, len(data.TopDossiers))
		for _, ds := range data.TopDossiers {
			rows = append(rows, []string{ds.ID, StatusLabelZH(ds.Status), StageLabelZH(ds.MaxStage), fmt.Sprintf("%d", ds.MaxRiskScore), ActorLabelZH(ds.ActorClass), fmt.Sprintf("%d", ds.EpisodeCount), fmt.Sprintf("%d", ds.TotalEvents), strings.Join(ds.ObservedIPs, ", ")})
		}
		elements = append(elements, docxTable([]string{"档案 ID", "状态", "最高阶段", "风险分", "主体", "事件链", "总事件", "关联 IP"}, rows))
	}

	elements = append(elements, docxPara("6. 捕获凭据", "Heading2", 24, true, accent))
	if len(data.TopUsernames) > 0 || len(data.TopPasswords) > 0 {
		rows := [][]string{}
		for _, u := range data.TopUsernames {
			rows = append(rows, []string{"高频用户名", u.Label, fmt.Sprintf("%d", u.Count)})
		}
		for _, p := range data.TopPasswords {
			rows = append(rows, []string{"高频口令", p.Label, fmt.Sprintf("%d", p.Count)})
		}
		elements = append(elements, docxTable([]string{"类别", "值（口令默认脱敏）", "次数"}, rows))
	}
	if len(data.Credentials) > 0 {
		rows := make([][]string, 0, len(data.Credentials))
		for _, c := range data.Credentials {
			pw := c.Password
			if pw == "" {
				pw = c.AuthResponse
			}
			rows = append(rows, []string{c.Timestamp.In(loc).Format(displayTimeLayout), c.SourceIP, c.Service, c.Username, pw, c.Mechanism})
		}
		elements = append(elements, docxTable([]string{"时间", "来源 IP", "服务", "用户名", "密码/响应", "机制"}, rows))
	} else {
		elements = append(elements, docxPara("本周期暂无捕获凭据。", "", 18, false, "64748B"))
	}

	elements = append(elements, docxPara("7. 蜜饵追踪与 ATT&CK 覆盖", "Heading2", 24, true, accent))
	elements = append(elements, docxPara(fmt.Sprintf("说明：蜜饵累计命中 %d 次（历史全量），本周期新触发令牌 %d 个。", data.KPIs.CanaryHits, data.KPIs.CanaryPeriodTriggered), "", 17, false, "475569"))
	if len(data.CanarySummary) > 0 {
		rows := make([][]string, 0, len(data.CanarySummary))
		for _, c := range data.CanarySummary {
			rows = append(rows, []string{c.Name, c.TokenKind, c.SourceNodeName, c.TargetService, StatusLabelZH(c.Status), fmt.Sprintf("%d", c.HitCount), c.LastAttackerIP})
		}
		elements = append(elements, docxTable([]string{"名称", "类型", "投放节点", "目标服务", "状态", "累计命中", "最近攻击源"}, rows))
	} else {
		elements = append(elements, docxPara("当前范围暂无蜜饵追踪令牌。", "", 18, false, "64748B"))
	}
	if len(data.MITRECoverage) > 0 {
		elements = append(elements, docxPara("ATT&CK 技术覆盖明细：", "", 18, true, "334155"))
		rows := make([][]string, 0, len(data.MITRECoverage))
		for _, m := range data.MITRECoverage {
			rows = append(rows, []string{m.TechniqueID, m.NameZH, m.TacticNameZH, fmt.Sprintf("%d", m.RuleCount), fmt.Sprintf("%d", m.EpisodeHits), fmt.Sprintf("%d", m.DossierHits)})
		}
		elements = append(elements, docxTable([]string{"编号", "技术名称", "战术", "规则数", "事件链命中", "档案命中"}, rows))
	}

	elements = append(elements, docxPara("8. 节点健康与运维建议", "Heading2", 24, true, accent))
	if postureStr := formatPostureTime(data.PostureSnapshotAt, data.Period.Timezone); postureStr != "" {
		elements = append(elements, docxPara("实时态势快照时间："+postureStr, "", 17, false, "475569"))
	}
	if len(data.NodeHealth) > 0 {
		rows := make([][]string, 0, len(data.NodeHealth))
		for _, n := range data.NodeHealth {
			rows = append(rows, []string{n.Name, n.Group, StatusLabelZH(n.Status), n.IP, n.Version, fmt.Sprintf("%d / %d", n.RunningPots, n.TotalPots)})
		}
		elements = append(elements, docxTable([]string{"节点名称", "分组", "状态", "IP", "版本", "运行蜜罐"}, rows))
	}
	for i, rec := range data.Recommendations {
		elements = append(elements, docxPara(fmt.Sprintf("%d. %s", i+1, rec), "", 19, false, "0F172A"))
	}

	docXML, err := marshalXML(docxDocument{
		XmlnsW: "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
		XmlnsR: "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
		Body: docxBody{
			Elements: elements,
			SectPr: docxSectPr{
				HeaderRef: &docxHeaderFooterRef{Type: "default", RID: "rId2"},
				FooterRef: &docxHeaderFooterRef{Type: "default", RID: "rId3"},
				PgSz:      docxPgSz{W: 11906, H: 16838},
				PgMar:     docxPgMar{Top: 1134, Right: 907, Bottom: 1134, Left: 907, Header: 567, Footer: 567},
			},
		},
	})
	if err != nil {
		return nil, err
	}

	hdrP := docxPara(fmt.Sprintf("%s %s | %s", data.Branding.SystemName, data.Branding.SystemVersion, data.Title), "", 16, false, "64748B")
	hdrP.PPr = &docxPPr{JC: &docxVal{Val: "right"}}
	headerXML, err := marshalXML(docxHeader{
		XmlnsW: "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
		P:      []docxP{hdrP},
	})
	if err != nil {
		return nil, err
	}

	ftrP := docxPara(fmt.Sprintf("%s · 基于平台真实落库数据自动生成", data.Branding.Copyright), "", 16, false, "64748B")
	ftrP.PPr = &docxPPr{JC: &docxVal{Val: "center"}}
	footerXML, err := marshalXML(docxFooter{
		XmlnsW: "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
		P:      []docxP{ftrP},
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
		Overrides: []ooxmlOverride{
			{PartName: "/word/document.xml", ContentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"},
			{PartName: "/word/styles.xml", ContentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"},
			{PartName: "/word/fontTable.xml", ContentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml"},
			{PartName: "/word/header1.xml", ContentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"},
			{PartName: "/word/footer1.xml", ContentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"},
		},
	})
	if err != nil {
		return nil, err
	}

	rootRelsXML, err := marshalXML(ooxmlRels{
		Xmlns: "http://schemas.openxmlformats.org/package/2006/relationships",
		Relationships: []ooxmlRel{
			{ID: "rId1", Type: "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument", Target: "word/document.xml"},
		},
	})
	if err != nil {
		return nil, err
	}

	docRelsXML, err := marshalXML(ooxmlRels{
		Xmlns: "http://schemas.openxmlformats.org/package/2006/relationships",
		Relationships: []ooxmlRel{
			{ID: "rId1", Type: "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles", Target: "styles.xml"},
			{ID: "rId2", Type: "http://schemas.openxmlformats.org/officeDocument/2006/relationships/header", Target: "header1.xml"},
			{ID: "rId3", Type: "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer", Target: "footer1.xml"},
			{ID: "rId4", Type: "http://schemas.openxmlformats.org/officeDocument/2006/relationships/fontTable", Target: "fontTable.xml"},
		},
	})
	if err != nil {
		return nil, err
	}

	return buildZip([]zipEntry{
		{"[Content_Types].xml", contentTypesXML},
		{"_rels/.rels", rootRelsXML},
		{"word/document.xml", docXML},
		{"word/styles.xml", stylesXML},
		{"word/fontTable.xml", []byte(docxFontTableXML)},
		{"word/header1.xml", headerXML},
		{"word/footer1.xml", footerXML},
		{"word/_rels/document.xml.rels", docRelsXML},
	})
}

type zipEntry struct {
	name string
	data []byte
}

func buildZip(entries []zipEntry) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: entry.name, Method: zip.Deflate})
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		if _, err := w.Write(entry.data); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
