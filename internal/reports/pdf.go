package reports

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf16"
)

const (
	pdfPageW   = 595.28
	pdfPageH   = 841.89
	pdfMarginX = 36.0
	pdfTopY    = 786.0
	pdfBotY    = 46.0
	pdfBodyW   = pdfPageW - 2*pdfMarginX
)

type pdfDoc struct {
	pages      []*bytes.Buffer
	cur        *bytes.Buffer
	y          float64
	title      string
	brand      string
	systemName string
	accentR    float64
	accentG    float64
	accentB    float64
	period     string
	genStr     string
	copyText   string
}

func newPDFDoc(data ReportData) *pdfDoc {
	loc, _ := LoadLocation(data.Period.Timezone)
	ar, ag, ab := accentRGB(data.Branding.AccentColor)
	sysName := strings.TrimSpace(data.Branding.SystemName)
	if sysName == "" {
		sysName = "Honeynet"
	}
	d := &pdfDoc{
		title:      data.Title,
		brand:      fmt.Sprintf("%s %s · %s", sysName, data.Branding.SystemVersion, PeriodTypeLabelZH(data.Period.PeriodType)),
		systemName: sysName,
		accentR:    ar,
		accentG:    ag,
		accentB:    ab,
		period:     fmt.Sprintf("%s ~ %s (%s)", data.Period.DisplayStart, data.Period.DisplayEnd, data.Period.Timezone),
		genStr:     data.GeneratedAt.In(loc).Format(displayTimeLayout),
		copyText:   data.Branding.Copyright,
	}
	d.newPage()
	return d
}

func (d *pdfDoc) newPage() {
	buf := &bytes.Buffer{}
	d.pages = append(d.pages, buf)
	d.cur = buf
	d.y = pdfTopY
}

func (d *pdfDoc) ensureSpace(h float64) bool {
	if d.y-h < pdfBotY {
		d.newPage()
		return true
	}
	return false
}

// pdfASCIIWidths maps ASCII 0x20..0x7E (Adobe-GB1 CIDs 1..95) to 1/1000 em
// proportional advance widths matching STSong-Light's Latin glyphs.
var pdfASCIIWidths = [95]int{
	250, 333, 408, 500, 500, 833, 778, 214, // ' ' .. '\''
	333, 333, 500, 564, 250, 333, 250, 278, // '(' .. '/'
	500, 500, 500, 500, 500, 500, 500, 500, // '0' .. '7'
	500, 500, 278, 278, 564, 564, 564, 444, // '8' .. '?'
	921, 722, 667, 667, 722, 611, 556, 722, // '@' .. 'G'
	722, 333, 389, 722, 611, 889, 722, 722, // 'H' .. 'O'
	556, 722, 667, 556, 611, 722, 722, 944, // 'P' .. 'W'
	722, 722, 611, 333, 278, 333, 469, 500, // 'X' .. '_'
	333, 444, 500, 444, 500, 444, 333, 500, // '`' .. 'g'
	500, 278, 278, 500, 278, 778, 500, 500, // 'h' .. 'o'
	500, 500, 333, 389, 278, 500, 500, 722, // 'p' .. 'w'
	500, 500, 444, 480, 200, 480, 541,      // 'x' .. '~'
}

func pdfRuneWidthUnits(r rune) float64 {
	if r >= 0x20 && r <= 0x7e {
		return float64(pdfASCIIWidths[r-0x20]) / 1000.0
	}
	if r < 0x80 {
		return 0.5
	}
	return 1.0
}

func pdfNormalizeText(s string) string {
	// STSong-Light with UniGB-UTF16-H (Adobe-GB1-0) mis-maps © (U+00A9) to £
	// in some PDF renderers (e.g. macOS QuickLook). Replace with ASCII text.
	if strings.ContainsRune(s, '©') {
		repl := "Copyright"
		if strings.Contains(strings.ToLower(s), "copyright") {
			repl = "(C)"
		}
		s = strings.ReplaceAll(s, "©", repl)
	}
	return s
}

func pdfASCIIWidthArray() string {
	var b strings.Builder
	b.WriteString("[1 [")
	for i, w := range pdfASCIIWidths {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%d", w)
	}
	b.WriteString("]]")
	return b.String()
}

func pdfHexUTF16(s string) string {
	s = pdfNormalizeText(s)
	var clean strings.Builder
	clean.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			clean.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		clean.WriteRune(r)
	}
	units := utf16.Encode([]rune(clean.String()))
	raw := make([]byte, len(units)*2)
	for i, u := range units {
		raw[i*2] = byte(u >> 8)
		raw[i*2+1] = byte(u)
	}
	return strings.ToUpper(hex.EncodeToString(raw))
}

func pdfTextWidth(s string, fontSize float64) float64 {
	s = pdfNormalizeText(s)
	var units float64
	for _, r := range s {
		units += pdfRuneWidthUnits(r)
	}
	return units * fontSize
}

func pdfFitText(s string, maxW, fontSize float64) string {
	s = pdfNormalizeText(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if pdfTextWidth(s, fontSize) <= maxW {
		return s
	}
	ell := "…"
	ellW := pdfTextWidth(ell, fontSize)
	var b strings.Builder
	curW := 0.0
	for _, r := range s {
		rw := fontSize * pdfRuneWidthUnits(r)
		if curW+rw+ellW > maxW {
			break
		}
		b.WriteRune(r)
		curW += rw
	}
	return b.String() + ell
}

func pdfWrapText(s string, maxW, fontSize float64) []string {
	s = pdfNormalizeText(strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\t", " "))
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		if strings.TrimSpace(para) == "" {
			continue
		}
		var b strings.Builder
		curW := 0.0
		for _, r := range para {
			rw := fontSize * pdfRuneWidthUnits(r)
			if curW+rw > maxW && b.Len() > 0 {
				lines = append(lines, b.String())
				b.Reset()
				curW = 0
			}
			b.WriteRune(r)
			curW += rw
		}
		if b.Len() > 0 {
			lines = append(lines, b.String())
		}
	}
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

func (d *pdfDoc) rectFill(x, y, w, h float64, r, g, b float64) {
	fmt.Fprintf(d.cur, "q %.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f Q\n", r, g, b, x, y, w, h)
}

func (d *pdfDoc) rectStroke(x, y, w, h float64, lw, r, g, b float64) {
	fmt.Fprintf(d.cur, "q %.2f w %.3f %.3f %.3f RG %.2f %.2f %.2f %.2f re S Q\n", lw, r, g, b, x, y, w, h)
}

func (d *pdfDoc) line(x1, y1, x2, y2, lw, r, g, b float64) {
	fmt.Fprintf(d.cur, "q %.2f w %.3f %.3f %.3f RG %.2f %.2f m %.2f %.2f l S Q\n", lw, r, g, b, x1, y1, x2, y2)
}

func (d *pdfDoc) text(x, y, size float64, r, g, b float64, s string) {
	fmt.Fprintf(d.cur, "BT /F1 %.2f Tf %.3f %.3f %.3f rg 1 0 0 1 %.2f %.2f Tm <%s> Tj ET\n", size, r, g, b, x, y, pdfHexUTF16(s))
}

func (d *pdfDoc) textRight(rightX, y, size float64, r, g, b float64, s string) {
	w := pdfTextWidth(s, size)
	d.text(rightX-w, y, size, r, g, b, s)
}

func (d *pdfDoc) sectionHeading(numTitle string) {
	d.sectionHeadingKeep(numTitle, 70)
}

func (d *pdfDoc) sectionHeadingKeep(numTitle string, minBodyH float64) {
	d.ensureSpace(34 + minBodyH)
	d.y -= 8
	d.rectFill(pdfMarginX, d.y-12, 3.5, 14, d.accentR, d.accentG, d.accentB)
	d.text(pdfMarginX+10, d.y-9, 12.5, 0.059, 0.090, 0.165, numTitle)
	d.line(pdfMarginX, d.y-16, pdfMarginX+pdfBodyW, d.y-16, 0.6, 0.886, 0.910, 0.941)
	d.y -= 26
}

func (d *pdfDoc) note(msg string) {
	lines := pdfWrapText(msg, pdfBodyW-8, 7.6)
	d.ensureSpace(float64(len(lines))*10.5 + 4)
	for _, ln := range lines {
		d.text(pdfMarginX+4, d.y-8, 7.6, 0.392, 0.455, 0.545, ln)
		d.y -= 10.5
	}
	d.y -= 3
}

func (d *pdfDoc) drawHeroBanner(data ReportData) {
	bh := 76.0
	by := d.y - bh
	d.rectFill(pdfMarginX, by, pdfBodyW, bh, 0.067, 0.094, 0.153)
	d.rectFill(pdfMarginX, by, pdfBodyW, 4, d.accentR, d.accentG, d.accentB)
	d.text(pdfMarginX+18, by+52, 8.5, 0.886, 0.910, 0.941, d.brand)
	d.text(pdfMarginX+18, by+28, 17, 1, 1, 1, pdfFitText(data.Title, pdfBodyW-36, 17))
	scope := "全平台"
	if data.NetworkDomainName != "" {
		scope = "网络域: " + data.NetworkDomainName
	} else if data.NetworkDomainID != "" {
		scope = "网络域 ID: " + data.NetworkDomainID
	}
	meta := fmt.Sprintf("统计周期: %s   生成时间: %s   范围: %s", d.period, d.genStr, scope)
	d.text(pdfMarginX+18, by+12, 8, 0.796, 0.835, 0.882, pdfFitText(meta, pdfBodyW-36, 8))
	d.y = by - 14
}

func (d *pdfDoc) drawWarningBox(warnings []string) {
	if len(warnings) == 0 {
		return
	}
	lines := pdfWrapText("部分数据提示："+strings.Join(warnings, "；"), pdfBodyW-24, 8.5)
	h := float64(len(lines))*12 + 14
	d.ensureSpace(h + 8)
	by := d.y - h
	d.rectFill(pdfMarginX, by, pdfBodyW, h, 1.0, 0.984, 0.922)
	d.rectStroke(pdfMarginX, by, pdfBodyW, h, 0.7, 0.961, 0.620, 0.043)
	d.rectFill(pdfMarginX, by, 3.5, h, 0.961, 0.620, 0.043)
	for i, ln := range lines {
		d.text(pdfMarginX+12, d.y-14-float64(i)*12, 8.5, 0.573, 0.251, 0.055, ln)
	}
	d.y = by - 10
}

func (d *pdfDoc) drawKPIGrid(k ReportKPIs, deltas *PeriodDeltas) {
	type card struct{ label, val, sub, delta string }
	var dEv, dAl, dEp, dDos, dCred string
	if deltas != nil {
		dEv = formatKPIDeltaShort(deltas.TotalEvents)
		dAl = formatKPIDeltaShort(deltas.TotalAlerts)
		dEp = formatKPIDeltaShort(deltas.EpisodeCount)
		dDos = formatKPIDeltaShort(deltas.DossierCount)
		dCred = formatKPIDeltaShort(deltas.CredentialCount)
	}
	cards := []card{
		{"攻击事件总数", fmt.Sprintf("%d", k.TotalEvents), "真实落库统计", dEv},
		{"告警总数", fmt.Sprintf("%d", k.TotalAlerts), fmt.Sprintf("待处置 %d / 紧急 %d", k.PendingAlerts, k.UrgentAlerts), dAl},
		{"攻击事件链", fmt.Sprintf("%d", k.EpisodeCount), fmt.Sprintf("活跃 %d / 高危 %d", k.ActiveEpisodes, k.HighRiskEpisodes), dEp},
		{"攻击者档案", fmt.Sprintf("%d", k.DossierCount), fmt.Sprintf("已确认 %d / 事件 %d", k.ConfirmedDossiers, k.IncidentCount), dDos},
		{"捕获凭据尝试", fmt.Sprintf("%d", k.CredentialCount), "默认脱敏保护", dCred},
		{"蜜饵累计命中", fmt.Sprintf("%d", k.CanaryHits), fmt.Sprintf("令牌 %d / 本周期触发 %d", k.CanaryCount, k.CanaryPeriodTriggered), ""},
		{"节点在线率", fmt.Sprintf("%d / %d", k.OnlineNodes, k.TotalNodes), fmt.Sprintf("运行蜜罐 %d / %d", k.RunningPots, k.TotalPots), ""},
		{"ATT&CK 覆盖", fmt.Sprintf("%d / %d", k.MITRECoveredTechniques, k.MITRETotalTechniques), fmt.Sprintf("暗网 %d / BGP %d", k.DarkIPActiveLeases, k.BGPPeersEnabled), ""},
	}
	gap := 8.0
	cw := (pdfBodyW - 3*gap) / 4
	ch := 52.0
	d.ensureSpace(2*ch + gap + 8)
	for i, c := range cards {
		row := i / 4
		col := i % 4
		x := pdfMarginX + float64(col)*(cw+gap)
		y := d.y - float64(row+1)*ch - float64(row)*gap
		d.rectFill(x, y, cw, ch, 0.988, 0.992, 0.996)
		d.rectStroke(x, y, cw, ch, 0.5, 0.886, 0.910, 0.941)
		d.rectFill(x, y+ch-2.5, cw, 2.5, d.accentR, d.accentG, d.accentB)
		d.text(x+8, y+ch-12, 7.3, 0.392, 0.455, 0.545, c.label)
		d.text(x+8, y+22, 13, 0.059, 0.090, 0.165, c.val)
		d.text(x+8, y+12, 6.5, 0.392, 0.455, 0.545, pdfFitText(c.sub, cw-16, 6.5))
		if c.delta != "" {
			d.text(x+8, y+4, 6.3, d.accentR, d.accentG, d.accentB, pdfFitText(c.delta, cw-16, 6.3))
		}
	}
	d.y -= 2*ch + gap + 10
}

func (d *pdfDoc) drawTrendChart(trends []TrendPoint) {
	pts, granularity := downsampleTrends(trends, 90)
	boxH := 112.0
	d.ensureSpace(boxH + 10)
	by := d.y - boxH
	d.rectFill(pdfMarginX, by, pdfBodyW, boxH, 0.988, 0.992, 0.996)
	d.rectStroke(pdfMarginX, by, pdfBodyW, boxH, 0.5, 0.886, 0.910, 0.941)
	d.text(pdfMarginX+10, by+boxH-14, 9, 0.059, 0.090, 0.165, fmt.Sprintf("事件趋势（%s，依统计时区）", granularity))
	if len(pts) == 0 {
		d.text(pdfMarginX+210, by+48, 8.5, 0.392, 0.455, 0.545, "当前周期无事件趋势数据")
		d.y = by - 10
		return
	}
	plotX := pdfMarginX + 34
	plotY := by + 22
	plotW := pdfBodyW - 50
	plotH := 64.0
	d.line(plotX, plotY, plotX+plotW, plotY, 0.6, 0.796, 0.835, 0.882)
	maxVal := int64(1)
	for _, pt := range pts {
		if pt.Count > maxVal {
			maxVal = pt.Count
		}
	}
	d.textRight(plotX-4, plotY+plotH-4, 6.8, 0.392, 0.455, 0.545, fmt.Sprintf("%d", maxVal))
	d.textRight(plotX-4, plotY, 6.8, 0.392, 0.455, 0.545, "0")
	shown := len(pts)
	slot := plotW / float64(shown)
	bw := slot * 0.65
	if bw > 22 {
		bw = 22
	}
	if bw < 2 {
		bw = 2
	}
	step := 1
	if shown > 10 {
		step = (shown + 8) / 9
	}
	maxRight := plotX + plotW
	lastLbl := pts[shown-1].Day
	if len(lastLbl) >= 10 {
		lastLbl = lastLbl[5:]
	}
	lastLblLeft := maxRight - pdfTextWidth(lastLbl, 6.3)
	for i := 0; i < shown; i++ {
		pt := pts[i]
		bh := (float64(pt.Count) / float64(maxVal)) * plotH
		if pt.Count > 0 && bh < 2 {
			bh = 2
		}
		x := plotX + float64(i)*slot + (slot-bw)/2
		d.rectFill(x, plotY, bw, bh, d.accentR, d.accentG, d.accentB)
		if i == 0 || i == shown-1 || i%step == 0 {
			lbl := pt.Day
			if len(lbl) >= 10 {
				lbl = lbl[5:]
			}
			if i == shown-1 {
				if shown == 1 {
					d.text(x, plotY-10, 6.3, 0.392, 0.455, 0.545, lbl)
				} else {
					d.textRight(maxRight, plotY-10, 6.3, 0.392, 0.455, 0.545, lbl)
				}
			} else if i > 0 && x+pdfTextWidth(lbl, 6.3)+6 > lastLblLeft {
				continue
			} else {
				d.text(x, plotY-10, 6.3, 0.392, 0.455, 0.545, lbl)
			}
		}
	}
	d.y = by - 10
}

func (d *pdfDoc) drawHorizBarPair(leftTitle string, left []LabelCount, leftLabel func(string) string, rightTitle string, right []LabelCount, rightLabel func(string) string) {
	boxH := 106.0
	gap := 10.0
	bw := (pdfBodyW - gap) / 2
	d.ensureSpace(boxH + 10)
	by := d.y - boxH
	drawOne := func(x float64, title string, items []LabelCount, labelFn func(string) string, r, g, b float64) {
		d.rectFill(x, by, bw, boxH, 0.988, 0.992, 0.996)
		d.rectStroke(x, by, bw, boxH, 0.5, 0.886, 0.910, 0.941)
		d.text(x+10, by+boxH-14, 9, 0.059, 0.090, 0.165, title)
		if len(items) == 0 {
			d.text(x+70, by+42, 8, 0.392, 0.455, 0.545, "暂无数据")
			return
		}
		if len(items) > 5 {
			items = items[:5]
		}
		maxVal := int64(1)
		for _, it := range items {
			if it.Count > maxVal {
				maxVal = it.Count
			}
		}
		for i, it := range items {
			ry := by + boxH - 32 - float64(i)*15
			d.text(x+10, ry+2, 7.3, 0.200, 0.255, 0.333, pdfFitText(labelFn(it.Label), 56, 7.3))
			barMaxW := bw - 106
			barW := (float64(it.Count) / float64(maxVal)) * barMaxW
			if it.Count > 0 && barW < 3 {
				barW = 3
			}
			d.rectFill(x+70, ry, barW, 9, r, g, b)
			d.text(x+74+barW, ry+2, 7, 0.059, 0.090, 0.165, fmt.Sprintf("%d", it.Count))
		}
	}
	drawOne(pdfMarginX, leftTitle, left, leftLabel, d.accentR, d.accentG, d.accentB)
	drawOne(pdfMarginX+bw+gap, rightTitle, right, rightLabel, 0.118, 0.161, 0.231)
	d.y = by - 10
}

func (d *pdfDoc) drawTable(headers []string, weights []float64, rows [][]string, emptyMsg string) {
	if len(rows) == 0 {
		d.ensureSpace(22)
		d.text(pdfMarginX+4, d.y-10, 8.5, 0.392, 0.455, 0.545, emptyMsg)
		d.y -= 22
		return
	}
	totalW := 0.0
	for _, w := range weights {
		totalW += w
	}
	colWidths := make([]float64, len(weights))
	for i, w := range weights {
		colWidths[i] = pdfBodyW * w / totalW
	}
	hdrH := 18.0
	rowH := 15.5
	drawHeader := func() {
		d.rectFill(pdfMarginX, d.y-hdrH, pdfBodyW, hdrH, 0.118, 0.161, 0.231)
		cx := pdfMarginX
		for i, h := range headers {
			d.text(cx+4, d.y-12.5, 7.6, 1, 1, 1, pdfFitText(h, colWidths[i]-8, 7.6))
			cx += colWidths[i]
		}
		d.y -= hdrH
	}
	d.ensureSpace(hdrH + rowH)
	drawHeader()
	for rIdx, row := range rows {
		if d.y-rowH < pdfBotY {
			d.newPage()
			drawHeader() // Repeat table headers on continuation pages.
		}
		if rIdx%2 == 1 {
			d.rectFill(pdfMarginX, d.y-rowH, pdfBodyW, rowH, 0.973, 0.980, 0.988)
		}
		d.line(pdfMarginX, d.y-rowH, pdfMarginX+pdfBodyW, d.y-rowH, 0.3, 0.886, 0.910, 0.941)
		cx := pdfMarginX
		for cIdx := range headers {
			val := ""
			if cIdx < len(row) {
				val = row[cIdx]
			}
			d.text(cx+4, d.y-11, 7.2, 0.059, 0.090, 0.165, pdfFitText(val, colWidths[cIdx]-8, 7.2))
			cx += colWidths[cIdx]
		}
		d.y -= rowH
	}
	d.y -= 10
}

func (d *pdfDoc) finish() []byte {
	total := len(d.pages)
	for i, pg := range d.pages {
		if i > 0 {
			fmt.Fprintf(pg, "q 0.5 w 0.886 0.910 0.941 RG %.2f %.2f m %.2f %.2f l S Q\n", pdfMarginX, 804.0, pdfMarginX+pdfBodyW, 804.0)
			fmt.Fprintf(pg, "BT /F1 7.5 Tf 0.392 0.455 0.545 rg 1 0 0 1 %.2f 810 Tm <%s> Tj ET\n", pdfMarginX, pdfHexUTF16(pdfFitText(d.brand+" | "+d.title, pdfBodyW-100, 7.5)))
		}
		fmt.Fprintf(pg, "q 0.5 w 0.886 0.910 0.941 RG %.2f 32 m %.2f 32 l S Q\n", pdfMarginX, pdfMarginX+pdfBodyW)
		fmt.Fprintf(pg, "BT /F1 7.5 Tf 0.392 0.455 0.545 rg 1 0 0 1 %.2f 20 Tm <%s> Tj ET\n", pdfMarginX, pdfHexUTF16(d.copyText+" · 真实落库数据生成"))
		pLabel := fmt.Sprintf("第 %d / %d 页", i+1, total)
		pw := pdfTextWidth(pLabel, 7.5)
		fmt.Fprintf(pg, "BT /F1 7.5 Tf 0.392 0.455 0.545 rg 1 0 0 1 %.2f 20 Tm <%s> Tj ET\n", pdfMarginX+pdfBodyW-pw, pdfHexUTF16(pLabel))
	}

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := []int{0}
	writeObj := func(body string) int {
		id := len(offsets)
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", id, body)
		return id
	}

	pageIDs := make([]string, 0, total)
	for i := 0; i < total; i++ {
		pageIDs = append(pageIDs, fmt.Sprintf("%d 0 R", 7+i*2))
	}

	writeObj("<< /Type /Catalog /Pages 2 0 R >>")
	writeObj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(pageIDs, " "), total))
	writeObj("<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light /Encoding /UniGB-UTF16-H /DescendantFonts [4 0 R] >>")
	writeObj(fmt.Sprintf("<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light /CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 0 >> /FontDescriptor 5 0 R /DW 1000 /W %s >>", pdfASCIIWidthArray()))
	writeObj("<< /Type /FontDescriptor /FontName /STSong-Light /Flags 4 /FontBBox [-250 -200 1000 900] /ItalicAngle 0 /Ascent 880 /Descent -120 /CapHeight 800 /StemV 80 >>")
	writeObj(fmt.Sprintf("<< /Title <FEFF%s> /Producer <FEFF%s> /Creator <FEFF%s> >>",
		pdfHexUTF16(d.title),
		pdfHexUTF16(d.systemName+" Pure-Go Report Engine"),
		pdfHexUTF16(d.systemName)))

	for i, pg := range d.pages {
		contentID := 8 + i*2
		writeObj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", pdfPageW, pdfPageH, contentID))
		streamBytes := pg.Bytes()
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< /Length %d >>\nstream\n", contentID, len(streamBytes))
		out.Write(streamBytes)
		out.WriteString("\nendstream\nendobj\n")
	}

	xrefPos := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n", len(offsets))
	out.WriteString("0000000000 65535 f \n")
	for i := 1; i < len(offsets); i++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 6 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xrefPos)
	return out.Bytes()
}

func RenderPDF(data ReportData) ([]byte, error) {
	loc, _ := LoadLocation(data.Period.Timezone)
	d := newPDFDoc(data)
	d.drawHeroBanner(data)
	if data.PartialData {
		d.drawWarningBox(data.DataWarnings)
	}

	d.sectionHeadingKeep("1. 概览摘要与核心指标", 122)
	if data.Deltas != nil {
		label := data.Deltas.Label
		if data.PreviousPeriod != nil {
			label += "（" + data.PreviousPeriod.Label + "）"
		}
		d.note("对比基准：" + label)
	}
	d.drawKPIGrid(data.KPIs, data.Deltas)

	d.sectionHeadingKeep("2. 趋势与分布可视化", 122)
	d.drawTrendChart(data.EventTrends)
	d.drawHorizBarPair("告警级别分布", data.AlertSeverity, LevelLabelZH, "攻击链阶段分布", data.EpisodeStages, StageLabelZH)
	d.drawHorizBarPair("受攻击服务分布", data.ServiceDistribution, func(s string) string { return s }, "告警状态分布", data.AlertStatus, StatusLabelZH)

	d.sectionHeading("3. 重点告警明细")
	alertRows := make([][]string, 0, len(data.TopAlerts))
	for _, a := range data.TopAlerts {
		node := a.NodeName
		if node == "" {
			node = a.NodeID
		}
		alertRows = append(alertRows, []string{a.CreatedAt.In(loc).Format("01-02 15:04"), LevelLabelZH(a.Level), StatusLabelZH(a.Status), a.Title, a.SourceIP, a.Service, node})
	}
	d.drawTable([]string{"时间", "级别", "状态", "标题", "来源 IP", "服务", "节点"}, []float64{12, 7, 8, 29, 16, 10, 18}, alertRows, "本周期暂无告警记录")

	d.sectionHeading("4. 攻击事件链")
	epRows := make([][]string, 0, len(data.TopEpisodes))
	for _, e := range data.TopEpisodes {
		epRows = append(epRows, []string{e.SourceIP, StageLabelZH(e.Stage), StatusLabelZH(e.Status), fmt.Sprintf("%d", e.RiskScore), ActorLabelZH(e.ActorClass), fmt.Sprintf("%d", e.RawEventCount), strings.Join(e.MITRETechniques, ",")})
	}
	d.drawTable([]string{"来源 IP", "阶段", "状态", "风险分", "行为主体", "事件数", "ATT&CK"}, []float64{18, 13, 12, 8, 13, 10, 26}, epRows, "本周期暂无收敛的攻击事件链")

	d.sectionHeading("5. 攻击者画像与来源排行")
	atkRows := make([][]string, 0, len(data.TopAttackers))
	for _, a := range data.TopAttackers {
		atkRows = append(atkRows, []string{a.SourceIP, a.Geo, fmt.Sprintf("%d", a.EventCount), fmt.Sprintf("%d", a.NodeCount), fmt.Sprintf("%d", a.ServiceCount), a.LastSeen.In(loc).Format("01-02 15:04")})
	}
	d.drawTable([]string{"来源 IP", "地理位置", "事件数", "节点", "服务", "最近活跃"}, []float64{22, 26, 12, 10, 10, 20}, atkRows, "本周期暂无攻击源排行数据")
	if len(data.TopDossiers) > 0 {
		dosRows := make([][]string, 0, len(data.TopDossiers))
		for _, ds := range data.TopDossiers {
			dosRows = append(dosRows, []string{ds.ID, StatusLabelZH(ds.Status), StageLabelZH(ds.MaxStage), fmt.Sprintf("%d", ds.MaxRiskScore), ActorLabelZH(ds.ActorClass), fmt.Sprintf("%d", ds.TotalEvents), strings.Join(ds.ObservedIPs, ",")})
		}
		d.drawTable([]string{"档案 ID", "状态", "最高阶段", "风险分", "主体", "总事件", "关联 IP"}, []float64{22, 10, 13, 8, 13, 10, 24}, dosRows, "")
	}

	d.sectionHeading("6. 捕获凭据")
	if len(data.TopUsernames) > 0 || len(data.TopPasswords) > 0 {
		statRows := [][]string{}
		maxLen := len(data.TopUsernames)
		if len(data.TopPasswords) > maxLen {
			maxLen = len(data.TopPasswords)
		}
		for i := 0; i < maxLen; i++ {
			uLabel, uCnt, pLabel, pCnt := "-", "-", "-", "-"
			if i < len(data.TopUsernames) {
				uLabel = data.TopUsernames[i].Label
				uCnt = fmt.Sprintf("%d", data.TopUsernames[i].Count)
			}
			if i < len(data.TopPasswords) {
				pLabel = data.TopPasswords[i].Label
				pCnt = fmt.Sprintf("%d", data.TopPasswords[i].Count)
			}
			statRows = append(statRows, []string{uLabel, uCnt, pLabel, pCnt})
		}
		d.drawTable([]string{"高频用户名", "次数", "高频口令（默认脱敏）", "次数"}, []float64{36, 14, 36, 14}, statRows, "")
	}
	credRows := make([][]string, 0, len(data.Credentials))
	for _, c := range data.Credentials {
		pw := c.Password
		if pw == "" {
			pw = c.AuthResponse
		}
		credRows = append(credRows, []string{c.Timestamp.In(loc).Format("01-02 15:04"), c.SourceIP, c.Service, c.Username, pw, c.Mechanism})
	}
	d.drawTable([]string{"时间", "来源 IP", "服务", "用户名", "密码/响应", "认证机制"}, []float64{15, 18, 16, 16, 19, 16}, credRows, "本周期暂无捕获凭据记录")

	d.sectionHeading("7. 蜜饵追踪与 ATT&CK 覆盖")
	d.note(fmt.Sprintf("蜜饵统计说明：累计命中 %d 次（历史全量），本周期新触发令牌 %d 个（按 last_triggered_at 统计）。", data.KPIs.CanaryHits, data.KPIs.CanaryPeriodTriggered))
	if len(data.CanarySummary) > 0 {
		canaryRows := make([][]string, 0, len(data.CanarySummary))
		for _, c := range data.CanarySummary {
			canaryRows = append(canaryRows, []string{c.Name, c.TokenKind, c.SourceNodeName, c.TargetService, StatusLabelZH(c.Status), fmt.Sprintf("%d", c.HitCount), c.LastAttackerIP})
		}
		d.drawTable([]string{"名称", "类型", "投放节点", "目标服务", "状态", "累计命中", "最近攻击源"}, []float64{20, 12, 16, 14, 10, 10, 18}, canaryRows, "")
	}
	mitreRows := make([][]string, 0, len(data.MITRECoverage))
	for _, m := range data.MITRECoverage {
		mitreRows = append(mitreRows, []string{m.TechniqueID, m.NameZH, m.TacticNameZH, fmt.Sprintf("%d", m.RuleCount), fmt.Sprintf("%d", m.EpisodeHits), fmt.Sprintf("%d", m.DossierHits)})
	}
	d.drawTable([]string{"技术编号", "技术名称", "战术", "规则数", "事件链命中", "档案命中"}, []float64{14, 30, 20, 12, 12, 12}, mitreRows, "当前无已覆盖的 ATT&CK 技术映射")

	d.sectionHeading("8. 节点健康与运维建议")
	if postureStr := formatPostureTime(data.PostureSnapshotAt, data.Period.Timezone); postureStr != "" {
		d.note("实时态势快照时间：" + postureStr + "（节点、蜜罐、诱饵、暗网租约与 BGP 状态反映生成时刻现状）")
	}
	nodeRows := make([][]string, 0, len(data.NodeHealth))
	for _, n := range data.NodeHealth {
		nodeRows = append(nodeRows, []string{n.Name, n.Group, StatusLabelZH(n.Status), n.IP, n.Version, fmt.Sprintf("%d / %d", n.RunningPots, n.TotalPots)})
	}
	d.drawTable([]string{"节点名称", "分组", "状态", "IP", "版本", "运行蜜罐"}, []float64{22, 16, 12, 18, 16, 16}, nodeRows, "当前暂无注册节点")

	for i, rec := range data.Recommendations {
		lines := pdfWrapText(fmt.Sprintf("%d. %s", i+1, rec), pdfBodyW-12, 8.6)
		d.ensureSpace(float64(len(lines))*13 + 6)
		for _, ln := range lines {
			d.text(pdfMarginX+6, d.y-10, 8.6, 0.059, 0.090, 0.165, ln)
			d.y -= 13
		}
		d.y -= 3
	}

	return d.finish(), nil
}
