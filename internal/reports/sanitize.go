package reports

import (
	"encoding/xml"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func isValidXML10Rune(r rune) bool {
	return r == 0x9 || r == 0xA || r == 0xD ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}

func sanitizeXMLText(raw string, allowNewlines bool) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r == '\t' || (allowNewlines && (r == '\n' || r == '\r')) {
			b.WriteRune(r)
			continue
		}
		if r < 0x20 || r == 0x7f || !isValidXML10Rune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func marshalXML(v any) ([]byte, error) {
	body, err := xml.Marshal(v)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(xml.Header)+len(body)+1)
	out = append(out, xml.Header...)
	out = append(out, body...)
	out = append(out, '\n')
	return out, nil
}

// neutralizeSpreadsheetCell prevents Excel/LibreOffice formula injection by
// prefixing values starting with =, +, -, @, tab, or CR with a single quote.
func neutralizeSpreadsheetCell(raw string) string {
	clean := sanitizeXMLText(raw, true)
	if clean == "" {
		return ""
	}
	switch clean[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + clean
	}
	return clean
}

// SafeExportFilename builds an ASCII HTTP header filename plus a UTF-8
// display filename suitable for RFC 5987 Content-Disposition headers.
func SafeExportFilename(title, periodType, id, ext string) (asciiName, utf8Name string) {
	return SafeExportFilenameWithBrand("honeynet", title, periodType, id, ext)
}

func brandSlug(brand string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(brand)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if (r == '-' || r == '_' || r == ' ') && b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 24 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return "honeynet"
	}
	return slug
}

// SafeExportFilenameWithBrand uses a sanitized ASCII slug derived from
// brandName as the header filename prefix, falling back to "honeynet".
func SafeExportFilenameWithBrand(brandName, title, periodType, id, ext string) (asciiName, utf8Name string) {
	ext = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ext)), ".")
	short := strings.TrimSpace(id)
	if len(short) > 8 {
		short = short[:8]
	}
	if short == "" {
		short = "export"
	}
	safePeriod := "report"
	switch periodType {
	case PeriodDaily, PeriodWeekly, PeriodMonthly, PeriodQuarterly, PeriodYearly, PeriodCustom:
		safePeriod = periodType
	}
	var ab strings.Builder
	for _, r := range short {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			ab.WriteRune(r)
		}
	}
	if ab.Len() == 0 {
		ab.WriteString("export")
	}
	asciiName = brandSlug(brandName) + "-" + safePeriod + "-" + ab.String() + "." + ext

	var ub strings.Builder
	for _, r := range strings.TrimSpace(title) {
		if r == '/' || r == '\\' || r == '"' || r == ':' || r == '*' || r == '?' || r == '<' || r == '>' || r == '|' || unicode.IsControl(r) {
			ub.WriteRune('-')
			continue
		}
		ub.WriteRune(r)
	}
	cleaned := strings.Trim(ub.String(), " .-\t")
	if cleaned == "" {
		cleaned = PeriodTypeLabelZH(periodType)
	}
	utf8Name = cleaned + "." + ext
	return asciiName, utf8Name
}

const defaultAccentColor = "#b91c1c"

func normalizeAccentColor(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 7 && s[0] == '#' {
		valid := true
		for i := 1; i < 7; i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				valid = false
				break
			}
		}
		if valid {
			return strings.ToLower(s)
		}
	}
	return defaultAccentColor
}

func accentHexNoHash(raw string) string {
	return strings.ToUpper(strings.TrimPrefix(normalizeAccentColor(raw), "#"))
}

func accentRGB(raw string) (float64, float64, float64) {
	h := strings.TrimPrefix(normalizeAccentColor(raw), "#")
	r, _ := strconv.ParseUint(h[0:2], 16, 8)
	g, _ := strconv.ParseUint(h[2:4], 16, 8)
	b, _ := strconv.ParseUint(h[4:6], 16, 8)
	return float64(r) / 255.0, float64(g) / 255.0, float64(b) / 255.0
}

func makeKPIDelta(cur, prev int64) KPIDelta {
	d := KPIDelta{Current: cur, Previous: prev, Delta: cur - prev}
	if prev > 0 {
		pct := math.Round(float64(cur-prev)*1000/float64(prev)) / 10
		d.Pct = &pct
	}
	return d
}

func formatKPIDeltaShort(d KPIDelta) string {
	sign := ""
	if d.Delta > 0 {
		sign = "+"
	}
	if d.Pct == nil {
		return fmt.Sprintf("上期 %d (%s%d)", d.Previous, sign, d.Delta)
	}
	return fmt.Sprintf("%s%d (%s%.1f%%)", sign, d.Delta, sign, *d.Pct)
}

func formatPostureTime(t *time.Time, tz string) string {
	if t == nil || t.IsZero() {
		return ""
	}
	loc, _ := LoadLocation(tz)
	return t.In(loc).Format(displayTimeLayout) + " (" + tz + ")"
}

// downsampleTrends aggregates daily trend points into weekly or monthly
// buckets when len(trends) > maxBuckets so yearly charts never drop days.
func downsampleTrends(trends []TrendPoint, maxBuckets int) ([]TrendPoint, string) {
	if len(trends) == 0 || maxBuckets <= 0 || len(trends) <= maxBuckets {
		return trends, "按日"
	}
	bucketSum := func(keyFn func(day string) string) []TrendPoint {
		sums := make(map[string]int64)
		for _, pt := range trends {
			sums[keyFn(pt.Day)] += pt.Count
		}
		keys := make([]string, 0, len(sums))
		for k := range sums {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([]TrendPoint, 0, len(keys))
		for _, k := range keys {
			out = append(out, TrendPoint{Day: k, Count: sums[k]})
		}
		return out
	}

	weekly := bucketSum(func(day string) string {
		if t, err := time.Parse(displayDateLayout, day); err == nil {
			y, w := t.ISOWeek()
			return fmt.Sprintf("%04d-W%02d", y, w)
		}
		return day
	})
	if len(weekly) <= maxBuckets {
		return weekly, "按周聚合"
	}

	monthly := bucketSum(func(day string) string {
		if len(day) >= 7 {
			return day[:7]
		}
		return day
	})
	if len(monthly) <= maxBuckets {
		return monthly, "按月聚合"
	}

	// Final fallback for multi-year custom spans: merge contiguous buckets evenly.
	groupSize := (len(monthly) + maxBuckets - 1) / maxBuckets
	out := make([]TrendPoint, 0, maxBuckets)
	for i := 0; i < len(monthly); i += groupSize {
		end := i + groupSize
		if end > len(monthly) {
			end = len(monthly)
		}
		var sum int64
		for j := i; j < end; j++ {
			sum += monthly[j].Count
		}
		label := monthly[i].Day
		if end-1 > i {
			label = monthly[i].Day + "~" + monthly[end-1].Day
		}
		out = append(out, TrendPoint{Day: label, Count: sum})
	}
	return out, "按区间聚合"
}
