package reports

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	maxCustomSpanDays = 3660
	displayTimeLayout = "2006-01-02 15:04:05"
	displayDateLayout = "2006-01-02"
)

func LoadLocationStrict(tzName string) (*time.Location, string, error) {
	tz := strings.TrimSpace(tzName)
	if tz == "" {
		tz = DefaultTimezone
	}
	loc, err := time.LoadLocation(tz)
	if err == nil {
		return loc, tz, nil
	}
	// Minimal CGO_ENABLED=0 Linux containers may omit /usr/share/zoneinfo.
	if tz == DefaultTimezone {
		return time.FixedZone("CST", 8*3600), DefaultTimezone, nil
	}
	if tz == "UTC" {
		return time.UTC, "UTC", nil
	}
	return nil, "", fmt.Errorf("无效的时区: %s", tz)
}

func LoadLocation(tzName string) (*time.Location, string) {
	loc, canonical, err := LoadLocationStrict(tzName)
	if err == nil {
		return loc, canonical
	}
	return time.FixedZone("CST", 8*3600), DefaultTimezone
}

func ValidatePeriodType(periodType string, allowCustom bool) (string, error) {
	p := strings.ToLower(strings.TrimSpace(periodType))
	if p == "" {
		p = PeriodDaily
	}
	switch p {
	case PeriodDaily, PeriodWeekly, PeriodMonthly, PeriodQuarterly, PeriodYearly:
		return p, nil
	case PeriodCustom:
		if allowCustom {
			return p, nil
		}
		return "", errors.New("定时任务不支持自定义周期")
	default:
		return "", fmt.Errorf("不支持的报告周期: %s", periodType)
	}
}

func parseBoundary(raw string, loc *time.Location, endOfDay bool) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, errors.New("empty boundary")
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.In(loc), nil
	}
	if t, err := time.ParseInLocation(displayDateLayout, s, loc); err == nil {
		if endOfDay {
			return time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 999_000_000, loc), nil
		}
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc), nil
	}
	return time.Time{}, fmt.Errorf("时间格式无效，请使用 RFC3339 或 YYYY-MM-DD: %s", s)
}

func calendarBounds(periodType string, ref time.Time, loc *time.Location) (time.Time, time.Time, string) {
	local := ref.In(loc)
	y, m, d := local.Date()
	switch periodType {
	case PeriodWeekly:
		wd := int(local.Weekday())
		if wd == 0 {
			wd = 7
		}
		start := time.Date(y, m, d-(wd-1), 0, 0, 0, 0, loc)
		end := start.AddDate(0, 0, 7).Add(-time.Millisecond)
		isoYear, isoWeek := start.ISOWeek()
		return start, end, fmt.Sprintf("%d 年第 %02d 周", isoYear, isoWeek)
	case PeriodMonthly:
		start := time.Date(y, m, 1, 0, 0, 0, 0, loc)
		end := start.AddDate(0, 1, 0).Add(-time.Millisecond)
		return start, end, fmt.Sprintf("%d 年 %02d 月", y, m)
	case PeriodQuarterly:
		q := (int(m)-1)/3 + 1
		startMonth := time.Month((q-1)*3 + 1)
		start := time.Date(y, startMonth, 1, 0, 0, 0, 0, loc)
		end := start.AddDate(0, 3, 0).Add(-time.Millisecond)
		return start, end, fmt.Sprintf("%d 年 Q%d 季度", y, q)
	case PeriodYearly:
		start := time.Date(y, 1, 1, 0, 0, 0, 0, loc)
		end := time.Date(y+1, 1, 1, 0, 0, 0, 0, loc).Add(-time.Millisecond)
		return start, end, fmt.Sprintf("%d 年度", y)
	default:
		start := time.Date(y, m, d, 0, 0, 0, 0, loc)
		end := time.Date(y, m, d, 23, 59, 59, 999_000_000, loc)
		return start, end, start.Format(displayDateLayout)
	}
}

// ResolvePeriod builds a report time window in tzName. When explicit start/end
// are omitted, manual/overview requests cover the current calendar period so
// newly ingested real events appear immediately.
func ResolvePeriod(periodType, startStr, endStr, tzName string, now time.Time) (PeriodWindow, error) {
	pt, err := ValidatePeriodType(periodType, true)
	if err != nil {
		return PeriodWindow{}, err
	}
	loc, canonicalTZ, err := LoadLocationStrict(tzName)
	if err != nil {
		return PeriodWindow{}, err
	}
	hasStart := strings.TrimSpace(startStr) != ""
	hasEnd := strings.TrimSpace(endStr) != ""

	var start, end time.Time
	var label string
	if hasStart || hasEnd {
		if !hasStart || !hasEnd {
			return PeriodWindow{}, errors.New("自定义时间范围需要同时提供 period_start 和 period_end")
		}
		start, err = parseBoundary(startStr, loc, false)
		if err != nil {
			return PeriodWindow{}, err
		}
		end, err = parseBoundary(endStr, loc, true)
		if err != nil {
			return PeriodWindow{}, err
		}
		if start.After(end) {
			return PeriodWindow{}, errors.New("period_start 不能晚于 period_end")
		}
		if end.Sub(start) > maxCustomSpanDays*24*time.Hour {
			return PeriodWindow{}, fmt.Errorf("报告时间跨度不能超过 %d 天", maxCustomSpanDays)
		}
		label = fmt.Sprintf("%s ~ %s", start.In(loc).Format(displayDateLayout), end.In(loc).Format(displayDateLayout))
	} else {
		if pt == PeriodCustom {
			return PeriodWindow{}, errors.New("自定义周期必须提供 period_start 和 period_end")
		}
		start, end, label = calendarBounds(pt, now, loc)
	}
	return PeriodWindow{
		PeriodType:   pt,
		Start:        start.UTC(),
		End:          end.UTC(),
		Timezone:     canonicalTZ,
		Label:        label,
		DisplayStart: start.In(loc).Format(displayTimeLayout),
		DisplayEnd:   end.In(loc).Format(displayTimeLayout),
	}, nil
}

// ResolveCompletedPeriod returns the previous completed calendar period prior
// to ref (used by scheduled background report runs).
func ResolveCompletedPeriod(periodType, tzName string, ref time.Time) (PeriodWindow, error) {
	pt, err := ValidatePeriodType(periodType, false)
	if err != nil {
		return PeriodWindow{}, err
	}
	loc, canonicalTZ, err := LoadLocationStrict(tzName)
	if err != nil {
		return PeriodWindow{}, err
	}
	curStart, _, _ := calendarBounds(pt, ref, loc)
	prevStart, prevEnd, label := calendarBounds(pt, curStart.Add(-time.Second), loc)
	return PeriodWindow{
		PeriodType:   pt,
		Start:        prevStart.UTC(),
		End:          prevEnd.UTC(),
		Timezone:     canonicalTZ,
		Label:        label,
		DisplayStart: prevStart.In(loc).Format(displayTimeLayout),
		DisplayEnd:   prevEnd.In(loc).Format(displayTimeLayout),
	}, nil
}

type ScheduleSpec struct {
	PeriodType string
	Timezone   string
	RunHour    int
	RunMinute  int
	RunWeekday int // 1=Mon..7=Sun
	RunDay     int // 1..28
	RunMonth   int // 1..12
}

func NormalizeScheduleSpec(s ScheduleSpec) (ScheduleSpec, error) {
	pt, err := ValidatePeriodType(s.PeriodType, false)
	if err != nil {
		return s, err
	}
	s.PeriodType = pt
	_, canonicalTZ, err := LoadLocationStrict(s.Timezone)
	if err != nil {
		return s, err
	}
	s.Timezone = canonicalTZ
	if s.RunHour < 0 || s.RunHour > 23 {
		return s, errors.New("run_hour 必须在 0 到 23 之间")
	}
	if s.RunMinute < 0 || s.RunMinute > 59 {
		return s, errors.New("run_minute 必须在 0 到 59 之间")
	}
	if s.RunWeekday == 0 {
		s.RunWeekday = 1
	}
	if s.RunWeekday < 1 || s.RunWeekday > 7 {
		return s, errors.New("run_weekday 必须在 1（周一）到 7（周日）之间")
	}
	if s.RunDay == 0 {
		s.RunDay = 1
	}
	if s.RunDay < 1 || s.RunDay > 28 {
		return s, errors.New("run_day 必须在 1 到 28 之间")
	}
	if s.RunMonth == 0 {
		s.RunMonth = 1
	}
	if s.RunMonth < 1 || s.RunMonth > 12 {
		return s, errors.New("run_month 必须在 1 到 12 之间")
	}
	return s, nil
}

// NextScheduleRun computes the next UTC trigger instant strictly after `after`.
func NextScheduleRun(spec ScheduleSpec, after time.Time) (time.Time, error) {
	s, err := NormalizeScheduleSpec(spec)
	if err != nil {
		return time.Time{}, err
	}
	loc, _, err := LoadLocationStrict(s.Timezone)
	if err != nil {
		return time.Time{}, err
	}
	local := after.In(loc)
	y, m, d := local.Date()

	switch s.PeriodType {
	case PeriodDaily:
		cand := time.Date(y, m, d, s.RunHour, s.RunMinute, 0, 0, loc)
		if !cand.After(local) {
			cand = cand.AddDate(0, 0, 1)
		}
		return cand.UTC(), nil
	case PeriodWeekly:
		curWD := int(local.Weekday())
		if curWD == 0 {
			curWD = 7
		}
		diff := s.RunWeekday - curWD
		cand := time.Date(y, m, d+diff, s.RunHour, s.RunMinute, 0, 0, loc)
		if !cand.After(local) {
			cand = cand.AddDate(0, 0, 7)
		}
		return cand.UTC(), nil
	case PeriodMonthly:
		cand := time.Date(y, m, s.RunDay, s.RunHour, s.RunMinute, 0, 0, loc)
		if !cand.After(local) {
			cand = time.Date(y, m+1, s.RunDay, s.RunHour, s.RunMinute, 0, 0, loc)
		}
		return cand.UTC(), nil
	case PeriodQuarterly:
		qStart := (int(m)-1)/3*3 + 1
		cand := time.Date(y, time.Month(qStart), s.RunDay, s.RunHour, s.RunMinute, 0, 0, loc)
		if !cand.After(local) {
			cand = time.Date(y, time.Month(qStart+3), s.RunDay, s.RunHour, s.RunMinute, 0, 0, loc)
		}
		return cand.UTC(), nil
	case PeriodYearly:
		cand := time.Date(y, time.Month(s.RunMonth), s.RunDay, s.RunHour, s.RunMinute, 0, 0, loc)
		if !cand.After(local) {
			cand = time.Date(y+1, time.Month(s.RunMonth), s.RunDay, s.RunHour, s.RunMinute, 0, 0, loc)
		}
		return cand.UTC(), nil
	default:
		return time.Time{}, fmt.Errorf("不支持的定时周期: %s", s.PeriodType)
	}
}

// PreviousPeriod returns the comparison window immediately preceding period
// (DoD/WoW/MoM/QoQ/YoY for calendar windows, or equal duration for custom).
func PreviousPeriod(period PeriodWindow) PeriodWindow {
	loc, canonicalTZ := LoadLocation(period.Timezone)
	startLocal := period.Start.In(loc)
	var prevStart, prevEnd time.Time
	var label string
	if period.PeriodType != PeriodCustom {
		calStart, _, _ := calendarBounds(period.PeriodType, startLocal, loc)
		if calStart.Equal(startLocal) {
			prevStart, prevEnd, label = calendarBounds(period.PeriodType, calStart.Add(-time.Second), loc)
		}
	}
	if prevStart.IsZero() {
		span := period.End.Sub(period.Start)
		if span < 0 {
			span = 0
		}
		prevEnd = period.Start.Add(-time.Millisecond).In(loc)
		prevStart = prevEnd.Add(-span).In(loc)
		label = fmt.Sprintf("%s ~ %s", prevStart.Format(displayDateLayout), prevEnd.Format(displayDateLayout))
	}
	return PeriodWindow{
		PeriodType:   period.PeriodType,
		Start:        prevStart.UTC(),
		End:          prevEnd.UTC(),
		Timezone:     canonicalTZ,
		Label:        label,
		DisplayStart: prevStart.In(loc).Format(displayTimeLayout),
		DisplayEnd:   prevEnd.In(loc).Format(displayTimeLayout),
	}
}

func DeltaComparisonLabelZH(periodType string) string {
	switch periodType {
	case PeriodDaily:
		return "较昨日（日环比）"
	case PeriodWeekly:
		return "较上周（周环比）"
	case PeriodMonthly:
		return "较上月（月环比）"
	case PeriodQuarterly:
		return "较上季（季环比）"
	case PeriodYearly:
		return "较上年（年同比）"
	default:
		return "较上一等长周期"
	}
}
