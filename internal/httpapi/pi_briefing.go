package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	aimodule "github.com/honeynet/honeynet/internal/ai"
)

// Pi runs in the console. The server owns the model credentials, tool scope,
// immutable evidence and all navigation targets. No prompt or tool arguments
// from the browser are ever passed to the provider.
var piTopics = map[string]struct{ action, path string }{
	"coverage": {"核对部署与回执", "/dashboard?check=coverage"},
	"delivery": {"检查上传队列", "/dashboard?check=delivery"},
	"alerts":   {"复核待确认告警", "/alerts?status=new"},
}

type piMetric struct {
	Label string `json:"label"`
	Value int64  `json:"value"`
	Focus string `json:"focus,omitempty"`
}

const confirmedIPLabel = "已确认覆盖 IP"
const addressReviewPath = "/dashboard?check=addresses"

func (a addressCoverage) metrics() []piMetric {
	values := []piMetric{{Label: "授权业务 IP（去重）", Value: int64(a.count), Focus: "addresses"}}
	// No inventory means no denominator. Never infer zero gaps or zero coverage.
	if a.count > 0 {
		values = append(values, piMetric{Label: confirmedIPLabel, Value: int64(a.confirmed)},
			piMetric{Label: "待核实业务 IP", Value: int64(a.count - a.confirmed)})
	}
	return values
}

func (s operationsTotals) metrics(topic string) []piMetric {
	count := func(label string, value int) piMetric {
		return piMetric{Label: label, Value: int64(value)}
	}
	switch topic {
	case "coverage":
		c := s.Coverage
		values := []piMetric{
			count("纳管节点", s.Nodes), count("运行已核实节点", c.Confirmed),
			count("无运行目标节点", c.NoTarget), count("运行待核实节点", c.Unverified),
			count("未就绪蜜饵", c.PendingDecoys),
		}
		if a := s.addresses; a != nil {
			l := a.listeners
			values = append(values, count("仅本机监听实例", l.Loopback), count("通配监听实例", l.Wildcard),
				count("指定 IP 监听实例", l.Explicit), count("监听地址不明实例", l.Unknown), count("运行待核实实例", l.Unverified))
			values = append(values, a.metrics()...)
		}
		return values
	case "delivery":
		d := s.Delivery
		return []piMetric{
			count("纳管节点", s.Nodes), count("缺少有效投递数据节点", d.Unknown),
			count("需关注节点（去重）", d.Attention), count("本地写入失败节点", d.WriteFailed),
			count("高水位节点", d.High), count("连续上传失败节点", d.Failures),
			count("预计五分钟内到高水位节点", d.Approaching), count("预测到期待复核节点", d.AwaitingSample),
			{Label: "已报告的排队事件", Value: d.Queued},
		}
	case "alerts":
		return []piMetric{
			{Label: "待确认告警", Value: s.Alerts.Pending},
			{Label: "其中高危和紧急", Value: s.Alerts.Urgent, Focus: "urgent"},
			{Label: "其中已满一小时", Value: s.Alerts.Aging, Focus: "aging"},
		}
	default:
		return nil
	}
}

func (s operationsTotals) nodeReview() bool {
	c := s.Coverage
	return c.NoTarget > 0 || c.Unverified > 0 || c.PendingDecoys > 0
}

// Only concrete adverse counters generate recommendations. A missing
// inventory is an information gap, independent of node health.
func (s operationsTotals) needsReview(topic string) bool {
	switch topic {
	case "alerts":
		return s.Alerts.Pending > 0
	case "coverage":
		return s.nodeReview() || s.addresses != nil && s.addresses.count > s.addresses.confirmed
	case "delivery":
		return s.Delivery.Unknown > 0 || s.Delivery.Attention > 0 || s.Delivery.Queued > 0
	default:
		return false
	}
}

// Keep metric names and values together. Neither source accepts model-written
// numbers, explanations, links or actions. The model can only rank topics.
func (s operationsTotals) reasons(topic string) (headline, detail string) {
	switch topic {
	case "alerts":
		a := s.Alerts
		return fmt.Sprintf("待确认告警 %d 条", a.Pending),
			fmt.Sprintf("其中高危和紧急 %d 条，已满一小时 %d 条。两项可能重叠。", a.Urgent, a.Aging)
	case "coverage":
		c := s.Coverage
		if s.Nodes > 0 {
			headline = fmt.Sprintf("%d/%d 个节点运行已核实", c.Confirmed, s.Nodes)
		}
		if s.nodeReview() {
			detail = fmt.Sprintf("待核实 %d 个节点，无运行目标 %d 个节点，未就绪蜜饵 %d 个。", c.Unverified, c.NoTarget, c.PendingDecoys)
		}
		if a := s.addresses; a != nil {
			if headline != "" {
				headline += "，"
			}
			if a.count == 0 {
				headline += "暂无授权清单，业务 IP 覆盖未核实"
			} else {
				headline += fmt.Sprintf("%d/%d 个业务 IP 已确认覆盖", a.confirmed, a.count)
				if gaps := a.count - a.confirmed; gaps > 0 {
					detail += fmt.Sprintf("待核实业务 IP %d 个，请核对地址归属和监听配置。", gaps)
				}
			}
		}
		return headline, detail
	case "delivery":
		d := s.Delivery
		if d.Unknown > 0 {
			return fmt.Sprintf("%d 个节点缺少投递观测", d.Unknown),
				fmt.Sprintf("已上报的节点中，需关注 %d 个，排队事件 %d 条。", d.Attention, d.Queued)
		}
		if d.Queued == 0 {
			return fmt.Sprintf("%d 个节点投递需关注", d.Attention),
				fmt.Sprintf("排队事件 %d 条，请核对失败记录、水位和预测。", d.Queued)
		}
		return fmt.Sprintf("已报告的排队事件 %d 条", d.Queued),
			fmt.Sprintf("需关注 %d 个节点。排队量需结合水位和失败记录核实。", d.Attention)
	}
	return "", ""
}

type piRun struct {
	owner     AuthUser
	model     aimodule.Status
	objective string
	expires   time.Time
	totals    operationsTotals
	observed  time.Time
	scope     string
	proposed  map[string]bool
	receipts  map[string]string
}

type piBriefings struct {
	api    *API
	mu     sync.Mutex
	runs   map[string]*piRun
	active map[string]bool
}

func (a *API) piRoutes(staff *gin.RouterGroup) *piBriefings {
	p := &piBriefings{api: a, runs: make(map[string]*piRun), active: make(map[string]bool)}
	pi := staff.Group("/pi", limitRequestBody(4096))
	pi.POST("/snapshot", p.snapshot)
	pi.Use(p.ready)
	pi.POST("/plan", p.slot, p.plan)
	pi.GET("/runs/:id/evidence/:topic", p.evidence)
	pi.POST("/runs/:id/summary", p.slot, p.summary)
	return p
}

func (p *piBriefings) ready(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	var status aimodule.Status
	if provider := p.api.piProvider(); provider != nil {
		status = provider.Status()
	}
	if !status.Enabled || !status.Configured {
		fail(c, http.StatusConflict, "AI_DISABLED", "AI 分析尚未启用或模型配置不完整")
		c.Abort()
		return
	}
	c.Next()
}

// Limit provider concurrency without holding the session lock across I/O.
func (p *piBriefings) slot(c *gin.Context) {
	id := currentUser(c).ID
	p.mu.Lock()
	if p.active[id] || len(p.active) >= 4 || (p.api.piLocal != nil && len(p.active) > 0) {
		p.mu.Unlock()
		fail(c, 429, "PI_BUSY", "研判正在进行，请稍后再试")
		c.Abort()
		return
	}
	p.active[id] = true
	p.mu.Unlock()
	defer func() { p.mu.Lock(); delete(p.active, id); p.mu.Unlock() }()
	c.Next()
}

func strictPiJSON(reader io.Reader, target any) bool {
	dec := json.NewDecoder(reader)
	dec.DisallowUnknownFields()
	return dec.Decode(target) == nil && dec.Decode(new(any)) == io.EOF
}

func (p *piBriefings) infer(c *gin.Context, model aimodule.Status, req aimodule.Request, out any) bool {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Minute)
	defer cancel()
	resp, err := p.api.piProvider().AnalyzeAt(ctx, req, model)
	if model != p.api.piProvider().Status() {
		expiredPiRun(c)
		return false
	}
	if err != nil || ctx.Err() != nil {
		fail(c, 502, "PI_PROVIDER_ERROR", "模型调用失败，请检查配置后重试")
		return false
	}
	if !strictPiJSON(strings.NewReader(string(resp.JSON)), out) {
		invalidPiResponse(c)
		return false
	}
	return true
}

func invalidPiResponse(c *gin.Context) {
	fail(c, 502, "PI_INVALID_RESPONSE", "模型结果无法核验，请重新生成")
}

func piObjective(c *gin.Context) string {
	var req struct {
		Objective string `json:"objective"`
	}
	if !strictPiJSON(c.Request.Body, &req) || (req.Objective != "shift" && req.Objective != "coverage" && req.Objective != "delivery") {
		fail(c, 400, "PI_INVALID_OBJECTIVE", "请选择值班简报、覆盖核查或投递排查")
		return ""
	}
	return req.Objective
}

// A snapshot is available even with no AI runtime. Publish only the verified
// follow-up topics, never tool receipts for model inference.
func (p *piBriefings) snapshot(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	objective := piObjective(c)
	if objective == "" {
		return
	}
	topics := briefingTopics(objective)
	run := &piRun{owner: currentUser(c), objective: objective}
	if !p.capture(c, run, topics) {
		return
	}
	records := make([]gin.H, 0, len(topics))
	for _, topic := range topics {
		records = append(records, gin.H{"topic": topic, "metrics": run.evidenceMetrics(topic)})
	}
	report := run.report(topics)
	id := uuid.NewString()
	if !p.publish(c, id, run) {
		return
	}
	setAuditChange(c, "pi_briefing", id, nil, gin.H{"objective": objective, "topics": topics,
		"summary_source": "snapshot", "observed_at": run.observed, "recommendations": len(run.proposed)})
	report["run_id"], report["topics"], report["records"] = id, topics, records
	report["observed_at"], report["expires_at"] = run.observed, run.expires
	ok(c, report)
}

func (p *piBriefings) plan(c *gin.Context) {
	objective := piObjective(c)
	if objective == "" {
		return
	}
	model := p.api.piProvider().Status()
	var plan struct {
		Topics []string `json:"topics"`
	}
	if !p.infer(c, model, aimodule.Request{
		Task:           "为本次值班选择需要核查的只读统计。shift 为交接班，优先全面检查。coverage 为节点运行与业务 IP 覆盖核查，delivery 为事件投递，专项检查必须包含同名主题。alerts 为待确认告警。",
		Evidence:       map[string]any{"objective": objective},
		OutputSchema:   p.api.localOrderSchema("topics", briefingTopics(objective)),
		OutputContract: `{"topics":["coverage","delivery","alerts"]}。仅选所需主题，按优先级排列，至少一项，不得重复。`,
	}, &plan) {
		return
	}
	if len(plan.Topics) == 0 || len(plan.Topics) > len(piTopics) || objective != "shift" && !slices.Contains(plan.Topics, objective) {
		invalidPiResponse(c)
		return
	}
	run := &piRun{owner: currentUser(c), model: model, objective: objective, receipts: map[string]string{}}
	for _, topic := range plan.Topics {
		if _, ok := piTopics[topic]; !ok || run.receipts[topic] != "" {
			invalidPiResponse(c)
			return
		}
		run.receipts[topic] = uuid.NewString()
	}
	id := uuid.NewString()
	if !p.capture(c, run, plan.Topics) || !p.publish(c, id, run) {
		return
	}
	setAuditChange(c, "pi_briefing", id, nil, gin.H{"objective": objective, "topics": plan.Topics, "observed_at": run.observed})
	ok(c, gin.H{"run_id": id, "observed_at": run.observed, "expires_at": run.expires, "topics": plan.Topics})
}

func (p *piBriefings) capture(c *gin.Context, run *piRun, topics []string) bool {
	coverage := slices.Contains(topics, "coverage")
	s, err := p.api.readSnapshot(c.Request.Context(), coverage, coverage)
	if err != nil {
		fail(c, 503, "POSTURE_UNAVAILABLE", "未能读取巡检数据，请稍后再试")
		return false
	}
	run.totals, run.expires = s.operationsTotals, s.ObservedAt.Add(3*time.Minute)
	run.observed, run.scope = s.ObservedAt, s.scopeHash()
	return true
}

func (p *piBriefings) current(run *piRun) bool {
	return time.Now().Before(run.expires) && (!run.model.Enabled || p.api.piProvider() != nil && run.model == p.api.piProvider().Status())
}

// One local and one model run per operator. An unavailable provider must not
// invalidate the local evidence already in the operator's drawer.
func (p *piBriefings) publish(c *gin.Context, id string, run *piRun) bool {
	p.mu.Lock()
	if !p.current(run) {
		p.mu.Unlock()
		expiredPiRun(c)
		return false
	}
	for key, old := range p.runs {
		if !p.current(old) || old.owner.ID == run.owner.ID && old.model.Enabled == run.model.Enabled {
			delete(p.runs, key)
		}
	}
	if len(p.runs) >= 128 {
		p.mu.Unlock()
		fail(c, 429, "PI_BUSY", "简报会话已满，请稍后再试")
		return false
	}
	p.runs[id] = run
	p.mu.Unlock()
	return true
}

type piReceipt struct {
	Topic   string `json:"topic"`
	Receipt string `json:"receipt"`
}

func expiredPiRun(c *gin.Context) {
	fail(c, 410, "PI_EXPIRED", "简报会话已失效，请重新生成")
}

func (r *piRun) verified(proof []piReceipt) bool {
	if len(proof) != len(r.receipts) {
		return false
	}
	seen := map[string]bool{}
	for _, v := range proof {
		if v.Receipt == "" || seen[v.Topic] || r.receipts[v.Topic] != v.Receipt {
			return false
		}
		seen[v.Topic] = true
	}
	return true
}

// Atomically consume a complete set of receipts before the second model call.
// Runs are immutable after publication. No provider or HTTP I/O under the lock.
func (p *piBriefings) lookup(c *gin.Context, proof []piReceipt, consume bool) *piRun {
	id, owner, model := c.Param("id"), currentUser(c), p.api.piProvider().Status()
	p.mu.Lock()
	run := p.runs[id]
	expired := run == nil || run.receipts == nil || run.owner != owner || !time.Now().Before(run.expires) || run.model != model
	invalid := !expired && consume && !run.verified(proof)
	if consume && !expired && !invalid {
		delete(p.runs, id)
	}
	p.mu.Unlock()
	if expired {
		expiredPiRun(c)
		return nil
	}
	if invalid {
		fail(c, 400, "PI_INVALID_RECEIPT", "取证回执无效或不完整")
		return nil
	}
	return run
}

func (p *piBriefings) evidence(c *gin.Context) {
	run := p.lookup(c, nil, false)
	if run == nil {
		return
	}
	topic := c.Param("topic")
	if run.receipts[topic] == "" {
		fail(c, 403, "PI_TOPIC_DISABLED", "该主题不在本次计划内")
		return
	}
	ok(c, gin.H{"topic": topic, "receipt": run.receipts[topic], "metrics": run.evidenceMetrics(topic)})
}

func (p *piBriefings) summary(c *gin.Context) {
	var req struct {
		Evidence []piReceipt `json:"evidence"`
	}
	if !strictPiJSON(c.Request.Body, &req) {
		fail(c, 400, "PI_INVALID_RECEIPT", "取证回执格式错误")
		return
	}
	run := p.lookup(c, req.Evidence, true)
	if run == nil {
		return
	}
	metrics := map[string]any{"objective": run.objective}
	topics := make([]string, 0, len(req.Evidence))
	for _, v := range req.Evidence {
		// Only labels and counts cross the provider boundary. Console filters stay local.
		counts := map[string]int64{}
		for _, metric := range run.totals.metrics(v.Topic) {
			counts[metric.Label] = metric.Value
		}
		metrics[v.Topic] = counts
		topics = append(topics, v.Topic)
	}
	var ranked struct {
		Priority []string `json:"priority"`
	}
	allowed, _ := json.Marshal(topics)
	if !p.infer(c, run.model, aimodule.Request{
		Task:           "根据证据将以下主题按紧急程度排列，优先关注高危告警：" + string(allowed) + "。只给出主题名列表。",
		Evidence:       metrics,
		OutputSchema:   p.api.localOrderSchema("priority", topics),
		OutputContract: `{"priority":` + string(allowed) + `}。必须输出完整的 JSON 对象，只能对所给的英文主题重新排序。`,
	}, &ranked) {
		return
	}
	if len(ranked.Priority) != len(topics) {
		invalidPiResponse(c)
		return
	}
	for i, topic := range ranked.Priority {
		if run.receipts[topic] == "" || slices.Contains(ranked.Priority[:i], topic) {
			invalidPiResponse(c)
			return
		}
	}
	done := *run
	done.receipts = nil
	report := done.report(ranked.Priority)
	if !p.publish(c, c.Param("id"), &done) {
		return
	}
	setAuditChange(c, "pi_briefing", c.Param("id"), nil, gin.H{"objective": run.objective, "topics": topics, "priority": ranked.Priority,
		"recommendations": len(done.proposed), "summary_source": report["summary_source"]})
	ok(c, report)
}

// Build actions and their frozen baselines from the same server-side evidence.
// A ranking can select an existing signal, never manufacture one.
func (run *piRun) report(priority []string) gin.H {
	run.proposed = map[string]bool{}
	recommendations := make([]gin.H, 0, len(priority))
	var headlines []string
	var note string
	for _, topic := range priority {
		if !run.totals.needsReview(topic) {
			if topic == "coverage" && run.totals.addresses != nil {
				note, _ = run.totals.reasons(topic)
			}
			continue
		}
		run.proposed[topic] = true
		headline, reason := run.totals.reasons(topic)
		headlines = append(headlines, headline)
		target := piTopics[topic]
		if topic == "coverage" && !run.totals.nodeReview() {
			target.action, target.path = "核对业务地址清单", addressReviewPath
		}
		recommendations = append(recommendations, gin.H{"topic": topic, "reason": reason, "action": target.action, "path": target.path})
	}
	source := "snapshot"
	var summary string
	if len(headlines) > 0 {
		summary = strings.Join(headlines, "，") + "。"
		if run.model.Enabled {
			source = "model"
		}
	}
	if note != "" {
		summary += note + "。"
	}
	if run.totals.Nodes == 0 && (slices.Contains(priority, "delivery") || slices.Contains(priority, "coverage")) {
		summary += "暂无纳管节点，无法判断节点状态。"
	}
	if summary == "" {
		summary = "本次快照所选指标没有待跟进项。"
	}
	report := gin.H{"summary": summary, "summary_source": source, "recommendations": recommendations}
	if run.totals.interactions.enabled() {
		report["interactions"] = run.totals.interactions
	}
	if run.totals.steering.enabled() {
		report["steering"] = run.totals.steering
	}
	return report
}
