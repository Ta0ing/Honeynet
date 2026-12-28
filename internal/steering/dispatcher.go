package steering

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	MaxDeliveryAttempts = 4

	ConnectorTypeTraction  = "traction"
	ConnectorTypeNetDevice = "netdevice"

	DeliveryTractionApply  = "traction_apply"
	DeliveryTractionRevoke = "traction_revoke"
	DeliveryTractionFlush  = "traction_flush"
	DeliveryDarkIPApply    = "darkip_apply"
	DeliveryDarkIPRollback = "darkip_rollback"
)

// ValidatePushURL enforces SOAR-grade HTTPS webhook hygiene (no credentials,
// query parameters or fragments).
func ValidatePushURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(rawURL, "#") || len(rawURL) > 2048 {
		return errors.New("推送地址必须为 HTTPS，且不能包含账号、查询参数或片段")
	}
	return nil
}

// ValidateSharedSecret requires 32..512 UTF-8 bytes without leading/trailing whitespace.
func ValidateSharedSecret(secret string) error {
	if len(secret) < 32 || len(secret) > 512 || strings.TrimSpace(secret) != secret {
		return errors.New("签名密钥需要 32 至 512 字节，首尾不能留空")
	}
	return nil
}

// SignWebhookNotice computes "sha256=" + hex(HMAC-SHA256(secret, stamp+"\n"+idempotencyKey+"\n"+rawBody)).
func SignWebhookNotice(secret, stamp, idempotencyKey string, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(stamp + "\n" + idempotencyKey + "\n"))
	_, _ = mac.Write(rawBody)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookNotice verifies an inbound/outbound signed webhook notice with ±maxSkew tolerance.
func VerifyWebhookNotice(secret, stamp, idempotencyKey, signature string, rawBody []byte, now time.Time, maxSkew time.Duration) error {
	if secret == "" || stamp == "" || idempotencyKey == "" || signature == "" {
		return errors.New("缺少签名头或幂等键")
	}
	for i := 0; i < len(stamp); i++ {
		if stamp[i] < '0' || stamp[i] > '9' {
			return errors.New("时间戳格式无效")
		}
	}
	unixSec, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil {
		return errors.New("时间戳格式无效")
	}
	if maxSkew <= 0 {
		maxSkew = 5 * time.Minute
	}
	delta := now.Sub(time.Unix(unixSec, 0))
	if delta < -maxSkew || delta > maxSkew {
		return errors.New("签名时间戳已过期或时钟偏差过大")
	}
	expected := SignWebhookNotice(secret, stamp, idempotencyKey, rawBody)
	if !hmac.Equal([]byte(expected), []byte(strings.TrimSpace(signature))) {
		return errors.New("HMAC 签名校验失败")
	}
	return nil
}

// EndpointResolver looks up a connector's enabled state, push URL and HMAC secret at send time.
type EndpointResolver func(connectorType, connectorID string) (enabled bool, pushURL, secret string, err error)

// Dispatcher processes durable SteeringDelivery webhook tasks asynchronously.
type Dispatcher struct {
	db          *gorm.DB
	client      *http.Client
	now         func() time.Time
	resolve     EndpointResolver
	onUpdate    func(delivery store.SteeringDelivery)
	leaderCheck func() bool
	wake        chan struct{}
}

const staleSendingLease = 30 * time.Second

func NewDispatcher(db *gorm.DB, resolve EndpointResolver) *Dispatcher {
	return &Dispatcher{
		db:      db,
		client:  &http.Client{Timeout: 10 * time.Second},
		now:     time.Now,
		resolve: resolve,
		wake:    make(chan struct{}, 1),
	}
}

func (d *Dispatcher) SetClient(client *http.Client) {
	if client != nil {
		d.client = client
	}
}

func (d *Dispatcher) SetClock(now func() time.Time) {
	if now != nil {
		d.now = now
	}
}

func (d *Dispatcher) SetOnUpdate(fn func(store.SteeringDelivery)) {
	d.onUpdate = fn
}

func (d *Dispatcher) SetLeaderCheck(fn func() bool) {
	d.leaderCheck = fn
}

func (d *Dispatcher) isLeader() bool {
	return d.leaderCheck == nil || d.leaderCheck()
}

func (d *Dispatcher) resetStaleSending(now time.Time, onlyExpired bool) {
	q := d.db.Model(&store.SteeringDelivery{}).Where("status = ?", "sending")
	if onlyExpired {
		cutoff := now.Add(-staleSendingLease)
		q = q.Where("last_attempt IS NULL OR last_attempt <= ?", cutoff)
	}
	if err := q.Updates(map[string]any{"status": "retrying", "next_attempt": now}).Error; err != nil {
		log.Printf("steering dispatcher reset stale sending: %v", err)
	}
}

func (d *Dispatcher) Start(ctx context.Context) {
	if d.isLeader() {
		d.resetStaleSending(d.now().UTC(), d.leaderCheck != nil)
	}
	go d.loop(ctx)
}

func (d *Dispatcher) Notify() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// SupersedePending marks older unsent deliveries for a lease (or entire connector when leaseID == "")
// as superseded so a revoke or emergency kill-switch never delivers a stale apply afterwards.
func SupersedePending(tx *gorm.DB, connectorType, connectorID, leaseID string) error {
	q := tx.Model(&store.SteeringDelivery{}).
		Where("connector_type = ? AND connector_id = ? AND status IN ?", connectorType, connectorID, []string{"pending", "retrying"})
	if leaseID != "" {
		q = q.Where("lease_id = ?", leaseID)
	}
	return q.Updates(map[string]any{"status": "superseded", "last_error": "superseded by newer steering transition"}).Error
}

// Enqueue persists a deterministic SteeringDelivery inside tx.
func Enqueue(tx *gorm.DB, item store.SteeringDelivery) error {
	if item.ID == "" {
		item.Base = store.NewBase()
	}
	if item.IdempotencyKey == "" {
		key := fmt.Sprintf("%s|%s|%s|%s|%d", item.Kind, item.ConnectorType, item.ConnectorID, item.LeaseID, item.LeaseRevision)
		item.IdempotencyKey = uuid.NewSHA1(uuid.NameSpaceOID, []byte("honeynet-steering|"+key)).String()
	}
	if item.Status == "" {
		item.Status = "pending"
	}
	if item.NextAttempt.IsZero() {
		item.NextAttempt = time.Now().UTC()
	}
	sum := sha256.Sum256(item.Payload)
	item.ReceiptDigest = hex.EncodeToString(sum[:])
	return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "idempotency_key"}}, DoNothing: true}).Create(&item).Error
}

// Retry resets a failed, skipped or superseded delivery back to pending.
func (d *Dispatcher) Retry(id string) error {
	now := d.now().UTC()
	res := d.db.Model(&store.SteeringDelivery{}).
		Where("id = ? AND status IN ?", id, []string{"failed", "skipped"}).
		Updates(map[string]any{"status": "pending", "attempt": 0, "http_status": 0, "last_error": "", "next_attempt": now, "delivered_at": nil})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	d.Notify()
	return nil
}

// SendTest sends a one-shot signed test notice without queuing retries.
func (d *Dispatcher) SendTest(ctx context.Context, pushURL, secret, connectorType, connectorID string) error {
	if err := ValidatePushURL(pushURL); err != nil {
		return err
	}
	if err := ValidateSharedSecret(secret); err != nil {
		return err
	}
	id := uuid.NewString()
	now := d.now().UTC()
	body, err := json.Marshal(map[string]any{
		"version":        1,
		"type":           "honeynet.steering.test",
		"id":             id,
		"connector_type": connectorType,
		"connector_id":   connectorID,
		"occurred_at":    now,
	})
	if err != nil {
		return err
	}
	_, err = d.postSigned(ctx, pushURL, secret, id, body)
	return err
}

// ProcessDue claims and sends due pending/retrying deliveries.
func (d *Dispatcher) ProcessDue(ctx context.Context) error {
	now := d.now().UTC()
	dueExpr := "next_attempt <= ?"
	if d.db.Dialector.Name() == "sqlite" {
		dueExpr = "julianday(next_attempt) <= julianday(?)"
	}
	var items []store.SteeringDelivery
	if err := d.db.Where("status IN ? AND "+dueExpr, []string{"pending", "retrying"}, now).
		Order("next_attempt ASC").Limit(20).Find(&items).Error; err != nil {
		return err
	}
	for i := range items {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		d.processOne(ctx, &items[i])
	}
	return nil
}

func (d *Dispatcher) loop(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("panic recovered in steering dispatcher: %v\n%s", r, debug.Stack())
		}
	}()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	wasLeader := d.isLeader()
	for {
		leader := d.isLeader()
		if leader {
			if !wasLeader {
				d.resetStaleSending(d.now().UTC(), true)
			}
			if err := d.ProcessDue(ctx); err != nil && ctx.Err() == nil {
				log.Printf("steering dispatcher: %v", err)
			}
		}
		wasLeader = leader
		select {
		case <-ctx.Done():
			return
		case <-d.wake:
		case <-ticker.C:
		}
	}
}

func (d *Dispatcher) processOne(parent context.Context, item *store.SteeringDelivery) {
	now := d.now().UTC()
	claimed := d.db.Model(&store.SteeringDelivery{}).
		Where("id = ? AND status IN ? AND attempt = ?", item.ID, []string{"pending", "retrying"}, item.Attempt).
		Updates(map[string]any{"status": "sending", "attempt": gorm.Expr("attempt + 1"), "last_attempt": now})
	if claimed.Error != nil || claimed.RowsAffected == 0 {
		return
	}
	item.Attempt++

	if d.resolve == nil {
		d.failPermanently(item, 0, "steering endpoint resolver unavailable")
		return
	}
	enabled, pushURL, secret, err := d.resolve(item.ConnectorType, item.ConnectorID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			d.failPermanently(item, 0, "连接器不存在或已移除")
			return
		}
		d.retryOrFail(item, 0, "连接器状态暂时无法读取")
		return
	}
	if !enabled {
		d.updateTerminal(item, "skipped", 0, "连接器未启用")
		return
	}
	if err := ValidatePushURL(pushURL); err != nil {
		d.failPermanently(item, 0, err.Error())
		return
	}
	if err := ValidateSharedSecret(secret); err != nil {
		d.failPermanently(item, 0, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	code, sendErr := d.postSigned(ctx, pushURL, secret, item.IdempotencyKey, []byte(item.Payload))
	cancel()
	if sendErr == nil {
		delivered := d.now().UTC()
		d.db.Model(&store.SteeringDelivery{}).Where("id = ?", item.ID).Updates(map[string]any{
			"status": "sent", "http_status": code, "last_error": "", "delivered_at": delivered,
		})
		item.Status, item.HTTPStatus, item.LastError, item.DeliveredAt = "sent", code, "", &delivered
		if d.onUpdate != nil {
			d.onUpdate(*item)
		}
		return
	}
	d.retryOrFail(item, code, sanitizeDeliveryError(sendErr.Error(), pushURL, secret))
}

func (d *Dispatcher) postSigned(ctx context.Context, pushURL, secret, idempotencyKey string, body []byte) (int, error) {
	stamp := strconv.FormatInt(d.now().UTC().Unix(), 10)
	sig := SignWebhookNotice(secret, stamp, idempotencyKey, body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pushURL, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("推送地址无效")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", idempotencyKey)
	req.Header.Set("X-Honeynet-Timestamp", stamp)
	req.Header.Set("X-Honeynet-Signature", sig)
	req.GetBody = nil

	client := *d.client
	client.Timeout = 10 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return 0, errors.New("HTTPS 推送投递失败，请核对网络与证书")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return res.StatusCode, fmt.Errorf("接收端返回 HTTP %d", res.StatusCode)
	}
	return res.StatusCode, nil
}

func (d *Dispatcher) retryOrFail(item *store.SteeringDelivery, httpStatus int, msg string) {
	if item.Attempt >= MaxDeliveryAttempts {
		d.failPermanently(item, httpStatus, msg)
		return
	}
	next := d.now().UTC().Add(backoffDelay(item.Attempt))
	d.db.Model(&store.SteeringDelivery{}).Where("id = ?", item.ID).Updates(map[string]any{
		"status": "retrying", "http_status": httpStatus, "last_error": msg, "next_attempt": next,
	})
	item.Status, item.HTTPStatus, item.LastError, item.NextAttempt = "retrying", httpStatus, msg, next
	if d.onUpdate != nil {
		d.onUpdate(*item)
	}
}

func (d *Dispatcher) failPermanently(item *store.SteeringDelivery, httpStatus int, msg string) {
	d.updateTerminal(item, "failed", httpStatus, msg)
}

func (d *Dispatcher) updateTerminal(item *store.SteeringDelivery, status string, httpStatus int, msg string) {
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	d.db.Model(&store.SteeringDelivery{}).Where("id = ?", item.ID).Updates(map[string]any{
		"status": status, "http_status": httpStatus, "last_error": msg,
	})
	item.Status, item.HTTPStatus, item.LastError = status, httpStatus, msg
	if d.onUpdate != nil {
		d.onUpdate(*item)
	}
}

func backoffDelay(attempt int) time.Duration {
	switch attempt {
	case 1:
		return 5 * time.Second
	case 2:
		return 30 * time.Second
	default:
		return 2 * time.Minute
	}
}

func sanitizeDeliveryError(msg, pushURL, secret string) string {
	if pushURL != "" {
		msg = strings.ReplaceAll(msg, pushURL, "[redacted]")
	}
	if secret != "" {
		msg = strings.ReplaceAll(msg, secret, "[redacted]")
	}
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	return msg
}

// BuildNoticePayload marshals a canonical signed steering notice JSON document.
func BuildNoticePayload(noticeType, id string, occurredAt time.Time, fields map[string]any) datatypes.JSON {
	doc := map[string]any{
		"version":     1,
		"type":        noticeType,
		"id":          id,
		"occurred_at": occurredAt.UTC().Truncate(time.Millisecond),
	}
	for k, v := range fields {
		doc[k] = v
	}
	raw, _ := json.Marshal(doc)
	return datatypes.JSON(raw)
}
