package alerting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const maxAttempts = 4
const staleSendingLease = 30 * time.Second

type Dispatcher struct {
	db            *gorm.DB
	sender        *Sender
	consoleURL    string
	leaderCheck   func() bool
	decryptConfig func([]byte) ([]byte, error)
	wake          chan struct{}
}

func NewDispatcher(db *gorm.DB, consoleURL string) *Dispatcher {
	return &Dispatcher{db: db, sender: NewSender(), consoleURL: strings.TrimRight(consoleURL, "/"), wake: make(chan struct{}, 1)}
}

func (d *Dispatcher) SetLeaderCheck(fn func() bool) {
	d.leaderCheck = fn
}

// SetConfigDecryptor registers an optional hook to decrypt AlertChannel.Config
// secrets before validation, outbound delivery, and error redaction. On error
// delivery fails closed so raw ciphertext is never transmitted.
func (d *Dispatcher) SetConfigDecryptor(fn func([]byte) ([]byte, error)) {
	d.decryptConfig = fn
}

func (d *Dispatcher) decryptChannel(channel store.AlertChannel) (store.AlertChannel, error) {
	if d.decryptConfig == nil || len(channel.Config) == 0 {
		return channel, nil
	}
	plain, err := d.decryptConfig(channel.Config)
	if err != nil {
		return store.AlertChannel{}, errors.New("alert channel secret decryption failed")
	}
	channel.Config = plain
	return channel, nil
}

func (d *Dispatcher) isLeader() bool {
	return d.leaderCheck == nil || d.leaderCheck()
}

func (d *Dispatcher) resetStaleSending(now time.Time, onlyExpired bool) {
	q := d.db.Model(&store.AlertDelivery{}).Where("status = ?", "sending")
	if onlyExpired {
		cutoff := now.Add(-staleSendingLease)
		q = q.Where("last_attempt IS NULL OR last_attempt <= ?", cutoff)
	}
	if err := q.Updates(map[string]any{"status": "retrying", "next_attempt": now}).Error; err != nil {
		log.Printf("alert dispatcher reset stale sending: %v", err)
	}
}

func (d *Dispatcher) Start(ctx context.Context) {
	if d.isLeader() {
		d.resetStaleSending(time.Now().UTC(), d.leaderCheck != nil)
	}
	go d.loop(ctx)
}

func (d *Dispatcher) Enqueue(alert store.Alert, channelIDs []string) error {
	return d.EnqueueWithDB(d.db, alert, channelIDs)
}

// EnqueueWithDB allows event ingestion to create AlertDelivery rows in the
// same MySQL transaction as the alert and receipt. Delivery dispatch remains
// asynchronous; the unique alert/channel index makes retries idempotent.
func (d *Dispatcher) EnqueueWithDB(db *gorm.DB, alert store.Alert, channelIDs []string) error {
	query := db.Where("enabled = ?", true)
	if len(channelIDs) > 0 {
		query = query.Where("id IN ?", channelIDs)
	} else {
		// Empty rule destinations retain broadcast for ordinary channels.
		// SOAR is opt-in even if its channel is enabled.
		query = query.Where("type <> ?", SOAR)
	}
	var channels []store.AlertChannel
	if err := query.Find(&channels).Error; err != nil {
		return err
	}
	now := time.Now()
	for _, channel := range channels {
		delivery := store.AlertDelivery{
			Base: store.NewBase(), AlertID: alert.ID, ChannelID: channel.ID, ChannelName: channel.Name,
			ChannelType: channel.Type, Status: "pending", NextAttempt: now,
		}
		if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&delivery).Error; err != nil {
			return err
		}
	}
	if db == d.db {
		d.notify()
	}
	return nil
}

func (d *Dispatcher) Notify() { d.notify() }

func (d *Dispatcher) Test(ctx context.Context, channel store.AlertChannel) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	decrypted, decErr := d.decryptChannel(channel)
	if decErr != nil {
		return decErr
	}
	if err := d.sender.Send(ctx, decrypted, TestMessage(d.consoleURL)); err != nil {
		return fmt.Errorf("%s", redactError(decrypted, err))
	}
	return nil
}

func (d *Dispatcher) Retry(id string) error {
	result := d.db.Model(&store.AlertDelivery{}).Where("id = ?", id).
		Where("channel_type <> ? OR status IN ?", SOAR, []string{"failed", "skipped"}).Updates(map[string]any{
		"status": "pending", "attempt": 0, "last_error": "", "next_attempt": time.Now(), "delivered_at": nil,
	})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	d.notify()
	return nil
}

func (d *Dispatcher) ProcessDue(ctx context.Context) error {
	var deliveries []store.AlertDelivery
	if err := d.db.Where("status IN ? AND next_attempt <= ?", []string{"pending", "retrying"}, time.Now()).Order("next_attempt ASC").Limit(20).Find(&deliveries).Error; err != nil {
		return err
	}
	for i := range deliveries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		d.process(ctx, &deliveries[i])
	}
	return nil
}

func (d *Dispatcher) loop(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("panic recovered in alert dispatcher: %v\n%s", r, debug.Stack())
		}
	}()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	wasLeader := d.isLeader()
	for {
		leader := d.isLeader()
		if leader {
			if !wasLeader {
				d.resetStaleSending(time.Now().UTC(), true)
			}
			if err := d.ProcessDue(ctx); err != nil && ctx.Err() == nil {
				log.Printf("alert dispatcher: %v", err)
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

func (d *Dispatcher) process(parent context.Context, delivery *store.AlertDelivery) {
	now := time.Now()
	claimed := d.db.Model(&store.AlertDelivery{}).
		Where("id = ? AND status IN ? AND attempt = ? AND next_attempt <= ?", delivery.ID, []string{"pending", "retrying"}, delivery.Attempt, now).
		Updates(map[string]any{"status": "sending", "attempt": gorm.Expr("attempt + 1"), "last_attempt": now})
	if claimed.Error != nil || claimed.RowsAffected == 0 {
		return
	}
	delivery.Attempt++
	var alert store.Alert
	var channel store.AlertChannel
	lookupErr := d.db.First(&alert, "id = ?", delivery.AlertID).Error
	if lookupErr == nil {
		lookupErr = d.db.First(&channel, "id = ?", delivery.ChannelID).Error
	}
	if lookupErr != nil {
		if !errors.Is(lookupErr, gorm.ErrRecordNotFound) {
			d.retryFailure(delivery, "alert or channel lookup temporarily unavailable")
			return
		}
		d.failPermanently(delivery.ID, "alert or channel no longer exists")
		return
	}
	if !channel.Enabled {
		d.db.Model(delivery).Updates(map[string]any{"status": "skipped", "last_error": "channel is disabled"})
		return
	}
	if channel.Type == SOAR || delivery.ChannelType == SOAR {
		if channel.Type != delivery.ChannelType || delivery.Attempt > maxAttempts {
			d.failPermanently(delivery.ID, "SOAR 投递类型已变化或超出重试上限")
			return
		}
		// A rule can be disabled or unbound between enqueue and a retry.
		var rule store.AlertRule
		var ids []string
		err := d.db.Select("enabled", "channel_ids").First(&rule, "id = ?", alert.RuleID).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			d.retryFailure(delivery, "SOAR 规则暂时无法核对")
			return
		}
		if !rule.Enabled || json.Unmarshal(rule.ChannelIDs, &ids) != nil || !slices.Contains(ids, channel.ID) {
			d.db.Model(delivery).Updates(map[string]any{"status": "skipped", "last_error": "SOAR 规则未启用或未明确指定该通道"})
			return
		}
	}
	decrypted, decErr := d.decryptChannel(channel)
	if decErr != nil {
		d.failPermanently(delivery.ID, "告警通道密钥解密失败")
		return
	}
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	err := d.sender.Send(ctx, decrypted, Message{Alert: alert, ConsoleURL: d.consoleURL})
	cancel()
	if err == nil {
		d.db.Model(delivery).Updates(map[string]any{"status": "sent", "last_error": "", "delivered_at": time.Now()})
		return
	}
	d.retryFailure(delivery, redactError(decrypted, err))
}

func (d *Dispatcher) retryFailure(delivery *store.AlertDelivery, message string) {
	if delivery.Attempt >= maxAttempts {
		d.failPermanently(delivery.ID, message)
		return
	}
	d.db.Model(delivery).Updates(map[string]any{
		"status": "retrying", "last_error": message, "next_attempt": time.Now().Add(retryDelay(delivery.Attempt)),
	})
}

func (d *Dispatcher) failPermanently(id, message string) {
	d.db.Model(&store.AlertDelivery{}).Where("id = ?", id).Updates(map[string]any{"status": "failed", "last_error": truncate(message, 1000)})
}

func (d *Dispatcher) notify() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func retryDelay(attempt int) time.Duration {
	switch attempt {
	case 1:
		return 5 * time.Second
	case 2:
		return 30 * time.Second
	default:
		return 2 * time.Minute
	}
}

func redactError(channel store.AlertChannel, err error) string {
	message := err.Error()
	values := map[string]any{}
	_ = json.Unmarshal(channel.Config, &values)
	for _, key := range append(secretKeys(channel.Type), "password") {
		if value := strings.TrimSpace(fmt.Sprint(values[key])); value != "" && value != "<nil>" {
			message = strings.ReplaceAll(message, value, "[redacted]")
		}
	}
	if headers, ok := values["headers"].(map[string]any); ok {
		for _, value := range headers {
			message = strings.ReplaceAll(message, fmt.Sprint(value), "[redacted]")
		}
	}
	return truncate(message, 1000)
}
