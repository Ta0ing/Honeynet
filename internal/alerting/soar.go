package alerting

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
)

const SOAR = "soar"

// Keep this schema independent from generic webhooks. No custom headers,
// optional signatures or credentials in URL queries.
type soarConfig struct {
	URL    string `json:"url"`
	Secret string `json:"secret"`
}

func parseSOAR(channel store.AlertChannel) (soarConfig, error) {
	var cfg soarConfig
	var fields map[string]json.RawMessage
	if json.Unmarshal(channel.Config, &fields) != nil || len(fields) != 2 || fields["url"] == nil || fields["secret"] == nil ||
		json.Unmarshal(channel.Config, &cfg) != nil {
		return cfg, errors.New("SOAR 只接受接收地址和签名密钥")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(cfg.URL, "#") || len(cfg.URL) > 2048 {
		return cfg, errors.New("SOAR 需要 HTTPS 地址，不能包含账号、查询参数或片段")
	}
	if len(cfg.Secret) < 32 || len(cfg.Secret) > 512 || strings.TrimSpace(cfg.Secret) != cfg.Secret {
		return cfg, errors.New("SOAR 签名密钥需要 32 至 512 字节，首尾不能留空")
	}
	if strings.Contains(channel.Name, cfg.Secret) || strings.Contains(channel.Name, "://") {
		return cfg, errors.New("通道名称不能包含接收地址或密钥")
	}
	return cfg, nil
}

// Do not embed Message or store.Alert. The allowlist deliberately excludes
// addresses, service names, rule text, free-form descriptions and console URLs.
type soarNotice struct {
	Version    int       `json:"version"`
	Type       string    `json:"type"`
	ID         string    `json:"id"`
	OccurredAt time.Time `json:"occurred_at"`
	EventID    string    `json:"event_id,omitempty"`
	Level      string    `json:"level"`
}

func (s *Sender) sendSOAR(ctx context.Context, channel store.AlertChannel, msg Message) error {
	cfg, err := parseSOAR(channel)
	if err != nil {
		return err
	}
	if !channel.Enabled {
		return errors.New("SOAR 通道未启用")
	}
	now := s.now().UTC()
	notice := soarNotice{Version: 1, Type: "honeynet.test", Level: "info", OccurredAt: now}
	if msg.Test {
		notice.ID = uuid.NewString()
	} else {
		// Threshold alert IDs are stable per rule and event. Acknowledging
		// the alert or retrying delivery does not alter the ID or message.
		a := msg.Alert
		if uuid.Validate(a.ID) != nil || uuid.Validate(a.EventID) != nil || a.CreatedAt.IsZero() {
			return errors.New("SOAR 告警缺少有效的事件标识或时间")
		}
		switch a.Level {
		case "critical", "high", "medium", "low", "info":
			notice.Level = a.Level
		default:
			return errors.New("SOAR 告警级别无效")
		}
		notice.Type, notice.OccurredAt = "honeynet.alert", a.CreatedAt.UTC()
		notice.ID, notice.EventID = a.ID, a.EventID
	}
	body, err := json.Marshal(notice)
	if err != nil {
		return errors.New("SOAR 消息编码失败")
	}
	stamp := strconv.FormatInt(now.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(cfg.Secret))
	_, _ = mac.Write([]byte(stamp + "\n" + notice.ID + "\n"))
	_, _ = mac.Write(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("SOAR 接收地址无效")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", notice.ID)
	req.Header.Set("X-Honeynet-Timestamp", stamp)
	req.Header.Set("X-Honeynet-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	req.GetBody = nil // Only Dispatcher controls retries.
	client := *s.client
	client.Timeout = 10 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		// url.Error carries the full destination, which may itself be secret.
		return errors.New("SOAR 投递失败，请检查网络和 HTTPS 证书")
	}
	defer res.Body.Close()
	// Only the status matters. Never parse, execute or persist a response body.
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("SOAR 接收端返回 HTTP %d", res.StatusCode)
	}
	return nil
}
