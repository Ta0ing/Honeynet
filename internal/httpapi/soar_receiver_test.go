package httpapi

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/sqlite"
)

// This test-only peer implements the wire contract independently. Only
// accepted alerts enter its separate inbox.
type soarReceiver struct {
	secret                      string
	db                          *sql.DB
	failAfterCommit             atomic.Bool
	tests, duplicates, rejected atomic.Int32
}

type soarLoopback struct {
	endpoint  string
	transport *http.Transport
	mu        sync.Mutex
	statuses  []int
}

func (s *soarLoopback) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != s.endpoint {
		return nil, errors.New("SOAR test only permits the local receiver")
	}
	res, err := s.transport.RoundTrip(req)
	if err == nil {
		s.mu.Lock()
		s.statuses = append(s.statuses, res.StatusCode)
		s.mu.Unlock()
	}
	return res, err
}

func startSOARReceiver(t *testing.T) (*soarReceiver, *soarLoopback) {
	t.Helper()
	db, err := sql.Open(sqlite.DriverName, filepath.Join(t.TempDir(), "inbox.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxIdleConns(0) // Reopen the on-disk inbox between requests.
	if _, err := db.Exec("CREATE TABLE inbox(id TEXT PRIMARY KEY, event_id TEXT NOT NULL, digest BLOB NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	peer := &soarReceiver{db: db, secret: "private-" + rand.Text() + rand.Text()}
	server := httptest.NewTLSServer(peer)
	t.Cleanup(server.Close)

	// This sequential test uses the real dispatcher's default HTTP client.
	// Trust the test certificate only, disable proxies and pin the loopback URL.
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.Proxy = nil
	wire := &soarLoopback{endpoint: server.URL + "/private-hook", transport: transport}
	previous := http.DefaultTransport
	http.DefaultTransport = wire
	t.Cleanup(func() {
		http.DefaultTransport = previous
		transport.CloseIdleConnections()
	})
	return peer, wire
}

func verifySOAR(headers http.Header, raw []byte, secret string, now int64) bool {
	for _, name := range []string{"X-Honeynet-Timestamp", "Idempotency-Key", "X-Honeynet-Signature"} {
		if len(headers.Values(name)) != 1 {
			return false
		}
	}
	stamp, id := headers.Get("X-Honeynet-Timestamp"), headers.Get("Idempotency-Key")
	ts, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil || strconv.FormatInt(ts, 10) != stamp || ts < now-300 || ts > now+300 {
		return false
	}
	if parsed, err := uuid.Parse(id); err != nil || parsed.String() != id {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%s\n%s\n", stamp, id)
	mac.Write(raw)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(headers.Get("X-Honeynet-Signature")))
}

func (p *soarReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.Method != http.MethodPost || r.URL.RequestURI() != "/private-hook" || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	if !verifySOAR(r.Header, raw, p.secret, time.Now().Unix()) {
		p.rejected.Add(1)
		http.Error(w, "private-signature-error", http.StatusUnauthorized)
		return
	}
	id := r.Header.Get("Idempotency-Key")
	var notice map[string]any
	if json.Unmarshal(raw, &notice) != nil || notice["id"] != id || notice["version"] != float64(1) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	when, _ := notice["occurred_at"].(string)
	if ts, err := time.Parse(time.RFC3339Nano, when); err != nil || ts.IsZero() || ts.UTC().Format(time.RFC3339Nano) != when {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if notice["type"] == "honeynet.test" && notice["level"] == "info" && len(notice) == 5 {
		p.tests.Add(1)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// The synthetic rule only issues high-level alerts.
	event, _ := notice["event_id"].(string)
	parsed, err := uuid.Parse(event)
	if err != nil || event != parsed.String() || notice["type"] != "honeynet.alert" || notice["level"] != "high" || len(notice) != 6 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	digest := sha256.Sum256(raw)
	result, err := p.db.Exec("INSERT INTO inbox VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING", id, event, digest[:])
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if count, err := result.RowsAffected(); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
	} else if count == 0 {
		var stored []byte
		if err := p.db.QueryRow("SELECT digest FROM inbox WHERE id = ?", id).Scan(&stored); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else if !bytes.Equal(stored, digest[:]) {
			w.WriteHeader(http.StatusConflict)
		} else {
			p.duplicates.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}
	} else if p.failAfterCommit.Swap(false) {
		http.Error(w, "private-upstream-error", http.StatusServiceUnavailable)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

func TestSOARReceiverVector(t *testing.T) {
	// Public interoperability vector computed independently with Python hmac.
	const secret = "honeynet-public-test-vector-20261212"
	const body = `{"version":1,"type":"honeynet.alert","id":"2ca49d87-098a-417f-afbc-5f1ea5729501","occurred_at":"2026-12-12T04:15:00Z","event_id":"18ee9c7e-15d1-496d-90da-db88282ef772","level":"high"}`
	const stamp = 1797048900
	h := make(http.Header)
	h.Set("X-Honeynet-Timestamp", strconv.Itoa(stamp))
	h.Set("Idempotency-Key", "2ca49d87-098a-417f-afbc-5f1ea5729501")
	h.Set("X-Honeynet-Signature", "sha256=4e34520a5271d4fa370321b29e45c4806581bff175f43d27696d00afe4dd6a97")
	if !verifySOAR(h, []byte(body), secret, stamp) || verifySOAR(h, []byte(body+"\n"), secret, stamp) ||
		verifySOAR(h, []byte(body), secret, stamp+301) || verifySOAR(h, []byte(body), secret, stamp-301) {
		t.Fatal("signature bytes or freshness mismatch")
	}
	for name := range h {
		duplicate := h.Clone()
		duplicate.Add(name, h.Get(name))
		if verifySOAR(duplicate, []byte(body), secret, stamp) {
			t.Fatalf("accepted duplicate %s", name)
		}
	}
}
