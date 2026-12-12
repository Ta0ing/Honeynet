package consolecert

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"golang.org/x/crypto/acme"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// An isolated ACME directory exercises the real JWS client and certificate
// request. Nothing in the test can order a certificate from a public CA.
func TestIssueShortLivedIP(t *testing.T) {
	m, cfg := testManager(t)
	base := httptest.NewUnstartedServer(nil)
	base.TLS = cfg
	base.StartTLS()
	defer base.Close()
	ca, _, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var account, validated bool
	var certificate []byte
	var nonce int
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		nonce++
		origin := "http://" + r.Host
		w.Header().Set("Replay-Nonce", fmt.Sprintf("n%d", nonce))
		w.Header().Set("Content-Type", "application/json")
		var data struct {
			OnlyExisting bool `json:"onlyReturnExisting"`
			Agree        bool `json:"termsOfServiceAgreed"`
			Profile      string
			Identifiers  []struct{ Type, Value string }
			CSR          string
		}
		if r.Method == http.MethodPost {
			var jws struct{ Payload string }
			if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			raw, err := base64.RawURLEncoding.DecodeString(jws.Payload)
			if err != nil || (len(raw) > 0 && json.Unmarshal(raw, &data) != nil) {
				t.Error("invalid payload")
				w.WriteHeader(400)
				return
			}
		}
		switch r.URL.Path {
		case "/directory":
			fmt.Fprintf(w, `{"newAccount":"%[1]s/account","newNonce":"%[1]s/nonce","newOrder":"%[1]s/new","meta":{"profiles":{"shortlived":"ip"},"termsOfService":"terms"}}`, origin)
		case "/nonce":
			w.WriteHeader(200)
		case "/account":
			if data.OnlyExisting && !account {
				w.WriteHeader(400)
				fmt.Fprint(w, `{"type":"urn:ietf:params:acme:error:accountDoesNotExist"}`)
				return
			}
			w.Header().Set("Location", origin+"/account/1")
			if !account {
				if !data.Agree {
					t.Error("missing consent")
				}
				account = true
				w.WriteHeader(201)
			}
			fmt.Fprint(w, `{"status":"valid"}`)
		case "/new":
			if !account || data.Profile != "shortlived" || len(data.Identifiers) != 1 || data.Identifiers[0].Type != "ip" || data.Identifiers[0].Value != testIP {
				t.Error("wrong profile or IP")
			}
			w.Header().Set("Location", origin+"/order")
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"status":"pending","authorizations":["%s/auth"]}`, origin)
		case "/auth":
			state := "pending"
			if validated {
				state = "valid"
			}
			fmt.Fprintf(w, `{"status":%q,"identifier":{"type":"ip","value":%q},"challenges":[{"type":"tls-alpn-01","url":"%s/check","token":"unit-token"}]}`, state, testIP, origin)
		case "/check":
			// The one-time ALPN certificate is self-signed, never a public
			// trust anchor. Check the negotiated protocol, SAN and extension.
			conn, err := tls.Dial("tcp", base.Listener.Addr().String(), &tls.Config{
				InsecureSkipVerify: true, NextProtos: []string{acme.ALPNProto}, ServerName: "10.2.0.192.in-addr.arpa",
			})
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			state := conn.ConnectionState()
			conn.Close()
			if state.NegotiatedProtocol != acme.ALPNProto || len(state.PeerCertificates) != 1 ||
				state.PeerCertificates[0].VerifyHostname(testIP) != nil || len(state.PeerCertificates[0].UnhandledCriticalExtensions) != 1 {
				t.Error("wrong challenge")
			}
			validated = true
			fmt.Fprint(w, `{"status":"valid"}`)
		case "/order":
			if !validated || m.challenge.Load() != nil {
				t.Error("challenge not retired")
			}
			w.Header().Set("Location", origin+"/order")
			fmt.Fprintf(w, `{"status":"ready","finalize":"%s/finalize"}`, origin)
		case "/finalize":
			raw, _ := base64.RawURLEncoding.DecodeString(data.CSR)
			csr, err := x509.ParseCertificateRequest(raw)
			if err != nil || csr.CheckSignature() != nil || len(csr.IPAddresses) != 1 || csr.IPAddresses[0].String() != testIP {
				t.Error("invalid CSR")
				w.WriteHeader(400)
				return
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(160 * time.Hour), IPAddresses: csr.IPAddresses}
			certificate, err = x509.CreateCertificate(rand.Reader, template, template, csr.PublicKey, ca)
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			fmt.Fprintf(w, `{"status":"valid","certificate":"%s/cert"}`, origin)
		case "/cert":
			pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: certificate})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer mock.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	m.terms = "stale"
	if _, err = m.issue(ctx, mock.URL+"/directory", "account"); err == nil {
		t.Fatal("unaccepted agreement")
	}
	m.terms = "terms"
	for range 2 {
		data, err := m.issue(ctx, mock.URL+"/directory", "account")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tls.X509KeyPair(data, data); err != nil {
			t.Fatal(err)
		}
		if m.challenge.Load() != nil || m.public.Load() != nil {
			t.Fatal("test certificate persisted")
		}
		if m.publish(data, nil) == nil {
			t.Fatal("untrusted CA published")
		}
	}
}
