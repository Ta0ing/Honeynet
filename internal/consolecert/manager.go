// Package consolecert manages an opt-in public IP certificate on the existing
// HTTPS listener. Neither the Agent CA nor the loopback probes depend on ACME.
package consolecert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
)

const (
	stagingURL  = "https://acme-staging-v02.api.letsencrypt.org/directory"
	renewBefore = 72 * time.Hour
)

type Manager struct {
	ip         netip.Addr
	dir, terms string
	public     atomic.Pointer[tls.Certificate]
	challenge  atomic.Pointer[tls.Certificate]
}

// Attach only accepts a direct IP console. The exact agreement URL is supplied
// by the operator and checked against the CA during registration.
func Attach(base *tls.Config, publicURL, pkiDir, acceptedTerms string) (*Manager, error) {
	u, err := url.Parse(publicURL)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") ||
		base == nil || len(base.Certificates) != 1 || acceptedTerms == "" {
		return nil, errors.New("ACME requires a direct HTTPS IP on port 443, internal bootstrap certificate and explicit terms")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() {
		return nil, errors.New("ACME requires a public IP address")
	}
	m := &Manager{ip: ip, dir: filepath.Join(pkiDir, "console-acme"), terms: acceptedTerms}
	if err = os.MkdirAll(m.dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(m.dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("ACME directory must be private")
	}
	if data, readErr := os.ReadFile(m.path()); readErr == nil {
		if cert, verifyErr := m.verify(data, nil); verifyErr == nil {
			m.public.Store(cert)
		} else {
			log.Printf("console ACME cache rejected, requesting replacement: %v", verifyErr)
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}

	// IP clients normally omit SNI. Go only calls GetCertificate in that case
	// when the static Certificates slice is empty.
	local := &base.Certificates[0]
	base.Certificates = nil
	base.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if peer, ok := hello.Conn.RemoteAddr().(*net.TCPAddr); ok && peer.IP.IsLoopback() {
			return local, nil
		}
		if current := m.public.Load(); active(current, time.Now()) {
			return current, nil
		}
		return local, nil
	}
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(hello.SupportedProtos) != 1 || hello.SupportedProtos[0] != acme.ALPNProto {
			return nil, nil
		}
		challenge := m.challenge.Load()
		if challenge == nil {
			return nil, errors.New("no active ACME challenge")
		}
		return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{acme.ALPNProto}, Certificates: []tls.Certificate{*challenge}, SessionTicketsDisabled: true}, nil
	}
	return m, nil
}

type Status struct {
	State   string     `json:"state"`
	Trusted bool       `json:"trusted"`
	Expires *time.Time `json:"expires_at,omitempty"`
}

func active(cert *tls.Certificate, now time.Time) bool {
	return cert != nil && !now.Before(cert.Leaf.NotBefore) && now.Before(cert.Leaf.NotAfter)
}

func (m *Manager) Status() Status {
	cert := m.public.Load()
	if cert == nil {
		return Status{State: "pending"}
	}
	now := time.Now()
	status := Status{State: "ready", Trusted: active(cert, now), Expires: &cert.Leaf.NotAfter}
	switch {
	case !status.Trusted:
		status.State = "invalid"
	case cert.Leaf.NotAfter.Sub(now) <= 24*time.Hour:
		status.State = "expiring"
	}
	return status
}

func (m *Manager) path() string { return filepath.Join(m.dir, "public.pem") }

func (m *Manager) verify(data []byte, roots *x509.CertPool) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(data, data)
	if err != nil {
		return nil, err
	}
	pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		ca, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			return nil, parseErr
		}
		pool.AddCert(ca)
	}
	_, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, DNSName: m.ip.String()})
	if err != nil {
		return nil, err
	}
	return &pair, nil
}

// Read, validate and durably replace one combined file before publishing.
// A failed renewal cannot clobber the working certificate or require a restart.
func (m *Manager) publish(data []byte, roots *x509.CertPool) error {
	next, err := m.verify(data, roots)
	if err != nil {
		return err
	}
	if time.Until(next.Leaf.NotAfter) <= renewBefore {
		return errors.New("short remaining certificate lifetime")
	}
	if err = writePrivate(m.path(), data); err != nil {
		return err
	}
	m.public.Store(next)
	log.Printf("console ACME certificate active, expires %s", next.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func (m *Manager) Run(ctx context.Context) {
	tested := m.public.Load() != nil
	backoff := 15 * time.Minute
	for ctx.Err() == nil {
		delay := time.Hour
		if cert := m.public.Load(); !active(cert, time.Now()) || time.Until(cert.Leaf.NotAfter) <= renewBefore {
			err := m.renew(ctx, &tested)
			if err != nil {
				log.Printf("console ACME: %v; retry in %s", err, backoff)
				delay, backoff = backoff, min(2*backoff, 4*time.Hour)
			} else {
				backoff = 15 * time.Minute
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (m *Manager) renew(ctx context.Context, tested *bool) error {
	// Only a fully validated production chain may be served. Exercise the
	// challenge on staging before spending a production order on a new host.
	if !*tested {
		if _, err := m.issue(ctx, stagingURL, "staging.key"); err != nil {
			return fmt.Errorf("staging: %w", err)
		}
		*tested = true
		log.Print("console ACME staging validation passed")
	}
	data, err := m.issue(ctx, acme.LetsEncryptURL, "account.key")
	if err != nil {
		return fmt.Errorf("issuance: %w", err)
	}
	return m.publish(data, nil)
}
