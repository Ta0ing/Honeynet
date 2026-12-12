package consolecert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/acme"
)

func writePrivate(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func newKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func account(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, encoded, err := newKey()
		if err != nil {
			return nil, err
		}
		return key, writePrivate(path, encoded)
	}
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, errors.New("invalid ACME account key")
	}
	return x509.ParseECPrivateKey(b.Bytes)
}

func (m *Manager) issue(parent context.Context, directoryURL, accountFile string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Minute)
	defer cancel()
	key, err := account(filepath.Join(m.dir, accountFile))
	if err != nil {
		return nil, err
	}
	client := &acme.Client{Key: key, DirectoryURL: directoryURL, UserAgent: "Honeynet"}
	acct, err := client.GetReg(ctx, "")
	if err == nil {
		client.KID = acme.KeyID(acct.URI)
	} else if errors.Is(err, acme.ErrNoAccount) {
		directory, discoverErr := client.Discover(ctx)
		if discoverErr != nil {
			return nil, discoverErr
		}
		if directory.Terms == "" || directory.Terms != m.terms {
			return nil, errors.New("ACME terms have not been accepted")
		}
		_, err = client.Register(ctx, &acme.Account{}, func(terms string) bool { return terms != "" && terms == m.terms })
	}
	if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, err
	}
	order, err := client.AuthorizeOrder(ctx, acme.IPIDs(m.ip.String()), acme.WithOrderIssuanceProfile("shortlived"))
	if err != nil {
		return nil, err
	}
	for _, authURL := range order.AuthzURLs {
		if err = m.authorize(ctx, client, authURL); err != nil {
			return nil, err
		}
	}
	ready, err := client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, err
	}
	leafKey, data, err := newKey()
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		IPAddresses: []net.IP{m.ip.AsSlice()},
	}, leafKey)
	if err != nil {
		return nil, err
	}
	chain, _, err := client.CreateCertFromOrder(ctx, ready, csr, true)
	if err != nil {
		return nil, err
	}
	if len(chain) == 0 {
		return nil, errors.New("empty ACME chain")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	if err = leaf.VerifyHostname(m.ip.String()); err != nil {
		return nil, err
	}
	for _, der := range chain {
		data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return data, nil
}

func (m *Manager) authorize(ctx context.Context, client *acme.Client, uri string) error {
	auth, err := client.GetAuthorization(ctx, uri)
	if err != nil {
		return err
	}
	if auth.Identifier.Type != "ip" || auth.Identifier.Value != m.ip.String() {
		return errors.New("unexpected ACME identifier")
	}
	if auth.Status == acme.StatusValid {
		return nil
	}
	for _, ch := range auth.Challenges {
		if ch.Type != "tls-alpn-01" {
			continue
		}
		cert, err := client.TLSALPN01ChallengeCert(ch.Token, m.ip.String())
		if err != nil {
			return err
		}
		m.challenge.Store(&cert)
		defer m.challenge.Store(nil)
		if _, err = client.Accept(ctx, ch); err != nil {
			return err
		}
		_, err = client.WaitAuthorization(ctx, uri)
		return err
	}
	return errors.New("ACME server did not offer tls-alpn-01")
}
