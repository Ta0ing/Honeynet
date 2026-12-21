package pots

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

// Supported persona-driven TLS & HTTP anti-fingerprinting profiles.
const (
	TLSProfileNginxModern     = "nginx-modern"
	TLSProfileIISWindows      = "iis-windows"
	TLSProfileTomcatJava      = "tomcat-java"
	TLSProfileApplianceLegacy = "appliance-legacy"
)

// TLSProfile describes a realistic server TLS & HTTP persona.
type TLSProfile struct {
	Name             string
	MinVersion       uint16
	MaxVersion       uint16
	CipherSuites     []uint16
	CurvePreferences []tls.CurveID
	NextProtos       []string
	DefaultCertCN    string
	DefaultCertOrg   string
	KeyType          string // "ecdsa" or "rsa"
	ServerHeader     string
	NotFoundBody     string
	UnauthorizedBody string
	WWWAuthenticate  string
}

var tlsProfiles = map[string]TLSProfile{
	TLSProfileNginxModern: {
		Name:       TLSProfileNginxModern,
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		NextProtos:       []string{"h2", "http/1.1"},
		DefaultCertCN:    "web-edge-01.internal",
		DefaultCertOrg:   "Nginx Edge Operations",
		KeyType:          "ecdsa",
		ServerHeader:     "nginx/1.24.0",
		NotFoundBody:     "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.24.0</center>\r\n</body>\r\n</html>\r\n",
		UnauthorizedBody: "<html>\r\n<head><title>401 Authorization Required</title></head>\r\n<body>\r\n<center><h1>401 Authorization Required</h1></center>\r\n<hr><center>nginx/1.24.0</center>\r\n</body>\r\n</html>\r\n",
		WWWAuthenticate:  `Basic realm="Restricted"`,
	},
	TLSProfileIISWindows: {
		Name:       TLSProfileIISWindows,
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		},
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.X25519},
		NextProtos:       []string{"h2", "http/1.1"},
		DefaultCertCN:    "WIN-IIS-SRV01.corp.local",
		DefaultCertOrg:   "Microsoft Corporation",
		KeyType:          "rsa",
		ServerHeader:     "Microsoft-IIS/10.0",
		NotFoundBody:     "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n<html><head><title>404 - File or directory not found.</title></head><body><h1>Server Error</h1><h2>404 - File or directory not found.</h2></body></html>\r\n",
		UnauthorizedBody: "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n<html><head><title>401 - Unauthorized: Access is denied due to invalid credentials.</title></head><body><h1>Server Error</h1><h2>401 - Unauthorized: Access is denied due to invalid credentials.</h2></body></html>\r\n",
		WWWAuthenticate:  `Basic realm="WIN-IIS-SRV01"`,
	},
	TLSProfileTomcatJava: {
		Name:       TLSProfileTomcatJava,
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
		},
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.CurveP521},
		NextProtos:       []string{"http/1.1", "h2"},
		DefaultCertCN:    "app-tomcat-01.internal",
		DefaultCertOrg:   "Apache Software Foundation",
		KeyType:          "rsa",
		ServerHeader:     "Apache-Coyote/1.1",
		NotFoundBody:     "<!doctype html><html lang=\"en\"><head><title>HTTP Status 404 – Not Found</title></head><body><h1>HTTP Status 404 – Not Found</h1><hr class=\"line\" /><h3>Apache Tomcat/9.0.85</h3></body></html>",
		UnauthorizedBody: "<!doctype html><html lang=\"en\"><head><title>HTTP Status 401 – Unauthorized</title></head><body><h1>HTTP Status 401 – Unauthorized</h1><hr class=\"line\" /><h3>Apache Tomcat/9.0.85</h3></body></html>",
		WWWAuthenticate:  `Basic realm="Tomcat Manager Application"`,
	},
	TLSProfileApplianceLegacy: {
		Name:       TLSProfileApplianceLegacy,
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		},
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},
		NextProtos:       []string{"http/1.1"},
		DefaultCertCN:    "gw-appliance.local",
		DefaultCertOrg:   "Embedded Network Appliance",
		KeyType:          "rsa",
		ServerHeader:     "WebServer/1.0",
		NotFoundBody:     "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1><p>The requested URL was not found on this device.</p></body></html>",
		UnauthorizedBody: "<html><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1><p>Device management authentication required.</p></body></html>",
		WWWAuthenticate:  `Basic realm="Device Management"`,
	},
}

// LookupTLSProfile returns the TLSProfile for name (case-insensitive).
func LookupTLSProfile(name string) (TLSProfile, bool) {
	p, ok := tlsProfiles[strings.ToLower(strings.TrimSpace(name))]
	return p, ok
}

type cachedPersonaCert struct {
	cert      tls.Certificate
	expiresAt time.Time
}

var (
	personaCertMu    sync.Mutex
	personaCertCache = make(map[string]cachedPersonaCert)
)

// BuildTLSProfileConfig creates a *tls.Config tailored to Config["tls_profile"].
// When Config["tls_profile"] is unset, it preserves 100% backward compatibility
// by delegating directly to fallbackProvider.TLSConfig().
func BuildTLSProfileConfig(cfg map[string]any, fallbackProvider TLSProvider) (*tls.Config, error) {
	profileName := strings.TrimSpace(configString(cfg, "tls_profile", ""))
	if profileName == "" {
		if fallbackProvider == nil {
			return nil, errors.New("node TLS certificate manager is unavailable")
		}
		tlsCfg := fallbackProvider.TLSConfig()
		if tlsCfg == nil {
			return nil, errors.New("node TLS certificate manager is unavailable")
		}
		return tlsCfg, nil
	}

	profile, ok := LookupTLSProfile(profileName)
	if !ok {
		return nil, fmt.Errorf("unsupported tls_profile %q", profileName)
	}

	cn := sanitizeHeaderOrSubject(configString(cfg, "tls_cert_cn", ""), profile.DefaultCertCN)
	org := sanitizeHeaderOrSubject(configString(cfg, "tls_cert_org", ""), profile.DefaultCertOrg)
	cert, err := personaSelfSignedCert(profile, cn, org)
	if err != nil {
		return nil, fmt.Errorf("generate persona TLS certificate for %s: %w", profile.Name, err)
	}

	return &tls.Config{
		MinVersion:       profile.MinVersion,
		MaxVersion:       profile.MaxVersion,
		CipherSuites:     append([]uint16(nil), profile.CipherSuites...),
		CurvePreferences: append([]tls.CurveID(nil), profile.CurvePreferences...),
		NextProtos:       append([]string(nil), profile.NextProtos...),
		Certificates:     []tls.Certificate{cert},
	}, nil
}

func wrapTLSListenerForTarget(listener net.Listener, provider TLSProvider, cfg map[string]any) (net.Listener, error) {
	tlsCfg, err := BuildTLSProfileConfig(cfg, provider)
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	return tls.NewListener(listener, tlsCfg), nil
}

func personaSelfSignedCert(profile TLSProfile, cn, org string) (tls.Certificate, error) {
	cacheKey := profile.Name + "|" + profile.KeyType + "|" + cn + "|" + org
	now := time.Now()

	personaCertMu.Lock()
	if cached, ok := personaCertCache[cacheKey]; ok && now.Before(cached.expiresAt.Add(-24*time.Hour)) {
		personaCertMu.Unlock()
		return cached.cert, nil
	}
	personaCertMu.Unlock()

	var (
		privKey any
		pubKey  any
		err     error
	)
	if profile.KeyType == "rsa" {
		key, genErr := rsa.GenerateKey(rand.Reader, 2048)
		if genErr != nil {
			return tls.Certificate{}, genErr
		}
		privKey, pubKey = key, &key.PublicKey
	} else {
		key, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			return tls.Certificate{}, genErr
		}
		privKey, pubKey = key, &key.PublicKey
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}

	notAfter := now.Add(365 * 24 * time.Hour)
	dnsNames := []string{"localhost"}
	if cn != "" && cn != "localhost" && net.ParseIP(cn) == nil {
		dnsNames = append(dnsNames, cn)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{org},
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dnsNames,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pubKey, privKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	pair.Leaf, err = x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}

	personaCertMu.Lock()
	personaCertCache[cacheKey] = cachedPersonaCert{cert: pair, expiresAt: notAfter}
	personaCertMu.Unlock()
	return pair, nil
}

type httpPersona struct {
	ServerHeader     string
	NotFoundBody     string
	UnauthorizedBody string
	WWWAuthenticate  string
	HasProfile       bool
}

func resolveHTTPPersona(cfg map[string]any) httpPersona {
	persona := httpPersona{
		ServerHeader:     "nginx",
		NotFoundBody:     "<!doctype html><title>404 Not Found</title><h1>404 Not Found</h1>",
		UnauthorizedBody: "<!doctype html><title>401 Unauthorized</title><h1>401 Unauthorized</h1>",
		WWWAuthenticate:  `Basic realm="Restricted"`,
	}
	if profileName := strings.TrimSpace(configString(cfg, "tls_profile", "")); profileName != "" {
		if profile, ok := LookupTLSProfile(profileName); ok {
			persona.ServerHeader = profile.ServerHeader
			persona.NotFoundBody = profile.NotFoundBody
			persona.UnauthorizedBody = profile.UnauthorizedBody
			persona.WWWAuthenticate = profile.WWWAuthenticate
			persona.HasProfile = true
		}
	}
	if customServer := sanitizeHeaderOrSubject(configString(cfg, "server_header", ""), ""); customServer != "" {
		persona.ServerHeader = customServer
	}
	return persona
}

func sanitizeHeaderOrSubject(raw, fallback string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 128 {
		return fallback
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] > 0x7e {
			return fallback
		}
	}
	return raw
}
