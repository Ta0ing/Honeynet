package pots

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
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

	// PersonaCertValidDays and PersonaCertRenewBefore align long-lived decoy TLS
	// certs with Apple/Chrome 397-day leaf policy and 30-day automatic rotation.
	PersonaCertValidDays   = 397
	PersonaCertRenewBefore = 30 * 24 * time.Hour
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
		KeyType:          "rsa",
		ServerHeader:     "Microsoft-IIS/10.0",
		NotFoundBody:     "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n<html><head><title>404 - File or directory not found.</title></head><body><h1>Server Error</h1><h2>404 - File or directory not found.</h2></body></html>\r\n",
		UnauthorizedBody: "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n<html><head><title>401 - Unauthorized: Access is denied due to invalid credentials.</title></head><body><h1>Server Error</h1><h2>401 - Unauthorized: Access is denied due to invalid credentials.</h2></body></html>\r\n",
		WWWAuthenticate:  `Basic realm="Restricted"`,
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
		KeyType:          "rsa",
		ServerHeader:     "WebServer/1.0",
		NotFoundBody:     "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1><p>The requested URL was not found on this device.</p></body></html>",
		UnauthorizedBody: "<html><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1><p>Device management authentication required.</p></body></html>",
		WWWAuthenticate:  `Basic realm="Device Management"`,
	},
}

type tlsCertSubjectPool struct {
	hosts   []string
	domains []string
	orgs    []string
}

var tlsCertSubjectPools = map[string]tlsCertSubjectPool{
	TLSProfileNginxModern: {
		hosts:   []string{"edge-web", "proxy", "web-node", "ingress", "static-edge", "cdn-gw", "api-edge", "portal-web"},
		domains: []string{"internal", "corp.local", "lan", "localdomain"},
		orgs:    []string{"Web Infrastructure Ops", "Platform Edge Team", "Application Delivery Group", "Core Network Services", "Frontend Systems Ops"},
	},
	TLSProfileIISWindows: {
		hosts:   []string{"WIN-APP", "WIN-WEB", "DC-WEB", "IIS-SRV", "CORP-IIS", "APP-WIN", "WFE-NODE", "ERP-WEB"},
		domains: []string{"corp.local", "ad.local", "internal.local"},
		orgs:    []string{"Enterprise IT Services", "Corporate Windows Systems", "Internal Business Apps", "Identity & Web Ops", "Workplace Infrastructure"},
	},
	TLSProfileTomcatJava: {
		hosts:   []string{"app-jvm", "was-node", "tc-app", "biz-srv", "svc-tomcat", "middleware", "erp-app", "api-jvm"},
		domains: []string{"internal", "corp.local", "lan"},
		orgs:    []string{"Middleware Operations", "Enterprise Java Platform", "Core Application Team", "Backend Services Group", "Internal API Operations"},
	},
	TLSProfileApplianceLegacy: {
		hosts:   []string{"gw-edge", "fw-mgmt", "vpn-gw", "net-ctrl", "rtr-mgmt", "sw-core", "edge-box", "branch-gw"},
		domains: []string{"local", "mgmt.internal", "lan"},
		orgs:    []string{"Network Appliance Systems", "Branch Network Engineering", "Perimeter Operations", "Infrastructure Devices", "Site Connectivity Ops"},
	},
}

// seededPersonaCertSubject derives a realistic, deterministic CN and Org from
// the profile name and instance seed so separate deployments do not share
// identical static certificate identities.
func seededPersonaCertSubject(profileName, seed string) (cn, org string) {
	pool, ok := tlsCertSubjectPools[profileName]
	if !ok {
		pool = tlsCertSubjectPools[TLSProfileNginxModern]
	}
	h := sha256.Sum256([]byte("tls-persona-subject-v1|" + profileName + "|" + seed))
	host := pool.hosts[int(binary.BigEndian.Uint16(h[0:2]))%len(pool.hosts)]
	num := 1 + int(binary.BigEndian.Uint16(h[2:4]))%24
	domain := pool.domains[int(binary.BigEndian.Uint16(h[4:6]))%len(pool.domains)]
	org = pool.orgs[int(binary.BigEndian.Uint16(h[6:8]))%len(pool.orgs)]
	cn = fmt.Sprintf("%s-%02d.%s", host, num, domain)
	return cn, org
}

// LookupTLSProfile returns the TLSProfile for name (case-insensitive).
func LookupTLSProfile(name string) (TLSProfile, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	p, ok := tlsProfiles[key]
	if !ok {
		return TLSProfile{}, false
	}
	p.DefaultCertCN, p.DefaultCertOrg = seededPersonaCertSubject(key, key)
	if key == TLSProfileIISWindows {
		shortHost, _, _ := strings.Cut(p.DefaultCertCN, ".")
		p.WWWAuthenticate = fmt.Sprintf(`Basic realm="%s"`, shortHost)
	}
	return p, true
}

type cachedPersonaCert struct {
	cert      tls.Certificate
	expiresAt time.Time
}

var (
	personaCertMu    sync.Mutex
	personaCertCache = make(map[string]cachedPersonaCert)
	personaCertNow   = time.Now
)

func profileOffersH2(cfg map[string]any) bool {
	profileName := strings.TrimSpace(configString(cfg, "tls_profile", ""))
	if profileName == "" {
		return false
	}
	profile, ok := LookupTLSProfile(profileName)
	if !ok {
		return false
	}
	return slices.Contains(profile.NextProtos, "h2")
}

// BuildTLSProfileConfig creates a *tls.Config tailored to Config["tls_profile"].
// When Config["tls_profile"] is unset, it preserves 100% backward compatibility
// by delegating directly to fallbackProvider.TLSConfig().
func BuildTLSProfileConfig(cfg map[string]any, fallbackProvider TLSProvider) (*tls.Config, error) {
	profileName := strings.TrimSpace(configString(cfg, "tls_profile", ""))
	if profileName == "" {
		if fallbackProvider == nil {
			return nil, errors.New("node TLS certificate manager is unavailable")
		}
		if bp, ok := fallbackProvider.(interface {
			TLSConfigForBind(string, ...string) *tls.Config
		}); ok {
			return bp.TLSConfigForBind(strings.TrimSpace(configString(cfg, "bind", ""))), nil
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

	seed := personaSeedFromConfig(profile.Name, cfg)
	defaultCN, defaultOrg := seededPersonaCertSubject(profile.Name, seed)
	cn := sanitizeHeaderOrSubject(configString(cfg, "tls_cert_cn", ""), defaultCN)
	org := sanitizeHeaderOrSubject(configString(cfg, "tls_cert_org", ""), defaultOrg)
	bind := strings.TrimSpace(configString(cfg, "bind", ""))
	cert, err := personaSelfSignedCert(profile, cn, org, bind)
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
	return tls.NewListener(wrapJA3Listener(listener), tlsCfg), nil
}

func resolveCertSANs(cn, bindRaw string) ([]string, []net.IP, string) {
	var dnsNames []string
	var ips []net.IP
	addIP := func(candidate net.IP) {
		if candidate == nil {
			return
		}
		for _, existing := range ips {
			if existing.Equal(candidate) {
				return
			}
		}
		ips = append(ips, candidate)
	}
	addDNS := func(name string) {
		if name == "" {
			return
		}
		for _, existing := range dnsNames {
			if strings.EqualFold(existing, name) {
				return
			}
		}
		dnsNames = append(dnsNames, name)
	}

	bindKey := "unspecified"
	isLoopback := strings.EqualFold(cn, "localhost")
	if normalized, ok := normalizeBindIP(bindRaw); ok {
		addr := parseCanonicalAddr(normalized)
		if addr.IsValid() && !addr.IsUnspecified() {
			bindKey = addr.String()
			if addr.IsLoopback() {
				isLoopback = true
				addIP(net.IP(addr.AsSlice()))
			} else {
				addIP(net.IP(addr.AsSlice()))
			}
		}
	}

	if cnIP := net.ParseIP(cn); cnIP != nil {
		if cnIP.IsLoopback() {
			isLoopback = true
		}
		addIP(cnIP)
	} else if cn != "" {
		addDNS(cn)
	}

	if isLoopback {
		addDNS("localhost")
		addIP(net.ParseIP("127.0.0.1"))
		addIP(net.ParseIP("::1"))
		if bindKey == "unspecified" {
			bindKey = "loopback"
		}
	}
	return dnsNames, ips, bindKey
}

func personaSelfSignedCert(profile TLSProfile, cn, org, bindRaw string) (tls.Certificate, error) {
	dnsNames, ipAddresses, bindKey := resolveCertSANs(cn, bindRaw)
	cacheKey := profile.Name + "|" + profile.KeyType + "|" + cn + "|" + org + "|" + bindKey
	now := personaCertNow()

	personaCertMu.Lock()
	if cached, ok := personaCertCache[cacheKey]; ok && now.Before(cached.expiresAt.Add(-PersonaCertRenewBefore)) {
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

	notAfter := now.Add(PersonaCertValidDays * 24 * time.Hour)
	keyUsage := x509.KeyUsageDigitalSignature
	if profile.KeyType == "rsa" {
		keyUsage |= x509.KeyUsageKeyEncipherment
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{org},
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    notAfter,
		KeyUsage:    keyUsage,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dnsNames,
		IPAddresses: ipAddresses,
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
			if profile.Name == TLSProfileIISWindows {
				seed := personaSeedFromConfig(profile.Name, cfg)
				defaultCN, _ := seededPersonaCertSubject(profile.Name, seed)
				cn := sanitizeHeaderOrSubject(configString(cfg, "tls_cert_cn", ""), defaultCN)
				shortHost, _, _ := strings.Cut(cn, ".")
				persona.WWWAuthenticate = fmt.Sprintf(`Basic realm="%s"`, shortHost)
			}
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
