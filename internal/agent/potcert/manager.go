package potcert

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	certificateLifetime = 397 * 24 * time.Hour
	renewBefore         = 30 * 24 * time.Hour
	nodeSeedFilename    = "node.seed"
	maxBindCertEntries  = 128
	bindCertsSubdir     = "binds"
)

var (
	syntheticHostPrefixes = []string{
		"gw-edge", "edge-proxy", "api-gw", "core-web",
		"app-lb", "portal-gw", "ingress", "vpn-edge",
	}
	syntheticDomains = []string{
		"internal", "corp.local", "lan", "localdomain",
	}
	syntheticOrgs = []string{
		"Edge Network Operations",
		"Cloud Platform Engineering",
		"Internal IT Infrastructure",
		"Core Services Group",
		"Application Delivery Team",
		"Regional Network Ops",
		"Enterprise Systems Admin",
		"Digital Workplace Ops",
	}
)

type bindCertEntry struct {
	bindKey string
	diskKey string
	cert    *tls.Certificate
}

type Manager struct {
	mu           sync.Mutex
	certPath     string
	keyPath      string
	bindDir      string
	nodeSeed     string
	now          func() time.Time
	current      *tls.Certificate
	maxBindCerts int
	bindCerts    map[string]*list.Element
	bindLRU      *list.List
}

func New(stateDir string) (*Manager, error) {
	directory := filepath.Join(stateDir, "pot-tls")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	seed, err := loadOrCreateNodeSeed(directory)
	if err != nil {
		return nil, err
	}
	manager := &Manager{
		certPath:     filepath.Join(directory, "server.crt"),
		keyPath:      filepath.Join(directory, "server.key"),
		bindDir:      filepath.Join(directory, bindCertsSubdir),
		nodeSeed:     seed,
		now:          time.Now,
		maxBindCerts: maxBindCertEntries,
	}
	if _, err := manager.certificate(); err != nil {
		return nil, err
	}
	return manager, nil
}

func loadOrCreateNodeSeed(directory string) (string, error) {
	seedPath := filepath.Join(directory, nodeSeedFilename)
	if raw, err := os.ReadFile(seedPath); err == nil {
		if seed := strings.TrimSpace(string(raw)); len(seed) >= 16 {
			return seed, nil
		}
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		sum := sha256.Sum256([]byte(filepath.Clean(directory)))
		return hex.EncodeToString(sum[:16]), nil
	}
	seed := hex.EncodeToString(buf[:])
	if err := writeAtomic(seedPath, []byte(seed+"\n"), 0600); err != nil {
		return "", err
	}
	return seed, nil
}

// syntheticIdentity deterministically derives realistic CN, Org, and DNS SAN
// values from a per-node seed without ever touching os.Hostname().
func syntheticIdentity(seed string) (cn, org, dnsSAN string) {
	h := sha256.Sum256([]byte("potcert-identity-v1|" + seed))
	prefix := syntheticHostPrefixes[int(binary.BigEndian.Uint16(h[0:2]))%len(syntheticHostPrefixes)]
	num := 1 + int(binary.BigEndian.Uint16(h[2:4]))%48
	domain := syntheticDomains[int(binary.BigEndian.Uint16(h[4:6]))%len(syntheticDomains)]
	org = syntheticOrgs[int(binary.BigEndian.Uint16(h[6:8]))%len(syntheticOrgs)]
	dnsSAN = fmt.Sprintf("%s-%02d.%s", prefix, num, domain)
	return dnsSAN, org, dnsSAN
}

func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return m.certificate()
		},
	}
}

// TLSConfigForBind returns a TLS configuration tailored to a listener bind IP
// and protocol ALPN list (pass nil/empty for non-HTTP protocols such as RDP,
// LDAPS, IMAPS, SMTPS, POP3S). Remote/unspecified binds omit loopback SANs.
func (m *Manager) TLSConfigForBind(bindRaw string, nextProtos ...string) *tls.Config {
	var protos []string
	if len(nextProtos) > 0 {
		protos = append([]string(nil), nextProtos...)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		NextProtos: protos,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return m.certificateForBind(bindRaw)
		},
	}
}

func bindDiskKey(bindRaw string) string {
	sum := sha256.Sum256([]byte("potcert-bind-v1|" + bindRaw))
	return hex.EncodeToString(sum[:12])
}

func (m *Manager) certValidAt(cert *tls.Certificate, now time.Time) bool {
	return cert != nil && cert.Leaf != nil && now.After(cert.Leaf.NotBefore) && now.Before(cert.Leaf.NotAfter.Add(-renewBefore))
}

func (m *Manager) bindCertMatchesTarget(cert *tls.Certificate, parsedIP net.IP) bool {
	if cert == nil || cert.Leaf == nil {
		return false
	}
	if parsedIP == nil || parsedIP.IsUnspecified() {
		return len(cert.Leaf.IPAddresses) == 0
	}
	for _, candidate := range cert.Leaf.IPAddresses {
		if candidate.Equal(parsedIP) {
			return true
		}
	}
	return false
}

func (m *Manager) bindCertLimit() int {
	if m.maxBindCerts > 0 {
		return m.maxBindCerts
	}
	return maxBindCertEntries
}

func (m *Manager) storeBindCertLocked(bindKey, diskKey string, cert *tls.Certificate) {
	if m.bindCerts == nil {
		m.bindCerts = make(map[string]*list.Element)
		m.bindLRU = list.New()
	}
	if elem, exists := m.bindCerts[bindKey]; exists {
		entry := elem.Value.(*bindCertEntry)
		entry.diskKey = diskKey
		entry.cert = cert
		m.bindLRU.MoveToFront(elem)
		return
	}
	limit := m.bindCertLimit()
	for m.bindLRU.Len() >= limit {
		oldest := m.bindLRU.Back()
		if oldest == nil {
			break
		}
		evicted := oldest.Value.(*bindCertEntry)
		m.bindLRU.Remove(oldest)
		delete(m.bindCerts, evicted.bindKey)
	}
	elem := m.bindLRU.PushFront(&bindCertEntry{bindKey: bindKey, diskKey: diskKey, cert: cert})
	m.bindCerts[bindKey] = elem
}

func (m *Manager) loadPair(certPath, keyPath string) (*tls.Certificate, error) {
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	if len(certificate.Certificate) == 0 {
		return nil, errors.New("pot TLS certificate chain is empty")
	}
	certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, err
	}
	return &certificate, nil
}

func (m *Manager) pruneDiskBindCertsLocked(keepDiskKey string, now time.Time) {
	entries, err := os.ReadDir(m.bindDir)
	if err != nil {
		return
	}
	type diskItem struct {
		diskKey string
		modTime time.Time
		expired bool
	}
	var items []diskItem
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".crt") {
			continue
		}
		diskKey := strings.TrimSuffix(entry.Name(), ".crt")
		if diskKey == keepDiskKey {
			continue
		}
		crtPath := filepath.Join(m.bindDir, diskKey+".crt")
		keyPath := filepath.Join(m.bindDir, diskKey+".key")
		info, err := entry.Info()
		if err != nil {
			continue
		}
		expired := false
		if loaded, loadErr := m.loadPair(crtPath, keyPath); loadErr != nil || !m.certValidAt(loaded, now) {
			expired = true
		}
		items = append(items, diskItem{diskKey: diskKey, modTime: info.ModTime(), expired: expired})
	}
	keepLimit := m.bindCertLimit() - 1
	if keepLimit < 0 {
		keepLimit = 0
	}
	var live []diskItem
	for _, it := range items {
		if it.expired {
			_ = os.Remove(filepath.Join(m.bindDir, it.diskKey+".crt"))
			_ = os.Remove(filepath.Join(m.bindDir, it.diskKey+".key"))
			continue
		}
		live = append(live, it)
	}
	if len(live) <= keepLimit {
		return
	}
	sort.Slice(live, func(i, j int) bool {
		return live[i].modTime.Before(live[j].modTime)
	})
	for i := 0; i < len(live)-keepLimit; i++ {
		_ = os.Remove(filepath.Join(m.bindDir, live[i].diskKey+".crt"))
		_ = os.Remove(filepath.Join(m.bindDir, live[i].diskKey+".key"))
	}
}

func (m *Manager) certificateForBind(bindRaw string) (*tls.Certificate, error) {
	trimmed := strings.TrimSpace(bindRaw)
	if trimmed == "" {
		return m.certificate()
	}
	ip := net.ParseIP(strings.Trim(trimmed, "[]"))
	if ip != nil && ip.IsLoopback() {
		return m.certificate()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if m.bindCerts != nil {
		if elem, ok := m.bindCerts[trimmed]; ok {
			entry := elem.Value.(*bindCertEntry)
			if m.certValidAt(entry.cert, now) {
				m.bindLRU.MoveToFront(elem)
				return entry.cert, nil
			}
			m.bindLRU.Remove(elem)
			delete(m.bindCerts, trimmed)
		}
	}
	diskKey := bindDiskKey(trimmed)
	certPath := filepath.Join(m.bindDir, diskKey+".crt")
	keyPath := filepath.Join(m.bindDir, diskKey+".key")
	if m.bindDir != "" {
		if loaded, err := m.loadPair(certPath, keyPath); err == nil && m.certValidAt(loaded, now) && m.bindCertMatchesTarget(loaded, ip) {
			m.storeBindCertLocked(trimmed, diskKey, loaded)
			return loaded, nil
		}
	}
	generated, certPEM, keyPEM, err := m.generateForBind(now, trimmed)
	if err != nil {
		return nil, err
	}
	if m.bindDir != "" {
		if err := os.MkdirAll(m.bindDir, 0700); err != nil {
			return nil, err
		}
		if err := writeAtomic(certPath, certPEM, 0644); err != nil {
			return nil, err
		}
		if err := writeAtomic(keyPath, keyPEM, 0600); err != nil {
			return nil, err
		}
		m.pruneDiskBindCertsLocked(diskKey, now)
	}
	m.storeBindCertLocked(trimmed, diskKey, generated)
	return generated, nil
}

func (m *Manager) certificate() (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if m.current != nil && m.current.Leaf != nil && now.Before(m.current.Leaf.NotAfter.Add(-renewBefore)) {
		return m.current, nil
	}
	if loaded, err := m.load(); err == nil && loaded.Leaf != nil && now.After(loaded.Leaf.NotBefore) && now.Before(loaded.Leaf.NotAfter.Add(-renewBefore)) {
		m.current = loaded
		return loaded, nil
	}
	generated, certPEM, keyPEM, err := m.generate(now)
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(m.certPath, certPEM, 0644); err != nil {
		return nil, err
	}
	if err := writeAtomic(m.keyPath, keyPEM, 0600); err != nil {
		return nil, err
	}
	m.current = generated
	return generated, nil
}

func (m *Manager) load() (*tls.Certificate, error) {
	return m.loadPair(m.certPath, m.keyPath)
}

func (m *Manager) generate(now time.Time) (*tls.Certificate, []byte, []byte, error) {
	return m.generateForBind(now, "127.0.0.1")
}

func (m *Manager) generateForBind(now time.Time, bindRaw string) (*tls.Certificate, []byte, []byte, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, nil, err
	}
	seed := m.nodeSeed
	if bindRaw != "127.0.0.1" && bindRaw != "" {
		seed = m.nodeSeed + "|bind=" + bindRaw
	}
	cn, org, dnsSAN := syntheticIdentity(seed)
	var dnsNames []string
	var ipAddrs []net.IP
	parsedIP := net.ParseIP(strings.Trim(strings.TrimSpace(bindRaw), "[]"))
	switch {
	case parsedIP != nil && parsedIP.IsLoopback():
		dnsNames = []string{"localhost", dnsSAN}
		ipAddrs = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	case parsedIP != nil && !parsedIP.IsUnspecified():
		dnsNames = []string{dnsSAN}
		ipAddrs = []net.IP{parsedIP}
	default:
		dnsNames = []string{dnsSAN}
	}
	// Backdate NotBefore slightly so newly generated certificates look established.
	backdate := time.Duration(1+(serial.Uint64()%14)) * 24 * time.Hour
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{org}},
		NotBefore:    now.Add(-backdate),
		NotAfter:     now.Add(certificateLifetime),
		// ECDSA leaf certificates MUST NOT carry KeyUsageKeyEncipherment (RFC 5280 / TLS 1.3).
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dnsNames,
		IPAddresses: ipAddrs,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	pair.Leaf, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return &pair, certPEM, keyPEM, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(temporary, mode); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}
