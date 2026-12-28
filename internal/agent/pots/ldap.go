package pots

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type LDAPService struct {
	listener      net.Listener
	once          sync.Once
	secure        bool
	tlsProvider   TLSProvider
	namingContext string
	vendorName    string
}

func resolveLDAPNamingContext(seed string, cfg map[string]any) string {
	if explicit := sanitizeHeaderOrSubject(configString(cfg, "naming_context", ""), ""); explicit != "" {
		return explicit
	}
	dom := mailDomainPool[int(personaSeedUint64(seed, "ldap-dom")%uint64(len(mailDomainPool)))]
	parts := strings.Split(dom, ".")
	dcs := make([]string, 0, len(parts))
	for _, p := range parts {
		dcs = append(dcs, "dc="+p)
	}
	return strings.Join(dcs, ",")
}

func (s *LDAPService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	if s.secure {
		listener, err = wrapTLSListenerForTarget(listener, s.tlsProvider, target.Config)
		if err != nil {
			return err
		}
	}
	s.listener = listener
	seed := personaSeedFromConfig(fmt.Sprintf("ldap|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.namingContext = resolveLDAPNamingContext(seed, target.Config)
	if personaSeedUint64(seed, "ldap-vendor")%2 == 0 {
		s.vendorName = "OpenLDAP"
	} else {
		s.vendorName = "389 Directory Server"
	}
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}

func (s *LDAPService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *LDAPService) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	for {
		tag, payload, err := readBERPacket(conn)
		if err != nil {
			return
		}
		if tag != 0x30 {
			return
		}
		messageID, operationTag, operation, err := parseLDAPMessage(payload)
		if err != nil {
			return
		}
		switch operationTag {
		case 0x60:
			dn, password, mechanism, err := parseLDAPBind(operation)
			if err != nil {
				_ = writeLDAPResult(conn, messageID, 0x61, 2, "invalid bind request")
				continue
			}
			proto := "ldap"
			if s.secure {
				proto = "ldaps"
			}
			bindPayload := map[string]any{"dn": dn, "mechanism": mechanism}
			attachAuthAttempt(bindPayload, proto, mechanism, dn, password, nil)
			sink(protocol.NewEvent("ldap.bind", src, dst, bindPayload, "directory", "session"))
			if mechanism == "simple" {
				credPayload := map[string]any{"username": dn, "password": password, "mechanism": mechanism}
				attachAuthAttempt(credPayload, proto, mechanism, dn, password, nil)
				sink(protocol.NewEvent("ldap.credential", src, dst, credPayload, "credential"))
				if dn != "" && password == "" {
					time.Sleep(capJitterDuration(15))
					_ = writeLDAPResult(conn, messageID, 0x61, 49, "invalid credentials")
					continue
				}
				time.Sleep(capJitterDuration(15))
			}
			_ = writeLDAPResult(conn, messageID, 0x61, 0, "")
		case 0x63:
			baseDN := ""
			if valueTag, value, _, parseErr := readBERElement(operation); parseErr == nil && valueTag == 0x04 {
				baseDN = string(value)
			}
			searchPayload := map[string]any{"base_dn": baseDN}
			attachArtifacts(searchPayload, "ldap", baseDN)
			sink(protocol.NewEvent("ldap.search", src, dst, searchPayload, "directory", "recon"))
			if baseDN == "" {
				nc := s.namingContext
				if nc == "" {
					nc = "dc=corp,dc=internal"
				}
				vendor := s.vendorName
				if vendor == "" {
					vendor = "OpenLDAP"
				}
				_ = writeLDAPRootDSE(conn, messageID, nc, vendor)
			}
			_ = writeLDAPResult(conn, messageID, 0x65, 0, "")
		case 0x42:
			sink(protocol.NewEvent("ldap.unbind", src, dst, nil, "directory", "session"))
			return
		default:
			sink(protocol.NewEvent("ldap.operation", src, dst, map[string]any{"operation_tag": operationTag}, "directory", "session"))
			_ = writeLDAPResult(conn, messageID, 0x78, 2, "unsupported operation")
		}
	}
}

func parseLDAPMessage(payload []byte) (int64, byte, []byte, error) {
	tag, messageIDRaw, rest, err := readBERElement(payload)
	if err != nil || tag != 0x02 {
		return 0, 0, nil, errors.New("LDAP message ID is missing")
	}
	messageID, err := parseBERInteger(messageIDRaw)
	if err != nil {
		return 0, 0, nil, err
	}
	operationTag, operation, _, err := readBERElement(rest)
	return messageID, operationTag, operation, err
}

func parseLDAPBind(payload []byte) (string, string, string, error) {
	versionTag, versionRaw, rest, err := readBERElement(payload)
	if err != nil || versionTag != 0x02 {
		return "", "", "", errors.New("LDAP bind version is missing")
	}
	version, err := parseBERInteger(versionRaw)
	if err != nil || version < 2 || version > 3 {
		return "", "", "", errors.New("unsupported LDAP version")
	}
	nameTag, name, rest, err := readBERElement(rest)
	if err != nil || nameTag != 0x04 {
		return "", "", "", errors.New("LDAP bind name is missing")
	}
	authTag, authentication, _, err := readBERElement(rest)
	if err != nil {
		return "", "", "", err
	}
	if authTag == 0x80 {
		return string(name), string(authentication), "simple", nil
	}
	return string(name), "", "sasl", nil
}

func writeLDAPRootDSE(writer io.Writer, messageID int64, namingContext, vendorName string) error {
	attr := func(name string, vals ...string) []byte {
		var set []byte
		for _, v := range vals {
			set = append(set, berElement(0x04, []byte(v))...)
		}
		return berElement(0x30, append(berElement(0x04, []byte(name)), berElement(0x31, set)...))
	}
	var attrs []byte
	attrs = append(attrs, attr("objectClass", "top", "OpenLDAProotDSE")...)
	attrs = append(attrs, attr("supportedLDAPVersion", "3")...)
	attrs = append(attrs, attr("namingContexts", namingContext)...)
	attrs = append(attrs, attr("subschemaSubentry", "cn=Subschema")...)
	attrs = append(attrs, attr("vendorName", vendorName)...)
	entry := append(berElement(0x04, nil), berElement(0x30, attrs)...)
	message := append(berElement(0x02, berIntegerValue(messageID)), berElement(0x64, entry)...)
	_, err := writer.Write(berElement(0x30, message))
	return err
}

func writeLDAPResult(writer io.Writer, messageID int64, operationTag byte, resultCode int64, diagnostic string) error {
	result := append(berElement(0x0a, berIntegerValue(resultCode)), berElement(0x04, nil)...)
	result = append(result, berElement(0x04, []byte(diagnostic))...)
	message := append(berElement(0x02, berIntegerValue(messageID)), berElement(operationTag, result)...)
	_, err := writer.Write(berElement(0x30, message))
	return err
}
