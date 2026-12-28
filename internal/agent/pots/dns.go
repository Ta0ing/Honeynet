package pots

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type DNSService struct {
	conn net.PacketConn
	once sync.Once
	seed string
}

func (s *DNSService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	conn, err := listenUDP(ctx, target)
	if err != nil {
		return err
	}
	s.conn = conn
	s.seed = personaSeedFromConfig(fmt.Sprintf("dns|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	go serveListener(ctx, conn, func() { s.serve(conn, sink) })
	return nil
}

func (s *DNSService) Stop() error {
	if s.conn == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.conn.Close() })
	return err
}

func (s *DNSService) serve(conn net.PacketConn, sink Sink) {
	buffer := make([]byte, 4096)
	for {
		count, remote, err := conn.ReadFrom(buffer)
		if err != nil {
			return
		}
		request := append([]byte(nil), buffer[:count]...)
		name, queryType, questionEnd, err := parseDNSQuestion(request)
		if err != nil {
			continue
		}
		sink(protocol.NewEvent("dns.query", endpoint(remote), endpoint(conn.LocalAddr()), map[string]any{"name": name, "query_type": dnsTypeName(queryType)}, "recon"))
		response := dnsResponseForName(request, name, questionEnd, queryType, s.seed)
		_, _ = conn.WriteTo(response, remote)
	}
}

func parseDNSQuestion(packet []byte) (string, uint16, int, error) {
	if len(packet) < 12 || binary.BigEndian.Uint16(packet[4:6]) == 0 {
		return "", 0, 0, errors.New("DNS question is missing")
	}
	offset := 12
	labels := make([]string, 0, 4)
	for {
		if offset >= len(packet) {
			return "", 0, 0, errors.New("truncated DNS name")
		}
		length := int(packet[offset])
		offset++
		if length == 0 {
			break
		}
		if length > 63 || offset+length > len(packet) {
			return "", 0, 0, errors.New("invalid DNS label")
		}
		labels = append(labels, string(packet[offset:offset+length]))
		offset += length
	}
	if offset+4 > len(packet) {
		return "", 0, 0, errors.New("truncated DNS question")
	}
	queryType := binary.BigEndian.Uint16(packet[offset : offset+2])
	return strings.Join(labels, "."), queryType, offset + 4, nil
}

func isInternalReverseZone(lower string) bool {
	if strings.HasSuffix(lower, ".10.in-addr.arpa") || lower == "10.in-addr.arpa" ||
		strings.HasSuffix(lower, ".168.192.in-addr.arpa") || lower == "168.192.in-addr.arpa" {
		return true
	}
	for o2 := 16; o2 <= 31; o2++ {
		suffix := fmt.Sprintf(".%d.172.in-addr.arpa", o2)
		if strings.HasSuffix(lower, suffix) || lower == suffix[1:] {
			return true
		}
	}
	return strings.HasSuffix(lower, ".d.f.ip6.arpa") || strings.HasSuffix(lower, ".c.f.ip6.arpa")
}

func isInternalDNSZone(name string) bool {
	lower := strings.ToLower(strings.TrimSuffix(name, "."))
	for _, suffix := range []string{".local", ".internal", ".lan", ".corp", ".localdomain", ".home.arpa"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return isInternalReverseZone(lower)
}

func baseInternalZone(name string) string {
	lower := strings.ToLower(strings.TrimSuffix(name, "."))
	parts := strings.Split(lower, ".")
	if len(parts) >= 2 && !isInternalReverseZone(lower) {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return "corp.internal"
}

func encodeDNSName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(strings.Trim(name, "."), ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func appendDNSAnswerHeader(dst []byte, qtype uint16, rdlen uint16) []byte {
	// Name pointer to question at offset 12, CLASS=IN (1), TTL=300s.
	dst = append(dst, 0xc0, 0x0c, byte(qtype>>8), byte(qtype), 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, byte(rdlen>>8), byte(rdlen))
	return dst
}

func seededInternalDNSIPv4(seed, name string) [4]byte {
	key := strings.ToLower(strings.TrimSuffix(name, "."))
	o2 := byte(16 + int(personaSeedUint64(seed, "dns-o2|"+key)%16)) // 172.16.0.0/12
	o3 := byte(1 + int(personaSeedUint64(seed, "dns-o3|"+key)%240))
	o4 := byte(10 + int(personaSeedUint64(seed, "dns-o4|"+key)%230))
	return [4]byte{172, o2, o3, o4}
}

func seededInternalDNSIPv6(seed, name string) [16]byte {
	key := strings.ToLower(strings.TrimSuffix(name, "."))
	var ip [16]byte
	ip[0] = 0xfd // RFC 4193 ULA
	ip[1] = byte(personaSeedUint64(seed, "dns6-1|"+key))
	ip[2] = byte(personaSeedUint64(seed, "dns6-2|"+key))
	ip[3] = byte(personaSeedUint64(seed, "dns6-3|"+key))
	ip[4] = 0x00
	ip[5] = byte(1 + personaSeedUint64(seed, "dns6-5|"+key)%200)
	ip[14] = byte(personaSeedUint64(seed, "dns6-14|"+key))
	ip[15] = byte(10 + personaSeedUint64(seed, "dns6-15|"+key)%230)
	return ip
}

func dnsResponseForName(request []byte, name string, questionEnd int, queryType uint16, seed string) []byte {
	response := make([]byte, 12, 128)
	copy(response[0:2], request[0:2])
	binary.BigEndian.PutUint16(response[4:6], 1)

	if !isInternalDNSZone(name) {
		// Refuse open-resolver queries for external zones (RCODE=5 REFUSED, AA=0, RA=0).
		binary.BigEndian.PutUint16(response[2:4], 0x8005)
		response = append(response, request[12:questionEnd]...)
		return response
	}

	var rdata []byte
	var ansType uint16
	switch queryType {
	case 1: // A
		ip4 := seededInternalDNSIPv4(seed, name)
		rdata = ip4[:]
		ansType = 1
	case 28: // AAAA
		ip6 := seededInternalDNSIPv6(seed, name)
		rdata = ip6[:]
		ansType = 28
	case 16: // TXT
		txt := "v=spf1 -all"
		if !strings.HasPrefix(strings.ToLower(name), "mail.") {
			choices := []string{"env=prod;tier=internal", "v=spf1 -all", "site=dc1;owner=platform-ops"}
			txt = choices[int(personaSeedUint64(seed, "dns-txt|"+strings.ToLower(name))%uint64(len(choices)))]
		}
		rdata = append([]byte{byte(len(txt))}, txt...)
		ansType = 16
	case 12: // PTR
		host := personaHostnameFromPool(seed+"|"+strings.ToLower(name), "dns-ptr", []string{"srv", "db", "app", "gw"})
		rdata = encodeDNSName(host + ".corp.internal")
		ansType = 12
	case 15: // MX
		zone := baseInternalZone(name)
		rdata = append([]byte{0x00, 0x0a}, encodeDNSName("mail-01."+zone)...)
		ansType = 15
	case 2: // NS
		zone := baseInternalZone(name)
		rdata = encodeDNSName("ns1." + zone)
		ansType = 2
	}

	answerCount := uint16(0)
	if len(rdata) > 0 {
		answerCount = 1
	}
	binary.BigEndian.PutUint16(response[2:4], 0x8400) // Authoritative response, recursion not offered.
	binary.BigEndian.PutUint16(response[6:8], answerCount)
	response = append(response, request[12:questionEnd]...)
	if answerCount == 1 {
		response = appendDNSAnswerHeader(response, ansType, uint16(len(rdata)))
		response = append(response, rdata...)
	}
	return response
}

func dnsResponse(request []byte, questionEnd int, queryType uint16) []byte {
	return dnsResponseForName(request, "host.internal", questionEnd, queryType, "default")
}

func dnsTypeName(value uint16) string {
	switch value {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	default:
		return "TYPE" + strconv.Itoa(int(value))
	}
}
