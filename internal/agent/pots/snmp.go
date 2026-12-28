package pots

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type SNMPService struct {
	conn              net.PacketConn
	once              sync.Once
	seed              string
	sysDescr          string
	sysName           string
	requiredCommunity string
}

var snmpSysDescrPool = []string{
	"Linux %s 5.15.0-101-generic #111-Ubuntu SMP x86_64",
	"Linux %s 6.1.0-18-amd64 #1 SMP PREEMPT_DYNAMIC Debian x86_64",
	"Linux %s 5.14.0-362.18.1.el9_3.x86_64 #1 SMP x86_64",
	"Cisco IOS Software, C2960X Software, Version 15.2(7)E8",
}

func (s *SNMPService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	conn, err := listenUDP(ctx, target)
	if err != nil {
		return err
	}
	s.conn = conn
	s.seed = personaSeedFromConfig(fmt.Sprintf("snmp|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.sysName = sanitizeShellToken(configString(target.Config, "hostname", ""), personaHostnameFromPool(s.seed, "snmp-host", []string{"sw", "gw", "mon", "edge"}))
	tmpl := snmpSysDescrPool[int(personaSeedUint64(s.seed, "snmp-descr")%uint64(len(snmpSysDescrPool)))]
	if strings.Contains(tmpl, "%s") {
		s.sysDescr = fmt.Sprintf(tmpl, s.sysName)
	} else {
		s.sysDescr = tmpl
	}
	s.sysDescr = sanitizeHeaderOrSubject(configString(target.Config, "sys_descr", ""), s.sysDescr)
	s.requiredCommunity = strings.TrimSpace(configString(target.Config, "community", ""))
	go serveListener(ctx, conn, func() { s.serve(conn, sink) })
	return nil
}

func (s *SNMPService) Stop() error {
	if s.conn == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.conn.Close() })
	return err
}

func (s *SNMPService) serve(conn net.PacketConn, sink Sink) {
	buffer := make([]byte, 64<<10)
	for {
		count, remote, err := conn.ReadFrom(buffer)
		if err != nil {
			return
		}
		request, err := parseSNMPMessage(buffer[:count])
		if err != nil {
			continue
		}
		src, dst := endpoint(remote), endpoint(conn.LocalAddr())
		sink(protocol.NewEvent("snmp.request", src, dst, map[string]any{
			"version": request.version + 1, "community": request.community, "pdu_type": snmpPDUName(request.pduTag),
			"request_id": request.requestID, "oids": request.oids,
		}, "network", "recon"))
		if request.community != "" {
			sink(protocol.NewEvent("snmp.community", src, dst, map[string]any{"community": request.community, "version": request.version + 1}, "credential"))
		}
		if s.requiredCommunity != "" && request.community != s.requiredCommunity {
			continue
		}
		_, _ = conn.WriteTo(s.response(request), remote)
	}
}

type snmpRequest struct {
	version   int64
	community string
	pduTag    byte
	requestID int64
	oids      []string
}

func parseSNMPMessage(packet []byte) (snmpRequest, error) {
	tag, message, rest, err := readBERElement(packet)
	if err != nil || tag != 0x30 || len(rest) != 0 {
		return snmpRequest{}, errors.New("invalid SNMP message")
	}
	versionTag, versionRaw, message, err := readBERElement(message)
	if err != nil || versionTag != 0x02 {
		return snmpRequest{}, errors.New("SNMP version is missing")
	}
	version, err := parseBERInteger(versionRaw)
	if err != nil || (version != 0 && version != 1) {
		return snmpRequest{}, errors.New("unsupported SNMP version")
	}
	communityTag, community, message, err := readBERElement(message)
	if err != nil || communityTag != 0x04 {
		return snmpRequest{}, errors.New("SNMP community is missing")
	}
	pduTag, pdu, _, err := readBERElement(message)
	if err != nil || pduTag < 0xa0 || pduTag > 0xa3 {
		return snmpRequest{}, errors.New("unsupported SNMP PDU")
	}
	requestIDTag, requestIDRaw, pdu, err := readBERElement(pdu)
	if err != nil || requestIDTag != 0x02 {
		return snmpRequest{}, errors.New("SNMP request ID is missing")
	}
	requestID, err := parseBERInteger(requestIDRaw)
	if err != nil {
		return snmpRequest{}, err
	}
	for index := 0; index < 2; index++ {
		integerTag, _, remaining, parseErr := readBERElement(pdu)
		if parseErr != nil || integerTag != 0x02 {
			return snmpRequest{}, errors.New("invalid SNMP error fields")
		}
		pdu = remaining
	}
	listTag, list, _, err := readBERElement(pdu)
	if err != nil || listTag != 0x30 {
		return snmpRequest{}, errors.New("SNMP varbind list is missing")
	}
	oids := make([]string, 0, 4)
	for len(list) > 0 {
		varBindTag, varBind, remaining, parseErr := readBERElement(list)
		if parseErr != nil || varBindTag != 0x30 {
			return snmpRequest{}, errors.New("invalid SNMP varbind")
		}
		oidTag, oidRaw, _, parseErr := readBERElement(varBind)
		if parseErr != nil || oidTag != 0x06 {
			return snmpRequest{}, errors.New("invalid SNMP OID")
		}
		oids = append(oids, decodeBEROID(oidRaw))
		list = remaining
	}
	return snmpRequest{version: version, community: string(community), pduTag: pduTag, requestID: requestID, oids: oids}, nil
}

func snmpResponse(request snmpRequest) []byte {
	svc := &SNMPService{seed: "default-snmp", sysName: "gw-01", sysDescr: "Linux gw-01 5.15.0-101-generic #111-Ubuntu SMP x86_64"}
	return svc.response(request)
}

func (s *SNMPService) response(request snmpRequest) []byte {
	seed := s.seed
	if seed == "" {
		seed = "default-snmp"
	}
	sysName := s.sysName
	if sysName == "" {
		sysName = "gw-01"
	}
	sysDescr := s.sysDescr
	if sysDescr == "" {
		sysDescr = "Linux " + sysName + " 5.15.0-101-generic #111-Ubuntu SMP x86_64"
	}
	errorStatus := byte(0)
	errorIndex := byte(0)
	if request.pduTag == 0xa3 { // set-request: read-only agent
		errorStatus = 2 // noSuchName / readOnly
		if len(request.oids) > 0 {
			errorIndex = 1
		}
	}
	secs, centi := personaUptimeCenti(seed, "snmp-up", time.Now())
	timeticks := uint32(secs*100 + int64(centi))
	varBinds := make([]byte, 0, len(request.oids)*32)
	for _, oid := range request.oids {
		var value []byte
		switch oid {
		case "1.3.6.1.2.1.1.1.0":
			value = berElement(0x04, []byte(sysDescr))
		case "1.3.6.1.2.1.1.2.0":
			value = berElement(0x06, encodeBEROID("1.3.6.1.4.1.8072.3.2.10"))
		case "1.3.6.1.2.1.1.3.0":
			value = berElement(0x43, []byte{byte(timeticks >> 24), byte(timeticks >> 16), byte(timeticks >> 8), byte(timeticks)})
		case "1.3.6.1.2.1.1.5.0":
			value = berElement(0x04, []byte(sysName))
		default:
			if request.version == 1 {
				value = []byte{0x80, 0x00} // noSuchObject (SNMPv2c)
			} else {
				value = berElement(0x05, nil)
				if errorStatus == 0 {
					errorStatus = 2
					errorIndex = 1
				}
			}
		}
		varBind := append(berElement(0x06, encodeBEROID(oid)), value...)
		varBinds = append(varBinds, berElement(0x30, varBind)...)
	}
	pdu := append(berElement(0x02, berIntegerValue(request.requestID)), berElement(0x02, []byte{errorStatus})...)
	pdu = append(pdu, berElement(0x02, []byte{errorIndex})...)
	pdu = append(pdu, berElement(0x30, varBinds)...)
	message := append(berElement(0x02, berIntegerValue(request.version)), berElement(0x04, []byte(request.community))...)
	message = append(message, berElement(0xa2, pdu)...)
	return berElement(0x30, message)
}

func decodeBEROID(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	encodedParts := make([]int, 0, 8)
	value := 0
	for _, item := range raw {
		value = value<<7 | int(item&0x7f)
		if item&0x80 == 0 {
			encodedParts = append(encodedParts, value)
			value = 0
		}
	}
	if len(encodedParts) == 0 {
		return ""
	}
	first, second := 2, encodedParts[0]-80
	if encodedParts[0] < 40 {
		first, second = 0, encodedParts[0]
	} else if encodedParts[0] < 80 {
		first, second = 1, encodedParts[0]-40
	}
	parts := append([]int{first, second}, encodedParts[1:]...)
	text := make([]string, len(parts))
	for index, item := range parts {
		text[index] = strconv.Itoa(item)
	}
	return strings.Join(text, ".")
}

func encodeBEROID(value string) []byte {
	partsText := strings.Split(value, ".")
	if len(partsText) < 2 {
		return nil
	}
	parts := make([]int, len(partsText))
	for index, part := range partsText {
		parts[index], _ = strconv.Atoi(part)
	}
	if parts[0] < 0 || parts[0] > 2 || parts[1] < 0 || (parts[0] < 2 && parts[1] > 39) {
		return nil
	}
	encodedParts := append([]int{parts[0]*40 + parts[1]}, parts[2:]...)
	raw := make([]byte, 0, len(encodedParts)+2)
	for _, part := range encodedParts {
		raw = append(raw, encodeBEROIDPart(part)...)
	}
	return raw
}

func encodeBEROIDPart(value int) []byte {
	if value < 0 {
		return nil
	}
	encoded := []byte{byte(value & 0x7f)}
	for value >>= 7; value > 0; value >>= 7 {
		encoded = append([]byte{byte(value&0x7f) | 0x80}, encoded...)
	}
	return encoded
}

func snmpPDUName(tag byte) string {
	switch tag {
	case 0xa0:
		return "get-request"
	case 0xa1:
		return "get-next-request"
	case 0xa2:
		return "get-response"
	case 0xa3:
		return "set-request"
	default:
		return "unknown"
	}
}
