package pots

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	tdsPacketSQLBatch = 0x01
	tdsPacketResponse = 0x04
	tdsPacketLogin7   = 0x10
	tdsPacketPrelogin = 0x12
	maxTDSMessage     = 1 << 20
)

type mssqlVersionInfo struct {
	major byte
	minor byte
	build uint16
	label string
}

var mssqlVersionPool = []mssqlVersionInfo{
	{15, 0, 2000, "Microsoft SQL Server 2019 (RTM) - 15.0.2000.5 (X64)"},
	{15, 0, 4355, "Microsoft SQL Server 2019 (RTM-CU25) - 15.0.4355.3 (X64)"},
	{16, 0, 1000, "Microsoft SQL Server 2022 (RTM) - 16.0.1000.6 (X64)"},
	{14, 0, 1000, "Microsoft SQL Server 2017 (RTM) - 14.0.1000.169 (X64)"},
}

type MSSQLService struct {
	listener net.Listener
	once     sync.Once
	version  mssqlVersionInfo
}

func (s *MSSQLService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	seed := personaSeedFromConfig(fmt.Sprintf("mssql|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.version = mssqlVersionPool[int(personaSeedUint64(seed, "mssql-ver")%uint64(len(mssqlVersionPool)))]
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}

func (s *MSSQLService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *MSSQLService) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	ver := s.version
	if ver.major == 0 {
		ver = mssqlVersionPool[0]
	}
	activeDB := "master"
	for {
		packetType, payload, err := readTDSMessage(conn)
		if err != nil {
			return
		}
		switch packetType {
		case tdsPacketPrelogin:
			sink(protocol.NewEvent("mssql.prelogin", src, dst, map[string]any{"size": len(payload)}, "database", "recon"))
			if err := writeTDSPacket(conn, tdsPacketResponse, tdsPreloginResponseFor(ver)); err != nil {
				return
			}
		case tdsPacketLogin7:
			login, err := parseTDSLogin7(payload)
			if err != nil {
				return
			}
			if login.database != "" {
				activeDB = login.database
			}
			sink(protocol.NewEvent("mssql.credential", src, dst, map[string]any{
				"username": login.username, "password": login.password, "database": login.database,
				"hostname": login.hostname, "application": login.application, "server": login.server,
			}, "credential"))
			time.Sleep(capJitterDuration(15))
			if err := writeTDSPacket(conn, tdsPacketResponse, tdsLoginSuccessFor(ver)); err != nil {
				return
			}
		case tdsPacketSQLBatch:
			query := strings.TrimSpace(decodeUTF16LE(payload))
			sink(protocol.NewEvent("mssql.query", src, dst, map[string]any{"query": query}, "database", "session"))
			if err := writeTDSPacket(conn, tdsPacketResponse, tdsQueryResponse(query, ver, activeDB)); err != nil {
				return
			}
		default:
			if err := writeTDSPacket(conn, tdsPacketResponse, tdsDoneToken()); err != nil {
				return
			}
		}
	}
}

func readTDSMessage(reader io.Reader) (byte, []byte, error) {
	var packetType byte
	payload := make([]byte, 0, 4096)
	for {
		var header [8]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			return 0, nil, err
		}
		length := int(binary.BigEndian.Uint16(header[2:4]))
		if length < 8 || len(payload)+length-8 > maxTDSMessage {
			return 0, nil, errors.New("invalid TDS packet length")
		}
		if packetType == 0 {
			packetType = header[0]
		} else if header[0] != packetType {
			return 0, nil, errors.New("mixed TDS packet types")
		}
		fragment := make([]byte, length-8)
		if _, err := io.ReadFull(reader, fragment); err != nil {
			return 0, nil, err
		}
		payload = append(payload, fragment...)
		if header[1]&0x01 != 0 {
			return packetType, payload, nil
		}
	}
}

func writeTDSPacket(writer io.Writer, packetType byte, payload []byte) error {
	if len(payload)+8 > 0xffff {
		return errors.New("TDS response is too large")
	}
	header := []byte{packetType, 0x01, 0, 0, 0, 0, 1, 0}
	binary.BigEndian.PutUint16(header[2:4], uint16(len(payload)+8))
	if _, err := writer.Write(header); err != nil {
		return err
	}
	_, err := writer.Write(payload)
	return err
}

func tdsPreloginResponse() []byte {
	return tdsPreloginResponseFor(mssqlVersionPool[0])
}

func tdsPreloginResponseFor(ver mssqlVersionInfo) []byte {
	payload := make([]byte, 0, 39)
	for _, option := range []struct {
		token          byte
		offset, length uint16
	}{
		{0x00, 26, 6}, {0x01, 32, 1}, {0x02, 33, 1}, {0x03, 34, 4}, {0x04, 38, 1},
	} {
		payload = append(payload, option.token, byte(option.offset>>8), byte(option.offset), byte(option.length>>8), byte(option.length))
	}
	payload = append(payload, 0xff)
	payload = append(payload, ver.major, ver.minor, byte(ver.build>>8), byte(ver.build), 0x00, 0x00)
	payload = append(payload, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	return payload
}

type tdsLogin struct {
	hostname, username, password, application, server, database string
}

func parseTDSLogin7(payload []byte) (tdsLogin, error) {
	if len(payload) < 94 {
		return tdsLogin{}, errors.New("invalid Login7 payload")
	}
	readField := func(pairOffset int) (string, error) {
		offset := int(binary.LittleEndian.Uint16(payload[pairOffset : pairOffset+2]))
		characters := int(binary.LittleEndian.Uint16(payload[pairOffset+2 : pairOffset+4]))
		length := characters * 2
		if offset < 0 || length < 0 || offset+length > len(payload) {
			return "", errors.New("invalid Login7 field")
		}
		return decodeUTF16LE(payload[offset : offset+length]), nil
	}
	hostname, err := readField(36)
	if err != nil {
		return tdsLogin{}, err
	}
	username, err := readField(40)
	if err != nil {
		return tdsLogin{}, err
	}
	passwordOffset := int(binary.LittleEndian.Uint16(payload[44:46]))
	passwordLength := int(binary.LittleEndian.Uint16(payload[46:48])) * 2
	if passwordOffset < 0 || passwordLength < 0 || passwordOffset+passwordLength > len(payload) {
		return tdsLogin{}, errors.New("invalid Login7 password")
	}
	passwordBytes := append([]byte(nil), payload[passwordOffset:passwordOffset+passwordLength]...)
	for index, value := range passwordBytes {
		value ^= 0xa5
		passwordBytes[index] = value<<4 | value>>4
	}
	application, err := readField(48)
	if err != nil {
		return tdsLogin{}, err
	}
	server, err := readField(52)
	if err != nil {
		return tdsLogin{}, err
	}
	database, err := readField(68)
	if err != nil {
		return tdsLogin{}, err
	}
	return tdsLogin{
		hostname: hostname, username: username, password: decodeUTF16LE(passwordBytes),
		application: application, server: server, database: database,
	}, nil
}

func decodeUTF16LE(raw []byte) string {
	if len(raw)%2 != 0 {
		raw = raw[:len(raw)-1]
	}
	values := make([]uint16, len(raw)/2)
	for index := range values {
		values[index] = binary.LittleEndian.Uint16(raw[index*2 : index*2+2])
	}
	return string(utf16.Decode(values))
}

func encodeUTF16LE(value string) []byte {
	values := utf16.Encode([]rune(value))
	raw := make([]byte, len(values)*2)
	for index, item := range values {
		binary.LittleEndian.PutUint16(raw[index*2:index*2+2], item)
	}
	return raw
}

func tdsLoginSuccess() []byte {
	return tdsLoginSuccessFor(mssqlVersionPool[0])
}

func tdsLoginSuccessFor(ver mssqlVersionInfo) []byte {
	programName := encodeUTF16LE("Microsoft SQL Server")
	loginAck := []byte{0xad, 0, 0, 0x01, 0x74, 0x00, 0x00, 0x04, byte(len(programName) / 2)}
	loginAck = append(loginAck, programName...)
	loginAck = append(loginAck, ver.major, ver.minor, byte(ver.build>>8), byte(ver.build))
	binary.LittleEndian.PutUint16(loginAck[1:3], uint16(len(loginAck)-3))
	return append(loginAck, tdsDoneToken()...)
}

func tdsSingleNVarcharResult(colName, value string) []byte {
	nameUTF16 := encodeUTF16LE(colName)
	valUTF16 := encodeUTF16LE(value)
	var out []byte
	// COLMETADATA (0x81) with 1 nullable NVARCHAR(MAX/4000) column
	out = append(out, 0x81, 0x01, 0x00)
	out = append(out, 0x00, 0x00, 0x00, 0x00) // usertype
	out = append(out, 0x09, 0x00)             // flags
	out = append(out, 0xe7, 0xa0, 0x0f)       // NVARCHAR(4000)
	out = append(out, 0x09, 0x04, 0xd0, 0x00, 0x34)
	out = append(out, byte(len(nameUTF16)/2))
	out = append(out, nameUTF16...)
	// ROW (0xd1)
	out = append(out, 0xd1)
	out = append(out, byte(len(valUTF16)), byte(len(valUTF16)>>8))
	out = append(out, valUTF16...)
	// DONE (0xfd) with 1 row
	out = append(out, 0xfd, 0x10, 0x00, 0xc1, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0)
	return out
}

func tdsErrorToken(errNum uint32, msg string) []byte {
	msgUTF16 := encodeUTF16LE(msg)
	var body []byte
	var num [4]byte
	binary.LittleEndian.PutUint32(num[:], errNum)
	body = append(body, num[:]...)
	body = append(body, 0x01, 0x0f) // state, class=15
	body = append(body, byte(len(msgUTF16)/2), byte((len(msgUTF16)/2)>>8))
	body = append(body, msgUTF16...)
	body = append(body, 0x00)       // server name len
	body = append(body, 0x00)       // proc name len
	body = append(body, 0x01, 0x00, 0x00, 0x00) // line 1
	tok := []byte{0xaa, byte(len(body)), byte(len(body) >> 8)}
	tok = append(tok, body...)
	return append(tok, 0xfd, 0x02, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0)
}

func tdsQueryResponse(query string, ver mssqlVersionInfo, activeDB string) []byte {
	upper := strings.ToUpper(strings.TrimSpace(strings.TrimSuffix(query, ";")))
	switch {
	case strings.Contains(upper, "@@VERSION"):
		return tdsSingleNVarcharResult("", ver.label)
	case strings.Contains(upper, "DB_NAME()"):
		return tdsSingleNVarcharResult("", activeDB)
	case strings.HasPrefix(upper, "SELECT 1"):
		return tdsSingleNVarcharResult("", "1")
	case strings.HasPrefix(upper, "SET "), strings.HasPrefix(upper, "USE "):
		return tdsDoneToken()
	default:
		return tdsErrorToken(156, "Incorrect syntax near the query statement.")
	}
}

func tdsDoneToken() []byte {
	return []byte{0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
}
