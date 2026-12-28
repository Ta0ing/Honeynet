package pots

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	maxS7Frame      = 4096
	s7ChunkByteSize = 64
)

type s7DeviceIdentity struct {
	OrderNumber  string
	SystemName   string
	ModuleName   string
	PlantID      string
	SerialNumber string
	FWByte1      uint16
	FWByte2      uint16
}

var s7IdentityPool = []struct {
	order  string
	system string
	module string
	fw1    uint16
	fw2    uint16
}{
	{"6ES7 315-2EH14-0AB0", "SIMATIC 300(1)", "CPU 315-2 PN/DP", 0x5603, 0x0210},
	{"6ES7 317-2EK14-0AB0", "SIMATIC 300(2)", "CPU 317-2 PN/DP", 0x5603, 0x020e},
	{"6ES7 314-6EH04-0AB0", "SIMATIC 300(1)", "CPU 314C-2 PN/DP", 0x5603, 0x030b},
	{"6ES7 412-2EK07-0AB0", "SIMATIC 400(1)", "CPU 412-2 PN", 0x5607, 0x0003},
}

func resolveS7DeviceIdentity(cfg map[string]any) s7DeviceIdentity {
	return resolveS7DeviceIdentitySeeded("default-s7", cfg)
}

func resolveS7DeviceIdentitySeeded(seed string, cfg map[string]any) s7DeviceIdentity {
	base := s7IdentityPool[int(personaSeedUint64(seed, "s7-id")%uint64(len(s7IdentityPool)))]
	plant := fmt.Sprintf("PLANT-LINE-%02d", 1+int(personaSeedUint64(seed, "s7-plant")%18))
	serial := fmt.Sprintf("S C-%s%d", string([]byte{'D', 'K', 'M', 'P'}[personaSeedUint64(seed, "s7-ser-c")%4]), 100000000+personaSeedUint64(seed, "s7-ser-n")%899999999)
	return s7DeviceIdentity{
		OrderNumber:  sanitizeHeaderOrSubject(configString(cfg, "order_number", ""), base.order),
		SystemName:   sanitizeHeaderOrSubject(configString(cfg, "system_name", ""), base.system),
		ModuleName:   sanitizeHeaderOrSubject(configString(cfg, "module_name", ""), base.module),
		PlantID:      sanitizeHeaderOrSubject(configString(cfg, "plant_id", ""), plant),
		SerialNumber: sanitizeHeaderOrSubject(configString(cfg, "serial_number", ""), serial),
		FWByte1:      base.fw1,
		FWByte2:      base.fw2,
	}
}

type S7Service struct {
	listener net.Listener
	once     sync.Once
	sandbox  *EphemeralSandbox
	identity s7DeviceIdentity
}

func (s *S7Service) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	seed := personaSeedFromConfig(fmt.Sprintf("s7|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.identity = resolveS7DeviceIdentitySeeded(seed, target.Config)
	stateful := true
	if raw, ok := target.Config["stateful_sandbox"].(bool); ok {
		stateful = raw
	}
	if stateful {
		s.sandbox = NewEphemeralSandbox(SandboxOptions{
			MaxSources:          DefaultSandboxMaxSources,
			MaxEntriesPerSource: 256,
			MaxValueBytes:       s7ChunkByteSize * 2,
			TTL:                 DefaultSandboxTTL,
		})
	}
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}

func (s *S7Service) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *S7Service) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	payload, err := readS7TPKT(conn)
	if err != nil {
		return
	}
	connection, err := parseCOTPConnection(payload)
	if err != nil {
		return
	}
	sink(protocol.NewEvent("s7.connection", src, dst, map[string]any{
		"source_tsap":      fmt.Sprintf("%04x", connection.sourceTSAP),
		"destination_tsap": fmt.Sprintf("%04x", connection.destinationTSAP),
		"source_reference": connection.sourceReference,
	}, "ics", "recon"))
	if err = writeCOTPConfirmation(conn, connection); err != nil {
		return
	}
	for {
		payload, err = readS7TPKT(conn)
		if err != nil {
			return
		}
		request, err := parseS7Request(payload)
		if err != nil {
			return
		}

		if request.rosctr == 0x07 {
			szlPayload := map[string]any{
				"function":      "userdata_szl",
				"rosctr":        request.rosctr,
				"pdu_reference": request.pduReference,
				"szl_id":        fmt.Sprintf("0x%04x", request.szlID),
				"szl_index":     fmt.Sprintf("0x%04x", request.szlIndex),
			}
			sink(protocol.NewEvent("s7.request", src, dst, szlPayload, "ics", "session"))
			sink(protocol.NewEvent("s7.szl", src, dst, szlPayload, "ics", "recon"))
			if err = writeS7UserdataSZL(conn, request, s.identity); err != nil {
				return
			}
			continue
		}

		eventPayload := map[string]any{
			"function": s7FunctionName(request.function), "function_code": request.function,
			"pdu_reference": request.pduReference, "items": request.items,
		}
		sink(protocol.NewEvent("s7.request", src, dst, eventPayload, "ics", "session"))
		switch request.function {
		case 0xf0:
			if err = writeS7Ack(conn, request.pduReference, request.parameters, nil, 0, 0); err != nil {
				return
			}
		case 0x04:
			sink(protocol.NewEvent("s7.read", src, dst, eventPayload, "ics", "read"))
			parameters, data := s.readResponse(src.IP, request.items)
			if err = writeS7Ack(conn, request.pduReference, parameters, data, 0, 0); err != nil {
				return
			}
		case 0x05:
			eventPayload["data"] = hex.EncodeToString(request.data)
			sink(protocol.NewEvent("s7.write", src, dst, eventPayload, "ics", "write"))
			results := s.applyWriteItems(src.IP, request.items, request.data)
			parameters := []byte{0x05, byte(len(request.items))}
			if err = writeS7Ack(conn, request.pduReference, parameters, results, 0, 0); err != nil {
				return
			}
		default:
			if err = writeS7Ack(conn, request.pduReference, nil, nil, 0x81, 0x04); err != nil {
				return
			}
		}
	}
}

func s7SandboxChunkKey(area string, dbNumber uint16, chunkIdx uint32) string {
	return fmt.Sprintf("s7:%s:%d:%d", area, dbNumber, chunkIdx)
}

func (s *S7Service) readAreaBytes(srcIP, area string, dbNumber uint16, address uint32, length int) []byte {
	out := make([]byte, length)
	if s.sandbox == nil || length <= 0 {
		return out
	}
	for i := 0; i < length; i++ {
		absAddr := address + uint32(i)
		chunkIdx := absAddr / s7ChunkByteSize
		inChunk := int(absAddr % s7ChunkByteSize)
		if hexChunk, ok := s.sandbox.Get(srcIP, s7SandboxChunkKey(area, dbNumber, chunkIdx)); ok {
			if decoded, err := hex.DecodeString(hexChunk); err == nil && inChunk < len(decoded) {
				out[i] = decoded[inChunk]
			}
		}
	}
	return out
}

func (s *S7Service) writeAreaBytes(srcIP, area string, dbNumber uint16, address uint32, data []byte) {
	if s.sandbox == nil || len(data) == 0 {
		return
	}
	for i := 0; i < len(data); {
		absAddr := address + uint32(i)
		chunkIdx := absAddr / s7ChunkByteSize
		inChunk := int(absAddr % s7ChunkByteSize)
		key := s7SandboxChunkKey(area, dbNumber, chunkIdx)

		chunk := make([]byte, s7ChunkByteSize)
		if existingHex, ok := s.sandbox.Get(srcIP, key); ok {
			if decoded, err := hex.DecodeString(existingHex); err == nil {
				copy(chunk, decoded)
			}
		}
		take := min(len(data)-i, s7ChunkByteSize-inChunk)
		copy(chunk[inChunk:inChunk+take], data[i:i+take])
		s.sandbox.Set(srcIP, key, hex.EncodeToString(chunk), 0)
		i += take
	}
}

func (s *S7Service) readResponse(srcIP string, items []s7Item) ([]byte, []byte) {
	parameters := []byte{0x04, byte(len(items))}
	data := make([]byte, 0, len(items)*8)
	for _, item := range items {
		byteLen := s7ItemByteLength(item)
		if byteLen < 1 {
			byteLen = 1
		}
		if byteLen > 256 {
			byteLen = 256
		}
		values := s.readAreaBytes(srcIP, item.Area, item.DBNumber, item.Address, byteLen)
		if item.TransportSize == 0x01 { // BIT
			bitVal := byte(0)
			if (values[0] & (1 << item.BitOffset)) != 0 {
				bitVal = 1
			}
			data = append(data, 0xff, 0x03, 0x00, 0x01, bitVal, 0x00)
			continue
		}
		bitLength := byteLen * 8
		data = append(data, 0xff, 0x04, byte(bitLength>>8), byte(bitLength))
		data = append(data, values...)
		if byteLen%2 != 0 {
			data = append(data, 0)
		}
	}
	return parameters, data
}

func (s *S7Service) applyWriteItems(srcIP string, items []s7Item, rawData []byte) []byte {
	results := make([]byte, len(items))
	offset := 0
	for idx, item := range items {
		results[idx] = 0xff
		if offset+4 > len(rawData) {
			break
		}
		transportSize := rawData[offset+1]
		rawLen := int(binary.BigEndian.Uint16(rawData[offset+2 : offset+4]))
		offset += 4
		byteLen := rawLen
		// Transport sizes 0x03 (BIT) and 0x04 (BYTE/WORD/DWORD) encode length in bits.
		if transportSize == 0x03 {
			byteLen = (rawLen + 7) / 8
		} else if transportSize == 0x04 {
			byteLen = (rawLen + 7) / 8
		}
		if byteLen < 0 || offset+byteLen > len(rawData) {
			break
		}
		itemBytes := rawData[offset : offset+byteLen]
		offset += byteLen
		// S7 pads odd-length write items before subsequent items.
		if byteLen%2 != 0 && idx+1 < len(items) && offset < len(rawData) {
			offset++
		}
		if byteLen > 256 {
			itemBytes = itemBytes[:256]
		}
		if item.TransportSize == 0x01 && len(itemBytes) > 0 {
			cur := s.readAreaBytes(srcIP, item.Area, item.DBNumber, item.Address, 1)
			if itemBytes[0] != 0 {
				cur[0] |= 1 << item.BitOffset
			} else {
				cur[0] &^= 1 << item.BitOffset
			}
			s.writeAreaBytes(srcIP, item.Area, item.DBNumber, item.Address, cur)
		} else {
			s.writeAreaBytes(srcIP, item.Area, item.DBNumber, item.Address, itemBytes)
		}
	}
	return results
}

func s7ItemByteLength(item s7Item) int {
	n := int(item.Length)
	switch item.TransportSize {
	case 0x01: // BIT
		return 1
	case 0x03, 0x04: // CHAR / WORD (2 bytes per element)
		if item.TransportSize == 0x04 {
			return n * 2
		}
		return n
	case 0x05, 0x06, 0x07, 0x08: // INT / DWORD / DINT / REAL (4 bytes except INT=2)
		if item.TransportSize == 0x05 {
			return n * 2
		}
		return n * 4
	default: // 0x02 BYTE
		return n
	}
}

type cotpConnection struct {
	sourceReference uint16
	sourceTSAP      uint16
	destinationTSAP uint16
}

func parseCOTPConnection(payload []byte) (cotpConnection, error) {
	if len(payload) < 7 || int(payload[0])+1 > len(payload) || payload[1]&0xf0 != 0xe0 {
		return cotpConnection{}, errors.New("invalid COTP connection request")
	}
	result := cotpConnection{sourceReference: binary.BigEndian.Uint16(payload[4:6])}
	for offset := 7; offset+2 <= int(payload[0])+1; {
		code, length := payload[offset], int(payload[offset+1])
		offset += 2
		if offset+length > len(payload) {
			return cotpConnection{}, errors.New("invalid COTP parameter")
		}
		if length == 2 {
			switch code {
			case 0xc1:
				result.sourceTSAP = binary.BigEndian.Uint16(payload[offset : offset+2])
			case 0xc2:
				result.destinationTSAP = binary.BigEndian.Uint16(payload[offset : offset+2])
			}
		}
		offset += length
	}
	return result, nil
}

func writeCOTPConfirmation(writer io.Writer, request cotpConnection) error {
	payload := []byte{
		0x11, 0xd0, byte(request.sourceReference >> 8), byte(request.sourceReference), 0x00, 0x01, 0x00,
		0xc0, 0x01, 0x0a,
		0xc1, 0x02, byte(request.destinationTSAP >> 8), byte(request.destinationTSAP),
		0xc2, 0x02, byte(request.sourceTSAP >> 8), byte(request.sourceTSAP),
	}
	return writeS7TPKT(writer, payload)
}

type s7Item struct {
	TransportSize byte   `json:"transport_size"`
	Length        uint16 `json:"length"`
	DBNumber      uint16 `json:"db_number"`
	Area          string `json:"area"`
	Address       uint32 `json:"address"`
	BitOffset     byte   `json:"bit_offset"`
}

type s7Request struct {
	rosctr       byte
	pduReference uint16
	function     byte
	parameters   []byte
	data         []byte
	items        []s7Item
	szlID        uint16
	szlIndex     uint16
	userdataSeq  byte
}

func parseS7Request(payload []byte) (s7Request, error) {
	if len(payload) < 13 || payload[0] != 0x02 || payload[1] != 0xf0 || payload[2] != 0x80 || payload[3] != 0x32 {
		return s7Request{}, errors.New("invalid S7 request")
	}
	s7 := payload[3:]
	rosctr := s7[1]
	if rosctr != 0x01 && rosctr != 0x07 {
		return s7Request{}, errors.New("unsupported S7 ROSCTR")
	}
	parameterLength := int(binary.BigEndian.Uint16(s7[6:8]))
	dataLength := int(binary.BigEndian.Uint16(s7[8:10]))
	if parameterLength < 1 || 10+parameterLength+dataLength > len(s7) {
		return s7Request{}, errors.New("invalid S7 payload lengths")
	}
	parameters := append([]byte(nil), s7[10:10+parameterLength]...)
	data := append([]byte(nil), s7[10+parameterLength:10+parameterLength+dataLength]...)
	result := s7Request{
		rosctr:       rosctr,
		pduReference: binary.BigEndian.Uint16(s7[4:6]),
		function:     parameters[0],
		parameters:   parameters,
		data:         data,
	}

	if rosctr == 0x07 {
		if len(parameters) >= 8 {
			result.userdataSeq = parameters[7]
		}
		if len(data) >= 8 {
			result.szlID = binary.BigEndian.Uint16(data[4:6])
			result.szlIndex = binary.BigEndian.Uint16(data[6:8])
		} else if len(data) >= 6 {
			result.szlID = binary.BigEndian.Uint16(data[4:6])
		}
		return result, nil
	}

	if result.function == 0x04 || result.function == 0x05 {
		if len(parameters) < 2 || int(parameters[1]) > 32 || len(parameters) < 2+int(parameters[1])*12 {
			return s7Request{}, errors.New("invalid S7 variable specification")
		}
		for index := 0; index < int(parameters[1]); index++ {
			raw := parameters[2+index*12 : 2+(index+1)*12]
			if raw[0] != 0x12 || raw[1] != 0x0a || raw[2] != 0x10 {
				return s7Request{}, errors.New("unsupported S7 variable specification")
			}
			address := uint32(raw[9])<<16 | uint32(raw[10])<<8 | uint32(raw[11])
			result.items = append(result.items, s7Item{
				TransportSize: raw[3], Length: binary.BigEndian.Uint16(raw[4:6]), DBNumber: binary.BigEndian.Uint16(raw[6:8]),
				Area: s7AreaName(raw[8]), Address: address / 8, BitOffset: byte(address % 8),
			})
		}
	}
	return result, nil
}

func s7FixedASCII(s string, width int, pad byte) []byte {
	out := make([]byte, width)
	for i := range out {
		out[i] = pad
	}
	copy(out, s)
	return out
}

func buildS7SZLPayload(szlID, szlIndex uint16, id s7DeviceIdentity) ([]byte, bool) {
	var hdr [8]byte
	binary.BigEndian.PutUint16(hdr[0:2], szlID)
	binary.BigEndian.PutUint16(hdr[2:4], szlIndex)

	switch szlID {
	case 0x0011, 0x0111: // Module Identification (28-byte records)
		makeRec := func(index uint16, mlfb string, bgt, ausbg1, ausbg2 uint16) []byte {
			rec := make([]byte, 28)
			binary.BigEndian.PutUint16(rec[0:2], index)
			copy(rec[2:22], s7FixedASCII(mlfb, 20, ' '))
			binary.BigEndian.PutUint16(rec[22:24], bgt)
			binary.BigEndian.PutUint16(rec[24:26], ausbg1)
			binary.BigEndian.PutUint16(rec[26:28], ausbg2)
			return rec
		}
		fw1, fw2 := id.FWByte1, id.FWByte2
		if fw1 == 0 {
			fw1, fw2 = 0x5603, 0x0210
		}
		records := [][]byte{
			makeRec(0x0001, id.OrderNumber, 0x00c0, 0x0001, 0x0003), // Module
			makeRec(0x0006, id.OrderNumber, 0x00c0, 0x0001, 0x0003), // Basic Hardware
			makeRec(0x0007, "", 0x0000, fw1, fw2),                   // Basic Firmware
		}
		if szlID == 0x0111 && szlIndex != 0 {
			for _, rec := range records {
				if binary.BigEndian.Uint16(rec[0:2]) == szlIndex {
					records = [][]byte{rec}
					break
				}
			}
		}
		binary.BigEndian.PutUint16(hdr[4:6], 28)
		binary.BigEndian.PutUint16(hdr[6:8], uint16(len(records)))
		out := append([]byte(nil), hdr[:]...)
		for _, rec := range records {
			out = append(out, rec...)
		}
		return out, true

	case 0x001c, 0x011c: // Component Identification (34-byte records: uint16 index + 32-byte NUL-padded string)
		makeComp := func(index uint16, text string) []byte {
			rec := make([]byte, 34)
			binary.BigEndian.PutUint16(rec[0:2], index)
			copy(rec[2:34], s7FixedASCII(text, 32, 0x00))
			return rec
		}
		records := [][]byte{
			makeComp(0x0001, id.SystemName),
			makeComp(0x0002, id.ModuleName),
			makeComp(0x0003, id.PlantID),
			makeComp(0x0004, "Original Siemens Equipment"),
			makeComp(0x0005, id.SerialNumber),
			makeComp(0x0007, id.ModuleName),
		}
		binary.BigEndian.PutUint16(hdr[4:6], 34)
		binary.BigEndian.PutUint16(hdr[6:8], uint16(len(records)))
		out := append([]byte(nil), hdr[:]...)
		for _, rec := range records {
			out = append(out, rec...)
		}
		return out, true

	case 0x0000: // SZL ID Catalog
		supported := []uint16{0x0000, 0x0011, 0x001c, 0x0111, 0x011c}
		binary.BigEndian.PutUint16(hdr[4:6], 2)
		binary.BigEndian.PutUint16(hdr[6:8], uint16(len(supported)))
		out := append([]byte(nil), hdr[:]...)
		for _, code := range supported {
			out = append(out, byte(code>>8), byte(code))
		}
		return out, true

	default:
		return nil, false
	}
}

func writeS7UserdataSZL(writer io.Writer, req s7Request, id s7DeviceIdentity) error {
	subfunc := byte(0x01)
	group := byte(0x04)
	if len(req.parameters) >= 7 {
		group = req.parameters[5] & 0x0f
		subfunc = req.parameters[6]
	}

	// 12-byte S7 USERDATA response parameter block.
	params := []byte{
		0x00, 0x01, 0x12, // Parameter head
		0x08,             // Remaining parameter length = 8
		0x12,             // Method = Response
		0x80 | group,     // Type = Response (0x8) | Function group (0x4 = CPU)
		subfunc,          // Subfunction (0x01 = Read SZL)
		req.userdataSeq,  // Sequence number
		0x00,             // Data unit reference number
		0x00,             // Last data unit (0x00 = no more fragments)
		0x00, 0x00,       // Error code = 0x0000 (OK)
	}

	var data []byte
	szlBytes, ok := buildS7SZLPayload(req.szlID, req.szlIndex, id)
	if !ok || group != 0x04 || subfunc != 0x01 {
		// SZL ID not available / unsupported subfunction: return code 0x0a (Object does not exist), error 0xd401
		binary.BigEndian.PutUint16(params[10:12], 0xd401)
		data = []byte{0x0a, 0x00, 0x00, 0x00}
	} else {
		data = make([]byte, 4+len(szlBytes))
		data[0] = 0xff // Return code = Success
		data[1] = 0x09 // Transport size = Octet string
		binary.BigEndian.PutUint16(data[2:4], uint16(len(szlBytes)))
		copy(data[4:], szlBytes)
	}

	// 10-byte S7 USERDATA (ROSCTR = 0x07) header.
	s7Header := make([]byte, 10)
	s7Header[0], s7Header[1] = 0x32, 0x07
	binary.BigEndian.PutUint16(s7Header[4:6], req.pduReference)
	binary.BigEndian.PutUint16(s7Header[6:8], uint16(len(params)))
	binary.BigEndian.PutUint16(s7Header[8:10], uint16(len(data)))

	payload := append([]byte{0x02, 0xf0, 0x80}, s7Header...)
	payload = append(payload, params...)
	payload = append(payload, data...)
	return writeS7TPKT(writer, payload)
}

func s7ReadResponse(items []s7Item) ([]byte, []byte) {
	svc := &S7Service{}
	return svc.readResponse("", items)
}

func writeS7Ack(writer io.Writer, pduReference uint16, parameters, data []byte, errorClass, errorCode byte) error {
	header := make([]byte, 12)
	header[0], header[1] = 0x32, 0x03
	binary.BigEndian.PutUint16(header[4:6], pduReference)
	binary.BigEndian.PutUint16(header[6:8], uint16(len(parameters)))
	binary.BigEndian.PutUint16(header[8:10], uint16(len(data)))
	header[10], header[11] = errorClass, errorCode
	payload := append([]byte{0x02, 0xf0, 0x80}, header...)
	payload = append(payload, parameters...)
	payload = append(payload, data...)
	return writeS7TPKT(writer, payload)
}

func readS7TPKT(reader io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header[2:4]))
	if header[0] != 3 || header[1] != 0 || length < 5 || length > maxS7Frame {
		return nil, errors.New("invalid TPKT frame")
	}
	payload := make([]byte, length-4)
	_, err := io.ReadFull(reader, payload)
	return payload, err
}

func writeS7TPKT(writer io.Writer, payload []byte) error {
	if len(payload)+4 > maxS7Frame {
		return errors.New("TPKT response is too large")
	}
	header := []byte{3, 0, 0, 0}
	binary.BigEndian.PutUint16(header[2:4], uint16(len(payload)+4))
	if _, err := writer.Write(header); err != nil {
		return err
	}
	_, err := writer.Write(payload)
	return err
}

func s7FunctionName(function byte) string {
	switch function {
	case 0xf0:
		return "setup_communication"
	case 0x04:
		return "read_var"
	case 0x05:
		return "write_var"
	default:
		return "unknown"
	}
}

func s7AreaName(area byte) string {
	switch area {
	case 0x81:
		return "inputs"
	case 0x82:
		return "outputs"
	case 0x83:
		return "markers"
	case 0x84:
		return "data_blocks"
	case 0x1d:
		return "counters"
	case 0x1c:
		return "timers"
	default:
		return fmt.Sprintf("0x%02x", area)
	}
}
