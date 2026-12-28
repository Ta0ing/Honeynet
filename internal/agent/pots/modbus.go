package pots

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const maxModbusFrame = 260

type modbusDeviceIdentity struct {
	VendorName         string
	ProductCode        string
	MajorMinorRevision string
	VendorURL          string
	ProductName        string
	ModelName          string
}

var modbusIdentityPool = []modbusDeviceIdentity{
	{
		VendorName:         "Schneider Electric",
		ProductCode:        "BMXP342020",
		MajorMinorRevision: "V2.70",
		VendorURL:          "http://www.schneider-electric.com",
		ProductName:        "Modicon M340",
		ModelName:          "CPU 340-20",
	},
	{
		VendorName:         "Schneider Electric",
		ProductCode:        "BMXP3420302",
		MajorMinorRevision: "V3.20",
		VendorURL:          "http://www.schneider-electric.com",
		ProductName:        "Modicon M340",
		ModelName:          "CPU 340-30",
	},
	{
		VendorName:         "ABB",
		ProductCode:        "PM573-ETH",
		MajorMinorRevision: "V2.6.1",
		VendorURL:          "http://www.abb.com",
		ProductName:        "AC500",
		ModelName:          "PM573",
	},
	{
		VendorName:         "WAGO",
		ProductCode:        "750-8212",
		MajorMinorRevision: "04.01.10",
		VendorURL:          "https://www.wago.com",
		ProductName:        "PFC200",
		ModelName:          "PFC200 G2 2ETH RS",
	},
	{
		VendorName:         "Phoenix Contact",
		ProductCode:        "AXC F 2152",
		MajorMinorRevision: "2023.6.0",
		VendorURL:          "https://www.phoenixcontact.com",
		ProductName:        "PLCnext Control",
		ModelName:          "AXC F 2152",
	},
}

func resolveModbusDeviceIdentity(cfg map[string]any) modbusDeviceIdentity {
	return resolveModbusDeviceIdentitySeeded("default-modbus", cfg)
}

func resolveModbusDeviceIdentitySeeded(seed string, cfg map[string]any) modbusDeviceIdentity {
	base := modbusIdentityPool[int(personaSeedUint64(seed, "modbus-id")%uint64(len(modbusIdentityPool)))]
	return modbusDeviceIdentity{
		VendorName:         sanitizeHeaderOrSubject(configString(cfg, "vendor_name", ""), base.VendorName),
		ProductCode:        sanitizeHeaderOrSubject(configString(cfg, "product_code", ""), base.ProductCode),
		MajorMinorRevision: sanitizeHeaderOrSubject(configString(cfg, "revision", ""), base.MajorMinorRevision),
		VendorURL:          sanitizeHeaderOrSubject(configString(cfg, "vendor_url", ""), base.VendorURL),
		ProductName:        sanitizeHeaderOrSubject(configString(cfg, "product_name", ""), base.ProductName),
		ModelName:          sanitizeHeaderOrSubject(configString(cfg, "model_name", ""), base.ModelName),
	}
}

type ModbusService struct {
	listener net.Listener
	once     sync.Once
	sandbox  *EphemeralSandbox
	identity modbusDeviceIdentity
}

func (s *ModbusService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	seed := personaSeedFromConfig(fmt.Sprintf("modbus|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.identity = resolveModbusDeviceIdentitySeeded(seed, target.Config)
	stateful := true
	if raw, ok := target.Config["stateful_sandbox"].(bool); ok {
		stateful = raw
	}
	if stateful {
		s.sandbox = NewEphemeralSandbox(SandboxOptions{
			MaxSources:          DefaultSandboxMaxSources,
			MaxEntriesPerSource: 256,
			MaxValueBytes:       64,
			TTL:                 DefaultSandboxTTL,
		})
	}
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}

func (s *ModbusService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *ModbusService) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	for {
		transactionID, unitID, pdu, err := readModbusFrame(conn)
		if err != nil {
			return
		}
		function := pdu[0]
		payload := modbusEventPayload(unitID, pdu)
		sink(protocol.NewEvent("modbus.request", src, dst, payload, "ics", "session"))
		if function == 5 || function == 6 || function == 15 || function == 16 {
			sink(protocol.NewEvent("modbus.write", src, dst, payload, "ics", "write"))
		} else if function == 0x2b && len(pdu) >= 4 && pdu[1] == 0x0e {
			sink(protocol.NewEvent("modbus.device_id", src, dst, payload, "ics", "recon"))
		}
		response := s.respondPDU(src.IP, pdu)
		if err := writeModbusFrame(conn, transactionID, unitID, response); err != nil {
			return
		}
	}
}

func readModbusFrame(reader io.Reader) (uint16, byte, []byte, error) {
	var header [7]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, 0, nil, err
	}
	if binary.BigEndian.Uint16(header[2:4]) != 0 {
		return 0, 0, nil, errors.New("invalid Modbus protocol identifier")
	}
	length := int(binary.BigEndian.Uint16(header[4:6]))
	if length < 2 || length > maxModbusFrame {
		return 0, 0, nil, errors.New("invalid Modbus frame length")
	}
	pdu := make([]byte, length-1)
	if _, err := io.ReadFull(reader, pdu); err != nil {
		return 0, 0, nil, err
	}
	return binary.BigEndian.Uint16(header[0:2]), header[6], pdu, nil
}

func writeModbusFrame(writer io.Writer, transactionID uint16, unitID byte, pdu []byte) error {
	header := make([]byte, 7)
	binary.BigEndian.PutUint16(header[0:2], transactionID)
	binary.BigEndian.PutUint16(header[4:6], uint16(len(pdu)+1))
	header[6] = unitID
	if _, err := writer.Write(header); err != nil {
		return err
	}
	_, err := writer.Write(pdu)
	return err
}

func modbusEventPayload(unitID byte, pdu []byte) map[string]any {
	payload := map[string]any{"unit_id": unitID, "function": pdu[0], "data": hex.EncodeToString(pdu[1:])}
	if pdu[0] == 0x2b && len(pdu) >= 4 {
		payload["mei_type"] = pdu[1]
		payload["read_device_id_code"] = pdu[2]
		payload["object_id"] = pdu[3]
		return payload
	}
	if len(pdu) >= 5 {
		payload["address"] = binary.BigEndian.Uint16(pdu[1:3])
		if pdu[0] == 5 || pdu[0] == 6 {
			payload["value"] = binary.BigEndian.Uint16(pdu[3:5])
		} else {
			payload["quantity"] = binary.BigEndian.Uint16(pdu[3:5])
		}
	}
	return payload
}

func modbusCoilKey(addr uint16) string {
	return "coil:" + strconv.Itoa(int(addr))
}

func modbusHoldingRegKey(addr uint16) string {
	return "hr:" + strconv.Itoa(int(addr))
}

func (s *ModbusService) respondPDU(srcIP string, request []byte) []byte {
	function := request[0]
	// Function 0x2B (43) Encapsulated Interface Transport / MEI 0x0E Read Device Identification (4-byte request PDU).
	if function == 0x2b {
		return modbusReadDeviceIDResponse(request, s.identity)
	}
	if len(request) < 5 {
		return []byte{function | 0x80, 0x03}
	}
	addr := binary.BigEndian.Uint16(request[1:3])
	quantityOrVal := binary.BigEndian.Uint16(request[3:5])
	quantity := int(quantityOrVal)

	switch function {
	case 1, 2: // Read Coils (1) / Read Discrete Inputs (2)
		if quantity < 1 || quantity > 2000 {
			return []byte{function | 0x80, 0x03}
		}
		byteCount := (quantity + 7) / 8
		bits := make([]byte, byteCount)
		if function == 1 && s.sandbox != nil {
			for i := 0; i < quantity; i++ {
				if v, ok := s.sandbox.Get(srcIP, modbusCoilKey(addr+uint16(i))); ok && v == "1" {
					bits[i/8] |= 1 << uint(i%8)
				}
			}
		}
		return append([]byte{function, byte(byteCount)}, bits...)

	case 3, 4: // Read Holding Registers (3) / Read Input Registers (4)
		if quantity < 1 || quantity > 125 {
			return []byte{function | 0x80, 0x03}
		}
		data := make([]byte, quantity*2)
		if function == 3 && s.sandbox != nil {
			for i := 0; i < quantity; i++ {
				if v, ok := s.sandbox.Get(srcIP, modbusHoldingRegKey(addr+uint16(i))); ok {
					if regVal, err := strconv.ParseUint(v, 10, 16); err == nil {
						binary.BigEndian.PutUint16(data[i*2:i*2+2], uint16(regVal))
					}
				}
			}
		}
		return append([]byte{function, byte(quantity * 2)}, data...)

	case 5: // Write Single Coil
		if quantityOrVal != 0x0000 && quantityOrVal != 0xff00 {
			return []byte{function | 0x80, 0x03}
		}
		if s.sandbox != nil {
			bit := "0"
			if quantityOrVal == 0xff00 {
				bit = "1"
			}
			s.sandbox.Set(srcIP, modbusCoilKey(addr), bit, 0)
		}
		return append([]byte(nil), request[:5]...)

	case 6: // Write Single Register
		if s.sandbox != nil {
			s.sandbox.Set(srcIP, modbusHoldingRegKey(addr), strconv.Itoa(int(quantityOrVal)), 0)
		}
		return append([]byte(nil), request[:5]...)

	case 15: // Write Multiple Coils
		if quantity < 1 || quantity > 1968 || len(request) < 6 {
			return []byte{function | 0x80, 0x03}
		}
		byteCount := int(request[5])
		if byteCount != (quantity+7)/8 || len(request) < 6+byteCount {
			return []byte{function | 0x80, 0x03}
		}
		if s.sandbox != nil {
			coilBytes := request[6 : 6+byteCount]
			for i := 0; i < quantity; i++ {
				bit := "0"
				if coilBytes[i/8]&(1<<uint(i%8)) != 0 {
					bit = "1"
				}
				s.sandbox.Set(srcIP, modbusCoilKey(addr+uint16(i)), bit, 0)
			}
		}
		return append([]byte{function}, request[1:5]...)

	case 16: // Write Multiple Registers
		if quantity < 1 || quantity > 123 || len(request) < 6 {
			return []byte{function | 0x80, 0x03}
		}
		byteCount := int(request[5])
		if byteCount != quantity*2 || len(request) < 6+byteCount {
			return []byte{function | 0x80, 0x03}
		}
		if s.sandbox != nil {
			regBytes := request[6 : 6+byteCount]
			for i := 0; i < quantity; i++ {
				val := binary.BigEndian.Uint16(regBytes[i*2 : i*2+2])
				s.sandbox.Set(srcIP, modbusHoldingRegKey(addr+uint16(i)), strconv.Itoa(int(val)), 0)
			}
		}
		return append([]byte{function}, request[1:5]...)

	default:
		return []byte{function | 0x80, 0x01}
	}
}

func modbusReadDeviceIDResponse(request []byte, id modbusDeviceIdentity) []byte {
	if len(request) < 4 {
		return []byte{0xab, 0x03}
	}
	if request[1] != 0x0e {
		return []byte{0xab, 0x01}
	}
	readCode := request[2]
	objectID := request[3]

	objects := []struct {
		id  byte
		val string
	}{
		{0x00, id.VendorName},
		{0x01, id.ProductCode},
		{0x02, id.MajorMinorRevision},
		{0x03, id.VendorURL},
		{0x04, id.ProductName},
		{0x05, id.ModelName},
	}

	var selected []struct {
		id  byte
		val string
	}

	switch readCode {
	case 0x01: // Basic stream access (0x00..0x02)
		start := int(objectID)
		if start > 2 {
			start = 0
		}
		selected = objects[start:3]
	case 0x02, 0x03: // Regular / Extended stream access (0x00..0x05)
		start := int(objectID)
		if start >= len(objects) {
			start = 0
		}
		selected = objects[start:]
	case 0x04: // Specific individual object access
		if int(objectID) >= len(objects) {
			return []byte{0xab, 0x02}
		}
		selected = objects[objectID : objectID+1]
	default:
		return []byte{0xab, 0x03}
	}

	// [Function=0x2B, MEI=0x0E, ReadDevIDCode, ConformityLevel=0x82, MoreFollows=0x00, NextObjectID=0x00, NumObjects]
	pdu := []byte{0x2b, 0x0e, readCode, 0x82, 0x00, 0x00, byte(len(selected))}
	for _, obj := range selected {
		raw := []byte(obj.val)
		if len(raw) > 64 {
			raw = raw[:64]
		}
		pdu = append(pdu, obj.id, byte(len(raw)))
		pdu = append(pdu, raw...)
	}
	return pdu
}

func modbusResponsePDU(request []byte) []byte {
	svc := &ModbusService{identity: resolveModbusDeviceIdentity(nil)}
	return svc.respondPDU("", request)
}
