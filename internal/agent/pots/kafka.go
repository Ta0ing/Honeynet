package pots

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const maxKafkaRequest = 1 << 20

type KafkaService struct {
	listener   net.Listener
	once       sync.Once
	brokerHost string
	brokerPort int
	clusterID  string
}

func (s *KafkaService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	seed := personaSeedFromConfig(fmt.Sprintf("kafka|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.brokerHost = sanitizeHeaderOrSubject(configString(target.Config, "broker_host", ""), fmt.Sprintf("10.%d.%d.%d", 10+int(personaSeedUint64(seed, "kf-o2")%200), 1+int(personaSeedUint64(seed, "kf-o3")%200), 10+int(personaSeedUint64(seed, "kf-o4")%230)))
	s.brokerPort = target.Port
	if s.brokerPort <= 0 {
		s.brokerPort = 9092
	}
	cidRaw := make([]byte, 16)
	for i := range cidRaw {
		cidRaw[i] = byte(personaSeedUint64(seed, fmt.Sprintf("kf-cid-%d", i)))
	}
	s.clusterID = base64.RawURLEncoding.EncodeToString(cidRaw)
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}

func (s *KafkaService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *KafkaService) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	for {
		var sizeBuffer [4]byte
		if _, err := io.ReadFull(conn, sizeBuffer[:]); err != nil {
			return
		}
		length := int(binary.BigEndian.Uint32(sizeBuffer[:]))
		if length < 10 || length > maxKafkaRequest {
			return
		}
		request := make([]byte, length)
		if _, err := io.ReadFull(conn, request); err != nil {
			return
		}
		apiKey := int16(binary.BigEndian.Uint16(request[:2]))
		apiVersion := int16(binary.BigEndian.Uint16(request[2:4]))
		correlationID := int32(binary.BigEndian.Uint32(request[4:8]))
		clientID := ""
		clientLength := int(int16(binary.BigEndian.Uint16(request[8:10])))
		if clientLength >= 0 && clientLength <= len(request)-10 {
			clientID = string(request[10 : 10+clientLength])
		}
		sink(protocol.NewEvent("kafka.request", src, dst, map[string]any{
			"api_key": apiKey, "api_name": kafkaAPIName(apiKey), "api_version": apiVersion,
			"correlation_id": correlationID, "client_id": clientID, "bytes": length,
		}, "streaming", "session"))
		host := s.brokerHost
		if parsed := net.ParseIP(dst.IP); parsed != nil && !parsed.IsUnspecified() && !parsed.IsLoopback() {
			host = dst.IP
		}
		if host == "" {
			host = "10.20.30.11"
		}
		port := s.brokerPort
		if dst.Port > 0 {
			port = dst.Port
		}
		clusterID := s.clusterID
		if clusterID == "" {
			clusterID = "bWtzLWthZmthLWNsdXN0ZXI"
		}
		if _, err := conn.Write(kafkaResponseWithCluster(apiKey, apiVersion, correlationID, host, port, clusterID)); err != nil {
			return
		}
	}
}

func kafkaAPIName(key int16) string {
	switch key {
	case 0:
		return "Produce"
	case 1:
		return "Fetch"
	case 3:
		return "Metadata"
	case 18:
		return "ApiVersions"
	default:
		return "Unknown"
	}
}

func kafkaResponse(apiKey int16, correlationID int32) []byte {
	return kafkaResponseFor(apiKey, 0, correlationID, "10.20.30.11", 9092)
}

func kafkaResponseFor(apiKey, apiVersion int16, correlationID int32, brokerHost string, brokerPort int) []byte {
	return kafkaResponseWithCluster(apiKey, apiVersion, correlationID, brokerHost, brokerPort, "bWtzLWthZmthLWNsdXN0ZXI")
}

func appendKafkaUVarint(dst []byte, v uint32) []byte {
	var buf [binary.MaxVarintLen32]byte
	n := binary.PutUvarint(buf[:], uint64(v))
	return append(dst, buf[:n]...)
}

func appendKafkaNullableString(dst []byte, val string, valid bool) []byte {
	var l [2]byte
	if !valid {
		binary.BigEndian.PutUint16(l[:], 0xffff)
		return append(dst, l[:]...)
	}
	binary.BigEndian.PutUint16(l[:], uint16(len(val)))
	dst = append(dst, l[:]...)
	return append(dst, val...)
}

func kafkaResponseWithCluster(apiKey, apiVersion int16, correlationID int32, brokerHost string, brokerPort int, clusterID string) []byte {
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body, uint32(correlationID))
	switch apiKey {
	case 18: // ApiVersions (always response header v0 per KIP-511)
		if apiVersion < 0 || apiVersion > 4 {
			// error_code = 35 (UNSUPPORTED_VERSION), empty api_keys array
			body = append(body, 0, 35, 0, 0, 0, 0)
			if apiVersion >= 1 {
				body = append(body, 0, 0, 0, 0)
			}
			break
		}
		apis := [][3]uint16{
			{0, 0, 9}, {1, 0, 12}, {2, 0, 7}, {3, 0, 8},
			{8, 0, 8}, {9, 0, 8}, {10, 0, 4}, {11, 0, 9},
			{18, 0, 4}, {19, 0, 7}, {20, 0, 6},
		}
		if apiVersion >= 3 {
			// Flexible format: error_code(i16), compact api_keys array (len+1 uvarint), tagged fields per entry, throttle_time_ms(i32), trailing tags.
			body = append(body, 0, 0)
			body = appendKafkaUVarint(body, uint32(len(apis)+1))
			for _, version := range apis {
				var entry [7]byte
				binary.BigEndian.PutUint16(entry[:2], version[0])
				binary.BigEndian.PutUint16(entry[2:4], version[1])
				binary.BigEndian.PutUint16(entry[4:6], version[2])
				entry[6] = 0 // empty tagged fields
				body = append(body, entry[:]...)
			}
			body = append(body, 0, 0, 0, 0) // throttle_time_ms
			body = append(body, 0)          // empty response tagged fields
			break
		}
		// v0–v2 non-flexible format
		var hdr [6]byte
		binary.BigEndian.PutUint32(hdr[2:6], uint32(len(apis)))
		body = append(body, hdr[:]...)
		for _, version := range apis {
			var entry [6]byte
			binary.BigEndian.PutUint16(entry[:2], version[0])
			binary.BigEndian.PutUint16(entry[2:4], version[1])
			binary.BigEndian.PutUint16(entry[4:6], version[2])
			body = append(body, entry[:]...)
		}
		if apiVersion >= 1 {
			body = append(body, 0, 0, 0, 0) // throttle_time_ms
		}
	case 3: // Metadata v0..v8 (non-flexible header v0)
		if apiVersion < 0 || apiVersion > 8 {
			// Return v0-compatible error framing if out of supported range.
			var empty [8]byte
			body = append(body, empty[:]...)
			break
		}
		if apiVersion >= 3 {
			body = append(body, 0, 0, 0, 0) // throttle_time_ms
		}
		var bHdr [8]byte
		binary.BigEndian.PutUint32(bHdr[0:4], 1) // brokers len
		binary.BigEndian.PutUint32(bHdr[4:8], 1) // node_id
		body = append(body, bHdr[:]...)
		body = appendKafkaNullableString(body, brokerHost, true)
		var portRaw [4]byte
		binary.BigEndian.PutUint32(portRaw[:], uint32(brokerPort))
		body = append(body, portRaw[:]...)
		if apiVersion >= 1 {
			body = appendKafkaNullableString(body, "", false) // rack = null
		}
		if apiVersion >= 2 {
			body = appendKafkaNullableString(body, clusterID, clusterID != "")
		}
		if apiVersion >= 1 {
			var ctrl [4]byte
			binary.BigEndian.PutUint32(ctrl[:], 1) // controller_id
			body = append(body, ctrl[:]...)
		}
		body = append(body, 0, 0, 0, 0) // topics array len = 0
	default:
		// Header v0 correlation_id + error_code = -1 (UNKNOWN_SERVER_ERROR)
		body = append(body, 0xff, 0xff)
	}
	response := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(response[:4], uint32(len(body)))
	copy(response[4:], body)
	return response
}
