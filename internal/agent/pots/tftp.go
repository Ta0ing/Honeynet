package pots

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	tftpBlockSize    = 512
	tftpMaxRRQState  = 64
	tftpMaxWRQState  = 32
	tftpTransferTTL  = 30 * time.Second
)

type tftpReadTransfer struct {
	content   []byte
	nextBlock uint16
	expiresAt time.Time
}

type tftpWriteTransfer struct {
	filename  string
	spool     *uploadSpool
	lastBlock uint16
	expiresAt time.Time
}

type TFTPService struct {
	conn net.PacketConn
	once sync.Once
	mu   sync.Mutex
	rrqs map[string]*tftpReadTransfer
	wrqs map[string]*tftpWriteTransfer
}

func (s *TFTPService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	conn, err := listenUDP(ctx, target)
	if err != nil {
		return err
	}
	s.conn = conn
	go serveListener(ctx, conn, func() { s.serve(conn, target, sink) })
	return nil
}

func (s *TFTPService) Stop() error {
	s.cleanupTransfers()
	if s.conn == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.conn.Close() })
	return err
}

func (s *TFTPService) cleanupTransfers() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, wrq := range s.wrqs {
		if wrq != nil && wrq.spool != nil {
			wrq.spool.Cleanup()
		}
		delete(s.wrqs, k)
	}
	clear(s.rrqs)
}

func (s *TFTPService) pruneExpiredLocked(now time.Time) {
	for k, rrq := range s.rrqs {
		if !now.Before(rrq.expiresAt) {
			delete(s.rrqs, k)
		}
	}
	for k, wrq := range s.wrqs {
		if !now.Before(wrq.expiresAt) {
			if wrq.spool != nil {
				wrq.spool.Cleanup()
			}
			delete(s.wrqs, k)
		}
	}
}

func buildTFTPConfigContent(seed, host string, now time.Time) []byte {
	daysBack := 5 + int(personaSeedUint64(seed, "tftp-days")%160)
	versionDate := now.UTC().AddDate(0, 0, -daysBack)
	ver := versionDate.Format("2006.01")
	mgmtOctet := 10 + int(personaSeedUint64(seed, "tftp-oct")%220)
	// Exceed 512 bytes intentionally so multi-block RFC 1350 reads serve multiple DATA blocks.
	return []byte(fmt.Sprintf(
		"!\nhostname %s\nconfig_version=%s\nlast_modified=%s\n!\n"+
			"service timestamps debug datetime msec\nservice timestamps log datetime msec\n"+
			"service password-encryption\n!\n"+
			"interface GigabitEthernet0/0\n description uplink-core-a\n ip address 172.16.10.%d 255.255.255.0\n duplex auto\n speed auto\n no shutdown\n!\n"+
			"interface GigabitEthernet0/1\n description mgmt-oob\n ip address 10.20.30.%d 255.255.255.0\n no shutdown\n!\n"+
			"interface Loopback0\n ip address 10.255.0.%d 255.255.255.255\n!\n"+
			"ip route 0.0.0.0 0.0.0.0 172.16.10.1\n"+
			"logging buffered 65536 informational\nlogging host 172.16.10.50\n"+
			"ntp server 172.16.10.10 prefer\nntp server 172.16.10.11\n"+
			"snmp-server location dc-rack-04\n!\n"+
			"line con 0\n exec-timeout 15 0\nline vty 0 4\n transport input ssh\n exec-timeout 10 0\n!\nend\n",
		host, ver, versionDate.Format("2006-01-02T15:04:05Z"),
		mgmtOctet, mgmtOctet, 1+mgmtOctet%200,
	))
}

func sendTFTPBlock(conn net.PacketConn, remote net.Addr, content []byte, block uint16) int {
	offset := int(block-1) * tftpBlockSize
	if offset > len(content) {
		return -1
	}
	end := min(offset+tftpBlockSize, len(content))
	chunk := content[offset:end]
	packet := make([]byte, 4+len(chunk))
	packet[1] = 3
	binary.BigEndian.PutUint16(packet[2:4], block)
	copy(packet[4:], chunk)
	_, _ = conn.WriteTo(packet, remote)
	return len(chunk)
}

func (s *TFTPService) serve(conn net.PacketConn, target protocol.PotTarget, sink Sink) {
	defer s.cleanupTransfers()
	buffer := make([]byte, 4<<10)
	for {
		count, remote, err := conn.ReadFrom(buffer)
		if err != nil {
			return
		}
		if count < 2 {
			continue
		}
		packet := append([]byte(nil), buffer[:count]...)
		opcode := binary.BigEndian.Uint16(packet[:2])
		src, dst := endpoint(remote), endpoint(conn.LocalAddr())
		peerKey := remote.String()
		now := time.Now()
		switch opcode {
		case 1, 2:
			filename, mode, err := parseTFTPRequest(packet[2:])
			if err != nil {
				_, _ = conn.WriteTo(tftpError(0, "invalid request"), remote)
				continue
			}
			operation := "read"
			if opcode == 2 {
				operation = "write"
			}
			sink(protocol.NewEvent("tftp.request", src, dst, map[string]any{"operation": operation, "filename": filename, "mode": mode}, "file-transfer", "recon"))
			if opcode == 1 {
				override := configString(target.Config, "content", "")
				var content []byte
				if override != "" {
					content = []byte(override)
				} else {
					cleanName := strings.ToLower(strings.TrimPrefix(filename, "/"))
					switch cleanName {
					case "startup-config", "config.cfg", "boot.cfg", "router.cfg":
						seed := personaSeedFromConfig(fmt.Sprintf("tftp|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
						host := personaHostnameFromPool(seed, "tftp-host", []string{"rtr", "sw", "fw"})
						content = buildTFTPConfigContent(seed, host, now)
					default:
						_, _ = conn.WriteTo(tftpError(1, "File not found"), remote)
						continue
					}
				}
				sent := sendTFTPBlock(conn, remote, content, 1)
				if sent == tftpBlockSize {
					s.mu.Lock()
					s.pruneExpiredLocked(now)
					if s.rrqs == nil {
						s.rrqs = make(map[string]*tftpReadTransfer)
					}
					if len(s.rrqs) >= tftpMaxRRQState {
						for k := range s.rrqs {
							delete(s.rrqs, k)
							break
						}
					}
					s.rrqs[peerKey] = &tftpReadTransfer{
						content:   content,
						nextBlock: 2,
						expiresAt: now.Add(tftpTransferTTL),
					}
					s.mu.Unlock()
				}
			} else {
				cleanBase := sanitizeSpoolFilename(filename)
				remotePath := "/" + cleanBase
				handler := currentUploadHandler()
				spool := newUploadSpool("sample", "tftp", "wrq", remotePath, cleanBase, maxInMemoryUploadBytes, MaxSpoolFileBytes, handler != nil)
				s.mu.Lock()
				s.pruneExpiredLocked(now)
				if s.wrqs == nil {
					s.wrqs = make(map[string]*tftpWriteTransfer)
				}
				if old, ok := s.wrqs[peerKey]; ok && old.spool != nil {
					old.spool.Cleanup()
					delete(s.wrqs, peerKey)
				}
				if len(s.wrqs) >= tftpMaxWRQState {
					for k, old := range s.wrqs {
						if old.spool != nil {
							old.spool.Cleanup()
						}
						delete(s.wrqs, k)
						break
					}
				}
				s.wrqs[peerKey] = &tftpWriteTransfer{
					filename:  cleanBase,
					spool:     spool,
					lastBlock: 0,
					expiresAt: now.Add(tftpTransferTTL),
				}
				s.mu.Unlock()
				_, _ = conn.WriteTo([]byte{0, 4, 0, 0}, remote)
			}
		case 3: // DATA
			if len(packet) < 4 {
				continue
			}
			block := binary.BigEndian.Uint16(packet[2:4])
			data := packet[4:]
			sink(protocol.NewEvent("tftp.data", src, dst, map[string]any{"block": block, "size": len(data)}, "file-transfer", "write"))
			ack := []byte{0, 4, packet[2], packet[3]}
			_, _ = conn.WriteTo(ack, remote)

			var completed *tftpWriteTransfer
			s.mu.Lock()
			if wrq, ok := s.wrqs[peerKey]; ok {
				wrq.expiresAt = now.Add(tftpTransferTTL)
				if block == wrq.lastBlock+1 {
					if wrq.spool != nil && len(data) > 0 {
						_, _ = wrq.spool.Write(data)
					}
					wrq.lastBlock = block
					if len(data) < tftpBlockSize {
						completed = wrq
						delete(s.wrqs, peerKey)
					}
				}
			}
			s.mu.Unlock()

			if completed != nil && completed.spool != nil {
				remotePath := "/" + completed.filename
				upPayload := buildUploadForensicsPayload(
					"tftp", "wrq", remotePath, completed.filename,
					completed.spool.PreviewBytes(), int(completed.spool.TotalSeen()), completed.spool.Truncated(),
				)
				ev := protocol.NewEvent("tftp.upload", src, dst, upPayload, "file-transfer", "upload")
				sink(ev)
				if handler := currentUploadHandler(); handler != nil {
					stream := completed.spool.Finalize(remotePath, ev.EventID)
					dispatchUploadStream(handler, stream)
				} else {
					completed.spool.Cleanup()
				}
			}
		case 4: // ACK
			if len(packet) < 4 {
				continue
			}
			ackBlock := binary.BigEndian.Uint16(packet[2:4])
			var content []byte
			var next uint16
			s.mu.Lock()
			s.pruneExpiredLocked(now)
			if rrq, ok := s.rrqs[peerKey]; ok && ackBlock == rrq.nextBlock-1 {
				content = rrq.content
				next = rrq.nextBlock
				rrq.nextBlock++
				rrq.expiresAt = now.Add(tftpTransferTTL)
				if int(next-1)*tftpBlockSize > len(content) {
					delete(s.rrqs, peerKey)
					content = nil
				}
			}
			s.mu.Unlock()
			if content != nil {
				sent := sendTFTPBlock(conn, remote, content, next)
				if sent < tftpBlockSize {
					s.mu.Lock()
					delete(s.rrqs, peerKey)
					s.mu.Unlock()
				}
			}
		}
	}
}

func parseTFTPRequest(payload []byte) (string, string, error) {
	filenameEnd := strings.IndexByte(string(payload), 0)
	if filenameEnd <= 0 {
		return "", "", errors.New("TFTP filename is missing")
	}
	rest := payload[filenameEnd+1:]
	modeEnd := strings.IndexByte(string(rest), 0)
	if modeEnd <= 0 {
		return "", "", errors.New("TFTP mode is missing")
	}
	mode := strings.ToLower(string(rest[:modeEnd]))
	if mode != "octet" && mode != "netascii" {
		return "", "", errors.New("unsupported TFTP mode")
	}
	return string(payload[:filenameEnd]), mode, nil
}

func tftpError(code uint16, message string) []byte {
	response := []byte{0, 5, byte(code >> 8), byte(code)}
	response = append(response, message...)
	return append(response, 0)
}
