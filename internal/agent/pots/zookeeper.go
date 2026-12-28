package pots

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const maxZooKeeperPacket = 1 << 20

type zkProfile struct {
	version    string
	builtOn    string
	javaVer    string
	hostname   string
	mode       string
	clientPort int
	nodeCount  int
	aliveConns int
	latencyAvg int
	latencyMax int
}

var zkVersionPool = []struct {
	version string
	javaVer string
}{
	{"3.8.4", "17.0.10"},
	{"3.8.3", "17.0.9"},
	{"3.9.2", "17.0.11"},
	{"3.9.3", "21.0.5"},
}

func resolveZKProfile(seed string, cfg map[string]any, port int) zkProfile {
	return resolveZKProfileAt(seed, cfg, port, time.Now().UTC())
}

func resolveZKProfileAt(seed string, cfg map[string]any, port int, now time.Time) zkProfile {
	v := zkVersionPool[int(personaSeedUint64(seed, "zk-ver")%uint64(len(zkVersionPool)))]
	mode := "follower"
	if personaSeedUint64(seed, "zk-mode")%3 == 0 {
		mode = "leader"
	}
	if port <= 0 {
		port = 2181
	}
	daysBack := 45 + int(personaSeedUint64(seed, "zk-build-days")%220)
	builtOn := now.UTC().AddDate(0, 0, -daysBack).Format("2006-01-02")
	avg := 1 + int(personaSeedUint64(seed, "zk-lat")%6)
	return zkProfile{
		version:    v.version,
		builtOn:    builtOn,
		javaVer:    v.javaVer,
		hostname:   sanitizeShellToken(configString(cfg, "hostname", ""), personaHostnameFromPool(seed, "zk-host", []string{"zk", "coord", "zk-node"})),
		mode:       mode,
		clientPort: port,
		nodeCount:  80 + int(personaSeedUint64(seed, "zk-nodes")%2400),
		aliveConns: 3 + int(personaSeedUint64(seed, "zk-conns")%24),
		latencyAvg: avg,
		latencyMax: avg + 8 + int(personaSeedUint64(seed, "zk-max")%35),
	}
}

type ZooKeeperService struct {
	listener      net.Listener
	once          sync.Once
	profile       zkProfile
	nextSessionID atomic.Uint64
}

func (s *ZooKeeperService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	seed := personaSeedFromConfig(fmt.Sprintf("zk|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.profile = resolveZKProfile(seed, target.Config, target.Port)
	s.nextSessionID.Store(0x018e000000000000 | (personaSeedUint64(seed, "zk-sid") & 0x0000ffffffffffff))
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}

func (s *ZooKeeperService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *ZooKeeperService) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	first := make([]byte, 4)
	if _, err := io.ReadFull(conn, first); err != nil {
		return
	}
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	command := string(first)
	prof := s.profile
	if prof.hostname == "" {
		prof = resolveZKProfile("default-zk", nil, dst.Port)
	}
	if prof.clientPort <= 0 && dst.Port > 0 {
		prof.clientPort = dst.Port
	}
	if response, ok := zooKeeperCommandResponseFor(command, prof); ok {
		sink(protocol.NewEvent("zookeeper.command", src, dst, map[string]any{"command": command}, "coordination", "recon"))
		_, _ = io.WriteString(conn, response)
		return
	}
	if isPrintableFourLetterCmd(first) {
		sink(protocol.NewEvent("zookeeper.command", src, dst, map[string]any{"command": command}, "coordination", "recon"))
		_, _ = io.WriteString(conn, command+" is not executed because it is not in the whitelist.\n")
		return
	}
	length := int(binary.BigEndian.Uint32(first))
	if length < 8 || length > maxZooKeeperPacket {
		return
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return
	}
	request := map[string]any{"bytes": length}
	if len(payload) >= 24 {
		request["protocol_version"] = int32(binary.BigEndian.Uint32(payload[:4]))
		request["last_zxid_seen"] = int64(binary.BigEndian.Uint64(payload[4:12]))
		request["timeout_ms"] = int32(binary.BigEndian.Uint32(payload[12:16]))
		request["session_id"] = int64(binary.BigEndian.Uint64(payload[16:24]))
	}
	sink(protocol.NewEvent("zookeeper.connect", src, dst, request, "coordination", "session"))
	sid := s.nextSessionID.Add(1)
	if sid == 0 {
		sid = 0x018e000000010001
	}
	responsePayload := make([]byte, 36)
	binary.BigEndian.PutUint32(responsePayload[:4], 0)
	binary.BigEndian.PutUint32(responsePayload[4:8], 30000)
	binary.BigEndian.PutUint64(responsePayload[8:16], sid)
	binary.BigEndian.PutUint32(responsePayload[16:20], 16)
	response := make([]byte, 4+len(responsePayload))
	binary.BigEndian.PutUint32(response[:4], uint32(len(responsePayload)))
	copy(response[4:], responsePayload)
	if _, err := conn.Write(response); err != nil {
		return
	}

	// Handle bounded post-connect session frames (PING / CLOSE_SESSION / probes)
	// so real ZooKeeper clients receive session replies instead of immediate EOF.
	var zxid uint64 = 0x100000001
	for range 64 {
		var lenBuf [4]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		frameLen := int(binary.BigEndian.Uint32(lenBuf[:]))
		if frameLen < 8 || frameLen > maxZooKeeperPacket {
			return
		}
		frame := make([]byte, frameLen)
		if _, err := io.ReadFull(conn, frame); err != nil {
			return
		}
		xid := int32(binary.BigEndian.Uint32(frame[0:4]))
		opcode := int32(binary.BigEndian.Uint32(frame[4:8]))
		zxid++
		switch opcode {
		case 11: // OpCode.ping
			if err := writeZKReplyHeader(conn, xid, int64(zxid), 0); err != nil {
				return
			}
		case -11: // OpCode.closeSession
			_ = writeZKReplyHeader(conn, xid, int64(zxid), 0)
			return
		default:
			sink(protocol.NewEvent("zookeeper.request", src, dst, map[string]any{
				"xid": xid, "opcode": opcode, "bytes": frameLen,
			}, "coordination", "session"))
			// -101 = ZNONODE
			if err := writeZKReplyHeader(conn, xid, int64(zxid), -101); err != nil {
				return
			}
		}
	}
}

func writeZKReplyHeader(w io.Writer, xid int32, zxid int64, errCode int32) error {
	var pkt [20]byte
	binary.BigEndian.PutUint32(pkt[0:4], 16)
	binary.BigEndian.PutUint32(pkt[4:8], uint32(xid))
	binary.BigEndian.PutUint64(pkt[8:16], uint64(zxid))
	binary.BigEndian.PutUint32(pkt[16:20], uint32(errCode))
	_, err := w.Write(pkt[:])
	return err
}

func isPrintableFourLetterCmd(raw []byte) bool {
	if len(raw) != 4 {
		return false
	}
	for _, b := range raw {
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) {
			return false
		}
	}
	return true
}

func zooKeeperCommandResponse(command string) (string, bool) {
	return zooKeeperCommandResponseFor(command, resolveZKProfile("default-zk", nil, 2181))
}

func zooKeeperCommandResponseFor(command string, prof zkProfile) (string, bool) {
	switch command {
	case "ruok":
		return "imok", true
	case "stat", "srvr":
		return fmt.Sprintf("Zookeeper version: %s, built on %s\nLatency min/avg/max: 0/%d/%d\nMode: %s\nNode count: %d\n", prof.version, prof.builtOn, prof.latencyAvg, prof.latencyMax, prof.mode, prof.nodeCount), true
	case "envi":
		return fmt.Sprintf("Environment:\nzookeeper.version=%s\nhost.name=%s\njava.version=%s\n", prof.version, prof.hostname, prof.javaVer), true
	case "conf":
		port := prof.clientPort
		if port <= 0 {
			port = 2181
		}
		return fmt.Sprintf("clientPort=%d\ndataDir=/var/lib/zookeeper\ntickTime=2000\n", port), true
	case "mntr":
		return fmt.Sprintf("zk_version\t%s\nzk_server_state\t%s\nzk_num_alive_connections\t%d\nzk_znode_count\t%d\n", prof.version, prof.mode, prof.aliveConns, prof.nodeCount), true
	default:
		return "", false
	}
}
