package pots

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type RedisService struct {
	listener  net.Listener
	once      sync.Once
	sandbox   *EphemeralSandbox
	seed      string
	runID     string
	cmdCount  int
	clientSeq atomic.Uint64
}

func redisCommandCountForVersion(version string) int {
	v := strings.TrimSpace(version)
	switch {
	case strings.HasPrefix(v, "7.4"):
		return 268
	case strings.HasPrefix(v, "7.2"):
		return 256
	case strings.HasPrefix(v, "7.0"):
		return 242
	case strings.HasPrefix(v, "6.2"):
		return 222
	case strings.HasPrefix(v, "6.0"):
		return 207
	default:
		return 222
	}
}

func (s *RedisService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	stateful := true
	if raw, ok := target.Config["stateful_sandbox"].(bool); ok {
		stateful = raw
	}
	if stateful {
		s.sandbox = NewEphemeralSandbox(SandboxOptions{
			BaselineConfig: map[string]string{
				"dir":         "/var/lib/redis",
				"dbfilename":  "dump.rdb",
				"bind":        "0.0.0.0",
				"port":        strconv.Itoa(target.Port),
				"requirepass": "",
				"appendonly":  "no",
				"save":        "3600 1 300 100 60 10000",
				"maxmemory":   "0",
			},
		})
	}
	version := sanitizeHeaderOrSubject(configString(target.Config, "redis_version", ""), "6.2.14")
	osInfo := sanitizeHeaderOrSubject(configString(target.Config, "os", ""), "Linux 5.15.0 x86_64")
	s.seed = personaSeedFromConfig(fmt.Sprintf("redis|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.runID = personaSeedHex(s.seed, "redis-run-id", 20)
	s.cmdCount = redisCommandCountForVersion(version)
	s.clientSeq.Store(10 + personaSeedUint64(s.seed, "redis-client-seq")%480)
	go acceptLoop(ctx, listener, func(conn net.Conn) {
		s.handle(conn, sinkForConn(conn, sink), version, osInfo)
	})
	return nil
}

func (s *RedisService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *RedisService) handle(conn net.Conn, sink Sink, version, osInfo string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	reader := bufio.NewReader(io.LimitReader(conn, 1<<20))
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	selectedDB := 0
	clientName := ""
	clientID := s.clientSeq.Add(1)
	if clientID == 0 {
		clientID = 1
	}
	runID := s.runID
	if runID == "" {
		runID = personaSeedHex("redis", "redis-run-id", 20)
	}
	cmdCount := s.cmdCount
	if cmdCount < 200 {
		cmdCount = redisCommandCountForVersion(version)
	}

	dbScope := func() string {
		if selectedDB == 0 {
			return src.IP
		}
		return src.IP + "#db" + strconv.Itoa(selectedDB)
	}

	for {
		args, err := readRESP(reader)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		command := strings.ToUpper(args[0])
		cmdPayload := map[string]any{"command": command, "args": args[1:], "db": selectedDB}
		if len(args) > 1 && command != "AUTH" {
			attachArtifacts(cmdPayload, "redis", args[1:]...)
		}
		sink(protocol.NewEvent("redis.command", src, dst, cmdPayload, "session"))

		switch command {
		case "PING":
			if len(args) > 1 {
				_, _ = writeRESPBulk(conn, args[1])
			} else {
				_, _ = io.WriteString(conn, "+PONG\r\n")
			}

		case "ECHO":
			if len(args) != 2 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'echo' command\r\n")
				continue
			}
			_, _ = writeRESPBulk(conn, args[1])

		case "AUTH":
			password := ""
			username := "default"
			if len(args) > 1 {
				password = args[1]
				if len(args) >= 3 {
					username = args[1]
					password = args[2]
				}
				credPayload := map[string]any{"username": username, "password": password}
				attachAuthAttempt(credPayload, "redis", "password", username, password, nil)
				sink(protocol.NewEvent("redis.credential", src, dst, credPayload, "credential"))
			}
			sleepJitterRange(15*time.Millisecond, 50*time.Millisecond)
			if isObviousHoneypotProbeCredential(username, password) {
				_, _ = io.WriteString(conn, "-WRONGPASS invalid username-password pair or user is disabled.\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "+OK\r\n")

		case "HELLO":
			proto := "2"
			if len(args) >= 2 {
				proto = args[1]
			}
			if proto != "2" {
				_, _ = io.WriteString(conn, "-NOPROTO sorry, this protocol version is not supported.\r\n")
				continue
			}
			items := []string{
				"server", "redis",
				"version", version,
				"proto", "2",
				"id", strconv.FormatUint(clientID, 10),
				"mode", "standalone",
				"role", "master",
			}
			_, _ = writeRESPArray(conn, items)

		case "SELECT":
			if len(args) != 2 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'select' command\r\n")
				continue
			}
			idx, convErr := strconv.Atoi(args[1])
			if convErr != nil || idx < 0 || idx > 15 {
				_, _ = io.WriteString(conn, "-ERR DB index is out of range\r\n")
				continue
			}
			selectedDB = idx
			_, _ = io.WriteString(conn, "+OK\r\n")

		case "INFO":
			uptimeSec := personaUptimeSeconds(s.seed, "redis-uptime", time.Now())
			usedMem := 948224 + int(personaSeedUint64(s.seed, "redis-mem")%8000000)
			keys := 0
			if s.sandbox != nil {
				keys = s.sandbox.DBSize(dbScope())
			}
			value := fmt.Sprintf(
				"# Server\r\nredis_version:%s\r\nos:%s\r\narch_bits:64\r\nrun_id:%s\r\ntcp_port:%d\r\nuptime_in_seconds:%d\r\nuptime_in_days:%d\r\n# Clients\r\nconnected_clients:%d\r\n# Memory\r\nused_memory:%d\r\nused_memory_human:%.2fM\r\nmaxmemory:0\r\nmaxmemory_policy:noeviction\r\n# Persistence\r\nloading:0\r\nrdb_bgsave_in_progress:0\r\naof_enabled:0\r\n# Stats\r\ntotal_connections_received:%d\r\ntotal_commands_processed:%d\r\n# Replication\r\nrole:master\r\nconnected_slaves:0\r\n# CPU\r\nused_cpu_sys:%.2f\r\nused_cpu_user:%.2f\r\n# Keyspace\r\n",
				version, osInfo, runID, dst.Port, uptimeSec, uptimeSec/86400, 1+(int(clientID)%3),
				usedMem, float64(usedMem)/(1024*1024), clientID+12, clientID*9+42,
				float64(uptimeSec)/900.0, float64(uptimeSec)/1400.0,
			)
			if keys > 0 {
				value += fmt.Sprintf("db%d:keys=%d,expires=0,avg_ttl=0\r\n", selectedDB, keys)
			}
			_, _ = writeRESPBulk(conn, value)

		case "SET":
			if len(args) < 3 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'set' command\r\n")
				continue
			}
			if s.sandbox == nil {
				_, _ = io.WriteString(conn, "+OK\r\n")
				continue
			}
			ttl, nx, xx, parseErr := parseRedisSetOptions(args[3:])
			if parseErr != nil {
				_, _ = fmt.Fprintf(conn, "-ERR %s\r\n", parseErr.Error())
				continue
			}
			scope := dbScope()
			_, exists := s.sandbox.Get(scope, args[1])
			if (nx && exists) || (xx && !exists) {
				_, _ = io.WriteString(conn, "$-1\r\n")
				continue
			}
			s.sandbox.Set(scope, args[1], args[2], ttl)
			_, _ = io.WriteString(conn, "+OK\r\n")

		case "GET":
			if len(args) != 2 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'get' command\r\n")
				continue
			}
			if s.sandbox == nil {
				_, _ = io.WriteString(conn, "$-1\r\n")
				continue
			}
			val, ok := s.sandbox.Get(dbScope(), args[1])
			if !ok {
				_, _ = io.WriteString(conn, "$-1\r\n")
				continue
			}
			_, _ = writeRESPBulk(conn, val)

		case "MSET":
			if len(args) < 3 || (len(args)-1)%2 != 0 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'mset' command\r\n")
				continue
			}
			if s.sandbox != nil {
				scope := dbScope()
				for i := 1; i+1 < len(args); i += 2 {
					s.sandbox.Set(scope, args[i], args[i+1], 0)
				}
			}
			_, _ = io.WriteString(conn, "+OK\r\n")

		case "MGET":
			if len(args) < 2 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'mget' command\r\n")
				continue
			}
			scope := dbScope()
			_, _ = fmt.Fprintf(conn, "*%d\r\n", len(args)-1)
			for _, key := range args[1:] {
				if s.sandbox == nil {
					_, _ = io.WriteString(conn, "$-1\r\n")
					continue
				}
				if val, ok := s.sandbox.Get(scope, key); ok {
					_, _ = writeRESPBulk(conn, val)
				} else {
					_, _ = io.WriteString(conn, "$-1\r\n")
				}
			}

		case "DEL":
			if len(args) < 2 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'del' command\r\n")
				continue
			}
			if s.sandbox == nil {
				_, _ = io.WriteString(conn, ":0\r\n")
				continue
			}
			removed := s.sandbox.Del(dbScope(), args[1:]...)
			_, _ = fmt.Fprintf(conn, ":%d\r\n", removed)

		case "EXISTS":
			if len(args) < 2 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'exists' command\r\n")
				continue
			}
			if s.sandbox == nil {
				_, _ = io.WriteString(conn, ":0\r\n")
				continue
			}
			count := s.sandbox.Exists(dbScope(), args[1:]...)
			_, _ = fmt.Fprintf(conn, ":%d\r\n", count)

		case "INCR":
			if len(args) != 2 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'incr' command\r\n")
				continue
			}
			if s.sandbox == nil {
				_, _ = io.WriteString(conn, ":1\r\n")
				continue
			}
			next, incrErr := s.sandbox.Incr(dbScope(), args[1])
			if incrErr != nil {
				_, _ = fmt.Fprintf(conn, "-%s\r\n", incrErr.Error())
				continue
			}
			_, _ = fmt.Fprintf(conn, ":%d\r\n", next)

		case "EXPIRE":
			if len(args) != 3 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'expire' command\r\n")
				continue
			}
			secs, convErr := strconv.ParseInt(args[2], 10, 64)
			if convErr != nil {
				_, _ = io.WriteString(conn, "-ERR value is not an integer or out of range\r\n")
				continue
			}
			if s.sandbox != nil && s.sandbox.Expire(dbScope(), args[1], time.Duration(secs)*time.Second) {
				_, _ = io.WriteString(conn, ":1\r\n")
			} else {
				_, _ = io.WriteString(conn, ":0\r\n")
			}

		case "TTL":
			if len(args) != 2 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'ttl' command\r\n")
				continue
			}
			if s.sandbox == nil {
				_, _ = io.WriteString(conn, ":-2\r\n")
				continue
			}
			_, _ = fmt.Fprintf(conn, ":%d\r\n", s.sandbox.TTL(dbScope(), args[1]))

		case "HSET":
			if len(args) < 4 || (len(args)-2)%2 != 0 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'hset' command\r\n")
				continue
			}
			added := 0
			if s.sandbox != nil {
				added = s.sandbox.HSet(dbScope(), args[1], args[2:]...)
			}
			_, _ = fmt.Fprintf(conn, ":%d\r\n", added)

		case "HGET":
			if len(args) != 3 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'hget' command\r\n")
				continue
			}
			if s.sandbox == nil {
				_, _ = io.WriteString(conn, "$-1\r\n")
				continue
			}
			if val, ok := s.sandbox.HGet(dbScope(), args[1], args[2]); ok {
				_, _ = writeRESPBulk(conn, val)
			} else {
				_, _ = io.WriteString(conn, "$-1\r\n")
			}

		case "HGETALL":
			if len(args) != 2 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'hgetall' command\r\n")
				continue
			}
			var items []string
			if s.sandbox != nil {
				items = s.sandbox.HGetAll(dbScope(), args[1])
			}
			_, _ = writeRESPArray(conn, items)

		case "LPUSH":
			if len(args) < 3 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'lpush' command\r\n")
				continue
			}
			n := 0
			if s.sandbox != nil {
				n = s.sandbox.LPush(dbScope(), args[1], args[2:]...)
			}
			_, _ = fmt.Fprintf(conn, ":%d\r\n", n)

		case "RPUSH":
			if len(args) < 3 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'rpush' command\r\n")
				continue
			}
			n := 0
			if s.sandbox != nil {
				n = s.sandbox.RPush(dbScope(), args[1], args[2:]...)
			}
			_, _ = fmt.Fprintf(conn, ":%d\r\n", n)

		case "LRANGE":
			if len(args) != 4 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'lrange' command\r\n")
				continue
			}
			start, err1 := strconv.Atoi(args[2])
			stop, err2 := strconv.Atoi(args[3])
			if err1 != nil || err2 != nil {
				_, _ = io.WriteString(conn, "-ERR value is not an integer or out of range\r\n")
				continue
			}
			var items []string
			if s.sandbox != nil {
				items = s.sandbox.LRange(dbScope(), args[1], start, stop)
			}
			_, _ = writeRESPArray(conn, items)

		case "KEYS":
			pattern := "*"
			if len(args) >= 2 {
				pattern = args[1]
			}
			var keys []string
			if s.sandbox != nil {
				keys = s.sandbox.Keys(dbScope(), pattern)
			}
			_, _ = writeRESPArray(conn, keys)

		case "DBSIZE":
			count := 0
			if s.sandbox != nil {
				count = s.sandbox.DBSize(dbScope())
			}
			_, _ = fmt.Fprintf(conn, ":%d\r\n", count)

		case "FLUSHDB", "FLUSHALL":
			if s.sandbox != nil {
				s.sandbox.Flush(dbScope())
			}
			_, _ = io.WriteString(conn, "+OK\r\n")

		case "CONFIG":
			if len(args) < 2 {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'config' command\r\n")
				continue
			}
			sub := strings.ToUpper(args[1])
			switch sub {
			case "GET":
				pattern := "*"
				if len(args) >= 3 {
					pattern = args[2]
				}
				var pairs []string
				if s.sandbox != nil {
					pairs = s.sandbox.ConfigGet(src.IP, pattern)
				}
				_, _ = writeRESPArray(conn, pairs)
			case "SET":
				if len(args) < 4 {
					_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'config|set' command\r\n")
					continue
				}
				if s.sandbox != nil {
					s.sandbox.ConfigSet(src.IP, args[2], args[3])
				}
				_, _ = io.WriteString(conn, "+OK\r\n")
			default:
				_, _ = fmt.Fprintf(conn, "-ERR unknown subcommand '%s'. Try CONFIG HELP.\r\n", strings.ToLower(args[1]))
			}

		case "SAVE":
			_, _ = io.WriteString(conn, "+OK\r\n")

		case "BGSAVE":
			_, _ = io.WriteString(conn, "+Background saving started\r\n")

		case "SLAVEOF", "REPLICAOF":
			if len(args) == 3 && !strings.EqualFold(args[1], "NO") {
				repPayload := map[string]any{"command": command, "master_host": args[1], "master_port": args[2]}
				attachArtifacts(repPayload, "redis", "tcp://"+args[1]+":"+args[2])
				sink(protocol.NewEvent("redis.replication", src, dst, repPayload, "exploit", "session"))
			}
			_, _ = io.WriteString(conn, "+OK\r\n")

		case "CLIENT":
			if len(args) >= 2 {
				switch strings.ToUpper(args[1]) {
				case "SETNAME":
					if len(args) >= 3 {
						clientName = args[2]
					}
					_, _ = io.WriteString(conn, "+OK\r\n")
				case "GETNAME":
					if clientName == "" {
						_, _ = io.WriteString(conn, "$-1\r\n")
					} else {
						_, _ = writeRESPBulk(conn, clientName)
					}
				case "ID":
					_, _ = fmt.Fprintf(conn, ":%d\r\n", clientID)
				case "LIST":
					info := fmt.Sprintf("id=%d addr=%s:%d name=%s db=%d cmd=client\n", clientID, src.IP, src.Port, clientName, selectedDB)
					_, _ = writeRESPBulk(conn, info)
				default:
					_, _ = fmt.Fprintf(conn, "-ERR unknown subcommand '%s'. Try CLIENT HELP.\r\n", strings.ToLower(args[1]))
				}
			} else {
				_, _ = io.WriteString(conn, "-ERR wrong number of arguments for 'client' command\r\n")
			}

		case "COMMAND":
			if len(args) >= 2 && strings.EqualFold(args[1], "COUNT") {
				_, _ = fmt.Fprintf(conn, ":%d\r\n", cmdCount)
			} else {
				cmds := []string{"ping", "echo", "auth", "hello", "select", "info", "get", "set", "mget", "mset", "del", "exists", "incr", "expire", "ttl", "hget", "hset", "hgetall", "lpush", "rpush", "lrange", "keys", "dbsize", "flushdb", "flushall", "config", "save", "bgsave", "client", "command", "quit"}
				_, _ = fmt.Fprintf(conn, "*%d\r\n", len(cmds))
				for _, name := range cmds {
					_, _ = fmt.Fprintf(conn, "*6\r\n$%d\r\n%s\r\n:-1\r\n*0\r\n:0\r\n:0\r\n:0\r\n", len(name), name)
				}
			}

		case "QUIT":
			_, _ = io.WriteString(conn, "+OK\r\n")
			return

		default:
			_, _ = fmt.Fprintf(conn, "-ERR unknown command '%s', with args beginning with: \r\n", args[0])
		}
	}
}

func parseRedisSetOptions(opts []string) (ttl time.Duration, nx, xx bool, err error) {
	for i := 0; i < len(opts); i++ {
		switch strings.ToUpper(opts[i]) {
		case "EX":
			if i+1 >= len(opts) {
				return 0, false, false, fmt.Errorf("syntax error")
			}
			i++
			secs, convErr := strconv.ParseInt(opts[i], 10, 64)
			if convErr != nil || secs <= 0 {
				return 0, false, false, fmt.Errorf("invalid expire time in 'set' command")
			}
			ttl = time.Duration(secs) * time.Second
		case "PX":
			if i+1 >= len(opts) {
				return 0, false, false, fmt.Errorf("syntax error")
			}
			i++
			ms, convErr := strconv.ParseInt(opts[i], 10, 64)
			if convErr != nil || ms <= 0 {
				return 0, false, false, fmt.Errorf("invalid expire time in 'set' command")
			}
			ttl = time.Duration(ms) * time.Millisecond
		case "NX":
			nx = true
		case "XX":
			xx = true
		}
	}
	return ttl, nx, xx, nil
}

func writeRESPBulk(w io.Writer, value string) (int, error) {
	return fmt.Fprintf(w, "$%d\r\n%s\r\n", len(value), value)
}

func writeRESPArray(w io.Writer, items []string) (int, error) {
	total := 0
	n, err := fmt.Fprintf(w, "*%d\r\n", len(items))
	total += n
	if err != nil {
		return total, err
	}
	for _, item := range items {
		n, err = writeRESPBulk(w, item)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func readRESP(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, nil
	}
	if !strings.HasPrefix(line, "*") {
		return parseInlineRedisArgs(line), nil
	}
	count, err := strconv.Atoi(strings.TrimPrefix(line, "*"))
	if err != nil || count < 0 || count > 128 {
		return nil, fmt.Errorf("invalid RESP array")
	}
	args := make([]string, 0, count)
	for i := 0; i < count; i++ {
		lengthLine, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		lengthLine = strings.TrimRight(lengthLine, "\r\n")
		if !strings.HasPrefix(lengthLine, "$") {
			return nil, fmt.Errorf("invalid RESP bulk string header")
		}
		length, err := strconv.Atoi(strings.TrimPrefix(lengthLine, "$"))
		if err != nil || length < 0 || length > 64<<10 {
			return nil, fmt.Errorf("invalid RESP bulk string")
		}
		data := make([]byte, length+2)
		if _, err = io.ReadFull(r, data); err != nil {
			return nil, err
		}
		args = append(args, string(data[:length]))
	}
	return args, nil
}

// parseInlineRedisArgs splits an inline Redis command line respecting single
// and double quoted arguments (with \n, \r, \t, \\, \" escapes inside double quotes).
func parseInlineRedisArgs(line string) []string {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	hasToken := false

	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case inDouble:
			if ch == '\\' && i+1 < len(line) {
				i++
				switch line[i] {
				case 'n':
					cur.WriteByte('\n')
				case 'r':
					cur.WriteByte('\r')
				case 't':
					cur.WriteByte('\t')
				case '"', '\\':
					cur.WriteByte(line[i])
				default:
					cur.WriteByte('\\')
					cur.WriteByte(line[i])
				}
			} else if ch == '"' {
				inDouble = false
			} else {
				cur.WriteByte(ch)
			}
		case inSingle:
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
		default:
			if ch == ' ' || ch == '\t' {
				if hasToken {
					args = append(args, cur.String())
					cur.Reset()
					hasToken = false
				}
			} else if ch == '"' {
				inDouble = true
				hasToken = true
			} else if ch == '\'' {
				inSingle = true
				hasToken = true
			} else {
				cur.WriteByte(ch)
				hasToken = true
			}
		}
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args
}
