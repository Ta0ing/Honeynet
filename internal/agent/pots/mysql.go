package pots

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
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

const (
	// CLIENT_LONG_PASSWORD | CLIENT_CONNECT_WITH_DB | CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH
	mysqlCapabilities uint32 = 0x00088209
	mysqlServerVer           = "8.0.36-0ubuntu0.22.04.1"
	mysqlVerComment          = "(Ubuntu)"
	mysqlPluginNative        = "mysql_native_password"
	mysqlPluginCachingSHA2   = "caching_sha2_password"
)

var (
	mysqlHostPrefixes = []string{"db-core", "mysql-prod", "rds-app", "db-orders", "sql-node", "db-replica", "mysql-srv", "db-internal"}
	mysqlSchemas      = []struct {
		db     string
		tables []string
	}{
		{db: "orders_prod", tables: []string{"customers", "orders", "invoices", "payments", "shipments"}},
		{db: "billing_core", tables: []string{"accounts", "subscriptions", "ledger_entries", "payouts", "tax_rates"}},
		{db: "crm_internal", tables: []string{"contacts", "leads", "opportunities", "activities", "users"}},
		{db: "inventory_db", tables: []string{"warehouses", "sku_catalog", "stock_levels", "purchase_orders", "vendors"}},
		{db: "analytics_dw", tables: []string{"dim_tenants", "fact_events", "daily_rollups", "etl_jobs", "audit_events"}},
	}
)

type mysqlSessionMeta struct {
	seed       string
	hostname   string
	defaultDB  string
	tables     []string
	connID     uint32
	totalConns uint32
}

type MySQLService struct {
	listener   net.Listener
	once       sync.Once
	seed       string
	hostname   string
	defaultDB  string
	tables     []string
	authPlugin string
	jitter     bool
	jitterMin  time.Duration
	jitterMax  time.Duration
	jitterFn   func(min, max time.Duration)
	connSeq    atomic.Uint32
}

func (s *MySQLService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	s.seed = personaSeedFromConfig(fmt.Sprintf("mysql|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	s.hostname = sanitizeShellToken(configString(target.Config, "hostname", ""), personaHostnameFromPool(s.seed, "mysql-host", mysqlHostPrefixes))
	schema := mysqlSchemas[int(personaSeedUint64(s.seed, "mysql-schema")%uint64(len(mysqlSchemas)))]
	s.defaultDB = sanitizeShellToken(configString(target.Config, "database", ""), schema.db)
	s.tables = append([]string(nil), schema.tables...)

	plugin := strings.ToLower(strings.TrimSpace(configString(target.Config, "auth_plugin", "")))
	if plugin == mysqlPluginCachingSHA2 {
		s.authPlugin = mysqlPluginCachingSHA2
	} else {
		s.authPlugin = mysqlPluginNative
	}

	if maxMS := personaConfigInt(target.Config, "response_jitter_ms", 0); maxMS > 0 {
		s.jitter = true
		s.jitterMin = 5 * time.Millisecond
		s.jitterMax = capJitterDuration(maxMS)
		if s.jitterMin > s.jitterMax {
			s.jitterMin = s.jitterMax
		}
	} else if enabled, _ := target.Config["response_jitter"].(bool); enabled {
		s.jitter = true
		s.jitterMin = 5 * time.Millisecond
		s.jitterMax = 35 * time.Millisecond
	} else {
		// Default small auth/query jitter so instant 0ms responses do not fingerprint the pot.
		s.jitter = true
		s.jitterMin = 15 * time.Millisecond
		s.jitterMax = 35 * time.Millisecond
	}

	s.connSeq.Store(uint32(120 + personaSeedUint64(s.seed, "mysql-conn")%4600))
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}

func (s *MySQLService) applyJitter() {
	if !s.jitter {
		return
	}
	lo, hi := s.jitterMin, s.jitterMax
	if lo <= 0 {
		lo = 5 * time.Millisecond
	}
	if hi < lo {
		hi = lo
	}
	if hi > 35*time.Millisecond {
		hi = 35 * time.Millisecond
	}
	if s.jitterFn != nil {
		s.jitterFn(lo, hi)
		return
	}
	delay := lo
	if hi > lo {
		var b [1]byte
		_, _ = rand.Read(b[:])
		span := hi - lo + time.Millisecond
		delay = lo + time.Duration(int64(b[0]))%span
		if delay > hi {
			delay = hi
		}
	}
	time.Sleep(delay)
}

func (s *MySQLService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func generateMySQLSalt() []byte {
	salt := make([]byte, 20)
	_, _ = rand.Read(salt)
	for i := range salt {
		// HandshakeV10 scrambles are NUL-terminated on the wire; ensure all 20
		// bytes are non-zero printable/valid scramble bytes [0x01..0x7e].
		salt[i] = (salt[i] % 0x7e) + 1
	}
	return salt
}

func (s *MySQLService) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))

	serverPlugin := s.authPlugin
	if serverPlugin == "" {
		serverPlugin = mysqlPluginNative
	}
	connID := s.connSeq.Add(1)
	if connID == 0 {
		connID = 1
	}
	seed := s.seed
	host := s.hostname
	if host == "" {
		host = personaHostnameFromPool(seed, "mysql-host", mysqlHostPrefixes)
	}
	defaultDB := s.defaultDB
	tables := s.tables
	if defaultDB == "" || len(tables) == 0 {
		schema := mysqlSchemas[int(personaSeedUint64(seed, "mysql-schema")%uint64(len(mysqlSchemas)))]
		if defaultDB == "" {
			defaultDB = schema.db
		}
		if len(tables) == 0 {
			tables = schema.tables
		}
	}
	meta := mysqlSessionMeta{
		seed:       seed,
		hostname:   host,
		defaultDB:  defaultDB,
		tables:     tables,
		connID:     connID,
		totalConns: connID,
	}

	salt := generateMySQLSalt()
	if writeMySQLPacket(conn, 0, mysqlHandshake(salt, connID, serverPlugin)) != nil {
		return
	}
	response, seq, err := readMySQLPacket(conn)
	if err != nil {
		return
	}
	username, auth, database, clientPlugin := parseMySQLLogin(response)
	negotiatedPlugin := serverPlugin
	if clientPlugin == mysqlPluginCachingSHA2 || clientPlugin == mysqlPluginNative {
		negotiatedPlugin = clientPlugin
	}

	// If server advertised caching_sha2_password and client replied with a
	// different plugin name, negotiate via MySQL AuthSwitchRequest (0xfe).
	var respSeq byte = seq + 1
	if serverPlugin == mysqlPluginCachingSHA2 && clientPlugin != "" && clientPlugin != mysqlPluginCachingSHA2 {
		switchReq := make([]byte, 0, 1+len(mysqlPluginCachingSHA2)+1+len(salt)+1)
		switchReq = append(switchReq, 0xfe)
		switchReq = append(switchReq, mysqlPluginCachingSHA2...)
		switchReq = append(switchReq, 0x00)
		switchReq = append(switchReq, salt...)
		switchReq = append(switchReq, 0x00)
		if writeMySQLPacket(conn, seq+1, switchReq) != nil {
			return
		}
		switchedAuth, seq2, readErr := readMySQLPacket(conn)
		if readErr != nil {
			return
		}
		auth = switchedAuth
		respSeq = seq2 + 1
		negotiatedPlugin = mysqlPluginCachingSHA2
	}

	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	saltHex := hex.EncodeToString(salt)
	authHex := hex.EncodeToString(auth)
	credPayload := map[string]any{
		"username":      username,
		"salt":          saltHex,
		"auth_response": authHex,
		"database":      database,
		"auth_plugin":   negotiatedPlugin,
	}
	attachAuthAttempt(credPayload, "mysql", negotiatedPlugin, username, "", map[string]any{
		"salt":          saltHex,
		"auth_response": authHex,
		"database":      database,
		"auth_plugin":   negotiatedPlugin,
	})
	sink(protocol.NewEvent("mysql.credential", src, dst, credPayload, "credential"))
	s.applyJitter()

	if negotiatedPlugin == mysqlPluginCachingSHA2 {
		// AuthMoreData fast-auth success (0x01 0x03), followed by OK packet.
		if writeMySQLPacket(conn, respSeq, []byte{0x01, 0x03}) != nil {
			return
		}
		respSeq++
	}
	if writeMySQLPacket(conn, respSeq, mysqlOKPacket()) != nil {
		return
	}

	currentDB := database
	currentUser := username
	if currentUser == "" {
		currentUser = "root"
	}

	for {
		packet, sequence, err := readMySQLPacket(conn)
		if err != nil {
			return
		}
		if len(packet) == 0 {
			continue
		}
		switch packet[0] {
		case 0x01: // COM_QUIT
			return
		case 0x02: // COM_INIT_DB
			newDB := strings.TrimSpace(string(packet[1:]))
			if newDB != "" {
				currentDB = newDB
			}
			queryPayload := map[string]any{"query": "USE " + newDB, "database": currentDB}
			attachArtifacts(queryPayload, "mysql", newDB)
			sink(protocol.NewEvent("mysql.query", src, dst, queryPayload, "session"))
			s.applyJitter()
			if writeMySQLPacket(conn, sequence+1, mysqlOKPacket()) != nil {
				return
			}
		case 0x03: // COM_QUERY
			query := strings.TrimSpace(string(packet[1:]))
			queryPayload := map[string]any{"query": query, "database": currentDB}
			attachArtifacts(queryPayload, "mysql", query)
			sink(protocol.NewEvent("mysql.query", src, dst, queryPayload, "session"))
			s.applyJitter()
			if !handleMySQLQuery(conn, sequence+1, query, currentUser, &currentDB, src.IP, meta) {
				return
			}
		case 0x0e: // COM_PING
			s.applyJitter()
			if writeMySQLPacket(conn, sequence+1, mysqlOKPacket()) != nil {
				return
			}
		default:
			if writeMySQLPacket(conn, sequence+1, mysqlErrPacket(1047, "08S01", "Unknown command")) != nil {
				return
			}
		}
	}
}

func mysqlOKPacket() []byte {
	return []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}
}

func mysqlEOFPacket() []byte {
	return []byte{0xfe, 0x00, 0x00, 0x02, 0x00}
}

func mysqlErrPacket(code uint16, sqlState, msg string) []byte {
	if len(sqlState) != 5 {
		sqlState = "42000"
	}
	pkt := make([]byte, 0, 9+len(msg))
	pkt = append(pkt, 0xff, byte(code), byte(code>>8), '#')
	pkt = append(pkt, sqlState...)
	pkt = append(pkt, msg...)
	return pkt
}

func stripSQLCommentsAndSemicolon(q string) string {
	q = strings.TrimSpace(q)
	for strings.HasPrefix(q, "/*") {
		if end := strings.Index(q, "*/"); end >= 0 {
			q = strings.TrimSpace(q[end+2:])
		} else {
			break
		}
	}
	return strings.TrimSpace(strings.TrimRight(q, "; \t\r\n"))
}

func handleMySQLQuery(w io.Writer, seq byte, rawQuery, currentUser string, currentDB *string, clientIP string, meta mysqlSessionMeta) bool {
	cleaned := stripSQLCommentsAndSemicolon(rawQuery)
	if cleaned == "" {
		return writeMySQLPacket(w, seq, mysqlOKPacket()) == nil
	}
	lower := strings.ToLower(cleaned)
	fields := strings.Fields(lower)
	if len(fields) == 0 {
		return writeMySQLPacket(w, seq, mysqlOKPacket()) == nil
	}

	switch fields[0] {
	case "set":
		if len(fields) < 2 {
			return writeMySQLPacket(w, seq, mysqlErrPacket(1064, "42000", "You have an error in your SQL syntax")) == nil
		}
		return writeMySQLPacket(w, seq, mysqlOKPacket()) == nil
	case "begin", "start", "commit", "rollback", "do", "flush", "unlock", "lock":
		return writeMySQLPacket(w, seq, mysqlOKPacket()) == nil

	case "use":
		rest := strings.TrimSpace(cleaned[3:])
		rest = strings.Trim(rest, "`\"' ")
		if rest == "" {
			return writeMySQLPacket(w, seq, mysqlErrPacket(1064, "42000", "You have an error in your SQL syntax")) == nil
		}
		*currentDB = rest
		return writeMySQLPacket(w, seq, mysqlOKPacket()) == nil

	case "show":
		return handleMySQLShow(w, seq, cleaned, lower, currentUser, *currentDB, meta)

	case "describe", "desc", "explain":
		if len(fields) < 2 {
			return writeMySQLPacket(w, seq, mysqlErrPacket(1064, "42000", "You have an error in your SQL syntax")) == nil
		}
		tbl := strings.Trim(fields[len(fields)-1], "`\"';")
		dbName := *currentDB
		if dbName == "" {
			dbName = meta.defaultDB
		}
		found := false
		for _, t := range meta.tables {
			if strings.EqualFold(t, tbl) || strings.EqualFold(dbName+"."+t, tbl) {
				found = true
				break
			}
		}
		if !found {
			return writeMySQLPacket(w, seq, mysqlErrPacket(1146, "42S02", fmt.Sprintf("Table '%s.%s' doesn't exist", dbName, tbl))) == nil
		}
		cols := []string{"Field", "Type", "Null", "Key", "Default", "Extra"}
		rows := [][]string{
			{"id", "bigint unsigned", "NO", "PRI", "", "auto_increment"},
			{"name", "varchar(128)", "NO", "", "", ""},
			{"status", "varchar(32)", "NO", "MUL", "active", ""},
			{"created_at", "timestamp", "YES", "", "CURRENT_TIMESTAMP", ""},
		}
		return writeMySQLResultSet(w, seq, cols, rows) == nil

	case "select":
		return handleMySQLSelect(w, seq, cleaned, lower, currentUser, *currentDB, clientIP, meta)

	default:
		return writeMySQLPacket(w, seq, mysqlErrPacket(1064, "42000", "You have an error in your SQL syntax")) == nil
	}
}

func handleMySQLShow(w io.Writer, seq byte, cleaned, lower, currentUser, currentDB string, meta mysqlSessionMeta) bool {
	rest := strings.TrimSpace(lower[len("show"):])
	dbName := currentDB
	if dbName == "" {
		dbName = meta.defaultDB
	}
	switch {
	case strings.HasPrefix(rest, "databases") || strings.HasPrefix(rest, "schemas"):
		dbs := [][]string{
			{"information_schema"},
			{"mysql"},
			{"performance_schema"},
			{"sys"},
		}
		if dbName != "" && dbName != "information_schema" && dbName != "mysql" && dbName != "performance_schema" && dbName != "sys" {
			dbs = append(dbs, []string{dbName})
		}
		return writeMySQLResultSet(w, seq, []string{"Database"}, dbs) == nil

	case strings.HasPrefix(rest, "full tables"):
		cols := []string{"Tables_in_" + dbName, "Table_type"}
		rows := make([][]string, 0, len(meta.tables))
		for _, tname := range meta.tables {
			rows = append(rows, []string{tname, "BASE TABLE"})
		}
		return writeMySQLResultSet(w, seq, cols, rows) == nil

	case strings.HasPrefix(rest, "tables"):
		cols := []string{"Tables_in_" + dbName}
		rows := make([][]string, 0, len(meta.tables))
		for _, tname := range meta.tables {
			rows = append(rows, []string{tname})
		}
		return writeMySQLResultSet(w, seq, cols, rows) == nil

	case strings.Contains(rest, "variables"):
		allVars := [][2]string{
			{"auto_increment_increment", "1"},
			{"autocommit", "ON"},
			{"character_set_client", "utf8mb4"},
			{"character_set_connection", "utf8mb4"},
			{"character_set_database", "utf8mb4"},
			{"character_set_results", "utf8mb4"},
			{"character_set_server", "utf8mb4"},
			{"collation_connection", "utf8mb4_0900_ai_ci"},
			{"collation_server", "utf8mb4_0900_ai_ci"},
			{"datadir", "/var/lib/mysql/"},
			{"hostname", meta.hostname},
			{"init_connect", ""},
			{"interactive_timeout", "28800"},
			{"license", "GPL"},
			{"lower_case_table_names", "0"},
			{"max_allowed_packet", "67108864"},
			{"net_write_timeout", "60"},
			{"performance_schema", "ON"},
			{"port", "3306"},
			{"protocol_version", "10"},
			{"sql_mode", "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"},
			{"system_time_zone", "UTC"},
			{"time_zone", "SYSTEM"},
			{"transaction_isolation", "REPEATABLE-READ"},
			{"tx_isolation", "REPEATABLE-READ"},
			{"version", mysqlServerVer},
			{"version_comment", mysqlVerComment},
			{"version_compile_machine", "x86_64"},
			{"version_compile_os", "Linux"},
			{"wait_timeout", "28800"},
		}
		pattern := extractSQLLikePattern(cleaned)
		var rows [][]string
		for _, kv := range allVars {
			if pattern == "" || sqlLikeMatch(pattern, kv[0]) {
				rows = append(rows, []string{kv[0], kv[1]})
			}
		}
		return writeMySQLResultSet(w, seq, []string{"Variable_name", "Value"}, rows) == nil

	case strings.Contains(rest, "status"):
		uptime := personaUptimeSeconds(meta.seed, "mysql-uptime", time.Now())
		conns := int64(meta.totalConns) + uptime/3600
		queries := conns*14 + int64(personaSeedUint64(meta.seed, "mysql-q")%500)
		questions := queries - conns
		bytesRecv := queries * 142
		bytesSent := queries * 618
		aborted := 1 + (conns % 11)
		threadsConn := 1 + (conns % 6)
		rows := [][]string{
			{"Aborted_clients", strconv.FormatInt(aborted, 10)},
			{"Bytes_received", strconv.FormatInt(bytesRecv, 10)},
			{"Bytes_sent", strconv.FormatInt(bytesSent, 10)},
			{"Connections", strconv.FormatInt(conns, 10)},
			{"Queries", strconv.FormatInt(queries, 10)},
			{"Questions", strconv.FormatInt(questions, 10)},
			{"Threads_connected", strconv.FormatInt(threadsConn, 10)},
			{"Threads_running", "1"},
			{"Uptime", strconv.FormatInt(uptime, 10)},
		}
		return writeMySQLResultSet(w, seq, []string{"Variable_name", "Value"}, rows) == nil

	case strings.HasPrefix(rest, "warnings") || strings.HasPrefix(rest, "errors"):
		return writeMySQLResultSet(w, seq, []string{"Level", "Code", "Message"}, nil) == nil

	case strings.HasPrefix(rest, "columns") || strings.HasPrefix(rest, "fields"):
		cols := []string{"Field", "Type", "Null", "Key", "Default", "Extra"}
		rows := [][]string{
			{"id", "bigint unsigned", "NO", "PRI", "", "auto_increment"},
			{"username", "varchar(64)", "NO", "UNI", "", ""},
		}
		return writeMySQLResultSet(w, seq, cols, rows) == nil

	case strings.HasPrefix(rest, "grants"):
		u := currentUser
		if u == "" {
			u = "root"
		}
		userHost := fmt.Sprintf("'%s'@'%%'", u)
		return writeMySQLResultSet(w, seq, []string{"Grants for " + userHost}, [][]string{
			{"GRANT USAGE ON *.* TO " + userHost},
		}) == nil

	default:
		return writeMySQLResultSet(w, seq, []string{"Result"}, nil) == nil
	}
}

func handleMySQLSelect(w io.Writer, seq byte, cleaned, lower, currentUser, currentDB, clientIP string, meta mysqlSessionMeta) bool {
	body := strings.TrimSpace(cleaned[len("select"):])
	lowerBody := strings.ToLower(body)

	// Cut trailing LIMIT / WHERE for expression-only SELECTs (e.g. "SELECT @@version_comment LIMIT 1").
	fromIdx := indexSQLKeyword(lowerBody, "from")
	if fromIdx >= 0 {
		afterFrom := strings.TrimSpace(lowerBody[fromIdx+4:])
		if !strings.HasPrefix(afterFrom, "dual") {
			return handleMySQLTableSelect(w, seq, afterFrom, currentDB, meta)
		}
		body = strings.TrimSpace(body[:fromIdx])
	} else if limIdx := indexSQLKeyword(lowerBody, "limit"); limIdx >= 0 {
		body = strings.TrimSpace(body[:limIdx])
	}

	exprs := splitTopLevelCSV(body)
	if len(exprs) == 0 {
		return writeMySQLPacket(w, seq, mysqlErrPacket(1064, "42000", "You have an error in your SQL syntax")) == nil
	}
	cols := make([]string, 0, len(exprs))
	vals := make([]string, 0, len(exprs))
	for _, rawExpr := range exprs {
		expr, alias := splitSQLAlias(rawExpr)
		col, val, ok := evalMySQLScalarExpr(expr, currentUser, currentDB, clientIP, meta)
		if !ok {
			return writeMySQLPacket(w, seq, mysqlErrPacket(1064, "42000", "You have an error in your SQL syntax")) == nil
		}
		if alias != "" {
			col = alias
		}
		cols = append(cols, col)
		vals = append(vals, val)
	}
	return writeMySQLResultSet(w, seq, cols, [][]string{vals}) == nil
}

func handleMySQLTableSelect(w io.Writer, seq byte, afterFrom, currentDB string, meta mysqlSessionMeta) bool {
	dbName := currentDB
	if dbName == "" {
		dbName = meta.defaultDB
	}
	switch {
	case strings.Contains(afterFrom, "information_schema.schemata"):
		return writeMySQLResultSet(w, seq, []string{"CATALOG_NAME", "SCHEMA_NAME", "DEFAULT_CHARACTER_SET_NAME"}, [][]string{
			{"def", "information_schema", "utf8mb3"},
			{"def", "mysql", "utf8mb4"},
			{"def", dbName, "utf8mb4"},
		}) == nil
	case strings.Contains(afterFrom, "information_schema.tables"):
		rows := make([][]string, 0, len(meta.tables))
		for _, tname := range meta.tables {
			rows = append(rows, []string{dbName, tname, "BASE TABLE"})
		}
		return writeMySQLResultSet(w, seq, []string{"TABLE_SCHEMA", "TABLE_NAME", "TABLE_TYPE"}, rows) == nil
	case strings.Contains(afterFrom, "information_schema."):
		return writeMySQLResultSet(w, seq, []string{"Result"}, nil) == nil
	case strings.HasPrefix(afterFrom, "mysql.user"):
		return writeMySQLPacket(w, seq, mysqlErrPacket(1142, "42000", "SELECT command denied to user for table 'user'")) == nil
	default:
		tableName := strings.Fields(afterFrom)[0]
		tableName = strings.Trim(tableName, "`\"';")
		return writeMySQLPacket(w, seq, mysqlErrPacket(1146, "42S02", fmt.Sprintf("Table '%s.%s' doesn't exist", dbName, tableName))) == nil
	}
}

func evalMySQLScalarExpr(expr, currentUser, currentDB, clientIP string, meta mysqlSessionMeta) (string, string, bool) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return "", "", false
	}
	if (strings.HasPrefix(expr, "'") && strings.HasSuffix(expr, "'") && len(expr) >= 2) ||
		(strings.HasPrefix(expr, "\"") && strings.HasSuffix(expr, "\"") && len(expr) >= 2) {
		unquoted := expr[1 : len(expr)-1]
		return unquoted, unquoted, true
	}
	if _, err := strconv.ParseInt(expr, 10, 64); err == nil {
		return expr, expr, true
	}

	norm := strings.ToLower(strings.ReplaceAll(expr, " ", ""))
	norm = strings.TrimPrefix(norm, "@@session.")
	norm = strings.TrimPrefix(norm, "@@global.")
	hostPart := clientIP
	if hostPart == "" {
		hostPart = "localhost"
	}

	switch norm {
	case "@@version", "version()":
		return expr, mysqlServerVer, true
	case "@@version_comment":
		return expr, mysqlVerComment, true
	case "@@version_compile_os":
		return expr, "Linux", true
	case "@@version_compile_machine":
		return expr, "x86_64", true
	case "database()", "schema()":
		return expr, currentDB, true
	case "user()", "session_user()", "system_user()":
		return expr, currentUser + "@" + hostPart, true
	case "current_user()", "current_user":
		return expr, currentUser + "@%", true
	case "connection_id()":
		return expr, strconv.FormatUint(uint64(meta.connID), 10), true
	case "now()", "current_timestamp()", "current_timestamp", "sysdate()":
		return expr, time.Now().UTC().Format("2006-01-02 15:04:05"), true
	case "null":
		return "NULL", "", true
	case "@@max_allowed_packet":
		return expr, "67108864", true
	case "@@sql_mode":
		return expr, "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION", true
	case "@@autocommit":
		return expr, "1", true
	case "@@lower_case_table_names":
		return expr, "0", true
	case "@@system_time_zone":
		return expr, "UTC", true
	case "@@time_zone":
		return expr, "SYSTEM", true
	case "@@tx_isolation", "@@transaction_isolation":
		return expr, "REPEATABLE-READ", true
	case "@@auto_increment_increment":
		return expr, "1", true
	case "@@init_connect":
		return expr, "", true
	case "@@license":
		return expr, "GPL", true
	case "@@hostname":
		return expr, meta.hostname, true
	case "@@port":
		return expr, "3306", true
	case "@@datadir":
		return expr, "/var/lib/mysql/", true
	case "@@character_set_client", "@@character_set_connection", "@@character_set_results", "@@character_set_server", "@@character_set_database":
		return expr, "utf8mb4", true
	case "@@collation_connection", "@@collation_server":
		return expr, "utf8mb4_0900_ai_ci", true
	case "@@performance_schema":
		return expr, "1", true
	case "@@interactive_timeout", "@@wait_timeout":
		return expr, "28800", true
	case "@@net_write_timeout":
		return expr, "60", true
	default:
		if strings.HasPrefix(norm, "@@") {
			return expr, "", true
		}
		return "", "", false
	}
}

func writeMySQLResultSet(w io.Writer, seq byte, columns []string, rows [][]string) error {
	// 1. Column count packet
	if err := writeMySQLPacket(w, seq, appendMySQLLenEncInt(nil, uint64(len(columns)))); err != nil {
		return err
	}
	seq++
	// 2. ColumnDefinition41 packets
	for idx, col := range columns {
		def := make([]byte, 0, 32+2*len(col))
		def = appendMySQLLenEncString(def, "def") // catalog
		def = appendMySQLLenEncString(def, "")    // schema
		def = appendMySQLLenEncString(def, "")    // table
		def = appendMySQLLenEncString(def, "")    // org_table
		def = appendMySQLLenEncString(def, col)   // name
		def = appendMySQLLenEncString(def, col)   // org_name
		def = append(def, 0x0c)                   // length of fixed fields
		colType := byte(0xfd)                     // MYSQL_TYPE_VAR_STRING
		charsetLo := byte(0xff)                   // utf8mb4_0900_ai_ci (255)
		if len(rows) > 0 && idx < len(rows[0]) {
			if _, err := strconv.ParseInt(rows[0][idx], 10, 64); err == nil {
				colType = 0x08 // MYSQL_TYPE_LONGLONG
				charsetLo = 0x3f // binary charset for numeric columns
			}
		}
		def = append(def, charsetLo, 0x00)
		def = append(def, 0xff, 0x00, 0x00, 0x00) // column_length = 255
		def = append(def, colType)
		def = append(def, 0x00, 0x00) // flags
		def = append(def, 0x00)       // decimals
		def = append(def, 0x00, 0x00) // filler
		if err := writeMySQLPacket(w, seq, def); err != nil {
			return err
		}
		seq++
	}
	// 3. EOF after columns
	if err := writeMySQLPacket(w, seq, mysqlEOFPacket()); err != nil {
		return err
	}
	seq++
	// 4. Text ResultsetRow packets
	for _, row := range rows {
		var pkt []byte
		for i := range columns {
			val := ""
			if i < len(row) {
				val = row[i]
			}
			pkt = appendMySQLLenEncString(pkt, val)
		}
		if err := writeMySQLPacket(w, seq, pkt); err != nil {
			return err
		}
		seq++
	}
	// 5. Final EOF packet
	return writeMySQLPacket(w, seq, mysqlEOFPacket())
}

func appendMySQLLenEncInt(dst []byte, v uint64) []byte {
	switch {
	case v < 251:
		return append(dst, byte(v))
	case v < 1<<16:
		return append(dst, 0xfc, byte(v), byte(v>>8))
	case v < 1<<24:
		return append(dst, 0xfd, byte(v), byte(v>>8), byte(v>>16))
	default:
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		return append(append(dst, 0xfe), b[:]...)
	}
}

func appendMySQLLenEncString(dst []byte, s string) []byte {
	dst = appendMySQLLenEncInt(dst, uint64(len(s)))
	return append(dst, s...)
}

func extractSQLLikePattern(q string) string {
	lower := strings.ToLower(q)
	idx := indexSQLKeyword(lower, "like")
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(q[idx+4:])
	if len(rest) >= 2 && (rest[0] == '\'' || rest[0] == '"') {
		quote := rest[0]
		if end := strings.IndexByte(rest[1:], quote); end >= 0 {
			return strings.ToLower(rest[1 : 1+end])
		}
	}
	return ""
}

func sqlLikeMatch(pattern, candidate string) bool {
	pattern = strings.ToLower(pattern)
	candidate = strings.ToLower(candidate)
	// Convert SQL LIKE ('%' -> '*', '_' -> '?') for simple glob matching.
	glob := strings.NewReplacer("%", "*", "_", "?").Replace(pattern)
	return globMatch(glob, candidate)
}

func indexSQLKeyword(lower, kw string) int {
	inSingle, inDouble := false, false
	depth := 0
	for i := 0; i < len(lower); i++ {
		ch := lower[i]
		switch {
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
		case ch == '"' && !inSingle:
			inDouble = !inDouble
		case !inSingle && !inDouble && ch == '(':
			depth++
		case !inSingle && !inDouble && ch == ')' && depth > 0:
			depth--
		case !inSingle && !inDouble && depth == 0:
			if i+len(kw) <= len(lower) && lower[i:i+len(kw)] == kw {
				beforeOK := i == 0 || !isSQLIdentChar(lower[i-1])
				afterOK := i+len(kw) == len(lower) || !isSQLIdentChar(lower[i+len(kw)])
				if beforeOK && afterOK {
					return i
				}
			}
		}
	}
	return -1
}

func isSQLIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '@'
}

func splitTopLevelCSV(s string) []string {
	var out []string
	inSingle, inDouble := false, false
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
		case ch == '"' && !inSingle:
			inDouble = !inDouble
		case !inSingle && !inDouble && ch == '(':
			depth++
		case !inSingle && !inDouble && ch == ')' && depth > 0:
			depth--
		case !inSingle && !inDouble && depth == 0 && ch == ',':
			if item := strings.TrimSpace(s[start:i]); item != "" {
				out = append(out, item)
			}
			start = i + 1
		}
	}
	if tail := strings.TrimSpace(s[start:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

func splitSQLAlias(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	lower := strings.ToLower(raw)
	if idx := indexSQLKeyword(lower, "as"); idx > 0 {
		expr := strings.TrimSpace(raw[:idx])
		alias := strings.Trim(strings.TrimSpace(raw[idx+2:]), "`\"' ")
		return expr, alias
	}
	return raw, ""
}

func mysqlHandshake(salt []byte, connID uint32, authPlugin string) []byte {
	if authPlugin == "" {
		authPlugin = mysqlPluginNative
	}
	var b bytes.Buffer
	b.WriteByte(0x0a)
	b.WriteString(mysqlServerVer)
	b.WriteByte(0)
	_ = binary.Write(&b, binary.LittleEndian, connID)
	b.Write(salt[:8])
	b.WriteByte(0)
	_ = binary.Write(&b, binary.LittleEndian, uint16(mysqlCapabilities&0xffff))
	b.WriteByte(0xff)
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x0002))
	_ = binary.Write(&b, binary.LittleEndian, uint16(mysqlCapabilities>>16))
	b.WriteByte(21)
	b.Write(make([]byte, 10))
	b.Write(salt[8:])
	b.WriteByte(0)
	b.WriteString(authPlugin)
	b.WriteByte(0)
	return b.Bytes()
}

func parseMySQLLogin(packet []byte) (string, []byte, string, string) {
	if len(packet) < 32 {
		return "", nil, "", ""
	}
	capabilities := binary.LittleEndian.Uint32(packet[:4])
	offset := 32
	end := bytes.IndexByte(packet[offset:], 0)
	if end < 0 {
		return "", nil, "", ""
	}
	username := string(packet[offset : offset+end])
	offset += end + 1
	var auth []byte
	if offset < len(packet) {
		var length int
		if capabilities&0x00200000 != 0 { // CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
			val, consumed := readMySQLLenEncInt(packet[offset:])
			offset += consumed
			length = int(val)
		} else {
			length = int(packet[offset])
			offset++
		}
		if length >= 0 && offset+length <= len(packet) {
			auth = append([]byte(nil), packet[offset:offset+length]...)
			offset += length
		}
	}
	database := ""
	if capabilities&0x00000008 != 0 && offset < len(packet) {
		end = bytes.IndexByte(packet[offset:], 0)
		if end >= 0 {
			database = string(packet[offset : offset+end])
			offset += end + 1
		} else {
			database = string(packet[offset:])
			offset = len(packet)
		}
	}
	authPlugin := ""
	if capabilities&0x00080000 != 0 && offset < len(packet) { // CLIENT_PLUGIN_AUTH
		end = bytes.IndexByte(packet[offset:], 0)
		if end >= 0 {
			authPlugin = string(packet[offset : offset+end])
		} else {
			authPlugin = string(packet[offset:])
		}
	}
	return username, auth, database, authPlugin
}

func readMySQLLenEncInt(buf []byte) (uint64, int) {
	if len(buf) == 0 {
		return 0, 0
	}
	switch buf[0] {
	case 0xfc:
		if len(buf) < 3 {
			return 0, len(buf)
		}
		return uint64(binary.LittleEndian.Uint16(buf[1:3])), 3
	case 0xfd:
		if len(buf) < 4 {
			return 0, len(buf)
		}
		return uint64(buf[1]) | uint64(buf[2])<<8 | uint64(buf[3])<<16, 4
	case 0xfe:
		if len(buf) < 9 {
			return 0, len(buf)
		}
		return binary.LittleEndian.Uint64(buf[1:9]), 9
	default:
		return uint64(buf[0]), 1
	}
}

func writeMySQLPacket(w io.Writer, sequence byte, payload []byte) error {
	if len(payload) > 0xffffff {
		return fmt.Errorf("packet too large")
	}
	header := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), sequence}
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readMySQLPacket(r io.Reader) ([]byte, byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, 0, err
	}
	length := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if length > 1<<20 {
		return nil, 0, fmt.Errorf("packet too large")
	}
	payload := make([]byte, length)
	_, err := io.ReadFull(r, payload)
	return payload, header[3], err
}
