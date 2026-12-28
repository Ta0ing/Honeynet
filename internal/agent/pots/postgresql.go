package pots

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const (
	postgresProtocol30 = 196608
	postgresSSLRequest = 80877103
	maxPostgresMessage = 1 << 20
	postgresFullVer    = "PostgreSQL 14.11 (Ubuntu 14.11-0ubuntu0.22.04.1) on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, 64-bit"
)

type PostgreSQLService struct {
	listener net.Listener
	once     sync.Once
}

func (s *PostgreSQLService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}

func (s *PostgreSQLService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *PostgreSQLService) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	reader := bufio.NewReader(conn)
	startup, err := readPostgresStartup(reader)
	if err != nil {
		return
	}
	if len(startup) == 4 && binary.BigEndian.Uint32(startup) == postgresSSLRequest {
		_, _ = conn.Write([]byte{'N'})
		startup, err = readPostgresStartup(reader)
		if err != nil {
			return
		}
	}
	if len(startup) < 4 || binary.BigEndian.Uint32(startup[:4]) != postgresProtocol30 {
		return
	}
	parameters := parsePostgresParameters(startup[4:])
	if err := writePostgresMessage(conn, 'R', uint32Payload(3)); err != nil {
		return
	}
	messageType, passwordPayload, err := readPostgresMessage(reader)
	if err != nil || messageType != 'p' {
		return
	}
	password := strings.TrimRight(string(passwordPayload), "\x00")
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	credPayload := map[string]any{
		"username": parameters["user"], "password": password, "database": parameters["database"],
		"application_name": parameters["application_name"],
	}
	attachAuthAttempt(credPayload, "postgresql", "password", parameters["user"], password, map[string]any{
		"database": parameters["database"],
	})
	sink(protocol.NewEvent("postgresql.credential", src, dst, credPayload, "credential"))
	sleepJitterRange(15*time.Millisecond, 45*time.Millisecond)
	activeUser := parameters["user"]
	if activeUser == "" {
		activeUser = "postgres"
	}
	activeDB := parameters["database"]
	if activeDB == "" {
		activeDB = activeUser
	}
	var pidBytes [4]byte
	_, _ = rand.Read(pidBytes[:])
	backendPID := int32(1000 + (binary.BigEndian.Uint32(pidBytes[:]) % 60000))
	if !writePostgresReadyForUser(conn, activeUser, backendPID) {
		return
	}

	for {
		messageType, payload, err := readPostgresMessage(reader)
		if err != nil {
			return
		}
		switch messageType {
		case 'Q':
			query := strings.TrimSpace(strings.TrimRight(string(payload), "\x00"))
			queryPayload := map[string]any{"query": query, "database": activeDB}
			attachArtifacts(queryPayload, "postgresql", query)
			sink(protocol.NewEvent("postgresql.query", src, dst, queryPayload, "session"))
			handlePostgresQuery(conn, query, activeUser, activeDB, backendPID, dst)
			_ = writePostgresMessage(conn, 'Z', []byte{'I'})
		case 'P': // Extended query Parse
			_ = writePostgresMessage(conn, '1', nil)
		case 'B': // Extended query Bind
			_ = writePostgresMessage(conn, '2', nil)
		case 'D': // Extended query Describe
			_ = writePostgresMessage(conn, 'n', nil) // NoData
		case 'E': // Extended query Execute
			_ = writePostgresMessage(conn, 'I', nil) // EmptyQueryResponse
		case 'H': // Flush
		case 'C': // Close
			_ = writePostgresMessage(conn, '3', nil) // CloseComplete
		case 'X':
			return
		case 'S':
			_ = writePostgresMessage(conn, 'Z', []byte{'I'})
		default:
			_ = writePostgresError(conn, "0A000", "feature not supported")
			_ = writePostgresMessage(conn, 'Z', []byte{'I'})
		}
	}
}

var postgresSettings = map[string]string{
	"server_version":              "14.11 (Ubuntu 14.11-0ubuntu0.22.04.1)",
	"server_version_num":          "140011",
	"server_encoding":             "UTF8",
	"client_encoding":             "UTF8",
	"search_path":                 "\"$user\", public",
	"timezone":                    "UTC",
	"datestyle":                   "ISO, MDY",
	"integer_datetimes":           "on",
	"standard_conforming_strings": "on",
	"transaction_isolation":       "read committed",
	"default_transaction_read_only": "off",
	"in_hot_standby":              "off",
	"is_superuser":                "off",
	"max_connections":             "100",
	"data_directory":              "/var/lib/postgresql/14/main",
}

func handlePostgresQuery(w io.Writer, rawQuery, activeUser, activeDB string, backendPID int32, dst protocol.Endpoint) {
	cleaned := stripSQLCommentsAndSemicolon(rawQuery)
	if cleaned == "" {
		_ = writePostgresMessage(w, 'I', nil) // EmptyQueryResponse
		return
	}
	lower := strings.ToLower(cleaned)
	fields := strings.Fields(lower)
	if len(fields) == 0 {
		_ = writePostgresMessage(w, 'I', nil)
		return
	}

	switch fields[0] {
	case "set":
		_ = writePostgresCommandComplete(w, "SET")
	case "reset":
		_ = writePostgresCommandComplete(w, "RESET")
	case "begin", "start":
		_ = writePostgresCommandComplete(w, "BEGIN")
	case "commit", "end":
		_ = writePostgresCommandComplete(w, "COMMIT")
	case "rollback":
		_ = writePostgresCommandComplete(w, "ROLLBACK")
	case "discard":
		_ = writePostgresCommandComplete(w, "DISCARD ALL")
	case "deallocate":
		_ = writePostgresCommandComplete(w, "DEALLOCATE")
	case "listen":
		_ = writePostgresCommandComplete(w, "LISTEN")
	case "unlisten":
		_ = writePostgresCommandComplete(w, "UNLISTEN")
	case "show":
		param := strings.TrimSpace(lower[len("show"):])
		param = strings.Trim(param, "\"' ")
		if param == "all" {
			rows := make([][]string, 0, len(postgresSettings))
			for k, v := range postgresSettings {
				rows = append(rows, []string{k, v, ""})
			}
			_ = writePostgresResultSet(w, []string{"name", "setting", "description"}, rows, "SHOW")
			return
		}
		if val, ok := postgresSettings[param]; ok {
			_ = writePostgresResultSet(w, []string{param}, [][]string{{val}}, "SHOW")
			return
		}
		_ = writePostgresError(w, "42704", fmt.Sprintf("unrecognized configuration parameter %q", param))
	case "select":
		handlePostgresSelect(w, cleaned, activeUser, activeDB, backendPID, dst)
	default:
		_ = writePostgresError(w, "42601", "syntax error at or near \""+fields[0]+"\"")
	}
}

func handlePostgresSelect(w io.Writer, cleaned, activeUser, activeDB string, backendPID int32, dst protocol.Endpoint) {
	body := strings.TrimSpace(cleaned[len("select"):])
	lowerBody := strings.ToLower(body)

	fromIdx := indexSQLKeyword(lowerBody, "from")
	if fromIdx >= 0 {
		afterFrom := strings.TrimSpace(lowerBody[fromIdx+4:])
		handlePostgresTableSelect(w, afterFrom, activeUser, activeDB)
		return
	}
	if limIdx := indexSQLKeyword(lowerBody, "limit"); limIdx >= 0 {
		body = strings.TrimSpace(body[:limIdx])
	}

	exprs := splitTopLevelCSV(body)
	if len(exprs) == 0 {
		_ = writePostgresError(w, "42601", "syntax error at end of input")
		return
	}
	cols := make([]string, 0, len(exprs))
	vals := make([]string, 0, len(exprs))
	for _, rawExpr := range exprs {
		expr, alias := splitSQLAlias(rawExpr)
		col, val, ok := evalPostgresScalarExpr(expr, activeUser, activeDB, backendPID, dst)
		if !ok {
			_ = writePostgresError(w, "42703", fmt.Sprintf("column %s does not exist", expr))
			return
		}
		if alias != "" {
			col = alias
		}
		cols = append(cols, col)
		vals = append(vals, val)
	}
	_ = writePostgresResultSet(w, cols, [][]string{vals}, "SELECT 1")
}

func handlePostgresTableSelect(w io.Writer, afterFrom, activeUser, activeDB string) {
	switch {
	case strings.Contains(afterFrom, "pg_database"):
		rows := [][]string{
			{"1", "template1"},
			{"13757", "postgres"},
		}
		if activeDB != "postgres" && activeDB != "template1" {
			rows = append(rows, []string{"16384", activeDB})
		}
		_ = writePostgresResultSet(w, []string{"oid", "datname"}, rows, fmt.Sprintf("SELECT %d", len(rows)))

	case strings.Contains(afterFrom, "pg_tables"):
		rows := [][]string{
			{"public", "users", activeUser},
			{"public", "api_keys", activeUser},
			{"public", "audit_events", activeUser},
		}
		_ = writePostgresResultSet(w, []string{"schemaname", "tablename", "tableowner"}, rows, "SELECT 3")

	case strings.Contains(afterFrom, "pg_namespace"):
		rows := [][]string{
			{"11", "pg_catalog"},
			{"13438", "information_schema"},
			{"2200", "public"},
		}
		_ = writePostgresResultSet(w, []string{"oid", "nspname"}, rows, "SELECT 3")

	case strings.Contains(afterFrom, "pg_user"), strings.Contains(afterFrom, "pg_roles"), strings.Contains(afterFrom, "pg_shadow"), strings.Contains(afterFrom, "pg_authid"):
		rows := [][]string{{"10", "postgres"}}
		if activeUser != "postgres" {
			rows = append(rows, []string{"16385", activeUser})
		}
		_ = writePostgresResultSet(w, []string{"usesysid", "usename"}, rows, fmt.Sprintf("SELECT %d", len(rows)))

	case strings.Contains(afterFrom, "pg_settings"):
		rows := [][]string{
			{"server_version", postgresSettings["server_version"]},
			{"client_encoding", "UTF8"},
			{"search_path", postgresSettings["search_path"]},
		}
		_ = writePostgresResultSet(w, []string{"name", "setting"}, rows, "SELECT 3")

	case strings.Contains(afterFrom, "pg_catalog."):
		_ = writePostgresResultSet(w, []string{"oid"}, nil, "SELECT 0")

	case strings.Contains(afterFrom, "information_schema.schemata"):
		rows := [][]string{
			{activeDB, "pg_catalog", "postgres"},
			{activeDB, "information_schema", "postgres"},
			{activeDB, "public", activeUser},
		}
		_ = writePostgresResultSet(w, []string{"catalog_name", "schema_name", "schema_owner"}, rows, "SELECT 3")

	case strings.Contains(afterFrom, "information_schema.tables"):
		rows := [][]string{
			{activeDB, "public", "users", "BASE TABLE"},
			{activeDB, "public", "api_keys", "BASE TABLE"},
			{activeDB, "public", "audit_events", "BASE TABLE"},
		}
		_ = writePostgresResultSet(w, []string{"table_catalog", "table_schema", "table_name", "table_type"}, rows, "SELECT 3")

	case strings.Contains(afterFrom, "information_schema.columns"):
		rows := [][]string{
			{"public", "users", "id", "bigint"},
			{"public", "users", "username", "character varying"},
			{"public", "users", "password_hash", "text"},
		}
		_ = writePostgresResultSet(w, []string{"table_schema", "table_name", "column_name", "data_type"}, rows, "SELECT 3")

	case strings.Contains(afterFrom, "information_schema."):
		_ = writePostgresResultSet(w, []string{"result"}, nil, "SELECT 0")

	default:
		rel := strings.Fields(afterFrom)[0]
		rel = strings.Trim(rel, "\"';")
		_ = writePostgresError(w, "42P01", fmt.Sprintf("relation %q does not exist", rel))
	}
}

func evalPostgresScalarExpr(expr, activeUser, activeDB string, backendPID int32, dst protocol.Endpoint) (string, string, bool) {
	expr = strings.TrimSpace(expr)
	if idx := strings.Index(expr, "::"); idx > 0 {
		expr = strings.TrimSpace(expr[:idx])
	}
	if expr == "" {
		return "", "", false
	}
	if strings.HasPrefix(expr, "'") && strings.HasSuffix(expr, "'") && len(expr) >= 2 {
		val := expr[1 : len(expr)-1]
		return "?column?", val, true
	}
	if _, err := strconv.ParseInt(expr, 10, 64); err == nil {
		return "?column?", expr, true
	}

	norm := strings.ToLower(strings.ReplaceAll(expr, " ", ""))
	norm = strings.TrimPrefix(norm, "pg_catalog.")
	switch {
	case norm == "version()":
		return "version", postgresFullVer, true
	case norm == "current_user" || norm == "user" || norm == "current_role":
		return "current_user", activeUser, true
	case norm == "session_user":
		return "session_user", activeUser, true
	case norm == "current_database()":
		return "current_database", activeDB, true
	case norm == "current_schema()" || norm == "current_schema":
		return "current_schema", "public", true
	case norm == "current_schemas(true)" || norm == "current_schemas(false)":
		return "current_schemas", "{pg_catalog,public}", true
	case norm == "pg_backend_pid()":
		return "pg_backend_pid", strconv.FormatInt(int64(backendPID), 10), true
	case norm == "pg_is_in_recovery()":
		return "pg_is_in_recovery", "f", true
	case norm == "now()" || norm == "current_timestamp" || norm == "transaction_timestamp()" || norm == "statement_timestamp()":
		return "now", time.Now().UTC().Format("2006-01-02 15:04:05.000000+00"), true
	case norm == "inet_server_addr()":
		ip := dst.IP
		if ip == "" {
			ip = "127.0.0.1"
		}
		return "inet_server_addr", ip, true
	case norm == "inet_server_port()":
		return "inet_server_port", strconv.Itoa(dst.Port), true
	case norm == "true":
		return "bool", "t", true
	case norm == "false":
		return "bool", "f", true
	case norm == "null":
		return "?column?", "", true
	case strings.HasPrefix(norm, "current_setting(") && strings.HasSuffix(norm, ")"):
		inner := strings.Trim(norm[len("current_setting("):len(norm)-1], "'\" ")
		if comma := strings.IndexByte(inner, ','); comma >= 0 {
			inner = strings.Trim(inner[:comma], "'\" ")
		}
		return "current_setting", postgresSettings[inner], true
	default:
		return "", "", false
	}
}

func readPostgresStartup(reader io.Reader) ([]byte, error) {
	var lengthBytes [4]byte
	if _, err := io.ReadFull(reader, lengthBytes[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint32(lengthBytes[:]))
	if length < 8 || length > maxPostgresMessage {
		return nil, errors.New("invalid PostgreSQL startup length")
	}
	payload := make([]byte, length-4)
	_, err := io.ReadFull(reader, payload)
	return payload, err
}

func readPostgresMessage(reader io.Reader) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, nil, err
	}
	length := int(binary.BigEndian.Uint32(header[1:]))
	if length < 4 || length > maxPostgresMessage {
		return 0, nil, errors.New("invalid PostgreSQL message length")
	}
	payload := make([]byte, length-4)
	_, err := io.ReadFull(reader, payload)
	return header[0], payload, err
}

func writePostgresMessage(writer io.Writer, messageType byte, payload []byte) error {
	header := []byte{messageType, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)+4))
	if _, err := writer.Write(header); err != nil {
		return err
	}
	_, err := writer.Write(payload)
	return err
}

func parsePostgresParameters(payload []byte) map[string]string {
	parts := strings.Split(string(payload), "\x00")
	parameters := make(map[string]string, len(parts)/2)
	for index := 0; index+1 < len(parts); index += 2 {
		if parts[index] != "" {
			parameters[parts[index]] = parts[index+1]
		}
	}
	return parameters
}

func uint32Payload(value uint32) []byte {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, value)
	return payload
}

func writePostgresReady(writer io.Writer) bool {
	return writePostgresReadyForUser(writer, "postgres", 1842)
}

func writePostgresReadyForUser(writer io.Writer, activeUser string, backendPID int32) bool {
	if writePostgresMessage(writer, 'R', uint32Payload(0)) != nil {
		return false
	}
	isSuper := "off"
	if activeUser == "postgres" {
		isSuper = "on"
	}
	params := [][2]string{
		{"application_name", ""},
		{"client_encoding", "UTF8"},
		{"DateStyle", "ISO, MDY"},
		{"default_transaction_read_only", "off"},
		{"in_hot_standby", "off"},
		{"integer_datetimes", "on"},
		{"IntervalStyle", "postgres"},
		{"is_superuser", isSuper},
		{"server_encoding", "UTF8"},
		{"server_version", "14.11 (Ubuntu 14.11-0ubuntu0.22.04.1)"},
		{"standard_conforming_strings", "on"},
		{"TimeZone", "UTC"},
	}
	for _, kv := range params {
		payload := append(append([]byte(kv[0]), 0), append([]byte(kv[1]), 0)...)
		if writePostgresMessage(writer, 'S', payload) != nil {
			return false
		}
	}
	backendKey := make([]byte, 8)
	binary.BigEndian.PutUint32(backendKey[0:4], uint32(backendPID))
	_, _ = rand.Read(backendKey[4:8])
	return writePostgresMessage(writer, 'K', backendKey) == nil && writePostgresMessage(writer, 'Z', []byte{'I'}) == nil
}

func writePostgresCommandComplete(writer io.Writer, tag string) error {
	return writePostgresMessage(writer, 'C', append([]byte(tag), 0))
}

func writePostgresResultSet(writer io.Writer, columns []string, rows [][]string, tag string) error {
	rowDesc := make([]byte, 2)
	binary.BigEndian.PutUint16(rowDesc[0:2], uint16(len(columns)))
	for _, col := range columns {
		rowDesc = append(rowDesc, []byte(col)...)
		rowDesc = append(rowDesc, 0)
		metadata := make([]byte, 18)
		binary.BigEndian.PutUint32(metadata[6:10], 25) // OID 25 = TEXT
		binary.BigEndian.PutUint16(metadata[10:12], uint16(0xffff))
		binary.BigEndian.PutUint32(metadata[12:16], uint32(0xffffffff))
		rowDesc = append(rowDesc, metadata...)
	}
	if err := writePostgresMessage(writer, 'T', rowDesc); err != nil {
		return err
	}
	for _, row := range rows {
		var dataRow []byte
		var countBuf [2]byte
		binary.BigEndian.PutUint16(countBuf[:], uint16(len(columns)))
		dataRow = append(dataRow, countBuf[:]...)
		for i := range columns {
			val := ""
			if i < len(row) {
				val = row[i]
			}
			var lenBuf [4]byte
			binary.BigEndian.PutUint32(lenBuf[:], uint32(len(val)))
			dataRow = append(dataRow, lenBuf[:]...)
			dataRow = append(dataRow, val...)
		}
		if err := writePostgresMessage(writer, 'D', dataRow); err != nil {
			return err
		}
	}
	return writePostgresCommandComplete(writer, tag)
}

func writePostgresTextRow(writer io.Writer, value string) error {
	return writePostgresResultSet(writer, []string{"result"}, [][]string{{value}}, "SELECT 1")
}

func writePostgresError(writer io.Writer, code, message string) error {
	payload := []byte{'S'}
	payload = append(payload, []byte("ERROR")...)
	payload = append(payload, 0, 'C')
	payload = append(payload, []byte(code)...)
	payload = append(payload, 0, 'M')
	payload = append(payload, []byte(message)...)
	payload = append(payload, 0, 0)
	return writePostgresMessage(writer, 'E', payload)
}
