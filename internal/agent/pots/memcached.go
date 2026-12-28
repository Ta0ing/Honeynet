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

const (
	maxMemcachedValue   = 1 << 20
	maxMemcachedItems   = 4096
	maxMemcachedSources = 256
)

type memcachedItem struct {
	flags string
	value []byte
}

type MemcachedService struct {
	listener  net.Listener
	once      sync.Once
	mu        sync.RWMutex
	itemsByIP map[string]map[string]memcachedItem
	conns     atomic.Int64
	seed      string
}

func (s *MemcachedService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.listener = listener
	s.itemsByIP = make(map[string]map[string]memcachedItem)
	s.seed = personaSeedFromConfig(fmt.Sprintf("memcached|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	go acceptLoop(ctx, listener, func(conn net.Conn) { s.handle(conn, sinkForConn(conn, sink)) })
	return nil
}

func (s *MemcachedService) Stop() error {
	if s.listener == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.listener.Close() })
	return err
}

func (s *MemcachedService) bucketLocked(srcIP string, create bool) map[string]memcachedItem {
	if s.itemsByIP == nil {
		if !create {
			return nil
		}
		s.itemsByIP = make(map[string]map[string]memcachedItem)
	}
	bucket, ok := s.itemsByIP[srcIP]
	if !ok && create {
		if len(s.itemsByIP) >= maxMemcachedSources {
			for k := range s.itemsByIP {
				delete(s.itemsByIP, k)
				break
			}
		}
		bucket = make(map[string]memcachedItem)
		s.itemsByIP[srcIP] = bucket
	}
	return bucket
}

func (s *MemcachedService) handle(conn net.Conn, sink Sink) {
	defer conn.Close()
	s.conns.Add(1)
	defer s.conns.Add(-1)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	reader := bufio.NewReaderSize(conn, 16<<10)
	src, dst := endpoint(conn.RemoteAddr()), endpoint(conn.LocalAddr())
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(string(line))
		if len(fields) == 0 {
			continue
		}
		command := strings.ToLower(fields[0])
		sink(protocol.NewEvent("memcached.command", src, dst, map[string]any{"command": command, "arguments": fields[1:]}, "cache", "database"))
		switch command {
		case "version":
			_, _ = io.WriteString(conn, "VERSION 1.6.21\r\n")
		case "stats":
			s.mu.RLock()
			currItems := len(s.bucketLocked(src.IP, false))
			s.mu.RUnlock()
			uptime := personaUptimeSeconds(s.seed, "memcached-uptime", time.Now())
			currConns := s.conns.Load()
			if currConns < 1 {
				currConns = 1
			}
			_, _ = fmt.Fprintf(conn, "STAT uptime %d\r\nSTAT version 1.6.21\r\nSTAT curr_connections %d\r\nSTAT curr_items %d\r\nEND\r\n", uptime, currConns, currItems)
		case "get", "gets":
			s.writeItems(conn, src.IP, fields[1:])
		case "set", "add", "replace", "append", "prepend":
			if !s.storeItem(reader, conn, command, fields, src, dst, sink) {
				return
			}
		case "delete":
			if len(fields) < 2 {
				_, _ = io.WriteString(conn, "CLIENT_ERROR bad command line format\r\n")
				continue
			}
			s.mu.Lock()
			bucket := s.bucketLocked(src.IP, false)
			_, exists := bucket[fields[1]]
			delete(bucket, fields[1])
			s.mu.Unlock()
			if exists {
				_, _ = io.WriteString(conn, "DELETED\r\n")
			} else {
				_, _ = io.WriteString(conn, "NOT_FOUND\r\n")
			}
		case "incr", "decr":
			if len(fields) < 3 {
				_, _ = io.WriteString(conn, "CLIENT_ERROR bad command line format\r\n")
				continue
			}
			delta, err := strconv.ParseUint(fields[2], 10, 64)
			if err != nil {
				_, _ = io.WriteString(conn, "CLIENT_ERROR invalid numeric delta argument\r\n")
				continue
			}
			s.mu.Lock()
			bucket := s.bucketLocked(src.IP, false)
			item, exists := bucket[fields[1]]
			if !exists {
				s.mu.Unlock()
				_, _ = io.WriteString(conn, "NOT_FOUND\r\n")
				continue
			}
			cur, parseErr := strconv.ParseUint(strings.TrimSpace(string(item.value)), 10, 64)
			if parseErr != nil {
				s.mu.Unlock()
				_, _ = io.WriteString(conn, "CLIENT_ERROR cannot increment or decrement non-numeric value\r\n")
				continue
			}
			var next uint64
			if command == "incr" {
				next = cur + delta
			} else if delta < cur {
				next = cur - delta
			}
			item.value = []byte(strconv.FormatUint(next, 10))
			bucket[fields[1]] = item
			s.mu.Unlock()
			_, _ = fmt.Fprintf(conn, "%d\r\n", next)
		case "quit":
			return
		default:
			_, _ = io.WriteString(conn, "ERROR\r\n")
		}
	}
}

func (s *MemcachedService) storeItem(reader *bufio.Reader, conn net.Conn, command string, fields []string, src, dst protocol.Endpoint, sink Sink) bool {
	if len(fields) < 5 {
		_, _ = io.WriteString(conn, "CLIENT_ERROR bad command line format\r\n")
		return true
	}
	length, err := strconv.Atoi(fields[4])
	if err != nil || length < 0 || length > maxMemcachedValue {
		_, _ = io.WriteString(conn, "CLIENT_ERROR bad data chunk\r\n")
		return false
	}
	data := make([]byte, length+2)
	if _, err = io.ReadFull(reader, data); err != nil || string(data[length:]) != "\r\n" {
		return false
	}
	key := fields[1]
	item := memcachedItem{flags: fields[2], value: append([]byte(nil), data[:length]...)}
	s.mu.Lock()
	bucket := s.bucketLocked(src.IP, true)
	_, exists := bucket[key]
	stored := command == "set" || (command == "add" && !exists) || (command == "replace" && exists)
	if command == "append" && exists {
		existing := bucket[key]
		if len(existing.value)+len(item.value) <= maxMemcachedValue {
			item.flags = existing.flags
			item.value = append(append([]byte(nil), existing.value...), item.value...)
			stored = true
		}
	}
	if command == "prepend" && exists {
		existing := bucket[key]
		if len(existing.value)+len(item.value) <= maxMemcachedValue {
			item.flags = existing.flags
			item.value = append(item.value, existing.value...)
			stored = true
		}
	}
	if !exists && len(bucket) >= maxMemcachedItems {
		stored = false
	}
	if stored {
		bucket[key] = item
	}
	s.mu.Unlock()
	sink(protocol.NewEvent("memcached.item", src, dst, map[string]any{
		"command": command, "key": key, "flags": fields[2], "bytes": length, "value": string(data[:length]), "stored": stored,
	}, "cache", "write"))
	if stored {
		_, _ = io.WriteString(conn, "STORED\r\n")
	} else {
		_, _ = io.WriteString(conn, "NOT_STORED\r\n")
	}
	return true
}

func (s *MemcachedService) writeItems(conn net.Conn, srcIP string, keys []string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	bucket := s.bucketLocked(srcIP, false)
	for _, key := range keys {
		item, ok := bucket[key]
		if !ok {
			continue
		}
		_, _ = fmt.Fprintf(conn, "VALUE %s %s %d\r\n", key, item.flags, len(item.value))
		_, _ = conn.Write(item.value)
		_, _ = io.WriteString(conn, "\r\n")
	}
	_, _ = io.WriteString(conn, "END\r\n")
}
