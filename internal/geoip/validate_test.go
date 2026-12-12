package geoip

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	ipdb "github.com/ipipdotnet/ipdb-go"
)

func cityFixture(t *testing.T, meta ipdb.MetaData, data []byte) string {
	t.Helper()
	meta.TotalSize = len(data)
	header, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	raw := binary.BigEndian.AppendUint32(nil, uint32(len(header)))
	raw = append(raw, header...)
	path := filepath.Join(t.TempDir(), "private-city.ipdb")
	if err := os.WriteFile(path, append(raw, data...), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCityDatabaseStatusAndLookup(t *testing.T) {
	// 000... (IPv4's mapped prefix) and 001... (2001:db8::/32) are
	// resolved to distinct records by the SDK using a three-node trie.
	meta := ipdb.MetaData{NodeCount: 3, IPVersion: ipdb.IPv4 | ipdb.IPv6, Build: 1767225600,
		Languages: map[string]int{"CN": 0}, Fields: []string{"country_name", "region_name", "city_name"}}
	data := make([]byte, meta.NodeCount*8+20)
	record := func(value string) uint32 {
		node := uint32(len(data) - meta.NodeCount*8 + meta.NodeCount)
		data = binary.BigEndian.AppendUint16(data, uint16(len(value)))
		data = append(data, value...)
		return node
	}
	v4, v6 := record("示例\t甲省\t甲市"), record("示例\t乙省\t乙市")
	for i, child := range []uint32{1, v6, 2, v6, v4, v6} {
		binary.BigEndian.PutUint32(data[i*4:], child)
	}
	path := cityFixture(t, meta, data)
	r, err := Open(path, "cn")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := r.Status()
	if !s.Loaded || !s.IPv4 || !s.IPv6 || !s.City || s.NodeCount != 3 || s.Language != "CN" ||
		s.BuildTime == nil || s.BuildTime.Unix() != meta.Build || s.DatabaseSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatalf("wrong city status: %+v", s)
	}
	for ip, city := range map[string]string{"192.0.2.7": "甲市", "::ffff:192.0.2.7": "甲市", "2001:db8::7": "乙市"} {
		result, err := r.Lookup(ip)
		if err != nil || result.City != city {
			t.Fatalf("lookup(%s) = %+v, %v", ip, result, err)
		}
	}
	meta.IPVersion = ipdb.IPv4
	r, err = Open(cityFixture(t, meta, data), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Lookup("2001:db8::7"); !errors.Is(err, ipdb.ErrNoSupportIPv6) || r.Status().IPv6 {
		t.Fatal("IPv4-only file advertised IPv6")
	}
}

func TestRejectUnsafeCityDatabase(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*ipdb.MetaData, []byte)
	}{
		{"language offset", func(m *ipdb.MetaData, _ []byte) { m.Languages["CN"] = -1 }},
		{"missing column", func(m *ipdb.MetaData, _ []byte) { m.Languages["CN"] = 2 }},
		{"unsupported language", func(m *ipdb.MetaData, _ []byte) { m.Languages = map[string]int{"EN": 0} }},
		{"wrong product", func(m *ipdb.MetaData, _ []byte) { m.Fields = []string{"asn"} }},
		{"unsupported version", func(m *ipdb.MetaData, _ []byte) { m.IPVersion = 0 }},
		{"truncated index", func(m *ipdb.MetaData, _ []byte) { m.NodeCount = 20000 }},
		{"out-of-range child", func(_ *ipdb.MetaData, b []byte) { binary.BigEndian.PutUint32(b[4:], ^uint32(0)) }},
		{"truncated leaf", func(_ *ipdb.MetaData, b []byte) { binary.BigEndian.PutUint16(b[28:], 400) }},
		{"no records", func(_ *ipdb.MetaData, b []byte) { clear(b[:8]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := ipdb.MetaData{NodeCount: 1, IPVersion: ipdb.IPv4, Languages: map[string]int{"CN": 0}, Fields: []string{"city_name"}}
			data := make([]byte, 31)
			binary.BigEndian.PutUint32(data[:], 21)
			binary.BigEndian.PutUint32(data[4:], 21)
			binary.BigEndian.PutUint16(data[28:], 1)
			data[30] = 'A'
			tc.mutate(&meta, data)
			if _, err := Open(cityFixture(t, meta, data), "CN"); err == nil {
				t.Fatal("invalid city file accepted")
			}
		})
	}
}
