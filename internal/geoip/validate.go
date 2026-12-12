package geoip

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"time"

	ipdb "github.com/ipipdotnet/ipdb-go"
)

// The SDK indexes node and record offsets directly into a byte slice. Check
// their bounds once at startup so corrupt files fail before the first lookup.
func validateCityDatabase(raw []byte) (ipdb.MetaData, error) {
	var meta ipdb.MetaData
	if len(raw) < 4 || uint64(binary.BigEndian.Uint32(raw)) > uint64(len(raw)-4) {
		return meta, ipdb.ErrFileSize
	}
	end := 4 + int(binary.BigEndian.Uint32(raw))
	if json.Unmarshal(raw[4:end], &meta) != nil {
		return meta, ipdb.ErrMetaData
	}
	data := raw[end:]
	if len(data) != meta.TotalSize || meta.NodeCount <= 0 || meta.NodeCount > len(data)/8 {
		return meta, ipdb.ErrFileSize
	}
	if meta.IPVersion&(ipdb.IPv4|ipdb.IPv6) == 0 || meta.Build < 0 || time.Unix(meta.Build, 0).UTC().Year() > 9999 {
		return meta, ipdb.ErrMetaData
	}
	if !slices.Contains(meta.Fields, "country_name") && !slices.Contains(meta.Fields, "region_name") && !slices.Contains(meta.Fields, "city_name") && !slices.Contains(meta.Fields, "district_name") {
		return meta, errors.New("no supported location fields")
	}
	minColumns := 0
	for _, offset := range meta.Languages {
		if offset < 0 || offset > 1<<16-len(meta.Fields) {
			return meta, ipdb.ErrMetaData
		}
		minColumns = max(minColumns, offset+len(meta.Fields))
	}
	// Each node has two big-endian uint32 children. SDK v1.3.3 may also
	// follow the sentinel at node_count, so inspect its children if used.
	indexSize := meta.NodeCount * 8
	limit := indexSize
	hasRecord := false
	for pos := 0; pos < limit; pos += 4 {
		child := uint64(binary.BigEndian.Uint32(data[pos:]))
		if child < uint64(meta.NodeCount) {
			continue
		}
		if child == uint64(meta.NodeCount) {
			if len(data)-indexSize < 8 {
				return meta, ipdb.ErrFileSize
			}
			limit = indexSize + 8
			continue
		}
		offset := uint64(indexSize) + child - uint64(meta.NodeCount)
		if offset+2 > uint64(len(data)) {
			return meta, ipdb.ErrDatabaseError
		}
		start := int(offset) + 2
		length := int(binary.BigEndian.Uint16(data[offset:]))
		if length > len(data)-start || bytes.Count(data[start:start+length], []byte{'\t'})+1 < minColumns {
			return meta, ipdb.ErrDatabaseError
		}
		hasRecord = true
	}
	if !hasRecord {
		return meta, ipdb.ErrDataNotExists
	}
	return meta, nil
}
