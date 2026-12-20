package threatintel

import (
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const publisherMiss = "192.0.2.254"

type publisherHit struct {
	ip   string
	want Result
}

// The file contains two independently verified hits for this exact feed.
// Do not echo the file path, query inputs, or expected records on errors.
func publisherHits(t *testing.T) []publisherHit {
	t.Helper()
	f, err := os.Open(os.Getenv("HONEYPOT_TEST_THREAT_INTEL_HITS_FILE"))
	if err != nil {
		t.Fatal("set HONEYPOT_TEST_THREAT_INTEL_HITS_FILE to a readable local file")
	}
	defer f.Close()
	hits, ok := decodePublisherHits(f)
	if !ok {
		t.Fatal("expected two distinct known IPv4 hits with full results")
	}
	return hits
}

func decodePublisherHits(r io.Reader) ([]publisherHit, bool) {
	var rows []struct {
		IP                netip.Addr
		Level             *int
		Labels, Behaviors []string
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if dec.Decode(&rows) != nil || dec.Decode(new(any)) != io.EOF || len(rows) != 2 || rows[0].IP == rows[1].IP {
		return nil, false
	}
	var hits []publisherHit
	for _, row := range rows {
		if !row.IP.Is4() || row.IP.String() == publisherMiss || row.Level == nil || row.Labels == nil || row.Behaviors == nil {
			return nil, false
		}
		want := Result{Level: *row.Level, Labels: row.Labels, Behaviors: row.Behaviors}
		if validateResult(want) != nil {
			return nil, false
		}
		hits = append(hits, publisherHit{row.IP.String(), want})
	}
	return hits, true
}

func publisherHitsMatch(db *Database, hits []publisherHit) bool {
	for _, hit := range hits {
		got, ok := db.Lookup(hit.ip)
		if !ok || got.Level != hit.want.Level || !slices.Equal(got.Labels, hit.want.Labels) || !slices.Equal(got.Behaviors, hit.want.Behaviors) {
			return false
		}
	}
	return len(hits) == 2
}

// TestPublisherDatabaseCompatibility is opt-in because the publisher database
// is large, encrypted and intentionally not committed to this repository. CI
// and release smoke tests can point at a freshly downloaded/decrypted .db file.
func TestPublisherDatabaseCompatibility(t *testing.T) {
	path := os.Getenv("HONEYPOT_TEST_THREAT_INTEL_DB")
	if path == "" {
		t.Skip("HONEYPOT_TEST_THREAT_INTEL_DB is not configured")
	}
	hits := publisherHits(t)
	database, err := Load(path)
	if err != nil {
		t.Fatal("cannot load publisher database")
	}
	if database.Count() < 100_000 || !database.SlowMode() || database.SlowKeySize() != 3 {
		t.Fatalf("publisher database metadata is unexpected: count=%d slow=%v key_size=%d", database.Count(), database.SlowMode(), database.SlowKeySize())
	}
	started := time.Now()
	if !publisherHitsMatch(database, hits) {
		t.Fatal("publisher database missed a known hit or returned an unexpected result")
	}
	t.Logf("publisher database known hits took %s", time.Since(started))
	started = time.Now()
	if _, found := database.Lookup(publisherMiss); found {
		t.Fatal("unexpected publisher database match for documentation address")
	}
	t.Logf("publisher database first miss lookup took %s", time.Since(started))
	started = time.Now()
	_, _ = database.Lookup(publisherMiss)
	t.Logf("publisher database cached miss lookup took %s", time.Since(started))
}

func TestSyntheticPublisherHits(t *testing.T) {
	const first = `{"ip":"192.0.2.41","level":3,"labels":["A","B"],"behaviors":["X","Y"]}`
	const second = `{"ip":"198.51.100.42","level":1,"labels":["C"],"behaviors":[]}`
	const valid = "[" + first + "," + second + "]"
	parse := func(s string) ([]publisherHit, bool) { return decodePublisherHits(strings.NewReader(s)) }
	for i, input := range []string{
		"", "[" + first + "]", "[" + first + "," + first + "]", valid + " null",
		strings.Replace(valid, "192.0.2.41", "invalid", 1),
		strings.Replace(valid, "192.0.2.41", publisherMiss, 1),
		strings.Replace(valid, `"level":3,`, "", 1),
		strings.Replace(valid, `"level":3`, `"level":11`, 1),
		strings.Replace(valid, `"behaviors":[]`, `"other":[]`, 1),
	} {
		if _, ok := parse(input); ok {
			t.Fatalf("accepted invalid fixture %d", i)
		}
	}
	path := filepath.Join(t.TempDir(), "synthetic.db")
	writeTestDatabase(t, path, databaseHeader{StreamMode: true, SlowMode: true, SlowModeKeySize: 3}, map[string]Result{
		md5Hex("192.0.2.41_aaa"):    {Level: 3, Labels: []string{"A", "B"}, Behaviors: []string{"X", "Y"}},
		md5Hex("198.51.100.42_aab"): {Level: 1, Labels: []string{"C"}},
	})
	db, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	hits, ok := parse(valid)
	if !ok || !publisherHitsMatch(db, hits) {
		t.Fatal("synthetic known hits did not match")
	}
	for i, input := range []string{
		strings.Replace(valid, "198.51.100.42", "198.51.100.43", 1),
		strings.Replace(valid, `"level":1`, `"level":2`, 1),
		strings.Replace(valid, `"A","B"`, `"B","A"`, 1),
		strings.Replace(valid, `"X","Y"`, `"Y","X"`, 1),
	} {
		hits, ok := parse(input)
		if !ok || publisherHitsMatch(db, hits) {
			t.Fatalf("miss or incorrect result not detected for fixture %d", i)
		}
	}
}
