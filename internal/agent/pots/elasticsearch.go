package pots

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/agent/protocol"
)

const maxElasticsearchBody = 64 << 10

var esNodePrefixes = []string{"es-data", "es-node", "search-node", "elastic-srv", "es-coord"}
var esClusterNames = []string{"search-prod", "logs-cluster", "analytics-es", "app-search", "obs-elastic"}

type ElasticsearchService struct {
	httpListener
}

func (s *ElasticsearchService) Start(ctx context.Context, target protocol.PotTarget, sink Sink) error {
	listener, err := listenTCP(ctx, target)
	if err != nil {
		return err
	}
	s.traction = newTractionResolver(target.Config)
	seed := personaSeedFromConfig(fmt.Sprintf("es|%s|%s|%d", target.ID, target.Name, target.Port), target.Config)
	defaultCluster := esClusterNames[int(personaSeedUint64(seed, "es-cluster")%uint64(len(esClusterNames)))]
	clusterName := configString(target.Config, "cluster_name", defaultCluster)
	nodeName := personaHostnameFromPool(seed, "es-node", esNodePrefixes)
	uuidRaw := make([]byte, 16)
	for i := range uuidRaw {
		uuidRaw[i] = byte(personaSeedUint64(seed, fmt.Sprintf("es-uuid-%d", i)))
	}
	clusterUUID := base64.RawURLEncoding.EncodeToString(uuidRaw)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		reqSink := sinkForRequest(r, sink)
		r, body := readEvidence(w, r, maxElasticsearchBody)
		if r == nil {
			return
		}
		src, dst := endpoint(remoteAddr(r.RemoteAddr)), endpoint(localAddr(r.Context()))
		rawRequest, bodyBase64 := httpRequestSnapshot(r, body, false)
		payload := map[string]any{
			"method": r.Method, "path": r.URL.RequestURI(), "user_agent": r.UserAgent(),
			"content_type": r.Header.Get("Content-Type"), "headers": r.Header, "body": string(body), "raw_request": rawRequest,
		}
		if bodyBase64 != "" {
			payload["body"] = "[binary body]"
			payload["body_base64"] = bodyBase64
		}
		reqSink(protocol.NewEvent("elasticsearch.request", src, dst, payload, "database", "http"))
		if username, password, ok := r.BasicAuth(); ok {
			reqSink(protocol.NewEvent("elasticsearch.credential", src, dst, map[string]any{
				"username": username, "password": password, "path": r.URL.Path,
			}, "credential"))
		}
		w.Header().Set("X-Elastic-Product", "Elasticsearch")
		cleaned := canonicalRoutePath(r.URL.Path)
		if strings.HasPrefix(cleaned, "/_cat/indices") && !strings.EqualFold(r.URL.Query().Get("format"), "json") {
			w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, elasticsearchCatIndicesText(seed, time.Now().UTC(), r.URL.Query().Has("v")))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		status, response := elasticsearchResponseSeeded(clusterName, nodeName, clusterUUID, seed, r.Method, r.URL.Path, time.Now().UTC())
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(response)
	})
	s.startHTTP(ctx, listener, handler, maxElasticsearchBody)
	return nil
}

type esIndexMeta struct {
	Health   string
	Status   string
	Index    string
	UUID     string
	Pri      string
	Rep      string
	Docs     int
	Deleted  int
	Store    string
	PriStore string
}

func elasticsearchSeededIndices(seed string, now time.Time) []esIndexMeta {
	ym := now.UTC().Format("2006.01")
	makeUUID := func(tag string) string {
		raw := make([]byte, 16)
		for i := range raw {
			raw[i] = byte(personaSeedUint64(seed, fmt.Sprintf("es-idx-%s-%d", tag, i)))
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	docs1 := 18400 + int(personaSeedUint64(seed, "es-d1")%95000)
	docs2 := 4200 + int(personaSeedUint64(seed, "es-d2")%24000)
	docs3 := 950 + int(personaSeedUint64(seed, "es-d3")%8000)
	mb1 := 12 + int(personaSeedUint64(seed, "es-s1")%85)
	mb2 := 4 + int(personaSeedUint64(seed, "es-s2")%32)
	mb3 := 2 + int(personaSeedUint64(seed, "es-s3")%14)
	return []esIndexMeta{
		{Health: "green", Status: "open", Index: "app-logs-" + ym, UUID: makeUUID("app"), Pri: "2", Rep: "1", Docs: docs1, Deleted: 12, Store: fmt.Sprintf("%.1fmb", float64(mb1)*2), PriStore: fmt.Sprintf("%.1fmb", float64(mb1))},
		{Health: "green", Status: "open", Index: "metrics-edge-" + ym, UUID: makeUUID("metrics"), Pri: "1", Rep: "1", Docs: docs2, Deleted: 0, Store: fmt.Sprintf("%.1fmb", float64(mb2)*2), PriStore: fmt.Sprintf("%.1fmb", float64(mb2))},
		{Health: "green", Status: "open", Index: "audit-events-" + ym, UUID: makeUUID("audit"), Pri: "1", Rep: "1", Docs: docs3, Deleted: 0, Store: fmt.Sprintf("%.1fmb", float64(mb3)*2), PriStore: fmt.Sprintf("%.1fmb", float64(mb3))},
	}
}

func elasticsearchCatIndicesText(seed string, now time.Time, verbose bool) string {
	rows := elasticsearchSeededIndices(seed, now)
	var b strings.Builder
	if verbose {
		b.WriteString("health status index                    uuid                   pri rep docs.count docs.deleted store.size pri.store.size\n")
	}
	for _, row := range rows {
		fmt.Fprintf(&b, "%-6s %-6s %-24s %-22s %3s %3s %10d %12d %10s %14s\n",
			row.Health, row.Status, row.Index, row.UUID, row.Pri, row.Rep, row.Docs, row.Deleted, row.Store, row.PriStore)
	}
	return b.String()
}

func elasticsearchSeededNodes(nodeName, seed string) map[string]any {
	o2 := 16 + int(personaSeedUint64(seed, "es-ip-o2")%16)
	o3 := 1 + int(personaSeedUint64(seed, "es-ip-o3")%200)
	baseO4 := 10 + int(personaSeedUint64(seed, "es-ip-o4")%200)
	nodes := make(map[string]any, 3)
	roleSets := [][]string{
		{"data", "data_content", "ingest", "master"},
		{"data", "data_content", "ingest", "master"},
		{"data", "data_content", "master"},
	}
	for i := range 3 {
		idRaw := make([]byte, 16)
		for j := range idRaw {
			idRaw[j] = byte(personaSeedUint64(seed, fmt.Sprintf("es-nid-%d-%d", i, j)))
		}
		nodeID := base64.RawURLEncoding.EncodeToString(idRaw)
		name := nodeName
		if i > 0 {
			name = fmt.Sprintf("%s-%02d", strings.TrimSuffix(nodeName, "-01"), i+1)
		}
		ip := fmt.Sprintf("172.%d.%d.%d", o2, o3, baseO4+i)
		nodes[nodeID] = map[string]any{
			"name":              name,
			"transport_address": fmt.Sprintf("%s:9300", ip),
			"host":              ip,
			"ip":                ip,
			"version":           "8.12.2",
			"build_flavor":      "default",
			"build_type":        "tar",
			"roles":             roleSets[i],
			"http": map[string]any{
				"bound_address":   []string{fmt.Sprintf("%s:9200", ip)},
				"publish_address": fmt.Sprintf("%s:9200", ip),
			},
			"os": map[string]any{
				"name": "Linux",
				"arch": "amd64",
			},
			"jvm": map[string]any{
				"version": "21.0.2",
			},
		}
	}
	return nodes
}

func elasticsearchResponseSeeded(clusterName, nodeName, clusterUUID, seed, method, path string, now time.Time) (int, map[string]any) {
	cleaned := canonicalRoutePath(path)
	switch {
	case cleaned == "/":
		return http.StatusOK, map[string]any{
			"name": nodeName, "cluster_name": clusterName, "cluster_uuid": clusterUUID,
			"version": map[string]any{"number": "8.12.2", "build_flavor": "default", "build_type": "tar", "lucene_version": "9.9.2"},
			"tagline": "You Know, for Search",
		}
	case cleaned == "/_cluster/health":
		return http.StatusOK, map[string]any{
			"cluster_name": clusterName, "status": "green", "timed_out": false,
			"number_of_nodes": 3, "number_of_data_nodes": 3, "active_primary_shards": 12,
			"active_shards": 24, "unassigned_shards": 0,
		}
	case strings.HasPrefix(cleaned, "/_cat/indices"):
		rows := elasticsearchSeededIndices(seed, now)
		items := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			items = append(items, map[string]any{
				"health": row.Health, "status": row.Status, "index": row.Index, "uuid": row.UUID,
				"pri": row.Pri, "rep": row.Rep, "docs.count": fmt.Sprintf("%d", row.Docs),
				"docs.deleted": fmt.Sprintf("%d", row.Deleted), "store.size": row.Store, "pri.store.size": row.PriStore,
			})
		}
		return http.StatusOK, map[string]any{"indices": items}
	case cleaned == "/_nodes" || strings.HasPrefix(cleaned, "/_nodes/"):
		return http.StatusOK, map[string]any{
			"cluster_name": clusterName,
			"_nodes":       map[string]any{"total": 3, "successful": 3, "failed": 0},
			"nodes":        elasticsearchSeededNodes(nodeName, seed),
		}
	default:
		reason := fmt.Sprintf("no handler found for uri [%s] and method [%s]", path, method)
		return http.StatusNotFound, map[string]any{
			"error": map[string]any{
				"root_cause": []map[string]any{{"type": "resource_not_found_exception", "reason": reason}},
				"type":       "resource_not_found_exception",
				"reason":     reason,
			},
			"status": http.StatusNotFound,
		}
	}
}

func elasticsearchResponse(clusterName, path string) map[string]any {
	_, body := elasticsearchResponseSeeded(clusterName, "es-node-01", "dGVzdC11dWlkLTAwMDAwMQ", "default-es", http.MethodGet, path, time.Now().UTC())
	return body
}
