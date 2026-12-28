package store

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/pots"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestAIDefenseServiceSchema(t *testing.T) {
	webServices := []string{
		"http", "https", "web-template", "tomcat",
		"k8s-apiserver", "docker-registry", "spring-actuator", "nacos", "xxl-job", "minio-console",
		"ollama", "vllm-gateway", "dify", "langflow", "harbor", "etcd", "consul", "vault",
		"grafana", "prometheus", "rabbitmq", "activemq", "sonarqube", "nexus", "keycloak", "fortigate-sslvpn",
	}
	for _, code := range append(webServices, "ssh", "redis") {
		var schema struct {
			Properties map[string]map[string]any `json:"properties"`
		}
		if err := json.Unmarshal(potServiceSchema(code), &schema); err != nil {
			t.Fatal(err)
		}
		defense, exists := schema.Properties["ai_defense"]
		want := code != "ssh" && code != "redis"
		if exists != want || exists && (defense["type"] != "boolean" || defense["default"] != false) {
			t.Fatalf("%s: unexpected ai_defense schema: %v", code, defense)
		}
		if IsWebPotService(code) != want {
			t.Fatalf("IsWebPotService(%q) = %v, want %v", code, IsWebPotService(code), want)
		}
	}
}

func TestPotServiceCatalogContract(t *testing.T) {
	seeds := potServiceSeeds()
	if len(seeds) != 125 {
		t.Fatalf("pot service catalog contains %d services, want 125; update the product count deliberately", len(seeds))
	}
	retired := map[string]struct{}{
		"cisco-router": {}, "huawei-switch": {}, "h3c-switch": {}, "mikrotik": {},
		"upnp": {}, "dubbo": {}, "rocketmq": {}, "cassandra": {},
	}
	seen := make(map[string]struct{}, len(seeds))
	for _, seed := range seeds {
		if seed.code == "" || seed.name == "" || seed.category == "" || seed.port < 1 || seed.port > 65535 {
			t.Fatalf("invalid pot service catalog entry: %#v", seed)
		}
		if seed.protocol != "tcp" && seed.protocol != "udp" {
			t.Fatalf("service %s has invalid protocol %q", seed.code, seed.protocol)
		}
		if _, exists := seen[seed.code]; exists {
			t.Fatalf("duplicate pot service code %q", seed.code)
		}
		if _, isRetired := retired[seed.code]; isRetired {
			t.Fatalf("retired phantom service %q must not be seeded", seed.code)
		}
		seen[seed.code] = struct{}{}
	}
}

func TestAgentSupportedPotsExistInServiceCatalog(t *testing.T) {
	catalog := make(map[string]struct{}, len(potServiceSeeds()))
	for _, seed := range potServiceSeeds() {
		catalog[seed.code] = struct{}{}
	}
	templateRoot := filepath.Join("..", "..", "honeypot-templates-server", "services")
	supported := pots.SupportedCodesAt(templateRoot)
	if len(supported) != 125 {
		t.Fatalf("Agent service coverage is %d services, want 125 with the supplied resource pack", len(supported))
	}
	if len(supported) != len(catalog) {
		t.Fatalf("Agent coverage (%d) != catalog (%d); expected exact parity", len(supported), len(catalog))
	}
	for _, code := range supported {
		if _, exists := catalog[code]; !exists {
			t.Errorf("Agent supports %q but the service catalog does not contain it", code)
		}
	}
}

func TestGeneratedWebProfilesAreNotCurrentCatalogServices(t *testing.T) {
	for _, code := range []string{"kingdee", "apache", "phpmyadmin", "edr", "fanwei-oa"} {
		if IsCurrentPotService(code) {
			t.Errorf("retired generated Web profile %q remains current", code)
		}
	}
	for _, code := range []string{"tomcat", "phpadmin", "edr-sangfor", "oa-tongda", "synology-nas"} {
		if !IsCurrentPotService(code) {
			t.Errorf("Web resource Web service %q is missing", code)
		}
	}
}

func TestSeedPotServicesCleansLegacyDescriptionsAndUpgradesWebDepth(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&PotService{}); err != nil {
		t.Fatal(err)
	}
	legacy := PotService{
		Code: "legacy-web", Name: "旧版 Web 门户", Category: "Web服务器", Protocol: "tcp",
		DefaultPort: 8088, Depth: "低交互", Description: "直接使用 honeypot-templates-server 原始资源模拟 旧版 Web 门户",
	}
	if err := db.Create(&legacy).Error; err != nil {
		t.Fatal(err)
	}
	if err := seedPotServices(db); err != nil {
		t.Fatal(err)
	}
	var refreshedLegacy PotService
	if err := db.First(&refreshedLegacy, "code = ?", "legacy-web").Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(refreshedLegacy.Description, "honeypot-templates-server") {
		t.Fatalf("legacy description was not cleaned: %q", refreshedLegacy.Description)
	}
	var oa PotService
	if err := db.First(&oa, "code = ?", "oa-tongda").Error; err != nil {
		t.Fatal(err)
	}
	if oa.Depth != "中交互" || strings.Contains(oa.Description, "honeypot-templates-server") {
		t.Fatalf("unexpected seeded oa-tongda: depth=%q desc=%q", oa.Depth, oa.Description)
	}
}
