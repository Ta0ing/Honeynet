package pots

import "sort"

// Service codes for the 16 Pure-Go enterprise, AI, cloud-native,
// observability, message-queue, DevSecOps, IAM/SSO, and SSL-VPN personas.
const (
	ServiceOllama          = "ollama"
	ServiceVLLMGateway     = "vllm-gateway"
	ServiceDify            = "dify"
	ServiceLangflow        = "langflow"
	ServiceHarbor          = "harbor"
	ServiceEtcd            = "etcd"
	ServiceConsul          = "consul"
	ServiceVault           = "vault"
	ServiceGrafana         = "grafana"
	ServicePrometheus      = "prometheus"
	ServiceRabbitMQ        = "rabbitmq"
	ServiceActiveMQ        = "activemq"
	ServiceSonarQube       = "sonarqube"
	ServiceNexus           = "nexus"
	ServiceKeycloak        = "keycloak"
	ServiceFortiGateSSLVPN = "fortigate-sslvpn"
)

// EnterpriseEnvParam describes a typed configuration parameter supported by an
// enterprise persona, aligned with Honeynet's pot config map keys and
// structured env_schema contracts.
type EnterpriseEnvParam struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Description string   `json:"description"`
	Type        string   `json:"type"` // "text" | "number" | "boolean" | "select"
	Default     any      `json:"default,omitempty"`
	Options     []string `json:"options,omitempty"`
	Required    bool     `json:"required,omitempty"`
	Secret      bool     `json:"secret,omitempty"`
}

// EnterprisePersonaMeta captures catalog metadata, vulnerability surface notes,
// and typed configuration parameters for a Pure-Go enterprise persona.
type EnterprisePersonaMeta struct {
	Code               string               `json:"code"`
	Name               string               `json:"name"`
	Category           string               `json:"category"`
	DefaultPort        int                  `json:"default_port"`
	Protocol           string               `json:"protocol"`
	VulnerabilityNotes string               `json:"vulnerability_notes"`
	DefaultVersion     string               `json:"default_version"`
	DefaultServer      string               `json:"default_server,omitempty"`
	DefaultTLS         bool                 `json:"default_tls,omitempty"`
	EnvSchema          []EnterpriseEnvParam `json:"env_schema"`
}

func buildPersonaEnvSchema(defaultTitle, defaultVersion, defaultServer string, defaultTLS, withCanary bool) []EnterpriseEnvParam {
	params := []EnterpriseEnvParam{
		{
			Key:         "title",
			Label:       "Portal Title",
			Description: "Displayed product or portal title in HTML pages and metadata.",
			Type:        "text",
			Default:     defaultTitle,
		},
		{
			Key:         "version",
			Label:       "Reported Version",
			Description: "Simulated software version string exposed on version and health endpoints.",
			Type:        "text",
			Default:     defaultVersion,
		},
		{
			Key:         "server_header",
			Label:       "Server Header",
			Description: "Optional HTTP Server response header override (sanitized, CRLF-safe).",
			Type:        "text",
			Default:     defaultServer,
		},
		{
			Key:         "tls",
			Label:       "Enable TLS",
			Description: "Wrap listener with node TLS certificates or configured tls_profile.",
			Type:        "boolean",
			Default:     defaultTLS,
		},
		{
			Key:         "ai_defense",
			Label:       "AI Probe Defense",
			Description: "Observe and rate-limit repeated LLM/agent discovery and prompt override probes.",
			Type:        "boolean",
			Default:     false,
		},
	}
	if withCanary {
		params = append(params,
			EnterpriseEnvParam{
				Key:         "canary_host",
				Label:       "Canary Target Host",
				Description: "Internal decoy host surfaced in KV, target discovery, or model metadata.",
				Type:        "text",
				Default:     "",
			},
			EnterpriseEnvParam{
				Key:         "canary_username",
				Label:       "Canary Account",
				Description: "Synthetic service account name embedded alongside canary_host.",
				Type:        "text",
				Default:     "",
			},
			EnterpriseEnvParam{
				Key:         "canary_token",
				Label:       "Canary Decoy Token",
				Description: "Synthetic decoy credential/token placeholder for canary bait verification.",
				Type:        "text",
				Default:     "",
				Secret:      true,
			},
		)
	}
	return params
}

var enterprisePersonaRegistry = []EnterprisePersonaMeta{
	{
		Code:               ServiceOllama,
		Name:               "Ollama LLM API",
		Category:           "AI大模型",
		DefaultPort:        11434,
		Protocol:           "tcp",
		VulnerabilityNotes: "CVE-2024-37032 (Probllama path traversal / arbitrary model pull RCE); unauthenticated model enumeration, pull abuse & prompt injection",
		DefaultVersion:     "0.5.7",
		EnvSchema:          buildPersonaEnvSchema("Ollama", "0.5.7", "", false, true),
	},
	{
		Code:               ServiceVLLMGateway,
		Name:               "vLLM OpenAI Gateway",
		Category:           "AI大模型",
		DefaultPort:        8000,
		Protocol:           "tcp",
		VulnerabilityNotes: "Unauthenticated OpenAI-compatible inference gateway, Bearer/API key harvesting, metrics leak & prompt-override probing",
		DefaultVersion:     "0.6.4.post1",
		DefaultServer:      "uvicorn",
		EnvSchema:          buildPersonaEnvSchema("vLLM Inference Gateway", "0.6.4.post1", "uvicorn", false, false),
	},
	{
		Code:               ServiceDify,
		Name:               "Dify LLMOps 平台",
		Category:           "AI大模型",
		DefaultPort:        80,
		Protocol:           "tcp",
		VulnerabilityNotes: "CVE-2024-10256 / exposed LLMOps setup wizard, console credential brute-force & workflow API key harvesting",
		DefaultVersion:     "0.14.2",
		DefaultServer:      "gunicorn",
		EnvSchema:          buildPersonaEnvSchema("Dify", "0.14.2", "gunicorn", false, false),
	},
	{
		Code:               ServiceLangflow,
		Name:               "Langflow AI 编排平台",
		Category:           "AI大模型",
		DefaultPort:        7860,
		Protocol:           "tcp",
		VulnerabilityNotes: "CVE-2025-3248 (unauthenticated /api/v1/validate/code RCE probe), OAuth2 login brute-force & flow API key capture",
		DefaultVersion:     "1.1.1",
		DefaultServer:      "uvicorn",
		EnvSchema:          buildPersonaEnvSchema("Langflow", "1.1.1", "uvicorn", false, false),
	},
	{
		Code:               ServiceHarbor,
		Name:               "Harbor 镜像仓库",
		Category:           "云原生",
		DefaultPort:        80,
		Protocol:           "tcp",
		VulnerabilityNotes: "CVE-2019-16097 / CVE-2022-31672 (Harbor privilege escalation, project enumeration & OCI registry credential capture)",
		DefaultVersion:     "v2.11.1",
		EnvSchema:          buildPersonaEnvSchema("Harbor", "v2.11.1", "", false, false),
	},
	{
		Code:               ServiceEtcd,
		Name:               "etcd 分布式键值存储",
		Category:           "云原生",
		DefaultPort:        2379,
		Protocol:           "tcp",
		VulnerabilityNotes: "Unauthenticated etcd v3/v2 KV range dump exposing Kubernetes secrets, cluster config & auth credential brute-force",
		DefaultVersion:     "3.5.17",
		EnvSchema:          buildPersonaEnvSchema("etcd", "3.5.17", "", false, true),
	},
	{
		Code:               ServiceConsul,
		Name:               "HashiCorp Consul",
		Category:           "云原生",
		DefaultPort:        8500,
		Protocol:           "tcp",
		VulnerabilityNotes: "Exposed Consul Agent/Catalog/KV endpoints, ACL token capture & /v1/agent/service/register RCE vector reconnaissance",
		DefaultVersion:     "1.20.1",
		EnvSchema:          buildPersonaEnvSchema("Consul", "1.20.1", "", false, true),
	},
	{
		Code:               ServiceVault,
		Name:               "HashiCorp Vault",
		Category:           "云原生",
		DefaultPort:        8200,
		Protocol:           "tcp",
		VulnerabilityNotes: "Vault seal/health probing, X-Vault-Token / AppRole / Userpass credential capture & KVv2 secret path enumeration",
		DefaultVersion:     "1.18.2",
		EnvSchema:          buildPersonaEnvSchema("Vault", "1.18.2", "", false, true),
	},
	{
		Code:               ServiceGrafana,
		Name:               "Grafana 监控看板",
		Category:           "可观测性",
		DefaultPort:        3000,
		Protocol:           "tcp",
		VulnerabilityNotes: "CVE-2021-43798 (plugin path traversal), CVE-2023-3128 (auth bypass) & datasource credential probing",
		DefaultVersion:     "11.4.0",
		EnvSchema:          buildPersonaEnvSchema("Grafana", "11.4.0", "", false, false),
	},
	{
		Code:               ServicePrometheus,
		Name:               "Prometheus 时序监控",
		Category:           "可观测性",
		DefaultPort:        9090,
		Protocol:           "tcp",
		VulnerabilityNotes: "Unauthenticated Prometheus TSDB query, /api/v1/targets internal topology recon & /metrics Canary target leak",
		DefaultVersion:     "2.55.1",
		EnvSchema:          buildPersonaEnvSchema("Prometheus", "2.55.1", "", false, true),
	},
	{
		Code:               ServiceRabbitMQ,
		Name:               "RabbitMQ 管理控制台",
		Category:           "数据库/中间件",
		DefaultPort:        15672,
		Protocol:           "tcp",
		VulnerabilityNotes: "Default guest/guest management brute-force, AMQP vhost/queue enumeration & HTTP Basic credential capture",
		DefaultVersion:     "3.13.7",
		DefaultServer:      "Cowboy",
		EnvSchema:          buildPersonaEnvSchema("RabbitMQ Management", "3.13.7", "Cowboy", false, false),
	},
	{
		Code:               ServiceActiveMQ,
		Name:               "Apache ActiveMQ 控制台",
		Category:           "数据库/中间件",
		DefaultPort:        8161,
		Protocol:           "tcp",
		VulnerabilityNotes: "CVE-2023-46604 (OpenWire RCE ecosystem), CVE-2022-41678 (Jolokia MBean RCE via /api/jolokia) & Web Console Basic auth capture",
		DefaultVersion:     "5.18.6",
		DefaultServer:      "Jetty(9.4.53.v20231009)",
		EnvSchema:          buildPersonaEnvSchema("Apache ActiveMQ", "5.18.6", "Jetty(9.4.53.v20231009)", false, false),
	},
	{
		Code:               ServiceSonarQube,
		Name:               "SonarQube 代码审计平台",
		Category:           "运维平台",
		DefaultPort:        9000,
		Protocol:           "tcp",
		VulnerabilityNotes: "CVE-2020-27986 (unauthenticated source/settings disclosure), project search recon & token/login credential capture",
		DefaultVersion:     "10.7.0.96327",
		EnvSchema:          buildPersonaEnvSchema("SonarQube", "10.7.0.96327", "", false, false),
	},
	{
		Code:               ServiceNexus,
		Name:               "Sonatype Nexus Repository",
		Category:           "运维平台",
		DefaultPort:        8081,
		Protocol:           "tcp",
		VulnerabilityNotes: "CVE-2019-7238 (JEXL RCE), CVE-2020-10199/10204 & CVE-2024-4956 (path traversal & repository credential capture)",
		DefaultVersion:     "3.68.1-02",
		DefaultServer:      "Nexus/3.68.1-02 (OSS)",
		EnvSchema:          buildPersonaEnvSchema("Sonatype Nexus Repository", "3.68.1-02", "Nexus/3.68.1-02 (OSS)", false, false),
	},
	{
		Code:               ServiceKeycloak,
		Name:               "Keycloak 统一身份认证",
		Category:           "身份认证",
		DefaultPort:        8080,
		Protocol:           "tcp",
		VulnerabilityNotes: "OIDC discovery enumeration, OAuth2 password/client_credentials secret harvesting & CVE-2023-6927 admin console probing",
		DefaultVersion:     "26.0.7",
		EnvSchema:          buildPersonaEnvSchema("Keycloak", "26.0.7", "", false, false),
	},
	{
		Code:               ServiceFortiGateSSLVPN,
		Name:               "FortiGate SSL-VPN",
		Category:           "安全产品",
		DefaultPort:        443,
		Protocol:           "tcp",
		VulnerabilityNotes: "CVE-2023-27997 (XORtigate heap overflow), CVE-2024-21762 (out-of-bound write) & CVE-2018-13379 (SSL-VPN path traversal / credential capture)",
		DefaultVersion:     "7.2.8",
		DefaultServer:      "xxxxxxxx-xxxxx",
		DefaultTLS:         true,
		EnvSchema:          buildPersonaEnvSchema("SSL-VPN Portal", "7.2.8", "xxxxxxxx-xxxxx", true, false),
	},
}

var (
	enterprisePersonaByCode = func() map[string]EnterprisePersonaMeta {
		out := make(map[string]EnterprisePersonaMeta, len(enterprisePersonaRegistry))
		for _, meta := range enterprisePersonaRegistry {
			out[meta.Code] = meta
		}
		return out
	}()

	wave7EnterprisePersonaSet = func() map[string]struct{} {
		out := make(map[string]struct{}, len(enterprisePersonaRegistry))
		for _, meta := range enterprisePersonaRegistry {
			out[meta.Code] = struct{}{}
		}
		return out
	}()
)

func cloneEnterprisePersonaMeta(meta EnterprisePersonaMeta) EnterprisePersonaMeta {
	copied := meta
	if len(meta.EnvSchema) > 0 {
		copied.EnvSchema = make([]EnterpriseEnvParam, len(meta.EnvSchema))
		for i, param := range meta.EnvSchema {
			copied.EnvSchema[i] = param
			if len(param.Options) > 0 {
				copied.EnvSchema[i].Options = append([]string(nil), param.Options...)
			}
		}
	}
	return copied
}

// EnterprisePersonaCatalog returns defensive copies of metadata and typed
// env_schema descriptors for all 16 Pure-Go Wave 7B-1 enterprise personas.
func EnterprisePersonaCatalog() []EnterprisePersonaMeta {
	out := make([]EnterprisePersonaMeta, 0, len(enterprisePersonaRegistry))
	for _, meta := range enterprisePersonaRegistry {
		out = append(out, cloneEnterprisePersonaMeta(meta))
	}
	return out
}

// LookupEnterprisePersonaMeta returns catalog metadata for a single enterprise persona.
func LookupEnterprisePersonaMeta(code string) (EnterprisePersonaMeta, bool) {
	meta, ok := enterprisePersonaByCode[code]
	if !ok {
		return EnterprisePersonaMeta{}, false
	}
	return cloneEnterprisePersonaMeta(meta), true
}

// EnterprisePersonaCodes returns the sorted list of the 16 Pure-Go enterprise
// persona service codes.
func EnterprisePersonaCodes() []string {
	codes := make([]string, 0, len(enterprisePersonaRegistry))
	for _, meta := range enterprisePersonaRegistry {
		codes = append(codes, meta.Code)
	}
	sort.Strings(codes)
	return codes
}
