package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type personaPotTemplate struct {
	ServiceCode string         `json:"service_code"`
	Name        string         `json:"name"`
	Port        int            `json:"port"`
	Config      map[string]any `json:"config"`
}

type personaDecoyTemplate struct {
	Type            string `json:"type"`
	Name            string `json:"name"`
	DefaultPath     string `json:"default_path"`
	CanaryTokenKind string `json:"canary_token_kind"`
}

type hostPersonaProfile struct {
	ID                string                 `json:"id"`
	Name              string                 `json:"name"`
	OSFamily          string                 `json:"os_family"`
	Description       string                 `json:"description"`
	TLSProfile        string                 `json:"tls_profile"`
	SSHBanner         string                 `json:"ssh_banner,omitempty"`
	RecommendedPots   []personaPotTemplate   `json:"recommended_pots"`
	RecommendedDecoys []personaDecoyTemplate `json:"recommended_decoys"`
}

func builtinHostPersonas() []hostPersonaProfile {
	return []hostPersonaProfile{
		{
			ID:          protocol.PersonaWindowsDomain,
			Name:        "Windows 域控与办公服务器",
			OSFamily:    "windows",
			Description: "模拟 Windows Server 2022 域成员/应用主机，统一呈现 IIS 10.0 TLS 指纹、SMB/RDP/LDAP/MSSQL 与 Windows OpenSSH 9.5 协议特征",
			TLSProfile:  protocol.TLSProfileIISWindows,
			SSHBanner:   "SSH-2.0-OpenSSH_for_Windows_9.5",
			RecommendedPots: []personaPotTemplate{
				{
					ServiceCode: "https",
					Name:        "iis-corp-portal",
					Port:        443,
					Config: map[string]any{
						protocol.PotConfigTLSProfile:      protocol.TLSProfileIISWindows,
						protocol.PotConfigServerHeader:    "Microsoft-IIS/10.0",
						protocol.PotConfigStatefulSandbox: true,
					},
				},
				{
					ServiceCode: "smb",
					Name:        "smb-sysvol",
					Port:        445,
					Config:      map[string]any{protocol.PotConfigStatefulSandbox: true},
				},
				{
					ServiceCode: "rdp",
					Name:        "rdp-termserv",
					Port:        3389,
					Config:      map[string]any{protocol.PotConfigStatefulSandbox: true},
				},
				{
					ServiceCode: "ldap",
					Name:        "ldap-ad-directory",
					Port:        389,
					Config:      map[string]any{protocol.PotConfigStatefulSandbox: true},
				},
				{
					ServiceCode: "ssh",
					Name:        "win-openssh",
					Port:        22,
					Config: map[string]any{
						protocol.PotConfigSSHBanner:       "SSH-2.0-OpenSSH_for_Windows_9.5",
						protocol.PotConfigStatefulSandbox: true,
					},
				},
			},
			RecommendedDecoys: []personaDecoyTemplate{
				{
					Type:            "rdp_profile",
					Name:            "corp-domain-jump.rdp",
					DefaultPath:     "/tmp/honeynet-decoy/corp-domain-jump.rdp",
					CanaryTokenKind: "password",
				},
			},
		},
		{
			ID:          protocol.PersonaLinuxApp,
			Name:        "Linux 业务应用节点",
			OSFamily:    "linux",
			Description: "模拟 Ubuntu 24.04 LTS 微服务应用主机，搭配 OpenSSH 9.6、Nginx TLS 1.3 现代反向代理与独立会话 Redis/PostgreSQL 沙箱",
			TLSProfile:  protocol.TLSProfileNginxModern,
			SSHBanner:   "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
			RecommendedPots: []personaPotTemplate{
				{
					ServiceCode: "ssh",
					Name:        "ssh-ubuntu-app",
					Port:        22,
					Config: map[string]any{
						protocol.PotConfigSSHBanner:       "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
						protocol.PotConfigStatefulSandbox: true,
					},
				},
				{
					ServiceCode: "https",
					Name:        "nginx-app-gateway",
					Port:        443,
					Config: map[string]any{
						protocol.PotConfigTLSProfile:      protocol.TLSProfileNginxModern,
						protocol.PotConfigServerHeader:    "nginx/1.24.0",
						protocol.PotConfigStatefulSandbox: true,
					},
				},
				{
					ServiceCode: "redis",
					Name:        "redis-session-cache",
					Port:        6379,
					Config:      map[string]any{protocol.PotConfigStatefulSandbox: true},
				},
				{
					ServiceCode: "postgresql",
					Name:        "postgres-primary",
					Port:        5432,
					Config:      map[string]any{protocol.PotConfigStatefulSandbox: true},
				},
			},
			RecommendedDecoys: []personaDecoyTemplate{
				{
					Type:            "env",
					Name:            "app-prod-dotenv",
					DefaultPath:     "/tmp/honeynet-decoy/.env",
					CanaryTokenKind: "db_password",
				},
			},
		},
		{
			ID:          protocol.PersonaK8sWorker,
			Name:        "Kubernetes 容器工作节点",
			OSFamily:    "linux",
			Description: "模拟 Debian 12 K8s Worker 与 Java 企业中间件网关，统一呈现 Tomcat/Java TLS 套件、Kubelet/API 端口与状态化缓存特征",
			TLSProfile:  protocol.TLSProfileTomcatJava,
			SSHBanner:   "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
			RecommendedPots: []personaPotTemplate{
				{
					ServiceCode: "ssh",
					Name:        "ssh-k8s-worker",
					Port:        22,
					Config: map[string]any{
						protocol.PotConfigSSHBanner:       "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
						protocol.PotConfigStatefulSandbox: true,
					},
				},
				{
					ServiceCode: "https",
					Name:        "k8s-ingress-java",
					Port:        6443,
					Config: map[string]any{
						protocol.PotConfigTLSProfile:      protocol.TLSProfileTomcatJava,
						protocol.PotConfigServerHeader:    "Apache-Coyote/1.1",
						protocol.PotConfigStatefulSandbox: true,
					},
				},
				{
					ServiceCode: "http",
					Name:        "kubelet-readonly",
					Port:        10255,
					Config: map[string]any{
						protocol.PotConfigServerHeader:    "nginx/1.24.0",
						protocol.PotConfigStatefulSandbox: true,
					},
				},
				{
					ServiceCode: "redis",
					Name:        "k8s-redis-state",
					Port:        6379,
					Config:      map[string]any{protocol.PotConfigStatefulSandbox: true},
				},
			},
			RecommendedDecoys: []personaDecoyTemplate{
				{
					Type:            "kubeconfig",
					Name:            "cluster-admin-kubeconfig",
					DefaultPath:     "/tmp/honeynet-decoy/kubeconfig",
					CanaryTokenKind: "kube_token",
				},
			},
		},
		{
			ID:          protocol.PersonaEdgeAppliance,
			Name:        "边界安全网关设备",
			OSFamily:    "appliance",
			Description: "模拟传统嵌入式 SSL VPN / 防火墙管理面，呈现 HTTP/1.1 传统固件 TLS 套件、Dropbear SSH 与嵌入式 Telnet 控制台特征",
			TLSProfile:  protocol.TLSProfileApplianceLegacy,
			SSHBanner:   "SSH-2.0-dropbear_2022.83",
			RecommendedPots: []personaPotTemplate{
				{
					ServiceCode: "https",
					Name:        "edge-vpn-console",
					Port:        443,
					Config: map[string]any{
						protocol.PotConfigTLSProfile:      protocol.TLSProfileApplianceLegacy,
						protocol.PotConfigServerHeader:    "WebServer/1.0",
						protocol.PotConfigStatefulSandbox: true,
					},
				},
				{
					ServiceCode: "ssh",
					Name:        "edge-dropbear-mgmt",
					Port:        22,
					Config: map[string]any{
						protocol.PotConfigSSHBanner:       "SSH-2.0-dropbear_2022.83",
						protocol.PotConfigStatefulSandbox: true,
					},
				},
				{
					ServiceCode: "telnet",
					Name:        "edge-cli-telnet",
					Port:        23,
					Config:      map[string]any{protocol.PotConfigStatefulSandbox: true},
				},
			},
			RecommendedDecoys: []personaDecoyTemplate{
				{
					Type:            "ssh_config",
					Name:            "ops-bastion-ssh-config",
					DefaultPath:     "/tmp/honeynet-decoy/ssh_config",
					CanaryTokenKind: "ssh_key",
				},
			},
		},
		{
			ID:          protocol.PersonaIndustrialGateway,
			Name:        "工控 PLC 与采集网关",
			OSFamily:    "industrial",
			Description: "模拟工业现场 Siemens S7 / Modbus TCP 协议转换网关与嵌入式 Web 诊断面，保持工控与嵌入式固件指纹高度一致",
			TLSProfile:  protocol.TLSProfileApplianceLegacy,
			SSHBanner:   "SSH-2.0-dropbear_2020.81",
			RecommendedPots: []personaPotTemplate{
				{
					ServiceCode: "modbus",
					Name:        "plc-modbus-tcp",
					Port:        502,
					Config:      map[string]any{protocol.PotConfigStatefulSandbox: true},
				},
				{
					ServiceCode: "s7comm",
					Name:        "siemens-s7-rack0",
					Port:        102,
					Config:      map[string]any{protocol.PotConfigStatefulSandbox: true},
				},
				{
					ServiceCode: "https",
					Name:        "scada-diag-https",
					Port:        443,
					Config: map[string]any{
						protocol.PotConfigTLSProfile:      protocol.TLSProfileApplianceLegacy,
						protocol.PotConfigServerHeader:    "WebServer/1.0",
						protocol.PotConfigStatefulSandbox: true,
					},
				},
				{
					ServiceCode: "telnet",
					Name:        "rtu-maint-telnet",
					Port:        23,
					Config:      map[string]any{protocol.PotConfigStatefulSandbox: true},
				},
			},
			RecommendedDecoys: []personaDecoyTemplate{
				{
					Type:            "db_profile",
					Name:            "historian-db.ini",
					DefaultPath:     "/tmp/honeynet-decoy/historian-db.ini",
					CanaryTokenKind: "db_password",
				},
			},
		},
		{
			ID:          "ai-gpu-inference-node",
			Name:        "AI GPU 推理与 LLMOps 节点",
			OSFamily:    "linux",
			Description: "模拟 Ubuntu AI 推理主机，统一部署 Ollama、vLLM 网关、Dify 与 Langflow 编排平台及 SSH 运维面",
			TLSProfile:  protocol.TLSProfileNginxModern,
			SSHBanner:   "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
			RecommendedPots: []personaPotTemplate{
				{ServiceCode: "ollama", Name: "ollama-api", Port: 11434, Config: map[string]any{}},
				{ServiceCode: "vllm-gateway", Name: "vllm-openai-gw", Port: 8000, Config: map[string]any{}},
				{ServiceCode: "dify", Name: "dify-llmops", Port: 80, Config: map[string]any{}},
				{ServiceCode: "langflow", Name: "langflow-studio", Port: 7860, Config: map[string]any{}},
				{ServiceCode: "ssh", Name: "gpu-node-ssh", Port: 22, Config: map[string]any{protocol.PotConfigSSHBanner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"}},
			},
			RecommendedDecoys: []personaDecoyTemplate{
				{
					Type:            "env",
					Name:            "llm-inference.env",
					DefaultPath:     "/tmp/honeynet-decoy/llm-inference.env",
					CanaryTokenKind: "api_token",
				},
			},
		},
		{
			ID:          "devsecops-cicd-bastion",
			Name:        "DevSecOps 与 CI/CD 堡垒节点",
			OSFamily:    "linux",
			Description: "模拟研发交付堡垒主机，聚合 SonarQube、Nexus 制品库、RabbitMQ、Vault 密钥中心与 OpenSSH 入口",
			TLSProfile:  protocol.TLSProfileNginxModern,
			SSHBanner:   "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
			RecommendedPots: []personaPotTemplate{
				{ServiceCode: "ssh", Name: "cicd-bastion-ssh", Port: 22, Config: map[string]any{protocol.PotConfigSSHBanner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"}},
				{ServiceCode: "sonarqube", Name: "sonarqube-sast", Port: 9000, Config: map[string]any{}},
				{ServiceCode: "nexus", Name: "nexus-artifacts", Port: 8081, Config: map[string]any{}},
				{ServiceCode: "rabbitmq", Name: "rabbitmq-mgmt", Port: 15672, Config: map[string]any{}},
				{ServiceCode: "vault", Name: "vault-secrets", Port: 8200, Config: map[string]any{}},
			},
			RecommendedDecoys: []personaDecoyTemplate{
				{
					Type:            "docker_config",
					Name:            "ci-docker-config.json",
					DefaultPath:     "/tmp/honeynet-decoy/docker_config.json",
					CanaryTokenKind: "api_token",
				},
			},
		},
		{
			ID:          "cloud-native-control-plane",
			Name:        "云原生控制面节点",
			OSFamily:    "linux",
			Description: "模拟 Kubernetes 控制面与可观测主机，协同呈现 API Server、etcd、Harbor 镜像仓、Prometheus 与 Grafana",
			TLSProfile:  protocol.TLSProfileTomcatJava,
			SSHBanner:   "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
			RecommendedPots: []personaPotTemplate{
				{ServiceCode: "k8s-apiserver", Name: "k8s-apiserver", Port: 6443, Config: map[string]any{protocol.PotConfigTLSProfile: protocol.TLSProfileTomcatJava}},
				{ServiceCode: "etcd", Name: "etcd-kv", Port: 2379, Config: map[string]any{}},
				{ServiceCode: "harbor", Name: "harbor-registry", Port: 80, Config: map[string]any{}},
				{ServiceCode: "prometheus", Name: "prometheus-tsdb", Port: 9090, Config: map[string]any{}},
				{ServiceCode: "grafana", Name: "grafana-dash", Port: 3000, Config: map[string]any{}},
				{ServiceCode: "ssh", Name: "cp-node-ssh", Port: 22, Config: map[string]any{protocol.PotConfigSSHBanner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"}},
			},
			RecommendedDecoys: []personaDecoyTemplate{
				{
					Type:            "kubeconfig",
					Name:            "cp-admin-kubeconfig",
					DefaultPath:     "/tmp/honeynet-decoy/cp-admin-kubeconfig",
					CanaryTokenKind: "kube_token",
				},
			},
		},
		{
			ID:          "enterprise-vpn-sso-gateway",
			Name:        "企业 VPN 与 SSO 身份网关",
			OSFamily:    "appliance",
			Description: "模拟边界 FortiGate SSL-VPN 与 Keycloak 统一身份认证及 LDAP 目录入口",
			TLSProfile:  protocol.TLSProfileApplianceLegacy,
			SSHBanner:   "SSH-2.0-dropbear_2022.83",
			RecommendedPots: []personaPotTemplate{
				{ServiceCode: "fortigate-sslvpn", Name: "fortigate-sslvpn", Port: 443, Config: map[string]any{protocol.PotConfigTLSProfile: protocol.TLSProfileApplianceLegacy}},
				{ServiceCode: "keycloak", Name: "keycloak-sso", Port: 8080, Config: map[string]any{}},
				{ServiceCode: "ldap", Name: "corp-ldap", Port: 389, Config: map[string]any{}},
				{ServiceCode: "ssh", Name: "vpn-mgmt-ssh", Port: 22, Config: map[string]any{protocol.PotConfigSSHBanner: "SSH-2.0-dropbear_2022.83"}},
			},
			RecommendedDecoys: []personaDecoyTemplate{
				{
					Type:            "aws_credentials",
					Name:            "sso-aws-credentials",
					DefaultPath:     "/tmp/honeynet-decoy/aws_credentials",
					CanaryTokenKind: "api_token",
				},
			},
		},
	}
}

func findHostPersona(id string) (hostPersonaProfile, bool) {
	id = strings.TrimSpace(id)
	for _, p := range builtinHostPersonas() {
		if p.ID == id {
			return p, true
		}
	}
	return hostPersonaProfile{}, false
}

func (a *API) personaRoutes(authed *gin.RouterGroup) {
	pg := authed.Group("/personas")
	pg.GET("", a.listPersonas)
	pg.POST("/apply", requireRoles("admin", "operator"), limitRequestBody(32<<10), a.applyPersona)
	pg.GET("/coherence", a.inspectPersonaCoherence)
}

func (a *API) listPersonas(c *gin.Context) {
	ok(c, gin.H{"items": builtinHostPersonas()})
}

type personaApplyInput struct {
	NodeID            string         `json:"node_id"`
	PersonaID         string         `json:"persona_id"`
	BindIP            string         `json:"bind_ip"`
	Bind              string         `json:"bind"`
	ReplaceExisting   bool           `json:"replace_existing"`
	AutoStart         *bool          `json:"auto_start"`
	DeployDecoys      bool           `json:"deploy_decoys"`
	CanaryTargetPotID string         `json:"canary_target_pot_id"`
	PortOverrides     map[string]int `json:"port_overrides"`
	DryRun            bool           `json:"dry_run"`
}

func (a *API) executePersonaApply(ctx context.Context, req personaApplyInput) (gin.H, int, string, string) {
	if strings.TrimSpace(req.NodeID) == "" || strings.TrimSpace(req.PersonaID) == "" {
		return nil, http.StatusBadRequest, "INVALID_ARGUMENT", "请指定目标节点与主机指纹配置"
	}
	persona, found := findHostPersona(req.PersonaID)
	if !found {
		return nil, http.StatusBadRequest, "INVALID_PERSONA", "未知的主机指纹配置标识"
	}

	rawBind := strings.TrimSpace(req.BindIP)
	if rawBind == "" {
		rawBind = strings.TrimSpace(req.Bind)
	}
	canonicalBind := ""
	if rawBind != "" && rawBind != "*" {
		addr, err := netip.ParseAddr(strings.Trim(rawBind, "[]"))
		if err != nil || !addr.IsValid() || addr.Is4In6() {
			return nil, http.StatusBadRequest, "INVALID_ARGUMENT", "bind_ip 须为有效的 IPv4/IPv6 地址"
		}
		if !addr.IsUnspecified() {
			canonicalBind = addr.WithZone("").String()
		}
	}

	db := a.db.WithContext(ctx).Session(&gorm.Session{Logger: logger.Discard})
	var node store.Node
	if err := db.First(&node, "id = ?", strings.TrimSpace(req.NodeID)).Error; err != nil {
		return nil, http.StatusNotFound, "NODE_NOT_FOUND", "目标节点不存在"
	}

	if req.CanaryTargetPotID != "" {
		var targetPot store.PotInstance
		if err := db.First(&targetPot, "id = ?", strings.TrimSpace(req.CanaryTargetPotID)).Error; err != nil {
			return nil, http.StatusNotFound, "POT_NOT_FOUND", "指定的目标蜜罐不存在"
		}
	}

	autoStart := true
	if req.AutoStart != nil {
		autoStart = *req.AutoStart
	}
	desiredStatus := "stopped"
	if autoStart {
		desiredStatus = "running"
	}

	type plannedPot struct {
		tpl    personaPotTemplate
		port   int
		cfgRaw datatypes.JSON
	}
	planned := make([]plannedPot, 0, len(persona.RecommendedPots))
	seenPorts := map[int]bool{}
	for _, tpl := range persona.RecommendedPots {
		known, supported := nodeSupportsService(node, tpl.ServiceCode)
		if !known {
			return nil, http.StatusConflict, "NODE_CAPABILITIES_UNKNOWN", "节点尚未上报服务能力，请先安装或升级 Agent 并等待其上线"
		}
		if !supported {
			return nil, http.StatusConflict, "SERVICE_UNSUPPORTED", "当前节点 Agent 不支持该蜜罐服务"
		}
		port := tpl.Port
		if override, ok := req.PortOverrides[tpl.ServiceCode]; ok {
			port = override
		}
		if port < 1 || port > 65535 {
			return nil, http.StatusBadRequest, "INVALID_PORT", fmt.Sprintf("服务 %s 端口 %d 超出 1-65535 范围", tpl.ServiceCode, port)
		}
		if seenPorts[port] {
			return nil, http.StatusConflict, "PORT_CONFLICT", fmt.Sprintf("主机指纹配置内部端口 %d 重复", port)
		}
		seenPorts[port] = true

		cfgMap := make(map[string]any, len(tpl.Config)+1)
		for k, v := range tpl.Config {
			cfgMap[k] = v
		}
		if canonicalBind != "" {
			cfgMap["bind"] = canonicalBind
		}
		rawCfg, _ := json.Marshal(cfgMap)
		cfgObj, err := normalizePotConfig(rawCfg)
		if err != nil {
			return nil, http.StatusBadRequest, "INVALID_CONFIG", "配置须为 32 KiB 以内的对象。bind 须为 IP，AI 开关须为布尔值，交互模型只可在节点本地配置"
		}
		if err := protocol.ValidateInteraction(tpl.ServiceCode, cfgObj); err != nil {
			return nil, http.StatusBadRequest, "INVALID_CONFIG", "开关须为布尔值。HTTP 或 HTTPS 需依次开启 AI 防御、动态业务交互和业务对话，模拟终端只适用于 SSH 或 Telnet"
		}
		encoded, err := json.Marshal(cfgObj)
		if err != nil {
			return nil, http.StatusBadRequest, "INVALID_CONFIG", "蜜罐配置必须为有效对象"
		}
		planned = append(planned, plannedPot{tpl: tpl, port: port, cfgRaw: datatypes.JSON(encoded)})
	}

	warnings := []string{}
	if nodeOS := strings.ToLower(strings.TrimSpace(node.OS)); nodeOS != "" {
		if persona.OSFamily == "windows" && nodeOS != "windows" {
			warnings = append(warnings, fmt.Sprintf("节点底层内核为 %s (TCP/IP 栈默认 TTL=64)，运行 Windows 指纹配置 (%s, 预期 TTL=128) 会产生系统内核特征与服务版本不一致；建议迁移至 Windows 节点或在独立空闲 IP 上配置出站 TTL=128 改写", node.OS, persona.ID))
		} else if persona.OSFamily == "linux" && nodeOS == "windows" {
			warnings = append(warnings, fmt.Sprintf("节点底层内核为 %s (TCP/IP 栈默认 TTL=128)，运行 Linux 指纹配置 (%s, 预期 TTL=64) 会产生系统内核特征与服务版本不一致；建议迁移至 Linux 节点", node.OS, persona.ID))
		}
	}

	var existingPots []store.PotInstance
	if err := db.Where("node_id = ?", node.ID).Find(&existingPots).Error; err != nil {
		return nil, http.StatusInternalServerError, "QUERY_FAILED", "查询节点现有蜜罐失败"
	}

	sameBindGroup := func(cfg datatypes.JSON) bool {
		addr, explicit := potExplicitBindAddr(cfg)
		if canonicalBind == "" {
			return !explicit
		}
		return explicit && addr.String() == canonicalBind
	}

	for _, pl := range planned {
		for _, peer := range existingPots {
			if sameBindGroup(peer.Config) && (req.ReplaceExisting || peer.ServiceCode == pl.tpl.ServiceCode) {
				continue
			}
			if peer.Port == pl.port && potsConflictOnBind(pl.cfgRaw, peer.Config) {
				return nil, http.StatusConflict, "PORT_CONFLICT", fmt.Sprintf("节点端口 %d 已被现有蜜罐 %s 占用", pl.port, peer.Name)
			}
		}
	}

	if req.DryRun {
		previewPots := make([]store.PotInstance, 0, len(planned))
		for _, pl := range planned {
			previewPots = append(previewPots, store.PotInstance{
				NodeID:        node.ID,
				ServiceCode:   pl.tpl.ServiceCode,
				Name:          pl.tpl.Name,
				Port:          pl.port,
				Config:        pl.cfgRaw,
				DesiredStatus: desiredStatus,
				ActualStatus:  "pending",
			})
		}
		item := evaluateBindGroupCoherence(node, canonicalBind, previewPots)
		return gin.H{
			"node_id":             node.ID,
			"persona_id":          persona.ID,
			"bind_ip":             canonicalBind,
			"dry_run":             true,
			"applied_pots":        previewPots,
			"applied_decoys":      []store.Decoy{},
			"created_breadcrumbs": []gin.H{},
			"coherence_score":     item.Score,
			"warnings":            warnings,
		}, http.StatusOK, "", ""
	}

	appliedPots := make([]store.PotInstance, 0, len(planned))
	appliedDecoys := []store.Decoy{}
	createdBreadcrumbs := []gin.H{}

	txErr := db.Transaction(func(tx *gorm.DB) error {
		for _, svcPl := range planned {
			_ = tx.FirstOrCreate(&store.PotService{Code: svcPl.tpl.ServiceCode, Name: svcPl.tpl.ServiceCode, DefaultPort: svcPl.port}, "code = ?", svcPl.tpl.ServiceCode).Error
		}
		if req.ReplaceExisting {
			for _, old := range existingPots {
				if sameBindGroup(old.Config) {
					if err := tx.Delete(&old).Error; err != nil {
						return err
					}
				}
			}
			existingPots = nil
		}

		for _, pl := range planned {
			var matchedExisting *store.PotInstance
			for i := range existingPots {
				if existingPots[i].ServiceCode == pl.tpl.ServiceCode && sameBindGroup(existingPots[i].Config) {
					matchedExisting = &existingPots[i]
					break
				}
			}
			if matchedExisting != nil {
				if err := tx.Model(matchedExisting).Updates(map[string]any{
					"name":           pl.tpl.Name,
					"port":           pl.port,
					"config":         pl.cfgRaw,
					"desired_status": desiredStatus,
					"actual_status":  "pending",
					"last_error":     "",
				}).Error; err != nil {
					return err
				}
				_ = tx.First(matchedExisting, "id = ?", matchedExisting.ID).Error
				appliedPots = append(appliedPots, *matchedExisting)
			} else {
				createdPot := store.PotInstance{
					Base:          store.NewBase(),
					NodeID:        node.ID,
					ServiceCode:   pl.tpl.ServiceCode,
					Name:          pl.tpl.Name,
					Port:          pl.port,
					Config:        pl.cfgRaw,
					DesiredStatus: desiredStatus,
					ActualStatus:  "pending",
				}
				if err := tx.Create(&createdPot).Error; err != nil {
					return err
				}
				appliedPots = append(appliedPots, createdPot)
			}
		}

		if err := store.AdvancePotRevision(tx, node.ID); err != nil {
			return err
		}

		if req.DeployDecoys {
			targetPotID := strings.TrimSpace(req.CanaryTargetPotID)
			if targetPotID == "" && len(appliedPots) > 0 {
				targetPotID = appliedPots[0].ID
			}
			createFlag := true
			for _, dTpl := range persona.RecommendedDecoys {
				bc, plainSecret, snippet, autoDecoy, errSt, errCode, _ := a.mintCanaryBreadcrumb(tx, createCanaryInput{
					Name:           dTpl.Name,
					TokenKind:      dTpl.CanaryTokenKind,
					TemplateFormat: dTpl.Type,
					SourceNodeID:   node.ID,
					DeployedPath:   dTpl.DefaultPath,
					CreateDecoy:    &createFlag,
					TargetPotID:    targetPotID,
				})
				if errSt != 0 {
					return fmt.Errorf("mint persona decoy: %s", errCode)
				}
				if autoDecoy != nil {
					cleanDecoy := *autoDecoy
					cleanDecoy.Config = redactDecoyConfigJSON(cleanDecoy.Config)
					appliedDecoys = append(appliedDecoys, cleanDecoy)
				}
				views := a.presentCanaryBreadcrumbs(tx, []store.CanaryBreadcrumb{bc})
				createdBreadcrumbs = append(createdBreadcrumbs, gin.H{
					"breadcrumb":       views[0],
					"plaintext_token":  plainSecret,
					"rendered_snippet": snippet,
				})
			}
		}
		return nil
	})
	if txErr != nil {
		return nil, http.StatusInternalServerError, "APPLY_FAILED", "应用主机指纹配置失败：" + txErr.Error()
	}

	if len(createdBreadcrumbs) > 0 {
		a.invalidateCanaryCache()
	}
	if a.agents != nil {
		_ = a.agents.SendPotApply(node.ID)
		if len(appliedDecoys) > 0 {
			_ = a.agents.SendDecoyApply(node.ID)
		}
	}

	eval := evaluateBindGroupCoherence(node, canonicalBind, appliedPots)
	return gin.H{
		"node_id":             node.ID,
		"persona_id":          persona.ID,
		"bind_ip":             canonicalBind,
		"dry_run":             false,
		"applied_pots":        appliedPots,
		"applied_decoys":      appliedDecoys,
		"created_breadcrumbs": createdBreadcrumbs,
		"coherence_score":     eval.Score,
		"warnings":            warnings,
	}, http.StatusOK, "", ""
}

func (a *API) applyPersona(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req personaApplyInput
	if c.ShouldBindJSON(&req) != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "请指定目标节点与主机指纹配置")
		return
	}
	res, st, code, msg := a.executePersonaApply(c.Request.Context(), req)
	if st != http.StatusOK {
		fail(c, st, code, msg)
		return
	}
	if !req.DryRun {
		pots, _ := res["applied_pots"].([]store.PotInstance)
		decoys, _ := res["applied_decoys"].([]store.Decoy)
		setAuditChange(c, "persona_apply", req.NodeID, nil, gin.H{"persona_id": req.PersonaID, "bind_ip": res["bind_ip"], "pots": len(pots), "decoys": len(decoys)})
	}
	ok(c, res)
}

type coherenceFinding struct {
	Code        string   `json:"code"`
	Severity    string   `json:"severity"`
	Message     string   `json:"message"`
	PotIDs      []string `json:"pot_ids"`
	Remediation string   `json:"remediation"`
}

type nodeCoherenceView struct {
	NodeID          string             `json:"node_id"`
	NodeName        string             `json:"node_name"`
	BindIP          string             `json:"bind_ip,omitempty"`
	NodeOS          string             `json:"node_os"`
	NetworkDomainID string             `json:"network_domain_id"`
	DetectedPersona string             `json:"detected_persona"`
	Status          string             `json:"status"`
	Score           int                `json:"score"`
	Findings        []coherenceFinding `json:"findings"`
}

func (a *API) inspectPersonaCoherence(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	now := time.Now().UTC()
	db := a.db.WithContext(c.Request.Context())

	nodeQuery := db.Model(&store.Node{}).Where("status <> ?", "revoked")
	if nid := strings.TrimSpace(c.Query("node_id")); nid != "" {
		nodeQuery = nodeQuery.Where("id = ?", nid)
	}
	if dFilter := queryDomainFilter(c); dFilter != "" {
		if dFilter == store.DefaultNetworkDomainID {
			nodeQuery = nodeQuery.Where("primary_domain_id = '' OR primary_domain_id = ?", dFilter)
		} else {
			nodeQuery = nodeQuery.Where("primary_domain_id = ?", dFilter)
		}
	}
	var nodes []store.Node
	if err := nodeQuery.Order("created_at ASC").Find(&nodes).Error; err != nil {
		fail(c, http.StatusServiceUnavailable, "COHERENCE_UNAVAILABLE", "节点指纹一致性检查暂不可用")
		return
	}

	nodeIDs := make([]string, 0, len(nodes))
	for _, n := range nodes {
		nodeIDs = append(nodeIDs, n.ID)
	}
	potsByNode := map[string][]store.PotInstance{}
	if len(nodeIDs) > 0 {
		var pots []store.PotInstance
		_ = db.Where("node_id IN ?", nodeIDs).Order("port ASC").Find(&pots).Error
		for _, p := range pots {
			potsByNode[p.NodeID] = append(potsByNode[p.NodeID], p)
		}
	}

	items := make([]nodeCoherenceView, 0, len(nodes))
	var coherentCount, warningCount, contradictoryCount, totalScore int

	for _, node := range nodes {
		allPots := potsByNode[node.ID]
		// Prefer running pots; fall back to all configured pots if none are running.
		active := make([]store.PotInstance, 0, len(allPots))
		for _, p := range allPots {
			if p.DesiredStatus == "running" {
				active = append(active, p)
			}
		}
		if len(active) == 0 {
			active = allPots
		}

		if len(active) == 0 {
			view := nodeCoherenceView{
				NodeID:          node.ID,
				NodeName:        node.Name,
				NodeOS:          node.OS,
				NetworkDomainID: store.EffectiveDomainID(node.PrimaryDomainID),
				DetectedPersona: "unconfigured",
				Status:          "coherent",
				Score:           100,
				Findings:        []coherenceFinding{},
			}
			items = append(items, view)
			coherentCount++
			totalScore += 100
			continue
		}

		// Group active pots by effective_bind_ip on this node. Wildcard-bound pots
		// (bind == "") share every IP on the node and therefore participate in each group!
		var wildcards []store.PotInstance
		byBind := map[string][]store.PotInstance{}
		for _, p := range active {
			if addr, explicit := potExplicitBindAddr(p.Config); explicit {
				byBind[addr.String()] = append(byBind[addr.String()], p)
			} else {
				wildcards = append(wildcards, p)
			}
		}

		var groupKeys []string
		if len(byBind) == 0 {
			groupKeys = []string{""}
			byBind[""] = wildcards
		} else {
			for k := range byBind {
				byBind[k] = append(byBind[k], wildcards...)
				groupKeys = append(groupKeys, k)
			}
			sort.Strings(groupKeys)
		}

		for _, bindKey := range groupKeys {
			view := evaluateBindGroupCoherence(node, bindKey, byBind[bindKey])
			items = append(items, view)
			totalScore += view.Score
			switch view.Status {
			case "contradictory":
				contradictoryCount++
			case "warning":
				warningCount++
			default:
				coherentCount++
			}
		}
	}

	avgScore := 100
	if len(items) > 0 {
		avgScore = int(math.Round(float64(totalScore) / float64(len(items))))
	}

	ok(c, gin.H{
		"summary": gin.H{
			"evaluated_nodes":     len(items),
			"coherent_nodes":      coherentCount,
			"warning_nodes":       warningCount,
			"contradictory_nodes": contradictoryCount,
			"average_score":       avgScore,
		},
		"items":       items,
		"observed_at": now,
	})
}

func evaluateBindGroupCoherence(node store.Node, bindIP string, pots []store.PotInstance) nodeCoherenceView {
	var windowsPots, linuxPots, industrialPots, appliancePots []string
	var unprofiledHTTPS, unprofiledSSH []string

	addUnique := func(slice *[]string, id string) {
		if id != "" && !slices.Contains(*slice, id) {
			*slice = append(*slice, id)
		}
	}

	for _, p := range pots {
		cfg := map[string]any{}
		if len(p.Config) > 0 {
			_ = json.Unmarshal(p.Config, &cfg)
		}
		tlsProf, _ := cfg[protocol.PotConfigTLSProfile].(string)
		sshBanner, _ := cfg[protocol.PotConfigSSHBanner].(string)
		srvHeader, _ := cfg[protocol.PotConfigServerHeader].(string)
		bannerLow := strings.ToLower(sshBanner)
		hdrLow := strings.ToLower(srvHeader)

		switch p.ServiceCode {
		case "rdp", "mssql", "iis", "exchange":
			addUnique(&windowsPots, p.ID)
		case "smb":
			// SMB without Linux Samba override defaults to Windows Server persona
			if !strings.Contains(bannerLow, "samba") {
				addUnique(&windowsPots, p.ID)
			}
		case "modbus", "s7comm", "bacnet", "electric":
			addUnique(&industrialPots, p.ID)
		case "cisco-router", "huawei-switch", "h3c-switch", "mikrotik":
			addUnique(&appliancePots, p.ID)
		case "https":
			if tlsProf == "" {
				addUnique(&unprofiledHTTPS, p.ID)
			}
		case "ssh":
			if sshBanner == "" {
				addUnique(&unprofiledSSH, p.ID)
			}
		}

		switch tlsProf {
		case protocol.TLSProfileIISWindows:
			addUnique(&windowsPots, p.ID)
		case protocol.TLSProfileNginxModern, protocol.TLSProfileTomcatJava:
			addUnique(&linuxPots, p.ID)
		case protocol.TLSProfileApplianceLegacy:
			addUnique(&appliancePots, p.ID)
		}

		if strings.Contains(bannerLow, "windows") {
			addUnique(&windowsPots, p.ID)
		} else if strings.Contains(bannerLow, "ubuntu") || strings.Contains(bannerLow, "debian") || strings.Contains(bannerLow, "centos") {
			addUnique(&linuxPots, p.ID)
		} else if strings.Contains(bannerLow, "dropbear") {
			addUnique(&appliancePots, p.ID)
		}

		if strings.Contains(hdrLow, "microsoft-iis") {
			addUnique(&windowsPots, p.ID)
		} else if strings.Contains(hdrLow, "nginx") || strings.Contains(hdrLow, "apache-coyote") {
			addUnique(&linuxPots, p.ID)
		}
	}

	findings := []coherenceFinding{}
	score := 100
	status := "coherent"

	if len(windowsPots) > 0 && len(linuxPots) > 0 {
		combined := append(append([]string(nil), windowsPots...), linuxPots...)
		findings = append(findings, coherenceFinding{
			Code:        "OS_PERSONA_CONTRADICTION",
			Severity:    "high",
			Message:     "同一监听地址同时暴露 Windows (IIS/RDP/SMB/Windows-SSH) 与 Linux (Ubuntu/Debian/Nginx) 协议指纹，易被资产测绘引擎识破为蜜罐",
			PotIDs:      combined,
			Remediation: "统一应用 windows-domain-server 或 linux-app-node 主机指纹配置，或将不同系统蜜罐拆分至独立空闲 IP",
		})
		score -= 48
		status = "contradictory"
	}

	if len(industrialPots) > 0 && (len(windowsPots) > 0 || len(linuxPots) > 0) {
		combined := append(append([]string(nil), industrialPots...), append(windowsPots, linuxPots...)...)
		findings = append(findings, coherenceFinding{
			Code:        "INDUSTRIAL_IT_PERSONA_MIX",
			Severity:    "high",
			Message:     "工控 PLC 协议 (Modbus/S7comm) 与企业办公/通用服务器指纹在同一 IP 混布，不符合真实工业网关画像",
			PotIDs:      combined,
			Remediation: "对该地址应用 industrial-plc-gateway 主机指纹配置或将通用 IT 蜜罐迁移至独立 IP",
		})
		score -= 42
		status = "contradictory"
	}

	if len(unprofiledHTTPS) > 0 {
		findings = append(findings, coherenceFinding{
			Code:        "UNPROFILED_TLS_FINGERPRINT",
			Severity:    "medium",
			Message:     "HTTPS 蜜罐未配置 tls_profile，默认暴露 Go 标准库 TLS 握手与自签名证书特征",
			PotIDs:      unprofiledHTTPS,
			Remediation: "在蜜罐高级配置中设置 tls_profile (nginx-modern / iis-windows / tomcat-java / appliance-legacy)",
		})
		score -= 18
		if status == "coherent" {
			status = "warning"
		}
	}

	if len(unprofiledSSH) > 0 && (len(windowsPots) > 0 || len(appliancePots) > 0) {
		findings = append(findings, coherenceFinding{
			Code:        "DEFAULT_SSH_BANNER_DRIFT",
			Severity:    "low",
			Message:     "SSH 蜜罐未显式绑定与当前设备配置匹配的 ssh_banner",
			PotIDs:      unprofiledSSH,
			Remediation: "设置匹配的 ssh_banner（如 SSH-2.0-OpenSSH_for_Windows_9.5 或 SSH-2.0-dropbear_2022.83）",
		})
		score -= 10
		if status == "coherent" {
			status = "warning"
		}
	}

	// L3/L4 Kernel TCP/IP Stack vs L7 Persona OS Coherence Inspection:
	// Non-Windows kernels (Linux/macOS/BSD default TTL=64 + Unix TCP window/timestamp options)
	// serving Windows L7 services (IIS/SMB/RDP/MSSQL/Windows-OpenSSH, expected TTL=128) — or
	// Windows kernels (TTL=128) serving Linux L7 services — expose cross-layer OS fingerprint drift.
	nodeOS := strings.ToLower(strings.TrimSpace(node.OS))
	if nodeOS != "" {
		if nodeOS != "windows" && len(windowsPots) > 0 {
			findings = append(findings, coherenceFinding{
				Code:        "KERNEL_TCP_STACK_OS_MISMATCH",
				Severity:    "medium",
				Message:     fmt.Sprintf("系统内核特征与服务版本不一致：宿主节点内核为 %s (默认 TTL=64 及 Unix TCP 选项布局)，当前监听组却暴露 Windows 服务特征 (IIS/SMB/RDP/Windows-SSH，预期 TTL=128)，易被 Nmap -O / p0f 指纹扫描识破", node.OS),
				PotIDs:      windowsPots,
				Remediation: "将 windows-domain-server / Windows 协议蜜罐迁移至真实 Windows Agent 节点，或在独立空闲 IP 上通过 nftables/iptables mangle 规则将出站报文改写为 ip ttl set 128 并调整 TCP 时间戳/窗口参数，或改用与宿主内核一致的 linux-app-node / k8s-worker-node 配置",
			})
			score -= 15
			if status == "coherent" {
				status = "warning"
			}
		} else if nodeOS == "windows" && len(linuxPots) > 0 {
			findings = append(findings, coherenceFinding{
				Code:        "KERNEL_TCP_STACK_OS_MISMATCH",
				Severity:    "medium",
				Message:     "系统内核特征与服务版本不一致：宿主节点内核为 windows (默认 TTL=128 及 Windows TCP 窗口特征)，当前监听组却暴露 Linux 服务特征 (Ubuntu/Debian/Nginx，预期 TTL=64)，易被指纹比对识破",
				PotIDs:      linuxPots,
				Remediation: "将 linux-app-node / k8s-worker-node 蜜罐部署至 Linux Agent 节点，或在该 Windows 节点统一应用 windows-domain-server 配置",
			})
			score -= 15
			if status == "coherent" {
				status = "warning"
			}
		}
	}

	score = max(0, min(100, score))

	detected := "custom"
	switch {
	case status == "contradictory":
		detected = "mixed"
	case len(industrialPots) > 0:
		detected = protocol.PersonaIndustrialGateway
	case len(windowsPots) > 0:
		detected = protocol.PersonaWindowsDomain
	case len(appliancePots) > 0:
		detected = protocol.PersonaEdgeAppliance
	case len(linuxPots) > 0:
		detected = protocol.PersonaLinuxApp
	}

	displayBind := bindIP
	if displayBind == "" {
		displayBind = firstNonEmptyString(node.IP, node.PublicIP)
	}

	return nodeCoherenceView{
		NodeID:          node.ID,
		NodeName:        node.Name,
		BindIP:          displayBind,
		NodeOS:          node.OS,
		NetworkDomainID: store.EffectiveDomainID(node.PrimaryDomainID),
		DetectedPersona: detected,
		Status:          status,
		Score:           score,
		Findings:        findings,
	}
}
