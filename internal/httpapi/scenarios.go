package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type scenarioComponent struct {
	ServiceCode string `json:"service_code"`
	RoleLabel   string `json:"role_label"`
	DefaultPort int    `json:"default_port"`
	Protocol    string `json:"protocol"`
}

type scenarioBlueprint struct {
	ID                   string              `json:"id"`
	Name                 string              `json:"name"`
	Category             string              `json:"category"`
	Description          string              `json:"description"`
	Components           []scenarioComponent `json:"components"`
	SupportsCanaryWiring bool                `json:"supports_canary_wiring"`
}

var scenarioCanaryHookServices = map[string]bool{
	"spring-actuator": true,
	"etcd":            true,
	"ollama":          true,
	"prometheus":      true,
	"consul":          true,
}

func builtinScenarios() []scenarioBlueprint {
	return []scenarioBlueprint{
		{
			ID:                   "corp-edge-dmz",
			Name:                 "企业边界 DMZ 业务区",
			Category:             "企业边界",
			Description:          "模拟典型企业对外暴露区：HTTPS 门户、Nacos 配置中心、Spring Actuator 监控端点、SSH 跳板与 Redis 缓存，支持跨蜜罐追踪令牌自动植入。",
			SupportsCanaryWiring: true,
			Components: []scenarioComponent{
				{ServiceCode: "https", RoleLabel: "边界门户", DefaultPort: 443, Protocol: "tcp"},
				{ServiceCode: "nacos", RoleLabel: "配置中心", DefaultPort: 8848, Protocol: "tcp"},
				{ServiceCode: "spring-actuator", RoleLabel: "监控端点", DefaultPort: 8080, Protocol: "tcp"},
				{ServiceCode: "ssh", RoleLabel: "运维跳板", DefaultPort: 22, Protocol: "tcp"},
				{ServiceCode: "redis", RoleLabel: "会话缓存", DefaultPort: 6379, Protocol: "tcp"},
			},
		},
		{
			ID:                   "cloud-native-control",
			Name:                 "云原生控制面集群",
			Category:             "云原生",
			Description:          "还原 Kubernetes 控制面与可观测集群：API Server、etcd、Docker Registry、Harbor 镜像仓、Prometheus 与 Grafana。",
			SupportsCanaryWiring: true,
			Components: []scenarioComponent{
				{ServiceCode: "k8s-apiserver", RoleLabel: "K8s API", DefaultPort: 6443, Protocol: "tcp"},
				{ServiceCode: "etcd", RoleLabel: "键值存储", DefaultPort: 2379, Protocol: "tcp"},
				{ServiceCode: "docker-registry", RoleLabel: "Registry v2", DefaultPort: 5000, Protocol: "tcp"},
				{ServiceCode: "harbor", RoleLabel: "镜像仓库", DefaultPort: 80, Protocol: "tcp"},
				{ServiceCode: "prometheus", RoleLabel: "时序监控", DefaultPort: 9090, Protocol: "tcp"},
				{ServiceCode: "grafana", RoleLabel: "监控看板", DefaultPort: 3000, Protocol: "tcp"},
			},
		},
		{
			ID:                   "ai-inference-cluster",
			Name:                 "AI 推理与 LLMOps 集群",
			Category:             "AI大模型",
			Description:          "模拟大模型推理与编排区：Ollama、vLLM OpenAI 网关、Dify、Langflow、MinIO 对象存储控制台与 Redis 队列。",
			SupportsCanaryWiring: true,
			Components: []scenarioComponent{
				{ServiceCode: "ollama", RoleLabel: "LLM 推理引擎", DefaultPort: 11434, Protocol: "tcp"},
				{ServiceCode: "vllm-gateway", RoleLabel: "OpenAI 网关", DefaultPort: 8000, Protocol: "tcp"},
				{ServiceCode: "dify", RoleLabel: "LLMOps 平台", DefaultPort: 80, Protocol: "tcp"},
				{ServiceCode: "langflow", RoleLabel: "编排工作流", DefaultPort: 7860, Protocol: "tcp"},
				{ServiceCode: "minio-console", RoleLabel: "模型对象存储", DefaultPort: 9001, Protocol: "tcp"},
				{ServiceCode: "redis", RoleLabel: "推理任务队列", DefaultPort: 6379, Protocol: "tcp"},
			},
		},
		{
			ID:                   "devops-cicd-bastion",
			Name:                 "DevSecOps 与 CI/CD 研发区",
			Category:             "研发交付",
			Description:          "模拟软件供应链关键设施：SSH 堡垒、SonarQube 代码审计、Nexus 制品库、RabbitMQ 消息队列、Vault 密钥管理与 XXL-JOB 调度。",
			SupportsCanaryWiring: false,
			Components: []scenarioComponent{
				{ServiceCode: "ssh", RoleLabel: "堡垒跳板", DefaultPort: 22, Protocol: "tcp"},
				{ServiceCode: "sonarqube", RoleLabel: "代码审计", DefaultPort: 9000, Protocol: "tcp"},
				{ServiceCode: "nexus", RoleLabel: "制品仓库", DefaultPort: 8081, Protocol: "tcp"},
				{ServiceCode: "rabbitmq", RoleLabel: "消息队列", DefaultPort: 15672, Protocol: "tcp"},
				{ServiceCode: "vault", RoleLabel: "密钥中心", DefaultPort: 8200, Protocol: "tcp"},
				{ServiceCode: "xxl-job", RoleLabel: "任务调度", DefaultPort: 8080, Protocol: "tcp"},
			},
		},
		{
			ID:                   "enterprise-vpn-sso",
			Name:                 "企业 VPN 与 SSO 认证域",
			Category:             "身份与边界",
			Description:          "模拟远程接入与内网域认证组合：FortiGate SSL-VPN、Keycloak SSO、LDAP 目录、Windows RDP 与 SMB 文件共享。",
			SupportsCanaryWiring: false,
			Components: []scenarioComponent{
				{ServiceCode: "fortigate-sslvpn", RoleLabel: "SSL-VPN 网关", DefaultPort: 443, Protocol: "tcp"},
				{ServiceCode: "keycloak", RoleLabel: "SSO 认证中心", DefaultPort: 8080, Protocol: "tcp"},
				{ServiceCode: "ldap", RoleLabel: "目录服务", DefaultPort: 389, Protocol: "tcp"},
				{ServiceCode: "rdp", RoleLabel: "远程桌面", DefaultPort: 3389, Protocol: "tcp"},
				{ServiceCode: "smb", RoleLabel: "文件共享", DefaultPort: 445, Protocol: "tcp"},
			},
		},
		{
			ID:                   "ics-ot-zone",
			Name:                 "工控 OT 采集隔离区",
			Category:             "工控/IoT",
			Description:          "模拟工业控制与物联网网关：Modbus TCP、Siemens S7comm、BACnet、MQTT Broker、SNMP 与 SSH 维护面。",
			SupportsCanaryWiring: false,
			Components: []scenarioComponent{
				{ServiceCode: "modbus", RoleLabel: "Modbus PLC", DefaultPort: 502, Protocol: "tcp"},
				{ServiceCode: "s7comm", RoleLabel: "S7 控制器", DefaultPort: 102, Protocol: "tcp"},
				{ServiceCode: "bacnet", RoleLabel: "楼控协议", DefaultPort: 47808, Protocol: "udp"},
				{ServiceCode: "mqtt", RoleLabel: "MQTT 消息代理", DefaultPort: 1883, Protocol: "tcp"},
				{ServiceCode: "snmp", RoleLabel: "设备网管", DefaultPort: 161, Protocol: "udp"},
				{ServiceCode: "ssh", RoleLabel: "现场维护口", DefaultPort: 22, Protocol: "tcp"},
			},
		},
	}
}

func findScenarioBlueprint(id string) (scenarioBlueprint, bool) {
	id = strings.TrimSpace(id)
	for _, sc := range builtinScenarios() {
		if sc.ID == id {
			return sc, true
		}
	}
	return scenarioBlueprint{}, false
}

func (a *API) scenarioRoutes(authed *gin.RouterGroup) {
	sg := authed.Group("/scenarios")
	sg.GET("", a.listScenarios)
	sg.POST("/:id/deploy", requireRoles("admin", "operator"), limitRequestBody(32<<10), a.deployScenario)
}

func (a *API) listScenarios(c *gin.Context) {
	ok(c, gin.H{"items": builtinScenarios()})
}

type scenarioDeployInput struct {
	NodeID           string `json:"node_id"`
	Prefix           string `json:"prefix"`
	NetworkDomainID  string `json:"network_domain_id"`
	AutoWireCanaries bool   `json:"auto_wire_canaries"`
	Start            bool   `json:"start"`
}

func sanitizeScenarioGroup(prefix, scenarioID string) (string, error) {
	p := strings.TrimSpace(prefix)
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("prefix must not contain control characters")
		}
	}
	if len([]rune(p)) > 32 {
		return "", errors.New("prefix must be at most 32 characters")
	}
	var group string
	if p != "" {
		group = p + "-" + scenarioID
	} else {
		group = scenarioID + "-" + uuid.NewString()[:8]
	}
	if len([]rune(group)) > 64 {
		runes := []rune(group)
		group = string(runes[:64])
	}
	return group, nil
}

func allocateNonCollidingPort(preferred int, used map[int]bool) (int, bool) {
	if preferred >= 1 && preferred <= 65535 && !used[preferred] {
		used[preferred] = true
		return preferred, true
	}
	start := preferred + 1
	if start < 1024 || start > 65535 {
		start = 10000
	}
	for port := start; port <= 65535; port++ {
		if !used[port] {
			used[port] = true
			return port, true
		}
	}
	for port := 1024; port < start && port <= 65535; port++ {
		if !used[port] {
			used[port] = true
			return port, true
		}
	}
	return 0, false
}

func redactPotCanaryToken(raw datatypes.JSON) datatypes.JSON {
	if len(raw) == 0 {
		return raw
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || len(m) == 0 {
		return raw
	}
	if tok, ok := m["canary_token"].(string); ok && tok != "" {
		m["canary_token"] = "********"
		if b, err := json.Marshal(m); err == nil {
			return datatypes.JSON(b)
		}
	}
	return raw
}

func (a *API) deployScenario(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	scenario, found := findScenarioBlueprint(c.Param("id"))
	if !found {
		fail(c, http.StatusNotFound, "SCENARIO_NOT_FOUND", "未知的场景模板")
		return
	}
	var req scenarioDeployInput
	if c.ShouldBindJSON(&req) != nil || strings.TrimSpace(req.NodeID) == "" {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", "请指定目标节点 node_id")
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	scenarioGroup, err := sanitizeScenarioGroup(req.Prefix, scenario.ID)
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
		return
	}

	db := a.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: logger.Discard})
	var node store.Node
	if err := db.First(&node, "id = ?", req.NodeID).Error; err != nil {
		fail(c, http.StatusNotFound, "NODE_NOT_FOUND", "目标节点不存在")
		return
	}

	domainID := strings.TrimSpace(req.NetworkDomainID)
	if domainID != "" {
		_ = store.EnsureDefaultNetworkDomain(db)
		if !domainExists(db, domainID) {
			fail(c, http.StatusNotFound, "DOMAIN_NOT_FOUND", "所属网络域不存在")
			return
		}
	} else {
		domainID = store.EffectiveDomainID(node.PrimaryDomainID)
	}

	for _, comp := range scenario.Components {
		if !store.IsCurrentPotService(comp.ServiceCode) {
			fail(c, http.StatusConflict, "SERVICE_UNSUPPORTED", fmt.Sprintf("场景组件 %s 不在当前服务目录中", comp.ServiceCode))
			return
		}
		if !requireNodeServiceCapability(c, node, comp.ServiceCode) {
			return
		}
	}

	desiredStatus := "stopped"
	if req.Start {
		desiredStatus = "running"
	}

	var (
		createdPots []store.PotInstance
		canaryID    string
		mintedErr   string
		errStatus   int
		errCode     string
		errMsg      string
	)
	txErr := db.Transaction(func(tx *gorm.DB) error {
		if err := store.AdvancePotRevision(tx, node.ID); err != nil {
			return err
		}
		var existingPots []store.PotInstance
		if err := tx.Select("port").Where("node_id = ?", node.ID).Find(&existingPots).Error; err != nil {
			return err
		}
		usedPorts := make(map[int]bool, len(existingPots)+len(scenario.Components))
		for _, ep := range existingPots {
			usedPorts[ep.Port] = true
		}

		createdPots = make([]store.PotInstance, 0, len(scenario.Components))
		hookIndexes := make([]int, 0, 2)
		targetIdx := -1
		for _, comp := range scenario.Components {
			_ = tx.FirstOrCreate(&store.PotService{
				Code:        comp.ServiceCode,
				Name:        comp.ServiceCode,
				Protocol:    comp.Protocol,
				DefaultPort: comp.DefaultPort,
			}, "code = ?", comp.ServiceCode).Error

			port, ok := allocateNonCollidingPort(comp.DefaultPort, usedPorts)
			if !ok {
				errStatus, errCode, errMsg = http.StatusConflict, "NO_AVAILABLE_PORT", "目标节点没有可用端口"
				return errors.New(errCode)
			}
			cfgObj := map[string]any{"scenario_group": scenarioGroup}
			cfgRaw, _ := json.Marshal(cfgObj)
			potName := scenarioGroup + "-" + comp.ServiceCode
			if len([]rune(potName)) > 128 {
				potName = string([]rune(potName)[:128])
			}
			pot := store.PotInstance{
				Base:          store.NewBase(),
				NodeID:        node.ID,
				ServiceCode:   comp.ServiceCode,
				Name:          potName,
				Port:          port,
				Config:        datatypes.JSON(cfgRaw),
				DesiredStatus: desiredStatus,
				ActualStatus:  "pending",
			}
			if err := tx.Create(&pot).Error; err != nil {
				return err
			}
			idx := len(createdPots)
			createdPots = append(createdPots, pot)
			if scenarioCanaryHookServices[comp.ServiceCode] {
				hookIndexes = append(hookIndexes, idx)
			} else if targetIdx == -1 {
				targetIdx = idx
			}
		}

		if req.AutoWireCanaries && len(hookIndexes) > 0 {
			if targetIdx == -1 {
				targetIdx = 0
			}
			targetPot := createdPots[targetIdx]
			createDecoy := false
			bc, plainSecret, _, _, st, code, msg := a.mintCanaryBreadcrumb(tx, createCanaryInput{
				Name:            scenarioGroup + "-canary",
				NetworkDomainID: domainID,
				TokenKind:       "api_token",
				TemplateFormat:  "env",
				SourceNodeID:    node.ID,
				TargetPotID:     targetPot.ID,
				CreateDecoy:     &createDecoy,
				Notes:           "scenario:" + scenario.ID,
			})
			if st != 0 {
				errStatus, errCode, errMsg = st, code, msg
				mintedErr = code
				return errors.New(code)
			}
			canaryID = bc.ID
			for _, idx := range hookIndexes {
				hp := &createdPots[idx]
				var cfg map[string]any
				_ = json.Unmarshal(hp.Config, &cfg)
				if cfg == nil {
					cfg = map[string]any{}
				}
				cfg["canary_host"] = bc.TargetHost
				cfg["canary_username"] = bc.Username
				cfg["canary_token"] = plainSecret
				updatedRaw, _ := json.Marshal(cfg)
				if err := tx.Model(hp).Update("config", datatypes.JSON(updatedRaw)).Error; err != nil {
					return err
				}
				hp.Config = datatypes.JSON(updatedRaw)
			}
		}
		return nil
	})
	if errStatus != 0 {
		fail(c, errStatus, errCode, errMsg)
		return
	}
	if txErr != nil || mintedErr != "" {
		fail(c, http.StatusInternalServerError, "DEPLOY_FAILED", "部署场景模板失败")
		return
	}

	if canaryID != "" {
		a.invalidateCanaryCache()
	}
	if a.agents != nil {
		_ = a.agents.SendPotApply(node.ID)
	}

	respPots := make([]store.PotInstance, len(createdPots))
	for i, p := range createdPots {
		p.Config = redactPotCanaryToken(p.Config)
		respPots[i] = p
	}
	setAuditChange(c, "scenario_deploy", scenario.ID, nil, gin.H{
		"node_id":        node.ID,
		"scenario_group": scenarioGroup,
		"pots":           len(respPots),
		"canary_id":      canaryID,
	})
	payload := gin.H{
		"scenario_id":    scenario.ID,
		"scenario_group": scenarioGroup,
		"pots":           respPots,
	}
	if canaryID != "" {
		payload["canary_id"] = canaryID
	}
	created(c, payload)
}
