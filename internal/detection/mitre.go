package detection

import (
	"slices"
	"strings"
)

// MITRETactic represents one standard MITRE ATT&CK Enterprise v15 tactic.
type MITRETactic struct {
	ID     string `json:"id"`
	NameZH string `json:"name_zh"`
	NameEN string `json:"name_en"`
	Order  int    `json:"order"`
}

// MITRETechnique represents a curated MITRE ATT&CK Enterprise v15 technique or sub-technique.
type MITRETechnique struct {
	ID       string `json:"id"`
	NameZH   string `json:"name_zh"`
	NameEN   string `json:"name_en"`
	TacticID string `json:"tactic_id"`
	IsSub    bool   `json:"is_sub"`
	ParentID string `json:"parent_id,omitempty"`
}

var mitreTacticsCatalog = []MITRETactic{
	{ID: "TA0043", NameZH: "侦察", NameEN: "Reconnaissance", Order: 1},
	{ID: "TA0042", NameZH: "资源开发", NameEN: "Resource Development", Order: 2},
	{ID: "TA0001", NameZH: "初始访问", NameEN: "Initial Access", Order: 3},
	{ID: "TA0002", NameZH: "执行", NameEN: "Execution", Order: 4},
	{ID: "TA0003", NameZH: "持久化", NameEN: "Persistence", Order: 5},
	{ID: "TA0004", NameZH: "权限提升", NameEN: "Privilege Escalation", Order: 6},
	{ID: "TA0005", NameZH: "防御规避", NameEN: "Defense Evasion", Order: 7},
	{ID: "TA0006", NameZH: "凭据访问", NameEN: "Credential Access", Order: 8},
	{ID: "TA0007", NameZH: "发现", NameEN: "Discovery", Order: 9},
	{ID: "TA0008", NameZH: "横向移动", NameEN: "Lateral Movement", Order: 10},
	{ID: "TA0009", NameZH: "收集", NameEN: "Collection", Order: 11},
	{ID: "TA0011", NameZH: "命令与控制", NameEN: "Command and Control", Order: 12},
	{ID: "TA0010", NameZH: "数据渗出", NameEN: "Exfiltration", Order: 13},
	{ID: "TA0040", NameZH: "影响", NameEN: "Impact", Order: 14},
}

var mitreTechniquesCatalog = []MITRETechnique{
	// TA0043 Reconnaissance
	{ID: "T1595", NameZH: "主动扫描", NameEN: "Active Scanning", TacticID: "TA0043"},
	{ID: "T1595.001", NameZH: "扫描 IP 段", NameEN: "Scanning IP Blocks", TacticID: "TA0043", IsSub: true, ParentID: "T1595"},
	{ID: "T1595.002", NameZH: "漏洞扫描", NameEN: "Vulnerability Scanning", TacticID: "TA0043", IsSub: true, ParentID: "T1595"},
	{ID: "T1592", NameZH: "收集受害者主机信息", NameEN: "Gather Victim Host Information", TacticID: "TA0043"},

	// TA0042 Resource Development
	{ID: "T1588", NameZH: "获取能力", NameEN: "Obtain Capabilities", TacticID: "TA0042"},
	{ID: "T1588.002", NameZH: "工具", NameEN: "Tool", TacticID: "TA0042", IsSub: true, ParentID: "T1588"},

	// TA0001 Initial Access
	{ID: "T1189", NameZH: "路过式攻击", NameEN: "Drive-by Compromise", TacticID: "TA0001"},
	{ID: "T1190", NameZH: "利用面向公众的应用", NameEN: "Exploit Public-Facing Application", TacticID: "TA0001"},
	{ID: "T1133", NameZH: "外部远程服务", NameEN: "External Remote Services", TacticID: "TA0001"},
	{ID: "T1078", NameZH: "有效账户", NameEN: "Valid Accounts", TacticID: "TA0001"},
	{ID: "T1078.003", NameZH: "本地账户", NameEN: "Local Accounts", TacticID: "TA0001", IsSub: true, ParentID: "T1078"},

	// TA0002 Execution
	{ID: "T1059", NameZH: "命令和脚本解释器", NameEN: "Command and Scripting Interpreter", TacticID: "TA0002"},
	{ID: "T1059.001", NameZH: "PowerShell", NameEN: "PowerShell", TacticID: "TA0002", IsSub: true, ParentID: "T1059"},
	{ID: "T1059.003", NameZH: "Windows 命令外壳", NameEN: "Windows Command Shell", TacticID: "TA0002", IsSub: true, ParentID: "T1059"},
	{ID: "T1059.004", NameZH: "Unix Shell", NameEN: "Unix Shell", TacticID: "TA0002", IsSub: true, ParentID: "T1059"},
	{ID: "T1059.006", NameZH: "Python", NameEN: "Python", TacticID: "TA0002", IsSub: true, ParentID: "T1059"},
	{ID: "T1203", NameZH: "利用客户端执行", NameEN: "Exploitation for Client Execution", TacticID: "TA0002"},

	// TA0003 Persistence
	{ID: "T1053", NameZH: "计划任务/作业", NameEN: "Scheduled Task/Job", TacticID: "TA0003"},
	{ID: "T1053.003", NameZH: "Cron 计划任务", NameEN: "Cron", TacticID: "TA0003", IsSub: true, ParentID: "T1053"},
	{ID: "T1098", NameZH: "账户操作", NameEN: "Account Manipulation", TacticID: "TA0003"},
	{ID: "T1098.004", NameZH: "SSH 授权密钥", NameEN: "SSH Authorized Keys", TacticID: "TA0003", IsSub: true, ParentID: "T1098"},
	{ID: "T1136", NameZH: "创建账户", NameEN: "Create Account", TacticID: "TA0003"},
	{ID: "T1136.001", NameZH: "本地账户", NameEN: "Local Account", TacticID: "TA0003", IsSub: true, ParentID: "T1136"},
	{ID: "T1505", NameZH: "服务器软件组件", NameEN: "Server Software Component", TacticID: "TA0003"},
	{ID: "T1505.003", NameZH: "Web Shell", NameEN: "Web Shell", TacticID: "TA0003", IsSub: true, ParentID: "T1505"},
	{ID: "T1543", NameZH: "创建或修改系统进程", NameEN: "Create or Modify System Process", TacticID: "TA0003"},
	{ID: "T1543.002", NameZH: "Systemd 服务", NameEN: "Systemd Service", TacticID: "TA0003", IsSub: true, ParentID: "T1543"},
	{ID: "T1547", NameZH: "启动或登录自动执行", NameEN: "Boot or Logon Autostart Execution", TacticID: "TA0003"},
	{ID: "T1547.006", NameZH: "内核模块和扩展", NameEN: "Kernel Modules and Extensions", TacticID: "TA0003", IsSub: true, ParentID: "T1547"},
	{ID: "T1574", NameZH: "劫持执行流", NameEN: "Hijack Execution Flow", TacticID: "TA0003"},
	{ID: "T1574.006", NameZH: "动态链接器劫持", NameEN: "Dynamic Linker Hijacking", TacticID: "TA0003", IsSub: true, ParentID: "T1574"},

	// TA0004 Privilege Escalation
	{ID: "T1548", NameZH: "滥用提权控制机制", NameEN: "Abuse Elevation Control Mechanism", TacticID: "TA0004"},
	{ID: "T1548.001", NameZH: "Setuid 和 Setgid", NameEN: "Setuid and Setgid", TacticID: "TA0004", IsSub: true, ParentID: "T1548"},
	{ID: "T1548.003", NameZH: "Sudo 与 Sudo 缓存", NameEN: "Sudo and Sudo Caching", TacticID: "TA0004", IsSub: true, ParentID: "T1548"},
	{ID: "T1611", NameZH: "逃逸至宿主机", NameEN: "Escape to Host", TacticID: "TA0004"},

	// TA0005 Defense Evasion
	{ID: "T1027", NameZH: "混淆文件或信息", NameEN: "Obfuscated Files or Information", TacticID: "TA0005"},
	{ID: "T1036", NameZH: "伪装", NameEN: "Masquerading", TacticID: "TA0005"},
	{ID: "T1070", NameZH: "指标清除", NameEN: "Indicator Removal", TacticID: "TA0005"},
	{ID: "T1070.002", NameZH: "清除系统日志", NameEN: "Clear Linux or Mac System Logs", TacticID: "TA0005", IsSub: true, ParentID: "T1070"},
	{ID: "T1070.003", NameZH: "清除命令历史", NameEN: "Clear Command History", TacticID: "TA0005", IsSub: true, ParentID: "T1070"},
	{ID: "T1070.006", NameZH: "修改时间戳", NameEN: "Timestomp", TacticID: "TA0005", IsSub: true, ParentID: "T1070"},
	{ID: "T1222", NameZH: "文件与目录权限修改", NameEN: "File and Directory Permissions Modification", TacticID: "TA0005"},
	{ID: "T1222.002", NameZH: "Linux/Mac 文件属性修改", NameEN: "Linux and Mac File and Directory Permissions Modification", TacticID: "TA0005", IsSub: true, ParentID: "T1222"},
	{ID: "T1562", NameZH: "削弱防御", NameEN: "Impair Defenses", TacticID: "TA0005"},
	{ID: "T1562.001", NameZH: "禁用或修改安全工具", NameEN: "Disable or Modify Tools", TacticID: "TA0005", IsSub: true, ParentID: "T1562"},
	{ID: "T1562.004", NameZH: "禁用或修改系统防火墙", NameEN: "Disable or Modify System Firewall", TacticID: "TA0005", IsSub: true, ParentID: "T1562"},
	{ID: "T1564", NameZH: "隐藏产物", NameEN: "Hide Artifacts", TacticID: "TA0005"},
	{ID: "T1564.001", NameZH: "隐藏文件与目录", NameEN: "Hidden Files and Directories", TacticID: "TA0005", IsSub: true, ParentID: "T1564"},

	// TA0006 Credential Access
	{ID: "T1003", NameZH: "操作系统凭据转储", NameEN: "OS Credential Dumping", TacticID: "TA0006"},
	{ID: "T1003.008", NameZH: "读取 /etc/passwd 与 /etc/shadow", NameEN: "/etc/passwd and /etc/shadow", TacticID: "TA0006", IsSub: true, ParentID: "T1003"},
	{ID: "T1110", NameZH: "暴力破解", NameEN: "Brute Force", TacticID: "TA0006"},
	{ID: "T1110.001", NameZH: "密码猜测", NameEN: "Password Guessing", TacticID: "TA0006", IsSub: true, ParentID: "T1110"},
	{ID: "T1110.003", NameZH: "密码喷洒", NameEN: "Password Spraying", TacticID: "TA0006", IsSub: true, ParentID: "T1110"},
	{ID: "T1552", NameZH: "不安全凭据", NameEN: "Unsecured Credentials", TacticID: "TA0006"},
	{ID: "T1552.001", NameZH: "文件中的凭据", NameEN: "Credentials In Files", TacticID: "TA0006", IsSub: true, ParentID: "T1552"},
	{ID: "T1552.003", NameZH: "命令历史中的凭据", NameEN: "Bash History", TacticID: "TA0006", IsSub: true, ParentID: "T1552"},
	{ID: "T1552.004", NameZH: "私钥凭据", NameEN: "Private Keys", TacticID: "TA0006", IsSub: true, ParentID: "T1552"},
	{ID: "T1552.007", NameZH: "容器 API 凭据", NameEN: "Container API", TacticID: "TA0006", IsSub: true, ParentID: "T1552"},

	// TA0007 Discovery
	{ID: "T1016", NameZH: "系统网络配置发现", NameEN: "System Network Configuration Discovery", TacticID: "TA0007"},
	{ID: "T1033", NameZH: "系统所有者/用户发现", NameEN: "System Owner/User Discovery", TacticID: "TA0007"},
	{ID: "T1046", NameZH: "网络服务发现", NameEN: "Network Service Discovery", TacticID: "TA0007"},
	{ID: "T1082", NameZH: "系统信息发现", NameEN: "System Information Discovery", TacticID: "TA0007"},
	{ID: "T1083", NameZH: "文件和目录发现", NameEN: "File and Directory Discovery", TacticID: "TA0007"},
	{ID: "T1087", NameZH: "账户发现", NameEN: "Account Discovery", TacticID: "TA0007"},
	{ID: "T1613", NameZH: "容器与资源发现", NameEN: "Container and Resource Discovery", TacticID: "TA0007"},

	// TA0008 Lateral Movement
	{ID: "T1021", NameZH: "远程服务", NameEN: "Remote Services", TacticID: "TA0008"},
	{ID: "T1021.004", NameZH: "SSH 远程服务", NameEN: "SSH", TacticID: "TA0008", IsSub: true, ParentID: "T1021"},
	{ID: "T1210", NameZH: "利用远程服务", NameEN: "Exploitation of Remote Services", TacticID: "TA0008"},

	// TA0009 Collection
	{ID: "T1005", NameZH: "本地系统数据收集", NameEN: "Data from Local System", TacticID: "TA0009"},
	{ID: "T1560", NameZH: "归档收集的数据", NameEN: "Archive Collected Data", TacticID: "TA0009"},
	{ID: "T1560.001", NameZH: "通过工具归档", NameEN: "Archive via Utility", TacticID: "TA0009", IsSub: true, ParentID: "T1560"},

	// TA0011 Command and Control
	{ID: "T1071", NameZH: "应用层协议", NameEN: "Application Layer Protocol", TacticID: "TA0011"},
	{ID: "T1071.001", NameZH: "Web 协议", NameEN: "Web Protocols", TacticID: "TA0011", IsSub: true, ParentID: "T1071"},
	{ID: "T1071.004", NameZH: "DNS 协议", NameEN: "DNS", TacticID: "TA0011", IsSub: true, ParentID: "T1071"},
	{ID: "T1090", NameZH: "代理", NameEN: "Proxy", TacticID: "TA0011"},
	{ID: "T1090.001", NameZH: "内部代理", NameEN: "Internal Proxy", TacticID: "TA0011", IsSub: true, ParentID: "T1090"},
	{ID: "T1095", NameZH: "非应用层协议", NameEN: "Non-Application Layer Protocol", TacticID: "TA0011"},
	{ID: "T1105", NameZH: "入站工具传输", NameEN: "Ingress Tool Transfer", TacticID: "TA0011"},
	{ID: "T1571", NameZH: "非标准端口", NameEN: "Non-Standard Port", TacticID: "TA0011"},
	{ID: "T1572", NameZH: "协议隧道", NameEN: "Protocol Tunneling", TacticID: "TA0011"},
	{ID: "T1573", NameZH: "加密信道", NameEN: "Encrypted Channel", TacticID: "TA0011"},

	// TA0010 Exfiltration
	{ID: "T1041", NameZH: "经由 C2 信道渗出", NameEN: "Exfiltration Over C2 Channel", TacticID: "TA0010"},
	{ID: "T1048", NameZH: "经由替代协议渗出", NameEN: "Exfiltration Over Alternative Protocol", TacticID: "TA0010"},
	{ID: "T1048.003", NameZH: "经由非加密非 C2 协议渗出", NameEN: "Exfiltration Over Unencrypted Non-C2 Protocol", TacticID: "TA0010", IsSub: true, ParentID: "T1048"},

	// TA0040 Impact
	{ID: "T1485", NameZH: "数据销毁", NameEN: "Data Destruction", TacticID: "TA0040"},
	{ID: "T1486", NameZH: "数据加密勒索", NameEN: "Data Encrypted for Impact", TacticID: "TA0040"},
	{ID: "T1489", NameZH: "停止服务", NameEN: "Service Stop", TacticID: "TA0040"},
	{ID: "T1490", NameZH: "抑制系统恢复", NameEN: "Inhibit System Recovery", TacticID: "TA0040"},
	{ID: "T1496", NameZH: "资源劫持（挖矿）", NameEN: "Resource Hijacking", TacticID: "TA0040"},
	{ID: "T1498", NameZH: "网络拒绝服务", NameEN: "Network Denial of Service", TacticID: "TA0040"},
	{ID: "T1499", NameZH: "端点拒绝服务", NameEN: "Endpoint Denial of Service", TacticID: "TA0040"},
	{ID: "T1561", NameZH: "磁盘擦除", NameEN: "Disk Wipe", TacticID: "TA0040"},
	{ID: "T1565", NameZH: "数据篡改", NameEN: "Data Manipulation", TacticID: "TA0040"},
}

var (
	mitreTacticOrder map[string]int
	mitreTechByID    map[string]MITRETechnique
)

func init() {
	mitreTacticOrder = make(map[string]int, len(mitreTacticsCatalog))
	for _, t := range mitreTacticsCatalog {
		mitreTacticOrder[t.ID] = t.Order
	}
	mitreTechByID = make(map[string]MITRETechnique, len(mitreTechniquesCatalog))
	for _, tech := range mitreTechniquesCatalog {
		mitreTechByID[tech.ID] = tech
	}
}

func isValidMITRETacticID(id string) bool {
	_, ok := mitreTacticOrder[strings.ToUpper(strings.TrimSpace(id))]
	return ok
}

// MITRETactics returns a copy of all 14 standard ATT&CK Enterprise v15 tactics
// sorted in kill-chain order (TA0043 through TA0040).
func MITRETactics() []MITRETactic {
	out := make([]MITRETactic, len(mitreTacticsCatalog))
	copy(out, mitreTacticsCatalog)
	return out
}

// MITRETechniques returns a copy of the curated ATT&CK Enterprise v15
// honeypot technique and sub-technique catalog.
func MITRETechniques() []MITRETechnique {
	out := make([]MITRETechnique, len(mitreTechniquesCatalog))
	copy(out, mitreTechniquesCatalog)
	return out
}

// LookupMITRETechnique looks up an ATT&CK technique or sub-technique ID (case-insensitive).
func LookupMITRETechnique(id string) (MITRETechnique, bool) {
	key := strings.ToUpper(strings.TrimSpace(id))
	tech, ok := mitreTechByID[key]
	return tech, ok
}

// NormalizeMITRETactic maps standard TAxxxx IDs and legacy/non-standard tactic
// aliases (such as "defense-impairment" and "stealth") onto standard ATT&CK
// Enterprise v15 tactic IDs. Unknown values return "".
func NormalizeMITRETactic(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "attack.")
	if s == "" {
		return ""
	}
	upper := strings.ToUpper(s)
	if isValidMITRETacticID(upper) {
		return upper
	}
	switch strings.ReplaceAll(s, "_", "-") {
	case "recon", "reconnaissance":
		return "TA0043"
	case "resource-development":
		return "TA0042"
	case "initial-access":
		return "TA0001"
	case "execution":
		return "TA0002"
	case "persistence":
		return "TA0003"
	case "privilege-escalation":
		return "TA0004"
	case "defense-evasion", "defense-impairment", "stealth":
		return "TA0005"
	case "credential-access":
		return "TA0006"
	case "discovery":
		return "TA0007"
	case "lateral-movement":
		return "TA0008"
	case "collection":
		return "TA0009"
	case "command-and-control", "c2":
		return "TA0011"
	case "exfiltration":
		return "TA0010"
	case "impact":
		return "TA0040"
	default:
		return ""
	}
}

// ExpandMITRETactics resolves a slice of technique/sub-technique IDs into unique
// standard ATT&CK Enterprise v15 tactic IDs ordered by kill-chain sequence.
func ExpandMITRETactics(techniqueIDs []string) []string {
	if len(techniqueIDs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	out := make([]string, 0, 4)
	for _, raw := range techniqueIDs {
		tech, ok := LookupMITRETechnique(raw)
		if !ok && strings.Contains(raw, ".") {
			parent := strings.SplitN(strings.ToUpper(strings.TrimSpace(raw)), ".", 2)[0]
			tech, ok = LookupMITRETechnique(parent)
		}
		if !ok || tech.TacticID == "" {
			continue
		}
		if _, dup := seen[tech.TacticID]; dup {
			continue
		}
		seen[tech.TacticID] = struct{}{}
		out = append(out, tech.TacticID)
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, func(a, b string) int {
		return mitreTacticOrder[a] - mitreTacticOrder[b]
	})
	return out
}
