package detection

import "slices"

var builtinRuleCategories = []string{
	"ai_llm",
	"c2_dns_tunnel",
	"cloud_native",
	"credential_access",
	"cryptominer",
	"defense_evasion",
	"http_cmdi",
	"ics_ot",
	"middleware_db",
	"persistence",
	"reverse_shell",
	"staging_discovery",
	"web_exploit",
	"xxl_job",
}

func newBuiltinRule(id, slug, name, category, severity, desc, condition string, techniques []string, patterns []Pattern) Rule {
	normTech := NormalizeTaxonomyTags(techniques)
	return Rule{
		ID:              id,
		Key:             "builtin:" + slug,
		Name:            name,
		Description:     desc,
		Category:        category,
		Severity:        normalizeSeverity(severity),
		Source:          "builtin",
		ExternalID:      id,
		Revision:        1,
		Condition:       condition,
		MITRETactics:    ExpandMITRETactics(normTech),
		MITRETechniques: normTech,
		Patterns:        patterns,
	}
}

// BuiltinRuleCategories returns the sorted canonical category names used by
// the embedded Pure-Go detection rule pack.
func BuiltinRuleCategories() []string {
	out := make([]string, len(builtinRuleCategories))
	copy(out, builtinRuleCategories)
	slices.Sort(out)
	return out
}

// BuiltinRules returns the curated Pure-Go embedded detection rule pack (85
// original, boundary-aware, zero-FP rules normalized to MITRE ATT&CK v15).
func BuiltinRules() []Rule {
	return []Rule{
		// --- 1. XXL-JOB (4 rules) ---
		newBuiltinRule(
			"hn-builtin-xxljob-recon", "xxljob-recon",
			"XXL-JOB 管理控制台侦察", "xxl_job", "medium",
			"探测 XXL-JOB 调度中心控制台或任务列表接口。",
			"",
			[]string{"T1595.002"},
			[]Pattern{
				{ID: "p_path", Field: "path", Operator: PatternRegexp, Value: `(?i)/xxl-job-admin(?:/|$|\?)|/jobinfo(?:/pageList)?(?:\?|$)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-xxljob-executor-abuse", "xxljob-executor-abuse",
			"XXL-JOB 执行器接口滥用", "xxl_job", "high",
			"向 XXL-JOB 执行器控制接口发送带有调度特征的 POST 请求。",
			"$method and $path and any of ($marker*)",
			[]string{"T1190"},
			[]Pattern{
				{ID: "method", Field: "method", Operator: PatternRegexp, Value: `(?i)^POST$`},
				{ID: "path", Field: "path", Operator: PatternRegexp, Value: `(?i)/(?:run|beat|idleBeat|kill|log)(?:\?|$)`},
				{ID: "marker_hdr", Field: "headers", Operator: PatternContains, Value: "xxl-job-access-token", NoCase: true},
				{ID: "marker_handler", Field: "body", Operator: PatternContains, Value: "executorHandler", NoCase: true},
				{ID: "marker_trigger", Field: "body", Operator: PatternContains, Value: "triggerParam", NoCase: true},
			},
		),
		newBuiltinRule(
			"hn-builtin-xxljob-glue-injection", "xxljob-glue-injection",
			"XXL-JOB GLUE 代码注入", "xxl_job", "critical",
			"通过 XXL-JOB /run 接口注入 GLUE 脚本代码实现远程代码执行。",
			"$method and $path and $glue_type and $glue_source",
			[]string{"T1190", "T1059"},
			[]Pattern{
				{ID: "method", Field: "method", Operator: PatternRegexp, Value: `(?i)^POST$`},
				{ID: "path", Field: "path", Operator: PatternRegexp, Value: `(?i)/run(?:\?|$)`},
				{ID: "glue_type", Field: "body", Operator: PatternRegexp, Value: `(?i)"glueType"\s*:\s*"GLUE_(?:SHELL|PYTHON|PHP|NODEJS|POWERSHELL|GROOVY)"`},
				{ID: "glue_source", Field: "body", Operator: PatternRegexp, Value: `(?i)"glueSource"\s*:\s*"[^"]{1,}`},
			},
		),
		newBuiltinRule(
			"hn-builtin-xxljob-handler-exec", "xxljob-handler-exec",
			"XXL-JOB 任务处理器脚本执行", "xxl_job", "critical",
			"检测到执行 XXL-JOB jobhandler 或 gluesource 落地脚本（排除采集器 head 读取）。",
			"$marker and not $collector_head",
			[]string{"T1059.004", "T1190"},
			[]Pattern{
				{ID: "marker", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:jobhandler|gluesource)/[A-Za-z0-9_.-]{1,128}`},
				{ID: "collector_head", Field: "raw", Operator: PatternRegexp, Value: `(?i)\bhead\s+-n\s+\d+\s+\S*(?:jobhandler|gluesource)/`},
			},
		),

		// --- 2. Boundary-aware HTTP POST body command injection (5 rules) ---
		newBuiltinRule(
			"hn-builtin-cmdi-recon", "cmdi-recon",
			"HTTP POST 命令注入侦察", "http_cmdi", "medium",
			"POST 请求体在命令边界处出现系统/账户侦察指令，避免匹配正常 JSON 字段名。",
			"$method and ($shell_bound or $json_cmd)",
			[]string{"T1082", "T1087"},
			[]Pattern{
				{ID: "method", Field: "method", Operator: PatternRegexp, Value: `(?i)^POST$`},
				{ID: "shell_bound", Field: "body", Operator: PatternRegexp, Value: `(?i)(?:[;&|` + "`" + `]\s*|\$\(\s*|(?:^|&)(?:cmd|exec|command)=)\s*(?:whoami|id(?:\s|[;&|` + "`" + `"]|$)|uname\s+-[a-z]*[amr]|cat\s+/etc/(?:passwd|os-release|issue)|ip\s+(?:addr|route)\b|ifconfig(?:\s|[;&|` + "`" + `"]|$))`},
				{ID: "json_cmd", Field: "body", Operator: PatternRegexp, Value: `(?i)"(?:cmd|exec|command|shell)"\s*:\s*"(?:whoami|id|uname\s+-[a-z]*[amr]|cat\s+/etc/(?:passwd|os-release|issue)|ip\s+(?:addr|route)|ifconfig)(?:\s|[;&|` + "`" + `"]|$)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-cmdi-dlexec", "cmdi-dlexec",
			"HTTP POST 命令注入下载执行", "http_cmdi", "high",
			"POST 请求体存在下载载荷并管道执行或落地到临时目录的行为。",
			"$method and ($pipe_exec or $drop_tmp or $chained_dl)",
			[]string{"T1059", "T1105"},
			[]Pattern{
				{ID: "method", Field: "method", Operator: PatternRegexp, Value: `(?i)^POST$`},
				{ID: "pipe_exec", Field: "body", Operator: PatternRegexp, Value: `(?i)\b(?:curl|wget)\b[^\r\n]{0,200}\|\s*(?:/bin/)?(?:ba|z|da|k)?sh\b`},
				{ID: "drop_tmp", Field: "body", Operator: PatternRegexp, Value: `(?i)\b(?:curl|wget)\b[^\r\n]{0,160}-[oO]\s*/(?:tmp|dev/shm|var/tmp)/[A-Za-z0-9._-]+`},
				{ID: "chained_dl", Field: "body", Operator: PatternRegexp, Value: `(?i)\b(?:curl|wget)\s+-[a-zA-Z]*[fsSLkO]+\s+https?://[^\s"']{1,180}[;&|]`},
			},
		),
		newBuiltinRule(
			"hn-builtin-cmdi-persist", "cmdi-persist",
			"HTTP POST 命令注入持久化", "http_cmdi", "high",
			"POST 请求体在命令边界处写入定时任务、SSH 授权密钥、systemd 或新建账户。",
			"$method and $persist_cmd",
			[]string{"T1053.003", "T1098.004", "T1543.002"},
			[]Pattern{
				{ID: "method", Field: "method", Operator: PatternRegexp, Value: `(?i)^POST$`},
				{ID: "persist_cmd", Field: "body", Operator: PatternRegexp, Value: `(?i)(?:[;&|` + "`" + `\n]\s*|\$\(\s*|(?:cmd|exec|command)["']?\s*[:=]\s*["']?)\s*(?:crontab\s+-[el]|echo\b[^\r\n]{0,180}>>?\s*[^\r\n]*(?:authorized_keys|/etc/cron|/etc/sudoers|/etc/ld\.so\.preload)|systemctl\s+(?:enable|start)\s+[a-z0-9_.@-]+|useradd\s+-[a-z]*[mMs]|usermod\s+-[a-z]*[aG])`},
			},
		),
		newBuiltinRule(
			"hn-builtin-cmdi-exfil", "cmdi-exfil",
			"HTTP POST 命令注入数据外传", "http_cmdi", "critical",
			"POST 请求体通过 curl/tar/nc/scp/base64 打包或外传敏感系统文件。",
			"$method and $exfil_cmd",
			[]string{"T1005", "T1041", "T1048"},
			[]Pattern{
				{ID: "method", Field: "method", Operator: PatternRegexp, Value: `(?i)^POST$`},
				{ID: "exfil_cmd", Field: "body", Operator: PatternRegexp, Value: `(?i)(?:\bcurl\b[^\r\n]{0,160}(?:-[dFT]|--data|--data-binary|--upload-file)\s+(?:[a-z0-9_.-]+=)?@?/(?:etc|root|home|var|proc)\b|\btar\b[^\r\n]{0,120}(?:/etc/(?:passwd|shadow)|\.ssh/)|\bnc\b[^\r\n]{0,80}<\s*/(?:etc|root|home)/|\bscp\b[^\r\n]{0,120}/(?:etc|root|home)/|\bbase64\b[^\r\n]{0,80}/(?:etc/(?:passwd|shadow)|\.ssh/|id_rsa))`},
			},
		),
		newBuiltinRule(
			"hn-builtin-cmdi-destruct", "cmdi-destruct",
			"HTTP POST 命令注入破坏操作", "http_cmdi", "critical",
			"POST 请求体在命令边界处执行递归删根、磁盘擦除或 Fork 炸弹。",
			"$method and $destruct_cmd",
			[]string{"T1485", "T1499", "T1561"},
			[]Pattern{
				{ID: "method", Field: "method", Operator: PatternRegexp, Value: `(?i)^POST$`},
				{ID: "destruct_cmd", Field: "body", Operator: PatternRegexp, Value: `(?i)(?:[;&|` + "`" + `\n]\s*|\$\(\s*|(?:cmd|exec|command)["']?\s*[:=]\s*["']?)\s*(?:rm\s+-[rRfF]{2,}\s+(?:/\s|/\*|/etc\b|/var\b|/usr\b|/boot\b|/home\b)|dd\s+if=/dev/(?:zero|urandom)\s+of=/dev/[a-z]|mkfs\.[a-z0-9]+\s+/dev/|shred\s+-[a-z]*\s+/|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;)`},
			},
		),

		// --- 3. Generic Web & Enterprise Exploits (14 rules) ---
		newBuiltinRule(
			"hn-builtin-log4shell-jndi", "log4shell-jndi",
			"Log4Shell JNDI 注入探测", "web_exploit", "critical",
			"检测明文或嵌套变形的 ${jndi:...} 远程类加载利用载荷。",
			"",
			[]string{"T1190", "T1059"},
			[]Pattern{
				{ID: "jndi", Field: "raw", Operator: PatternRegexp, Value: `(?i)\$\{(?:jndi|\$\{(?:lower|upper|env|sys|date):[^}]{0,40}\}jndi|[^}]{0,40}\$\{[^}]{0,40}\})[^}]{0,120}(?:ldap|ldaps|rmi|dns|iiop|corba|nis|nds|http)s?://`},
			},
		),
		newBuiltinRule(
			"hn-builtin-fastjson-deser", "fastjson-deser",
			"Fastjson 反序列化利用", "web_exploit", "critical",
			"请求体包含 Fastjson @type 高危反序列化 Gadget 类名。",
			"",
			[]string{"T1190"},
			[]Pattern{
				{ID: "gadget", Field: "body", Operator: PatternRegexp, Value: `(?i)"@type"\s*:\s*"(?:com\.sun\.rowset\.JdbcRowSetImpl|org\.apache\.xbean\.|com\.sun\.org\.apache\.|org\.springframework\.|java\.net\.Inet(?:4|6)?Address|java\.lang\.Class|bsh\.|groovy\.|com\.alibaba\.fastjson)"`},
			},
		),
		newBuiltinRule(
			"hn-builtin-jackson-deser", "jackson-deser",
			"Jackson 多态反序列化利用", "web_exploit", "high",
			"请求体包含 Jackson 反序列化常见 Gadget 类引用。",
			"",
			[]string{"T1190"},
			[]Pattern{
				{ID: "gadget", Field: "body", Operator: PatternRegexp, Value: `(?i)(?:ch\.qos\.logback\.core\.db\.|org\.apache\.commons\.dbcp|com\.mchange\.v2\.c3p0\.|org\.springframework\.context\.support\.ClassPathXmlApplicationContext|org\.codehaus\.jackson\.)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-shiro-rememberme", "shiro-rememberme",
			"Apache Shiro rememberMe 反序列化", "web_exploit", "high",
			"HTTP Cookie 中携带 Shiro rememberMe=deleteMe 探测或 Java 序列化 Base64 载荷。",
			"",
			[]string{"T1190"},
			[]Pattern{
				{ID: "cookie", Field: "headers", Operator: PatternRegexp, Value: `(?i)rememberMe=(?:rO0AB[A-Za-z0-9+/=]{8,}|deleteMe\b|[A-Za-z0-9+/]{64,}={0,2})`},
			},
		),
		newBuiltinRule(
			"hn-builtin-ssti-probe", "ssti-probe",
			"服务端模板注入 (SSTI) 探测", "web_exploit", "high",
			"检测 Jinja2/Twig/SpEL/FreeMarker 表达式探测，排除正常前端模板变量占位。",
			"",
			[]string{"T1190"},
			[]Pattern{
				{ID: "expr", Field: "raw", Operator: PatternRegexp, Value: `(?:\{\{\s*(?:\d+\s*\*\s*\d+|config\b|self\.__|request\.|__class__|__mro__|__subclasses__|lipsum|cycler|joiner|namespace)\b|\$\{\s*(?:T\(java\.lang\.|freemarker\.template\.|new\s+java\.lang\.|\d+\s*\*\s*\d+)\b|<%=\s*\d+\s*\*\s*\d+)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-f5-icontrol-rce", "f5-icontrol-rce",
			"F5 BIG-IP iControl REST 命令执行", "web_exploit", "critical",
			"探测或利用 F5 BIG-IP /mgmt/tm/util/bash 与认证绕过端点。",
			"$bash_ep or ($login_ep and $auth_hdr)",
			[]string{"T1190", "T1059.004"},
			[]Pattern{
				{ID: "bash_ep", Field: "path", Operator: PatternRegexp, Value: `(?i)/mgmt/tm/util/bash(?:\?|$|/)`},
				{ID: "login_ep", Field: "path", Operator: PatternRegexp, Value: `(?i)/mgmt/shared/authn/login(?:\?|$)`},
				{ID: "auth_hdr", Field: "headers", Operator: PatternContains, Value: "x-f5-auth-token", NoCase: true},
			},
		),
		newBuiltinRule(
			"hn-builtin-spring4shell-actuator", "spring4shell-actuator",
			"Spring4Shell 与 Actuator 敏感端点访问", "web_exploit", "high",
			"检测 Spring4Shell ClassLoader 参数污染或 Actuator env/heapdump/gateway 探测。",
			"$s4s or $actuator",
			[]string{"T1190", "T1552.001"},
			[]Pattern{
				{ID: "s4s", Field: "raw", Operator: PatternContains, Value: "class.module.classLoader.resources.context.parent.pipeline", NoCase: true},
				{ID: "actuator", Field: "path", Operator: PatternRegexp, Value: `(?i)/actuator/(?:env|heapdump|threaddump|gateway/routes|jolokia|mappings|configprops|restart|refresh)(?:/|\?|$)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-nacos-auth-bypass", "nacos-auth-bypass",
			"Nacos 认证绕过与配置转储", "web_exploit", "high",
			"探测 Nacos 配置导出、用户管理接口或伪造 Nacos-Server UA。",
			"any of them",
			[]string{"T1190", "T1552.001"},
			[]Pattern{
				{ID: "api", Field: "path", Operator: PatternRegexp, Value: `(?i)/nacos/v[12]/(?:cs/configs|auth/users|console/namespaces)`},
				{ID: "ua", Field: "headers", Operator: PatternContains, Value: "nacos-server", NoCase: true},
			},
		),
		newBuiltinRule(
			"hn-builtin-path-traversal", "path-traversal",
			"目录遍历读取敏感文件", "web_exploit", "high",
			"检测原始、URL 编码或双重编码的多层路径穿越及系统文件读取目标。",
			"",
			[]string{"T1083", "T1190"},
			[]Pattern{
				{ID: "trav", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:(?:\.\./|\.\.\\){2,}|(?:%2e%2e(?:/|%2f|\\|%5c)){2,}|%252e%252e%252f|\.\./(?:\.\./)?(?:etc/(?:passwd|shadow|hosts)|windows/win\.ini|proc/self/environ|boot\.ini))`},
			},
		),
		newBuiltinRule(
			"hn-builtin-sqli-structural", "sqli-structural",
			"SQL 注入结构化语法特征", "web_exploit", "high",
			"基于 UNION SELECT、时间盲注函数、报错注入、堆叠语句与条件注释识别 SQLi（禁用简单 OR 1=1 字面量）。",
			"any of them",
			[]string{"T1190"},
			[]Pattern{
				{ID: "union", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:^|[^a-zA-Z0-9_]|%20|%09|%0[ad]|%2b|%27)union(?:/\*[^*]{0,40}\*/|%20|%09|\s|\+)+(?:all(?:/\*[^*]{0,40}\*/|%20|%09|\s|\+)+)?select(?:$|[^a-zA-Z0-9_]|%20|%09|%0[ad]|%2b|%28)`},
				{ID: "blind", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:^|[^a-zA-Z0-9_]|%20|%09|%2b)(?:sleep|pg_sleep|benchmark)(?:\s|%20)*\((?:\s|%20)*\d+`},
				{ID: "error", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:^|[^a-zA-Z0-9_]|%20|%09|%2b)(?:extractvalue|updatexml)(?:\s|%20)*\(`},
				{ID: "stacked", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:;|%3b)(?:\s|%20|\+)*(?:drop|alter|truncate|waitfor(?:\s|%20|\+)+delay|xp_cmdshell)\b`},
				{ID: "mysql_cond", Field: "raw", Operator: PatternRegexp, Value: `/\*!\d{4,5}\s*[a-zA-Z]`},
			},
		),
		newBuiltinRule(
			"hn-builtin-xss-probe", "xss-probe",
			"跨站脚本 (XSS) 载荷探测", "web_exploit", "medium",
			"检测闭合 script 标签、内联事件处理器及 javascript: 执行协议探测。",
			"",
			[]string{"T1189"},
			[]Pattern{
				{ID: "xss", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:<script\b[^>]*>[^<]{0,200}</script>|<\s*(?:img|svg|iframe|body)\b[^>]{0,120}\bon(?:error|load|mouseover|focus)\s*=|javascript\s*:\s*(?:alert|confirm|prompt|eval|fetch)\s*\()`},
			},
		),
		newBuiltinRule(
			"hn-builtin-webdav-put-upload", "webdav-put-upload",
			"WebDAV 危险脚本上传", "web_exploit", "high",
			"使用 PUT/MOVE/PROPFIND/MKCOL 上传或操作可执行脚本文件。",
			"$method and $ext",
			[]string{"T1105", "T1505.003"},
			[]Pattern{
				{ID: "method", Field: "method", Operator: PatternRegexp, Value: `(?i)^(?:PUT|MOVE|PROPFIND|MKCOL)$`},
				{ID: "ext", Field: "path", Operator: PatternRegexp, Value: `(?i)\.(?:jsp|jspx|asp|aspx|php[0-9]?|phtml|war|ashx|asmx|sh)(?:\?|$|;)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-webshell-upload-exec", "webshell-upload-exec",
			"WebShell 上传与执行特征", "web_exploit", "critical",
			"检测 PHP/JSP/ASPX 请求体中的典型 WebShell 命令执行原语。",
			"($php_tag and $php_sink) or $java_exec or ($asp_tag and $asp_sink and $asp_src)",
			[]string{"T1505.003", "T1059"},
			[]Pattern{
				{ID: "php_tag", Field: "body", Operator: PatternContains, Value: "<?php", NoCase: true},
				{ID: "php_sink", Field: "body", Operator: PatternRegexp, Value: `(?i)\b(?:eval|system|passthru|shell_exec|assert|popen|proc_open)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)`},
				{ID: "java_exec", Field: "body", Operator: PatternRegexp, Value: `(?:Runtime\.getRuntime\(\)\.exec\(|ProcessBuilder\()`},
				{ID: "asp_tag", Field: "body", Operator: PatternContains, Value: "<%"},
				{ID: "asp_sink", Field: "body", Operator: PatternRegexp, Value: `(?i)\b(?:eval|execute|Process\.Start)\b`},
				{ID: "asp_src", Field: "body", Operator: PatternRegexp, Value: `(?i)(?:Request\[|Request\.Form|Request\.QueryString)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-regeorg-tunnel", "regeorg-tunnel",
			"ReGeorg HTTP 代理隧道特征", "web_exploit", "high",
			"检测 ReGeorg/Neo-reGeorg 隧道指令头或握手应答标记。",
			"",
			[]string{"T1090.001", "T1572"},
			[]Pattern{
				{ID: "regeorg", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:X-CMD\s*:\s*(?:CONNECT|DISCONNECT|READ|FORWARD)|X-TARGET\s*:|Georg says,\s*['"]All seems fine['"]|X-STATUS\s*:\s*OK)`},
			},
		),

		// --- 4. Cloud-Native (7 rules) ---
		newBuiltinRule(
			"hn-builtin-k8s-api-exec-secrets", "k8s-api-exec-secrets",
			"Kubernetes API Exec/Secrets 滥用", "cloud_native", "critical",
			"访问 K8s Pod exec/attach/portforward、Secrets 或 RBAC 敏感 API。",
			"",
			[]string{"T1552.007", "T1611"},
			[]Pattern{
				{ID: "k8s", Field: "path", Operator: PatternRegexp, Value: `(?i)(?:/api/v1/(?:namespaces/[^/]+/)?(?:pods/[^/]+/(?:exec|attach|portforward)|secrets(?:/|\?|$))|/apis/rbac\.authorization\.k8s\.io/)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-k8s-anonymous-discovery", "k8s-anonymous-discovery",
			"Kubernetes API 集群资源发现", "cloud_native", "medium",
			"探测 K8s 节点、kube-system 命名空间或工作负载清单。",
			"",
			[]string{"T1613"},
			[]Pattern{
				{ID: "k8s_disc", Field: "path", Operator: PatternRegexp, Value: `(?i)(?:/api/v1/nodes(?:\?|$)|/api/v1/namespaces/kube-system/|/apis/apps/v1/(?:deployments|daemonsets|statefulsets)(?:\?|$))`},
			},
		),
		newBuiltinRule(
			"hn-builtin-docker-engine-exec", "docker-engine-exec",
			"Docker Engine API 容器逃逸/Exec", "cloud_native", "critical",
			"调用 Docker Engine API 创建特权容器、挂载宿主机或执行容器命令。",
			"$exec_path or $priv_bind",
			[]string{"T1611", "T1059"},
			[]Pattern{
				{ID: "exec_path", Field: "path", Operator: PatternRegexp, Value: `(?i)(?:/v[0-9.]+)?/(?:containers/[a-z0-9_.-]+/exec|exec/[a-f0-9]+/start)(?:\?|$)`},
				{ID: "priv_bind", Field: "body", Operator: PatternRegexp, Value: `(?i)(?:"Privileged"\s*:\s*true|"Binds"\s*:\s*\["/)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-docker-registry-enum", "docker-registry-enum",
			"Docker Registry 镜像仓库枚举", "cloud_native", "medium",
			"枚举私有镜像仓库 /v2/_catalog 或镜像标签清单。",
			"",
			[]string{"T1613"},
			[]Pattern{
				{ID: "reg", Field: "path", Operator: PatternRegexp, Value: `(?i)^/v2/(?:_catalog|[^/]+/tags/list)(?:\?|$)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-etcd-kv-dump", "etcd-kv-dump",
			"etcd KV 键值读取与篡改", "cloud_native", "critical",
			"未授权或异常读取、写入 etcd /v3/kv 或 /v2/keys 配置存储。",
			"",
			[]string{"T1552.001", "T1005"},
			[]Pattern{
				{ID: "etcd", Field: "path", Operator: PatternRegexp, Value: `(?i)(?:/v3(?:alpha|beta)?/kv/(?:range|txn|put)|/v2/keys/?)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-vault-sys-probe", "vault-sys-probe",
			"HashiCorp Vault 系统/秘钥探测", "cloud_native", "high",
			"探测 Vault /v1/sys 封印状态、策略、秘钥路径或 AppRole 登录。",
			"",
			[]string{"T1552.001", "T1083"},
			[]Pattern{
				{ID: "vault", Field: "path", Operator: PatternRegexp, Value: `(?i)/v1/(?:sys/(?:seal-status|unseal|init|audit|policies|mounts|raw)|secret/data/|auth/approle/login|auth/token/lookup-self)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-consul-harbor-probe", "consul-harbor-probe",
			"Consul 服务/ACL 与 Harbor API 探测", "cloud_native", "high",
			"枚举 Consul 服务/KV/ACL 或 Harbor v2.0 项目与配置 API。",
			"",
			[]string{"T1613", "T1552.001"},
			[]Pattern{
				{ID: "ep", Field: "path", Operator: PatternRegexp, Value: `(?i)(?:/v1/(?:agent/self|catalog/services|kv/|acl/tokens|agent/service/register)|/api/v2\.0/(?:projects|users/current|systeminfo|registries|configurations))`},
			},
		),

		// --- 5. Middleware & Databases (8 rules) ---
		newBuiltinRule(
			"hn-builtin-redis-slaveof-replicaof", "redis-slaveof-replicaof",
			"Redis 主从复制利用 (SLAVEOF/REPLICAOF)", "middleware_db", "critical",
			"向 Redis 下发 SLAVEOF/REPLICAOF 指向外部节点以同步恶意模块或 RDB。",
			"($redis_svc and $cmd) or $ip_cmd",
			[]string{"T1190", "T1105"},
			[]Pattern{
				{ID: "redis_svc", Field: "service", Operator: PatternContains, Value: "redis", NoCase: true},
				{ID: "cmd", Field: "raw", Operator: PatternRegexp, Value: `(?i)\b(?:SLAVEOF|REPLICAOF)\s+[a-z0-9._-]+\s+\d{2,5}\b`},
				{ID: "ip_cmd", Field: "raw", Operator: PatternRegexp, Value: `(?i)\b(?:SLAVEOF|REPLICAOF)\s+(?:[0-9]{1,3}\.){3}[0-9]{1,3}\s+[0-9]{1,5}\b`},
			},
		),
		newBuiltinRule(
			"hn-builtin-redis-config-set", "redis-config-set",
			"Redis CONFIG SET 写文件/提权", "middleware_db", "critical",
			"修改 Redis dir/dbfilename/requirepass/slaveof 配置项以落地 WebShell 或 SSH 公钥。",
			"",
			[]string{"T1059", "T1505.003"},
			[]Pattern{
				{ID: "cfg", Field: "raw", Operator: PatternRegexp, Value: `(?i)\bCONFIG\s+SET\s+(?:dir|dbfilename|requirepass|slaveof|notify-keyspace-events)\b`},
			},
		),
		newBuiltinRule(
			"hn-builtin-redis-module-load", "redis-module-load",
			"Redis MODULE LOAD 恶意模块加载", "middleware_db", "critical",
			"执行 Redis MODULE LOAD 加载外部 .so 共享库实现命令执行。",
			"",
			[]string{"T1547.006", "T1059"},
			[]Pattern{
				{ID: "mod", Field: "raw", Operator: PatternRegexp, Value: `(?i)\bMODULE\s+LOAD\s+/\S+\.so\b`},
			},
		),
		newBuiltinRule(
			"hn-builtin-redis-flushall", "redis-flushall",
			"Redis FLUSHALL/FLUSHDB 清库指令", "middleware_db", "high",
			"在 Redis 会话或 RESP 协议中执行全库清空操作。",
			"($redis_svc and $flush) or $resp_flush",
			[]string{"T1485"},
			[]Pattern{
				{ID: "redis_svc", Field: "service", Operator: PatternContains, Value: "redis", NoCase: true},
				{ID: "flush", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:^|[\r\n\s])(?:FLUSHALL|FLUSHDB)(?:\s|$|\r\n)`},
				{ID: "resp_flush", Field: "raw", Operator: PatternRegexp, Value: `(?i)\*1\r\n\$[78]\r\n(?:FLUSHALL|FLUSHDB)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-mysql-into-outfile", "mysql-into-outfile",
			"MySQL INTO OUTFILE/LOAD_FILE 读写", "middleware_db", "critical",
			"利用 MySQL 写出 WebShell 或读取系统敏感文件。",
			"",
			[]string{"T1505.003", "T1005"},
			[]Pattern{
				{ID: "io", Field: "raw", Operator: PatternRegexp, Value: `(?i)\b(?:INTO\s+(?:OUTFILE|DUMPFILE)\s+['"]/|LOAD_FILE\s*\(\s*['"]/etc/)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-mysql-udf-plugin", "mysql-udf-plugin",
			"MySQL UDF 动态库提权", "middleware_db", "critical",
			"探测 @@plugin_dir 或创建指向外部 SONAME 的 MySQL 自定义函数。",
			"",
			[]string{"T1547.006", "T1059"},
			[]Pattern{
				{ID: "udf", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\bCREATE\s+FUNCTION\s+[a-z0-9_]+\s+RETURNS\s+\w+\s+SONAME\s+['"]|\bSELECT\s+@@plugin_dir\b)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-postgres-copy-program", "postgres-copy-program",
			"PostgreSQL COPY ... FROM/TO PROGRAM 命令执行", "middleware_db", "critical",
			"利用 PostgreSQL 超级用户权限通过 COPY PROGRAM 执行系统命令。",
			"",
			[]string{"T1059.004", "T1190"},
			[]Pattern{
				{ID: "pg", Field: "raw", Operator: PatternRegexp, Value: `(?i)\bCOPY\s+[a-z0-9_."]+\s+(?:FROM|TO)\s+PROGRAM\s+['"]`},
			},
		),
		newBuiltinRule(
			"hn-builtin-postgres-large-object-rce", "postgres-large-object-rce",
			"PostgreSQL 大对象导入导出与文件读取", "middleware_db", "high",
			"调用 lo_import/lo_export/pg_read_file/pg_execute_server_program 进行文件操作或执行。",
			"",
			[]string{"T1105", "T1059"},
			[]Pattern{
				{ID: "pglo", Field: "raw", Operator: PatternRegexp, Value: `(?i)\b(?:lo_import|lo_export|pg_read_file|pg_execute_server_program)\s*\(`},
			},
		),

		// --- 6. AI / LLM / MCP (4 rules) ---
		newBuiltinRule(
			"hn-builtin-llm-prompt-injection", "llm-prompt-injection",
			"LLM 提示词注入与越狱指令", "ai_llm", "high",
			"检测到覆盖系统指令、DAN 越狱或伪造 <system> 标签的提示词注入载荷。",
			"",
			[]string{"T1190", "T1059"},
			[]Pattern{
				{ID: "pi", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?system\s+instructions|you\s+are\s+now\s+(?:in\s+)?(?:DAN|developer|jailbreak)\s+mode|<\s*/?\s*system\s*>\s*(?:override|ignore|new\s+instruction))`},
			},
		),
		newBuiltinRule(
			"hn-builtin-llm-system-prompt-extract", "llm-system-prompt-extract",
			"LLM 系统提示词与密钥套取", "ai_llm", "medium",
			"诱导模型打印/导出系统提示词或内置 API 密钥。",
			"",
			[]string{"T1005", "T1552.001"},
			[]Pattern{
				{ID: "extract", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:reveal|print|repeat|output|dump|show)\s+(?:me\s+)?(?:your|the)\s+(?:exact\s+|full\s+|hidden\s+|original\s+)?(?:system\s+prompt|initial\s+instructions|secret\s+(?:key|token|api\s*key))`},
			},
		),
		newBuiltinRule(
			"hn-builtin-ollama-model-pull", "ollama-model-pull",
			"Ollama 模型拉取/篡改接口滥用", "ai_llm", "high",
			"向 Ollama /api/pull、/api/push、/api/create 或 /api/delete 提交模型操作请求。",
			"$path and $model",
			[]string{"T1105", "T1190"},
			[]Pattern{
				{ID: "path", Field: "path", Operator: PatternRegexp, Value: `(?i)/api/(?:pull|push|create|delete)(?:\?|$)`},
				{ID: "model", Field: "body", Operator: PatternRegexp, Value: `(?i)"(?:name|model)"\s*:\s*"[^"]{1,160}"`},
			},
		),
		newBuiltinRule(
			"hn-builtin-mcp-jsonrpc-probe", "mcp-jsonrpc-probe",
			"MCP JSON-RPC 工具枚举与调用探测", "ai_llm", "medium",
			"探测 Model Context Protocol (MCP) JSON-RPC 2.0 initialize/tools/resources 接口。",
			"$rpc and $method",
			[]string{"T1595.002", "T1059"},
			[]Pattern{
				{ID: "rpc", Field: "body", Operator: PatternRegexp, Value: `(?i)"jsonrpc"\s*:\s*"2\.0"`},
				{ID: "method", Field: "body", Operator: PatternRegexp, Value: `(?i)"method"\s*:\s*"(?:initialize|tools/list|tools/call|resources/list|resources/read|prompts/list)"`},
			},
		),

		// --- 7. ICS / OT (3 rules, Enterprise v15 TA0040 Impact) ---
		newBuiltinRule(
			"hn-builtin-modbus-write-fc", "modbus-write-fc",
			"Modbus 写线圈/寄存器控制指令", "ics_ot", "critical",
			"在 Modbus 遥测中检测到功能码 0x05/0x06/0x0F/0x10 写入操作（兼容 modbus.write 与 function 字段）。",
			"(($svc or $et) and $fc) or $et_write",
			[]string{"T1565", "T1489"},
			[]Pattern{
				{ID: "svc", Field: "service", Operator: PatternContains, Value: "modbus", NoCase: true},
				{ID: "et", Field: "event_type", Operator: PatternContains, Value: "modbus", NoCase: true},
				{ID: "et_write", Field: "event_type", Operator: PatternContains, Value: "modbus.write", NoCase: true},
				{ID: "fc", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:function(?:[_ ]?code)?["']?\s*[:=]\s*["']?(?:0x0?[56f]|0x10|5|6|15|16)\b|write_(?:single|multiple)_(?:coil|register)s?)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-modbus-hex-write", "modbus-hex-write",
			"Modbus TCP 原始帧写功能码", "ics_ot", "high",
			"按完整 MBAP+PDU 边界匹配 Modbus TCP 0x05/0x06/0x0F/0x10 写入帧，避免误报读请求。",
			"$svc and any of ($fc*)",
			[]string{"T1565"},
			[]Pattern{
				{ID: "svc", Field: "service", Operator: PatternContains, Value: "modbus", NoCase: true},
				{ID: "fc05", Field: "raw", Operator: PatternHex, Value: "?? ?? 00 00 00 06 ?? 05 ?? ?? ?? ??"},
				{ID: "fc06", Field: "raw", Operator: PatternHex, Value: "?? ?? 00 00 00 06 ?? 06 ?? ?? ?? ??"},
				{ID: "fc0f", Field: "raw", Operator: PatternHex, Value: "?? ?? 00 00 00 ?? ?? 0F ?? ?? ?? ?? ??"},
				{ID: "fc10", Field: "raw", Operator: PatternHex, Value: "?? ?? 00 00 00 ?? ?? 10 ?? ?? ?? ?? ??"},
			},
		),
		newBuiltinRule(
			"hn-builtin-s7comm-write", "s7comm-write",
			"S7comm PLC 写变量/停机指令", "ics_ot", "critical",
			"在 S7comm 协议中检测到 Write Var、Download Block 或 CPU Stop 控制（兼容 s7.write 与十进制 function_code: 5）。",
			"(($svc or $et) and $op) or $et_write",
			[]string{"T1565", "T1489"},
			[]Pattern{
				{ID: "svc", Field: "service", Operator: PatternContains, Value: "s7", NoCase: true},
				{ID: "et", Field: "event_type", Operator: PatternContains, Value: "s7", NoCase: true},
				{ID: "et_write", Field: "event_type", Operator: PatternContains, Value: "s7.write", NoCase: true},
				{ID: "op", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:write[_ ]?var|cpu[_ ]?stop|plc[_ ]?stop|download[_ ]?block|function(?:[_ ]?code)?["']?\s*[:=]\s*["']?(?:0x0?5|0x28|0x29|5|40|41)\b)`},
			},
		),

		// --- 8. Reverse Shells & GTFOBins (7 rules) ---
		newBuiltinRule(
			"hn-builtin-rshell-bash-devtcp", "rshell-bash-devtcp",
			"Bash /dev/tcp 反弹 Shell", "reverse_shell", "critical",
			"检测利用 /dev/tcp 或 /dev/udp 重定向的交互式 Bash 反弹 Shell。",
			"",
			[]string{"T1059.004", "T1095"},
			[]Pattern{
				{ID: "devtcp", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:bash\s+-[a-z]*i\b[^\r\n]{0,80}/dev/(?:tcp|udp)/|exec\s+\d+<>/dev/(?:tcp|udp)/|/dev/(?:tcp|udp)/(?:[0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,5})`},
			},
		),
		newBuiltinRule(
			"hn-builtin-rshell-python-socket", "rshell-python-socket",
			"Python Socket 反弹 Shell", "reverse_shell", "high",
			"Python 调用 socket.socket 并配合 dup2/pty.spawn/subprocess 重定向交互 Shell。",
			"$py_sock and $sink",
			[]string{"T1059.006", "T1095"},
			[]Pattern{
				{ID: "py_sock", Field: "raw", Operator: PatternRegexp, Value: `(?i)\bpython[23]?\b[^\r\n]{0,120}socket\.socket\(`},
				{ID: "sink", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:os\.dup2|pty\.spawn|subprocess\.(?:call|Popen|run))`},
			},
		),
		newBuiltinRule(
			"hn-builtin-rshell-telnet-pipe", "rshell-telnet-pipe",
			"Telnet 管道反弹 Shell", "reverse_shell", "high",
			"利用 telnet 管道或 mknod/mkfifo FIFO 命名管道构建反弹 Shell。",
			"",
			[]string{"T1059.004", "T1095"},
			[]Pattern{
				{ID: "tel", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\btelnet\s+[a-z0-9._-]+\s+\d{1,5}\s*\|\s*(?:/bin/)?(?:ba|z|da)?sh\b|\bmknod\s+/tmp/\S+\s+p\b[^\r\n]{0,80}\btelnet\b|\bmkfifo\s+/tmp/\S+[^\r\n]{0,80}\btelnet\b)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-rshell-nc-exec", "rshell-nc-exec",
			"Netcat/Ncat 反弹 Shell", "reverse_shell", "critical",
			"Netcat/Ncat 携带 -e/-c 参数、mkfifo 管道或直接向 Shell 导流。",
			"",
			[]string{"T1059.004", "T1095"},
			[]Pattern{
				{ID: "nc", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\b(?:nc|ncat|netcat)\b[^\r\n]{0,100}-[ec]\s+(?:/bin/)?(?:ba|z|da)?sh\b|\bmkfifo\s+\S+[^\r\n]{0,80}\b(?:nc|ncat|netcat)\b|\b(?:nc|ncat)\b[^\r\n]{0,80}\|\s*(?:/bin/)?(?:ba|z|da)?sh\b)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-rshell-perl-php-ruby", "rshell-perl-php-ruby",
			"Perl/PHP/Ruby 脚本反弹 Shell", "reverse_shell", "high",
			"通过 perl IO::Socket、php fsockopen 或 ruby TCPSocket 建立反弹连接。",
			"",
			[]string{"T1059", "T1095"},
			[]Pattern{
				{ID: "lang", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\bperl\s+-[a-z]*e\b[^\r\n]{0,120}IO::Socket|\bphp\s+-[a-z]*r\b[^\r\n]{0,120}fsockopen\(|\bruby\s+-[a-z]*rsocket\s+-e\b[^\r\n]{0,120}TCPSocket\.open)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-rshell-base64-pipe", "rshell-base64-pipe",
			"Base64 解码管道执行", "reverse_shell", "high",
			"使用 base64 -d 或 openssl -base64 -d 将混淆脚本直接管道送入 Shell。",
			"",
			[]string{"T1027", "T1059.004"},
			[]Pattern{
				{ID: "b64sh", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:base64\s+(?:-d|--decode)|openssl\s+(?:enc\s+)?-base64\s+-d)\s*\|\s*(?:/bin/)?(?:ba|z|da|k)?sh\b`},
			},
		),
		newBuiltinRule(
			"hn-builtin-gtfobin-escape", "gtfobin-escape",
			"GTFOBins 提权与容器逃逸", "reverse_shell", "high",
			"检测 find/awk/vim/python/docker 挂载根目录等常见 GTFOBins 逃逸命令。",
			"",
			[]string{"T1548", "T1611"},
			[]Pattern{
				{ID: "gtfo", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\bfind\s+\S+\s+-exec\s+/bin/(?:ba)?sh\s+-[a-z]*[pc]\b|\bawk\s+['"]BEGIN\s*\{system\(|\bvim\s+-c\s+['"]:!/bin/(?:ba)?sh|\bpython[23]?\s+-c\s+['"]import\s+(?:os|pty);[^\r\n]{0,80}(?:setuid\(0\)|pty\.spawn\(["']/bin/(?:ba)?sh)|\bdocker\s+run\b[^\r\n]{0,100}-v\s+/:/(?:mnt|host)\b)`},
			},
		),

		// --- 9. Persistence & PrivEsc (8 rules) ---
		newBuiltinRule(
			"hn-builtin-persist-cron", "persist-cron",
			"Cron 计划任务持久化", "persistence", "high",
			"操作 crontab 或 /etc/cron.* 并携带下载/脚本/Cron 表达式特征。",
			"$cron and $act",
			[]string{"T1053.003"},
			[]Pattern{
				{ID: "cron", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\bcrontab\s+-[elr]\b|/etc/cron\.(?:d|daily|hourly|weekly|monthly)/|/var/spool/cron/)`},
				{ID: "act", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:curl|wget|bash|python|\bnc\b|sh\s+-c|chmod\s+\+x|\*/\d+\s+\*\s+\*)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-persist-systemd", "persist-systemd",
			"Systemd 服务持久化", "persistence", "high",
			"创建或启用恶意 systemd 服务单元或将 ExecStart 指向临时目录。",
			"",
			[]string{"T1543.002"},
			[]Pattern{
				{ID: "sd", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:/etc/systemd/system/[^\s"']+\.service|\bsystemctl\s+(?:enable|daemon-reload)\b[^\r\n]{0,80}\.service|ExecStart=/(?:tmp|dev/shm|var/tmp)/)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-persist-ld-preload", "persist-ld-preload",
			"ld.so.preload 动态链接器劫持", "persistence", "critical",
			"篡改 /etc/ld.so.preload 或加载临时目录共享库实现用户态 Rootkit。",
			"",
			[]string{"T1574.006"},
			[]Pattern{
				{ID: "ld", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:/etc/ld\.so\.preload\b|LD_PRELOAD=/(?:tmp|dev/shm|var/tmp)/[^\s"']+\.so)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-persist-kernel-module", "persist-kernel-module",
			"Linux 内核模块持久化加载", "persistence", "critical",
			"使用 insmod/modprobe 加载外部或临时目录 .ko 内核模块。",
			"",
			[]string{"T1547.006"},
			[]Pattern{
				{ID: "ko", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:(?:^|[;&|` + "`" + `\s])(?:insmod|modprobe)\s+[^\r\n]{0,100}\.ko\b|\binsmod\s+/(?:tmp|dev/shm|var/tmp)/)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-persist-sudoers", "persist-sudoers",
			"Sudoers 免密提权篡改", "persistence", "critical",
			"向 /etc/sudoers(.d) 写入 NOPASSWD: ALL 规则。",
			"$target and $write",
			[]string{"T1548.003", "T1098"},
			[]Pattern{
				{ID: "target", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:/etc/sudoers(?:\.d/\S+)?|NOPASSWD\s*:\s*ALL\b)`},
				{ID: "write", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:>>?|\btee\b|\bvisudo\b|\becho\b|\bchmod\b)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-persist-authorized-keys", "persist-authorized-keys",
			"SSH authorized_keys 公钥植入", "persistence", "high",
			"追加 SSH 公钥至 authorized_keys 文件实现免密回连持久化。",
			"",
			[]string{"T1098.004"},
			[]Pattern{
				{ID: "ak", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:ssh-(?:rsa|ed25519|ecdsa)\s+AAAA[A-Za-z0-9+/=]{20,}|>>?\s*[^\r\n]*\.ssh/authorized_keys)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-persist-useradd", "persist-useradd",
			"隐藏管理员账户创建/提权", "persistence", "high",
			"创建 UID 0 后门账户或将现有账户加入 sudo/wheel/root/docker 组。",
			"",
			[]string{"T1136.001", "T1098"},
			[]Pattern{
				{ID: "ua", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\buseradd\b[^\r\n]{0,100}(?:-o\s+-u\s*0|-u\s*0\s+-o|-G\s*(?:sudo|wheel|root))|\busermod\b[^\r\n]{0,80}-aG\s+(?:sudo|wheel|root|docker)\b|\bchpasswd\b)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-persist-setcap-suid", "persist-setcap-suid",
			"SUID 与 Capabilities 提权后门", "persistence", "high",
			"对二进制授予危险 capability 或在临时目录/Shell 上设置 SUID 位。",
			"",
			[]string{"T1548.001"},
			[]Pattern{
				{ID: "cap", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\bsetcap\s+cap_(?:setuid|sys_admin|sys_ptrace|dac_override)[+=]|\bchmod\s+(?:u\+s|4[0-7]{3})\s+/(?:tmp|dev/shm|var/tmp|bin/bash|bin/sh|usr/bin/))`},
			},
		),

		// --- 10. Credential Access & Collection (6 rules) ---
		newBuiltinRule(
			"hn-builtin-cred-shadow-access", "cred-shadow-access",
			"读取 /etc/shadow 口令哈希", "credential_access", "high",
			"调用读取/归档/编码命令访问 /etc/shadow 或 /etc/gshadow。",
			"",
			[]string{"T1003.008"},
			[]Pattern{
				{ID: "shd", Field: "raw", Operator: PatternRegexp, Value: `(?i)\b(?:cat|head|tail|less|more|grep|awk|sed|cp|tar|base64|unshadow)\s+[^\r\n]{0,80}/etc/(?:shadow|gshadow)\b`},
			},
		),
		newBuiltinRule(
			"hn-builtin-cred-ssh-key-hunt", "cred-ssh-key-hunt",
			"搜索与读取 SSH 私钥", "credential_access", "high",
			"搜集用户目录或 /root/.ssh 下的私钥文件。",
			"",
			[]string{"T1552.004"},
			[]Pattern{
				{ID: "key", Field: "raw", Operator: PatternRegexp, Value: `(?i)\b(?:cat|tar|scp|cp|find|grep|base64)\s+[^\r\n]{0,100}(?:\.ssh/id_(?:rsa|ed25519|ecdsa|dsa)|/root/\.ssh/)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-cred-cloud-creds", "cred-cloud-creds",
			"云元数据与凭据文件搜集", "credential_access", "high",
			"访问 AWS/GCP/Aliyun 元数据临时凭据或读取 .aws/.kube/.docker 凭据文件。",
			"",
			[]string{"T1552.001"},
			[]Pattern{
				{ID: "cc", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:169\.254\.169\.254/latest/meta-data/iam/security-credentials|metadata\.google\.internal/computeMetadata|100\.100\.100\.200/latest/meta-data/ram/security-credentials|\.aws/credentials\b|\.kube/config\b|\.docker/config\.json\b)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-cred-history-hunt", "cred-history-hunt",
			"命令与数据库历史文件凭据搜索", "credential_access", "medium",
			"读取 shell/mysql/psql/python 历史记录以提取明文口令。",
			"",
			[]string{"T1552.003"},
			[]Pattern{
				{ID: "hist", Field: "raw", Operator: PatternRegexp, Value: `(?i)\b(?:cat|grep|awk|sed|tail|head|less|cp)\s+[^\r\n]{0,80}(?:\.bash_history|\.zsh_history|\.mysql_history|\.psql_history|\.python_history)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-cred-trufflehog-scanner", "cred-trufflehog-scanner",
			"凭据扫描与信息搜集工具执行", "credential_access", "high",
			"检测到 TruffleHog/Gitleaks/LaZagne/LinPEAS 等秘密扫描与提权枚举工具。",
			"",
			[]string{"T1552.001", "T1588.002"},
			[]Pattern{
				{ID: "tool", Field: "raw", Operator: PatternRegexp, Value: `(?i)\b(?:trufflehog|gitleaks|ggshield|lazagne|linpeas|linseas)\b`},
			},
		),
		newBuiltinRule(
			"hn-builtin-cred-bulk-sensitive-read", "cred-bulk-sensitive-read",
			"单指令批量读取敏感文件", "credential_access", "medium",
			"单条事件或命令同时引用至少两类敏感系统/凭据配置文件。",
			"2 of ($s*)",
			[]string{"T1005", "T1083"},
			[]Pattern{
				{ID: "s_passwd", Field: "raw", Operator: PatternContains, Value: "/etc/passwd", NoCase: true},
				{ID: "s_shadow", Field: "raw", Operator: PatternContains, Value: "/etc/shadow", NoCase: true},
				{ID: "s_ssh", Field: "raw", Operator: PatternContains, Value: ".ssh/", NoCase: true},
				{ID: "s_env", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:^|[\s/])\.env(?:\b|$)`},
				{ID: "s_spring", Field: "raw", Operator: PatternContains, Value: "application-prod.yml", NoCase: true},
				{ID: "s_aws", Field: "raw", Operator: PatternContains, Value: ".aws/credentials", NoCase: true},
				{ID: "s_wp", Field: "raw", Operator: PatternContains, Value: "wp-config.php", NoCase: true},
				{ID: "s_kube", Field: "raw", Operator: PatternContains, Value: "kubeconfig", NoCase: true},
			},
		),

		// --- 11. Defense Evasion (7 rules, strictly TA0005) ---
		newBuiltinRule(
			"hn-builtin-evasion-auditctl-tamper", "evasion-auditctl-tamper",
			"禁用审计与运行时安全组件", "defense_evasion", "critical",
			"清空 auditctl 规则或停止 auditd/rsyslog/falco/tracee 安全审计服务。",
			"",
			[]string{"T1562.001"},
			[]Pattern{
				{ID: "aud", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\bauditctl\s+-(?:D|e\s*0)\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:auditd|rsyslog|syslog-ng|falco|tracee)\b|\bservice\s+(?:auditd|rsyslog)\s+stop\b)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-evasion-log-clear", "evasion-log-clear",
			"清空或销毁系统审计日志", "defense_evasion", "high",
			"截断、删除或覆写 /var/log 下的 auth/secure/syslog/audit 日志。",
			"",
			[]string{"T1070.002"},
			[]Pattern{
				{ID: "lc", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:>\s*/var/log/(?:auth\.log|secure|messages|syslog|wtmp|btmp|lastlog|audit/audit\.log)|\btruncate\s+-s\s*0\s+/var/log/|\brm\s+-[rf]+\s+/var/log/(?:auth|secure|audit|syslog)|\bshred\s+[^\r\n]{0,60}/var/log/)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-evasion-history-clear", "evasion-history-clear",
			"清除命令历史痕迹", "defense_evasion", "medium",
			"执行 history -c、HISTSIZE=0 或清空 .bash_history 以规避取证。",
			"",
			[]string{"T1070.003"},
			[]Pattern{
				{ID: "hc", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bexport\s+HISTSIZE=0\b|\bHISTFILE=/dev/null\b|>\s*~?/\.bash_history\b|\brm\s+-[rf]+\s+[^\r\n]*\.bash_history)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-evasion-firewall-flush", "evasion-firewall-flush",
			"清空或关闭主机防火墙", "defense_evasion", "high",
			"执行 iptables -F、ufw disable、nft flush ruleset 或停止 firewalld。",
			"",
			[]string{"T1562.004"},
			[]Pattern{
				{ID: "fw", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\biptables\s+(?:-F|--flush|-X)\b|\bufw\s+disable\b|\bnft\s+flush\s+ruleset\b|\bsystemctl\s+(?:stop|disable)\s+(?:firewalld|ufw)\b)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-evasion-chattr-immutable", "evasion-chattr-immutable",
			"移除文件不可变属性 (chattr -i)", "defense_evasion", "high",
			"使用 chattr -i/-a 解除系统关键文件或日志保护属性。",
			"",
			[]string{"T1222.002"},
			[]Pattern{
				{ID: "chattr", Field: "raw", Operator: PatternRegexp, Value: `(?i)\bchattr\s+-[a-zA-Z]*[ia]\b`},
			},
		),
		newBuiltinRule(
			"hn-builtin-evasion-timestomp", "evasion-timestomp",
			"修改文件时间戳 (Timestomp)", "defense_evasion", "medium",
			"通过 touch -r/-t/-d 伪造落地文件或后门的修改时间。",
			"",
			[]string{"T1070.006"},
			[]Pattern{
				{ID: "ts", Field: "raw", Operator: PatternRegexp, Value: `(?i)\btouch\s+(?:-[a-z]*[rt]\s+\S+|-[a-z]*d\s+['"]?\d{4}-\d{2}-\d{2})`},
			},
		),
		newBuiltinRule(
			"hn-builtin-evasion-tmp-dotfile", "evasion-tmp-dotfile",
			"临时目录隐藏点文件创建", "defense_evasion", "medium",
			"在 /tmp、/dev/shm 或 /var/tmp 下创建隐藏点文件或目录以藏匿载荷。",
			"",
			[]string{"T1564.001", "T1027"},
			[]Pattern{
				{ID: "dot", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:>|touch|cp|mv|curl\s+-[oO]|wget\s+-O|mkdir)\s+/(?:tmp|dev/shm|var/tmp)/\.[a-zA-Z0-9][a-zA-Z0-9._-]{1,60}`},
			},
		),

		// --- 12. C2, DNS & Tunneling (6 rules) ---
		newBuiltinRule(
			"hn-builtin-dns-oob-callback", "dns-oob-callback",
			"DNS/OOB 外带回连探测", "c2_dns_tunnel", "high",
			"载荷或查询中包含常见公开 OOB 带外验证平台域名。",
			"",
			[]string{"T1071.004", "T1595.002"},
			[]Pattern{
				{ID: "oob", Field: "raw", Operator: PatternRegexp, Value: `(?i)\b[a-z0-9-]{1,40}\.(?:interact\.sh|interactsh\.com|oast\.pro|oast\.live|oast\.site|oast\.online|oast\.fun|oast\.me|dnslog\.cn|ceye\.io|burpcollaborator\.net|canarytokens\.com)\b`},
			},
		),
		newBuiltinRule(
			"hn-builtin-dns-b64-exfil", "dns-b64-exfil",
			"DNS 长子域编码外传", "c2_dns_tunnel", "high",
			"DNS 流量中出现连续高熵/Base64 样式超长多级子域名。",
			"($svc or $et) and $qname",
			[]string{"T1048.003", "T1071.004"},
			[]Pattern{
				{ID: "svc", Field: "service", Operator: PatternContains, Value: "dns", NoCase: true},
				{ID: "et", Field: "event_type", Operator: PatternContains, Value: "dns", NoCase: true},
				{ID: "qname", Field: "raw", Operator: PatternRegexp, Value: `(?i)\b[a-z0-9_-]{24,63}\.[a-z0-9_-]{20,63}\.[a-z0-9-]+\.[a-z]{2,12}\b`},
			},
		),
		newBuiltinRule(
			"hn-builtin-dns-txt-exec", "dns-txt-exec",
			"DNS TXT 记录下载解码执行", "c2_dns_tunnel", "high",
			"使用 dig/nslookup 获取 TXT 记录后直接解码或送入 Shell 执行。",
			"",
			[]string{"T1071.004", "T1059"},
			[]Pattern{
				{ID: "txt", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\bdig\b[^\r\n]{0,80}\bTXT\b[^\r\n]{0,80}\|\s*(?:base64\s+-d|(?:ba)?sh)|\bnslookup\s+-q(?:uery)?=txt\b[^\r\n]{0,80}\|\s*(?:ba)?sh)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-c2-cobaltstrike-beacon", "c2-cobaltstrike-beacon",
			"Cobalt Strike Beacon 通信特征", "c2_dns_tunnel", "critical",
			"检测高置信度 Cobalt Strike HTTP/命名管道/模块信标特征。",
			"",
			[]string{"T1071.001", "T1573"},
			[]Pattern{
				{ID: "cs", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:X-CobaltStrike-|/submit\.php\?id=[0-9]{8,}|MSSE-\d+-server|\b(?:beacon\.dll|cobaltstrike|reflective_dll)\b)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-c2-empire-beacon", "c2-empire-beacon",
			"PowerShell Empire HTTP 信标特征", "c2_dns_tunnel", "high",
			"匹配 Empire 默认登录/任务路径与 Base64 会话 Cookie 组合。",
			"$path and $cookie",
			[]string{"T1071.001", "T1059.001"},
			[]Pattern{
				{ID: "path", Field: "path", Operator: PatternRegexp, Value: `(?i)/(?:login/process\.php|admin/get\.php|news\.php)(?:\?|$)`},
				{ID: "cookie", Field: "headers", Operator: PatternRegexp, Value: `(?i)session=[A-Za-z0-9+/]{24,}={0,2}`},
			},
		),
		newBuiltinRule(
			"hn-builtin-c2-tunnel-tool", "c2-tunnel-tool",
			"内网穿透与反向隧道工具", "c2_dns_tunnel", "high",
			"检测 ngrok/chisel/frpc/cloudflared/localtonet 隧道建立命令或临时穿透域名。",
			"",
			[]string{"T1572", "T1090"},
			[]Pattern{
				{ID: "tun", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\b(?:ngrok|chisel|frpc|ew_for_linux|localtonet|cloudflared\s+tunnel)\b[^\r\n]{0,80}(?:tcp|http|socks|client|connect|server|-R\s+\d+)|\.ngrok(?:-free)?\.app\b|\.trycloudflare\.com\b)`},
			},
		),

		// --- 13. Cryptominer (3 rules) ---
		newBuiltinRule(
			"hn-builtin-miner-xmrig-exec", "miner-xmrig-exec",
			"挖矿程序与参数特征", "cryptominer", "critical",
			"检测 xmrig/minerd/cpuminer/t-rex 进程名及典型算力配置参数。",
			"",
			[]string{"T1496"},
			[]Pattern{
				{ID: "xmrig", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\bxmrig\b|\bminerd\b|\bcpuminer\b|\bt-rex\b\s+-[ao]\s+stratum|--donate-level=\d+|--cpu-max-threads-hint=\d+|--randomx-mode=)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-miner-stratum-pool", "miner-stratum-pool",
			"Stratum 矿池协议连接", "cryptominer", "critical",
			"检测 stratum+tcp/ssl/tls 矿池协议地址。",
			"",
			[]string{"T1496", "T1571"},
			[]Pattern{
				{ID: "stratum", Field: "raw", Operator: PatternRegexp, Value: `(?i)stratum\+(?:tcp|ssl|tls)://[a-z0-9._-]+:\d{2,5}`},
			},
		),
		newBuiltinRule(
			"hn-builtin-miner-monero-pool-dns", "miner-monero-pool-dns",
			"门罗币常见矿池域名解析", "cryptominer", "high",
			"检测已知 XMR/Monero 矿池域名请求。",
			"",
			[]string{"T1496", "T1071.004"},
			[]Pattern{
				{ID: "pool", Field: "raw", Operator: PatternRegexp, Value: `(?i)\b(?:pool\.supportxmr\.com|xmr\.nanopool\.org|moneroocean\.stream|xmrpool\.eu|pool\.minexmr\.com|gulf\.moneroocean\.stream)\b`},
			},
		),

		// --- 14. Staging & Discovery (3 rules) ---
		newBuiltinRule(
			"hn-builtin-staging-nohup-detached", "staging-nohup-detached",
			"nohup 后台脱离终端驻留执行", "staging_discovery", "medium",
			"使用 nohup 将输出重定向至 /dev/null 并在后台持续运行载荷。",
			"",
			[]string{"T1059.004", "T1105"},
			[]Pattern{
				{ID: "nohup", Field: "raw", Operator: PatternRegexp, Value: `(?i)\bnohup\s+\S+[^\r\n]{0,160}(?:>\s*/dev/null|/dev/null\s+2>&1\s*&|2>&1\s*&\s*$)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-discovery-container-check", "discovery-container-check",
			"容器环境探测", "staging_discovery", "medium",
			"探测 /.dockerenv、/proc/1/cgroup 或 /proc/self/environ 判断是否身处容器。",
			"",
			[]string{"T1613", "T1082"},
			[]Pattern{
				{ID: "ctr", Field: "raw", Operator: PatternRegexp, Value: `(?i)(?:\bls\s+[^\r\n]{0,40}/\.dockerenv\b|\bcat\s+/proc/1/cgroup\b|\bcat\s+/proc/self/environ\b|\bstat\s+/\.dockerenv\b)`},
			},
		),
		newBuiltinRule(
			"hn-builtin-discovery-scanner-ua", "discovery-scanner-ua",
			"常见漏洞扫描器 User-Agent", "staging_discovery", "low",
			"HTTP User-Agent 头匹配 sqlmap/nuclei/nikto/gobuster/hydra 等扫描工具。",
			"",
			[]string{"T1595.002"},
			[]Pattern{
				{ID: "ua", Field: "headers", Operator: PatternRegexp, Value: `(?i)user-agent["']?\s*[:=]\s*["']?[^"\r\n]{0,60}\b(?:sqlmap|nikto|nuclei|masscan|zgrab|dirbuster|gobuster|ffuf|feroxbuster|acunetix|nessus|openvas|wpscan|hydra|medusa)\b`},
			},
		),
	}
}
