package httpapi

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/agent/protocol"
	"github.com/honeynet/honeynet/internal/store"
)

func (a *API) rotateNodeToken(c *gin.Context) {
	var item store.Node
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "NODE_NOT_FOUND", "节点不存在")
		return
	}
	token, err := a.issueNodeToken(&item)
	if err != nil {
		fail(c, 500, "TOKEN_ERROR", "签发节点令牌失败")
		return
	}
	relay := a.nodeRelayMeta(item)
	agentURL := a.effectiveAgentURL(relay)
	ok(c, gin.H{"node": item, "registration_token": token, "expires_at": item.TokenExpiresAt, "agent_url": agentURL, "ca_sha256": a.pki.CAFingerprint(), "mtls": true, "install_command": a.installCommandWithRelay(item.ID, token, relay), "install_commands": a.installCommandsWithRelay(item.ID, token, relay)})
}

func (a *API) nodeInstall(c *gin.Context) {
	a.issueNodeInstallResponse(c, false)
}

func (a *API) nodeInstallCommand(c *gin.Context) {
	a.issueNodeInstallResponse(c, true)
}

func (a *API) issueNodeInstallResponse(c *gin.Context, includeSingle bool) {
	var item store.Node
	if a.db.First(&item, "id = ?", c.Param("id")).Error != nil {
		fail(c, 404, "NODE_NOT_FOUND", "节点不存在")
		return
	}
	requestedRole := strings.TrimSpace(c.Query("role"))
	effectiveRole := item.Role
	if requestedRole != "" {
		r, okRole := normalizeNodeRole(requestedRole)
		if !okRole {
			fail(c, http.StatusBadRequest, "INVALID_NODE_ROLE", "role 仅支持 full、edge_lite 或 sandbox")
			return
		}
		effectiveRole = r
	}
	if effectiveRole == "" {
		effectiveRole = protocol.AgentRoleFull
	}
	token, err := a.issueNodeToken(&item)
	if err != nil {
		fail(c, 500, "TOKEN_ERROR", "签发节点令牌失败")
		return
	}
	relay := a.nodeRelayMeta(item)
	agentURL := a.effectiveAgentURL(relay)
	cmds := a.installCommandsWithRelayAndRole(item.ID, token, relay, effectiveRole)
	resp := gin.H{
		"node":               item,
		"role":               effectiveRole,
		"registration_token": token,
		"agent_url":          agentURL,
		"ca_sha256":          a.pki.CAFingerprint(),
		"mtls":               true,
		"install_commands":   cmds,
		"expires_at":         item.TokenExpiresAt,
	}
	if includeSingle {
		resp["install_command"] = cmds["linux"]
	}
	if hints := roleInstallHints(effectiveRole); len(hints) > 0 {
		resp["sandbox_hints"] = hints
	}
	ok(c, resp)
}

func roleInstallHints(role string) []string {
	switch role {
	case protocol.AgentRoleSandbox:
		return []string{
			"注册时将自动签发包含 ExtKeyUsageServerAuth 与 spiffe://honeynet/sandbox/<id> 的沙箱证书",
			"若采用直连模式 (direct_sandbox)，请在防火墙仅放行来自 edge_lite 节点的 mTLS 隧道端口",
			"若处于 NAT 后方，可使用 server_brokered 经 Server :8443 (/agent/v1/tunnel) 建立反向隧道",
		}
	case protocol.AgentRoleEdgeLite:
		return []string{
			"edge_lite 角色将使用独立隔离的 /etc/honeynet-edge/agent.json 与 honeynet-edge-agent.service",
			"edge_lite 仅转发 L4 流量并执行边缘 response 租约，不会启动本地蜜罐运行时",
		}
	default:
		return nil
	}
}

func (a *API) needsConsoleCA() bool {
	return a.cfg.TLSEnabled && !a.cfg.UsesExternalConsoleCertificate() && (a.consoleStatus == nil || !a.consoleStatus().Trusted)
}

func (a *API) nodeRelayMeta(node store.Node) store.DomainRelayMeta {
	if a.db == nil {
		return store.DomainRelayMeta{}
	}
	var domain store.NetworkDomain
	if err := a.db.Select("relay_meta").First(&domain, "id = ?", store.EffectiveDomainID(node.PrimaryDomainID)).Error; err != nil {
		return store.DomainRelayMeta{}
	}
	return decodeRelayMeta(domain.RelayMeta)
}

func (a *API) effectiveAgentURL(relay store.DomainRelayMeta) string {
	if strings.TrimSpace(relay.AgentPublicURL) != "" {
		return strings.TrimSpace(relay.AgentPublicURL)
	}
	return a.cfg.AgentPublicURL
}

func (a *API) installCommand(nodeID, token string) string {
	return a.installCommandWithRelay(nodeID, token, store.DomainRelayMeta{})
}

func (a *API) installCommandWithRelay(nodeID, token string, relay store.DomainRelayMeta) string {
	return a.installCommandWithRelayAndRole(nodeID, token, relay, "")
}

func (a *API) installCommandWithRelayAndRole(nodeID, token string, relay store.DomainRelayMeta, role string) string {
	agentURL := a.effectiveAgentURL(relay)
	arguments := fmt.Sprintf("--server %s --agent-url %s --ca-sha256 %s --node-id %s --token %s",
		shellQuote(a.cfg.PublicURL), shellQuote(agentURL), shellQuote(a.pki.CAFingerprint()), shellQuote(nodeID), shellQuote(token))
	if r := strings.TrimSpace(role); r != "" && r != protocol.AgentRoleFull {
		arguments += " --role " + shellQuote(r)
	}
	if strings.TrimSpace(relay.ProxyURL) != "" {
		arguments += " --proxy " + shellQuote(strings.TrimSpace(relay.ProxyURL))
	}
	if a.needsConsoleCA() {
		caBase64 := base64.StdEncoding.EncodeToString(a.pki.CACertificatePEM())
		return fmt.Sprintf("umask 077; CA=$(mktemp /tmp/honeynet-console-ca.XXXXXX); INSTALLER=$(mktemp /tmp/honeynet-install.XXXXXX); cleanup(){ rm -f \"$CA\" \"$INSTALLER\"; }; trap cleanup EXIT HUP INT TERM; printf '%%s' %s | base64 -d >\"$CA\"; curl -fsSL --cacert \"$CA\" %s/download/install-agent.sh -o \"$INSTALLER\"; sudo sh \"$INSTALLER\" --console-ca \"$CA\" %s",
			shellQuote(caBase64), shellQuote(a.cfg.PublicURL), arguments)
	}
	return fmt.Sprintf("umask 077; INSTALLER=$(mktemp /tmp/honeynet-install.XXXXXX); trap 'rm -f \"$INSTALLER\"' EXIT HUP INT TERM; curl -fsSL %s/download/install-agent.sh -o \"$INSTALLER\"; sudo sh \"$INSTALLER\" %s", shellQuote(a.cfg.PublicURL), arguments)
}

func (a *API) installCommands(nodeID, token string) gin.H {
	return a.installCommandsWithRelay(nodeID, token, store.DomainRelayMeta{})
}

func (a *API) installCommandsWithRelay(nodeID, token string, relay store.DomainRelayMeta) gin.H {
	return a.installCommandsWithRelayAndRole(nodeID, token, relay, "")
}

func (a *API) installCommandsWithRelayAndRole(nodeID, token string, relay store.DomainRelayMeta, role string) gin.H {
	agentURL := a.effectiveAgentURL(relay)
	psExtra := ""
	dockerEnvExtra := ""
	dockerArgExtra := ""
	if r := strings.TrimSpace(role); r != "" && r != protocol.AgentRoleFull {
		psExtra += " -Role " + powerShellQuote(r)
		dockerArgExtra += " --role " + shellQuote(r)
	}
	if proxyURL := strings.TrimSpace(relay.ProxyURL); proxyURL != "" {
		psExtra += " -Proxy " + powerShellQuote(proxyURL)
		dockerEnvExtra = " -e HTTPS_PROXY=" + shellQuote(proxyURL) + " -e HTTP_PROXY=" + shellQuote(proxyURL)
		dockerArgExtra += " --proxy " + shellQuote(proxyURL)
	}
	windowsCommand := fmt.Sprintf("$script=Join-Path $env:TEMP ('honeynet-install-'+[Guid]::NewGuid().ToString('N')+'.ps1'); try { Invoke-WebRequest -UseBasicParsing %s -OutFile $script; . $script; Install-HoneynetAgent -Server %s -AgentURL %s -CASHA256 %s -NodeID %s -Token %s%s } finally { Remove-Item -Force -ErrorAction SilentlyContinue $script }",
		powerShellQuote(a.cfg.PublicURL+"/download/install-agent.ps1"), powerShellQuote(a.cfg.PublicURL), powerShellQuote(agentURL), powerShellQuote(a.pki.CAFingerprint()), powerShellQuote(nodeID), powerShellQuote(token), psExtra)
	if a.needsConsoleCA() {
		caBase64 := base64.StdEncoding.EncodeToString(a.pki.CACertificateDER())
		windowsCommand = fmt.Sprintf("$caPath=Join-Path $env:TEMP ('honeynet-ca-'+[Guid]::NewGuid().ToString('N')+'.cer'); $script=Join-Path $env:TEMP ('honeynet-install-'+[Guid]::NewGuid().ToString('N')+'.ps1'); $imported=$false; try { [IO.File]::WriteAllBytes($caPath,[Convert]::FromBase64String(%s)); $ca=New-Object Security.Cryptography.X509Certificates.X509Certificate2($caPath); if (-not (Get-ChildItem Cert:\\CurrentUser\\Root | Where-Object Thumbprint -eq $ca.Thumbprint)) { Import-Certificate -FilePath $caPath -CertStoreLocation Cert:\\CurrentUser\\Root | Out-Null; $imported=$true }; Invoke-WebRequest -UseBasicParsing %s -OutFile $script; . $script; Install-HoneynetAgent -Server %s -AgentURL %s -CASHA256 %s -NodeID %s -Token %s%s } finally { if ($imported -and $ca) { Remove-Item -Force ('Cert:\\CurrentUser\\Root\\'+$ca.Thumbprint) }; Remove-Item -Force -ErrorAction SilentlyContinue $caPath,$script }",
			powerShellQuote(caBase64), powerShellQuote(a.cfg.PublicURL+"/download/install-agent.ps1"), powerShellQuote(a.cfg.PublicURL), powerShellQuote(agentURL), powerShellQuote(a.pki.CAFingerprint()), powerShellQuote(nodeID), powerShellQuote(token), psExtra)
	}
	linuxCommand := a.installCommandWithRelayAndRole(nodeID, token, relay, role)
	dockerCommand := fmt.Sprintf("docker run -d --name honeynet-agent --restart unless-stopped -e HONEYPOT_IMMUTABLE_RUNTIME=1%s -v honeynet-agent-state:/var/lib/honeynet-agent honeynet/agent:latest --server %s --agent-url %s --ca-sha256 %s --node-id %s --registration-token %s --disable-self-update%s",
		dockerEnvExtra, shellQuote(a.cfg.PublicURL), shellQuote(agentURL), shellQuote(a.pki.CAFingerprint()), shellQuote(nodeID), shellQuote(token), dockerArgExtra)
	return gin.H{
		"linux":               linuxCommand,
		"darwin":              linuxCommand,
		"windows":             windowsCommand,
		"docker":              dockerCommand,
		"available":           true,
		"console_tls_enabled": a.cfg.TLSEnabled,
		"local_enrollment":    a.cfg.LocalEnrollment(),
	}
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func powerShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}
