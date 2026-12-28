export type EpisodeStage = 'recon' | 'probing' | 'credential_access' | 'lateral_pivot' | 'payload_staging' | 'closed';

export type AttackEpisode = {
  id: string;
  network_domain_id: string;
  network_domain_name?: string;
  dossier_id: string;
  source_ip: string;
  stage: string;
  status: string;
  risk_score: number;
  actor_class: string;
  raw_event_count: number;
  alert_count: number;
  distinct_services: number;
  distinct_targets: number;
  ingress_modes?: string[] | string;
  client_fps?: string[] | string;
  canary_ids?: string[] | string;
  artifact_sha256s?: string[] | string;
  mitre_techniques?: string[] | string;
  sequence_hits?: string[] | string;
  first_seen_at: string;
  last_seen_at: string;
  promoted_incident_id?: string;
  revision?: number;
};

export type RelatedDossierHint = {
  dossier_id: string;
  reasons: string[];
  score: number;
};

export type AttackerDossier = {
  id: string;
  status: string;
  max_stage: string;
  max_risk_score: number;
  actor_class: string;
  episode_count: number;
  total_events: number;
  observed_ips?: string[] | string;
  identity_anchors?: string[] | string;
  client_fps?: string[] | string;
  patient_zero_nodes?: string[] | string;
  mitre_techniques?: string[] | string;
  sequence_hits?: string[] | string;
  first_seen_at: string;
  last_seen_at: string;
  confirmed_reason?: string;
  revision?: number;
  related_dossiers?: RelatedDossierHint[];
};

export type WebBundleCaptureProfile = {
  action_path?: string;
  method?: string;
  username_fields?: string[];
  password_fields?: string[];
  token_fields?: string[];
  capture_fields?: string[];
  json_login_endpoints?: string[];
};

export type WebBundleErrorProfile = {
  status_code?: number;
  content_type?: string;
  language?: string;
  body?: string;
};

export type WebBundle = {
  id: string;
  sha256: string;
  name: string;
  source_url?: string;
  favicon_mmh3?: number;
  capture_fields?: WebBundleCaptureProfile | string[] | string;
  error_profile?: WebBundleErrorProfile | string;
  file_count: number;
  total_bytes: number;
  revision?: number;
  created_at?: string;
  updated_at?: string;
};

export type ResponseLease = {
  id: string;
  lease_id?: string;
  node_id: string;
  node_name?: string;
  network_domain_id: string;
  network_domain_name?: string;
  episode_id?: string;
  attacker_ip: string;
  action: 'block_ingress' | 'rate_limit' | 'capture_pcap' | string;
  status: string;
  rate_per_sec?: number;
  burst?: number;
  pcap_max_bytes?: number;
  pcap_artifact_sha256?: string;
  expires_at: string;
  applied_digest?: string;
  protected_check?: string;
  protected_passed?: boolean;
  revision?: number;
  created_at?: string;
};

export type DelegationToken = {
  id: string;
  user_id: string;
  max_role: string;
  network_domain_id: string;
  network_domain_name?: string;
  scopes?: string[] | string;
  token_prefix: string;
  expires_at: string;
  revoked_at?: string | null;
  last_used_at?: string | null;
  created_at?: string;
};

export type ActionProposal = {
  id: string;
  proposer_user_id: string;
  delegation_id?: string;
  action_kind: string;
  network_domain_id: string;
  network_domain_name?: string;
  canonical_params?: Record<string, unknown> | string;
  proposal_sha256: string;
  protected_check: string;
  blast_radius?: Record<string, unknown> | string;
  rollback_preview?: string;
  status: string;
  expires_at: string;
  confirmed_by?: string;
  confirmed_at?: string | null;
  rejected_by?: string;
  rejected_at?: string | null;
  rejection_reason?: string;
  reject_reason?: string;
  created_at?: string;
};

export type MCPToolInfo = {
  name: string;
  description?: string;
  action_kind?: string;
};

export type MCPStatus = {
  enabled: boolean;
  endpoint: string;
  proposal_ttl_sec: number;
  tools: (MCPToolInfo | string)[];
};

export type ResponsePolicy = {
  id: string;
  name: string;
  enabled: boolean;
  network_domain_id: string;
  network_domain_name?: string;
  trigger_stage: string;
  min_risk_score: number;
  action: 'block_ingress' | 'rate_limit' | 'capture_pcap' | string;
  duration_sec: number;
  rate_per_sec?: number;
  burst?: number;
  node_id?: string;
  pcap_max_bytes?: number;
  last_triggered_at?: string | null;
  created_at?: string;
  updated_at?: string;
};

export type EdgeTunnelRouteInput = {
  route_id?: string;
  network_domain_id: string;
  listen_mode: 'port_bind' | 'darkip_tproxy';
  bind_ip?: string;
  protocol: 'tcp' | 'udp';
  listen_port: number;
  sandbox_node_id: string;
  sandbox_addr?: string;
  target_pot_id: string;
  target_port: number;
  max_conns?: number;
  idle_timeout_sec?: number;
};

export const EPISODE_STAGES: { key: EpisodeStage; label: string; short: string; color: string; step: number }[] = [
  { key: 'recon', label: '侦察扫描', short: '1. 侦察', color: 'gray', step: 1 },
  { key: 'probing', label: '服务试探', short: '2. 试探', color: 'arcoblue', step: 2 },
  { key: 'credential_access', label: '凭据尝试', short: '3. 凭据', color: 'orange', step: 3 },
  { key: 'lateral_pivot', label: '横向移动', short: '4. 横向', color: 'red', step: 4 },
  { key: 'payload_staging', label: '载荷投递', short: '5. 投递', color: 'magenta', step: 5 },
];

const stageLookup = new Map<string, { label: string; short: string; color: string; step: number }>([
  ...EPISODE_STAGES.map((item): [string, { label: string; short: string; color: string; step: number }] => [item.key, item]),
  ['closed', { label: '已结束', short: '已结束', color: 'gray', step: 6 }],
]);

export function stageMeta(stage?: string) {
  const key = String(stage || '').trim().toLowerCase();
  return stageLookup.get(key) || { label: stage || '未知阶段', short: stage || '未知', color: 'gray', step: 0 };
}

export function episodeStatusMeta(status?: string) {
  switch (String(status || '').trim().toLowerCase()) {
    case 'active': return { label: '进行中', color: 'arcoblue' };
    case 'promoted_incident': return { label: '已转工单', color: 'green' };
    case 'closed': return { label: '已结束', color: 'gray' };
    default: return { label: status || '未知', color: 'gray' };
  }
}

export function dossierStatusMeta(status?: string) {
  switch (String(status || '').trim().toLowerCase()) {
    case 'confirmed': return { label: '已确认关联', color: 'red' };
    case 'tracking': return { label: '持续观察', color: 'arcoblue' };
    case 'archived': return { label: '已归档', color: 'gray' };
    default: return { label: status || '未知', color: 'gray' };
  }
}

const confirmedReasonLabels: Record<string, string> = {
  canary_pivot: '追踪令牌跨节点横向命中',
  decoy_proc_actor: '主机诱饵进程命中',
  rare_artifact_cross_ip: '独有捕获样本跨 IP 复现',
  ssh_key_cross_ip: '非公开 SSH 公钥跨 IP 复现',
  mass_botnet_suspected: '关联 IP 达 64 上限已自动拆分',
};

export function confirmedReasonLabel(reason?: string) {
  const raw = String(reason || '').trim();
  if (!raw) return '—';
  return raw
    .split(';')
    .map((part) => confirmedReasonLabels[part.trim()] || part.trim())
    .filter(Boolean)
    .join(' · ');
}

const actorClassMap: Record<string, { label: string; color: string }> = {
  interactive_human: { label: '真人交互', color: 'red' },
  human: { label: '真人交互', color: 'red' },
  headless_browser: { label: '无头浏览器', color: 'gold' },
  autonomous_crawler: { label: '自动化爬虫 / AI', color: 'purple' },
  spoofed_tool: { label: '伪造 UA 工具', color: 'orange' },
  mass_scanner: { label: '批量扫描器', color: 'gray' },
  unknown: { label: '未判定', color: 'gray' },
};

export function actorClassMeta(actorClass?: string) {
  const key = String(actorClass || '').trim().toLowerCase();
  return actorClassMap[key] || { label: actorClass || '未判定', color: 'gray' };
}

const clientSignalLabels: Record<string, string> = {
  ja3_ua_mismatch: 'TLS JA3 与 UA 浏览器特征矛盾',
  missing_sec_fetch: '缺失现代浏览器 Sec-Fetch 头',
  missing_sec_ch_ua: '缺失 Sec-Ch-Ua 客户端提示',
  os_ua_stack_mismatch: 'TCP SYN 协议栈与 UA 系统矛盾',
  alpn_downgrade: '现代浏览器声明下未协商 HTTP/2',
  stateless_scanner: '无状态扫描器 TCP 指纹',
  dom_canary_trap: '命中非渲染爬虫陷阱路由',
  robots_disallow_hit: '自动访问 robots.txt 禁止路径',
  webdriver_flag: '检测到 WebDriver 自动化标记',
  headless_ua_ch: '检测到 Headless UA-CH 标识',
  has_pointer_or_key_event: '观测到真实键鼠交互事件',
  viewport_nonzero: '非零浏览器视口尺寸',
};

export function clientSignalLabel(signal: string) {
  return clientSignalLabels[signal] || signal;
}

export function riskScoreColor(score?: number) {
  const n = Number(score || 0);
  if (n >= 85) return '#cf1322';
  if (n >= 60) return '#d4380d';
  if (n >= 35) return '#d48806';
  return '#165dff';
}

export function asRecord(raw: unknown): Record<string, unknown> {
  if (!raw) return {};
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, unknown> : {};
    } catch {
      return {};
    }
  }
  return typeof raw === 'object' && !Array.isArray(raw) ? raw as Record<string, unknown> : {};
}

export function asStringList(raw: unknown): string[] {
  if (!raw) return [];
  if (Array.isArray(raw)) return raw.map((item) => String(item ?? '').trim()).filter(Boolean);
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return [];
    if (trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed);
        return Array.isArray(parsed) ? parsed.map((item) => String(item ?? '').trim()).filter(Boolean) : [];
      } catch {
        return [];
      }
    }
    return [trimmed];
  }
  return [];
}

export function extractBundleCaptureFields(raw: WebBundle['capture_fields']) {
  if (Array.isArray(raw)) {
    return { actionPath: '', method: 'POST', fields: asStringList(raw), usernameFields: [], passwordFields: [], tokenFields: [], jsonEndpoints: [] };
  }
  let parsed: unknown = raw;
  if (typeof raw === 'string') {
    try {
      parsed = JSON.parse(raw);
    } catch {
      return { actionPath: '', method: 'POST', fields: [], usernameFields: [], passwordFields: [], tokenFields: [], jsonEndpoints: [] };
    }
  }
  if (Array.isArray(parsed)) {
    return { actionPath: '', method: 'POST', fields: asStringList(parsed), usernameFields: [], passwordFields: [], tokenFields: [], jsonEndpoints: [] };
  }
  const obj = asRecord(parsed) as WebBundleCaptureProfile;
  const usernameFields = asStringList(obj.username_fields);
  const passwordFields = asStringList(obj.password_fields);
  const tokenFields = asStringList(obj.token_fields);
  const explicit = asStringList(obj.capture_fields);
  const fields = explicit.length > 0 ? explicit : Array.from(new Set([...usernameFields, ...passwordFields, ...tokenFields]));
  return {
    actionPath: typeof obj.action_path === 'string' ? obj.action_path : '',
    method: typeof obj.method === 'string' ? obj.method.toUpperCase() : 'POST',
    fields,
    usernameFields,
    passwordFields,
    tokenFields,
    jsonEndpoints: asStringList(obj.json_login_endpoints),
  };
}

export function extractBundleErrorProfile(raw: WebBundle['error_profile']): WebBundleErrorProfile | undefined {
  const obj = asRecord(raw);
  if (Object.keys(obj).length === 0) return undefined;
  return {
    status_code: typeof obj.status_code === 'number' ? obj.status_code : undefined,
    content_type: typeof obj.content_type === 'string' ? obj.content_type : undefined,
    language: typeof obj.language === 'string' ? obj.language : undefined,
    body: typeof obj.body === 'string' ? obj.body : undefined,
  };
}

export type HardAnchorEntry = {
  kind: 'canary_breadcrumb' | 'tract_sid' | 'ssh_key_fp' | 'rare_artifact' | 'patient_zero';
  label: string;
  value: string;
  color: string;
};

export type SoftSignalEntry = {
  kind: 'ja3' | 'hassh' | 'stack_hint' | 'asn' | 'prefix' | 'other';
  label: string;
  value: string;
};

export function parseHardAnchors(identityAnchors?: unknown, patientZeroNodes?: unknown): HardAnchorEntry[] {
  const out: HardAnchorEntry[] = [];
  for (const item of asStringList(identityAnchors)) {
    const idx = item.indexOf(':');
    const prefix = idx > 0 ? item.slice(0, idx).toLowerCase() : '';
    const value = idx > 0 ? item.slice(idx + 1) : item;
    if (prefix === 'canary_breadcrumb') {
      out.push({ kind: 'canary_breadcrumb', label: '追踪令牌', value, color: 'red' });
    } else if (prefix === 'tract_sid') {
      out.push({ kind: 'tract_sid', label: 'WAF 会话标识', value, color: 'arcoblue' });
    } else if (prefix === 'ssh_key_fp') {
      out.push({ kind: 'ssh_key_fp', label: 'SSH 公钥指纹', value, color: 'purple' });
    } else if (prefix === 'rare_artifact') {
      out.push({ kind: 'rare_artifact', label: '独有捕获样本', value, color: 'orange' });
    } else {
      out.push({ kind: 'rare_artifact', label: prefix || '关键关联依据', value, color: 'arcoblue' });
    }
  }
  for (const node of asStringList(patientZeroNodes)) {
    out.push({ kind: 'patient_zero', label: '泄露源节点', value: node, color: 'red' });
  }
  return out;
}

export function parseSoftSignals(clientFps?: unknown, extraReasons?: string[]): SoftSignalEntry[] {
  const out: SoftSignalEntry[] = [];
  const seen = new Set<string>();
  const pushItem = (raw: string) => {
    const norm = raw.trim();
    if (!norm || seen.has(norm)) return;
    seen.add(norm);
    const idx = norm.indexOf(':');
    const prefix = idx > 0 ? norm.slice(0, idx).toLowerCase() : '';
    const value = idx > 0 ? norm.slice(idx + 1) : norm;
    if (prefix === 'ja3') out.push({ kind: 'ja3', label: 'TLS JA3', value });
    else if (prefix === 'hassh') out.push({ kind: 'hassh', label: 'SSH HASSH', value });
    else if (prefix === 'stack_hint' || prefix === 'stack') out.push({ kind: 'stack_hint', label: 'TCP SYN 协议栈', value });
    else if (prefix === 'asn') out.push({ kind: 'asn', label: '自治系统号 (ASN)', value });
    else if (prefix === 'prefix') out.push({ kind: 'prefix', label: '网段邻近度', value });
    else out.push({ kind: 'other', label: prefix || '辅助指纹', value });
  };
  for (const item of asStringList(clientFps)) pushItem(item);
  for (const item of extraReasons || []) pushItem(item);
  return out;
}

export function responseActionMeta(action?: string) {
  switch (String(action || '').trim().toLowerCase()) {
    case 'block_ingress': return { label: '入站封禁', color: 'red' };
    case 'rate_limit': return { label: '连接限速', color: 'orange' };
    case 'capture_pcap': return { label: '自动抓包', color: 'purple' };
    default: return { label: action || '未知动作', color: 'gray' };
  }
}

export function responseStatusMeta(status?: string) {
  switch (String(status || '').trim().toLowerCase()) {
    case 'active': return { label: '生效中', color: 'green' };
    case 'revoked': return { label: '已吊销', color: 'gray' };
    case 'killed': return { label: '已紧急停用', color: 'gray' };
    case 'expired': return { label: '已过期', color: 'gray' };
    case 'bypassed_protected': return { label: '受保护地址已跳过', color: 'orange' };
    case 'error': return { label: '执行异常', color: 'red' };
    default: return { label: status || '未知', color: 'gray' };
  }
}

export function nodeRoleMeta(role?: string) {
  switch (String(role || '').trim().toLowerCase()) {
    case 'edge_lite': return { label: '边缘转发节点', short: '边缘转发', color: 'cyan' };
    case 'sandbox': return { label: '隔离沙箱节点', short: '隔离沙箱', color: 'purple' };
    default: return { label: '标准节点', short: '标准节点', color: 'arcoblue' };
  }
}

export function proposalActionKindLabel(kind?: string) {
  switch (String(kind || '').trim().toLowerCase()) {
    case 'response.lease': return '封禁与限流处置';
    case 'traction.lease': return 'WAF 流量牵引';
    case 'node.quarantine': return '节点隔离';
    case 'persona.apply': return '主机指纹配置应用';
    case 'block_ingress':
    case 'response.block_ingress':
      return '入站封禁';
    case 'rate_limit':
    case 'response.rate_limit':
      return '连接限速';
    case 'capture_pcap':
    case 'response.capture_pcap':
      return '自动抓包';
    default: return kind || '待审批操作请求';
  }
}

export function proposalStatusMeta(status?: string) {
  switch (String(status || '').trim().toLowerCase()) {
    case 'pending':
    case 'pending_confirm':
      return { label: '待人工确认', color: 'orange' };
    case 'executed': return { label: '已确认执行', color: 'green' };
    case 'expired': return { label: '已超时失效', color: 'gray' };
    case 'rejected': return { label: '已拒绝', color: 'red' };
    default: return { label: status || '未知', color: 'gray' };
  }
}

export function protectedCheckMeta(check?: string) {
  const norm = String(check || '').trim().toLowerCase();
  if (norm === 'passed') {
    return { label: '白名单校验通过', shortLabel: '校验通过', state: 'passed' as const, passed: true, color: 'green' };
  }
  if (norm === 'blocked_protected_ip' || norm.startsWith('blocked')) {
    return { label: '命中受保护地址已跳过', shortLabel: '受保护地址拦截', state: 'blocked' as const, passed: false, color: 'red' };
  }
  if (norm === 'error') {
    return { label: '受保护地址校验异常', shortLabel: '校验异常', state: 'error' as const, passed: false, color: 'orange' };
  }
  return { label: check || '校验状态未知', shortLabel: '状态未知', state: 'unknown' as const, passed: false, color: 'gray' };
}

export function delegationScopeLabel(scope: string) {
  switch (String(scope || '').trim()) {
    case 'investigation:read': return '脱敏只读调查';
    case 'response:propose': return '仅提交待批请求';
    default: return scope;
  }
}

export function formatRemainingTTL(expiresAt?: string, status?: string, nowMs = Date.now()) {
  if ((status && status !== 'active' && status !== 'pending' && status !== 'pending_confirm') || !expiresAt) return '—';
  const target = Date.parse(expiresAt);
  if (!Number.isFinite(target)) return '—';
  const seconds = Math.max(0, Math.floor((target - nowMs) / 1000));
  if (seconds === 0) return '已到期';
  if (seconds < 60) return `${seconds} 秒`;
  const mins = Math.floor(seconds / 60);
  if (mins < 60) return `${mins} 分 ${seconds % 60} 秒`;
  const hours = Math.floor(mins / 60);
  return `${hours} 小时 ${mins % 60} 分`;
}

export function formatBytes(bytes?: number) {
  const val = Number(bytes || 0);
  if (!Number.isFinite(val) || val <= 0) return '0 B';
  if (val < 1024) return `${val} B`;
  if (val < 1024 * 1024) return `${(val / 1024).toFixed(1)} KiB`;
  return `${(val / (1024 * 1024)).toFixed(2)} MiB`;
}

export function isValidSHA256(value?: string) {
  return /^[a-f0-9]{64}$/i.test(String(value || '').trim());
}

export function isCanonicalHostIP(raw: string) {
  const text = raw.trim();
  if (!text || text.includes('/')) return false;
  if (text.includes(':')) {
    return /^[0-9a-f:.]+$/i.test(text) && URL.canParse(`http://[${text}]`);
  }
  const parts = text.split('.');
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255 && String(Number(part)) === part);
}

export type ScenarioGroup<T = any> = {
  key: string;
  name: string;
  source: 'tag' | 'persona' | 'protocol';
  rows: T[];
};

export function deriveScenarioGroups<T extends { config?: any; service?: { protocol?: string } }>(rows: T[]): ScenarioGroup<T>[] {
  const groups = new Map<string, { name: string; source: 'tag' | 'persona' | 'protocol'; rows: T[] }>();
  for (const row of rows) {
    const explicitTag = typeof row.config?.scenario_group === 'string' ? row.config.scenario_group.trim() : '';
    const persona = typeof row.config?.persona_id === 'string' ? row.config.persona_id.trim() : '';
    const proto = row.service?.protocol ? String(row.service.protocol).toUpperCase() : '';
    const key = explicitTag
      ? `tag:${explicitTag}`
      : persona
        ? `persona:${persona}`
        : proto
          ? `proto:${proto}`
          : 'default';
    const label = explicitTag || (persona ? `主机指纹 · ${persona}` : proto ? `${proto} 协议组` : '通用分组');
    const source: 'tag' | 'persona' | 'protocol' = explicitTag ? 'tag' : persona ? 'persona' : 'protocol';
    const entry = groups.get(key) || { name: label, source, rows: [] as T[] };
    entry.rows.push(row);
    groups.set(key, entry);
  }
  return Array.from(groups.entries()).map(([key, val]) => ({ key, ...val }));
}

export function triggerBlobDownload(blob: Blob, filename: string) {
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = href;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(href);
}

function escapeCSVCell(value: unknown): string {
  const raw = value == null ? '' : String(value);
  const neutralized = typeof value === 'string' && /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${neutralized.replaceAll('"', '""')}"`;
}

export function downloadCSV(headers: string[], rows: unknown[][], filename: string) {
  const lines = [headers, ...rows].map((line) => line.map(escapeCSVCell).join(','));
  triggerBlobDownload(new Blob([`\uFEFF${lines.join('\n')}`], { type: 'text/csv;charset=utf-8' }), filename);
}

export type MitreTechniqueItem = {
  id: string;
  name_zh: string;
  name_en: string;
  tactic_id: string;
  is_sub?: boolean;
  parent_id?: string;
  episode_hits: number;
  dossier_hits: number;
  rule_count: number;
};

export type MitreTacticColumn = {
  id: string;
  name_zh: string;
  name_en: string;
  order: number;
  techniques: MitreTechniqueItem[];
};

export type MitreMatrixResponse = {
  tactics: MitreTacticColumn[];
  total_techniques: number;
  covered_techniques: number;
};

export type ScenarioComponent = {
  service_code: string;
  role_label: string;
  default_port: number;
  protocol: string;
};

export type ScenarioBlueprint = {
  id: string;
  name: string;
  category: string;
  description: string;
  components: ScenarioComponent[];
  supports_canary_wiring: boolean;
};

export type DecoyTemplateMeta = {
  kind: string;
  category: 'endpoint_token' | 'cloud_cred' | 'devops_config' | 'breadcrumb' | string;
  label: string;
  default_filename: string;
  description: string;
  token_kind: string;
  supports_docx: boolean;
};

export type ServiceEnvSchemaParam = {
  key: string;
  label: string;
  type: 'text' | 'number' | 'boolean' | 'select' | string;
  default?: unknown;
  description?: string;
  secret?: boolean;
  required?: boolean;
  options?: string[];
};

const sequenceHitMetaMap: Record<string, { label: string; color: string; windowLabel: string }> = {
  'seq:webshell_to_rce': { label: 'WebShell→RCE', color: 'red', windowLabel: '24h 有序攻击序列（WebShell 投递后继命令执行）' },
  'seq:intrusion_to_exfil': { label: '入侵→外传', color: 'orangered', windowLabel: '6h 有序攻击序列（初始入侵后继敏感数据外传）' },
  'seq:webshell_to_c2': { label: 'WebShell→C2', color: 'magenta', windowLabel: '48h 有序攻击序列（WebShell 后继 C2 外联/隧道）' },
};

export function sequenceHitMeta(hit?: string) {
  const key = String(hit || '').trim();
  const matched = sequenceHitMetaMap[key];
  if (matched) return { key, ...matched };
  return {
    key,
    label: key.replace(/^seq:/, '') || '时序命中',
    color: 'red',
    windowLabel: '多步攻击链命中',
  };
}

export const DETECTION_RULE_CATEGORIES: { value: string; label: string }[] = [
  { value: 'xxl_job', label: 'XXL-JOB 调度滥用' },
  { value: 'http_cmdi', label: 'HTTP 命令注入' },
  { value: 'web_exploit', label: 'Web 漏洞利用' },
  { value: 'cloud_native', label: '云原生与容器' },
  { value: 'middleware_db', label: '中间件与数据库' },
  { value: 'ai_llm', label: 'AI / LLM 探测' },
  { value: 'ics_ot', label: '工控 OT / ICS' },
  { value: 'reverse_shell', label: '反弹 Shell' },
  { value: 'persistence', label: '持久化驻留' },
  { value: 'credential_access', label: '凭据窃取' },
  { value: 'defense_evasion', label: '防御规避' },
  { value: 'c2_dns_tunnel', label: 'C2 与 DNS 隧道' },
  { value: 'cryptominer', label: '恶意挖矿' },
  { value: 'staging_discovery', label: '暂存与信息发现' },
];

const detectionCategoryLookup = new Map(DETECTION_RULE_CATEGORIES.map((c) => [c.value, c.label]));

export function detectionCategoryLabel(category?: string) {
  const key = String(category || '').trim();
  if (!key) return '';
  return detectionCategoryLookup.get(key) || key;
}

export const DECOY_TEMPLATE_CATEGORIES: { value: string; label: string; description: string }[] = [
  { value: 'endpoint_token', label: '端点与凭据', description: '.env、SSH 配置、Git 凭据与数据库配置文件' },
  { value: 'cloud_cred', label: '云凭据与 IaC', description: 'AWS CLI 密钥与 Terraform State 敏感输出' },
  { value: 'devops_config', label: 'DevOps 与研发配置', description: 'Kubeconfig、Docker、Spring Boot 与私有 npm 配置' },
  { value: 'breadcrumb', label: '远程桌面与命令历史', description: 'RDP 跳板配置与运维 Shell 历史记录' },
];

const decoyCategoryLookup = new Map(DECOY_TEMPLATE_CATEGORIES.map((c) => [c.value, c.label]));

export function decoyCategoryLabel(category?: string) {
  const key = String(category || '').trim();
  return decoyCategoryLookup.get(key) || key || '未分类';
}

export function normalizeVulnerabilityNotes(raw?: string[] | string): string[] {
  if (!raw) return [];
  if (Array.isArray(raw)) return raw.map((item) => String(item ?? '').trim()).filter(Boolean);
  return String(raw)
    .split(/[;；\n]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function extractCveCodes(notes: string[]): string[] {
  const found: string[] = [];
  const seen = new Set<string>();
  for (const note of notes) {
    const matches = note.match(/CVE-\d{4}-\d{4,7}/gi) || [];
    for (const m of matches) {
      const upper = m.toUpperCase();
      if (!seen.has(upper)) {
        seen.add(upper);
        found.push(upper);
      }
    }
  }
  return found;
}

export type EpisodeSummary = {
  total: number;
  high_risk: number;
  distinct_sources: number;
  total_targets: number;
  active_count: number;
};

export type EpisodeTimelineItem = {
  id?: string;
  kind?: string;
  type?: string;
  ts?: string;
  timestamp?: string;
  created_at?: string;
  stage?: string;
  event_id?: string;
  alert_id?: string;
  event_type?: string;
  title?: string;
  summary?: string;
  service?: string;
  node_id?: string;
  node_name?: string;
  src_ip?: string;
  dst_ip?: string;
  dst_port?: number;
  level?: string;
  severity?: string;
  status?: string;
  username?: string;
  command?: string;
  detail?: Record<string, unknown> | string;
  payload?: Record<string, unknown> | string;
};

export type EpisodeTargetSummary = {
  dst_ip: string;
  node_id?: string;
  node_name?: string;
  services?: string[];
  event_count: number;
  first_seen_at?: string;
  last_seen_at?: string;
};

export type EpisodeListResponse = {
  items: AttackEpisode[];
  total: number;
  page?: number;
  page_size?: number;
  stage_counts?: Record<string, number>;
  stage_total?: number;
  summary?: Partial<EpisodeSummary>;
};

export function formatDurationCompact(start?: string, end?: string) {
  if (!start || !end) return '—';
  const s = Date.parse(start);
  const e = Date.parse(end);
  if (!Number.isFinite(s) || !Number.isFinite(e) || e < s) return '—';
  const totalSec = Math.round((e - s) / 1000);
  if (totalSec < 60) return totalSec <= 1 ? '< 1 分钟' : `${totalSec} 秒`;
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  if (days > 0) return hours > 0 ? `${days} 天 ${hours} 小时` : `${days} 天`;
  if (hours > 0) return mins > 0 ? `${hours} 小时 ${mins} 分` : `${hours} 小时`;
  return `${mins} 分钟`;
}

export function formatRelativeTime(value?: string, nowMs = Date.now()) {
  if (!value) return '—';
  const ts = Date.parse(value);
  if (!Number.isFinite(ts)) return '—';
  const diffSec = Math.round((nowMs - ts) / 1000);
  if (diffSec < 0) return '刚刚';
  if (diffSec < 60) return `${Math.max(1, diffSec)} 秒前`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  if (diffSec < 86400 * 30) return `${Math.floor(diffSec / 86400)} 天前`;
  return `${Math.floor(diffSec / (86400 * 30))} 个月前`;
}

export function riskBarHex(score?: number) {
  const n = Number(score || 0);
  if (n >= 80) return '#f53f3f';
  if (n >= 60) return '#ff7d00';
  if (n >= 40) return '#f7ba1e';
  return '#165dff';
}
