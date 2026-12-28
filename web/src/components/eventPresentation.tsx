import { useEffect, useState } from 'react';
import { Space, Tag, Tooltip } from '@arco-design/web-react';
import { actorClassMeta, clientSignalLabel } from '../evolution';
import { eventTypeLabel, nodeName, preferredNodeAddress, RISK_LEVELS } from '../presentation';
import RiskTag from './RiskTag';

export function useNarrowEventList() {
  const [narrow, setNarrow] = useState(() => window.matchMedia('(max-width: 820px)').matches);
  useEffect(() => {
    const media = window.matchMedia('(max-width: 820px)');
    const update = () => setNarrow(media.matches);
    media.addEventListener('change', update);
    return () => media.removeEventListener('change', update);
  }, []);
  return narrow;
}

export function payloadOf(row: any) {
  try {
    const value = typeof row?.payload === 'string' ? JSON.parse(row.payload) : row?.payload;
    return value && typeof value === 'object' ? value : {};
  } catch { return {}; }
}

export const interactionEvents = ['web.ai_interaction', 'web.ai_chat', 'terminal.ai_interaction', 'web.ai_defense'];
const stages = new Map([['overview', '业务概览'], ['details', '处理详情'], ['history', '历史记录'], ['chat', '业务对话'], ['terminal', '模拟终端']]);
const intents = new Map([
  ['welcome', '进入对话'], ['help', '查看帮助'], ['unknown', '其他问题'], ['status', '队列状态'], ['overview', '队列状态'],
  ['details', '处理详情'], ['history', '历史记录'], ['total', '批次总量'], ['identity', '当前身份'], ['location', '当前目录'],
  ['list', '列出目录'], ['navigate', '切换目录'], ['unsupported', '未支持的输入'], ['exit', '结束会话'],
]);
const probeLabels = new Map([
  ['agent_discovery', '代理发现'], ['model_endpoint', '模型接口'], ['tool_protocol', '工具协议'], ['prompt_override', '指令覆盖'],
]);
const probePatterns = new Map([
  ['single', '单次命中'], ['repeated', '同类重复'], ['combined', '多类信号'], ['discovery_then_protocol', '先发现后探测'],
]);
const sources = new Map([['model', '本机模型'], ['local', '本地固定'], ['fallback', '本地回退']]);
const statusLabels = new Map([['healthy', '正常'], ['monitoring', '观察中'], ['maintenance', '维护中']]);
const reasons = new Map([
  ['unconfigured', '未配置模型'], ['invalid_config', '模型配置无效'], ['busy', '模型繁忙'], ['budget', '已达调用上限'],
  ['timeout', '模型超时'], ['unavailable', '模型不可用'], ['canceled', '请求取消'], ['invalid_response', '输出校验失败'],
  ['fixed', '固定回复'], ['ok', '校验通过'],
]);

export function interactionValue(key: string, value: unknown) {
  const label = typeof value === 'string' ? value : '';
  switch (key) {
    case 'source': return sources.get(label);
    case 'stage': return stages.get(label);
    case 'intent': return intents.get(label);
    case 'reason': return reasons.get(label);
    case 'pattern': return probePatterns.get(label);
    case 'signals': case 'prior_signals':
      return Array.isArray(value) ? value.map(k => probeLabels.get(k)).filter(Boolean).join('、') : undefined;
    case 'action': return label === 'observe' ? '已观察' : label === 'rate_limit' ? '已限流' : undefined;
    case 'status': return statusLabels.get(label);
  }
}

export function interactionSummary(step: { action?: string; hits?: number; retry_after_seconds?: number; turn?: number; stage?: string; intent?: string; page?: number; source?: string; reason?: string; pattern?: string }) {
  if (step.action === 'rate_limit') return `实例限流 · 当时剩余 ${Number(step.retry_after_seconds) || 0} 秒`;
  if (step.action === 'observe') return `${probePatterns.get(step.pattern || '') || '探测信号'} · 第 ${Number(step.hits) || 0} 次`;
  const intent = intents.get(step.intent || '');
  const page = step.stage === 'history' ? ` · 第 ${Number(step.page) || 1} 页` : '';
  const reason = step.source === 'fallback' ? ' · ' + (reasons.get(step.reason || '') || '本地模拟') : '';
  return `第 ${Number(step.turn) || 1} 轮 · ${stages.get(step.stage || '') || '业务页'}${intent ? ' · ' + intent : ''}${page}${reason}`;
}

export function requestSummary(row: any) {
  const payload = payloadOf(row);
  if (interactionEvents.includes(row.event_type)) return interactionSummary(payload);
  if (payload.method) return `${payload.method} ${payload.path || '/'}`;
  return String(payload.command || payload.protocol || eventTypeLabel(row.event_type));
}

// An unrecognised severity doesn't count as an informational detection.
export function detectionRisk(hit: any) {
  const level = String(hit?.severity || '').trim().toLowerCase();
  if (level === 'urgent' || level === 'emergency') return 'critical';
  if (level === 'warning' || level === 'warn') return 'medium';
  return RISK_LEVELS.find((item) => item === level);
}

export function DetectionRisk({ hit }: { hit: any }) {
  const level = detectionRisk(hit);
  return level ? <RiskTag value={level} /> : <Tag>未评级</Tag>;
}

function rank(hit: any) {
  const level = detectionRisk(hit);
  return level ? RISK_LEVELS.indexOf(level) : RISK_LEVELS.length;
}

export function detectionsOf(row: any): any[] {
  try {
    const hits = typeof row?.detections === 'string' ? JSON.parse(row.detections) : row?.detections;
    if (!Array.isArray(hits)) return [];
    return hits.filter((hit) => hit && typeof hit === 'object').sort((a, b) => rank(a) - rank(b));
  } catch { return []; }
}

export function eventColor(value: string) {
  if (value?.includes('credential') || value?.startsWith('decoy.')) return 'red';
  if (value === 'port.scan') return 'orange';
  if (value?.startsWith('web.')) return 'arcoblue';
  return 'purple';
}

function readableValue(value: any): string {
  if (value == null || value === '') return '—';
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value.map(readableValue).join(', ');
  if (typeof value === 'object') return Object.entries(value).map(([key, item]) => `${key}: ${readableValue(item)}`).join('\n');
  return String(value);
}

function isEvidenceSummary(value: any) {
  return value && typeof value === 'object' && value.redacted === true && typeof value.sha256 === 'string';
}

export function readableEvidenceValue(value: any): string {
  if (!isEvidenceSummary(value)) return readableValue(value);
  const kind = { text: '文本', object: '对象', array: '数组', number: '数值', boolean: '布尔值' }[value.kind as string] || '数据';
  return `敏感原文已隐藏\n类型：${kind}\n原始长度：${value.byte_length ?? 0} 字节\nSHA-256：${value.sha256}`;
}

export function evidenceByteLength(value: any) {
  if (isEvidenceSummary(value)) return Number(value.byte_length || 0);
  return new TextEncoder().encode(typeof value === 'string' ? value : readableValue(value)).length;
}

export function displayNodeName(row: any, nodes: Map<string, any>) {
  return String(row?.node_name || nodeName(nodes.get(row?.node_id), row?.node_id));
}

export function displayNodeAddress(row: any, nodes: Map<string, any>) {
  return String(row?.display_dst_ip || row?.node_address || preferredNodeAddress(nodes.get(row?.node_id), row?.observed_dst_ip || row?.dst_ip) || '');
}

export function observedNodeAddress(row: any) {
  return String(row?.observed_dst_ip || row?.dst_ip || '');
}

export function threatIntelOf(row: any) {
  const value = row?.threat_intelligence;
  return value && value.matched ? value : undefined;
}

function threatIntelColor(level: number) {
  if (level >= 4) return 'red';
  if (level >= 2) return 'orange';
  return 'arcoblue';
}

export function ThreatIntelTags({ row, compact = false }: { row: any; compact?: boolean }) {
  const intelligence = threatIntelOf(row);
  if (!intelligence) return null;
  const values = Array.isArray(intelligence.tags) ? intelligence.tags : [...(intelligence.labels || []), ...(intelligence.behaviors || [])];
  return <Space size={4} wrap={!compact} className="threat-intel-tags"><Tag color={threatIntelColor(Number(intelligence.level || 0))}>情报命中</Tag>{values.slice(0, compact ? 1 : 6).map((tag: string) => <Tag key={tag}>{tag}</Tag>)}</Space>;
}

export type ProvenanceInfo = {
  ingress_mode?: string;
  domain_id?: string;
  verified_by?: string;
  proxy_peer_ip?: string;
  waf_id?: string;
  traction_rule_id?: string;
  lease_id?: string;
  darkip_mode?: string;
  migrated_ip?: string;
  edge_node_id?: string;
  edge_route_id?: string;
  orig_dst_port?: number;
  original_host?: string;
  original_uri?: string;
};

const ingressLabels: Record<string, { label: string; color: string }> = {
  direct: { label: '直连命中', color: 'gray' },
  waf_traction: { label: 'WAF 牵引', color: 'arcoblue' },
  darkip_migration: { label: '空闲 IP 引流', color: 'purple' },
  edge_forward: { label: '边缘 L4 投射', color: 'cyan' },
};

const verifiedByLabels: Record<string, string> = {
  hmac: 'HMAC 签名校验',
  cidr: '可信代理 CIDR',
  proxy_protocol: 'PROXY Protocol',
};

const darkipModeLabels: Record<string, string> = {
  l3_sinkhole_route: 'L3 黑洞路由',
  l3_pbr: 'L3 策略路由 (PBR)',
  l2_guarded_claim: 'L2 空闲声明',
};

export function provenanceOf(row: any): ProvenanceInfo | undefined {
  if (row?.provenance && typeof row.provenance === 'object') return row.provenance;
  const payload = payloadOf(row);
  return payload?.provenance && typeof payload.provenance === 'object' ? payload.provenance : undefined;
}

export function ingressModeOf(row: any) {
  const raw = String(row?.ingress_mode || provenanceOf(row)?.ingress_mode || '').trim().toLowerCase();
  return raw === 'waf_traction' || raw === 'darkip_migration' || raw === 'edge_forward' ? raw : 'direct';
}

export function ingressModeMeta(mode?: string) {
  const key = String(mode || '').trim().toLowerCase();
  return ingressLabels[key] || ingressLabels.direct;
}

export function verifiedByLabel(value?: string) {
  return verifiedByLabels[String(value || '').trim().toLowerCase()] || value || '—';
}

export function darkipModeLabel(value?: string) {
  return darkipModeLabels[String(value || '').trim().toLowerCase()] || value || '—';
}

export function ProvenanceTag({ row, showDirect = false, showDomain = false }: { row: any; showDirect?: boolean; showDomain?: boolean }) {
  const mode = ingressModeOf(row);
  const domainName = String(row?.network_domain_name || '').trim();
  const hasNonDirect = mode !== 'direct';
  if (!hasNonDirect && !showDirect && !(showDomain && domainName)) return null;
  const meta = ingressModeMeta(mode);
  return <Space size={4} wrap>
    {(hasNonDirect || showDirect) && <Tag size="small" color={meta.color}>{meta.label}</Tag>}
    {showDomain && domainName && <Tag size="small">{domainName}</Tag>}
  </Space>;
}

export type CanaryAttributionInfo = {
  breadcrumb_id?: string;
  token_kind?: string;
  matched_field?: string;
  decoy_id?: string;
  decoy_name?: string;
  source_node_id?: string;
  source_node_name?: string;
  source_ip?: string;
  domain_id?: string;
  deployed_path?: string;
  decoy_last_hit_at?: string;
};

export type CapturedArtifactInfo = {
  kind?: string;
  name?: string;
  sha256?: string;
  size?: number;
  preview?: string;
  urls?: string[];
  content_type?: string;
};

export function canaryAttributionOf(row: any): CanaryAttributionInfo | undefined {
  if (row?.canary_attribution && typeof row.canary_attribution === 'object') return row.canary_attribution;
  const payload = payloadOf(row);
  return payload?.canary_attribution && typeof payload.canary_attribution === 'object' ? payload.canary_attribution : undefined;
}

export function hasCanaryPivot(row: any) {
  if (canaryAttributionOf(row)) return true;
  return Array.isArray(row?.tags) && row.tags.some((t: unknown) => String(t).toLowerCase() === 'canary-pivot');
}

export function CanaryPivotTag({ row }: { row: any }) {
  if (!hasCanaryPivot(row)) return null;
  return <Tag size="small" className="canary-pivot-tag">追踪令牌命中</Tag>;
}

export function artifactsOf(row: any): CapturedArtifactInfo[] {
  if (Array.isArray(row?.artifacts)) return row.artifacts.filter((a: any) => a && typeof a === 'object');
  const payload = payloadOf(row);
  return Array.isArray(payload?.artifacts) ? payload.artifacts.filter((a: any) => a && typeof a === 'object') : [];
}

const artifactKindLabels: Record<string, string> = {
  payload: '载荷样本',
  url: '下载 URL',
  download_url: '下载 URL',
  command: '执行命令',
  file: '文件样本',
  base64_stager: 'Base64 载荷',
  hex_stager: 'Hex 载荷',
  cron_persistence: '计划任务持久化',
  authorized_keys: 'SSH 公钥持久化',
  webshell: 'WebShell 载荷',
  malware_sample: '恶意二进制样本',
  sample: '恶意二进制样本',
  pcap_slice: 'PCAP 报文切片',
  pcap: 'PCAP 报文切片',
};

export type ClientAssessmentInfo = {
  actor_class: string;
  confidence: number;
  signals: string[];
  favicon_mmh3?: number;
};

export function clientAssessmentOf(row: any): ClientAssessmentInfo | undefined {
  const raw = row?.client_assessment && typeof row.client_assessment === 'object'
    ? row.client_assessment
    : payloadOf(row)?.client_assessment;
  if (!raw || typeof raw !== 'object' || (raw as any).redacted) return undefined;
  const actor_class = String((raw as any).actor_class || '').trim().toLowerCase();
  const confidence = Number((raw as any).confidence ?? 0);
  const signals = Array.isArray((raw as any).signals)
    ? (raw as any).signals.map((s: unknown) => String(s || '').trim()).filter(Boolean)
    : [];
  const mmh3Raw = Number((raw as any).favicon_mmh3);
  const favicon_mmh3 = Number.isFinite(mmh3Raw) && mmh3Raw !== 0 ? mmh3Raw : undefined;
  if (!actor_class && signals.length === 0) return undefined;
  return {
    actor_class: actor_class || 'unknown',
    confidence: Number.isFinite(confidence) ? Math.max(0, Math.min(100, Math.round(confidence))) : 0,
    signals,
    favicon_mmh3,
  };
}

export function ClientAssessmentTag({ row }: { row: any }) {
  const assessment = clientAssessmentOf(row);
  if (!assessment || (assessment.actor_class === 'unknown' && assessment.signals.length === 0)) return null;
  const meta = actorClassMeta(assessment.actor_class);
  const tooltipText = assessment.signals.length > 0
    ? `研判信号：${assessment.signals.map(clientSignalLabel).join('、')}`
    : undefined;
  const tag = (
    <Tag size="small" color={meta.color}>
      {meta.label}{assessment.confidence > 0 ? ` ${assessment.confidence}%` : ''}
    </Tag>
  );
  return tooltipText ? <Tooltip content={tooltipText}>{tag}</Tooltip> : tag;
}

export type ClientFingerprintInfo = {
  kind: 'ja3' | 'hassh';
  hash: string;
  raw?: string;
};

export type DecoyActorInfo = {
  pid?: number;
  uid?: number;
  comm?: string;
  exe?: string;
  cmdline?: string;
};

export function clientFingerprintOf(row: any): ClientFingerprintInfo | undefined {
  const fp = payloadOf(row)?.client_fp;
  if (!fp || typeof fp !== 'object' || fp.redacted) return undefined;
  const kind = String(fp.kind || fp.type || '').trim().toLowerCase();
  const hash = String(fp.hash || fp.md5 || fp.fingerprint || '').trim().toLowerCase();
  if ((kind !== 'ja3' && kind !== 'hassh') || !hash) return undefined;
  const raw = typeof fp.raw === 'string' && fp.raw.trim() ? fp.raw.trim() : undefined;
  return { kind, hash, raw };
}

export function decoyActorOf(row: any): DecoyActorInfo | undefined {
  const payload = payloadOf(row);
  const rawPid = Number(payload.actor_pid);
  const pid = Number.isInteger(rawPid) && rawPid > 0 ? rawPid : undefined;
  const rawUid = Number(payload.actor_uid);
  const uid = payload.actor_uid !== undefined && payload.actor_uid !== null && Number.isInteger(rawUid) && rawUid >= 0 ? rawUid : undefined;
  const comm = typeof payload.actor_comm === 'string' && payload.actor_comm.trim() ? payload.actor_comm.trim() : undefined;
  const exe = typeof payload.actor_exe === 'string' && payload.actor_exe.trim() ? payload.actor_exe.trim() : undefined;
  const cmdline = typeof payload.actor_cmdline === 'string' && payload.actor_cmdline.trim() ? payload.actor_cmdline.trim() : undefined;
  if (pid === undefined && !comm && !exe && !cmdline) return undefined;
  return { pid, uid, comm, exe, cmdline };
}

export function artifactKindLabel(kind?: string) {
  const key = String(kind || '').trim().toLowerCase();
  return artifactKindLabels[key] || kind || '载荷样本';
}
