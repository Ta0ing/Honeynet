import { useEffect, useState } from 'react';
import { Space, Tag } from '@arco-design/web-react';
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

export function requestSummary(row: any) {
  const payload = payloadOf(row);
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
