import { useMemo, useState } from 'react';
import {
  Alert, Button, Checkbox, DatePicker, Descriptions, Drawer, Empty, Form, Input, InputNumber,
  Message, Modal, Pagination, Popconfirm, Radio, Select, Space, Spin, Switch, Table, Tabs, Tag, Tooltip, Typography,
} from '@arco-design/web-react';
import {
  IconCalendar, IconDelete, IconDownload, IconEdit, IconEye, IconFile, IconPlayArrow, IconPlus,
  IconRefresh, IconSearch,
} from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import { useNarrowEventList } from '../components/eventPresentation';
import PageHeader from '../components/PageHeader';
import RiskTag from '../components/RiskTag';
import { domainLabel, useNetworkDomains } from '../domains';
import { actorClassMeta, riskScoreColor, stageMeta, triggerBlobDownload } from '../evolution';
import { useAuth } from '../store';

type ReportPeriodType = 'daily' | 'weekly' | 'monthly' | 'quarterly' | 'yearly' | 'custom';
type SchedulePeriodType = Exclude<ReportPeriodType, 'custom'>;
type ExportFormat = 'html' | 'docx' | 'pdf' | 'xlsx';

type ReportKPIs = {
  total_events?: number;
  total_alerts?: number;
  pending_alerts?: number;
  urgent_alerts?: number;
  critical_alerts?: number;
  high_alerts?: number;
  acked_alerts?: number;
  incident_count?: number;
  episode_count?: number;
  active_episodes?: number;
  high_risk_episodes?: number;
  dossier_count?: number;
  confirmed_dossiers?: number;
  credential_count?: number;
  canary_count?: number;
  canary_hits?: number;
  canary_period_triggered?: number;
  total_nodes?: number;
  online_nodes?: number;
  total_pots?: number;
  running_pots?: number;
  decoy_count?: number;
  darkip_active_leases?: number;
  bgp_peers_enabled?: number;
  response_active_leases?: number;
  mitre_covered_techniques?: number;
  mitre_total_techniques?: number;
};

type KPIDelta = {
  current?: number;
  previous?: number;
  diff?: number;
  delta?: number;
  pct?: number | null;
  percent?: number | null;
};

type ReportDeltas = {
  label?: string;
  total_events?: KPIDelta;
  total_alerts?: KPIDelta;
  pending_alerts?: KPIDelta;
  episode_count?: KPIDelta;
  high_risk_episodes?: KPIDelta;
  dossier_count?: KPIDelta;
  credential_count?: KPIDelta;
};

type ReportSnapshot = {
  title?: string;
  period?: {
    period_type?: ReportPeriodType;
    start?: string;
    end?: string;
    timezone?: string;
    label?: string;
    display_start?: string;
    display_end?: string;
  };
  previous_period?: {
    period_type?: ReportPeriodType;
    start?: string;
    end?: string;
    timezone?: string;
    display_start?: string;
    display_end?: string;
    label?: string;
    kpis?: ReportKPIs;
  };
  deltas?: ReportDeltas;
  posture_snapshot_at?: string;
  network_domain_id?: string;
  network_domain_name?: string;
  generated_at?: string;
  partial_data?: boolean;
  data_warnings?: string[];
  kpis?: ReportKPIs;
  event_trends?: { day: string; count: number }[];
  alert_severity?: { label: string; count: number }[];
  episode_stages?: { label: string; count: number }[];
  service_distribution?: { label: string; count: number }[];
  top_attackers?: {
    source_ip: string;
    geo?: string;
    event_count: number;
    node_count?: number;
    service_count?: number;
    last_seen?: string;
  }[];
  top_alerts?: {
    id: string;
    created_at?: string;
    level?: string;
    status?: string;
    title?: string;
    source_ip?: string;
    service?: string;
  }[];
  top_episodes?: {
    id: string;
    source_ip: string;
    stage?: string;
    status?: string;
    risk_score?: number;
    actor_class?: string;
    raw_event_count?: number;
    alert_count?: number;
    distinct_services?: number;
    distinct_targets?: number;
  }[];
  credentials?: {
    event_id: string;
    ts?: string;
    source_ip?: string;
    service?: string;
    username?: string;
    password?: string;
    auth_response?: string;
    mechanism?: string;
  }[];
  canary_summary?: {
    name?: string;
    token_kind?: string;
    source_node_name?: string;
    target_service?: string;
    status?: string;
    hit_count?: number;
    last_attacker_ip?: string;
  }[];
  recommendations?: string[];
};

type ReportSummary = {
  period_type?: string;
  total_events?: number;
  total_alerts?: number;
  pending_alerts?: number;
  episode_count?: number;
  high_risk_episodes?: number;
  dossier_count?: number;
  credential_count?: number;
  canary_hits?: number;
  online_nodes?: number;
  total_nodes?: number;
  partial_data?: boolean;
  warning_count?: number;
  previous_period_label?: string;
  deltas?: ReportDeltas;
};

type ReportItem = {
  id: string;
  title: string;
  period_type: ReportPeriodType;
  period_start: string;
  period_end: string;
  timezone?: string;
  network_domain_id?: string;
  schedule_id?: string;
  status?: 'ready' | 'partial' | 'failed' | string;
  partial_data?: boolean;
  data_warnings?: string[];
  summary?: ReportSummary;
  created_by?: string;
  created_by_name?: string;
  generated_at?: string;
  created_at?: string;
  snapshot?: ReportSnapshot;
};

type ReportSchedule = {
  id: string;
  name: string;
  period_type: SchedulePeriodType;
  timezone: string;
  run_hour: number;
  run_minute: number;
  run_weekday?: number;
  run_day?: number;
  run_month?: number;
  network_domain_id?: string;
  channel_ids?: string[];
  enabled: boolean;
  next_run_at?: string;
  last_run_at?: string;
  last_report_id?: string;
  last_status?: 'ready' | 'partial' | 'failed' | '' | string;
  last_error?: string;
  created_by?: string;
  revision?: number;
  created_at?: string;
  updated_at?: string;
};

type AlertChannel = {
  id: string;
  name: string;
  type: string;
  enabled?: boolean;
};

const PERIOD_LABELS: Record<string, string> = {
  daily: '日报',
  weekly: '周报',
  monthly: '月报',
  quarterly: '季报',
  yearly: '年报',
  custom: '自定义',
};

const PERIOD_COLORS: Record<string, string> = {
  daily: 'arcoblue',
  weekly: 'cyan',
  monthly: 'purple',
  quarterly: 'orangered',
  yearly: 'gold',
  custom: 'gray',
};

const EXPORT_FORMATS: { key: ExportFormat; label: string }[] = [
  { key: 'html', label: 'HTML' },
  { key: 'docx', label: 'Word' },
  { key: 'pdf', label: 'PDF' },
  { key: 'xlsx', label: 'Excel' },
];

const WEEKDAY_OPTIONS = [
  { label: '周一', value: 1 },
  { label: '周二', value: 2 },
  { label: '周三', value: 3 },
  { label: '周四', value: 4 },
  { label: '周五', value: 5 },
  { label: '周六', value: 6 },
  { label: '周日', value: 7 },
];

const WEEKDAY_LABELS = new Map(WEEKDAY_OPTIONS.map((item) => [item.value, item.label]));

const STATUS_META: Record<string, { label: string; color: string }> = {
  ready: { label: '已生成', color: 'green' },
  partial: { label: '部分数据受限', color: 'orange' },
  failed: { label: '生成失败', color: 'red' },
};

const TOC_SECTIONS = [
  { key: 'kpis', label: '关键指标' },
  { key: 'charts', label: '趋势与分布' },
  { key: 'alerts', label: '重点告警' },
  { key: 'episodes', label: '高危攻击事件' },
  { key: 'attackers', label: '高频攻击来源' },
  { key: 'credentials', label: '捕获凭据摘要' },
  { key: 'canary', label: '追踪令牌命中' },
  { key: 'recommendations', label: '处置建议' },
] as const;

type TocKey = typeof TOC_SECTIONS[number]['key'];

function detectBrowserTimezone() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Shanghai';
  } catch {
    return 'Asia/Shanghai';
  }
}

function pad2(value?: number) {
  return String(value ?? 0).padStart(2, '0');
}

function scheduleRuleLabel(row: ReportSchedule) {
  const clock = `${pad2(row.run_hour)}:${pad2(row.run_minute)}`;
  if (row.period_type === 'daily') return `每日 ${clock}`;
  if (row.period_type === 'weekly') return `每${WEEKDAY_LABELS.get(row.run_weekday || 1) || '周一'} ${clock}`;
  if (row.period_type === 'monthly') return `每月 ${row.run_day || 1} 日 ${clock}`;
  if (row.period_type === 'quarterly') return `每季首月 ${row.run_day || 1} 日 ${clock}`;
  if (row.period_type === 'yearly') return `每年 ${row.run_month || 1} 月 ${row.run_day || 1} 日 ${clock}`;
  return clock;
}

function parseContentDispositionFilename(header: string) {
  if (!header) return '';
  const star = header.match(/filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)/);
  if (star && star[1]) {
    try {
      return decodeURIComponent(star[1].trim().replace(/^"|"$/g, ''));
    } catch {
      return star[1].trim();
    }
  }
  const plain = header.match(/filename\s*=\s*"([^"]+)"|filename\s*=\s*([^;]+)/i);
  return plain ? (plain[1] || plain[2] || '').trim().replace(/^"|"$/g, '') : '';
}

function safeDownloadFallback(title: string, format: ExportFormat) {
  const clean = (title || 'security-report').replace(/[\\/:*?"<>|]+/g, '_').trim();
  return `${clean}.${format}`;
}

function formatDateRange(start?: string, end?: string) {
  if (!start && !end) return '—';
  const fmt = (raw?: string) => (raw ? raw.slice(0, 10) : '—');
  return `${fmt(start)} ~ ${fmt(end)}`;
}

function toBoundaryISO(dateStr: string | undefined, endOfDay: boolean): string | undefined {
  if (!dateStr || !/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) return undefined;
  const suffix = endOfDay ? 'T23:59:59.999' : 'T00:00:00.000';
  const dt = new Date(`${dateStr}${suffix}`);
  return Number.isFinite(dt.getTime()) ? dt.toISOString() : undefined;
}

function formatDeltaBadge(snapshot: ReportSnapshot | undefined, key: Exclude<keyof ReportDeltas, 'label'>) {
  const currentVal = Number(snapshot?.kpis?.[key] ?? 0);
  const rawDelta = snapshot?.deltas?.[key];
  let diff: number | undefined;
  let pct: number | null | undefined;
  if (rawDelta && typeof rawDelta === 'object') {
    if (typeof rawDelta.delta === 'number' && Number.isFinite(rawDelta.delta)) diff = rawDelta.delta;
    else if (typeof rawDelta.diff === 'number' && Number.isFinite(rawDelta.diff)) diff = rawDelta.diff;
    else if (typeof rawDelta.previous === 'number' && Number.isFinite(rawDelta.previous)) diff = currentVal - rawDelta.previous;
    pct = rawDelta.pct ?? rawDelta.percent;
  } else if (snapshot?.previous_period?.kpis && typeof snapshot.previous_period.kpis[key] === 'number') {
    const prev = Number(snapshot.previous_period.kpis[key]);
    diff = currentVal - prev;
    if (prev > 0) pct = Math.round(((currentVal - prev) / prev) * 1000) / 10;
  }
  if (diff === undefined) return null;
  const label = snapshot?.deltas?.label || '较上期';
  const sign = diff > 0 ? '+' : '';
  const cls = diff > 0 ? 'is-up' : diff < 0 ? 'is-down' : 'is-flat';
  const arrow = diff > 0 ? '↑' : diff < 0 ? '↓' : '→';
  const pctText = typeof pct === 'number' && Number.isFinite(pct) ? ` (${sign}${pct}%)` : '';
  return (
    <span className={`reports-kpi-delta ${cls}`}>
      {label} {arrow} {sign}{diff.toLocaleString('zh-CN')}{pctText}
    </span>
  );
}

function MiniBarList({
  items,
  tone = 'accent',
}: {
  items: { label: string; count: number }[];
  tone?: 'accent' | 'warn' | 'ok';
}) {
  const max = Math.max(1, ...items.map((item) => Number(item.count || 0)));
  return (
    <div className="reports-mini-bars">
      {items.slice(0, 8).map((item, idx) => {
        const count = Number(item.count || 0);
        const pct = count > 0 ? Math.max(4, Math.round((count / max) * 100)) : 0;
        return (
          <div key={`${idx}-${item.label}`} className="reports-mini-bar-row">
            <Typography.Text ellipsis={{ showTooltip: true }}>{item.label || '未知'}</Typography.Text>
            <span className="reports-mini-bar-track" aria-hidden="true">
              <i
                className={`reports-mini-bar-fill${tone === 'warn' ? ' is-warn' : tone === 'ok' ? ' is-ok' : ''}`}
                style={{ width: `${pct}%` }}
              />
            </span>
            <Typography.Text style={{ fontVariantNumeric: 'tabular-nums' }}>
              {count.toLocaleString('zh-CN')}
            </Typography.Text>
          </div>
        );
      })}
    </div>
  );
}

function SnapshotChartsSection({ snapshot }: { snapshot?: ReportSnapshot }) {
  const trends = snapshot?.event_trends || [];
  const severity = snapshot?.alert_severity || [];
  const stages = snapshot?.episode_stages || [];
  const services = snapshot?.service_distribution || [];
  if (!trends.length && !severity.length && !stages.length && !services.length) return null;
  const maxTrend = Math.max(1, ...trends.map((item) => Number(item.count || 0)));

  return (
    <div className="reports-charts-grid">
      {trends.length > 0 && (
        <div className="reports-chart-card">
          <Typography.Text bold>事件趋势</Typography.Text>
          <div className="reports-trend-bars" role="img" aria-label="周期事件趋势">
            {trends.slice(-14).map((item) => {
              const count = Number(item.count || 0);
              const height = count > 0 ? Math.max(6, Math.round((count / maxTrend) * 100)) : 0;
              return (
                <div key={item.day} className="reports-trend-col" title={`${item.day}: ${count.toLocaleString('zh-CN')} 条`}>
                  <span>{count > 0 ? count.toLocaleString('zh-CN') : ''}</span>
                  <div className="reports-trend-track"><i style={{ height: `${height}%` }} /></div>
                  <small>{item.day.slice(5)}</small>
                </div>
              );
            })}
          </div>
        </div>
      )}
      {severity.length > 0 && (
        <div className="reports-chart-card">
          <Typography.Text bold style={{ display: 'block', marginBottom: 10 }}>告警级别分布</Typography.Text>
          <MiniBarList items={severity} tone="warn" />
        </div>
      )}
      {stages.length > 0 && (
        <div className="reports-chart-card">
          <Typography.Text bold style={{ display: 'block', marginBottom: 10 }}>攻击事件阶段分布</Typography.Text>
          <MiniBarList items={stages.map((s) => ({ ...s, label: stageMeta(s.label).label || s.label }))} tone="accent" />
        </div>
      )}
      {services.length > 0 && (
        <div className="reports-chart-card">
          <Typography.Text bold style={{ display: 'block', marginBottom: 10 }}>被攻击服务分布</Typography.Text>
          <MiniBarList items={services} tone="ok" />
        </div>
      )}
    </div>
  );
}

async function fetchReportExport(
  id: string,
  options: { format: ExportFormat; disposition: 'attachment' | 'inline'; includeSensitive?: boolean; signal?: AbortSignal },
) {
  const token = localStorage.getItem('honeynet_token');
  const qs = new URLSearchParams({ format: options.format, disposition: options.disposition });
  if (options.includeSensitive) qs.set('include_sensitive', 'true');
  const response = await fetch(`/api/v1/reports/${encodeURIComponent(id)}/export?${qs.toString()}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : undefined,
    signal: options.signal,
  });
  if (response.status === 401) {
    localStorage.removeItem('honeynet_token');
    localStorage.removeItem('honeynet_user');
    window.location.href = '/login';
    throw new Error('登录状态已过期，请重新登录');
  }
  if (!response.ok) {
    let message = `导出失败（HTTP ${response.status}）`;
    try {
      const payload = await response.json();
      if (typeof payload?.message === 'string' && payload.message.trim()) message = payload.message.trim();
    } catch {
      // Keep HTTP fallback message when response body is not JSON.
    }
    throw new Error(message);
  }
  const filename = parseContentDispositionFilename(response.headers.get('content-disposition') || '');
  const blob = await response.blob();
  return { blob, filename };
}

function renderStatusBadge(status?: string, partialData?: boolean, warnings?: string[]) {
  const key = partialData ? 'partial' : (status || 'ready');
  const meta = STATUS_META[key] || { label: key || '已生成', color: 'gray' };
  const tip = warnings && warnings.length > 0 ? warnings.join('；') : '';
  const tag = <Tag size="small" color={meta.color}>{meta.label}</Tag>;
  return tip ? <Tooltip content={tip}>{tag}</Tooltip> : tag;
}

export default function Reports() {
  const role = useAuth((state) => state.user?.role);
  const canOperate = role === 'admin' || role === 'operator';
  const narrow = useNarrowEventList();
  const browserTimezone = useMemo(() => detectBrowserTimezone(), []);
  const queryClient = useQueryClient();
  const { domains, domainMap, hasMultiDomain } = useNetworkDomains();

  // Zone 1: Period Material KPI & Quick-Generate controls
  const [overviewPeriod, setOverviewPeriod] = useState<ReportPeriodType>('weekly');
  const [customRange, setCustomRange] = useState<string[]>([]);
  const [domainFilter, setDomainFilter] = useState<string>('');
  const [draftTitle, setDraftTitle] = useState('');
  const [exportIncludeSensitive, setExportIncludeSensitive] = useState(false);

  // Zone 2: Report Library controls
  const [activeTab, setActiveTab] = useState('library');
  const [libPeriod, setLibPeriod] = useState<string>('');
  const [libQuery, setLibQuery] = useState('');
  const [draftSearch, setDraftSearch] = useState('');
  const [libPage, setLibPage] = useState(1);
  const [schedPage, setSchedPage] = useState(1);
  const schedPageSize = 20;
  const [exportingKey, setExportingKey] = useState<string>('');

  // Preview Drawer state
  const [previewID, setPreviewID] = useState('');
  const [previewMode, setPreviewMode] = useState<'html' | 'summary'>('html');
  const [activeToc, setActiveToc] = useState<TocKey>('kpis');

  // Zone 3: Schedule Modal state
  const [scheduleModalOpen, setScheduleModalOpen] = useState(false);
  const [editingSchedule, setEditingSchedule] = useState<ReportSchedule | null>(null);
  const [scheduleForm] = Form.useForm();
  const watchedPeriodType: SchedulePeriodType = Form.useWatch('period_type', scheduleForm) || 'weekly';

  const customStart = overviewPeriod === 'custom' ? toBoundaryISO(customRange[0], false) : undefined;
  const customEnd = overviewPeriod === 'custom' ? toBoundaryISO(customRange[1], true) : undefined;
  const customRangeReady = Boolean(customStart && customEnd);

  const overviewQuery = useQuery<ReportSnapshot>({
    queryKey: ['reports', 'overview', overviewPeriod, customStart, customEnd, browserTimezone, domainFilter],
    queryFn: ({ signal }) => api.get('/reports/overview', {
      params: {
        period_type: overviewPeriod,
        period_start: customStart,
        period_end: customEnd,
        timezone: browserTimezone,
        network_domain_id: domainFilter || undefined,
      },
      signal,
    }),
    enabled: overviewPeriod !== 'custom' || customRangeReady,
    retry: false,
  });

  const libraryQuery = useQuery<{ items: ReportItem[]; total: number; page?: number; page_size?: number }>({
    queryKey: ['reports', 'list', libPeriod, libQuery, domainFilter, libPage],
    queryFn: ({ signal }) => api.get('/reports', {
      params: {
        period_type: libPeriod || undefined,
        q: libQuery || undefined,
        network_domain_id: domainFilter || undefined,
        page: libPage,
        page_size: 15,
      },
      signal,
    }),
  });

  const schedulesQuery = useQuery<{ items: ReportSchedule[]; total: number; page?: number; page_size?: number }>({
    queryKey: ['report-schedules', 'list', domainFilter, schedPage, schedPageSize],
    queryFn: ({ signal }) => api.get('/report-schedules', {
      params: {
        network_domain_id: domainFilter || undefined,
        page: schedPage,
        page_size: schedPageSize,
      },
      signal,
    }),
  });

  const alertChannelsQuery = useQuery<AlertChannel[] | { items?: AlertChannel[] }>({
    queryKey: ['alert-channels'],
    queryFn: ({ signal }) => api.get('/alert-channels', { signal }),
    staleTime: 60_000,
    retry: false,
  });

  const alertChannels = useMemo<AlertChannel[]>(() => {
    const raw = alertChannelsQuery.data;
    if (Array.isArray(raw)) return raw;
    if (raw && Array.isArray(raw.items)) return raw.items;
    return [];
  }, [alertChannelsQuery.data]);

  const channelMap = useMemo(
    () => new Map(alertChannels.map((ch) => [ch.id, ch.name || ch.id])),
    [alertChannels],
  );

  const channelOptions = useMemo(
    () => alertChannels
      .filter((ch) => String(ch.type || '').toLowerCase() !== 'soar')
      .map((ch) => ({
        label: ch.enabled === false ? `${ch.name}（已停用）` : ch.name,
        value: ch.id,
      })),
    [alertChannels],
  );

  const previewDetailQuery = useQuery<ReportItem>({
    queryKey: ['reports', 'detail', previewID],
    queryFn: ({ signal }) => api.get(`/reports/${encodeURIComponent(previewID)}`, { signal }),
    enabled: Boolean(previewID),
    retry: false,
  });

  const previewHtmlQuery = useQuery<string>({
    queryKey: ['reports', 'preview-html', previewID],
    queryFn: async ({ signal }) => {
      const { blob } = await fetchReportExport(previewID, {
        format: 'html',
        disposition: 'inline',
        includeSensitive: false,
        signal,
      });
      return blob.text();
    },
    enabled: Boolean(previewID) && previewMode === 'html',
    retry: false,
  });

  const generateReport = useMutation({
    mutationFn: () => api.post<unknown, ReportItem>('/reports', {
      title: draftTitle.trim() || undefined,
      period_type: overviewPeriod,
      period_start: customStart,
      period_end: customEnd,
      timezone: browserTimezone,
      network_domain_id: domainFilter || undefined,
    }),
    onSuccess: (created) => {
      Message.success(`报告已生成：${created?.title || '安全运营报告'}`);
      setDraftTitle('');
      void queryClient.invalidateQueries({ queryKey: ['reports', 'list'] });
      if (created?.id) {
        setPreviewMode('html');
        setPreviewID(created.id);
      }
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const deleteReport = useMutation({
    mutationFn: (id: string) => api.delete(`/reports/${encodeURIComponent(id)}`),
    onSuccess: (_, id) => {
      Message.success('报告已删除');
      if (previewID === id) setPreviewID('');
      void queryClient.invalidateQueries({ queryKey: ['reports', 'list'] });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const saveSchedule = useMutation({
    mutationFn: (payload: Record<string, unknown>): Promise<ReportSchedule> => {
      if (editingSchedule) {
        return api.put<unknown, ReportSchedule>(`/report-schedules/${encodeURIComponent(editingSchedule.id)}`, {
          ...payload,
          revision: editingSchedule.revision,
        });
      }
      return api.post<unknown, ReportSchedule>('/report-schedules', payload);
    },
    onSuccess: () => {
      Message.success(editingSchedule ? '定时任务已更新' : '定时任务已创建');
      setScheduleModalOpen(false);
      setEditingSchedule(null);
      void queryClient.invalidateQueries({ queryKey: ['report-schedules'] });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const toggleSchedule = useMutation({
    mutationFn: (row: ReportSchedule) => api.put(`/report-schedules/${encodeURIComponent(row.id)}`, {
      enabled: !row.enabled,
      revision: row.revision,
    }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['report-schedules'] });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const runSchedule = useMutation({
    mutationFn: (id: string) => api.post<unknown, {
      schedule?: ReportSchedule;
      report?: ReportItem;
      notifications_sent?: number;
      notification_errors?: string[];
    }>(
      `/report-schedules/${encodeURIComponent(id)}/run`,
    ),
    onSuccess: (res) => {
      const sent = Number(res?.notifications_sent || 0);
      const notifyErrs = Array.isArray(res?.notification_errors) ? res!.notification_errors!.filter(Boolean) : [];
      const baseMsg = `已执行并生成报告：${res?.report?.title || '安全运营报告'}`;
      if (notifyErrs.length > 0) {
        Message.warning(`${baseMsg}（推送 ${sent} 成功，${notifyErrs.length} 失败）`);
      } else if (sent > 0) {
        Message.success(`${baseMsg}（已推送 ${sent} 个通道）`);
      } else {
        Message.success(baseMsg);
      }
      void queryClient.invalidateQueries({ queryKey: ['report-schedules'] });
      void queryClient.invalidateQueries({ queryKey: ['reports', 'list'] });
      if (res?.report?.id) {
        setPreviewMode('html');
        setPreviewID(res.report.id);
      }
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const deleteSchedule = useMutation({
    mutationFn: (id: string) => api.delete(`/report-schedules/${encodeURIComponent(id)}`),
    onSuccess: () => {
      Message.success('定时任务已删除');
      void queryClient.invalidateQueries({ queryKey: ['report-schedules'] });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const handleDownload = async (report: Pick<ReportItem, 'id' | 'title'>, format: ExportFormat) => {
    const key = `${report.id}:${format}`;
    if (exportingKey) return;
    setExportingKey(key);
    try {
      const includeSensitive = canOperate && exportIncludeSensitive;
      const { blob, filename } = await fetchReportExport(report.id, {
        format,
        disposition: 'attachment',
        includeSensitive,
      });
      triggerBlobDownload(blob, filename || safeDownloadFallback(report.title, format));
      Message.success(
        includeSensitive
          ? `已下载 ${format.toUpperCase()}（含凭据明文，已记入审计日志）`
          : `已下载 ${format.toUpperCase()} 报告`,
      );
    } catch (err) {
      Message.error(err instanceof Error ? err.message : '导出报告失败');
    } finally {
      setExportingKey('');
    }
  };

  const openNewSchedule = () => {
    setEditingSchedule(null);
    scheduleForm.resetFields();
    scheduleForm.setFieldsValue({
      name: '',
      period_type: 'weekly',
      timezone: browserTimezone,
      run_hour: 9,
      run_minute: 0,
      run_weekday: 1,
      run_day: 1,
      run_month: 1,
      network_domain_id: domainFilter || '',
      channel_ids: [],
      enabled: true,
    });
    setScheduleModalOpen(true);
  };

  const openEditSchedule = (row: ReportSchedule) => {
    setEditingSchedule(row);
    scheduleForm.resetFields();
    scheduleForm.setFieldsValue({
      name: row.name,
      period_type: row.period_type,
      timezone: row.timezone || browserTimezone,
      run_hour: row.run_hour,
      run_minute: row.run_minute,
      run_weekday: row.run_weekday || 1,
      run_day: row.run_day || 1,
      run_month: row.run_month || 1,
      network_domain_id: row.network_domain_id || '',
      channel_ids: Array.isArray(row.channel_ids) ? row.channel_ids : [],
      enabled: Boolean(row.enabled),
    });
    setScheduleModalOpen(true);
  };

  const submitScheduleModal = async () => {
    const values = await scheduleForm.validate();
    // Preserve editingSchedule.network_domain_id when the domain selector is hidden (!hasMultiDomain).
    // When visible on edit, send '' explicitly to clear an existing domain per backend partial-PUT contract.
    const resolvedDomainID = hasMultiDomain
      ? (editingSchedule ? (values.network_domain_id || '') : (values.network_domain_id || undefined))
      : (editingSchedule?.network_domain_id || undefined);
    const payload: Record<string, unknown> = {
      name: String(values.name || '').trim(),
      period_type: values.period_type,
      timezone: String(values.timezone || browserTimezone).trim() || browserTimezone,
      run_hour: Number(values.run_hour ?? 9),
      run_minute: Number(values.run_minute ?? 0),
      network_domain_id: resolvedDomainID,
      channel_ids: Array.isArray(values.channel_ids) ? values.channel_ids.filter(Boolean) : [],
      enabled: Boolean(values.enabled),
    };
    if (values.period_type === 'weekly') payload.run_weekday = Number(values.run_weekday ?? 1);
    if (['monthly', 'quarterly', 'yearly'].includes(values.period_type)) payload.run_day = Number(values.run_day ?? 1);
    if (values.period_type === 'yearly') payload.run_month = Number(values.run_month ?? 1);
    saveSchedule.mutate(payload);
  };

  const overview = overviewQuery.data;
  const kpis = overview?.kpis || {};
  const previewItem = previewDetailQuery.data;
  const previewSnap = previewItem?.snapshot;
  const previewKpis = previewSnap?.kpis || {};
  const reportItems = libraryQuery.data?.items || [];
  const reportTotal = Number(libraryQuery.data?.total || 0);
  const scheduleItems = schedulesQuery.data?.items || [];
  const scheduleTotal = Number(schedulesQuery.data?.total || 0);

  const domainOptions = useMemo(
    () => [{ label: '全部网域', value: '' }, ...domains.map((d) => ({ label: d.name, value: d.id }))],
    [domains],
  );

  const renderChannelBadge = (channelIds?: string[]) => {
    const ids = Array.isArray(channelIds) ? channelIds.filter(Boolean) : [];
    if (!ids.length) return null;
    const names = ids.map((id) => channelMap.get(id) || id);
    return (
      <Tooltip content={`推送通道：${names.join('、')}`}>
        <Tag size="small" color="arcoblue">
          推送 {ids.length} 通道
        </Tag>
      </Tooltip>
    );
  };

  const reportColumns: any[] = [
    {
      title: '报告标题 / 周期',
      width: 300,
      render: (_: unknown, row: ReportItem) => (
        <div className="entity-cell" style={{ gap: 5 }}>
          <Space size={6} wrap>
            <Tag size="small" color={PERIOD_COLORS[row.period_type] || 'arcoblue'}>
              {PERIOD_LABELS[row.period_type] || row.period_type}
            </Tag>
            <Typography.Text bold>{row.title}</Typography.Text>
          </Space>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {formatDateRange(row.period_start, row.period_end)} · {row.timezone || browserTimezone}
            {hasMultiDomain && row.network_domain_id ? ` · ${domainLabel(row.network_domain_id, undefined, domainMap)}` : ''}
          </Typography.Text>
        </div>
      ),
    },
    {
      title: '状态',
      width: 140,
      render: (_: unknown, row: ReportItem) => renderStatusBadge(row.status, row.partial_data, row.data_warnings),
    },
    {
      title: '统计摘要',
      width: 240,
      render: (_: unknown, row: ReportItem) => {
        const s = row.summary;
        if (!s) return <Typography.Text type="secondary">—</Typography.Text>;
        return (
          <Typography.Text style={{ fontSize: 12.5 }}>
            {Number(s.total_events || 0).toLocaleString('zh-CN')} 日志 ·{' '}
            {Number(s.total_alerts || 0).toLocaleString('zh-CN')} 告警 ·{' '}
            {Number(s.episode_count || 0).toLocaleString('zh-CN')} 事件 ·{' '}
            {Number(s.credential_count || 0).toLocaleString('zh-CN')} 凭据
          </Typography.Text>
        );
      },
    },
    {
      title: '生成信息',
      width: 195,
      render: (_: unknown, row: ReportItem) => (
        <div className="entity-cell" style={{ gap: 2 }}>
          <span>{row.created_by_name || row.created_by || '系统定时'}</span>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {formatTime(row.generated_at || row.created_at)}
          </Typography.Text>
        </div>
      ),
    },
    {
      title: '预览与导出',
      width: canOperate ? 330 : 280,
      fixed: narrow ? undefined : 'right',
      render: (_: unknown, row: ReportItem) => (
        <Space size={4} wrap>
          <Button
            size="mini"
            type="secondary"
            icon={<IconEye />}
            onClick={() => {
              setPreviewMode('html');
              setPreviewID(row.id);
            }}
          >
            预览
          </Button>
          {EXPORT_FORMATS.map((fmt) => (
            <Button
              key={fmt.key}
              size="mini"
              type="text"
              loading={exportingKey === `${row.id}:${fmt.key}`}
              onClick={() => void handleDownload(row, fmt.key)}
            >
              {fmt.label}
            </Button>
          ))}
          {canOperate && (
            <Popconfirm title="确定删除该报告记录？" okText="删除" okButtonProps={{ status: 'danger' }} onOk={() => deleteReport.mutate(row.id)}>
              <Button size="mini" type="text" status="danger" icon={<IconDelete />} aria-label="删除报告" />
            </Popconfirm>
          )}
        </Space>
      ),
    },
  ];

  const scheduleColumns: any[] = [
    {
      title: '任务名称 / 周期',
      width: 280,
      render: (_: unknown, row: ReportSchedule) => (
        <div className="entity-cell" style={{ gap: 4 }}>
          <Space size={6} wrap>
            <Tag size="small" color={PERIOD_COLORS[row.period_type] || 'arcoblue'}>
              {PERIOD_LABELS[row.period_type] || row.period_type}
            </Tag>
            <Typography.Text bold>{row.name}</Typography.Text>
          </Space>
          <Space size={4} wrap>
            <Tag size="small" color="gray">{row.timezone || browserTimezone}</Tag>
            {renderChannelBadge(row.channel_ids)}
            {hasMultiDomain && row.network_domain_id && (
              <Tag size="small">{domainLabel(row.network_domain_id, undefined, domainMap)}</Tag>
            )}
          </Space>
        </div>
      ),
    },
    {
      title: '执行计划',
      width: 190,
      render: (_: unknown, row: ReportSchedule) => scheduleRuleLabel(row),
    },
    {
      title: '启用',
      width: 90,
      render: (_: unknown, row: ReportSchedule) => (
        canOperate ? (
          <Switch
            size="small"
            checked={Boolean(row.enabled)}
            loading={toggleSchedule.isPending && toggleSchedule.variables?.id === row.id}
            onChange={() => toggleSchedule.mutate(row)}
          />
        ) : (
          <Tag size="small" color={row.enabled ? 'green' : 'gray'}>{row.enabled ? '已启用' : '已停用'}</Tag>
        )
      ),
    },
    {
      title: '上次 / 下次执行',
      width: 260,
      render: (_: unknown, row: ReportSchedule) => (
        <div className="entity-cell" style={{ gap: 3 }}>
          <Space size={6} wrap>
            <Typography.Text style={{ fontSize: 12 }}>上次：{formatTime(row.last_run_at)}</Typography.Text>
            {row.last_status && (
              <Tooltip content={row.last_error || undefined}>
                <Tag size="small" color={STATUS_META[row.last_status]?.color || 'gray'}>
                  {STATUS_META[row.last_status]?.label || row.last_status}
                </Tag>
              </Tooltip>
            )}
            {row.last_error && (
              <Tooltip content={row.last_error}>
                <Tag
                  size="small"
                  color={row.last_error.startsWith('[重试中]') || row.last_error.startsWith('推送部分失败') ? 'orange' : 'red'}
                >
                  {row.last_error.startsWith('[重试中]') ? '重试中' : row.last_error.startsWith('推送部分失败') ? '推送异常' : '异常详情'}
                </Tag>
              </Tooltip>
            )}
          </Space>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            下次：{formatTime(row.next_run_at)}
          </Typography.Text>
        </div>
      ),
    },
    {
      title: '操作',
      width: canOperate ? 260 : 110,
      fixed: narrow ? undefined : 'right',
      render: (_: unknown, row: ReportSchedule) => (
        <Space size={4} wrap>
          {row.last_report_id && (
            <Button
              size="mini"
              type="text"
              icon={<IconEye />}
              onClick={() => {
                setPreviewMode('html');
                setPreviewID(row.last_report_id!);
              }}
            >
              查看报告
            </Button>
          )}
          {canOperate && (
            <>
              <Button
                size="mini"
                type="text"
                icon={<IconPlayArrow />}
                loading={runSchedule.isPending && runSchedule.variables === row.id}
                onClick={() => runSchedule.mutate(row.id)}
              >
                立即生成
              </Button>
              <Button size="mini" type="text" icon={<IconEdit />} onClick={() => openEditSchedule(row)}>
                编辑
              </Button>
              <Popconfirm title="确定删除该定时任务？" okText="删除" okButtonProps={{ status: 'danger' }} onOk={() => deleteSchedule.mutate(row.id)}>
                <Button size="mini" type="text" status="danger" icon={<IconDelete />} aria-label="删除定时任务" />
              </Popconfirm>
            </>
          )}
        </Space>
      ),
    },
  ];

  const scrollToSection = (key: TocKey) => {
    setActiveToc(key);
    if (previewMode !== 'summary') setPreviewMode('summary');
    window.requestAnimationFrame(() => {
      document.getElementById(`report-sec-${key}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  };

  return (
    <div className="reports-page">
      <PageHeader
        title="报告管理"
        description="基于真实监测数据生成日报、周报、月报、季报、年报，支持 HTML / Word / PDF / Excel 多格式导出与定时任务推送。"
        extra={
          <Space wrap>
            {hasMultiDomain && (
              <Select
                aria-label="筛选网域"
                style={{ width: 160 }}
                value={domainFilter}
                onChange={(val) => {
                  setDomainFilter(val || '');
                  setLibPage(1);
                  setSchedPage(1);
                }}
                options={domainOptions}
              />
            )}
            <Button
              icon={<IconRefresh />}
              loading={overviewQuery.isFetching || libraryQuery.isFetching || schedulesQuery.isFetching}
              onClick={() => {
                void overviewQuery.refetch();
                void libraryQuery.refetch();
                void schedulesQuery.refetch();
              }}
            >
              刷新
            </Button>
          </Space>
        }
      />

      {/* Zone 1: Period Material KPI Strip + Quick Generate Bar */}
      <div className="reports-quick-bar">
        <Space wrap size={10} style={{ maxWidth: '100%' }}>
          <Radio.Group
            type="button"
            size="small"
            value={overviewPeriod}
            onChange={(val) => setOverviewPeriod(val as ReportPeriodType)}
            options={[
              { label: '日报', value: 'daily' },
              { label: '周报', value: 'weekly' },
              { label: '月报', value: 'monthly' },
              { label: '季报', value: 'quarterly' },
              { label: '年报', value: 'yearly' },
              { label: '自定义区间', value: 'custom' },
            ]}
          />
          {overviewPeriod === 'custom' && (
            <DatePicker.RangePicker
              size="small"
              style={{ maxWidth: '100%' }}
              value={customRange}
              onChange={(dateStrings) => setCustomRange(dateStrings || [])}
            />
          )}
          {overview?.period?.label && (
            <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
              当前区间：{overview.period.display_start || overview.period.start?.slice(0, 10)} ~ {overview.period.display_end || overview.period.end?.slice(0, 10)}（{overview.period.timezone || browserTimezone}）
            </Typography.Text>
          )}
        </Space>
        {canOperate && (
          <Space wrap size={8} style={{ maxWidth: '100%' }}>
            <Input
              size="small"
              allowClear
              placeholder="可选：自定义报告标题"
              style={{ width: 200, maxWidth: '100%' }}
              value={draftTitle}
              onChange={setDraftTitle}
            />
            <Button
              type="primary"
              size="small"
              icon={<IconFile />}
              loading={generateReport.isPending}
              disabled={overviewPeriod === 'custom' && !customRangeReady}
              onClick={() => generateReport.mutate()}
            >
              立即生成{PERIOD_LABELS[overviewPeriod]}
            </Button>
          </Space>
        )}
      </div>

      {overview?.partial_data && (
        <Alert
          type="warning"
          title="部分数据受限"
          content={(overview.data_warnings || []).length > 0
            ? overview.data_warnings!.join('；')
            : '当前周期部分数据源暂不可用，生成报告时将显式标注受限范围。'}
        />
      )}

      {overviewQuery.isError && (
        <Alert type="warning" content="周期统计概览暂不可用，请稍后刷新或直接查看报告库历史记录。" />
      )}

      <div className="reports-kpi-grid" aria-label="周期素材关键指标">
        <div className="reports-kpi-card is-accent">
          <span className="reports-kpi-label">原始日志</span>
          <span className="reports-kpi-value">{Number(kpis.total_events || 0).toLocaleString('zh-CN')}</span>
          {formatDeltaBadge(overview, 'total_events')}
          <span className="reports-kpi-meta">
            {kpis.canary_period_triggered != null
              ? `本期命中令牌 ${Number(kpis.canary_period_triggered).toLocaleString('zh-CN')} · 累计 ${Number(kpis.canary_hits || 0).toLocaleString('zh-CN')} 次`
              : `追踪令牌命中 ${Number(kpis.canary_hits || 0).toLocaleString('zh-CN')} 次`}
          </span>
        </div>
        <div className="reports-kpi-card is-warn">
          <span className="reports-kpi-label">安全告警</span>
          <span className="reports-kpi-value">{Number(kpis.total_alerts || 0).toLocaleString('zh-CN')}</span>
          {formatDeltaBadge(overview, 'total_alerts')}
          <span className="reports-kpi-meta">
            待确认 {Number(kpis.pending_alerts || 0).toLocaleString('zh-CN')} · 高危/紧急 {(Number(kpis.critical_alerts || 0) + Number(kpis.high_alerts || 0)).toLocaleString('zh-CN')}
          </span>
        </div>
        <div className="reports-kpi-card">
          <span className="reports-kpi-label">攻击事件</span>
          <span className="reports-kpi-value">{Number(kpis.episode_count || 0).toLocaleString('zh-CN')}</span>
          {formatDeltaBadge(overview, 'episode_count')}
          <span className="reports-kpi-meta">
            高危 {Number(kpis.high_risk_episodes || 0).toLocaleString('zh-CN')} · 进行中 {Number(kpis.active_episodes || 0).toLocaleString('zh-CN')}
          </span>
        </div>
        <div className="reports-kpi-card">
          <span className="reports-kpi-label">攻击者画像</span>
          <span className="reports-kpi-value">{Number(kpis.dossier_count || 0).toLocaleString('zh-CN')}</span>
          {formatDeltaBadge(overview, 'dossier_count')}
          <span className="reports-kpi-meta">已确认关联 {Number(kpis.confirmed_dossiers || 0).toLocaleString('zh-CN')}</span>
        </div>
        <div className="reports-kpi-card">
          <span className="reports-kpi-label">捕获凭据</span>
          <span className="reports-kpi-value">{Number(kpis.credential_count || 0).toLocaleString('zh-CN')}</span>
          {formatDeltaBadge(overview, 'credential_count')}
          <span className="reports-kpi-meta">
            ATT&amp;CK 覆盖 {Number(kpis.mitre_covered_techniques || 0)}/{Number(kpis.mitre_total_techniques || 0)}
          </span>
        </div>
        <div className="reports-kpi-card">
          <span className="reports-kpi-label">在线节点 / 蜜罐</span>
          <span className="reports-kpi-value">
            {Number(kpis.online_nodes || 0)}/{Number(kpis.total_nodes || 0)}
          </span>
          <span className="reports-kpi-meta">
            运行蜜罐 {Number(kpis.running_pots || 0)}/{Number(kpis.total_pots || 0)}
          </span>
        </div>
      </div>

      <SnapshotChartsSection snapshot={overview} />

      {((overview?.top_episodes || []).length > 0 || (overview?.top_attackers || []).length > 0 || (overview?.top_alerts || []).length > 0) && (
        <div className="reports-highlights-grid">
          <div className="panel-card" style={{ padding: 14, background: 'var(--panel-bg)', border: '1px solid var(--border)', borderRadius: 6, marginBottom: 0 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
              <Typography.Text bold>本期重点攻击事件（前 3 名）</Typography.Text>
              <Link to="/alerts?tab=episodes">查看全部</Link>
            </div>
            {(overview?.top_episodes || []).length === 0 ? (
              <Typography.Text type="secondary">当前周期无攻击事件记录</Typography.Text>
            ) : (
              <div className="reports-highlight-list">
                {overview!.top_episodes!.slice(0, 3).map((ep) => (
                  <div key={ep.id} className="reports-highlight-row">
                    <Space size={6} wrap>
                      <Typography.Text code>{ep.source_ip}</Typography.Text>
                      <Tag size="small" color={stageMeta(ep.stage).color}>{stageMeta(ep.stage).label}</Tag>
                      <Tag size="small" color={riskScoreColor(ep.risk_score)}>{ep.risk_score} 分</Tag>
                    </Space>
                    <Link to={`/alerts?tab=episodes&episode_id=${encodeURIComponent(ep.id)}`}>
                      <Button size="mini" type="text">查看事件</Button>
                    </Link>
                  </div>
                ))}
              </div>
            )}
          </div>
          <div className="panel-card" style={{ padding: 14, background: 'var(--panel-bg)', border: '1px solid var(--border)', borderRadius: 6, marginBottom: 0 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
              <Typography.Text bold>本期高频攻击来源（前 3 名）</Typography.Text>
              <Link to="/intel">查看全部</Link>
            </div>
            {(overview?.top_attackers || []).length === 0 ? (
              <Typography.Text type="secondary">当前周期无攻击来源记录</Typography.Text>
            ) : (
              <div className="reports-highlight-list">
                {overview!.top_attackers!.slice(0, 3).map((src) => (
                  <div key={src.source_ip} className="reports-highlight-row">
                    <Space size={6} wrap>
                      <Typography.Text code>{src.source_ip}</Typography.Text>
                      {src.geo && <Typography.Text type="secondary" style={{ fontSize: 12 }}>{src.geo}</Typography.Text>}
                      <Tag size="small">{Number(src.event_count || 0).toLocaleString('zh-CN')} 次</Tag>
                    </Space>
                    <Link to={`/intel?src_ip=${encodeURIComponent(src.source_ip)}&window=7d`}>
                      <Button size="mini" type="text">查看来源</Button>
                    </Link>
                  </div>
                ))}
              </div>
            )}
          </div>
          {(overview?.top_alerts || []).length > 0 && (
            <div className="panel-card" style={{ padding: 14, background: 'var(--panel-bg)', border: '1px solid var(--border)', borderRadius: 6, marginBottom: 0, gridColumn: '1 / -1' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                <Typography.Text bold>本期重点告警（前 5 名）</Typography.Text>
                <Link to="/alerts">查看全部</Link>
              </div>
              <div className="reports-highlight-list">
                {overview!.top_alerts!.slice(0, 5).map((al) => (
                  <div key={al.id} className="reports-highlight-row">
                    <Space size={6} wrap>
                      <RiskTag value={al.level} />
                      <Typography.Text bold>{al.title || '安全告警'}</Typography.Text>
                      {al.source_ip && <Typography.Text code>{al.source_ip}</Typography.Text>}
                      {al.service && <Tag size="small" color="gray">{al.service}</Tag>}
                    </Space>
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>{formatTime(al.created_at)}</Typography.Text>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Zone 2 & 3: Report Library and Scheduled Tasks Tabs */}
      <Tabs activeTab={activeTab} onChange={setActiveTab} className="view-tabs">
        <Tabs.TabPane key="library" title="报告库">
          <div style={{ display: 'grid', gap: 12 }}>
            <div className="filter-bar" style={{ marginBottom: 0, flexWrap: 'wrap' }}>
              <Space wrap>
                <Select
                  aria-label="报告周期筛选"
                  style={{ width: 136 }}
                  value={libPeriod}
                  onChange={(val) => {
                    setLibPeriod(val || '');
                    setLibPage(1);
                  }}
                  options={[
                    { label: '全部周期', value: '' },
                    { label: '日报', value: 'daily' },
                    { label: '周报', value: 'weekly' },
                    { label: '月报', value: 'monthly' },
                    { label: '季报', value: 'quarterly' },
                    { label: '年报', value: 'yearly' },
                    { label: '自定义', value: 'custom' },
                  ]}
                />
                <Input
                  allowClear
                  prefix={<IconSearch />}
                  placeholder="搜索报告标题"
                  style={{ width: 220, maxWidth: '100%' }}
                  value={draftSearch}
                  onChange={(val) => {
                    setDraftSearch(val);
                    if (!val && libQuery) {
                      setLibQuery('');
                      setLibPage(1);
                    }
                  }}
                  onPressEnter={() => {
                    setLibQuery(draftSearch.trim());
                    setLibPage(1);
                  }}
                />
                <Button
                  type="primary"
                  onClick={() => {
                    setLibQuery(draftSearch.trim());
                    setLibPage(1);
                  }}
                >
                  查询
                </Button>
              </Space>
              <Space wrap>
                {canOperate && (
                  <Tooltip content="仅控制下载导出文件，已归档报告快照始终保持脱敏。勾选后每次下载将记入操作审计。">
                    <Checkbox checked={exportIncludeSensitive} onChange={setExportIncludeSensitive}>
                      导出文件含凭据明文
                    </Checkbox>
                  </Tooltip>
                )}
                {canOperate && exportIncludeSensitive && <Tag size="small" color="orange">仅本次下载含明文</Tag>}
                <Typography.Text type="secondary">
                  共 {reportTotal.toLocaleString('zh-CN')} 份报告
                </Typography.Text>
              </Space>
            </div>

            {libraryQuery.isError && <Alert type="warning" content="报告列表暂不可用，请稍后重试。" />}

            <div className="table-panel">
              {narrow ? (
                <Spin block loading={libraryQuery.isLoading}>
                  <div className="reports-mobile-list">
                    {reportItems.map((row) => (
                      <article key={row.id} className="evidence-list-row">
                        <div className="evidence-row-head">
                          <Tag size="small" color={PERIOD_COLORS[row.period_type] || 'arcoblue'}>
                            {PERIOD_LABELS[row.period_type] || row.period_type}
                          </Tag>
                          {renderStatusBadge(row.status, row.partial_data, row.data_warnings)}
                          <time>{formatTime(row.generated_at || row.created_at)}</time>
                        </div>
                        <Typography.Text bold>{row.title}</Typography.Text>
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                          {formatDateRange(row.period_start, row.period_end)} · {row.timezone || browserTimezone}
                          {hasMultiDomain && row.network_domain_id ? ` · ${domainLabel(row.network_domain_id, undefined, domainMap)}` : ''}
                        </Typography.Text>
                        {row.summary && (
                          <Typography.Text style={{ fontSize: 12 }}>
                            {Number(row.summary.total_events || 0).toLocaleString('zh-CN')} 日志 ·{' '}
                            {Number(row.summary.total_alerts || 0).toLocaleString('zh-CN')} 告警 ·{' '}
                            {Number(row.summary.episode_count || 0).toLocaleString('zh-CN')} 事件 ·{' '}
                            {Number(row.summary.credential_count || 0).toLocaleString('zh-CN')} 凭据
                          </Typography.Text>
                        )}
                        <Space size={4} wrap>
                          <Button size="mini" type="secondary" icon={<IconEye />} onClick={() => { setPreviewMode('html'); setPreviewID(row.id); }}>
                            预览
                          </Button>
                          {EXPORT_FORMATS.map((fmt) => (
                            <Button
                              key={fmt.key}
                              size="mini"
                              type="text"
                              loading={exportingKey === `${row.id}:${fmt.key}`}
                              onClick={() => void handleDownload(row, fmt.key)}
                            >
                              {fmt.label}
                            </Button>
                          ))}
                          {canOperate && (
                            <Popconfirm title="确定删除该报告记录？" okText="删除" okButtonProps={{ status: 'danger' }} onOk={() => deleteReport.mutate(row.id)}>
                              <Button size="mini" type="text" status="danger" icon={<IconDelete />} aria-label="删除报告" />
                            </Popconfirm>
                          )}
                        </Space>
                      </article>
                    ))}
                  </div>
                  {!libraryQuery.isLoading && !reportItems.length && (
                    <Empty description="暂无已生成的报告，可在上方选择周期立即生成。" />
                  )}
                  {reportTotal > 15 && (
                    <div className="table-pagination">
                      <Pagination simple current={libPage} pageSize={15} total={reportTotal} onChange={setLibPage} />
                    </div>
                  )}
                </Spin>
              ) : (
                <Table
                  rowKey="id"
                  loading={libraryQuery.isLoading}
                  data={reportItems}
                  columns={reportColumns}
                  noDataElement={<Empty description="暂无已生成的报告，可在上方选择周期立即生成。" />}
                  scroll={{ x: 1180 }}
                  pagination={reportTotal > 15 ? {
                    current: libPage,
                    pageSize: 15,
                    total: reportTotal,
                    onChange: setLibPage,
                  } : false}
                />
              )}
            </div>
          </div>
        </Tabs.TabPane>

        <Tabs.TabPane key="schedules" title={<Space size={4}><IconCalendar /><span>定时任务</span></Space>}>
          <div style={{ display: 'grid', gap: 12 }}>
            <div className="filter-bar" style={{ marginBottom: 0, flexWrap: 'wrap' }}>
              <Typography.Text type="secondary">
                定时任务按指定时区（默认 {browserTimezone}）自动归档脱敏报告；如配置推送告警通道，将自动发送摘要通知与控制台链接（不含凭据明文）。
              </Typography.Text>
              {canOperate && (
                <Button type="primary" icon={<IconPlus />} onClick={openNewSchedule}>
                  新建定时任务
                </Button>
              )}
            </div>

            {schedulesQuery.isError && <Alert type="warning" content="定时任务列表暂不可用，请稍后重试。" />}

            <div className="table-panel">
              {narrow ? (
                <Spin block loading={schedulesQuery.isLoading}>
                  <div className="reports-mobile-list">
                    {scheduleItems.map((row) => (
                      <article key={row.id} className="evidence-list-row">
                        <div className="evidence-row-head">
                          <Tag size="small" color={PERIOD_COLORS[row.period_type] || 'arcoblue'}>
                            {PERIOD_LABELS[row.period_type] || row.period_type}
                          </Tag>
                          <Tag size="small" color={row.enabled ? 'green' : 'gray'}>
                            {row.enabled ? '已启用' : '已停用'}
                          </Tag>
                          {row.last_status && (
                            <Tag size="small" color={STATUS_META[row.last_status]?.color || 'gray'}>
                              {STATUS_META[row.last_status]?.label || row.last_status}
                            </Tag>
                          )}
                        </div>
                        <Typography.Text bold>{row.name}</Typography.Text>
                        <Space size={4} wrap>
                          <Tag size="small" color="gray">{scheduleRuleLabel(row)} · {row.timezone || browserTimezone}</Tag>
                          {renderChannelBadge(row.channel_ids)}
                          {hasMultiDomain && row.network_domain_id && (
                            <Tag size="small">{domainLabel(row.network_domain_id, undefined, domainMap)}</Tag>
                          )}
                        </Space>
                        {row.last_error && (
                          <Typography.Text type="error" style={{ fontSize: 12 }}>
                            最近异常：{row.last_error}
                          </Typography.Text>
                        )}
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                          上次：{formatTime(row.last_run_at)} · 下次：{formatTime(row.next_run_at)}
                        </Typography.Text>
                        <Space size={4} wrap>
                          {row.last_report_id && (
                            <Button size="mini" type="text" icon={<IconEye />} onClick={() => { setPreviewMode('html'); setPreviewID(row.last_report_id!); }}>
                              查看报告
                            </Button>
                          )}
                          {canOperate && (
                            <>
                              <Switch
                                size="small"
                                checked={Boolean(row.enabled)}
                                loading={toggleSchedule.isPending && toggleSchedule.variables?.id === row.id}
                                onChange={() => toggleSchedule.mutate(row)}
                              />
                              <Button size="mini" type="text" icon={<IconPlayArrow />} loading={runSchedule.isPending && runSchedule.variables === row.id} onClick={() => runSchedule.mutate(row.id)}>
                                立即生成
                              </Button>
                              <Button size="mini" type="text" icon={<IconEdit />} onClick={() => openEditSchedule(row)}>
                                编辑
                              </Button>
                              <Popconfirm title="确定删除该定时任务？" okText="删除" okButtonProps={{ status: 'danger' }} onOk={() => deleteSchedule.mutate(row.id)}>
                                <Button size="mini" type="text" status="danger" icon={<IconDelete />} aria-label="删除定时任务" />
                              </Popconfirm>
                            </>
                          )}
                        </Space>
                      </article>
                    ))}
                  </div>
                  {!schedulesQuery.isLoading && !scheduleItems.length && (
                    <Empty description="暂无定时报告任务" />
                  )}
                  {scheduleTotal > schedPageSize && (
                    <div className="table-pagination">
                      <Pagination simple current={schedPage} pageSize={schedPageSize} total={scheduleTotal} onChange={setSchedPage} />
                    </div>
                  )}
                </Spin>
              ) : (
                <Table
                  rowKey="id"
                  loading={schedulesQuery.isLoading}
                  data={scheduleItems}
                  columns={scheduleColumns}
                  noDataElement={<Empty description="暂无定时报告任务" />}
                  scroll={{ x: 1080 }}
                  pagination={scheduleTotal > schedPageSize ? {
                    current: schedPage,
                    pageSize: schedPageSize,
                    total: scheduleTotal,
                    onChange: setSchedPage,
                  } : false}
                />
              )}
            </div>
          </div>
        </Tabs.TabPane>
      </Tabs>

      {/* Inline Sandboxed Preview Drawer */}
      <Drawer
        width={960}
        title={previewItem ? `报告预览 · ${previewItem.title}` : '报告预览'}
        visible={Boolean(previewID)}
        onCancel={() => setPreviewID('')}
        unmountOnExit
        footer={
          previewItem ? (
            <Space style={{ width: '100%', justifyContent: 'space-between', flexWrap: 'wrap' }}>
              <Space wrap>
                <Radio.Group
                  type="button"
                  size="small"
                  value={previewMode}
                  onChange={(val) => setPreviewMode(val as 'html' | 'summary')}
                  options={[
                    { label: 'HTML 排版预览', value: 'html' },
                    { label: '结构化摘要', value: 'summary' },
                  ]}
                />
                {previewItem.partial_data && <Tag color="orange">部分数据受限</Tag>}
                {canOperate && (
                  <Checkbox checked={exportIncludeSensitive} onChange={setExportIncludeSensitive}>
                    下载含凭据明文
                  </Checkbox>
                )}
              </Space>
              <Space wrap>
                {EXPORT_FORMATS.map((fmt) => (
                  <Button
                    key={fmt.key}
                    size="small"
                    type={fmt.key === 'pdf' ? 'primary' : 'secondary'}
                    icon={<IconDownload />}
                    loading={exportingKey === `${previewItem.id}:${fmt.key}`}
                    onClick={() => void handleDownload(previewItem, fmt.key)}
                  >
                    下载 {fmt.label}
                  </Button>
                ))}
              </Space>
            </Space>
          ) : null
        }
      >
        {previewDetailQuery.isPending ? (
          <div className="evidence-loading"><Spin tip="正在读取报告详情…" /></div>
        ) : previewDetailQuery.isError || !previewItem ? (
          <Alert type="warning" content="无法读取报告详情，请稍后重试。" />
        ) : (
          <div style={{ display: 'grid', gap: 12 }}>
            {previewItem.partial_data && (
              <Alert
                type="warning"
                title="部分数据受限"
                content={(previewItem.data_warnings || []).length > 0
                  ? previewItem.data_warnings!.join('；')
                  : '该报告生成时部分数据源未就绪，已标注缺失范围。'}
              />
            )}

            <div className="reports-preview-shell">
              <aside className="reports-preview-toc" aria-label="报告章节目录">
                <Typography.Text type="secondary" style={{ fontSize: 11.5, paddingInline: 8 }}>章节目录</Typography.Text>
                {TOC_SECTIONS.map((sec) => (
                  <button
                    key={sec.key}
                    type="button"
                    className={`reports-toc-btn${activeToc === sec.key && previewMode === 'summary' ? ' is-active' : ''}`}
                    onClick={() => scrollToSection(sec.key)}
                  >
                    {sec.label}
                  </button>
                ))}
              </aside>

              <div style={{ minWidth: 0 }}>
                {previewMode === 'html' ? (
                  previewHtmlQuery.isPending ? (
                    <div className="evidence-loading"><Spin tip="正在渲染 HTML 报告预览…" /></div>
                  ) : previewHtmlQuery.isError ? (
                    <Alert
                      type="warning"
                      content="HTML 预览加载失败，可切换至「结构化摘要」查看或直接下载报告文件。"
                    />
                  ) : (
                    <iframe
                      title="报告 HTML 沙箱预览"
                      className="reports-preview-frame"
                      sandbox=""
                      srcDoc={previewHtmlQuery.data || ''}
                    />
                  )
                ) : (
                  <div className="reports-structured-body">
                    <div id="report-sec-kpis">
                      <Typography.Title heading={6} style={{ marginTop: 0 }}>关键指标</Typography.Title>
                      <div className="reports-structured-kpis">
                        <div className="reports-kpi-card is-accent">
                          <span className="reports-kpi-label">原始日志</span>
                          <span className="reports-kpi-value">{Number(previewKpis.total_events || 0).toLocaleString('zh-CN')}</span>
                          {formatDeltaBadge(previewSnap, 'total_events')}
                        </div>
                        <div className="reports-kpi-card is-warn">
                          <span className="reports-kpi-label">安全告警</span>
                          <span className="reports-kpi-value">{Number(previewKpis.total_alerts || 0).toLocaleString('zh-CN')}</span>
                          {formatDeltaBadge(previewSnap, 'total_alerts')}
                        </div>
                        <div className="reports-kpi-card">
                          <span className="reports-kpi-label">攻击事件</span>
                          <span className="reports-kpi-value">{Number(previewKpis.episode_count || 0).toLocaleString('zh-CN')}</span>
                          {formatDeltaBadge(previewSnap, 'episode_count')}
                        </div>
                        <div className="reports-kpi-card">
                          <span className="reports-kpi-label">攻击者画像</span>
                          <span className="reports-kpi-value">{Number(previewKpis.dossier_count || 0).toLocaleString('zh-CN')}</span>
                          {formatDeltaBadge(previewSnap, 'dossier_count')}
                        </div>
                        <div className="reports-kpi-card">
                          <span className="reports-kpi-label">捕获凭据</span>
                          <span className="reports-kpi-value">{Number(previewKpis.credential_count || 0).toLocaleString('zh-CN')}</span>
                          {formatDeltaBadge(previewSnap, 'credential_count')}
                        </div>
                        <div className="reports-kpi-card">
                          <span className="reports-kpi-label">在线节点 / 蜜罐</span>
                          <span className="reports-kpi-value">
                            {Number(previewKpis.online_nodes || 0)}/{Number(previewKpis.total_nodes || 0)}
                          </span>
                          <span className="reports-kpi-meta">
                            运行蜜罐 {Number(previewKpis.running_pots || 0)}/{Number(previewKpis.total_pots || 0)}
                          </span>
                        </div>
                      </div>
                      <Descriptions
                        style={{ marginTop: 10 }}
                        size="small"
                        border
                        column={narrow ? 1 : 2}
                        data={[
                          { label: '报告周期', value: `${PERIOD_LABELS[previewItem.period_type] || previewItem.period_type} · ${formatDateRange(previewItem.period_start, previewItem.period_end)}` },
                          { label: '时区', value: previewItem.timezone || browserTimezone },
                          { label: '生成时间', value: formatTime(previewItem.generated_at || previewItem.created_at) },
                          { label: '状态', value: renderStatusBadge(previewItem.status, previewItem.partial_data, previewItem.data_warnings) },
                          ...(previewSnap?.posture_snapshot_at ? [{ label: '运行态快照', value: formatTime(previewSnap.posture_snapshot_at) }] : []),
                        ]}
                      />
                    </div>

                    <div id="report-sec-charts">
                      <Typography.Title heading={6}>趋势与分布</Typography.Title>
                      <SnapshotChartsSection snapshot={previewSnap} />
                      {!(previewSnap?.event_trends?.length || previewSnap?.alert_severity?.length || previewSnap?.episode_stages?.length || previewSnap?.service_distribution?.length) && (
                        <Typography.Text type="secondary">该快照未包含趋势或分布明细</Typography.Text>
                      )}
                    </div>

                    <div id="report-sec-alerts">
                      <Typography.Title heading={6}>重点告警</Typography.Title>
                      {(previewSnap?.top_alerts || []).length === 0 ? (
                        <Typography.Text type="secondary">无记录</Typography.Text>
                      ) : (
                        <Table
                          size="small"
                          rowKey="id"
                          pagination={false}
                          scroll={{ x: 560 }}
                          data={previewSnap!.top_alerts!.slice(0, 10)}
                          columns={[
                            { title: '级别', dataIndex: 'level', width: 76, render: (v: string) => <RiskTag value={v} /> },
                            { title: '标题', dataIndex: 'title' },
                            { title: '来源 IP', dataIndex: 'source_ip', render: (v: string) => v ? <Typography.Text code>{v}</Typography.Text> : '—' },
                            { title: '服务', dataIndex: 'service', render: (v: string) => v || '—' },
                            { title: '时间', dataIndex: 'created_at', width: 160, render: formatTime },
                          ]}
                        />
                      )}
                    </div>

                    <div id="report-sec-episodes">
                      <Typography.Title heading={6}>高危攻击事件</Typography.Title>
                      {(previewSnap?.top_episodes || []).length === 0 ? (
                        <Typography.Text type="secondary">无记录</Typography.Text>
                      ) : (
                        <Table
                          size="small"
                          rowKey="id"
                          pagination={false}
                          scroll={{ x: 520 }}
                          data={previewSnap!.top_episodes!.slice(0, 10)}
                          columns={[
                            { title: '来源 IP', dataIndex: 'source_ip', render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
                            { title: '阶段', dataIndex: 'stage', render: (v: string) => <Tag size="small" color={stageMeta(v).color}>{stageMeta(v).label}</Tag> },
                            { title: '风险', dataIndex: 'risk_score', render: (v: number) => <Tag size="small" color={riskScoreColor(v)}>{v} 分</Tag> },
                            { title: '归类', dataIndex: 'actor_class', render: (v: string) => actorClassMeta(v).label },
                            { title: '跳转', render: (_: unknown, r: { id: string }) => <Link to={`/alerts?tab=episodes&episode_id=${encodeURIComponent(r.id)}`}>查看</Link> },
                          ]}
                        />
                      )}
                    </div>

                    <div id="report-sec-attackers">
                      <Typography.Title heading={6}>高频攻击来源</Typography.Title>
                      {(previewSnap?.top_attackers || []).length === 0 ? (
                        <Typography.Text type="secondary">无记录</Typography.Text>
                      ) : (
                        <Table
                          size="small"
                          rowKey="source_ip"
                          pagination={false}
                          scroll={{ x: 460 }}
                          data={previewSnap!.top_attackers!.slice(0, 10)}
                          columns={[
                            { title: '来源 IP', dataIndex: 'source_ip', render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
                            { title: '位置', dataIndex: 'geo', render: (v: string) => v || '—' },
                            { title: '事件数', dataIndex: 'event_count', render: (v: number) => Number(v || 0).toLocaleString('zh-CN') },
                            { title: '跳转', render: (_: unknown, r: { source_ip: string }) => <Link to={`/intel?src_ip=${encodeURIComponent(r.source_ip)}&window=7d`}>查看</Link> },
                          ]}
                        />
                      )}
                    </div>

                    <div id="report-sec-credentials">
                      <Typography.Title heading={6}>捕获凭据摘要（默认脱敏）</Typography.Title>
                      {(previewSnap?.credentials || []).length === 0 ? (
                        <Typography.Text type="secondary">无记录</Typography.Text>
                      ) : (
                        <Table
                          size="small"
                          rowKey="event_id"
                          pagination={false}
                          scroll={{ x: 460 }}
                          data={previewSnap!.credentials!.slice(0, 10)}
                          columns={[
                            { title: '用户名', dataIndex: 'username', render: (v: string) => <Typography.Text code>{v || '—'}</Typography.Text> },
                            { title: '密码 / 响应', render: (_: unknown, r: { password?: string; auth_response?: string }) => <Typography.Text code>{r.password || r.auth_response || '—'}</Typography.Text> },
                            { title: '服务', dataIndex: 'service' },
                            { title: '来源 IP', dataIndex: 'source_ip', render: (v: string) => <Typography.Text code>{v || '—'}</Typography.Text> },
                          ]}
                        />
                      )}
                    </div>

                    <div id="report-sec-canary">
                      <Typography.Title heading={6}>追踪令牌命中</Typography.Title>
                      {(previewSnap?.canary_summary || []).length === 0 ? (
                        <Typography.Text type="secondary">无命中记录</Typography.Text>
                      ) : (
                        <Table
                          size="small"
                          rowKey={(r: { name?: string }, idx?: number) => `${idx ?? 0}-${r.name || 'canary'}`}
                          pagination={false}
                          scroll={{ x: 460 }}
                          data={previewSnap!.canary_summary!.slice(0, 10)}
                          columns={[
                            { title: '令牌名称', dataIndex: 'name' },
                            { title: '类型', dataIndex: 'token_kind' },
                            { title: '泄露源节点', dataIndex: 'source_node_name' },
                            { title: '命中次数', dataIndex: 'hit_count', render: (v: number) => Number(v || 0).toLocaleString('zh-CN') },
                          ]}
                        />
                      )}
                    </div>

                    <div id="report-sec-recommendations">
                      <Typography.Title heading={6}>处置建议</Typography.Title>
                      {(previewSnap?.recommendations || []).length === 0 ? (
                        <Typography.Text type="secondary">暂无附加建议</Typography.Text>
                      ) : (
                        <ul style={{ margin: 0, paddingLeft: 18, display: 'grid', gap: 6 }}>
                          {previewSnap!.recommendations!.map((rec, idx) => (
                            <li key={idx}>{rec}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </Drawer>

      {/* Schedule Create / Edit Modal */}
      <Modal
        visible={scheduleModalOpen}
        title={editingSchedule ? '编辑定时报告任务' : '新建定时报告任务'}
        okText="保存任务"
        confirmLoading={saveSchedule.isPending}
        onOk={() => void submitScheduleModal()}
        onCancel={() => {
          setScheduleModalOpen(false);
          setEditingSchedule(null);
        }}
        unmountOnExit
      >
        <Form form={scheduleForm} layout="vertical">
          <Form.Item label="任务名称" field="name" rules={[{ required: true, message: '请输入任务名称' }, { maxLength: 128 }]}>
            <Input placeholder="例如：每周一安全运营周报" maxLength={128} />
          </Form.Item>
          <Form.Item label="报告周期" field="period_type" rules={[{ required: true }]}>
            <Select
              options={[
                { label: '日报', value: 'daily' },
                { label: '周报', value: 'weekly' },
                { label: '月报', value: 'monthly' },
                { label: '季报', value: 'quarterly' },
                { label: '年报', value: 'yearly' },
              ]}
            />
          </Form.Item>
          <Form.Item label="时区" field="timezone" rules={[{ required: true }]}>
            <Input placeholder={browserTimezone} />
          </Form.Item>
          <Space size={16} wrap style={{ width: '100%' }}>
            <Form.Item label="小时 (0–23)" field="run_hour" rules={[{ required: true }]}>
              <InputNumber min={0} max={23} style={{ width: 110 }} />
            </Form.Item>
            <Form.Item label="分钟 (0–59)" field="run_minute" rules={[{ required: true }]}>
              <InputNumber min={0} max={59} style={{ width: 110 }} />
            </Form.Item>
            {watchedPeriodType === 'weekly' && (
              <Form.Item label="执行星期" field="run_weekday" rules={[{ required: true }]}>
                <Select style={{ width: 110 }} options={WEEKDAY_OPTIONS} />
              </Form.Item>
            )}
            {['monthly', 'quarterly', 'yearly'].includes(watchedPeriodType) && (
              <Form.Item label="执行日期 (1–28)" field="run_day" rules={[{ required: true }]}>
                <InputNumber min={1} max={28} style={{ width: 110 }} />
              </Form.Item>
            )}
            {watchedPeriodType === 'yearly' && (
              <Form.Item label="执行月份 (1–12)" field="run_month" rules={[{ required: true }]}>
                <InputNumber min={1} max={12} style={{ width: 110 }} />
              </Form.Item>
            )}
          </Space>
          {hasMultiDomain && (
            <Form.Item label="适用网域" field="network_domain_id">
              <Select options={domainOptions} />
            </Form.Item>
          )}
          <Form.Item
            label="推送告警通道"
            field="channel_ids"
            extra="可选。仅支持非 SOAR 通道，仅推送脱敏摘要与报告中心链接，不含凭据明文。"
          >
            <Select
              aria-label="推送告警通道"
              mode="multiple"
              allowClear
              placeholder={channelOptions.length ? '选择接收报告摘要的告警通道' : '暂无可用告警通道，可前往「账号与系统」配置'}
              options={channelOptions}
              notFoundContent="暂无可用告警通道"
            />
          </Form.Item>
          <Form.Item label="启用状态" field="enabled" triggerPropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}
