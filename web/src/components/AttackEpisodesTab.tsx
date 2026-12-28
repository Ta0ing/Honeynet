import { useEffect, useMemo, useState } from 'react';
import {
  Alert, Button, Descriptions, Drawer, Empty, Input, Message, Pagination, Select, Space, Spin, Table, Tag, Tooltip, Typography,
} from '@arco-design/web-react';
import {
  IconArrowRight, IconDown, IconDownload, IconEye, IconFire, IconFolder, IconFolderAdd,
  IconRefresh, IconRight, IconRobot, IconSafe, IconSearch, IconThunderbolt, IconUserGroup,
} from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import { domainLabel, useNetworkDomains } from '../domains';
import {
  actorClassMeta, asStringList, type AttackEpisode, type AttackerDossier, dossierStatusMeta, downloadCSV,
  EPISODE_STAGES, type EpisodeListResponse, type EpisodeTargetSummary, type EpisodeTimelineItem,
  episodeStatusMeta, formatDurationCompact, formatRelativeTime, riskBarHex, riskScoreColor,
  sequenceHitMeta, stageMeta,
} from '../evolution';
import { useAuth } from '../store';
import ArtifactDownloadButton from './ArtifactDownloadButton';
import RiskTag from './RiskTag';
import { ingressModeMeta, useNarrowEventList } from './eventPresentation';
import './IncidentCenter.css';

type EpisodeDetailResponse =
  | {
      episode: AttackEpisode;
      dossier?: AttackerDossier | null;
      timeline?: EpisodeTimelineItem[];
      targets?: EpisodeTargetSummary[];
    }
  | AttackEpisode;

const pageSize = 15;
const STAGE_LABELS: Record<string, { code: string; name: string; color: string; tint: string }> = {
  recon: { code: '探测扫描', name: '侦察扫描', color: '#64748b', tint: 'rgba(100, 116, 139, 0.12)' },
  probing: { code: '接口试探', name: '服务试探', color: '#2563eb', tint: 'rgba(37, 99, 235, 0.10)' },
  credential_access: { code: '口令尝试', name: '凭据尝试', color: '#d97706', tint: 'rgba(217, 119, 6, 0.11)' },
  lateral_pivot: { code: '令牌横向', name: '横向移动', color: '#ea580c', tint: 'rgba(234, 88, 12, 0.11)' },
  payload_staging: { code: '样本投递', name: '载荷投递', color: '#dc2626', tint: 'rgba(220, 38, 38, 0.11)' },
};

function stageVisual(stage?: string) {
  const key = String(stage || '').trim().toLowerCase();
  return STAGE_LABELS[key] || { code: key || '阶段未知', name: stageMeta(key).label, color: '#64748b', tint: 'rgba(100, 116, 139, 0.12)' };
}

function statusDotClass(status?: string) {
  const key = String(status || '').trim().toLowerCase();
  if (key === 'active') return 'is-active';
  if (key === 'promoted_incident') return 'is-promoted';
  return 'is-closed';
}

function riskRowClass(score?: number) {
  const n = Number(score || 0);
  if (n >= 70) return 'episode-row episode-row-high';
  if (n >= 40) return 'episode-row episode-row-medium';
  return 'episode-row episode-row-low';
}

function riskLevelClass(score?: number) {
  const n = Number(score || 0);
  if (n >= 70) return 'is-high';
  if (n >= 40) return 'is-medium';
  return 'is-low';
}

function stageStepStyle(key: string) {
  const meta = stageVisual(key);
  return { '--st-color': meta.color, '--st-tint': meta.tint } as Record<string, string>;
}

const RISK_BANDS = [
  { label: '全部风险', value: '' },
  { label: '高危 (≥70 分)', value: 'high' },
  { label: '中危 (40–69 分)', value: 'medium' },
  { label: '低危 (≤39 分)', value: 'low' },
];

const WINDOW_OPTIONS = [
  { label: '全部时间', value: '' },
  { label: '近 24 小时', value: '24h' },
  { label: '近 7 天', value: '7d' },
  { label: '近 30 天', value: '30d' },
];

function riskBandParams(band: string): { min_risk?: number; max_risk?: number } {
  if (band === 'high') return { min_risk: 70 };
  if (band === 'medium') return { min_risk: 40, max_risk: 69 };
  if (band === 'low') return { max_risk: 39 };
  return {};
}

function normalizeEpisodeDetail(data?: EpisodeDetailResponse): {
  episode?: AttackEpisode;
  dossier?: AttackerDossier | null;
  timeline: EpisodeTimelineItem[];
  targets: EpisodeTargetSummary[];
} {
  if (!data) return { timeline: [], targets: [] };
  if ('episode' in data && data.episode) {
    return {
      episode: data.episode,
      dossier: data.dossier,
      timeline: Array.isArray(data.timeline) ? data.timeline : [],
      targets: Array.isArray(data.targets) ? data.targets : [],
    };
  }
  return { episode: data as AttackEpisode, timeline: [], targets: [] };
}

function timelineTimestamp(item: EpisodeTimelineItem) {
  return item.ts || item.timestamp || item.created_at || '';
}

function timelineIsAlert(item: EpisodeTimelineItem) {
  const kind = String(item.kind || item.type || '').toLowerCase();
  return kind === 'alert' || Boolean(item.alert_id);
}

function timelineStageKey(item: EpisodeTimelineItem, fallbackStage: string) {
  if (item.stage) return item.stage.toLowerCase();
  const text = `${item.event_type || ''} ${item.title || ''} ${item.summary || ''}`.toLowerCase();
  if (/payload|upload|malware|drop|shell|exec|download|wget|curl|staging/.test(text)) return 'payload_staging';
  if (/canary|pivot|lateral|decoy|breadcrumb/.test(text)) return 'lateral_pivot';
  if (/cred|auth|login|password|ssh\.auth|ftp\.auth|smtp\.auth/.test(text)) return 'credential_access';
  if (/scan|probe|enum|banner|syn/.test(text)) return 'recon';
  if (/request|query|cmd|http|api|sql|redis|mongo|smb|rdp/.test(text)) return 'probing';
  return fallbackStage;
}

function timelineDetailText(item: EpisodeTimelineItem) {
  const raw = item.detail ?? item.payload;
  if (!raw) return '';
  if (typeof raw === 'string') return raw;
  try {
    return JSON.stringify(raw, null, 2);
  } catch {
    return String(raw);
  }
}

function episodeAIHref(ep: AttackEpisode) {
  const query = new URLSearchParams({
    tab: 'investigation',
    ip: ep.source_ip,
    episode_id: ep.id,
  });
  if (ep.dossier_id) query.set('dossier_id', ep.dossier_id);
  return `/ai?${query.toString()}`;
}

export default function AttackEpisodesTab({ serviceNames }: { serviceNames: Map<string, string> }) {
  const role = useAuth((state) => state.user?.role);
  const canOperate = role === 'admin' || role === 'operator';
  const navigate = useNavigate();
  const client = useQueryClient();
  const [params, setParams] = useSearchParams();
  const narrow = useNarrowEventList();
  const { domains, domainMap, hasMultiDomain } = useNetworkDomains();

  const stageFilter = params.get('stage') || '';
  const statusFilter = params.get('ep_status') || '';
  const actorFilter = params.get('actor_class') || '';
  const keywordFilter = params.get('q') || params.get('source_ip') || '';
  const riskBand = params.get('risk') || '';
  const windowFilter = params.get('ep_window') || '';
  const domainFilter = params.get('network_domain_id') || '';
  const page = Math.max(1, Number.parseInt(params.get('ep_page') || '1', 10) || 1);
  const detailID = params.get('episode_id') || '';

  const [draftQuery, setDraftQuery] = useState(keywordFilter);
  const [timelineStageFilter, setTimelineStageFilter] = useState('');
  const [expandedTimelineKeys, setExpandedTimelineKeys] = useState<string[]>([]);

  useEffect(() => setDraftQuery(keywordFilter), [keywordFilter]);
  useEffect(() => {
    setTimelineStageFilter('');
    setExpandedTimelineKeys([]);
  }, [detailID]);

  const updateParams = (changes: Record<string, string | undefined>) => {
    const next = new URLSearchParams(params);
    next.set('tab', 'episodes');
    for (const [k, v] of Object.entries(changes)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    setParams(next, { replace: true });
  };

  const clearFilters = () => {
    updateParams({
      stage: undefined,
      ep_status: undefined,
      actor_class: undefined,
      q: undefined,
      source_ip: undefined,
      risk: undefined,
      ep_window: undefined,
      network_domain_id: undefined,
      ep_page: undefined,
    });
  };

  const hasFilters = Boolean(stageFilter || statusFilter || actorFilter || keywordFilter || riskBand || windowFilter || domainFilter);
  const riskParams = riskBandParams(riskBand);

  // Single query returning items, total, stage_counts, stage_total, and summary (eliminating 6 redundant count requests).
  const query = useQuery<EpisodeListResponse>({
    queryKey: ['episodes', 'list', stageFilter, statusFilter, actorFilter, keywordFilter, riskBand, windowFilter, domainFilter, page],
    queryFn: ({ signal }) => api.get('/episodes', {
      params: {
        page,
        page_size: pageSize,
        stage: stageFilter || undefined,
        status: statusFilter || undefined,
        actor_class: actorFilter || undefined,
        q: keywordFilter || undefined,
        window: windowFilter || undefined,
        network_domain_id: domainFilter || undefined,
        ...riskParams,
      },
      signal,
    }),
  });

  const detailQuery = useQuery<EpisodeDetailResponse>({
    queryKey: ['episodes', 'detail', detailID],
    queryFn: ({ signal }) => api.get(`/episodes/${encodeURIComponent(detailID)}`, { signal }),
    enabled: Boolean(detailID),
    retry: false,
  });

  const promote = useMutation({
    mutationFn: (id: string) => api.post<unknown, any>(`/episodes/${encodeURIComponent(id)}/promote-incident`),
    onSuccess: (res) => {
      const incID = res?.incident?.id || res?.incident_id || res?.episode?.promoted_incident_id;
      Message.success('已转为调查工单');
      void client.invalidateQueries({ queryKey: ['episodes'] });
      void client.invalidateQueries({ queryKey: ['incidents'] });
      void client.invalidateQueries({ queryKey: ['dashboard'] });
      if (incID) {
        updateParams({ episode_id: undefined });
        navigate(`/alerts?incident=${encodeURIComponent(incID)}`);
      }
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const items = query.data?.items || [];
  const total = query.data?.total || 0;

  // Stage counts from single API response, with graceful fallback for legacy mock fixtures.
  const hasServerStageCounts = Boolean(query.data?.stage_counts);
  const allStageTotal = typeof query.data?.stage_total === 'number'
    ? query.data.stage_total
    : stageFilter === ''
      ? (query.data?.total ?? null)
      : null;

  const stageCountMap = useMemo(() => {
    const map = new Map<string, number>();
    if (!query.data?.stage_counts) return map;
    for (const st of EPISODE_STAGES) {
      const n = query.data.stage_counts[st.key];
      if (typeof n === 'number') map.set(st.key, n);
    }
    return map;
  }, [query.data?.stage_counts]);

  const maxStageCount = useMemo(() => {
    let max = 0;
    for (const val of stageCountMap.values()) {
      if (val > max) max = val;
    }
    return Math.max(1, max);
  }, [stageCountMap]);

  const stageDenom = useMemo(() => {
    if (allStageTotal != null && allStageTotal > 0) return allStageTotal;
    let sum = 0;
    for (const val of stageCountMap.values()) sum += val;
    return sum;
  }, [allStageTotal, stageCountMap]);

  const exportCurrentPage = () => {
    downloadCSV(
      ['事件 ID', '攻击源 IP', '阶段', '状态', '风险评分', '客户端类型', '网域', '目标数', '服务数', '日志数', '告警数', 'ATT&CK', '首次出现', '最近活跃'],
      items.map((row) => [
        row.id,
        row.source_ip,
        stageMeta(row.stage).label,
        episodeStatusMeta(row.status).label,
        row.risk_score,
        actorClassMeta(row.actor_class).label,
        row.network_domain_id ? domainLabel(row.network_domain_id, row.network_domain_name, domainMap) : '',
        row.distinct_targets,
        row.distinct_services,
        row.raw_event_count,
        row.alert_count,
        asStringList(row.mitre_techniques).join('|'),
        row.first_seen_at,
        row.last_seen_at,
      ]),
      `honeynet-episodes-p${page}-${Date.now()}.csv`,
    );
  };

  // 4-card KPI summary with graceful fallback when legacy fixtures omit `summary`.
  const summaryStats = useMemo(() => {
    const server = query.data?.summary;
    const isFallback = !server;
    const totalCount = typeof server?.total === 'number' ? server.total : total;
    const highRiskCount = typeof server?.high_risk === 'number'
      ? server.high_risk
      : items.filter((row) => Number(row.risk_score || 0) >= 70).length;
    const sourceCount = typeof server?.distinct_sources === 'number'
      ? server.distinct_sources
      : new Set(items.map((row) => row.source_ip).filter(Boolean)).size;
    const targetCount = typeof server?.total_targets === 'number'
      ? server.total_targets
      : items.reduce((acc, row) => acc + Math.max(0, Number(row.distinct_targets || 0)), 0);
    const activeCount = typeof server?.active_count === 'number'
      ? server.active_count
      : items.filter((row) => row.status === 'active').length;
    return { totalCount, highRiskCount, sourceCount, targetCount, activeCount, isFallback };
  }, [query.data?.summary, items, total]);

  const { episode: detailEp, dossier: detailDossier, timeline: detailTimeline, targets: detailTargets } =
    normalizeEpisodeDetail(detailQuery.data);

  const sortedTimeline = useMemo(
    () => [...detailTimeline].sort((a, b) => Date.parse(timelineTimestamp(a) || '0') - Date.parse(timelineTimestamp(b) || '0')),
    [detailTimeline],
  );

  const stageDistribution = useMemo(() => {
    const counts = new Map<string, { count: number; first: string; last: string }>();
    for (const st of EPISODE_STAGES) counts.set(st.key, { count: 0, first: '', last: '' });
    const fallbackStage = detailEp?.stage || 'recon';
    for (const item of sortedTimeline) {
      const key = timelineStageKey(item, fallbackStage);
      const entry = counts.get(key) || { count: 0, first: '', last: '' };
      const ts = timelineTimestamp(item);
      entry.count += 1;
      if (ts && (!entry.first || Date.parse(ts) < Date.parse(entry.first))) entry.first = ts;
      if (ts && (!entry.last || Date.parse(ts) > Date.parse(entry.last))) entry.last = ts;
      counts.set(key, entry);
    }
    const maxCount = Math.max(1, ...Array.from(counts.values()).map((c) => c.count));
    return EPISODE_STAGES.map((st) => {
      const info = counts.get(st.key) || { count: 0, first: '', last: '' };
      return {
        ...st,
        ...info,
        ratio: info.count > 0 ? Math.max(12, Math.round((info.count / maxCount) * 100)) : 0,
      };
    });
  }, [sortedTimeline, detailEp?.stage]);

  const filteredTimeline = useMemo(() => {
    if (!timelineStageFilter) return sortedTimeline;
    const fallbackStage = detailEp?.stage || 'recon';
    return sortedTimeline.filter((item) => timelineStageKey(item, fallbackStage) === timelineStageFilter);
  }, [sortedTimeline, timelineStageFilter, detailEp?.stage]);

  const toggleTimelineKey = (key: string) => {
    setExpandedTimelineKeys((current) => (
      current.includes(key) ? current.filter((item) => item !== key) : [...current, key]
    ));
  };

  const columns: any[] = [
    {
      title: '攻击源 / 目标',
      width: 248,
      render: (_: unknown, row: AttackEpisode) => {
        const actor = actorClassMeta(row.actor_class);
        const domain = hasMultiDomain && row.network_domain_id
          ? domainLabel(row.network_domain_id, row.network_domain_name, domainMap)
          : '';
        return (
          <div className="episode-flow-cell">
            <div className="episode-flow-route">
              <Typography.Text code copyable className="episode-ip">{row.source_ip}</Typography.Text>
              <IconArrowRight className="episode-flow-arrow" aria-hidden />
              <span className="episode-target-chip">{row.distinct_targets} 个目标</span>
            </div>
            <div className="episode-submeta">
              <span className={`episode-actor-label is-${row.actor_class || 'unknown'}`}>{actor.label}</span>
              <span aria-hidden>·</span>
              <span>{row.distinct_services} 类服务</span>
              {domain && (
                <>
                  <span aria-hidden>·</span>
                  <span className="episode-domain-text" title={domain}>{domain}</span>
                </>
              )}
            </div>
          </div>
        );
      },
    },
    {
      title: '阶段 / 风险',
      width: 205,
      render: (_: unknown, row: AttackEpisode) => {
        const st = stageMeta(row.stage);
        const vis = stageVisual(row.stage);
        const status = episodeStatusMeta(row.status);
        const score = Math.max(0, Math.min(100, Number(row.risk_score || 0)));
        const reached = st.step >= 1 && st.step <= 5 ? st.step : 0;
        return (
          <div className="episode-stage-cell">
            <div className="episode-stage-topline">
              <span className="episode-stage-badge" style={stageStepStyle(row.stage)}>
                <i className="episode-stage-dot" aria-hidden />
                {st.label}
              </span>
              <span className={`episode-status-inline ${statusDotClass(row.status)}`}>
                <i aria-hidden />
                {status.label}
              </span>
            </div>
            <div className="episode-risk-meter" aria-label={`风险评分 ${score} 分`}>
              <div className="episode-segment-track" aria-hidden>
                {EPISODE_STAGES.map((seg) => (
                  <span
                    key={seg.key}
                    className={seg.step <= reached ? 'is-lit' : ''}
                    style={seg.step <= reached ? { background: vis.color } : undefined}
                  />
                ))}
              </div>
              <span className={`episode-risk-num ${riskLevelClass(score)}`}>{score} 分</span>
            </div>
          </div>
        );
      },
    },
    {
      title: '核心特征与证据',
      render: (_: unknown, row: AttackEpisode) => {
        const ingress = Array.from(new Set(asStringList(row.ingress_modes).map((m) => ingressModeMeta(m).label)));
        const seqHits = asStringList(row.sequence_hits);
        const mitres = asStringList(row.mitre_techniques);
        const canaries = asStringList(row.canary_ids);
        const artifacts = asStringList(row.artifact_sha256s);
        return (
          <div className="episode-summary-cell">
            <div className="episode-summary-top">
              <span className="episode-metric-inline">
                <strong>{Number(row.raw_event_count || 0).toLocaleString('zh-CN')}</strong> 日志
                <span className="episode-dot-sep" aria-hidden>·</span>
                <strong>{row.alert_count}</strong> 告警
              </span>
              {canaries.length > 0 && <span className="episode-signal-chip is-canary">令牌 ×{canaries.length}</span>}
              {artifacts.length > 0 && <span className="episode-signal-chip is-artifact">样本 ×{artifacts.length}</span>}
              {seqHits.slice(0, 2).map((seq) => {
                const sm = sequenceHitMeta(seq);
                return (
                  <Tooltip key={seq} content={sm.windowLabel}>
                    <span className="episode-signal-chip is-seq">{sm.label}</span>
                  </Tooltip>
                );
              })}
              {seqHits.length > 2 && <span className="episode-signal-more">+{seqHits.length - 2}</span>}
            </div>
            {(mitres.length > 0 || ingress.length > 0) && (
              <div className="episode-summary-bottom">
                {mitres.slice(0, 3).map((t) => (
                  <button
                    key={t}
                    type="button"
                    className="episode-mitre-chip"
                    onClick={(e) => {
                      e.stopPropagation();
                      navigate(`/detection-rules?mitre=${encodeURIComponent(t)}`);
                    }}
                  >
                    {t}
                  </button>
                ))}
                {mitres.length > 3 && <span className="episode-signal-more">+{mitres.length - 3}</span>}
                {ingress.length > 0 && (
                  <span className="episode-ingress-text">
                    {mitres.length > 0 && <span className="episode-dot-sep" aria-hidden>·</span>}
                    {ingress.join(' / ')}
                  </span>
                )}
              </div>
            )}
          </div>
        );
      },
    },
    {
      title: '持续 / 活跃',
      width: 172,
      render: (_: unknown, row: AttackEpisode) => (
        <Tooltip content={`首次：${formatTime(row.first_seen_at)} · 最近：${formatTime(row.last_seen_at)}`}>
          <div className="episode-duration-cell">
            <div className="episode-duration-primary">
              <strong>{formatDurationCompact(row.first_seen_at, row.last_seen_at)}</strong>
              <span className="episode-rel-pill">{formatRelativeTime(row.last_seen_at)}</span>
            </div>
            <time className="episode-abs-time">{formatTime(row.last_seen_at)}</time>
          </div>
        </Tooltip>
      ),
    },
    {
      title: '操作',
      width: 164,
      align: 'right' as const,
      fixed: 'right',
      render: (_: unknown, row: AttackEpisode) => (
        <div className="episode-actions" onClick={(e) => e.stopPropagation()}>
          <Button size="small" type="text" className="episode-action-primary" icon={<IconEye />} onClick={() => updateParams({ episode_id: row.id })}>
            详情
          </Button>
          <Tooltip content="AI 调查">
            <Button size="small" type="text" aria-label="AI 调查" icon={<IconRobot />} onClick={() => navigate(episodeAIHref(row))} />
          </Tooltip>
          {row.promoted_incident_id ? (
            <Tooltip content="查看工单">
              <Button size="small" type="text" aria-label="查看工单" icon={<IconFolder />} onClick={() => navigate(`/alerts?incident=${encodeURIComponent(row.promoted_incident_id!)}`)} />
            </Tooltip>
          ) : canOperate ? (
            <Tooltip content="转为工单">
              <Button
                size="small"
                type="text"
                aria-label="转为工单"
                icon={<IconFolderAdd />}
                loading={promote.isPending && promote.variables === row.id}
                onClick={() => promote.mutate(row.id)}
              />
            </Tooltip>
          ) : null}
        </div>
      ),
    },
  ];

  const targetColumns: any[] = [
    {
      title: '受害目标 IP',
      dataIndex: 'dst_ip',
      render: (value: string) => value ? <Typography.Text code copyable>{value}</Typography.Text> : '—',
    },
    {
      title: '观测节点',
      dataIndex: 'node_name',
      render: (value: string, row: EpisodeTargetSummary) => value || row.node_id || '—',
    },
    {
      title: '涉及服务',
      dataIndex: 'services',
      render: (services?: string[]) => (
        <Space size={4} wrap>
          {(services || []).length > 0
            ? services!.map((svc) => <Tag key={svc} size="small" color="arcoblue">{serviceNames.get(svc) || svc}</Tag>)
            : <Typography.Text type="secondary">—</Typography.Text>}
        </Space>
      ),
    },
    {
      title: '事件数',
      dataIndex: 'event_count',
      width: 90,
      render: (value: number) => <strong>{Number(value || 0).toLocaleString('zh-CN')}</strong>,
    },
    {
      title: '时间窗',
      render: (_: unknown, row: EpisodeTargetSummary) => (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {formatDurationCompact(row.first_seen_at, row.last_seen_at)}
        </Typography.Text>
      ),
    },
  ];

  const emptyElement = (
    <Empty
      description={
        <Space direction="vertical" size={8} align="center">
          <span>暂无符合条件的攻击事件</span>
          {hasFilters && (
            <Button size="small" onClick={clearFilters}>
              清除筛选
            </Button>
          )}
        </Space>
      }
    />
  );

  return (
    <div className="episodes-panel">
      <div className="episode-kpi-strip" aria-label="攻击事件关键指标">
        <div className="episode-kpi-card is-accent">
          <div className="episode-kpi-head">
            <div className="episode-kpi-copy">
              <div className="episode-kpi-label">事件总数</div>
              <div className="episode-kpi-value">{summaryStats.totalCount.toLocaleString('zh-CN')}</div>
            </div>
            <span className="episode-kpi-icon is-accent" aria-hidden><IconThunderbolt /></span>
          </div>
          <div className="episode-kpi-meta">
            <span className={`episode-live-dot${summaryStats.activeCount > 0 ? ' is-live' : ''}`} aria-hidden />
            进行中 {summaryStats.activeCount.toLocaleString('zh-CN')} 起
          </div>
        </div>
        <div className="episode-kpi-card is-danger">
          <div className="episode-kpi-head">
            <div className="episode-kpi-copy">
              <div className="episode-kpi-label">高危事件</div>
              <div className="episode-kpi-value">{summaryStats.highRiskCount.toLocaleString('zh-CN')}</div>
            </div>
            <span className="episode-kpi-icon is-danger" aria-hidden><IconFire /></span>
          </div>
          <div className="episode-kpi-meta">{summaryStats.isFallback ? '当前页 ≥70 分' : '风险评分 ≥70 分'}</div>
        </div>
        <div className="episode-kpi-card is-neutral">
          <div className="episode-kpi-head">
            <div className="episode-kpi-copy">
              <div className="episode-kpi-label">攻击源 IP</div>
              <div className="episode-kpi-value">{summaryStats.sourceCount.toLocaleString('zh-CN')}</div>
            </div>
            <span className="episode-kpi-icon" aria-hidden><IconUserGroup /></span>
          </div>
          <div className="episode-kpi-meta">{summaryStats.isFallback ? '当前页去重来源' : '去重攻击来源'}</div>
        </div>
        <div className="episode-kpi-card is-neutral">
          <div className="episode-kpi-head">
            <div className="episode-kpi-copy">
              <div className="episode-kpi-label">涉及目标</div>
              <div className="episode-kpi-value">{summaryStats.targetCount.toLocaleString('zh-CN')}</div>
            </div>
            <span className="episode-kpi-icon" aria-hidden><IconSafe /></span>
          </div>
          <div className="episode-kpi-meta">{summaryStats.isFallback ? '当前页受影响目标累计' : '受影响蜜罐目标累计'}</div>
        </div>
      </div>

      <div className="episode-killchain-strip" role="group" aria-label="攻击阶段筛选">
        <button
          type="button"
          className={`episode-stage-node is-all${stageFilter === '' ? ' is-active' : ''}`}
          style={{ '--st-color': '#2563eb', '--st-tint': 'rgba(37, 99, 235, 0.09)' } as Record<string, string>}
          aria-pressed={stageFilter === ''}
          onClick={() => updateParams({ stage: undefined, ep_page: undefined })}
        >
          <div className="episode-stage-top">
            <span className="episode-stage-name"><i className="episode-stage-dot" aria-hidden />全部事件</span>
            <span className="episode-stage-total">{allStageTotal != null ? allStageTotal.toLocaleString('zh-CN') : total.toLocaleString('zh-CN')}</span>
          </div>
          <div className="episode-stage-bottom">
            <small>完整攻击链</small>
            <small>{stageDenom > 0 ? '100%' : '—'}</small>
          </div>
          <div className="episode-stage-meter" aria-hidden><i style={{ width: stageDenom > 0 ? '100%' : '0%' }} /></div>
        </button>
        {EPISODE_STAGES.map((st, idx) => {
          const meta = STAGE_LABELS[st.key] || { code: st.key, name: st.label, color: '#64748b', tint: 'rgba(100,116,139,0.12)' };
          const stageTotal = stageCountMap.get(st.key);
          const countKnown = hasServerStageCounts || stageTotal != null;
          const numericCount = stageTotal ?? 0;
          const pct = countKnown && stageDenom > 0 ? Math.round((numericCount / stageDenom) * 100) : null;
          const barWidth = countKnown && numericCount > 0 ? Math.max(8, Math.round((numericCount / maxStageCount) * 100)) : 0;
          return (
            <button
              key={st.key}
              type="button"
              className={`episode-stage-node${stageFilter === st.key ? ' is-active' : ''}${idx > 0 ? ' has-divider' : ''}`}
              style={{ '--st-color': meta.color, '--st-tint': meta.tint } as Record<string, string>}
              aria-pressed={stageFilter === st.key}
              onClick={() => updateParams({ stage: stageFilter === st.key ? undefined : st.key, ep_page: undefined })}
            >
              <div className="episode-stage-top">
                <span className="episode-stage-name"><i className="episode-stage-dot" aria-hidden />{meta.name}</span>
                <span className="episode-stage-count">{hasServerStageCounts ? numericCount : (stageTotal != null ? stageTotal : '—')}</span>
              </div>
              <div className="episode-stage-bottom">
                <small>{meta.code}</small>
                <small>{pct != null ? `${pct}%` : '—'}</small>
              </div>
              <div className="episode-stage-meter" aria-hidden><i style={{ width: `${barWidth}%` }} /></div>
            </button>
          );
        })}
      </div>

      <div className="filter-bar episode-filter-bar">
        <div className="episode-filter-group">
          <Input
            allowClear
            prefix={<IconSearch />}
            placeholder="搜索 IP / 网域 / ATT&CK"
            className="episode-search-input"
            value={draftQuery}
            onChange={(val) => {
              setDraftQuery(val);
              if (!val && keywordFilter) updateParams({ q: undefined, source_ip: undefined, ep_page: undefined });
            }}
            onPressEnter={() => updateParams({ q: draftQuery.trim() || undefined, source_ip: undefined, ep_page: undefined })}
          />
          <Button type="primary" onClick={() => updateParams({ q: draftQuery.trim() || undefined, source_ip: undefined, ep_page: undefined })}>
            查询
          </Button>
          <Select
            aria-label="风险等级"
            style={{ width: 132 }}
            value={riskBand}
            onChange={(val) => updateParams({ risk: val || undefined, ep_page: undefined })}
            options={RISK_BANDS}
          />
          <Select
            aria-label="时间窗"
            style={{ width: 108 }}
            value={windowFilter}
            onChange={(val) => updateParams({ ep_window: val || undefined, ep_page: undefined })}
            options={WINDOW_OPTIONS}
          />
          <Select
            aria-label="事件状态"
            style={{ width: 102 }}
            value={statusFilter}
            onChange={(val) => updateParams({ ep_status: val || undefined, ep_page: undefined })}
            options={[
              { label: '全部状态', value: '' },
              { label: '进行中', value: 'active' },
              { label: '已转工单', value: 'promoted_incident' },
              { label: '已结束', value: 'closed' },
            ]}
          />
          <Select
            aria-label="客户端归类"
            style={{ width: 126 }}
            value={actorFilter}
            onChange={(val) => updateParams({ actor_class: val || undefined, ep_page: undefined })}
            options={[
              { label: '全部客户端', value: '' },
              { label: '真人交互', value: 'interactive_human' },
              { label: '无头浏览器', value: 'headless_browser' },
              { label: '自动化爬虫 / AI', value: 'autonomous_crawler' },
              { label: '伪造 UA 工具', value: 'spoofed_tool' },
              { label: '批量扫描器', value: 'mass_scanner' },
              { label: '未判定', value: 'unknown' },
            ]}
          />
          {hasMultiDomain && (
            <Select
              aria-label="适用网域"
              style={{ width: 126 }}
              value={domainFilter}
              onChange={(val) => updateParams({ network_domain_id: val || undefined, ep_page: undefined })}
              options={[{ label: '全部网域', value: '' }, ...domains.map((d) => ({ label: d.name, value: d.id }))]}
            />
          )}
          {hasFilters && <Button type="text" onClick={clearFilters}>重置</Button>}
        </div>
        <div className="episode-filter-meta">
          <span className="episode-total-count">共 <strong>{total.toLocaleString('zh-CN')}</strong> 起</span>
          <Button className="episode-export-btn" icon={<IconDownload />} disabled={!items.length} title={total > items.length ? '导出当前页 CSV' : '导出 CSV'} onClick={exportCurrentPage}>
            导出 CSV
          </Button>
          <Tooltip content="刷新">
            <Button aria-label="刷新" icon={<IconRefresh />} loading={query.isFetching} onClick={() => void query.refetch()} />
          </Tooltip>
        </div>
      </div>

      {query.isError && <Alert type="warning" content="攻击事件暂不可用，请稍后刷新。" style={{ marginBottom: 14 }} />}

      <div className="table-panel">
        {narrow ? (
          <Spin block loading={query.isLoading}>
            {items.map((row) => {
              const st = stageMeta(row.stage);
              const actor = actorClassMeta(row.actor_class);
              const seqHits = asStringList(row.sequence_hits);
              const mitres = asStringList(row.mitre_techniques);
              return (
                <article key={row.id} className="evidence-list-row">
                  <div className="evidence-row-head">
                    <Tag size="small" color={st.color}>{st.label}</Tag>
                    <Tag size="small" color={riskScoreColor(row.risk_score)}>{row.risk_score} 分</Tag>
                    <Tag size="small" color={actor.color}>{actor.label}</Tag>
                    <time>{formatRelativeTime(row.last_seen_at)}</time>
                  </div>
                  <div className="episode-flow-route">
                    <Typography.Text code copyable style={{ whiteSpace: 'nowrap' }}>{row.source_ip}</Typography.Text>
                    <IconArrowRight className="episode-flow-arrow" aria-hidden />
                    <Tag size="small" color="arcoblue">{row.distinct_targets} 个目标</Tag>
                  </div>
                  <Typography.Text type="secondary">
                    {Number(row.distinct_services || 0).toLocaleString('zh-CN')} 类服务 · {Number(row.raw_event_count || 0).toLocaleString('zh-CN')} 条日志 · {Number(row.alert_count || 0).toLocaleString('zh-CN')} 次告警 · 持续 {formatDurationCompact(row.first_seen_at, row.last_seen_at)}
                  </Typography.Text>
                  {(seqHits.length > 0 || mitres.length > 0) && (
                    <Space size={4} wrap>
                      {seqHits.map((seq) => {
                        const sm = sequenceHitMeta(seq);
                        return <Tag key={seq} size="small" color={sm.color}>{sm.label}</Tag>;
                      })}
                      {mitres.slice(0, 3).map((t) => <Tag key={t} size="small" color="arcoblue">ATT&amp;CK {t}</Tag>)}
                    </Space>
                  )}
                  <Space size={8} wrap>
                    <Button size="small" type="text" icon={<IconEye />} onClick={() => updateParams({ episode_id: row.id })}>
                      详情
                    </Button>
                    <Button size="small" type="text" icon={<IconRobot />} onClick={() => navigate(episodeAIHref(row))}>
                      AI 调查
                    </Button>
                    {row.promoted_incident_id ? (
                      <Button size="small" type="text" onClick={() => navigate(`/alerts?incident=${encodeURIComponent(row.promoted_incident_id!)}`)}>
                        查看工单
                      </Button>
                    ) : canOperate ? (
                      <Button size="small" type="text" icon={<IconFolderAdd />} loading={promote.isPending && promote.variables === row.id} onClick={() => promote.mutate(row.id)}>
                        转为工单
                      </Button>
                    ) : null}
                  </Space>
                </article>
              );
            })}
            {!query.isLoading && !items.length && emptyElement}
            {total > pageSize && (
              <div className="table-pagination">
                <Pagination simple current={page} pageSize={pageSize} total={total} onChange={(next) => updateParams({ ep_page: next > 1 ? String(next) : undefined })} />
              </div>
            )}
          </Spin>
        ) : (
          <Table
            className="episode-table"
            rowKey="id"
            rowClassName={(row: AttackEpisode) => riskRowClass(row.risk_score)}
            onRow={(row: AttackEpisode) => ({
              onClick: (e) => {
                const el = e.target as HTMLElement | null;
                if (el?.closest('button, a, .arco-typography-operation-copy, .episode-actions')) return;
                updateParams({ episode_id: row.id });
              },
            })}
            loading={query.isLoading}
            data={items}
            columns={columns}
            noDataElement={emptyElement}
            scroll={{ x: 1080 }}
            pagination={total > pageSize ? {
              current: page,
              pageSize,
              total,
              onChange: (next) => updateParams({ ep_page: next > 1 ? String(next) : undefined }),
            } : false}
          />
        )}
      </div>

      <Drawer
        width={760}
        title="攻击事件详情"
        visible={Boolean(detailID)}
        footer={
          detailEp ? (
            <Space style={{ width: '100%', justifyContent: 'space-between', flexWrap: 'wrap' }}>
              <Space wrap>
                <Link to={`/events?${new URLSearchParams({ src_ip: detailEp.source_ip, src_ip_match: 'exact', view: 'raw' })}`}>
                  <Button>查看原始日志</Button>
                </Link>
                {detailEp.dossier_id && (
                  <Link to={`/intel?tab=dossiers&dossier_id=${encodeURIComponent(detailEp.dossier_id)}`}>
                    <Button>查看攻击者画像</Button>
                  </Link>
                )}
              </Space>
              <Space>
                <Button icon={<IconRobot />} onClick={() => navigate(episodeAIHref(detailEp))}>
                  AI 调查
                </Button>
                {detailEp.promoted_incident_id ? (
                  <Button type="primary" onClick={() => navigate(`/alerts?incident=${encodeURIComponent(detailEp.promoted_incident_id!)}`)}>
                    查看工单
                  </Button>
                ) : canOperate ? (
                  <Button type="primary" icon={<IconFolderAdd />} loading={promote.isPending} onClick={() => promote.mutate(detailEp.id)}>
                    转为工单
                  </Button>
                ) : null}
              </Space>
            </Space>
          ) : null
        }
        onCancel={() => updateParams({ episode_id: undefined })}
        unmountOnExit
      >
        {detailQuery.isPending ? (
          <div className="evidence-loading"><Spin tip="正在读取事件详情…" /></div>
        ) : detailQuery.isError || !detailEp ? (
          <Alert
            type="warning"
            content="无法读取攻击事件详情，请稍后重试。"
            action={<Button size="small" onClick={() => void detailQuery.refetch()}>重试</Button>}
          />
        ) : (
          <div className="episode-detail-body">
            <div className="episode-flow-banner" aria-label="攻击源至受害目标流向">
              <div className="episode-flow-score" style={{ '--score-color': riskBarHex(detailEp.risk_score) } as Record<string, string>}>
                <strong>{detailEp.risk_score}</strong>
                <span>风险分</span>
              </div>
              <div className="episode-flow-endpoint">
                <small>攻击源</small>
                <Typography.Text code copyable style={{ fontSize: 14 }}>{detailEp.source_ip}</Typography.Text>
                <Space size={4} wrap>
                  <Tag size="small" color={actorClassMeta(detailEp.actor_class).color}>{actorClassMeta(detailEp.actor_class).label}</Tag>
                  <Tag size="small" color={episodeStatusMeta(detailEp.status).color}>{episodeStatusMeta(detailEp.status).label}</Tag>
                </Space>
              </div>
              <div className="episode-flow-bridge">
                <span>{detailEp.distinct_services} 类服务 · {formatDurationCompact(detailEp.first_seen_at, detailEp.last_seen_at)}</span>
                <div className="episode-flow-line" />
                <span className="episode-stage-badge" style={stageStepStyle(detailEp.stage)}>
                  <i className="episode-stage-dot" aria-hidden />
                  {stageMeta(detailEp.stage).label}
                </span>
              </div>
              <div className="episode-flow-endpoint is-target">
                <small>受害目标</small>
                <strong>{detailEp.distinct_targets} 个目标</strong>
                <Space size={4} wrap style={{ justifyContent: 'flex-end' }}>
                  {detailTargets.slice(0, 2).map((tgt) => (
                    <Typography.Text key={`${tgt.dst_ip}-${tgt.node_id || ''}`} code style={{ fontSize: 12 }}>
                      {tgt.dst_ip}
                    </Typography.Text>
                  ))}
                  {detailTargets.length > 2 && <Tag size="small">+{detailTargets.length - 2}</Tag>}
                </Space>
              </div>
            </div>

            <div className="episode-detail-section">
              <div className="episode-section-head">
                <Typography.Title heading={6}>阶段分布</Typography.Title>
                {timelineStageFilter && (
                  <Button size="mini" type="text" onClick={() => setTimelineStageFilter('')}>
                    显示全部阶段
                  </Button>
                )}
              </div>
              <div className="episode-stage-bar" role="group" aria-label="按攻击阶段筛选时间线">
                {stageDistribution.map((st) => {
                  const selected = timelineStageFilter === st.key;
                  const isCurrent = detailEp.stage === st.key;
                  return (
                    <button
                      key={st.key}
                      type="button"
                      className={`episode-stage-pill${isCurrent ? ' is-current' : ''}${selected ? ' is-selected' : ''}`}
                      style={stageStepStyle(st.key)}
                      aria-pressed={selected}
                      onClick={() => setTimelineStageFilter(selected ? '' : st.key)}
                    >
                      <div className="episode-stage-pill-head">
                        <span>{st.label}</span>
                        <span>{st.count}</span>
                      </div>
                      <div className="episode-stage-pill-bar">
                        <i style={{ width: `${st.ratio}%`, background: stageVisual(st.key).color }} />
                      </div>
                      <small>{st.count > 0 ? formatDurationCompact(st.first, st.last) : isCurrent ? '当前阶段' : '无记录'}</small>
                    </button>
                  );
                })}
              </div>
            </div>

            <Descriptions
              className="episode-detail-desc"
              border
              column={2}
              data={[
                { label: '日志 / 告警', value: `${Number(detailEp.raw_event_count || 0).toLocaleString('zh-CN')} 条日志 · ${detailEp.alert_count} 次告警` },
                { label: '当前状态', value: <span className={`episode-status-inline ${statusDotClass(detailEp.status)}`}><i aria-hidden />{episodeStatusMeta(detailEp.status).label}</span> },
                { label: '首次出现', value: formatTime(detailEp.first_seen_at) },
                { label: '最近活跃', value: `${formatTime(detailEp.last_seen_at)}（${formatRelativeTime(detailEp.last_seen_at)}）` },
              ]}
            />

            {detailDossier && (
              <div className="episode-detail-box">
                <Space style={{ justifyContent: 'space-between', width: '100%' }}>
                  <Typography.Text bold>归属攻击者画像</Typography.Text>
                  <Tag color={dossierStatusMeta(detailDossier.status).color}>{dossierStatusMeta(detailDossier.status).label}</Tag>
                </Space>
                <Typography.Text type="secondary">
                  累计 {detailDossier.episode_count} 起攻击事件 · {Number(detailDossier.total_events || 0).toLocaleString('zh-CN')} 条日志 · 覆盖 {asStringList(detailDossier.observed_ips).length} 个 IP
                </Typography.Text>
              </div>
            )}

            <div className="episode-detail-section">
              <div className="episode-section-head">
                <Typography.Title heading={6}>
                  攻击时间线（{filteredTimeline.length}{timelineStageFilter ? ` / ${sortedTimeline.length}` : ''}）
                </Typography.Title>
                {detailTimeline.length > 0 && (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    点击条目可展开详情，或直达原始日志 / 告警
                  </Typography.Text>
                )}
              </div>
              {filteredTimeline.length === 0 ? (
                <div className="episode-detail-box">
                  <Typography.Text type="secondary">
                    {timelineStageFilter
                      ? '该攻击阶段暂无时间线明细，请切换回全部阶段查看。'
                      : '当前事件暂无可展示的时间线明细，可点击左下角「查看原始日志」核对全部记录。'}
                  </Typography.Text>
                </div>
              ) : (
                <div className="episode-timeline">
                  {filteredTimeline.map((item, idx) => {
                    const isAlert = timelineIsAlert(item);
                    const ts = timelineTimestamp(item);
                    const itemKey = item.id || item.event_id || item.alert_id || `${idx}-${ts}`;
                    const expanded = expandedTimelineKeys.includes(itemKey);
                    const stage = stageMeta(timelineStageKey(item, detailEp.stage));
                    const title = item.title || item.summary || item.event_type || (isAlert ? '安全告警' : '协议交互事件');
                    const detailText = timelineDetailText(item);
                    const svcLabel = item.service ? (serviceNames.get(item.service) || item.service) : '';
                    const resolvedEventID = item.event_id || (!isAlert ? item.id : '');
                    const eventHref = resolvedEventID
                      ? `/events?event_id=${encodeURIComponent(resolvedEventID)}&view=raw`
                      : '';
                    const alertHref = resolvedEventID
                      ? `/alerts?related_event=${encodeURIComponent(resolvedEventID)}`
                      : '/alerts';
                    const nodeLabel = item.node_name || item.node_id || '';
                    return (
                      <div key={itemKey} className="episode-timeline-item">
                        <span className={`episode-timeline-dot${isAlert ? ' is-alert' : ''}`} aria-hidden />
                        <div className="episode-timeline-head">
                          <Space size={6} wrap>
                            <Tag size="small" color={isAlert ? 'red' : 'arcoblue'}>
                              {isAlert ? '告警' : '事件'}
                            </Tag>
                            <Tag size="small" color={stage.color}>{stage.label}</Tag>
                            {item.level && isAlert && <RiskTag value={item.level} />}
                            <span className="episode-timeline-title">{title}</span>
                          </Space>
                          <span className="episode-timeline-time">{formatTime(ts)}</span>
                        </div>
                        <div className="episode-timeline-meta">
                          <Space size={6} wrap>
                            {svcLabel && <Tag size="small" color="gray">{svcLabel}</Tag>}
                            {nodeLabel && <Tag size="small" color="gray">{nodeLabel}</Tag>}
                            {item.dst_ip && (
                              <Typography.Text code style={{ fontSize: 11.5 }}>
                                {item.dst_ip}{item.dst_port ? `:${item.dst_port}` : ''}
                              </Typography.Text>
                            )}
                            {item.username && <Tag size="small" color="orange">用户 {item.username}</Tag>}
                          </Space>
                          <Space size={4} wrap>
                            {eventHref && (
                              <Link to={eventHref}>
                                <Button size="mini" type="text">查看日志</Button>
                              </Link>
                            )}
                            {isAlert && (
                              <Link to={alertHref}>
                                <Button size="mini" type="text">查看告警</Button>
                              </Link>
                            )}
                            {(detailText || item.command || item.summary) && (
                              <Button
                                size="mini"
                                type="text"
                                icon={expanded ? <IconDown /> : <IconRight />}
                                onClick={() => toggleTimelineKey(itemKey)}
                              >
                                {expanded ? '收起' : '详情'}
                              </Button>
                            )}
                          </Space>
                        </div>
                        {expanded && (
                          <div className="episode-timeline-expand">
                            {item.command ? `命令：${item.command}\n` : ''}
                            {detailText || item.summary || '暂无附加字段'}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {detailTargets.length > 0 && (
              <div className="episode-detail-section">
                <Typography.Title heading={6}>受影响目标分解 ({detailTargets.length})</Typography.Title>
                <Table
                  size="small"
                  rowKey={(row: EpisodeTargetSummary) => `${row.dst_ip}-${row.node_id || ''}`}
                  data={detailTargets}
                  columns={targetColumns}
                  pagination={false}
                  scroll={{ x: 560 }}
                />
              </div>
            )}

            {asStringList(detailEp.sequence_hits).length > 0 && (
              <div className="episode-detail-section">
                <Typography.Title heading={6}>多步攻击链命中</Typography.Title>
                <Space wrap>
                  {asStringList(detailEp.sequence_hits).map((seq) => {
                    const sm = sequenceHitMeta(seq);
                    return (
                      <Tooltip key={seq} content={sm.windowLabel}>
                        <Tag color={sm.color}>{sm.label}</Tag>
                      </Tooltip>
                    );
                  })}
                </Space>
              </div>
            )}

            {asStringList(detailEp.mitre_techniques).length > 0 && (
              <div className="episode-detail-section">
                <Typography.Title heading={6}>MITRE ATT&amp;CK 技术映射</Typography.Title>
                <Space wrap>
                  {asStringList(detailEp.mitre_techniques).map((t) => (
                    <Tag
                      key={t}
                      color="arcoblue"
                      style={{ cursor: 'pointer' }}
                      onClick={() => navigate(`/detection-rules?mitre=${encodeURIComponent(t)}`)}
                    >
                      ATT&amp;CK {t}
                    </Tag>
                  ))}
                </Space>
              </div>
            )}

            {asStringList(detailEp.client_fps).length > 0 && (
              <div className="episode-detail-section">
                <Typography.Title heading={6}>客户端指纹</Typography.Title>
                <Space wrap>
                  {asStringList(detailEp.client_fps).map((fp) => (
                    <Typography.Text key={fp} code copyable>{fp}</Typography.Text>
                  ))}
                </Space>
              </div>
            )}

            {asStringList(detailEp.canary_ids).length > 0 && (
              <div className="episode-detail-section">
                <Typography.Title heading={6}>命中追踪令牌</Typography.Title>
                <Space wrap>
                  {asStringList(detailEp.canary_ids).map((cid) => (
                    <Tag key={cid} color="red">{cid}</Tag>
                  ))}
                </Space>
              </div>
            )}

            {asStringList(detailEp.artifact_sha256s).length > 0 && (
              <div className="episode-detail-section">
                <Typography.Title heading={6}>捕获样本 ({asStringList(detailEp.artifact_sha256s).length})</Typography.Title>
                <div className="episode-artifact-list">
                  {asStringList(detailEp.artifact_sha256s).map((sha) => (
                    <div key={sha} className="episode-artifact-item">
                      <Typography.Text code copyable>{sha}</Typography.Text>
                      <ArtifactDownloadButton sha256={sha} label="下载加密隔离包" />
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
