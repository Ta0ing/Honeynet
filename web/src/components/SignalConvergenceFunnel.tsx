import { Alert, Button, Card, Grid, Space, Tag, Tooltip, Typography } from '@arco-design/web-react';
import { IconArrowRight, IconRobot } from '@arco-design/web-react/icon';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { api, formatTime } from '../api';
import { confirmedDossiersQuery, newAlertsQuery, recentEpisodesQuery, type PendingAlert, type QueryPage } from '../queries';
import {
  actorClassMeta, asStringList, dossierStatusMeta, parseHardAnchors, riskScoreColor, stageMeta,
} from '../evolution';
import ActionEmpty from './ActionEmpty';
import RiskTag from './RiskTag';

type Page<T> = QueryPage<T>;

const number = new Intl.NumberFormat('zh-CN');

function compactTime(value?: string) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return formatTime(value);
  return d.toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
}

function conversionRate(nextCount: number | null, prevCount: number | null) {
  if (nextCount == null || prevCount == null || prevCount <= 0) return '—';
  const pct = (nextCount / prevCount) * 100;
  if (pct > 0 && pct < 0.1) return '<0.1%';
  return `${Math.min(100, Number(pct.toFixed(1)))}%`;
}

function logRatio(value: number | null, maxValue: number) {
  if (value == null || value <= 0 || maxValue <= 0) return 0;
  return Math.max(0.06, Math.min(1, Math.log10(value + 1) / Math.log10(maxValue + 1)));
}

export function SignalConvergenceFunnel({
  events24h,
  eventWindowFrom,
  eventWindowTo,
}: {
  events24h: number | null;
  eventWindowFrom: string;
  eventWindowTo: string;
}) {
  const alertsTotalQuery = useQuery<Page<PendingAlert>>({
    queryKey: ['alerts', 'funnel-total'],
    queryFn: ({ signal }) => api.get('/alerts', { params: { page: 1, page_size: 1 }, signal }),
    refetchInterval: 30_000,
    retry: false,
  });
  const episodesQuery = useQuery(recentEpisodesQuery);
  const confirmedDossiersQueryResult = useQuery(confirmedDossiersQuery);

  const rawCount = events24h;
  const alertCount = alertsTotalQuery.isError ? null : (alertsTotalQuery.data?.total ?? null);
  const episodeCount = episodesQuery.isError ? null : (episodesQuery.data?.total ?? (episodesQuery.data?.items?.length ?? null));
  const dossierCount = confirmedDossiersQueryResult.isError ? null : (confirmedDossiersQueryResult.data?.total ?? (confirmedDossiersQueryResult.data?.items?.length ?? null));

  const maxCount = Math.max(rawCount ?? 0, alertCount ?? 0, episodeCount ?? 0, dossierCount ?? 0, 1);
  const eventsRoute = `/events?${new URLSearchParams({ from: eventWindowFrom, to: eventWindowTo, view: 'raw' })}`;
  const compressionTarget = episodeCount && episodeCount > 0 ? episodeCount : dossierCount && dossierCount > 0 ? dossierCount : null;
  const compressionRatio = rawCount != null && rawCount > 0 && compressionTarget
    ? `${Math.max(1, Math.round((rawCount / compressionTarget) * 10) / 10)}:1`
    : null;

  const stages = [
    { key: 'raw', title: '原始日志', sub: '近 24 小时已采集', count: rawCount, to: eventsRoute, color: '#165dff', radius: 88 },
    { key: 'alerts', title: '安全告警', sub: '命中检测规则', count: alertCount, to: '/alerts', color: '#ff7d00', radius: 74 },
    { key: 'episodes', title: '攻击事件', sub: '按攻击阶段自动归并', count: episodeCount, to: '/alerts?tab=episodes', color: '#722ed1', radius: 60 },
    { key: 'dossiers', title: '攻击者画像', sub: '跨 IP 确认同一攻击者', count: dossierCount, to: '/intel?tab=dossiers', color: '#f53f3f', radius: 46 },
  ];

  const hasAnyError = alertsTotalQuery.isError && episodesQuery.isError && confirmedDossiersQueryResult.isError;
  const emptyAll = rawCount === 0 && (alertCount ?? 0) === 0 && (episodeCount ?? 0) === 0 && (dossierCount ?? 0) === 0;
  const summaryCaption = rawCount != null && episodeCount != null
    ? `${number.format(rawCount)} 条原始日志 → ${number.format(episodeCount)} 起攻击事件`
    : '逐层过滤扫描噪音，聚焦真实攻击';

  return (
    <Card
      className="panel-card convergence-funnel-card"
      data-tour="dashboard-funnel"
      title="日志降噪与关联概览"
      extra={<Typography.Text type="secondary">{summaryCaption}</Typography.Text>}
    >
      {hasAnyError ? (
        <Alert type="warning" content="降噪与关联统计暂不可用，请稍后刷新。" />
      ) : (
        <>
          <div className="convergence-hero-layout">
            <div className="convergence-ring-wrap" aria-label="日志降噪比例环">
              <svg viewBox="0 0 192 192" className="convergence-ring-svg">
                {stages.map((stage) => {
                  const circ = 2 * Math.PI * stage.radius;
                  const ratio = logRatio(stage.count, maxCount);
                  const dash = ratio * circ;
                  return (
                    <g key={stage.key}>
                      <circle
                        cx="96"
                        cy="96"
                        r={stage.radius}
                        fill="none"
                        stroke="var(--border-soft)"
                        strokeWidth="7"
                      />
                      {ratio > 0 && (
                        <circle
                          cx="96"
                          cy="96"
                          r={stage.radius}
                          fill="none"
                          stroke={stage.color}
                          strokeWidth="7"
                          strokeLinecap="round"
                          strokeDasharray={`${dash} ${circ - dash}`}
                          transform="rotate(-90 96 96)"
                        >
                          <title>{`${stage.title}: ${stage.count != null ? number.format(stage.count) : '—'}`}</title>
                        </circle>
                      )}
                    </g>
                  );
                })}
              </svg>
              <div className="convergence-ring-center">
                <strong>{compressionRatio || '—'}</strong>
                <span>日志降噪比</span>
              </div>
            </div>

            <div className="convergence-stage-stack" role="list" aria-label="日志降噪与关联详情">
              {stages.map((stage, idx) => {
                const prev = idx > 0 ? stages[idx - 1].count : null;
                const rate = idx > 0 ? conversionRate(stage.count, prev) : '基线 100%';
                const pct = Math.round(logRatio(stage.count, maxCount) * 100);
                return (
                  <Link to={stage.to} className="convergence-stage-row" key={stage.key} role="listitem">
                    <span className="convergence-stage-dot" style={{ background: stage.color }} />
                    <div className="convergence-stage-meta">
                      <div className="convergence-stage-title">
                        <strong>{stage.title}</strong>
                        <small>{stage.sub}</small>
                      </div>
                      <div className="convergence-funnel-bar" aria-hidden="true">
                        <i style={{ width: `${pct}%`, background: stage.color }} />
                      </div>
                    </div>
                    <div className="convergence-stage-numbers">
                      <strong>{stage.count != null ? number.format(stage.count) : '—'}</strong>
                      <span>{idx > 0 ? `转化 ${rate}` : rate}</span>
                    </div>
                    <IconArrowRight className="convergence-stage-arrow" />
                  </Link>
                );
              })}
            </div>
          </div>
          <div className="convergence-funnel-foot">
            <span>
              {emptyAll
                ? '当前暂无关联事件，产生真实流量后将自动计算各层转化率。'
                : '按数量级比例展示日志逐层降噪效果，数值与转化率均源自服务端实时统计。'}
            </span>
          </div>
        </>
      )}
    </Card>
  );
}

type TriageItem = {
  key: string;
  sourceIP: string;
  stageLabel: string;
  stageColor: string;
  score: number | null;
  scoreColor?: string;
  riskLevel?: string;
  actorClass?: string;
  pivotLabel?: string;
  pivotColor?: string;
  detail: string;
  lastSeen: string;
  triageTo: string;
  aiTo: string;
};

function firstHardPivot(identityAnchors?: unknown, patientZeroNodes?: unknown, ingressModes?: unknown): { label: string; color: string } | undefined {
  const anchors = parseHardAnchors(identityAnchors, patientZeroNodes);
  if (anchors.length > 0) {
    const first = anchors[0];
    const shortMap: Record<string, string> = {
      canary_breadcrumb: '追踪令牌',
      tract_sid: 'WAF会话',
      ssh_key_fp: 'SSH公钥',
      rare_artifact: '独有样本',
      patient_zero: '泄露源',
    };
    return { label: shortMap[first.kind] || '关联依据', color: first.color };
  }
  const modes = asStringList(ingressModes);
  if (modes.includes('waf_traction')) return { label: 'WAF牵引', color: 'arcoblue' };
  if (modes.includes('darkip_migration')) return { label: '空闲IP', color: 'purple' };
  return undefined;
}

export function PriorityTriageCard() {
  const navigate = useNavigate();
  const confirmedDossiers = useQuery({
    ...confirmedDossiersQuery,
    select: (res) => ({ ...res, items: (res.items || []).slice(0, 20) }),
  });
  const activeEpisodes = useQuery({
    ...recentEpisodesQuery,
    select: (res) => ({ ...res, items: (res.items || []).slice(0, 30) }),
  });
  const pendingAlerts = useQuery(newAlertsQuery);

  const items: TriageItem[] = [];
  const seenIPs = new Set<string>();
  const pushDedup = (ip: string, entry: Omit<TriageItem, 'sourceIP'>) => {
    const cleanIP = ip.trim();
    const dedupKey = cleanIP || entry.key;
    if (seenIPs.has(dedupKey) || items.length >= 5) return;
    seenIPs.add(dedupKey);
    items.push({ ...entry, sourceIP: cleanIP || '来源未知' });
  };

  const dossiers = [...(confirmedDossiers.data?.items || [])].sort((a, b) => {
    const scoreDiff = Number(b.max_risk_score || 0) - Number(a.max_risk_score || 0);
    if (scoreDiff !== 0) return scoreDiff;
    return Date.parse(b.last_seen_at || '') - Date.parse(a.last_seen_at || '');
  });
  for (const d of dossiers) {
    const ips = asStringList(d.observed_ips);
    const primaryIP = ips[0] || '';
    const status = dossierStatusMeta(d.status);
    const stage = stageMeta(d.max_stage);
    const pivot = firstHardPivot(d.identity_anchors, d.patient_zero_nodes);
    const aiQuery = new URLSearchParams({ tab: 'investigation', dossier_id: d.id });
    if (primaryIP) aiQuery.set('ip', primaryIP);
    if (ips.length > 1) aiQuery.set('ips', ips.slice(0, 8).join(','));
    pushDedup(primaryIP, {
      key: `dossier-${d.id}`,
      stageLabel: `${status.label} · ${stage.short.replace(/^\d+\.\s*/, '')}`,
      stageColor: status.color,
      score: Number(d.max_risk_score || 0),
      scoreColor: riskScoreColor(d.max_risk_score),
      actorClass: d.actor_class,
      pivotLabel: pivot?.label,
      pivotColor: pivot?.color,
      detail: `${d.episode_count} 起事件 · ${number.format(d.total_events || 0)} 条日志${ips.length > 1 ? ` · ${ips.length} 个 IP` : ''}`,
      lastSeen: d.last_seen_at,
      triageTo: `/intel?tab=dossiers&dossier_id=${encodeURIComponent(d.id)}`,
      aiTo: `/ai?${aiQuery.toString()}`,
    });
  }

  const episodes = [...(activeEpisodes.data?.items || [])].sort((a, b) => {
    const aElevated = a.stage === 'payload_staging' || a.stage === 'lateral_pivot' ? 1 : 0;
    const bElevated = b.stage === 'payload_staging' || b.stage === 'lateral_pivot' ? 1 : 0;
    if (bElevated !== aElevated) return bElevated - aElevated;
    const scoreDiff = Number(b.risk_score || 0) - Number(a.risk_score || 0);
    if (scoreDiff !== 0) return scoreDiff;
    return Date.parse(b.last_seen_at || '') - Date.parse(a.last_seen_at || '');
  });
  for (const ep of episodes) {
    if (ep.status === 'closed') continue;
    const st = stageMeta(ep.stage);
    const hasCanary = asStringList(ep.canary_ids).length > 0;
    const hasArtifact = asStringList(ep.artifact_sha256s).length > 0;
    const pivot = hasCanary
      ? { label: '追踪令牌', color: 'red' }
      : hasArtifact
        ? { label: '捕获样本', color: 'orange' }
        : firstHardPivot(undefined, undefined, ep.ingress_modes);
    const aiQuery = new URLSearchParams({ tab: 'investigation', episode_id: ep.id });
    if (ep.source_ip) aiQuery.set('ip', ep.source_ip);
    if (ep.dossier_id) aiQuery.set('dossier_id', ep.dossier_id);
    pushDedup(ep.source_ip || '', {
      key: `episode-${ep.id}`,
      stageLabel: st.label,
      stageColor: st.color,
      score: Number(ep.risk_score || 0),
      scoreColor: riskScoreColor(ep.risk_score),
      actorClass: ep.actor_class,
      pivotLabel: pivot?.label,
      pivotColor: pivot?.color,
      detail: `${ep.distinct_services} 服务 · ${ep.alert_count} 告警 · ${number.format(ep.raw_event_count || 0)} 条日志`,
      lastSeen: ep.last_seen_at,
      triageTo: `/alerts?tab=episodes&episode_id=${encodeURIComponent(ep.id)}`,
      aiTo: `/ai?${aiQuery.toString()}`,
    });
  }

  const riskRank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const alerts = [...(pendingAlerts.data?.items || [])].sort(
    (a, b) => (riskRank[b.level] ?? 0) - (riskRank[a.level] ?? 0),
  );
  for (const al of alerts) {
    const aiQuery = new URLSearchParams({ tab: 'investigation' });
    if (al.source_ip) aiQuery.set('ip', al.source_ip);
    pushDedup(al.source_ip || '', {
      key: `alert-${al.id}`,
      stageLabel: '待确认告警',
      stageColor: 'orange',
      score: null,
      riskLevel: al.level,
      detail: al.title,
      lastSeen: al.created_at,
      triageTo: `/alerts?status=new${al.event_id ? `&event_id=${encodeURIComponent(al.event_id)}` : ''}`,
      aiTo: `/ai?${aiQuery.toString()}`,
    });
  }

  const isPending = confirmedDossiers.isPending && activeEpisodes.isPending && pendingAlerts.isPending;

  return (
    <Card
      className="panel-card priority-triage-card"
      data-tour="dashboard-triage"
      title="优先处置 Top-5"
      extra={
        <Space size={8}>
          <Tag size="small">来源 IP 去重</Tag>
          <Link className="triage-more-link" to="/intel?tab=dossiers">
            全部攻击者 <IconArrowRight />
          </Link>
        </Space>
      }
    >
      {isPending ? (
        <div className="ei-loading" role="status">正在汇总优先目标…</div>
      ) : items.length === 0 ? (
        <ActionEmpty
          compact
          description="当前暂无高优先级处置目标"
          primaryAction={{ label: '前往蜜罐管理', onClick: () => navigate('/pots') }}
          secondaryAction={{ label: '查看原始日志', onClick: () => navigate('/events') }}
        />
      ) : (
        <ol className="priority-triage-list">
          {items.map((item, idx) => {
            const actor = item.actorClass && item.actorClass !== 'unknown' ? actorClassMeta(item.actorClass) : null;
            return (
              <li key={item.key} className="priority-triage-row">
                <span className="priority-rank">{idx + 1}</span>
                <div className="priority-triage-main">
                  <div className="priority-triage-top">
                    <Typography.Text code>{item.sourceIP}</Typography.Text>
                    <Tag size="small" color={item.stageColor}>{item.stageLabel}</Tag>
                    {item.pivotLabel && <Tag size="small" color={item.pivotColor}>{item.pivotLabel}</Tag>}
                    {actor && <Tag size="small" color={actor.color}>{actor.label}</Tag>}
                  </div>
                  <div className="priority-triage-meta">
                    <Typography.Text type="secondary" ellipsis>{item.detail}</Typography.Text>
                    <time title={formatTime(item.lastSeen)}>{compactTime(item.lastSeen)}</time>
                  </div>
                </div>
                <div className="priority-triage-score">
                  {item.score != null ? (
                    <Tooltip content={`风险分 ${item.score} / 100`}>
                      <div className="priority-score-meter">
                        <span style={{ color: item.scoreColor }}>{item.score}</span>
                        <div className="priority-score-track" aria-hidden="true">
                          <i style={{ width: `${Math.max(4, Math.min(100, item.score))}%`, background: item.scoreColor }} />
                        </div>
                      </div>
                    </Tooltip>
                  ) : item.riskLevel ? (
                    <RiskTag value={item.riskLevel} />
                  ) : null}
                </div>
                <div className="priority-triage-actions">
                  <Button size="mini" type="outline" onClick={() => navigate(item.triageTo)}>
                    查看
                  </Button>
                  <Button size="mini" type="text" icon={<IconRobot />} onClick={() => navigate(item.aiTo)}>
                    AI 分析
                  </Button>
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </Card>
  );
}

export function ConvergenceAndTriageRow({
  events24h,
  observedAtMs,
}: {
  events24h: number | null;
  observedAtMs: number;
}) {
  const toISO = new Date(observedAtMs).toISOString();
  const fromISO = new Date(observedAtMs - 24 * 60 * 60_000).toISOString();
  return (
    <Grid.Row className="overview-convergence-row" align="stretch" gutter={14}>
      <Grid.Col xs={24} xl={14}>
        <SignalConvergenceFunnel events24h={events24h} eventWindowFrom={fromISO} eventWindowTo={toISO} />
      </Grid.Col>
      <Grid.Col xs={24} xl={10}>
        <PriorityTriageCard />
      </Grid.Col>
    </Grid.Row>
  );
}
