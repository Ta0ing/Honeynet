import { useEffect, useState } from 'react';
import { Button } from '@arco-design/web-react';
import {
  IconApps, IconArrowRight, IconClose, IconCloud, IconExperiment, IconNotification,
  IconPublic, IconRight, IconSafe, IconStorage,
} from '@arco-design/web-react/icon';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { api, formatTime } from '../api';
import { formatVersionTag, resolveDisplayVersion, usePlatformBranding } from '../branding';
import BrandLogo from '../components/BrandLogo';
import { eventTypeLabel, formatHostPort, nodeName } from '../presentation';
import './SecurityScreen.css';

type EventRow = {
  event_id?: string; ts?: string; event_type?: string; src_ip?: string; src_port?: number;
  node_id?: string; node_name?: string; node_address?: string;
  service?: string; dst_ip?: string; dst_port?: number;
};

type Source = { src_ip?: string; count: number };
type Day = { day: string; count: number };
type Metric = 'online_nodes' | 'nodes' | 'running_pots' | 'pots' | 'events_24h' | 'new_alerts' | 'unsettled_pots' | 'active_episodes' | 'confirmed_dossiers';
type Summary = Partial<Record<Metric, number | null>> & {
  metrics_available?: Record<string, boolean>;
  version?: string;
  signal_convergence_ratio?: number | null;
};
type SteeringSummary = {
  traction?: { active_leases?: number; enabled_connectors?: number };
  dark_ip?: { active_leases?: number };
  bgp?: { announced_prefixes?: number };
};

function countLabel(count: number | null | undefined, compactAt = 100_000) {
  if (count == null) return '—';
  return count.toLocaleString('zh-CN', count >= compactAt ? { notation: 'compact', maximumSignificantDigits: 3 } : {});
}

function sourceLink(ip?: string) {
  const address = ip?.trim();
  if (!address) return '未记录';
  const valid = address.includes(':')
    ? /^[a-f\d:.]+$/i.test(address) && URL.canParse(`http://[${address}]`)
    : /^(?:\d{1,3}\.){3}\d{1,3}$/.test(address) && address.split('.').every(octet => Number(octet) <= 255 && String(Number(octet)) === octet);
  return valid ? <Link to={`/intel?src_ip=${encodeURIComponent(address)}&window=7d`} title={`查看来源 ${address}`}>{address}</Link> : address;
}

// Format only the metadata supplied by the dedicated screen endpoint.
function screenEvent(row: EventRow) {
  const id = row.event_id?.trim();
  const ts = row.ts && Number.isFinite(Date.parse(row.ts)) ? row.ts : undefined;
  const dst = row.dst_ip?.trim();
  const port = row.dst_port && row.dst_port > 0 ? row.dst_port : undefined;
  return {
    // Match the event drawer's accepted IDs.
    href: id && /^[a-zA-Z0-9][\w.:-]{0,127}$/.test(id) ? `/events?event_id=${encodeURIComponent(id)}&view=raw` : undefined,
    ts, time: ts ? formatTime(ts) : '时间未记录',
    type: row.event_type?.trim() ? eventTypeLabel(row.event_type) : '行为未记录',
    source: row.src_ip?.trim(), sourcePort: row.src_port,
    node: row.node_name?.trim() || nodeName(undefined, row.node_id?.trim()),
    address: row.node_address?.trim(),
    service: row.service?.trim(), port,
    target: dst && port ? formatHostPort(dst, port) : dst || (port ? `端口 ${port}` : ''),
  };
}

async function readEvents() {
  const page = await api.get<unknown, { items: EventRow[] | null }>('/dashboard/recent-events');
  return (page.items ?? []).map(screenEvent);
}

function ThreatPipelineSVG({
  onlineNodes,
  totalNodes,
  runningPots,
  totalPots,
  events24h,
  wafLeases,
  darkIPLeases,
  activeEpisodes,
  confirmedDossiers,
  activeResponseLeases,
  convergenceRatio,
  onNavigate,
}: {
  onlineNodes: number | null;
  totalNodes: number | null;
  runningPots: number | null;
  totalPots: number | null;
  events24h: number | null;
  wafLeases: number | null;
  darkIPLeases: number | null;
  activeEpisodes: number | null;
  confirmedDossiers: number | null;
  activeResponseLeases: number | null;
  convergenceRatio: string;
  onNavigate: (to: string) => void;
}) {
  const stages = [
    {
      x: 10,
      step: '01',
      title: '攻击探测捕获',
      primaryLabel: '24h 原始日志',
      primaryValue: countLabel(events24h, 100_000),
      secondary: `运行蜜罐 ${countLabel(runningPots)}/${countLabel(totalPots)}`,
      accent: '#38bdf8',
      to: '/pots',
    },
    {
      x: 210,
      step: '02',
      title: '流量牵引与转发',
      primaryLabel: 'WAF 牵引',
      primaryValue: countLabel(wafLeases),
      secondary: `空闲 IP 引流 ${countLabel(darkIPLeases)}`,
      accent: '#60a5fa',
      to: '/steering',
    },
    {
      x: 410,
      step: '03',
      title: '告警关联分析',
      primaryLabel: '进行中事件 / 画像',
      primaryValue: `${countLabel(activeEpisodes)} / ${countLabel(confirmedDossiers)}`,
      secondary: `降噪比 ${convergenceRatio}`,
      accent: '#a78bfa',
      to: '/alerts?tab=episodes',
    },
    {
      x: 610,
      step: '04',
      title: '自动封禁与限流',
      primaryLabel: '生效中处置',
      primaryValue: countLabel(activeResponseLeases),
      secondary: `在线节点 ${countLabel(onlineNodes)}/${countLabel(totalNodes)}`,
      accent: '#34d399',
      to: '/steering?tab=response',
    },
  ];

  return (
    <div className="screen-pipeline-wrap">
      <svg
        className="screen-pipeline-svg"
        viewBox="0 0 800 184"
        role="img"
        aria-label="欺骗防御运行链路图：攻击探测捕获、流量牵引与转发、告警关联分析、自动封禁与限流"
      >
        <defs>
          <marker id="screen-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#57dcef" />
          </marker>
        </defs>
        {[0, 1, 2].map((idx) => {
          const x1 = stages[idx].x + 180;
          const x2 = stages[idx + 1].x - 2;
          return (
            <g key={idx}>
              <line x1={x1} y1="92" x2={x2} y2="92" stroke="rgba(87, 220, 239, 0.22)" strokeWidth="2" />
              <line
                x1={x1}
                y1="92"
                x2={x2}
                y2="92"
                className="screen-flow-pulse"
                stroke="#57dcef"
                strokeWidth="2"
                markerEnd="url(#screen-arrow)"
              />
            </g>
          );
        })}
        {stages.map((st) => (
          <g
            key={st.step}
            className="screen-pipeline-node"
            tabIndex={0}
            role="button"
            aria-label={`${st.title}：${st.primaryLabel} ${st.primaryValue}`}
            onClick={() => onNavigate(st.to)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                onNavigate(st.to);
              }
            }}
          >
            <rect x={st.x} y="16" width="180" height="152" rx="8" fill="rgba(9, 28, 48, 0.88)" stroke="rgba(87, 220, 239, 0.28)" strokeWidth="1.2" />
            <rect x={st.x} y="16" width="180" height="3" rx="1.5" fill={st.accent} />
            <circle cx={st.x + 20} cy="40" r="4" fill={st.accent} />
            <text x={st.x + 32} y="44" fill="#9fc4df" fontSize="12" fontWeight="600">
              {st.step} · {st.title}
            </text>
            <text x={st.x + 16} y="80" fill="#7aa3c2" fontSize="11.5">
              {st.primaryLabel}
            </text>
            <text x={st.x + 16} y="114" fill="#f3faff" fontSize="25" fontWeight="700">
              {st.primaryValue}
            </text>
            <line x1={st.x + 16} y1="130" x2={st.x + 164} y2="130" stroke="rgba(129, 196, 233, 0.16)" strokeWidth="1" />
            <text x={st.x + 16} y="150" fill="#9bd8ef" fontSize="11.5">
              {st.secondary}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}

function Observation({ event }: { event: ReturnType<typeof screenEvent> }) {
  return <>
    <div className="screen-route">
      <div>
        <i><IconPublic /></i><span>来源地址</span>
        <strong>{sourceLink(event.source)}</strong>
        {event.sourcePort && event.sourcePort > 0 ? <small>来源端口 {event.sourcePort}</small> : null}
      </div>
      <div>
        <i><IconStorage /></i><span>观测节点</span>
        <strong title={event.node}>{event.node}</strong>
        {event.address && <small>{event.address}</small>}
      </div>
      <div>
        <i><IconApps /></i><span>{event.service ? '目标服务' : '观测目标'}</span>
        <strong title={event.service}>{event.service || event.target || '未记录'}</strong>
        {event.service && event.target && <small>{event.target}</small>}
      </div>
    </div>
    <div className="screen-observation">
      <b>{event.type}</b>
      {event.href ? <Link to={event.href}>查看事件详情 <IconArrowRight /></Link> : <small>事件 ID 未记录或无效</small>}
    </div>
  </>;
}

function ScreenClock() {
  const navigate = useNavigate();
  const [now, setNow] = useState(new Date());
  useEffect(() => {
    let timer: number | undefined;
    const stop = () => {
      if (timer !== undefined) {
        window.clearInterval(timer);
        timer = undefined;
      }
    };
    const start = () => {
      if (timer !== undefined || document.hidden) return;
      timer = window.setInterval(() => setNow(new Date()), 1000);
    };
    const onVisibilityChange = () => {
      if (document.hidden) {
        stop();
      } else {
        setNow(new Date());
        start();
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    start();
    return () => {
      stop();
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, []);
  return <div className="screen-clock">
    <span>{now.toLocaleDateString('zh-CN')}</span><b>{now.toLocaleTimeString('zh-CN', { hour12: false })}</b>
    <Button aria-label="关闭大屏" type="text" shape="circle" icon={<IconClose />} onClick={() => navigate('/dashboard')} />
  </div>;
}

export default function SecurityScreen() {
  const navigate = useNavigate();
  const branding = usePlatformBranding().data!;
  const summary = useQuery<Summary>({ queryKey: ['dashboard', 'summary'], queryFn: () => api.get('/dashboard/summary'), refetchInterval: 15_000 });
  const steering = useQuery<SteeringSummary>({ queryKey: ['steering', 'summary'], queryFn: () => api.get('/steering/summary'), refetchInterval: 15_000, retry: false });
  const activeEpisodes = useQuery<{ total: number }>({
    queryKey: ['episodes', 'screen-active'],
    queryFn: ({ signal }) => api.get('/episodes', { params: { status: 'active', page: 1, page_size: 1 }, signal }),
    refetchInterval: 15_000,
    retry: false,
  });
  const confirmedDossiers = useQuery<{ total: number }>({
    queryKey: ['dossiers', 'screen-confirmed'],
    queryFn: ({ signal }) => api.get('/dossiers', { params: { status: 'confirmed', page: 1, page_size: 1 }, signal }),
    refetchInterval: 15_000,
    retry: false,
  });
  const activeResponse = useQuery<{ total: number }>({
    queryKey: ['response-leases', 'screen-active'],
    queryFn: ({ signal }) => api.get('/response/leases', { params: { status: 'active', page: 1, page_size: 1 }, signal }),
    refetchInterval: 15_000,
    retry: false,
  });
  const trends = useQuery<Day[]>({ queryKey: ['dashboard', 'trends'], queryFn: () => api.get('/dashboard/trends?days=7'), refetchInterval: 30_000 });
  const attackers = useQuery<Source[]>({ queryKey: ['dashboard', 'top'], queryFn: () => api.get('/dashboard/top-attackers'), refetchInterval: 30_000 });
  const events = useQuery({ queryKey: ['events', 'screen'], queryFn: readEvents, refetchInterval: 5000 });
  const latest = events.isError ? undefined : events.data?.[0];
  const eventStatus = events.isError ? '近期事件暂不可用' : events.isPending ? '正在读取事件…' : '暂无近期事件';
  const maxTrend = Math.max(...(trends.data || []).map(item => item.count), 1);
  const data = summary.data || {};
  const version = resolveDisplayVersion(branding, data.version);
  const versionTag = formatVersionTag(version);
  const value = (key: Metric) => !summary.isError && data.metrics_available?.[key] !== false ? data[key] ?? null : null;
  const events24h = value('events_24h');
  const activeEpisodeCount = activeEpisodes.isError ? value('active_episodes') : (activeEpisodes.data?.total ?? value('active_episodes'));
  const confirmedDossierCount = confirmedDossiers.isError ? value('confirmed_dossiers') : (confirmedDossiers.data?.total ?? value('confirmed_dossiers'));
  const activeResponseCount = activeResponse.isError ? null : (activeResponse.data?.total ?? null);
  const wafLeases = steering.isError ? null : (steering.data?.traction?.active_leases ?? null);
  const darkIPLeases = steering.isError ? null : (steering.data?.dark_ip?.active_leases ?? null);

  const rawRatio = typeof data.signal_convergence_ratio === 'number' && Number.isFinite(data.signal_convergence_ratio) && data.signal_convergence_ratio > 0
    ? data.signal_convergence_ratio
    : (events24h != null && events24h > 0 && activeEpisodeCount != null && activeEpisodeCount > 0 ? events24h / activeEpisodeCount : null);
  const convergenceRatio = rawRatio != null ? `${Math.max(1, Math.round(rawRatio * 10) / 10)}:1` : '—';
  const metrics = [
    { label: '在线节点', count: value('online_nodes'), total: value('nodes'), icon: <IconCloud /> },
    { label: '运行中蜜罐', count: value('running_pots'), total: value('pots'), icon: <IconExperiment /> },
    { label: '近 24 小时事件', count: value('events_24h'), icon: <IconSafe /> },
    { label: '待确认告警', count: value('new_alerts'), icon: <IconNotification /> },
  ];

  return <div className="security-screen">
    <header className="screen-header">
      <div className="screen-brand"><BrandLogo src={branding.system_logo_url} alt={`${branding.system_name} Logo`} className="screen-brand-logo" /><b>{branding.system_name}</b></div>
      <h1>监控大屏</h1>
      <ScreenClock />
    </header>
    <main className="screen-grid">
      <section className="screen-panel screen-metrics">
        <h2>实时运行概览 <small>待核实实例 {countLabel(value('unsettled_pots'))}</small></h2>
        <div className="screen-metric-grid">
          {metrics.map(({ label, count, total, icon }) => <div className="screen-stat" key={label}>
            <span>{icon}{label}</span>
            <div><strong title={count?.toLocaleString('zh-CN')}>{countLabel(count)}</strong>
              {total !== undefined && <small title={total?.toLocaleString('zh-CN')}> / {countLabel(total)}</small>}
            </div>
          </div>)}
        </div>
        <div className="screen-convergence-strip" aria-label="运行统计汇总">
          <Link to="/alerts?tab=episodes" className="screen-conv-item">
            <span>日志降噪比</span>
            <strong>{convergenceRatio}</strong>
          </Link>
          <Link to="/alerts?tab=episodes" className="screen-conv-item">
            <span>进行中事件</span>
            <strong>{countLabel(activeEpisodeCount)}</strong>
          </Link>
          <Link to="/intel?tab=dossiers" className="screen-conv-item">
            <span>攻击者画像</span>
            <strong>{countLabel(confirmedDossierCount)}</strong>
          </Link>
        </div>
      </section>
      <section className="screen-panel screen-map">
        <h2>欺骗防御运行链路{latest && <time dateTime={latest.ts}>最新观测 {latest.time}</time>}</h2>
        <ThreatPipelineSVG
          onlineNodes={value('online_nodes')}
          totalNodes={value('nodes')}
          runningPots={value('running_pots')}
          totalPots={value('pots')}
          events24h={events24h}
          wafLeases={wafLeases}
          darkIPLeases={darkIPLeases}
          activeEpisodes={activeEpisodeCount}
          confirmedDossiers={confirmedDossierCount}
          activeResponseLeases={activeResponseCount}
          convergenceRatio={convergenceRatio}
          onNavigate={navigate}
        />
        <div className="screen-latest-box">
          {latest ? <Observation event={latest} /> : <p className="screen-status">{eventStatus}</p>}
        </div>
      </section>
      <section className="screen-panel screen-attackers">
        <h2>攻击来源排行 <small>近七日 · 前 7 名</small></h2>
        {attackers.isError || !attackers.data?.length
          ? <p className="screen-status">{attackers.isError ? '来源排行暂不可用' : attackers.isPending ? '正在读取来源…' : '暂无来源记录'}</p>
          : <ol className="screen-sources">{attackers.data.slice(0, 7).map((item, index) => <li key={item.src_ip || index}>
            <span className="screen-rank">{index + 1}</span><code>{sourceLink(item.src_ip)}</code><b>{item.count.toLocaleString('zh-CN')}</b>
            <i style={{ width: `${item.count / Math.max(1, attackers.data[0].count) * 100}%` }} />
          </li>)}</ol>}
      </section>
      <section className="screen-panel screen-trend">
        <h2>近七日事件趋势 <small>UTC</small></h2>
        {trends.isError || !trends.data?.length
          ? <p className="screen-status">{trends.isError ? '趋势暂不可用' : trends.isPending ? '正在读取趋势…' : '暂无事件记录'}</p>
          : <div className="screen-chart">{trends.data.map(item => <div key={item.day} title={`${item.day} · ${item.count} 条`}>
            <span aria-label={`${item.count} 条`}>{countLabel(item.count, 10_000)}</span>
            <i style={{ height: `${item.count / maxTrend * 78}%` }} /><small>{item.day.slice(5)}</small>
          </div>)}</div>}
      </section>
      <section className="screen-panel screen-events">
        <h2>近期事件 <small>每 5 秒更新</small></h2>
        {!latest ? <p className="screen-status">{eventStatus}</p>
          : <ol className="screen-feed">{events.data?.map((event, index) => {
            const service = [event.service, event.port].filter(Boolean).join(' · ') || event.target;
            const record = <><b>{event.type}</b><small>{service}</small></>;
            return <li key={event.href || index}>
              <div><code>{sourceLink(event.source)}</code><time dateTime={event.ts}>{event.time}</time></div>
              {event.href ? <Link to={event.href}>{record}<IconRight /></Link> : <div>{record}</div>}
            </li>;
          })}</ol>}
      </section>
    </main>
    <footer>
      <span>{summary.isError ? '指标暂不可用' : summary.dataUpdatedAt ? `指标读取于 ${formatTime(new Date(summary.dataUpdatedAt).toISOString())}` : '正在读取指标…'}</span>
      <span>{branding.copyright} · {versionTag || '运行中'}</span>
    </footer>
  </div>;
}
