import { useEffect, useState } from 'react';
import { Button } from '@arco-design/web-react';
import {
  IconApps, IconArrowRight, IconClose, IconCloud, IconExperiment, IconNotification,
  IconPublic, IconRight, IconSafe, IconStorage,
} from '@arco-design/web-react/icon';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { api, formatTime } from '../api';
import { usePlatformBranding } from '../branding';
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
type Metric = 'online_nodes' | 'nodes' | 'running_pots' | 'pots' | 'events_24h' | 'new_alerts' | 'unsettled_pots';
type Summary = Partial<Record<Metric, number | null>> & { metrics_available?: Record<string, boolean>; version?: string };

function countLabel(count: number | null, compactAt = 100_000) {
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
  // The API orders by event time and ID descending. Never fill a gap from another event.
  return (page.items ?? []).map(screenEvent);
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
    const timer = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  return <div className="screen-clock">
    <span>{now.toLocaleDateString('zh-CN')}</span><b>{now.toLocaleTimeString('zh-CN', { hour12: false })}</b>
    <Button aria-label="关闭大屏" type="text" shape="circle" icon={<IconClose />} onClick={() => navigate('/dashboard')} />
  </div>;
}

export default function SecurityScreen() {
  const branding = usePlatformBranding().data!;
  const summary = useQuery<Summary>({ queryKey: ['dashboard', 'summary'], queryFn: () => api.get('/dashboard/summary'), refetchInterval: 15_000 });
  const trends = useQuery<Day[]>({ queryKey: ['dashboard', 'trends'], queryFn: () => api.get('/dashboard/trends?days=7'), refetchInterval: 30_000 });
  const attackers = useQuery<Source[]>({ queryKey: ['dashboard', 'top'], queryFn: () => api.get('/dashboard/top-attackers'), refetchInterval: 30_000 });
  const events = useQuery({ queryKey: ['events', 'screen'], queryFn: readEvents, refetchInterval: 5000 });
  const latest = events.isError ? undefined : events.data?.[0];
  const eventStatus = events.isError ? '近期事件暂不可用' : events.isPending ? '正在读取事件…' : '暂无近期事件';
  const maxTrend = Math.max(...(trends.data || []).map(item => item.count), 1);
  const data = summary.data || {};
  const version = branding.system_version || data.version;
  const value = (key: Metric) => !summary.isError && data.metrics_available?.[key] !== false ? data[key] ?? null : null;
  const metrics = [
    { label: '在线节点', count: value('online_nodes'), total: value('nodes'), icon: <IconCloud /> },
    { label: '运行中蜜罐', count: value('running_pots'), total: value('pots'), icon: <IconExperiment /> },
    { label: '近 24 小时事件', count: value('events_24h'), icon: <IconSafe /> },
    { label: '待确认告警', count: value('new_alerts'), icon: <IconNotification /> },
  ];

  return <div className="security-screen">
    <header className="screen-header">
      <div className="screen-brand"><BrandLogo src={branding.system_logo_url} alt={`${branding.system_name} Logo`} className="screen-brand-logo" /><b>{branding.system_name}</b></div>
      <h1>企业蜜网攻击态势</h1>
      <ScreenClock />
    </header>
    <main className="screen-grid">
      <section className="screen-panel screen-metrics">
        <h2>本地感知数据 <small>待核实实例 {countLabel(value('unsettled_pots'))}</small></h2>
        <div className="screen-metric-grid">
          {metrics.map(({ label, count, total, icon }) => <div className="screen-stat" key={label}>
            <span>{icon}{label}</span>
            <div><strong title={count?.toLocaleString('zh-CN')}>{countLabel(count)}</strong>
              {total !== undefined && <small title={total?.toLocaleString('zh-CN')}> / {countLabel(total)}</small>}
            </div>
          </div>)}
        </div>
      </section>
      <section className="screen-panel screen-map">
        <h2>最新事件观测路径{latest && <time dateTime={latest.ts}>{latest.time}</time>}</h2>
        {latest ? <Observation event={latest} /> : <p className="screen-status">{eventStatus}</p>}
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
      <span>{branding.copyright} · {version ? `${/^v/i.test(version) ? '' : 'v'}${version}` : '运行中'}</span>
    </footer>
  </div>;
}
