import { Alert, Button, Card, Empty } from '@arco-design/web-react';
import { IconArrowRight } from '@arco-design/web-react/icon';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Fragment, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, formatTime } from '../api';
import { buildServiceNameMap, eventTypeLabel, riskMeta, RISK_LEVELS, type ServiceCatalogItem } from '../presentation';
import './event-insights.css';

type Bucket = { name: string; count: number };
type Insights = {
  from: string;
  to: string;
  total: number;
  services: Bucket[];
  pots: Bucket[];
  pot_names?: Record<string, string>;
  target_ips: Bucket[];
  event_types: Bucket[];
  risks: Bucket[];
};

const targets = ['service', 'pot_id', 'dst_ip'] as const;
type Target = typeof targets[number];
const titles = { service: '蜜罐服务', pot_id: '蜜罐实例', dst_ip: '目标 IP', event_type: '行为类型' };
const notes = {
  service: '蜜罐服务排行不含全端口扫描和诱饵。',
  pot_id: '按实例 ID 统计，名称取自当前配置。',
  dst_ip: '按事件中记录的目标地址统计。',
};
const levels = [...RISK_LEVELS, 'unrated'];
const number = new Intl.NumberFormat('zh-CN');
const compact = new Intl.NumberFormat('zh-CN', { notation: 'compact', maximumFractionDigits: 1 });

function eventURL(data: Insights, filters: Record<string, string> = {}) {
  return `/events?${new URLSearchParams({ from: data.from, to: data.to, view: 'raw', ...filters })}`;
}

function behaviorLabel(code: string) {
  const label = eventTypeLabel(code);
  return typeof label === 'string' && label !== '其他协议行为' && !label.startsWith('协议 ') ? label : code;
}

// Include a short, distinct ID even for two instances with the same current
// name. Use the suffix when the usual eight-character prefix collides.
function shortPotID(id: string, rows: Bucket[]) {
  const others = rows.filter(row => row.name !== id);
  if (others.every(row => row.name.slice(0, 8) !== id.slice(0, 8))) return id.slice(0, 8);
  if (others.every(row => row.name.slice(-8) !== id.slice(-8))) return `…${id.slice(-8)}`;
  return id;
}

function Ranking({ data, field, services, onChange }: {
  data: Insights;
  field: Target | 'event_type';
  services?: Map<string, string>;
  onChange?: (value: Target) => void;
}) {
  const title = titles[field];
  const rows = { service: data.services, pot_id: data.pots, dst_ip: data.target_ips, event_type: data.event_types }[field];
  const potNames = new Map(Object.entries(data.pot_names ?? {}));
  return <section className={`ei-ranking ei-${field}`} aria-label={title}>
    {onChange ? <div className="ei-switch" role="group" aria-label="排行维度">
      {targets.map(value => <button key={value} type="button" aria-pressed={field === value}
        onClick={() => onChange(value)}>{titles[value]}</button>)}
      <small>TOP 5</small>
    </div> : <h3>{title}<small>TOP 5</small></h3>}
    {!Array.isArray(rows) ? <p>此排行暂不可用</p> : !rows.length ? <p>暂无{title}事件</p> : rows.map((row, i) => {
      const name = field === 'service' ? services?.get(row.name) || row.name
        : field === 'event_type' ? behaviorLabel(row.name)
        : field === 'pot_id' ? potNames.get(row.name) || '实例' : row.name;
      const id = field === 'pot_id' ? shortPotID(row.name, rows) : '';
      return <Link key={row.name} to={eventURL(data, { [field]: row.name })}
        aria-label={`${title} ${name}${id ? ' ' + id : ''}，查看 ${row.count} 条事件`} title={name === row.name ? name : `${name} · ${row.name}`}>
        <span className="ei-rank">{i + 1}</span>
        <span className="ei-label">
          <span className="ei-name">{field === 'dst_ip'
            ? name.split(':').map((part, index) => <Fragment key={index}>{index > 0 && <>:<wbr /></>}{part}</Fragment>)
            : name}</span>
          {id && <small>{id}</small>}
        </span>
        <strong>{number.format(row.count)}</strong>
        <span className="ei-track"><i style={{ width: `${row.count / rows[0].count * 100}%` }} /></span>
      </Link>;
    })}
  </section>;
}

function RiskDistribution({ data }: { data: Insights }) {
  const counts = new Map(data.risks.map(row => [row.name, row.count]));
  let end = 0;
  const rows = levels.map(level => {
    const count = counts.get(level) ?? 0;
    const share = count / data.total * 100;
    const start = end;
    end += share;
    const { label, color } = level === 'unrated' ? { label: '未评级', color: 'var(--ei-unrated)' } : riskMeta(level);
    return {
      level, count, share, start, label, color: level === 'critical' ? `var(--ei-critical, ${color})` : color,
      to: eventURL(data, { risk_level: level }),
    };
  });
  return <section className="ei-risks" aria-label="风险分布">
    <h3>风险分布<small>每条事件取最高检测等级</small></h3>
    <div className="ei-risk-body">
      <div className="ei-ring" aria-hidden="true">
        <svg viewBox="0 0 100 100">
          {rows.filter(row => row.count).map(({ level, start, label, count, color, share, to }) =>
            <Link key={level} to={to} tabIndex={-1}>
              <circle cx="50" cy="50" r="43" pathLength="100" fill="none" stroke={color} strokeWidth="13"
                transform="rotate(-90 50 50)" strokeDasharray={`${share} ${100 - share}`} strokeDashoffset={-start}>
                <title>{label} · {number.format(count)} 条事件</title>
              </circle>
            </Link>)}
        </svg>
        <Link to={eventURL(data)} tabIndex={-1} title={`全部 ${number.format(data.total)} 条事件`}>
          <strong>{data.total >= 100000 ? compact.format(data.total) : number.format(data.total)} 条</strong>全部事件
        </Link>
      </div>
      <div className="ei-legend">
        {rows.map(({ level, label, color, count, share, to }) => {
          const content = <><i style={{ background: color }} />{label}<strong>{number.format(count)}</strong>
            <small>{share > 0 && share < 0.1 ? '<0.1' : +share.toFixed(1)}%</small></>;
          return count ? <Link key={level} to={to}
            aria-label={`${label}，查看 ${count} 条事件`}>{content}</Link> : <span key={level}>{content}</span>;
        })}
      </div>
    </div>
  </section>;
}

// The dashboard clock can change with every websocket message. Always load
// the latest observation after a burst without starving a continuous feed.
function useInsightWindow(observedAt?: string | null) {
  const [to, setTo] = useState(observedAt);
  const nextRead = useRef(observedAt === null ? 0 : performance.now() + 10_000);
  useEffect(() => {
    if (observedAt === null || observedAt === to) return;
    const update = () => {
      nextRead.current = performance.now() + 10_000;
      setTo(observedAt);
    };
    const delay = nextRead.current - performance.now();
    if (delay <= 0) return update();
    const timer = window.setTimeout(update, delay);
    return () => window.clearTimeout(timer);
  }, [observedAt, to]);
  return to;
}

export { SignalConvergenceFunnel } from './SignalConvergenceFunnel';

export default function EventInsights({ observedAt }: { observedAt?: string | null }) {
  const [target, setTarget] = useState<Target>('service');
  // Wait for the dashboard clock on first load. If the summary failed, the
  // endpoint can still supply its own server-side window.
  const to = useInsightWindow(observedAt);
  const query = useQuery<Insights>({
    queryKey: ['insights', to],
    queryFn: ({ signal }) => api.get('/dashboard/insights', { params: { to }, signal }),
    enabled: to !== null,
    refetchInterval: to ? false : 30_000,
    retry: false,
    gcTime: 30_000,
    placeholderData: keepPreviousData,
  });
  const data = query.data;
  const services = useQuery<{ items: ServiceCatalogItem[] }>({
    queryKey: ['services', 'display-catalog'],
    queryFn: () => api.get('/pot-services?page_size=200&include_retired=1'),
    enabled: !!data?.services?.length,
    staleTime: 300_000,
  });
  const names = buildServiceNameMap(services.data?.items);
  const available = !query.isError && data && Array.isArray(data.services) && Array.isArray(data.event_types)
    && Array.isArray(data.risks) && data.risks.reduce((sum, row) => sum + row.count, 0) === data.total
    && Date.parse(data.to) - Date.parse(data.from) === 86_400_000;

  return <Card className="panel-card event-insights" title="近 24 小时事件分布"
    extra={available && data.total > 0 && <Link className="ei-all" to={eventURL(data)} aria-label={`查看全部 ${data.total} 条事件`}>全部事件 <IconArrowRight /></Link>}>
    {query.isPending ? <div className="ei-loading" role="status">正在读取事件分布…</div>
      : !available ? <Alert type="warning" content="事件分布暂不可用。" action={<Button size="small" onClick={() => void query.refetch()}>重试</Button>} />
      : !data.total ? <Empty description="近 24 小时暂无事件" />
      : <>
        <div className="ei-columns">
          <Ranking data={data} field={target} services={names} onChange={setTarget} />
          <Ranking data={data} field="event_type" />
          <RiskDistribution data={data} />
        </div>
        <footer>
          <span>{notes[target]}未评级表示没有有效检测等级。</span>
          <time dateTime={data.to}>截至 {formatTime(data.to)}{query.isFetching ? ' · 更新中' : ''}</time>
        </footer>
      </>}
  </Card>;
}
