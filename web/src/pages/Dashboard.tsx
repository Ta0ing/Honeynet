import { Alert, Button, Card, Empty, Grid, Space, Table, Typography } from '@arco-design/web-react';
import { IconArrowRight, IconDesktop, IconRefresh } from '@arco-design/web-react/icon';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { api, formatTime } from '../api';
import EventInsights from '../components/EventInsights';
import PiBriefing from '../components/PiBriefing';
import Followups from '../components/Followups';
import CoverageScopes from '../components/CoverageScopes';
import OperationsCheck from '../components/OperationsCheck';
import PageHeader from '../components/PageHeader';
import RiskTag from '../components/RiskTag';
import './dashboard.css';

type Summary = {
  nodes: number | null; online_nodes: number | null; pots: number | null; running_pots: number | null;
  events_24h: number | null; new_alerts: number | null; unsettled_pots?: number | null;
  urgent_alerts?: number | null; aging_alerts?: number | null;
  metrics_available?: Record<string, boolean>; observed_at?: string; server_healthy?: boolean;
};
type PendingAlert = { id: string; event_id?: string; title: string; level: string; source_ip: string; created_at: string };
const alertRoute = (row: PendingAlert) => '/alerts?status=new' + (row.event_id ? `&event_id=${encodeURIComponent(row.event_id)}` : '');
type DayCount = { day: string; count: number };

export default function Dashboard() {
  const navigate = useNavigate();
  const client = useQueryClient();
  const summary = useQuery<Summary>({ queryKey: ['dashboard', 'summary'], queryFn: () => api.get('/dashboard/summary'), refetchInterval: 30_000 });
  const trends = useQuery<DayCount[]>({ queryKey: ['dashboard', 'trends'], queryFn: () => api.get('/dashboard/trends?days=7'), refetchInterval: 30_000 });
  const alerts = useQuery<{ items: PendingAlert[] }>({ queryKey: ['alerts', 'dashboard'], queryFn: () => api.get('/alerts?status=new&page_size=5'), refetchInterval: 30_000 });
  const data = summary.data;
  const available = (key: keyof Summary) => !summary.isError && data?.[key] != null && data?.metrics_available?.[key] !== false;
  const count = (key: keyof Summary) => available(key) ? Number(data?.[key]).toLocaleString('zh-CN') : summary.isPending ? '…' : '—';
  const unavailable = summary.isError || (data && Object.values(data.metrics_available || {}).includes(false));
  const unsettledKnown = available('unsettled_pots');
  const needsCheck = unsettledKnown && !!data?.unsettled_pots;
  const potState = !available('pots') || !available('running_pots') ? '蜜罐状态暂不可用'
    : !data?.pots ? '尚未创建蜜罐'
    : !unsettledKnown ? '配置状态待确认'
    : needsCheck ? `${data.unsettled_pots} 个实例待核实` : '实例与配置记录一致';
  const latest = summary.dataUpdatedAt ? formatTime(new Date(summary.dataUpdatedAt).toISOString()) : '等待首次读取';
  const observedAt = data?.observed_at ? new Date(data.observed_at).getTime() : summary.dataUpdatedAt || Date.now();
  const dayCounts = new Map((trends.data || []).map((item) => [item.day.slice(0, 10), Number(item.count)]));
  // The API currently groups days at UTC midnight. Keep labels in the same time basis.
  const days = Array.from({ length: 7 }, (_, index) => {
    const day = new Date(observedAt); day.setUTCDate(day.getUTCDate() - 6 + index);
    const key = day.toISOString().slice(0, 10);
    return { day: key, count: dayCounts.get(key) || 0 };
  });
  const max = Math.max(...days.map((item) => item.count), 1);
  const eventRange = new URLSearchParams({ from: new Date(observedAt - 24 * 60 * 60_000).toISOString(), to: new Date(observedAt).toISOString() });
  const metrics = [
    { key: 'new_alerts' as const, label: '待确认告警', note: '全部待确认', route: '/alerts?status=new', urgent: available('new_alerts') && Number(data?.new_alerts) > 0 },
    { key: 'events_24h' as const, label: '近 24 小时事件', note: '事件记录数', route: `/events?${eventRange}`, urgent: false },
    { key: 'online_nodes' as const, label: '在线节点', note: available('nodes') ? `共 ${count('nodes')} 个节点` : '节点总数未知', route: '/nodes', urgent: false },
    { key: 'running_pots' as const, label: '运行中蜜罐', note: available('pots') ? `共 ${count('pots')} 个实例` : '实例总数未知', route: '/pots?actual_status=running', urgent: false },
  ];
  const refresh = () => { void summary.refetch(); void alerts.refetch(); void trends.refetch(); void client.invalidateQueries({ queryKey: ['operations'] }); };
  return <div className="overview-page">
    <PageHeader title="概览" description={`最近读取 · ${latest}${summary.isFetching && !summary.isPending ? ' · 更新中' : ''}`} extra={<Space wrap><PiBriefing /><Button icon={<IconRefresh />} loading={summary.isFetching || trends.isFetching || alerts.isFetching} onClick={refresh}>刷新</Button><Button icon={<IconDesktop />} onClick={() => navigate('/screen')}>大屏</Button></Space>} />
    {unavailable && <Alert type="warning" content="部分指标暂不可用。破折号表示未知；恢复后将自动更新。" className="overview-warning" />}
    <div className="overview-metrics">{metrics.map((item) => <button className={`overview-metric${item.urgent ? ' needs-attention' : ''}`} key={item.key} onClick={() => navigate(item.route)}>
      <span>{item.label}<IconArrowRight /></span><strong>{count(item.key)}</strong><small>{available(item.key) ? item.note : summary.isPending ? '正在读取' : '暂不可用'}</small>
    </button>)}</div>
    <Grid.Row className="overview-focus" align="stretch" gutter={16}>
      <Grid.Col xs={24} xl={16}><Card title="待确认告警" className="panel-card overview-alerts" extra={
        <nav className="overview-queues" aria-label="筛选待确认告警">
          {available('urgent_alerts') && !!data?.urgent_alerts &&
            <Link to="/alerts?status=new&focus=urgent">高危及紧急 <b>{count('urgent_alerts')}</b></Link>}
          {available('aging_alerts') && !!data?.aging_alerts &&
            <Link to="/alerts?status=new&focus=aging">已满一小时 <b>{count('aging_alerts')}</b></Link>}
          <Button type="text" size="small" onClick={() => navigate('/alerts?status=new')}>查看全部 <IconArrowRight /></Button>
        </nav>
      }>
        {alerts.isError ? <Alert type="warning" content="告警暂不可用，请稍后刷新。" /> : <><div className="overview-desktop-alerts"><Table rowKey="id" loading={alerts.isPending} pagination={false} data={alerts.data?.items || []} noDataElement={<Empty description="暂无待确认告警" />} scroll={{ x: 480 }} columns={[
          { title: '级别', dataIndex: 'level', width: 74, render: (value: string) => <RiskTag value={value} /> },
          { title: '告警', dataIndex: 'title', render: (value: string, row: PendingAlert) => <div className="overview-alert-title"><Link to={alertRoute(row)}>{value}</Link><Typography.Text type="secondary">{row.source_ip || '来源未知'}</Typography.Text></div> },
          { title: '触发时间', dataIndex: 'created_at', width: 170, render: formatTime },
        ]} /></div><div className="overview-mobile-alerts">{alerts.isPending ? <p>正在读取告警…</p> : alerts.data?.items.length ? alerts.data.items.map((row) => <article key={row.id}><div><RiskTag value={row.level} /><Link to={alertRoute(row)}>{row.title}</Link></div><small>{row.source_ip || '来源未知'} · {formatTime(row.created_at)}</small></article>) : <Empty description="暂无待确认告警" />}</div></>}
      </Card></Grid.Col>
      <Grid.Col xs={24} xl={8}><Card title="防护巡检" className="panel-card overview-deployment"
        extra={<Space size={2}><CoverageScopes /><Followups /></Space>}>
        <OperationsCheck />
        <button className="overview-state" onClick={() => navigate(needsCheck ? '/pots?unsettled=1' : '/pots')}><span className={`overview-state-dot ${needsCheck ? 'attention' : ''}`} /><div><strong>{potState}</strong><small>核对运行状态和配置版本回执</small></div><IconArrowRight /></button>
      </Card></Grid.Col>
    </Grid.Row>
    <EventInsights observedAt={summary.isPending ? null : summary.isError ? undefined : data?.observed_at} />
    <Card title="事件趋势" className="panel-card" extra={<Typography.Text type="secondary">最近 7 天 · UTC</Typography.Text>}>
      {trends.isError ? <Alert type="warning" content="趋势查询暂不可用，请稍后刷新。" /> : trends.isPending ? <div className="overview-chart-placeholder">正在读取事件趋势…</div> : <>
        <div className="overview-trend" role="img" aria-label={`近七天事件记录数：${days.map((item) => `${item.day} ${item.count} 条`).join('；')}`}>
          {days.map((item) => <div className="overview-trend-column" key={item.day}><span>{item.count.toLocaleString('zh-CN')}</span><div className="overview-trend-track"><i style={{ height: `${item.count / max * 100}%` }} /></div><small>{item.day.slice(5)}</small></div>)}
        </div>
        <div className="overview-chart-caption">按事件发生时间统计。同一请求可能形成多条事件记录。</div>
      </>}
    </Card>
  </div>;
}
