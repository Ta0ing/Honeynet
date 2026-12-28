import { useMemo } from 'react';
import { Alert, Button, Card, Grid, Space, Table, Typography } from '@arco-design/web-react';
import { IconArrowRight, IconFile, IconRefresh } from '@arco-design/web-react/icon';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { api, formatTime } from '../api';
import { activeEpisodesCountQuery, confirmedDossiersQuery, newAlertsQuery, type PendingAlert } from '../queries';
import { deriveScenarioGroups } from '../evolution';
import ActionEmpty from '../components/ActionEmpty';
import EventInsights from '../components/EventInsights';
import { ConvergenceAndTriageRow } from '../components/SignalConvergenceFunnel';
import PiBriefing from '../components/PiBriefing';
import Followups from '../components/Followups';
import CoverageScopes from '../components/CoverageScopes';
import OperationsCheck from '../components/OperationsCheck';
import PageHeader from '../components/PageHeader';
import QuickStartChecklist from '../components/QuickStartChecklist';
import RiskTag from '../components/RiskTag';
import './dashboard.css';

type Summary = {
  nodes: number | null; online_nodes: number | null; pots: number | null; running_pots: number | null;
  events_24h: number | null; new_alerts: number | null; unsettled_pots?: number | null;
  urgent_alerts?: number | null; aging_alerts?: number | null;
  metrics_available?: Record<string, boolean>; observed_at?: string; server_healthy?: boolean;
};
type PendingAlertLine = PendingAlert;
const alertRoute = (row: PendingAlertLine) => '/alerts?status=new' + (row.event_id ? `&event_id=${encodeURIComponent(row.event_id)}` : '');
type DayCount = { day: string; count: number };

export default function Dashboard() {
  const navigate = useNavigate();
  const client = useQueryClient();
  const summary = useQuery<Summary>({ queryKey: ['dashboard', 'summary'], queryFn: () => api.get('/dashboard/summary'), refetchInterval: 30_000 });
  const trends = useQuery<DayCount[]>({ queryKey: ['dashboard', 'trends'], queryFn: () => api.get('/dashboard/trends?days=7'), refetchInterval: 30_000 });
  const alerts = useQuery({
    ...newAlertsQuery,
    select: (res) => ({ ...res, items: (res.items || []).slice(0, 5) }),
  });
  const pots = useQuery<{ items: any[]; total: number }>({
    queryKey: ['pots', 'dashboard-scenarios'],
    queryFn: ({ signal }) => api.get('/pots', { params: { page: 1, page_size: 200 }, signal }),
    refetchInterval: 30_000,
    retry: false,
  });
  const episodesTotal = useQuery(activeEpisodesCountQuery);
  const confirmedDossiers = useQuery({
    ...confirmedDossiersQuery,
    select: (res) => ({ total: res.total }),
  });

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
  const eventRange = new URLSearchParams({ from: new Date(observedAt - 24 * 60 * 60_000).toISOString(), to: new Date(observedAt).toISOString(), view: 'raw' });

  const scenarioGroupCount = useMemo(() => {
    if (pots.isError || !pots.data) return null;
    return deriveScenarioGroups(pots.data.items || []).length;
  }, [pots.isError, pots.data]);

  const activeEpisodeValue = episodesTotal.isError ? '—' : episodesTotal.isPending ? '…' : Number(episodesTotal.data?.total ?? 0).toLocaleString('zh-CN');
  const confirmedDossierValue = confirmedDossiers.isError ? '—' : confirmedDossiers.isPending ? '…' : Number(confirmedDossiers.data?.total ?? 0).toLocaleString('zh-CN');
  const scenarioValue = pots.isError ? '—' : pots.isPending ? '…' : (scenarioGroupCount ?? 0).toLocaleString('zh-CN');

  const kpis = [
    {
      key: 'running_pots',
      label: '运行中蜜罐',
      value: count('running_pots'),
      note: available('pots')
        ? `共 ${count('pots')} 实例 · 节点 ${count('online_nodes')}/${count('nodes')}`
        : summary.isPending ? '正在读取' : '暂不可用',
      route: '/pots?actual_status=running',
      tone: 'ok',
    },
    {
      key: 'scenario_groups',
      label: '蜜罐分组',
      value: scenarioValue,
      note: pots.isError ? '暂不可用' : pots.isPending ? '正在读取' : '按业务场景或协议分组',
      route: '/pots?view=scenarios',
      tone: 'blue',
    },
    {
      key: 'events_24h',
      label: '原始日志 24h',
      value: count('events_24h'),
      note: available('events_24h') ? '近 24 小时已采集日志' : summary.isPending ? '正在读取' : '暂不可用',
      route: `/events?${eventRange}`,
      tone: 'blue',
    },
    {
      key: 'new_alerts',
      label: '待确认告警',
      value: count('new_alerts'),
      note: available('new_alerts')
        ? `${available('urgent_alerts') ? count('urgent_alerts') : '—'} 紧急 · ${available('aging_alerts') ? count('aging_alerts') : '—'} 超时`
        : summary.isPending ? '正在读取' : '暂不可用',
      route: '/alerts?status=new',
      tone: available('new_alerts') && Number(data?.new_alerts) > 0 ? 'alert' : 'blue',
    },
    {
      key: 'active_episodes',
      label: '进行中事件',
      value: activeEpisodeValue,
      note: episodesTotal.isError ? '暂不可用' : episodesTotal.isPending ? '正在读取' : '按攻击阶段自动归并',
      route: '/alerts?tab=episodes',
      tone: !episodesTotal.isError && Number(episodesTotal.data?.total) > 0 ? 'warn' : 'blue',
    },
    {
      key: 'confirmed_dossiers',
      label: '攻击者画像',
      value: confirmedDossierValue,
      note: confirmedDossiers.isError ? '暂不可用' : confirmedDossiers.isPending ? '正在读取' : '已确认跨 IP 关联',
      route: '/intel?tab=dossiers',
      tone: !confirmedDossiers.isError && Number(confirmedDossiers.data?.total) > 0 ? 'alert' : 'blue',
    },
  ];

  const refresh = () => {
    void summary.refetch();
    void trends.refetch();
    void pots.refetch();
    void client.invalidateQueries({ queryKey: ['alerts'] });
    void client.invalidateQueries({ queryKey: ['operations'] });
    void client.invalidateQueries({ queryKey: ['episodes'] });
    void client.invalidateQueries({ queryKey: ['dossiers'] });
  };

  return <div className="overview-page">
    <PageHeader
      title="安全总览"
      description={`查看蜜罐运行状态、待确认告警与重点攻击来源 · 最近更新 ${latest}${summary.isFetching && !summary.isPending ? ' · 更新中' : ''}`}
      extra={<Space wrap><PiBriefing /><Button icon={<IconFile />} onClick={() => navigate('/reports')}>报告管理</Button><Button icon={<IconRefresh />} loading={summary.isFetching || trends.isFetching || alerts.isFetching} onClick={refresh}>刷新</Button></Space>}
    />
    {unavailable && <Alert type="warning" content="部分指标暂不可用。破折号表示未知；恢复后将自动更新。" className="overview-warning" />}

    <QuickStartChecklist />

    <div className="overview-kpi-strip" data-tour="dashboard-kpis">
      {kpis.map((item) => (
        <button
          type="button"
          className={`command-kpi-card${item.tone === 'alert' ? ' is-alert' : item.tone === 'warn' ? ' is-warn' : item.tone === 'ok' ? ' is-ok' : ''}`}
          key={item.key}
          onClick={() => navigate(item.route)}
        >
          <span>{item.label}<IconArrowRight /></span>
          <strong>{item.value}</strong>
          <small>{item.note}</small>
        </button>
      ))}
    </div>

    <ConvergenceAndTriageRow events24h={available('events_24h') ? Number(data?.events_24h) : null} observedAtMs={observedAt} />

    <Grid.Row className="overview-second-row" align="stretch" gutter={14}>
      <Grid.Col xs={24} xl={12}>
        <Card title="近 7 天攻击趋势" className="panel-card overview-trend-card" extra={<Typography.Text type="secondary">UTC 日切统计</Typography.Text>}>
          {trends.isError ? <Alert type="warning" content="趋势查询暂不可用，请稍后刷新。" /> : trends.isPending ? <div className="overview-chart-placeholder">正在读取事件趋势…</div> : <>
            <div className="overview-trend" role="img" aria-label={`近七天事件记录数：${days.map((item) => `${item.day} ${item.count} 条`).join('；')}`}>
              {days.map((item) => (
                <div className="overview-trend-column" key={item.day} title={`${item.day} · ${item.count.toLocaleString('zh-CN')} 条`}>
                  <span>{item.count.toLocaleString('zh-CN')}</span>
                  <div className="overview-trend-track"><i style={{ height: `${Math.max(item.count > 0 ? 4 : 0, item.count / max * 100)}%` }} /></div>
                  <small>{item.day.slice(5)}</small>
                </div>
              ))}
            </div>
            <div className="overview-chart-caption">按事件发生时间统计；同一请求或会话可能衍生多条协议日志。</div>
          </>}
        </Card>
      </Grid.Col>
      <Grid.Col xs={24} xl={12}>
        <div className="overview-right-stack">
          <Card
            title="待确认告警"
            className="panel-card overview-alerts"
            extra={
              <nav className="overview-queues" aria-label="筛选待确认告警">
                {available('urgent_alerts') && !!data?.urgent_alerts &&
                  <Link to="/alerts?status=new&focus=urgent">高危及紧急 <b>{count('urgent_alerts')}</b></Link>}
                {available('aging_alerts') && !!data?.aging_alerts &&
                  <Link to="/alerts?status=new&focus=aging">已满一小时 <b>{count('aging_alerts')}</b></Link>}
                <Button type="text" size="small" onClick={() => navigate('/alerts?status=new')}>查看全部 <IconArrowRight /></Button>
              </nav>
            }
          >
            {alerts.isError ? <Alert type="warning" content="告警暂不可用，请稍后刷新。" /> : (
              <>
                <div className="overview-desktop-alerts">
                  <Table
                    rowKey="id"
                    size="small"
                    loading={alerts.isPending}
                    pagination={false}
                    data={(alerts.data?.items || []).slice(0, 4)}
                    noDataElement={<ActionEmpty compact description="暂无待确认告警" primaryAction={{ label: '查看原始日志', onClick: () => navigate('/events') }} />}
                    scroll={{ x: 460 }}
                    columns={[
                      { title: '级别', dataIndex: 'level', width: 70, render: (value: string) => <RiskTag value={value} /> },
                      { title: '告警', dataIndex: 'title', render: (value: string, row: PendingAlert) => <div className="overview-alert-title"><Link to={alertRoute(row)}>{value}</Link><Typography.Text type="secondary">{row.source_ip || '来源未知'}</Typography.Text></div> },
                      { title: '触发时间', dataIndex: 'created_at', width: 158, render: formatTime },
                    ]}
                  />
                </div>
                <div className="overview-mobile-alerts">
                  {alerts.isPending ? <p>正在读取告警…</p> : alerts.data?.items.length ? alerts.data.items.slice(0, 4).map((row) => (
                    <article key={row.id}>
                      <div><RiskTag value={row.level} /><Link to={alertRoute(row)}>{row.title}</Link></div>
                      <small>{row.source_ip || '来源未知'} · {formatTime(row.created_at)}</small>
                    </article>
                  )) : <ActionEmpty compact description="暂无待确认告警" primaryAction={{ label: '查看原始日志', onClick: () => navigate('/events') }} />}
                </div>
              </>
            )}
          </Card>

          <Card
            title="防护巡检"
            className="panel-card overview-deployment"
            extra={<Space size={2}><CoverageScopes /><Followups /></Space>}
          >
            <OperationsCheck />
            <button className="overview-state" onClick={() => navigate(needsCheck ? '/pots?unsettled=1' : '/pots')}>
              <span className={`overview-state-dot ${needsCheck ? 'attention' : ''}`} />
              <div><strong>{potState}</strong><small>核对运行状态和配置版本回执</small></div>
              <IconArrowRight />
            </button>
          </Card>
        </div>
      </Grid.Col>
    </Grid.Row>

    <EventInsights observedAt={summary.isPending ? null : summary.isError ? undefined : data?.observed_at} />
  </div>;
}
