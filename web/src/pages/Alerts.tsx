import { lazy, Suspense, useEffect, useMemo, useState } from 'react';
import { Alert, Button, Empty, Message, Pagination, Select, Space, Spin, Table, Tabs, Typography } from '@arco-design/web-react';
import { IconCheckCircle, IconEye, IconFolder, IconLink, IconRight } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import PageHeader from '../components/PageHeader';
import RiskTag from '../components/RiskTag';
import AlertContext from '../components/AlertContext';
import { EventEvidenceDrawer, useOpenEvidence } from '../components/EventEvidence';
import { useNarrowEventList } from '../components/eventPresentation';
import { buildServiceNameMap } from '../presentation';
import { useAuth } from '../store';

const AttackEpisodesTab = lazy(() => import('../components/AttackEpisodesTab'));
const IncidentCenter = lazy(() => import('../components/IncidentCenter'));
const MitreMatrixPanel = lazy(() => import('../components/MitreMatrixPanel'));

type AlertRow = {
  id: string; event_id?: string; title: string; description?: string; level: string;
  source_ip?: string; service: string; created_at: string; status: string;
};

const pageSize = 20;
// The title toggles the full-width detail row on both layouts.
const tableComponents = { header: { operations: () => [] }, body: { operations: () => [] } };
const statusOptions = [
  { label: '全部告警', value: '' },
  { label: '待确认', value: 'new' },
  { label: '待确认 · 高危及紧急', value: 'urgent' },
  { label: '待确认 · 已满一小时', value: 'aging' },
  { label: '已确认', value: 'acked' },
];

function isFocus(value: string | null) {
  return value === 'urgent' || value === 'aging';
}

function queueParams(filter: string, page?: number, relatedEvent?: string) {
  const params = new URLSearchParams();
  if (relatedEvent) params.set('related_event', relatedEvent);
  if (filter) params.set('status', isFocus(filter) ? 'new' : filter);
  if (isFocus(filter)) params.set('focus', filter);
  if (page) params.set('page', String(page));
  return params;
}

function statusLabel(value: string) {
  if (value !== 'new' && value !== 'acked') return '状态未知';
  return <span className={`alert-status alert-status-${value}`}>{value === 'new' ? '待确认' : '已确认'}</span>;
}

export default function Alerts() {
  const [params, setParams] = useSearchParams();
  const user = useAuth((state) => state.user);
  const services = useQuery<any>({ queryKey: ['services', 'display-catalog'], queryFn: () => api.get('/pot-services?page_size=200&include_retired=1') });
  const serviceNames = useMemo(() => buildServiceNameMap(services.data?.items), [services.data]);
  const incidents = params.has('incident') || params.has('relate') || params.has('incidents');
  const tabParam = params.get('tab');
  const activeTab = tabParam === 'episodes' ? 'episodes' : tabParam === 'mitre' ? 'mitre' : 'queue';

  const switchTab = (next: string) => {
    const updated = new URLSearchParams();
    if (next === 'episodes') updated.set('tab', 'episodes');
    else if (next === 'mitre') updated.set('tab', 'mitre');
    else if (tabParam === 'alerts') updated.set('tab', 'alerts');
    setParams(updated, { replace: true });
  };

  return <>
    {incidents
      ? <Suspense fallback={<div style={{ padding: 40, textAlign: 'center' }}><Spin /></div>}>
        <IncidentCenter key={JSON.stringify([user?.id, user?.role, params.get('incident'), params.get('relate')])} serviceNames={serviceNames} />
      </Suspense>
      : activeTab === 'episodes' || activeTab === 'mitre'
        ? <>
          <PageHeader
            title={activeTab === 'mitre' ? 'ATT&CK 矩阵' : '攻击事件'}
            description={activeTab === 'mitre'
              ? '按 MITRE ATT&CK 战术与技术查看检测规则覆盖情况及近期命中分布。'
              : '自动将同一来源的多步探测、凭据尝试与横向移动归并为完整攻击过程。'}
            extra={
              <div className="incident-controls">
                <Button icon={<IconFolder />} onClick={() => setParams({ incidents: '1' })}>调查工单</Button>
              </div>
            }
          />
          <Tabs activeTab={activeTab} onChange={switchTab} className="view-tabs">
            <Tabs.TabPane key="queue" title="告警列表" />
            <Tabs.TabPane key="episodes" title="攻击事件" />
            <Tabs.TabPane key="mitre" title={activeTab === 'mitre' ? 'ATT&CK 矩阵' : <span data-tour="alerts-mitre">ATT&CK 矩阵</span>} />
          </Tabs>
          {activeTab === 'mitre' ? (
            <div data-tour="alerts-mitre">
              <Suspense fallback={<div style={{ padding: 40, textAlign: 'center' }}><Spin /></div>}>
                <MitreMatrixPanel />
              </Suspense>
            </div>
          ) : (
            <div data-tour="alerts-episodes">
              <Suspense fallback={<div style={{ padding: 40, textAlign: 'center' }}><Spin /></div>}>
                <AttackEpisodesTab serviceNames={serviceNames} />
              </Suspense>
            </div>
          )}
        </>
        : <AlertQueue serviceNames={serviceNames} activeTab={activeTab} onSwitchTab={switchTab} />}
    <EventEvidenceDrawer serviceNames={serviceNames} />
  </>;
}

function AlertQueue({
  serviceNames,
  activeTab,
  onSwitchTab,
}: {
  serviceNames: Map<string, string>;
  activeTab: string;
  onSwitchTab: (tab: string) => void;
}) {
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const relatedEvent = searchParams.get('related_event') || undefined;
  const requestedStatus = searchParams.get('status');
  const status = requestedStatus === 'new' || requestedStatus === 'acked' ? requestedStatus : '';
  const requestedFocus = searchParams.get('focus');
  const focus = status === 'new' && isFocus(requestedFocus) ? requestedFocus : undefined;
  const filter = focus || status;
  const role = useAuth((state) => state.user?.role);
  const canAck = role === 'admin' || role === 'operator';
  const page = Math.max(1, Number.parseInt(searchParams.get('page') || '1', 10) || 1);
  const [expanded, setExpanded] = useState<string>();
  useEffect(() => setExpanded(undefined), [filter, page, relatedEvent]);
  const narrow = useNarrowEventList();
  const openEvidence = useOpenEvidence();
  const query = useQuery({
    queryKey: ['alerts', status, focus, page, relatedEvent],
    queryFn: ({ signal }) => api.get<unknown, { total: number; items: AlertRow[] }>('/alerts', {
      params: { page_size: pageSize, page, status, focus, related_event: relatedEvent }, signal,
    }),
    // A pending alert can reach one hour without a new WebSocket event.
    refetchInterval: focus === 'aging' ? 30_000 : false,
  });
  const total = query.data?.total ?? 0;
  const items = query.data?.items || [];
  useEffect(() => {
    if (searchParams.has('focus') && !focus) {
      const next = new URLSearchParams(searchParams);
      next.delete('focus');
      setSearchParams(next, { replace: true });
      return;
    }
    // Realtime alerts may move the last page while a shared event is open.
    if (!query.isSuccess || searchParams.has('event_id')) return;
    const lastPage = Math.max(1, Math.ceil(total / pageSize));
    if (page > lastPage) setSearchParams(queueParams(filter, lastPage, relatedEvent), { replace: true });
  }, [query.isSuccess, total, page, filter, focus, relatedEvent, searchParams, setSearchParams]);
  const ack = useMutation({
    mutationFn: (id: string) => api.put(`/alerts/${encodeURIComponent(id)}/ack`),
    onError: (error) => Message.error(errorMessage(error)),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['alerts'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
    },
  });
  const actions = (row: AlertRow) => {
    const id = row.event_id;
    return <div className="alert-row-actions">
      {id?.trim()
        ? <Button type="text" icon={<IconEye />} onClick={() => openEvidence(id)}>查看证据</Button>
        : <Typography.Text type="secondary">未关联事件</Typography.Text>}
      {row.status === 'new' && canAck && <Button type="text" className="alert-ack" icon={<IconCheckCircle />} loading={ack.isPending && ack.variables === row.id} onClick={() => ack.mutate(row.id)}>确认</Button>}
    </div>;
  };
  const description = (row: AlertRow) => <div className="alert-message">
    <button type="button" className="alert-title" aria-expanded={expanded === row.id}
      aria-controls={expanded === row.id ? 'alert-context' : undefined}
      title={expanded === row.id ? '收起告警详情' : '查看关联规则和通知投递'}
      onClick={() => setExpanded(expanded === row.id ? undefined : row.id)}>
      <IconRight aria-hidden />{row.title || '未命名告警'}
    </button>
    {row.description && <Typography.Text type="secondary">{row.description}</Typography.Text>}
  </div>;
  const openIncidents = (id?: string) => {
    const next = queueParams(filter, page > 1 ? page : undefined, relatedEvent);
    if (id) next.set('relate', id);
    else next.set('incidents', '1');
    setSearchParams(next);
  };
  const detail = (row: AlertRow) => <>
    <AlertContext alertID={row.id} status={row.status} />
    {canAck && row.event_id && row.source_ip && row.service &&
      <Button className="incident-start" icon={<IconLink />} onClick={() => openIncidents(row.id)}>关联告警</Button>}
  </>;
  const source = (ip?: string) => ip ? <Typography.Text code copyable style={{ whiteSpace: 'nowrap' }}>{ip}</Typography.Text> : '未记录';
  const service = (value: string) => serviceNames.get(value) || value || '未知服务';
  const columns: any[] = [
    { title: '触发时间', dataIndex: 'created_at', render: formatTime, width: 178 },
    { title: '级别', dataIndex: 'level', width: 92, render: (value: string) => <RiskTag value={value} /> },
    { title: '告警内容', render: (_: unknown, row: AlertRow) => description(row) },
    { title: '来源 IP', dataIndex: 'source_ip', width: 190, render: source },
    { title: '服务', dataIndex: 'service', width: 145, render: service },
    { title: '状态', dataIndex: 'status', width: 90, render: statusLabel },
    { title: '操作', width: canAck && status !== 'acked' ? 205 : 132, fixed: 'right', render: (_: unknown, row: AlertRow) => actions(row) },
  ];
  const pagination = {
    pageSize, current: page, total, simple: narrow,
    onChange: (next: number) => setSearchParams(queueParams(filter, next, relatedEvent)),
  };
  const emptyText = query.isError ? '告警暂不可用' : filter || relatedEvent ? '当前筛选条件下暂无告警' : '暂无告警';
  const emptyElement = (
    <Empty
      description={
        <Space direction="vertical" size={8} align="center">
          <span>{emptyText}</span>
          {(filter || relatedEvent) && <Button size="small" onClick={() => setSearchParams(queueParams(''))}>查看全部告警</Button>}
        </Space>
      }
    />
  );
  return <>
    <PageHeader title="告警中心" description="查看并确认规则命中的安全告警，核对原始请求证据与通知记录。" extra={
      <div className="incident-controls">
        <Button icon={<IconFolder />} onClick={() => openIncidents()}>调查工单</Button>
        <Select aria-label="告警状态" allowClear={false} style={{ width: 200 }} value={filter}
          onChange={(value) => setSearchParams(queueParams(value, undefined, relatedEvent))} options={statusOptions} />
      </div>
    } />
    <Tabs activeTab={activeTab} onChange={onSwitchTab} className="view-tabs">
      <Tabs.TabPane key="queue" title="告警列表" />
      <Tabs.TabPane key="episodes" title="攻击事件" />
      <Tabs.TabPane key="mitre" title={<span data-tour="alerts-mitre">ATT&CK 矩阵</span>} />
    </Tabs>
    {relatedEvent && <Alert style={{ marginBottom: 16 }} content="仅显示此交互步骤触发的告警"
      action={<Button size="mini" type="text" onClick={() => setSearchParams(queueParams(''))}>查看全部告警</Button>} />}
    {query.isError && <Alert type="warning" content="告警查询暂不可用，请稍后重试。" style={{ marginBottom: 16 }} />}
    <div className="table-panel alert-queue">
      {narrow ? <Spin block loading={query.isLoading}>
        {items.map((row) => <article key={row.id} className="evidence-list-row">
          <div className="evidence-row-head"><RiskTag value={row.level} /><time>{formatTime(row.created_at)}</time>{statusLabel(row.status)}</div>
          {description(row)}
          <div className="evidence-row-origin">{source(row.source_ip)}<span>{service(row.service)}</span></div>
          {actions(row)}
          {expanded === row.id && detail(row)}
        </article>)}
        {!query.isLoading && !items.length && emptyElement}
        {total > pageSize && <div className="table-pagination"><Pagination {...pagination} /></div>}
      </Spin> : <Table rowKey="id" loading={query.isLoading} data={items} columns={columns} pagination={pagination} noDataElement={emptyElement} scroll={{ x: 1100 }}
        components={tableComponents} expandedRowKeys={expanded ? [expanded] : []} expandedRowRender={detail} />}
    </div>
  </>;
}
