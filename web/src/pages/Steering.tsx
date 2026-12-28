import { lazy, Suspense, useMemo, useState } from 'react';
import { Alert, Button, Empty, Message, Select, Space, Spin, Table, Tabs, Tag, Typography } from '@arco-design/web-react';
import { IconRefresh } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import NetworkDomainsDrawer from '../components/NetworkDomainsDrawer';
import PageHeader from '../components/PageHeader';
import { useNetworkDomains } from '../domains';
import { useAuth } from '../store';
import './steering.css';

const SteeringDarkIPTab = lazy(() => import('../components/SteeringDarkIPTab'));
const SteeringResponseTab = lazy(() => import('../components/SteeringResponseTab'));
const SteeringWafTab = lazy(() => import('../components/SteeringWafTab'));

type SteeringSummary = {
  network_domains: number;
  traction: { enabled_connectors: number; kill_switch_connectors: number; enabled_policies: number; active_leases: number };
  dark_ip: { enabled_devices: number; candidate_leases: number; active_leases: number; conflict_yielded_leases: number };
  bgp?: { total_peers: number; established_peers: number; error_peers: number; announced_prefixes: number };
  deliveries: { pending: number; failed: number };
  observed_at?: string;
};

const deliveryStatusMeta: Record<string, [string, string]> = {
  sent: ['已送达', 'green'],
  pending: ['待投递', 'arcoblue'],
  sending: ['投递中', 'blue'],
  retrying: ['重试中', 'orange'],
  failed: ['投递失败', 'red'],
  superseded: ['已替代', 'gray'],
  skipped: ['已跳过', 'gray'],
};

export default function Steering() {
  const role = useAuth((s) => s.user?.role);
  const canOperate = role === 'admin' || role === 'operator';
  const client = useQueryClient();
  const [params, setParams] = useSearchParams();
  const tabParam = params.get('tab');
  const activeTab = tabParam === 'darkip' || tabParam === 'deliveries' || tabParam === 'response' ? tabParam : 'waf';
  const domainFilter = params.get('domain') || '';
  const [deliveryFilter, setDeliveryFilter] = useState('');

  const { domainMap, hasMultiDomain, options: domainOptions } = useNetworkDomains();
  const summary = useQuery<SteeringSummary>({
    queryKey: ['steering', 'summary'],
    queryFn: ({ signal }) => api.get('/steering/summary', { signal }),
    refetchInterval: 30_000,
    retry: false,
  });
  const activeResponse = useQuery<any>({
    queryKey: ['response-leases', 'summary-count', domainFilter],
    queryFn: ({ signal }) => api.get('/response/leases', {
      params: { network_domain_id: domainFilter || undefined, status: 'active', page: 1, page_size: 1 },
      signal,
    }),
    refetchInterval: 30_000,
    retry: false,
  });
  const responsePolicies = useQuery<any>({
    queryKey: ['response-policies', 'summary-count', domainFilter],
    queryFn: ({ signal }) => api.get('/response/policies', {
      params: { network_domain_id: domainFilter || undefined, page_size: 100 },
      signal,
    }),
    refetchInterval: 30_000,
    retry: false,
  });

  const deliveries = useQuery<any>({
    queryKey: ['steering', 'deliveries', deliveryFilter],
    queryFn: ({ signal }) => api.get('/steering/deliveries', {
      params: { connector_type: deliveryFilter || undefined }, signal,
    }),
    enabled: activeTab === 'deliveries',
  });

  const retryDelivery = useMutation({
    mutationFn: (id: string) => api.post(`/steering/deliveries/${encodeURIComponent(id)}/retry`),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['steering'] });
      Message.success('已重新加入投递队列');
    },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const serverNow = useMemo(() => {
    const observed = Date.parse(summary.data?.observed_at || '');
    return Number.isFinite(observed) && summary.dataUpdatedAt
      ? observed + Math.max(0, Date.now() - summary.dataUpdatedAt)
      : Date.now();
  }, [summary.data?.observed_at, summary.dataUpdatedAt]);

  const setTab = (next: string, view?: string) => {
    const updated = new URLSearchParams(params);
    if (next === 'waf') updated.delete('tab');
    else updated.set('tab', next);
    if (next === 'response' && view) updated.set('view', view);
    else updated.delete('view');
    setParams(updated, { replace: true });
  };

  const setDomain = (next?: string) => {
    const updated = new URLSearchParams(params);
    if (next) updated.set('domain', next);
    else updated.delete('domain');
    setParams(updated, { replace: true });
  };

  const s = summary.data;
  const policyList: any[] = Array.isArray(responsePolicies.data)
    ? responsePolicies.data
    : (responsePolicies.data?.items || []);
  const enabledPoliciesCount = policyList.filter((p) => p?.enabled !== false).length;
  const policyTotalCount = Array.isArray(responsePolicies.data)
    ? responsePolicies.data.length
    : (responsePolicies.data?.total ?? policyList.length);
  const deliveryItems: any[] = deliveries.data?.items || (Array.isArray(deliveries.data) ? deliveries.data : []);
  const deliveryColumns: any[] = [
    { title: '通道类型', width: 130, render: (_: unknown, r: any) => <Tag>{r.connector_type === 'netdevice' ? '网络设备' : 'WAF 牵引'}</Tag> },
    { title: '关联租约', width: 220, render: (_: unknown, r: any) => <Typography.Text code>{r.lease_id || '—'}</Typography.Text> },
    { title: '状态', width: 110, render: (_: unknown, r: any) => {
      const [label, color] = deliveryStatusMeta[r.status] || [r.status || '未知', 'gray'];
      return <Tag color={color}>{label}</Tag>;
    } },
    { title: '尝试次数', dataIndex: 'attempt', width: 90, render: (v: number) => `${Number(v || 0)} 次` },
    { title: '详情 / 错误', render: (_: unknown, r: any) => <Typography.Text type={r.last_error ? 'error' : 'secondary'}>{r.last_error || '—'}</Typography.Text> },
    { title: '创建时间', dataIndex: 'created_at', width: 175, render: formatTime },
    ...(canOperate ? [{
      title: '操作', width: 90, fixed: 'right', render: (_: unknown, r: any) => (r.status === 'failed' || r.status === 'skipped')
        ? <Button size="mini" type="text" onClick={() => retryDelivery.mutate(r.id)}>重试</Button>
        : <Typography.Text type="secondary">—</Typography.Text>,
    }] : []),
  ];

  return <div className="steering-page">
    <PageHeader
      title={activeTab === 'response' ? '封禁与响应' : '流量牵引'}
      description={activeTab === 'response' ? '对高危攻击源执行限时入站封禁、连接限速或自动抓包，受保护地址自动豁免。' : '管理 WAF 攻击引流、空闲 IP 引流与网络设备下发回执。'}
      extra={<Space wrap>
        {hasMultiDomain && <Select allowClear placeholder="全部网络域" aria-label="按网络域筛选" style={{ width: 175 }}
          value={domainFilter || undefined} options={domainOptions} onChange={setDomain} />}
        <NetworkDomainsDrawer buttonText="网络域与保护地址" />
        <Button icon={<IconRefresh />} loading={summary.isFetching} onClick={() => void client.invalidateQueries({ queryKey: ['steering'] })}>刷新</Button>
      </Space>}
    />

    <div className="command-kpi-strip steering-posture-strip">
      <button type="button" className={`command-kpi-card${(s?.traction?.kill_switch_connectors ?? 0) > 0 ? ' is-alert' : ''}`} onClick={() => setTab('waf')}>
        <span>WAF 牵引</span>
        <strong>{summary.isError || !s?.traction ? '—' : s.traction.active_leases}</strong>
        <small>{s?.traction ? `${s.traction.enabled_connectors} 连接器 · ${s.traction.enabled_policies} 自动策略${s.traction.kill_switch_connectors > 0 ? ` · ${s.traction.kill_switch_connectors} 已停用` : ''}` : '正在读取'}</small>
      </button>
      <button type="button" className={`command-kpi-card${(s?.dark_ip?.conflict_yielded_leases ?? 0) > 0 ? ' is-alert' : ''}`} onClick={() => setTab('darkip')}>
        <span>空闲 IP 引流</span>
        <strong>{summary.isError || !s?.dark_ip ? '—' : s.dark_ip.active_leases}</strong>
        <small>{s?.dark_ip ? `${s.dark_ip.enabled_devices} 设备 · ${s.dark_ip.conflict_yielded_leases} 冲突让位${s.bgp && s.bgp.total_peers > 0 ? ` · BGP ${s.bgp.established_peers}/${s.bgp.total_peers} (${s.bgp.announced_prefixes} 路由)` : ''}` : '正在读取'}</small>
      </button>
      <button type="button" className="command-kpi-card is-ok" onClick={() => setTab('response', 'leases')}>
        <span>生效中处置</span>
        <strong>{activeResponse.isError ? '—' : (activeResponse.data?.total ?? '…')}</strong>
        <small>入站封禁 / 连接限速 / 自动抓包</small>
      </button>
      <button type="button" className={`command-kpi-card${(s?.deliveries?.failed ?? 0) > 0 ? ' is-alert' : ''}`} onClick={() => setTab('response', 'policies')}>
        <span>自动响应策略</span>
        <strong>{responsePolicies.isError ? '—' : responsePolicies.isPending ? '…' : `${enabledPoliciesCount}/${policyTotalCount}`}</strong>
        <small>{s?.deliveries ? `设备下发 待处理 ${s.deliveries.pending} · 失败 ${s.deliveries.failed}` : '按攻击阶段自动封禁、限速或抓包'}</small>
      </button>
    </div>

    <Tabs activeTab={activeTab} onChange={(next) => setTab(next)} className="view-tabs">
      <Tabs.TabPane key="waf" title="WAF 牵引" />
      <Tabs.TabPane key="darkip" title="空闲 IP 引流" />
      <Tabs.TabPane key="response" title="封禁与响应" />
      <Tabs.TabPane key="deliveries" title={`设备下发记录${(s?.deliveries?.failed ?? 0) > 0 ? ` (${s?.deliveries?.failed})` : ''}`} />
    </Tabs>

    {activeTab === 'waf' && (
      <Suspense fallback={<div style={{ padding: 40, textAlign: 'center' }}><Spin /></div>}>
        <SteeringWafTab
          domainFilter={domainFilter}
          hasMultiDomain={hasMultiDomain}
          domainMap={domainMap}
          domainOptions={domainOptions}
          serverNow={serverNow}
        />
      </Suspense>
    )}

    {activeTab === 'darkip' && (
      <Suspense fallback={<div style={{ padding: 40, textAlign: 'center' }}><Spin /></div>}>
        <SteeringDarkIPTab
          domainFilter={domainFilter}
          hasMultiDomain={hasMultiDomain}
          domainMap={domainMap}
          domainOptions={domainOptions}
        />
      </Suspense>
    )}

    {activeTab === 'response' && (
      <div data-tour="steering-response">
        <Suspense fallback={<div style={{ padding: 40, textAlign: 'center' }}><Spin /></div>}>
          <SteeringResponseTab
            domainFilter={domainFilter}
            hasMultiDomain={hasMultiDomain}
            domainMap={domainMap}
            domainOptions={domainOptions}
            serverNow={serverNow}
          />
        </Suspense>
      </div>
    )}

    {activeTab === 'deliveries' && <>
      <div className="steering-toolbar">
        <Select size="small" style={{ width: 150 }} value={deliveryFilter} onChange={setDeliveryFilter} options={[
          { label: '全部联动通道', value: '' },
          { label: 'WAF 牵引', value: 'traction' },
          { label: '网络设备', value: 'netdevice' },
        ]} />
      </div>
      <div className="table-panel">
        {deliveries.isError
          ? <Alert type="warning" content="投递记录暂不可用。" style={{ margin: 12 }} />
          : <Table rowKey="id" loading={deliveries.isLoading} data={deliveryItems} columns={deliveryColumns} pagination={{ pageSize: 15 }} noDataElement={
            <Empty
              description={
                <Space direction="vertical" size={8} align="center">
                  <span>{deliveryFilter ? '当前通道下暂无设备下发记录' : '暂无设备下发记录'}</span>
                  {deliveryFilter && <Button size="small" onClick={() => setDeliveryFilter('')}>查看全部通道</Button>}
                </Space>
              }
            />
          } scroll={{ x: 860 }} />}
      </div>
    </>}
  </div>;
}
