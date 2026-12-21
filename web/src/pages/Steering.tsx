import { useMemo, useState } from 'react';
import { Alert, Button, Empty, Message, Select, Space, Table, Tabs, Tag, Typography } from '@arco-design/web-react';
import { IconRefresh } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import NetworkDomainsDrawer from '../components/NetworkDomainsDrawer';
import PageHeader from '../components/PageHeader';
import SteeringDarkIPTab from '../components/SteeringDarkIPTab';
import SteeringWafTab from '../components/SteeringWafTab';
import { useNetworkDomains } from '../domains';
import { useAuth } from '../store';
import './steering.css';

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
  const activeTab = tabParam === 'darkip' || tabParam === 'deliveries' ? tabParam : 'waf';
  const domainFilter = params.get('domain') || '';
  const [deliveryFilter, setDeliveryFilter] = useState('');

  const { domainMap, hasMultiDomain, options: domainOptions } = useNetworkDomains();
  const summary = useQuery<SteeringSummary>({
    queryKey: ['steering', 'summary'],
    queryFn: ({ signal }) => api.get('/steering/summary', { signal }),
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

  const setTab = (next: string) => {
    const updated = new URLSearchParams(params);
    if (next === 'waf') updated.delete('tab');
    else updated.set('tab', next);
    setParams(updated, { replace: true });
  };

  const setDomain = (next?: string) => {
    const updated = new URLSearchParams(params);
    if (next) updated.set('domain', next);
    else updated.delete('domain');
    setParams(updated, { replace: true });
  };

  const s = summary.data;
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
      title="流量牵引"
      description="统一管理 WAF 攻击牵引、空闲 IP 迁移及网络设备联动回执"
      extra={<Space wrap>
        {hasMultiDomain && <Select allowClear placeholder="全部网络域" aria-label="按网络域筛选" style={{ width: 175 }}
          value={domainFilter || undefined} options={domainOptions} onChange={setDomain} />}
        <NetworkDomainsDrawer buttonText="网络域与保护地址" />
        <Button icon={<IconRefresh />} loading={summary.isFetching} onClick={() => void client.invalidateQueries({ queryKey: ['steering'] })}>刷新</Button>
      </Space>}
    />

    <div className="steering-summary">
      <button type="button" className={`steering-kpi${(s?.traction.kill_switch_connectors ?? 0) > 0 ? ' is-alert' : ''}`} onClick={() => setTab('waf')}>
        <span>WAF 牵引连接器</span>
        <strong>{s ? s.traction.enabled_connectors : '—'}</strong>
        <small>{s ? `${s.traction.enabled_policies} 条策略${s.traction.kill_switch_connectors > 0 ? ` · ${s.traction.kill_switch_connectors} 个熔断中` : ''}` : '正在读取'}</small>
      </button>
      <button type="button" className="steering-kpi" onClick={() => setTab('waf')}>
        <span>WAF 生效租约</span>
        <strong>{s ? s.traction.active_leases : '—'}</strong>
        <small>含自动策略与手动牵引</small>
      </button>
      <button type="button" className={`steering-kpi${(s?.dark_ip.conflict_yielded_leases ?? 0) > 0 ? ' is-alert' : ''}`} onClick={() => setTab('darkip')}>
        <span>空闲 IP 迁移</span>
        <strong>{s ? s.dark_ip.active_leases : '—'}</strong>
        <small>{s ? `${s.dark_ip.enabled_devices} 台设备 · ${s.dark_ip.candidate_leases} 待下发 · ${s.dark_ip.conflict_yielded_leases} 冲突让位${s.bgp && s.bgp.total_peers > 0 ? ` · BGP ${s.bgp.established_peers}/${s.bgp.total_peers} (${s.bgp.announced_prefixes} /32)` : ''}` : '正在读取'}</small>
      </button>
      <button type="button" className={`steering-kpi${(s?.deliveries.failed ?? 0) > 0 ? ' is-alert' : ''}`} onClick={() => setTab('deliveries')}>
        <span>联动投递回执</span>
        <strong>{s ? s.deliveries.failed : '—'}</strong>
        <small>{s ? `失败 ${s.deliveries.failed} · 待投递 ${s.deliveries.pending}` : '正在读取'}</small>
      </button>
    </div>

    <Tabs activeTab={activeTab} onChange={setTab} className="view-tabs">
      <Tabs.TabPane key="waf" title="WAF 牵引" />
      <Tabs.TabPane key="darkip" title="空闲 IP 迁移" />
      <Tabs.TabPane key="deliveries" title="联动投递" />
    </Tabs>

    {activeTab === 'waf' && <SteeringWafTab
      domainFilter={domainFilter}
      hasMultiDomain={hasMultiDomain}
      domainMap={domainMap}
      domainOptions={domainOptions}
      serverNow={serverNow}
    />}

    {activeTab === 'darkip' && <SteeringDarkIPTab
      domainFilter={domainFilter}
      hasMultiDomain={hasMultiDomain}
      domainMap={domainMap}
      domainOptions={domainOptions}
    />}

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
          : <Table rowKey="id" loading={deliveries.isLoading} data={deliveryItems} columns={deliveryColumns} pagination={{ pageSize: 15 }} noDataElement={<Empty description="暂无联动投递记录" />} scroll={{ x: 860 }} />}
      </div>
    </>}
  </div>;
}
