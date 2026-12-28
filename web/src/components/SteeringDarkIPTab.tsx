import { useState } from 'react';
import {
  Alert, Button, Checkbox, Drawer, Empty, Form, Input, InputNumber, Message, Modal,
  Popconfirm, Select, Space, Switch, Table, Tag, Tooltip, Typography,
} from '@arco-design/web-react';
import { IconCheckCircle, IconCode, IconCopy, IconDelete, IconEdit, IconPlus, IconSearch } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, errorCode, errorMessage } from '../api';
import { DEFAULT_DOMAIN_ID, domainLabel, type NetworkDomain } from '../domains';
import { copyText } from '../presentation';
import { useAuth } from '../store';
import SteeringBgpPanel from './SteeringBgpPanel';

type SubView = 'leases' | 'devices' | 'bgp';

const vendorLabels: Record<string, string> = {
  huawei_vrp: '华为 VRP',
  h3c_comware: 'H3C Comware',
  cisco_ios_xe: 'Cisco IOS-XE',
  vyos_frr: 'VyOS / FRR',
  linux_pbr: 'Linux iproute2 PBR',
};
const modeLabels: Record<string, string> = {
  l3_sinkhole_route: 'L3 黑洞路由',
  l3_pbr: 'L3 策略路由 (PBR)',
  l2_guarded_claim: 'L2 空闲声明',
};
const leaseStatusMeta: Record<string, [string, string]> = {
  candidate: ['待确认下发', 'arcoblue'],
  active: ['引流生效中', 'green'],
  conflict_yielded: ['冲突已让位', 'orange'],
  revoked: ['已撤销', 'gray'],
  expired: ['已过期', 'gray'],
};
const nodeSyncMeta: Record<string, [string, string]> = {
  synced: ['节点已生效', 'green'],
  pending: ['等待节点同步', 'arcoblue'],
  error: ['节点执行失败', 'red'],
};
const deviceReceiptMeta: Record<string, [string, string]> = {
  pending: ['待确认设备下发', 'orange'],
  applied: ['设备已下发', 'green'],
  rollback_pending: ['待确认回滚', 'orange'],
  rolled_back: ['设备已回滚', 'gray'],
  error: ['设备回执异常', 'red'],
};
const excludedReasonLabels: Record<string, string> = {
  protected_address: '受保护关键地址',
  known_active_asset: '已知活跃资产',
  passively_observed_host: '被动观测活跃主机',
  coverage_business_ip: '业务覆盖授权 IP',
  node_interface_ip: '节点已有网卡地址',
  server_control_ip: 'Server 控制面地址',
  trusted_proxy: '可信 WAF 代理地址',
  active_darkip_lease: '已有引流租约',
  reserved_non_unicast: '保留/非单播地址',
  network_or_broadcast: '网络/广播地址',
};

function normalizePreviewCIDR(raw: string): string {
  const text = raw.trim();
  if (!text || text.includes('/')) return text;
  if (text.includes(':')) return `${text}/128`;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(text)) return `${text}/32`;
  return text;
}

export default function SteeringDarkIPTab({ domainFilter, hasMultiDomain, domainMap, domainOptions }: {
  domainFilter: string;
  hasMultiDomain: boolean;
  domainMap: Map<string, NetworkDomain>;
  domainOptions: { label: string; value: string }[];
}) {
  const role = useAuth((s) => s.user?.role);
  const isAdmin = role === 'admin';
  const canOperate = isAdmin || role === 'operator';
  const client = useQueryClient();

  const [view, setView] = useState<SubView>('leases');
  const [statusFilter, setStatusFilter] = useState('');
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewDomain, setPreviewDomain] = useState(domainFilter || DEFAULT_DOMAIN_ID);
  const [previewCIDR, setPreviewCIDR] = useState('');
  const [previewResult, setPreviewResult] = useState<any>(null);
  const [selectedIPs, setSelectedIPs] = useState<string[]>([]);
  const [cmdLease, setCmdLease] = useState<any>(null);
  const [cmdVendor, setCmdVendor] = useState<string>('huawei_vrp');
  const [receiptNote, setReceiptNote] = useState('');
  const [deviceVisible, setDeviceVisible] = useState(false);
  const [editingDevice, setEditingDevice] = useState<any>(null);

  const [leaseForm] = Form.useForm();
  const catchAllEnabled = Form.useWatch('catch_all_ports', leaseForm) === true;
  const [deviceForm] = Form.useForm();
  const connectorMode = Form.useWatch('connector_mode', deviceForm);

  const devices = useQuery<any>({
    queryKey: ['steering', 'darkip-devices', domainFilter],
    queryFn: ({ signal }) => api.get('/steering/dark-ip/devices', { params: { network_domain_id: domainFilter || undefined }, signal }),
  });
  const leases = useQuery<any>({
    queryKey: ['steering', 'darkip-leases', domainFilter, statusFilter],
    queryFn: ({ signal }) => api.get('/steering/dark-ip/leases', {
      params: { network_domain_id: domainFilter || undefined, status: statusFilter || undefined }, signal,
    }),
  });
  const nodes = useQuery<any>({
    queryKey: ['nodes', 'darkip-targets'],
    queryFn: ({ signal }) => api.get('/nodes', { params: { page: 1, page_size: 200 }, signal }),
    enabled: previewOpen,
  });
  const commands = useQuery<any>({
    queryKey: ['steering', 'darkip-commands', cmdLease?.id, cmdVendor],
    queryFn: ({ signal }) => api.get(`/steering/dark-ip/leases/${encodeURIComponent(cmdLease.id)}/commands`, {
      params: { vendor: cmdVendor }, signal,
    }),
    enabled: Boolean(cmdLease?.id),
    retry: false,
  });

  const deviceItems: any[] = devices.data?.items || (Array.isArray(devices.data) ? devices.data : []);
  const leaseItems: any[] = leases.data?.items || (Array.isArray(leases.data) ? leases.data : []);
  const nodeOptions = ((nodes.data?.items || []) as any[])
    .filter((n) => n.status !== 'revoked' && n.status !== 'quarantined')
    .map((n) => ({
      label: `${n.name} (${n.ip || '未上报'})${Array.isArray(n.capabilities) && n.capabilities.includes('darkip.l3_sinkhole') ? '' : ' · 需确认能力'}`,
      value: n.id,
    }));

  const invalidateAll = () => {
    void client.invalidateQueries({ queryKey: ['steering'] });
    void client.invalidateQueries({ queryKey: ['nodes'] });
  };

  const runPreview = useMutation({
    mutationFn: async () => {
      const cidr = normalizePreviewCIDR(previewCIDR);
      if (!cidr) throw new Error('请输入待评估 CIDR 网段或单机 IP（支持 IPv4 与 IPv6 /128）');
      return api.post('/steering/dark-ip/candidates:preview', {
        network_domain_id: previewDomain || DEFAULT_DOMAIN_ID,
        cidr,
      });
    },
    onSuccess: (res: any) => {
      setPreviewResult(res);
      setSelectedIPs((res?.candidates || []).slice(0, 8));
    },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const createLeases = useMutation({
    mutationFn: async () => {
      if (!selectedIPs.length) throw new Error('请至少选择一个候选空闲 IP');
      const v = await leaseForm.validate();
      return api.post('/steering/dark-ip/leases', {
        network_domain_id: previewDomain || DEFAULT_DOMAIN_ID,
        dark_ips: selectedIPs,
        target_node_id: v.target_node_id,
        device_id: v.device_id || undefined,
        mode: v.mode,
        interface_name: v.interface_name?.trim() || 'eth0',
        ttl_seconds: Number(v.ttl_seconds || 0),
        catch_all_ports: v.catch_all_ports === true,
        catch_all_banner: v.catch_all_ports ? (v.catch_all_banner?.trim() || '') : undefined,
      });
    },
    onSuccess: () => {
      setPreviewOpen(false);
      setPreviewResult(null);
      setSelectedIPs([]);
      leaseForm.resetFields();
      invalidateAll();
      Message.success('空闲 IP 引流已下发至节点');
    },
    onError: (e) => {
      if (errorCode(e) === 'PROTECTED_ADDRESS') {
        Message.error('所选地址包含受保护资产或节点自身地址，已阻止引流');
      } else {
        Message.error(errorMessage(e));
      }
    },
  });

  const confirmReceipt = useMutation({
    mutationFn: async ({ leaseID, action, digest }: { leaseID: string; action: 'applied' | 'rolled_back'; digest: string }) => {
      return api.post(`/steering/dark-ip/leases/${encodeURIComponent(leaseID)}/receipt`, {
        action,
        digest,
        note: receiptNote.trim() || undefined,
      });
    },
    onSuccess: (_, vars) => {
      setReceiptNote('');
      invalidateAll();
      void commands.refetch();
      Message.success(vars.action === 'applied' ? '已确认网络设备下发回执' : '已确认网络设备回滚回执');
      setCmdLease(null);
    },
    onError: (e) => {
      if (errorCode(e) === 'DIGEST_MISMATCH') {
        Message.error('命令摘要不一致，请重新获取最新路由命令后再确认');
      } else {
        Message.error(errorMessage(e));
      }
    },
  });

  const revokeLease = useMutation({
    mutationFn: (id: string) => api.post(`/steering/dark-ip/leases/${encodeURIComponent(id)}/revoke`, { reason: '控制台人工撤销引流' }),
    onSuccess: () => { invalidateAll(); Message.success('引流已撤销，节点路由与地址绑定已清理'); },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const saveDevice = useMutation({
    mutationFn: async () => {
      const v = await deviceForm.validate();
      const payload = {
        name: v.name.trim(),
        network_domain_id: v.network_domain_id || DEFAULT_DOMAIN_ID,
        vendor: v.vendor,
        mode: v.mode,
        enabled: v.enabled !== false,
        connector_mode: v.connector_mode,
        config: v.connector_mode === 'webhook' ? {
          url: v.webhook_url?.trim() || '',
          secret: v.webhook_secret?.trim() || '',
        } : undefined,
        device_meta: {
          vrf: v.vrf?.trim() || '',
          ingress_interface: v.ingress_interface?.trim() || '',
          acl_id: v.acl_id?.trim() || '',
          policy_name: v.policy_name?.trim() || 'HONEYNET_PBR',
          route_table_id: Number(v.route_table_id || 58900),
          rule_priority: Number(v.rule_priority || 18900),
          route_tag: Number(v.route_tag || 58900),
        },
        revision: editingDevice?.revision,
      };
      if (editingDevice) return api.put(`/steering/dark-ip/devices/${encodeURIComponent(editingDevice.id)}`, payload);
      return api.post('/steering/dark-ip/devices', payload);
    },
    onSuccess: () => {
      setDeviceVisible(false);
      setEditingDevice(null);
      deviceForm.resetFields();
      invalidateAll();
      Message.success(editingDevice ? '网络设备配置已保存' : '网络设备已添加');
    },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const deleteDevice = useMutation({
    mutationFn: (row: any) => api.delete(`/steering/dark-ip/devices/${encodeURIComponent(row.id)}`, { params: { revision: row.revision } }),
    onSuccess: () => { invalidateAll(); Message.success('网络设备已删除'); },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const testDevice = useMutation({
    mutationFn: (id: string) => api.post(`/steering/dark-ip/devices/${encodeURIComponent(id)}/test`),
    onSuccess: () => Message.success('设备联动检查通过'),
    onError: (e) => Message.error(errorMessage(e)),
  });

  const openDeviceModal = (row?: any) => {
    setEditingDevice(row || null);
    deviceForm.setFieldsValue(row ? {
      name: row.name,
      network_domain_id: row.network_domain_id || DEFAULT_DOMAIN_ID,
      vendor: row.vendor,
      mode: row.mode,
      enabled: row.enabled,
      connector_mode: row.connector_mode || 'manual',
      webhook_url: row.config?.url === '********' ? '' : (row.config?.url || ''),
      webhook_secret: '',
      vrf: row.device_meta?.vrf || '',
      ingress_interface: row.device_meta?.ingress_interface || '',
      acl_id: row.device_meta?.acl_id || '',
      policy_name: row.device_meta?.policy_name || 'HONEYNET_PBR',
      route_table_id: row.device_meta?.route_table_id || 58900,
      rule_priority: row.device_meta?.rule_priority || 18900,
      route_tag: row.device_meta?.route_tag || 58900,
    } : {
      name: '',
      network_domain_id: domainFilter || DEFAULT_DOMAIN_ID,
      vendor: 'huawei_vrp',
      mode: 'l3_sinkhole_route',
      enabled: true,
      connector_mode: 'manual',
      webhook_url: '',
      webhook_secret: '',
      policy_name: 'HONEYNET_PBR',
      route_table_id: 58900,
      rule_priority: 18900,
      route_tag: 58900,
    });
    setDeviceVisible(true);
  };

  const openCommands = (lease: any) => {
    const linked = deviceItems.find((d) => d.id === lease.device_id);
    setCmdVendor(linked?.vendor || 'huawei_vrp');
    setReceiptNote('');
    setCmdLease(lease);
  };

  const leaseColumns: any[] = [
    { title: '空闲 IP', width: 190, render: (_: unknown, r: any) => <div className="entity-cell">
      <Typography.Text code copyable>{r.dark_ip}</Typography.Text>
      {hasMultiDomain && <Typography.Text type="secondary">{domainLabel(r.network_domain_id, r.network_domain_name, domainMap)}</Typography.Text>}
    </div> },
    { title: '承接节点 / 模式', render: (_: unknown, r: any) => <div className="entity-cell">
      <Typography.Text bold>{r.target_node_name || r.target_node_id}</Typography.Text>
      <Typography.Text type="secondary">{modeLabels[r.mode] || r.mode}{r.interface_name ? ` · ${r.interface_name}` : ''}{r.next_hop_ip ? ` · 下一跳 ${r.next_hop_ip}` : ''}</Typography.Text>
      {r.catch_all_ports && <Tag size="small" color="purple">全端口应答</Tag>}
    </div> },
    { title: '节点回执', width: 145, render: (_: unknown, r: any) => {
      const [label, color] = nodeSyncMeta[r.node_sync_status] || ['待同步', 'gray'];
      return <div className="entity-cell">
        <Tag size="small" color={color}>{label}</Tag>
        {r.node_applied_revision > 0 && <Typography.Text type="secondary">v{r.node_applied_revision}</Typography.Text>}
      </div>;
    } },
    { title: '设备联动回执', width: 155, render: (_: unknown, r: any) => {
      const [label, color] = deviceReceiptMeta[r.device_receipt_status] || [r.device_receipt_status || '未记录', 'gray'];
      return <Tooltip content={r.device_receipt_note || r.device_receipt_at || label}>
        <Tag size="small" color={color}>{label}</Tag>
      </Tooltip>;
    } },
    { title: '状态', width: 125, render: (_: unknown, r: any) => {
      const [label, color] = leaseStatusMeta[r.status] || [r.status || '未知', 'gray'];
      return <div className="entity-cell">
        <Tag color={color}>{label}</Tag>
        {r.yield_reason && <Typography.Text type="secondary">{r.yield_reason}</Typography.Text>}
      </div>;
    } },
    ...(canOperate ? [{
      title: '操作', width: 195, fixed: 'right', render: (_: unknown, r: any) => <Space size={4}>
        <Button size="mini" type="text" icon={<IconCode />} onClick={() => openCommands(r)}>路由与回执</Button>
        {['active', 'candidate'].includes(r.status) && <Popconfirm title={`确认撤销 ${r.dark_ip} 引流？`} onOk={() => revokeLease.mutate(r.id)}>
          <Button size="mini" type="text" status="danger">撤销</Button>
        </Popconfirm>}
      </Space>,
    }] : []),
  ];

  const deviceColumns: any[] = [
    { title: '设备名称', render: (_: unknown, r: any) => <div className="entity-cell">
      <Typography.Text bold>{r.name}</Typography.Text>
      {hasMultiDomain && <Typography.Text type="secondary">{domainLabel(r.network_domain_id, r.network_domain_name, domainMap)}</Typography.Text>}
    </div> },
    { title: '平台语法', width: 150, render: (_: unknown, r: any) => <Tag>{vendorLabels[r.vendor] || r.vendor}</Tag> },
    { title: '牵引方式', width: 155, render: (_: unknown, r: any) => modeLabels[r.mode] || r.mode },
    { title: '接口 / 策略', render: (_: unknown, r: any) => <Typography.Text type="secondary">
      {[r.device_meta?.vrf && `VRF ${r.device_meta.vrf}`, r.device_meta?.ingress_interface, r.device_meta?.policy_name].filter(Boolean).join(' · ') || '默认参数'}
    </Typography.Text> },
    { title: '状态', width: 90, render: (_: unknown, r: any) => <Tag color={r.enabled ? 'green' : 'gray'}>{r.enabled ? '启用' : '停用'}</Tag> },
    ...(isAdmin ? [{
      title: '操作', width: 170, fixed: 'right', render: (_: unknown, r: any) => <Space size={4}>
        <Button size="mini" type="text" onClick={() => testDevice.mutate(r.id)}>测试</Button>
        <Button size="mini" type="text" icon={<IconEdit />} onClick={() => openDeviceModal(r)}>编辑</Button>
        <Popconfirm title="确认删除此网络设备配置？" onOk={() => deleteDevice.mutate(r)}>
          <Button size="mini" type="text" status="danger" aria-label="删除设备" icon={<IconDelete />} />
        </Popconfirm>
      </Space>,
    }] : []),
  ];

  const viewSelector = <div className="steering-seg" role="group" aria-label="空闲 IP 引流视图">
    <button type="button" aria-pressed={view === 'leases'} onClick={() => setView('leases')}>引流租约（{leaseItems.length}）</button>
    <button type="button" aria-pressed={view === 'devices'} onClick={() => setView('devices')}>网络设备（{deviceItems.length}）</button>
    <button type="button" aria-pressed={view === 'bgp'} onClick={() => setView('bgp')}>BGP 路由宣告</button>
  </div>;

  return <>
    {view === 'bgp' ? <SteeringBgpPanel
      domainFilter={domainFilter}
      hasMultiDomain={hasMultiDomain}
      domainMap={domainMap}
      domainOptions={domainOptions}
      viewSelector={viewSelector}
    /> : <>
      <div className="steering-toolbar">
        {viewSelector}
        <Space wrap>
          {view === 'leases' && <>
            <Select size="small" style={{ width: 135 }} value={statusFilter} onChange={setStatusFilter} options={[
              { label: '全部状态', value: '' },
              { label: '引流生效中', value: 'active' },
              { label: '待确认下发', value: 'candidate' },
              { label: '冲突已让位', value: 'conflict_yielded' },
              { label: '已撤销', value: 'revoked' },
            ]} />
            {canOperate && <Button size="small" type="primary" icon={<IconSearch />} onClick={() => {
              setPreviewDomain(domainFilter || DEFAULT_DOMAIN_ID);
              setPreviewResult(null);
              setSelectedIPs([]);
              setPreviewOpen(true);
            }}>空闲 IP 候选测算</Button>}
          </>}
          {view === 'devices' && isAdmin && <Button size="small" type="primary" icon={<IconPlus />} onClick={() => openDeviceModal()}>添加网络设备</Button>}
        </Space>
      </div>

      <div className="table-panel">
        {view === 'leases' && (leases.isError
          ? <Alert type="warning" content="空闲 IP 引流列表暂不可用。" style={{ margin: 12 }} />
          : <Table rowKey="id" loading={leases.isLoading} data={leaseItems} columns={leaseColumns} pagination={{ pageSize: 15 }} noDataElement={
            <Empty
              description={
                <Space direction="vertical" size={8} align="center">
                  <span>{statusFilter ? '当前筛选状态下暂无空闲 IP 引流' : '暂无空闲 IP 引流'}</span>
                  <Space wrap>
                    {statusFilter && <Button size="small" onClick={() => setStatusFilter('')}>清除筛选</Button>}
                    {canOperate && (
                      <Button size="small" type="primary" icon={<IconSearch />} onClick={() => {
                        setPreviewDomain(domainFilter || DEFAULT_DOMAIN_ID);
                        setPreviewResult(null);
                        setSelectedIPs([]);
                        setPreviewOpen(true);
                      }}>
                        空闲 IP 候选测算
                      </Button>
                    )}
                  </Space>
                </Space>
              }
            />
          } scroll={{ x: 960 }} />)}
        {view === 'devices' && (devices.isError
          ? <Alert type="warning" content="网络设备配置暂不可用。" style={{ margin: 12 }} />
          : <Table rowKey="id" loading={devices.isLoading} data={deviceItems} columns={deviceColumns} pagination={false} noDataElement={
            <Empty
              description={
                <Space direction="vertical" size={8} align="center">
                  <span>暂无网络设备模板，不影响直接生成多厂商 PBR/黑洞路由命令</span>
                  {isAdmin && (
                    <Button size="small" type="primary" icon={<IconPlus />} onClick={() => openDeviceModal()}>
                      添加网络设备
                    </Button>
                  )}
                </Space>
              }
            />
          } scroll={{ x: 860 }} />)}
      </div>
    </>}

    <Drawer
      title="空闲 IP 候选测算"
      width={620}
      visible={previewOpen}
      footer={
        selectedIPs.length > 0 ? (
          <Space style={{ width: '100%', justifyContent: 'flex-end' }}>
            <Button onClick={() => setPreviewOpen(false)}>取消</Button>
            <Button type="primary" loading={createLeases.isPending} onClick={() => createLeases.mutate()}>
              下发 {selectedIPs.length} 个空闲 IP 至承接节点
            </Button>
          </Space>
        ) : (
          <Button onClick={() => setPreviewOpen(false)}>关闭</Button>
        )
      }
      onCancel={() => setPreviewOpen(false)}
      unmountOnExit
    >
      <Alert type="info" style={{ marginBottom: 14 }} content="系统仅基于网络域受保护地址、已导入活跃资产台账、节点网卡和现有租约做离线差集计算，绝不主动扫描网段。" />
      <Space wrap style={{ width: '100%', marginBottom: 12 }}>
        {hasMultiDomain && <Select style={{ minWidth: 260, flex: '1 1 260px' }} value={previewDomain} options={domainOptions} onChange={setPreviewDomain} />}
        <Input style={{ width: 220, flex: '1 1 200px' }} placeholder="目标网段 CIDR，如 192.0.2.0/28" value={previewCIDR} onChange={setPreviewCIDR} />
        <Button type="primary" loading={runPreview.isPending} onClick={() => runPreview.mutate()}>计算候选</Button>
      </Space>

      {previewResult && <>
        <Typography.Text bold>可用候选 IP（{previewResult.candidates?.length || 0}）</Typography.Text>
        {previewResult.candidates?.length ? <Checkbox.Group value={selectedIPs} onChange={(vals) => setSelectedIPs(vals as string[])} className="steering-candidate-grid">
          {previewResult.candidates.map((ip: string) => <Checkbox key={ip} value={ip}><code>{ip}</code></Checkbox>)}
        </Checkbox.Group> : <Empty description="该网段内没有可用于引流的空闲 IP" />}

        {previewResult.excluded?.length > 0 && <>
          <Typography.Text type="secondary">已自动排除的受保护 / 在网地址（{previewResult.excluded.length}）</Typography.Text>
          <ul className="steering-excluded-list">
            {previewResult.excluded.map((item: any) => <li key={item.ip}>
              <code>{item.ip}</code>
              <Tag size="small" color="orange">{excludedReasonLabels[item.reason] || item.reason}</Tag>
            </li>)}
          </ul>
        </>}

        {selectedIPs.length > 0 && <Form form={leaseForm} layout="vertical" style={{ marginTop: 18 }}>
          <div className="steering-pair">
            <Form.Item label="承接引流 / 监听节点" field="target_node_id" rules={[{ required: true }]}><Select showSearch options={nodeOptions} /></Form.Item>
            <Form.Item label="牵引模式" field="mode" initialValue="l3_sinkhole_route" rules={[{ required: true }]}>
              <Select options={Object.entries(modeLabels).map(([value, label]) => ({ value, label }))} />
            </Form.Item>
          </div>
          <div className="steering-pair">
            <Form.Item label="关联网络设备（可选）" field="device_id"><Select allowClear options={deviceItems.map((d) => ({ label: d.name, value: d.id }))} /></Form.Item>
            <Form.Item label="绑定网卡名" field="interface_name" initialValue="eth0"><Input /></Form.Item>
          </div>
          <Form.Item label="租约期限（秒，0 为长期保持）" field="ttl_seconds" initialValue={0}><InputNumber min={0} max={2592000} style={{ width: '100%' }} /></Form.Item>
          <Form.Item label="未监听端口默认应答" field="catch_all_ports" initialValue={false} triggerPropName="checked"
            extra="对未配置蜜罐的 TCP 与常见 UDP 端口采集首包探针，避免直接暴露端口关闭特征">
            <Switch />
          </Form.Item>
          {catchAllEnabled && <Form.Item label="默认应答欢迎语（可选）" field="catch_all_banner">
            <Input maxLength={256} placeholder="例如：220 ESMTP Service Ready" />
          </Form.Item>}
        </Form>}
      </>}
    </Drawer>

    <Drawer title={`路由命令与执行回执 · ${cmdLease?.dark_ip || ''}`} width={640} visible={Boolean(cmdLease)} footer={null} onCancel={() => setCmdLease(null)} unmountOnExit>
      {cmdLease && <>
        <Space wrap style={{ marginBottom: 12 }}>
          <Typography.Text type="secondary">设备语法</Typography.Text>
          <Select style={{ width: 210 }} value={cmdVendor} onChange={setCmdVendor} options={Object.entries(vendorLabels).map(([value, label]) => ({ value, label }))} />
          {commands.data?.protected_bypass_count > 0 && <Tag color="green">已注入 {commands.data.protected_bypass_count} 条受保护地址旁路规则</Tag>}
        </Space>

        {commands.isError ? <Alert type="warning" content={errorMessage(commands.error)} /> : commands.data && <>
          <div className="steering-command-head">
            <Typography.Text bold>下发命令</Typography.Text>
            <span className="steering-digest">SHA-256: {String(commands.data.apply_digest || '').slice(0, 16)}…</span>
          </div>
          <div className="code-block">
            {commands.data.apply_commands}
            <Button type="text" icon={<IconCopy />} aria-label="复制下发命令" onClick={() => void copyText(commands.data.apply_commands, '下发命令已复制')} />
          </div>

          <div className="steering-command-head">
            <Typography.Text bold>回滚命令</Typography.Text>
            <span className="steering-digest">SHA-256: {String(commands.data.rollback_digest || '').slice(0, 16)}…</span>
          </div>
          <div className="code-block">
            {commands.data.rollback_commands}
            <Button type="text" icon={<IconCopy />} aria-label="复制回滚命令" onClick={() => void copyText(commands.data.rollback_commands, '回滚命令已复制')} />
          </div>

          {canOperate && <div className="steering-receipt-actions">
            <Typography.Text bold>提交设备执行回执（核对命令摘要）</Typography.Text>
            <Input placeholder="可选备注（如变更单号、执行窗口）" value={receiptNote} onChange={setReceiptNote} />
            <Space wrap>
              <Button type="primary" icon={<IconCheckCircle />} loading={confirmReceipt.isPending}
                onClick={() => confirmReceipt.mutate({ leaseID: cmdLease.id, action: 'applied', digest: commands.data.apply_digest })}>
                确认已下发
              </Button>
              <Button loading={confirmReceipt.isPending}
                onClick={() => confirmReceipt.mutate({ leaseID: cmdLease.id, action: 'rolled_back', digest: commands.data.rollback_digest })}>
                确认已回滚
              </Button>
            </Space>
          </div>}
        </>}
      </>}
    </Drawer>

    <Modal title={editingDevice ? '编辑网络设备' : '添加网络设备'} visible={deviceVisible} style={{ width: 640 }} onCancel={() => setDeviceVisible(false)} onOk={() => saveDevice.mutate()} confirmLoading={saveDevice.isPending}>
      <Form form={deviceForm} layout="vertical">
        <div className="steering-pair">
          <Form.Item label="设备名称" field="name" rules={[{ required: true }]}><Input placeholder="例如：核心交换机-DMZ" /></Form.Item>
          {hasMultiDomain && <Form.Item label="所属网络域" field="network_domain_id"><Select options={domainOptions} /></Form.Item>}
        </div>
        <div className="steering-pair">
          <Form.Item label="厂商 / 平台语法" field="vendor" rules={[{ required: true }]}><Select options={Object.entries(vendorLabels).map(([value, label]) => ({ value, label }))} /></Form.Item>
          <Form.Item label="默认牵引模式" field="mode" rules={[{ required: true }]}><Select options={Object.entries(modeLabels).map(([value, label]) => ({ value, label }))} /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="VRF 名称（可选）" field="vrf"><Input placeholder="vrf-dmz" /></Form.Item>
          <Form.Item label="入接口（PBR 用）" field="ingress_interface"><Input placeholder="Vlanif10" /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="PBR 策略名" field="policy_name"><Input placeholder="HONEYNET_PBR" /></Form.Item>
          <Form.Item label="ACL 编号" field="acl_id"><Input placeholder="3900" /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="PBR 路由表 ID" field="route_table_id"><InputNumber min={1} max={65299} style={{ width: '100%' }} /></Form.Item>
          <Form.Item label="策略规则优先级" field="rule_priority"><InputNumber min={1} max={32765} style={{ width: '100%' }} /></Form.Item>
        </div>
        <Form.Item label="路由标记（Route Tag）" field="route_tag"><InputNumber min={1} max={4294967295} style={{ width: '100%' }} /></Form.Item>
        <div className="steering-pair">
          <Form.Item label="联动模式" field="connector_mode"><Select options={[{ label: '人工复制与回执确认', value: 'manual' }, { label: 'Webhook 自动联动', value: 'webhook' }]} /></Form.Item>
          <Form.Item label="启用设备" field="enabled" triggerPropName="checked"><Switch /></Form.Item>
        </div>
        {connectorMode === 'webhook' && <div className="steering-pair">
          <Form.Item label="Webhook URL" field="webhook_url" rules={[{ required: !editingDevice || editingDevice.connector_mode !== 'webhook', message: '请填写设备联动 Webhook URL' }]}>
            <Input placeholder={editingDevice?.config?.url ? '留空保留原地址' : 'https://netops.example.invalid/pbr'} />
          </Form.Item>
          <Form.Item label="Webhook 签名密钥" field="webhook_secret">
            <Input.Password placeholder={editingDevice ? '留空保留原密钥' : '留空将自动生成'} />
          </Form.Item>
        </div>}
      </Form>
    </Modal>
  </>;
}
