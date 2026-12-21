import { useEffect, useState } from 'react';
import { Alert, Button, Empty, Form, Grid, Input, InputNumber, Message, Modal, Pagination, Popconfirm, Select, Space, Switch, Table, Tabs, Tag, Tooltip, Typography } from '@arco-design/web-react';
import { IconCopy, IconDelete, IconExperiment, IconPlus, IconRefresh, IconSafe } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import PageHeader from '../components/PageHeader';
import NodeHealth, { observation, useObservationTime } from '../components/NodeHealth';
import PotSync from '../components/PotSync';
import NetworkDomainsDrawer from '../components/NetworkDomainsDrawer';
import { DEFAULT_DOMAIN_ID, domainLabel, useNetworkDomains, type NetworkInterface } from '../domains';
import { osLabel, transportModeLabel } from '../presentation';
import { useAuth } from '../store';
import './nodeFocus.css';

const localEnrollmentHint = '节点网关地址仅限本机。接入其他服务器前，请先配置可达的内网网关地址。';
const BUILTIN_NODE_ID = '00000000-0000-4000-8000-000000000001';
const statusMap: Record<string, [string, string]> = { online: ['在线', 'green'], offline: ['离线', 'gray'], stale: ['心跳过期', 'gray'], registering: ['待注册', 'arcoblue'], registered: ['已认证', 'cyan'], degraded: ['异常', 'orange'], revoked: ['已吊销', 'red'] };
const senseStatusMap: Record<string, [string, string]> = { running: ['运行中', 'green'], disabled: ['未启用', 'gray'], pending: ['待同步', 'arcoblue'], error: ['运行错误', 'red'], unsupported: ['平台不支持', 'orange'] };
const potStatusMap: Record<string, string> = { running: '在线', stopped: '离线', pending: '同步中', error: '异常', unsupported: '不支持' };
const darkIPStatusMap: Record<string, [string, string]> = { synced: ['空闲 IP 已同步', 'green'], pending: ['空闲 IP 同步中', 'arcoblue'], error: ['空闲 IP 同步失败', 'red'] };
const addressModeMap: Record<string, string> = { auto: '自动', public: '公网', private: '私网', custom: '自定义' };

function actualPotStatus(value?: string) { return potStatusMap[value || ''] || value || '未知'; }

function NodeAddress({ value }: { value?: string }) {
  const address = String(value || '').trim();
  if (!address) return <Typography.Text type="secondary">等待上报</Typography.Text>;
  return <div className="node-address-line">
    <Tooltip content={address} position="top">
      <Typography.Text className="node-address-value" code ellipsis>{address}</Typography.Text>
    </Tooltip>
    <Tooltip content="复制节点地址" mini>
      <Button
        className="node-address-copy"
        type="text"
        size="mini"
        icon={<IconCopy />}
        aria-label="复制节点地址"
        onClick={(event) => {
          event.stopPropagation();
          navigator.clipboard.writeText(address).then(() => Message.success('节点地址已复制'));
        }}
      />
    </Tooltip>
  </div>;
}

function certificateView(expiresAt?: string, issuedAt?: string) {
  if (!expiresAt) return { label: '未签发', color: 'gray', detail: '等待节点注册', state: 'unsigned' };
  const expiry = new Date(expiresAt);
  if (Number.isNaN(expiry.getTime())) return { label: '时间异常', color: 'red', detail: '证书到期时间无效', state: 'error' };
  const remainingDays = Math.ceil((expiry.getTime() - Date.now()) / 86_400_000);
  const issued = issuedAt ? new Date(issuedAt) : null;
  const validityDays = issued && !Number.isNaN(issued.getTime()) ? Math.round((expiry.getTime() - issued.getTime()) / 86_400_000) : 0;
  const validity = validityDays > 0 ? ` · 签发有效期 ${validityDays} 天` : '';
  if (remainingDays < 0) return { label: '已过期', color: 'red', detail: `${formatTime(expiresAt)} · 已过期 ${Math.abs(remainingDays)} 天${validity}`, state: 'expired' };
  if (remainingDays <= 45) return { label: '即将过期', color: 'orange', detail: `${formatTime(expiresAt)} · 剩余 ${remainingDays} 天${validity}`, state: 'expiring' };
  return { label: '有效', color: 'green', detail: `${formatTime(expiresAt)} · 剩余 ${remainingDays} 天${validity}`, state: 'valid' };
}

function parsePorts(value?: string) {
  if (!value?.trim()) return [];
  const ports = value.split(/[\s,，]+/).filter(Boolean).map(Number);
  if (ports.some((port) => !Number.isInteger(port) || port < 1 || port > 65535)) throw new Error('排除端口必须是 1–65535 的整数');
  return [...new Set(ports)];
}

function parseCIDRs(value?: string) {
  return value?.split(/[\n,，]+/).map((item) => item.trim()).filter(Boolean) || [];
}

function Command({ value }: { value: string }) {
  return <div className="code-block">{value}<Button type="text" icon={<IconCopy />} onClick={() => navigator.clipboard.writeText(value).then(() => Message.success('安装命令已复制'))} /></div>;
}

function showInstaller(result: any) {
  const commands = result.install_commands || { linux: result.install_command };
  const os = String(result.node?.os || '').toLowerCase();
  const defaultTab = os === 'windows' ? 'windows' : os === 'darwin' && commands.darwin ? 'darwin' : 'linux';
  Modal.info({
    title: '安装节点端',
    style: { width: 720 },
    content: <div>
      {commands.local_enrollment && <Alert type="warning" content={localEnrollmentHint} />}
      <Typography.Paragraph type="secondary">节点端是独立 Go 二进制，由系统服务或容器原生运行。注册令牌仅本次显示，30 分钟内有效；注册后事件、心跳与控制通道全部使用 TLS 1.3 双向证书认证（所属网络域的中继/代理参数已自动注入）。</Typography.Paragraph>
      <Tabs defaultActiveTab={defaultTab}>
        <Tabs.TabPane key="linux" title="Linux">
          <Typography.Paragraph type="secondary">支持 AMD64、ARM64、x86、ARMv7 与 LoongArch，自动注册 systemd 服务。</Typography.Paragraph>
          <Command value={commands.linux} />
        </Tabs.TabPane>
        {commands.darwin && <Tabs.TabPane key="darwin" title="macOS (Darwin)">
          <Typography.Paragraph type="secondary">支持 Apple Silicon (ARM64) 与 Intel (AMD64)，注册为 launchd 守护进程。</Typography.Paragraph>
          <Command value={commands.darwin} />
        </Tabs.TabPane>}
        <Tabs.TabPane key="windows" title="Windows">
          <Typography.Paragraph type="secondary">支持 AMD64、ARM64 与 x86，请在管理员 PowerShell 中注册 Windows Service。</Typography.Paragraph>
          <Command value={commands.windows} />
        </Tabs.TabPane>
        {commands.docker && <Tabs.TabPane key="docker" title="Docker / 容器">
          <Typography.Paragraph type="secondary">适用于不可变容器环境（自动禁用自升级并保留只读模板挂载）。</Typography.Paragraph>
          <Command value={commands.docker} />
        </Tabs.TabPane>}
      </Tabs>
    </div>,
  });
}

// Query only expanded nodes. The first global page of pots is not a
// reliable inventory for a node reached via a direct link.
function NodeDetails({ node, observedNow, hasMultiDomain, onOpenDomains }: {
  node: any;
  observedNow: number;
  hasMultiDomain: boolean;
  onOpenDomains: (node: any) => void;
}) {
  const role = useAuth((store) => store.user?.role);
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const pageSize = 12;
  const pots = useQuery<any>({
    queryKey: ['pots', 'node-expand', node.id, page],
    queryFn: ({ signal }) => api.get('/pots', { params: { node_id: node.id, page, page_size: pageSize }, signal }),
  });
  const instances = (pots.data?.items || []).filter((pot: any) => pot.node_id === node.id);
  const total = pots.data?.total ?? instances.length;
  useEffect(() => {
    if (pots.isSuccess) setPage((current) => Math.min(current, Math.max(1, Math.ceil(total / pageSize))));
  }, [pots.isSuccess, total]);
  const { lastKnown } = observation(node, observedNow);
  const count = pots.isError ? '服务数量未知' : pots.isLoading ? '正在读取服务…' : `${total} 个蜜罐服务`;
  const interfaces: NetworkInterface[] = Array.isArray(node.interfaces) ? node.interfaces : [];
  const darkIPMeta = node.dark_ip_revision > 0 ? (darkIPStatusMap[node.dark_ip_sync_status] || ['空闲 IP 待确认', 'gray']) : null;
  return <div className="node-expand-panel">
    <div className="node-expand-head">
      <div className="entity-cell">
        <Typography.Text bold>{node.name} · {count}</Typography.Text>
        <PotSync node={node} expanded />
      </div>
      <Space size={8}>
        {(role === 'operator' || role === 'admin') && hasMultiDomain &&
          <Button size="small" onClick={() => onOpenDomains(node)}>多网卡域绑定</Button>}
        {(role === 'operator' || role === 'admin') && <Button type="primary" size="small" icon={<IconPlus />} onClick={() => navigate(`/pots?node_id=${encodeURIComponent(node.id)}`)}>添加蜜罐服务</Button>}
      </Space>
    </div>
    <div className="node-meta-strip">
      <Tag size="small">{osLabel(node.os)} / {node.arch || '—'}</Tag>
      <Tag size="small" color="arcoblue">接入模式：{transportModeLabel(node.transport_mode)}</Tag>
      {hasMultiDomain && <Tag size="small">主网络域：{node.primary_domain_name || '默认网络域'}</Tag>}
      {darkIPMeta && <Tooltip content={node.dark_ip_sync_error || `目标 v${node.dark_ip_revision} · 已确认 v${node.dark_ip_applied_revision ?? 0}`}>
        <Tag size="small" color={darkIPMeta[1]}>{darkIPMeta[0]} v{node.dark_ip_revision}</Tag>
      </Tooltip>}
    </div>
    {interfaces.length > 0 && <div className="node-nic-list">
      {interfaces.map((nic) => {
        const cidrs = [...(nic.ipv4_cidrs || []), ...(nic.ipv6_cidrs || [])];
        return <div className="node-nic-card" key={nic.name}>
          <div className="node-nic-head">
            <Typography.Text bold>{nic.name}</Typography.Text>
            <Space size={4}>
              {nic.default_route && <Tag size="small" color="arcoblue">默认路由</Tag>}
              <Tag size="small" color={nic.up === false ? 'gray' : 'green'}>{nic.up === false ? 'DOWN' : 'UP'}</Tag>
            </Space>
          </div>
          <div className="node-nic-addrs">{cidrs.length ? cidrs.map((c) => <code key={c}>{c}</code>) : <Typography.Text type="secondary">无单播地址</Typography.Text>}</div>
          <Typography.Text type="secondary">{[nic.kind, nic.mac, nic.mtu ? `MTU ${nic.mtu}` : ''].filter(Boolean).join(' · ') || '网卡信息'}</Typography.Text>
        </div>;
      })}
    </div>}
    <NodeHealth node={node} now={observedNow} expanded />
    {pots.isError ? <Alert type="warning" content="蜜罐服务查询暂不可用。" action={<Button size="small" onClick={() => void pots.refetch()}>重试</Button>} /> :
      pots.isLoading ? null : instances.length ? <div className="node-pot-grid">{instances.map((pot: any) => (
      <div className="node-pot-card" key={pot.id}>
        <div className="node-pot-icon"><IconExperiment /></div>
        <div>
          <Typography.Text bold>{pot.name}</Typography.Text>
          <span>{pot.service?.name || pot.service_code}</span>
          <Typography.Text code>{pot.service?.protocol?.toUpperCase() || 'TCP'}/{pot.port}</Typography.Text>
        </div>
        {lastKnown ? <Tag color="gray">上次{actualPotStatus(pot.actual_status)}</Tag> :
          <Tag color={pot.actual_status === 'running' ? 'green' : pot.actual_status === 'error' ? 'red' : 'gray'}>{actualPotStatus(pot.actual_status)}</Tag>}
      </div>
    ))}</div> : <Empty description={total ? '此页没有对应的蜜罐服务' : '该节点尚未部署蜜罐服务'} />}
    {total > pageSize && <Pagination simple className="node-pot-pages" current={page} pageSize={pageSize} total={total} onChange={setPage} />}
  </div>;
}

export default function Nodes() {
  const [visible, setVisible] = useState(false);
  const [senseVisible, setSenseVisible] = useState(false);
  const [addressVisible, setAddressVisible] = useState(false);
  const [domainVisible, setDomainVisible] = useState(false);
  const [domainNode, setDomainNode] = useState<any>();
  const [addressMode, setAddressMode] = useState('auto');
  const [addressNode, setAddressNode] = useState<any>();
  const [senseLoading, setSenseLoading] = useState(false);
  const [senseNode, setSenseNode] = useState<any>();
  const [form] = Form.useForm();
  const [addressForm] = Form.useForm();
  const [senseForm] = Form.useForm();
  const [domainForm] = Form.useForm();
  const queryClient = useQueryClient();
  const role = useAuth((s) => s.user?.role);
  const [params, setParams] = useSearchParams();
  const focusedID = params.get('node_id')?.trim() || '';
  const selectedDomain = params.get('network_domain_id')?.trim() || '';
  const { domainMap, hasMultiDomain, options: domainOptions } = useNetworkDomains();
  const pageSize = 20;
  const page = focusedID ? 1 : Math.max(1, Number.parseInt(params.get('page') || '1', 10) || 1);
  const query = useQuery<any>({
    queryKey: ['nodes', 'list', focusedID, selectedDomain, page],
    queryFn: ({ signal }) => api.get('/nodes', {
      params: focusedID ? { node_id: focusedID, page: 1, page_size: 1 } : { page, page_size: pageSize, network_domain_id: selectedDomain || undefined },
      signal,
    }),
    refetchInterval: 60_000,
    refetchOnMount: 'always',
  });
  const publicTLS = query.data?.public_tls;
  const observedNow = useObservationTime(query.data, query.dataUpdatedAt);
  const items = query.data?.items || [];
  const rows = focusedID ? items.filter((node: any) => node.id === focusedID) : items;
  const total = query.data?.total ?? rows.length;
  useEffect(() => {
    if (focusedID) {
      if (params.size > 1) setParams({ node_id: focusedID }, { replace: true });
      return;
    }
    const last = Math.max(1, Math.ceil(total / pageSize));
    if (query.isSuccess && page > last) setParams({ page: String(last) }, { replace: true });
  }, [focusedID, params, setParams, query.isSuccess, total, page]);
  useEffect(() => {
    if (focusedID) window.scrollTo(0, 0);
  }, [focusedID]);
  const refresh = () => {
    void query.refetch();
    void queryClient.invalidateQueries({ queryKey: ['pots', 'node-expand'] });
  };
  const create = useMutation({ mutationFn: (value: any) => api.post('/nodes', value), onSuccess: (result: any) => { setVisible(false); form.resetFields(); queryClient.invalidateQueries({ queryKey: ['nodes'] }); showInstaller(result); }, onError: (e) => Message.error(errorMessage(e)) });
  const remove = useMutation({ mutationFn: (id: string) => api.delete(`/nodes/${id}`), onSuccess: () => queryClient.invalidateQueries({ queryKey: ['nodes'] }), onError: (e) => Message.error(errorMessage(e)) });
  const saveAddress = useMutation({
    mutationFn: ({ id, value }: { id: string; value: any }) => api.put(`/nodes/${id}`, value),
    onSuccess: () => {
      setAddressVisible(false);
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['pots'] });
      Message.success('节点访问地址已保存，Agent 心跳不会覆盖手动选择');
    },
    onError: (e) => Message.error(errorMessage(e)),
  });
  const saveSense = useMutation({
    mutationFn: ({ id, value }: { id: string; value: any }) => api.put(`/nodes/${id}/sense`, value),
    onSuccess: () => { setSenseVisible(false); queryClient.invalidateQueries({ queryKey: ['nodes'] }); Message.success('全端口扫描感知配置已保存'); },
    onError: (e) => Message.error(errorMessage(e)),
  });
  const saveDomains = useMutation({
    mutationFn: ({ id, value }: { id: string; value: any }) => api.put(`/nodes/${id}/domains`, value),
    onSuccess: () => {
      setDomainVisible(false);
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['network-domains'] });
      Message.success('节点网络域绑定已保存');
    },
    onError: (e) => Message.error(errorMessage(e)),
  });
  const openDomains = (node: any) => {
    setDomainNode(node);
    const existing = Array.isArray(node.domain_bindings) ? node.domain_bindings : [];
    domainForm.setFieldsValue({
      primary_domain_id: node.primary_domain_id || DEFAULT_DOMAIN_ID,
      bindings: existing.map((b: any) => ({
        domain_id: b.domain_id || DEFAULT_DOMAIN_ID,
        interface_name: b.interface_name || '',
        bind_ips: Array.isArray(b.bind_ips) ? b.bind_ips.join(', ') : '',
      })),
    });
    setDomainVisible(true);
  };
  const submitDomains = () => domainForm.validate().then((value) => {
    const bindings = (Array.isArray(value.bindings) ? value.bindings : [])
      .filter((b: any) => b?.domain_id)
      .map((b: any) => ({
        domain_id: b.domain_id,
        interface_name: b.interface_name?.trim() || undefined,
        bind_ips: parseCIDRs(b.bind_ips),
      }));
    saveDomains.mutate({ id: domainNode.id, value: { primary_domain_id: value.primary_domain_id, bindings } });
  });
  const issueInstaller = async (id: string) => { try { showInstaller(await api.post(`/nodes/${id}/install`)); queryClient.invalidateQueries({ queryKey: ['nodes'] }); } catch (e) { Message.error(errorMessage(e)); } };
  const rotate = async (id: string) => { try { showInstaller(await api.post(`/nodes/${id}/token`)); queryClient.invalidateQueries({ queryKey: ['nodes'] }); } catch (e) { Message.error(errorMessage(e)); } };
  const openAddress = (node: any) => {
    const mode = node.address_mode || 'auto';
    setAddressNode(node);
    setAddressMode(mode);
    addressForm.setFieldsValue({ address_mode: mode, ip: node.ip || '' });
    setAddressVisible(true);
  };
  const changeAddressMode = (mode: string) => {
    setAddressMode(mode);
    const privateIPs = Array.isArray(addressNode?.private_ips) ? addressNode.private_ips : [];
    const selected = mode === 'public' ? (addressNode?.public_ip || '')
      : mode === 'private' ? (privateIPs.includes(addressNode?.ip) ? addressNode.ip : privateIPs[0] || '')
        : mode === 'custom' ? (addressNode?.ip || '') : '';
    addressForm.setFieldValue('ip', selected);
  };
  const submitAddress = () => addressForm.validate().then((value) => saveAddress.mutate({ id: addressNode.id, value: { address_mode: value.address_mode, ip: value.address_mode === 'auto' ? '' : value.ip } }));
  const openSense = async (node: any) => {
    setSenseNode(node); setSenseVisible(true); setSenseLoading(true);
    try {
      const value: any = await api.get(`/nodes/${node.id}/sense`);
      senseForm.setFieldsValue({ ...value, excluded_ports: (value.excluded_ports || []).join(', '), ignored_cidrs: (value.ignored_cidrs || []).join('\n') });
    } catch (e) { setSenseVisible(false); Message.error(errorMessage(e)); }
    finally { setSenseLoading(false); }
  };
  const submitSense = async () => {
    try {
      const value = await senseForm.validate();
      saveSense.mutate({ id: senseNode.id, value: { ...value, excluded_ports: parsePorts(value.excluded_ports), ignored_cidrs: parseCIDRs(value.ignored_cidrs) } });
    } catch (e) {
      if (e instanceof Error) Message.error(e.message);
    }
  };
  const columns: any[] = [
    { title: '节点名称', width: 146, render: (_: unknown, node: any) => <div className="entity-cell">
      <Typography.Text bold>{node.name}</Typography.Text>
      <Typography.Text type="secondary">{node.group || '默认分组'}</Typography.Text>
      {hasMultiDomain && <Tag size="small">{domainLabel(node.primary_domain_id, node.primary_domain_name, domainMap)}</Tag>}
    </div> },
    { title: '连接 / 业务健康', width: 166, render: (_: unknown, node: any) => {
      const { connection } = observation(node, observedNow);
      const [label, color] = statusMap[connection] || [connection || '未知', 'gray'];
      return <div className="entity-cell node-summary">
        <Space size={8}><Tag color={color}>{label}</Tag><NodeHealth node={node} now={observedNow} /></Space>
        <small title="最近心跳">{formatTime(node.last_heartbeat_at)}</small>
      </div>;
    } },
    { title: '节点地址', width: 200, render: (_: unknown, node: any) => {
      const mode = addressModeMap[node.address_mode] || '自动';
      const addresses = `${mode} · 公网 ${node.public_ip || '未识别'} · 私网 ${node.private_ips?.length || 0} 个`;
      return <div className="node-address-cell">
        <NodeAddress value={node.ip} />
        <Tooltip content={addresses}><Typography.Text className="node-address-meta" type="secondary" ellipsis>{addresses}</Typography.Text></Tooltip>
      </div>;
    } },
    { title: 'Agent 版本', width: 132, render: (_: unknown, node: any) => <div className="entity-cell node-summary">
      <span>{node.version || '—'}</span>
      <small>{osLabel(node.os)} / {node.arch || '—'}</small>
    </div> },
    { title: '配置 / 上传', width: 142, render: (_: unknown, node: any) => {
      const { pending, delivery, lastKnown, forecast } = observation(node, observedNow);
      return <div className="entity-cell node-summary">
        <PotSync node={node} lastKnown={lastKnown} />
        {pending && pending > 0 ? <small className={delivery?.high ? 'node-queue-high' : undefined}>待上传 {pending.toLocaleString()} 条{forecast && <span aria-label="队列增长中" title="队列增长中，展开查看估算"> ↗</span>}</small> : null}
      </div>;
    } },
    { title: '扫描感知', width: 96, render: (_: unknown, node: any) => {
      const [label, color] = senseStatusMap[node.sense?.actual_status] || senseStatusMap.disabled;
      return <div className="entity-cell node-summary"><Tag color={color}>{label}</Tag>
        {node.sense?.detections > 0 && <small>{node.sense.detections} 次</small>}
      </div>;
    } },
    { title: '节点证书', width: 116, render: (_: unknown, node: any) => {
      const expires = node.certificate_expires_at;
      const certificate = certificateView(expires, node.certificate_issued_at);
      const builtin = node.id === BUILTIN_NODE_ID && !expires;
      return <Tooltip content={builtin ? '本机 Agent 首次注册后签发' : certificate.detail}>
        <div className="entity-cell node-summary" tabIndex={0}>
          <Tag color={builtin ? 'arcoblue' : certificate.color} icon={builtin && <IconSafe />}>{builtin ? '等待签发' : certificate.label}</Tag>
          {expires && <small>{formatTime(expires).split(' ')[0]}</small>}
        </div>
      </Tooltip>;
    } },
    { title: '操作', width: 168, render: (_: unknown, node: any) => <div className="entity-cell">
      <Space size={2}>
        <Button type="text" size="mini" disabled={role === 'viewer'} onClick={() => openAddress(node)}>地址</Button>
        <Button type="text" size="mini" disabled={role === 'viewer'} onClick={() => openSense(node)}>感知配置</Button>
      </Space>
      {node.id === BUILTIN_NODE_ID ? <span><Tag color="arcoblue">本机原生 Agent</Tag></span> : <Space size={2}>
        <Button type="text" size="mini" disabled={role === 'viewer'} onClick={() => issueInstaller(node.id)}>安装</Button>
        <Button type="text" size="mini" disabled={role === 'viewer'} onClick={() => rotate(node.id)}>重发令牌</Button>
        {role === 'admin' && <Popconfirm title="确认删除此节点？" onOk={() => remove.mutate(node.id)}>
          <Button type="text" size="mini" status="danger" aria-label="删除节点" icon={<IconDelete />} />
        </Popconfirm>}
      </Space>}
    </div> },
  ];
  const changeDomainFilter = (next?: string) => {
    const updated = new URLSearchParams(params);
    updated.delete('page');
    if (next) updated.set('network_domain_id', next);
    else updated.delete('network_domain_id');
    setParams(updated);
  };
  return <>
    <PageHeader title="节点管理" description="展开节点查看健康状态、事件上传、多网卡信息和蜜罐服务" extra={<Space wrap>
      {hasMultiDomain && <Select allowClear placeholder="全部网络域" aria-label="按网络域筛选" style={{ width: 170 }} value={selectedDomain || undefined} options={domainOptions} onChange={(value) => changeDomainFilter(value)} />}
      <NetworkDomainsDrawer buttonText="网络域" />
      <Button icon={<IconRefresh />} onClick={refresh} loading={query.isFetching}>刷新</Button>
      {role !== 'viewer' && <Button type="primary" icon={<IconPlus />} onClick={() => setVisible(true)}>增加节点</Button>}
    </Space>} />
    {publicTLS && publicTLS.state !== 'ready' && <Alert type="warning" showIcon style={{ marginBottom: 12 }}
      content={publicTLS.trusted ? `公网证书将于 ${formatTime(publicTLS.expires_at)} 到期，请检查续期日志。` : '公网证书尚未就绪。当前使用内部证书，请核对签发状态。'} />}
    {focusedID ? <div className="node-focus-bar">
      <span>当前节点 ID <code>{focusedID}</code></span>
      <Button onClick={() => setParams({})}>查看全部节点</Button>
    </div> : <Alert type={query.data?.local_enrollment ? 'warning' : 'info'} showIcon content={query.data?.local_enrollment ? localEnrollmentHint : '节点证书默认有效期为 400 天，Agent 会自动续期。剩余 45 天时，列表会显示“即将过期”。'} style={{ marginBottom: 12 }} />}
    <div className="table-panel node-directory">
      {query.isError ? <Alert type="warning" content="节点查询暂不可用，请稍后刷新。" /> :
        focusedID && query.isSuccess && !rows.length ? <Empty description="未找到对应节点，请核对节点 ID。" /> :
        <Table key={JSON.stringify([focusedID, page])} rowKey="id" loading={query.isLoading} data={rows} columns={columns}
          pagination={focusedID ? false : { pageSize, current: page, total, onChange: (next) => { const nextParams = new URLSearchParams(params); if (next === 1) nextParams.delete('page'); else nextParams.set('page', String(next)); setParams(nextParams); } }}
          defaultExpandedRowKeys={focusedID ? [focusedID] : []}
          expandedRowRender={(node) => <NodeDetails node={node} observedNow={observedNow} hasMultiDomain={hasMultiDomain} onOpenDomains={openDomains} />}
          expandProps={{ expandRowByClick: true }} scroll={{ x: 1184 }} />}
    </div>
    <Modal title="新建蜜罐节点" visible={visible} onCancel={() => setVisible(false)} onOk={() => form.validate().then(create.mutate)} confirmLoading={create.isPending}>
      {query.data?.local_enrollment && <Alert type="warning" content={localEnrollmentHint} style={{ marginBottom: 12 }} />}
      <Form form={form} layout="vertical">
        <Form.Item label="节点名称" field="name" rules={[{ required: true }]}><Input placeholder="例如：上海办公网-01" /></Form.Item>
        <Form.Item label="节点分组" field="group"><Input placeholder="默认分组" /></Form.Item>
        {hasMultiDomain && <Form.Item label="所属网络域" field="primary_domain_id" initialValue={DEFAULT_DOMAIN_ID}><Select options={domainOptions} /></Form.Item>}
        <Form.Item label="预期系统" field="os" initialValue="linux"><Select options={[{ label: 'Linux', value: 'linux' }, { label: 'macOS (Darwin)', value: 'darwin' }, { label: 'Windows', value: 'windows' }]} /></Form.Item>
        <Form.Item label="预设访问地址" field="ip" extra="可选；填写后按自定义地址保存，留空则自动优先选择 Server 识别到的公网地址"><Input placeholder="例如：203.0.113.10" /></Form.Item>
      </Form>
    </Modal>
    <Modal title={`${addressNode?.name || '节点'} · 访问地址`} visible={addressVisible} onCancel={() => setAddressVisible(false)} onOk={submitAddress} confirmLoading={saveAddress.isPending} style={{ width: 620 }}>
      <Alert type="info" content="公网地址由 Server 根据 Agent 的 8443 连接来源识别；私网地址由 Agent 上报本机网卡。自动模式优先公网，手动选择后不会再被心跳覆盖。" style={{ marginBottom: 20 }} />
      <Form form={addressForm} layout="vertical">
        <Form.Item label="地址策略" field="address_mode" rules={[{ required: true }]}>
          <Select onChange={changeAddressMode} options={[
            { label: '自动选择（公网优先）', value: 'auto' },
            { label: `公网地址${addressNode?.public_ip ? ` · ${addressNode.public_ip}` : ' · 未识别'}`, value: 'public', disabled: !addressNode?.public_ip },
            { label: `私网地址 · ${(Array.isArray(addressNode?.private_ips) ? addressNode.private_ips.length : 0)} 个候选`, value: 'private', disabled: !Array.isArray(addressNode?.private_ips) || addressNode.private_ips.length === 0 },
            { label: '自定义地址', value: 'custom' },
          ]} />
        </Form.Item>
        {addressMode === 'auto' && <Alert type="success" content={`当前将使用：${addressNode?.public_ip || addressNode?.private_ips?.[0] || '等待 Agent 上报'}`} />}
        {addressMode === 'public' && <Form.Item label="公网地址" field="ip" rules={[{ required: true }]}><Input readOnly /></Form.Item>}
        {addressMode === 'private' && <Form.Item label="私网地址" field="ip" rules={[{ required: true, message: '请选择私网地址' }]}><Select options={(addressNode?.private_ips || []).map((ip: string) => ({ label: ip, value: ip }))} /></Form.Item>}
        {addressMode === 'custom' && <Form.Item label="自定义 IP 地址" field="ip" rules={[{ required: true, message: '请输入 IP 地址' }]} extra="适用于端口映射、专线、VPN 或 Server 无法自动识别的地址"><Input placeholder="IPv4 或 IPv6 地址" /></Form.Item>}
      </Form>
    </Modal>
    <Modal title={`${senseNode?.name || '节点'} · 全端口扫描感知`} visible={senseVisible} onCancel={() => setSenseVisible(false)} onOk={submitSense} confirmLoading={senseLoading || saveSense.isPending} style={{ width: 720 }}>
      <Alert type="info" content="Linux Agent 通过 AF_PACKET 被动观察入站 TCP SYN 与 UDP 探测，不开放端口、不修改防火墙。启用后需要 root 或 CAP_NET_RAW 权限；Windows Agent 暂不支持。" style={{ marginBottom: 20 }} />
      <Form form={senseForm} layout="vertical" disabled={senseLoading || role === 'viewer'}>
        <Grid.Row gutter={20}>
          <Grid.Col xs={24} sm={8}><Form.Item label="启用感知" field="enabled" triggerPropName="checked"><Switch /></Form.Item></Grid.Col>
          <Grid.Col xs={24} sm={8}><Form.Item label="TCP SYN" field="tcp_enabled" triggerPropName="checked" rules={[{ required: true }]}><Switch /></Form.Item></Grid.Col>
          <Grid.Col xs={24} sm={8}><Form.Item label="UDP 探测" field="udp_enabled" triggerPropName="checked" rules={[{ required: true }]}><Switch /></Form.Item></Grid.Col>
        </Grid.Row>
        <Form.Item label="监听网卡" field="interface" extra="留空监听所有网卡；例如 eth0、ens160"><Input allowClear placeholder="全部网卡" maxLength={64} /></Form.Item>
        <Grid.Row gutter={20}>
          <Grid.Col xs={24} sm={8}><Form.Item label="不同端口阈值" field="distinct_ports" rules={[{ required: true }]}><InputNumber min={3} max={1024} style={{ width: '100%' }} /></Form.Item></Grid.Col>
          <Grid.Col xs={24} sm={8}><Form.Item label="统计窗口（秒）" field="window_seconds" rules={[{ required: true }]}><InputNumber min={1} max={300} style={{ width: '100%' }} /></Form.Item></Grid.Col>
          <Grid.Col xs={24} sm={8}><Form.Item label="告警冷却（秒）" field="cooldown_seconds" rules={[{ required: true }]}><InputNumber min={1} max={86400} style={{ width: '100%' }} /></Form.Item></Grid.Col>
        </Grid.Row>
        <Form.Item label="排除端口" field="excluded_ports" extra="逗号或空格分隔；这些目标端口不参与扫描聚合"><Input allowClear placeholder="例如：22, 80, 443" /></Form.Item>
        <Form.Item label="忽略来源 CIDR" field="ignored_cidrs" extra="每行一个 IPv4/IPv6 网段，常用于排除授权扫描器"><Input.TextArea autoSize={{ minRows: 2, maxRows: 5 }} placeholder={'例如：10.10.0.0/16\n2001:db8::/32'} /></Form.Item>
        {senseNode?.sense?.last_error && <Alert type="error" title="节点最近一次运行错误" content={senseNode.sense.last_error} />}
      </Form>
    </Modal>
    <Modal title={`${domainNode?.name || '节点'} · 多网卡域绑定`} visible={domainVisible} onCancel={() => setDomainVisible(false)} onOk={submitDomains} confirmLoading={saveDomains.isPending} style={{ width: 660 }}>
      <Form form={domainForm} layout="vertical">
        <Form.Item label="主网络域" field="primary_domain_id" rules={[{ required: true }]}>
          <Select options={domainOptions} />
        </Form.Item>
        <Form.List field="bindings">
          {(fields, { add, remove }) => <>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
              <Typography.Text bold>网卡域绑定列表</Typography.Text>
              <Button size="small" icon={<IconPlus />} onClick={() => add({ domain_id: DEFAULT_DOMAIN_ID, interface_name: '', bind_ips: '' })}>添加绑定</Button>
            </div>
            {fields.map((item, idx) => (
              <Space key={item.key} align="start" style={{ display: 'flex', marginBottom: 8 }} wrap>
                <Form.Item label={idx === 0 ? '网络域' : undefined} field={`${item.field}.domain_id`} rules={[{ required: true, message: '选择网络域' }]} style={{ width: 185, marginBottom: 0 }}>
                  <Select options={domainOptions} />
                </Form.Item>
                <Form.Item label={idx === 0 ? '网卡' : undefined} field={`${item.field}.interface_name`} style={{ width: 140, marginBottom: 0 }}>
                  <Select allowClear allowCreate placeholder="eth1" options={(Array.isArray(domainNode?.interfaces) ? domainNode.interfaces : []).map((nic: NetworkInterface) => ({ label: nic.name, value: nic.name }))} />
                </Form.Item>
                <Form.Item label={idx === 0 ? '绑定 IP（逗号分隔）' : undefined} field={`${item.field}.bind_ips`} style={{ width: 220, marginBottom: 0 }}>
                  <Input placeholder="192.0.2.11" />
                </Form.Item>
                <Button type="text" status="danger" aria-label="移除绑定" icon={<IconDelete />} style={{ marginTop: idx === 0 ? 28 : 0 }} onClick={() => remove(idx)} />
              </Space>
            ))}
          </>}
        </Form.List>
      </Form>
    </Modal>
  </>;
}
