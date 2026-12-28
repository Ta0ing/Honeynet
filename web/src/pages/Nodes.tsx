import { useEffect, useMemo, useState } from 'react';
import {
  Alert, Button, Descriptions, Empty, Form, Grid, Input, InputNumber, Message, Modal,
  Pagination, Popconfirm, Radio, Select, Space, Spin, Switch, Table, Tabs, Tag, Tooltip, Typography,
} from '@arco-design/web-react';
import { IconCheckCircle, IconCopy, IconDelete, IconExperiment, IconPlus, IconRefresh, IconSafe } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import PageHeader from '../components/PageHeader';
import NodeHealth, { observation, useObservationTime } from '../components/NodeHealth';
import PotSync from '../components/PotSync';
import NetworkDomainsDrawer from '../components/NetworkDomainsDrawer';
import { DEFAULT_DOMAIN_ID, domainLabel, useNetworkDomains, type NetworkInterface } from '../domains';
import { nodeRoleMeta } from '../evolution';
import { copyText, osLabel, riskMeta, transportModeLabel } from '../presentation';
import { useAuth } from '../store';
import './nodeFocus.css';

const localEnrollmentHint = '节点网关地址仅限本机。接入其他服务器前，请先配置可达的内网网关地址。';
const BUILTIN_NODE_ID = '00000000-0000-4000-8000-000000000001';
const statusMap: Record<string, [string, string]> = { online: ['在线', 'green'], offline: ['离线', 'gray'], stale: ['心跳过期', 'gray'], registering: ['待注册', 'arcoblue'], registered: ['已认证', 'cyan'], degraded: ['异常', 'orange'], quarantined: ['已隔离', 'red'], revoked: ['已吊销', 'red'] };
const senseStatusMap: Record<string, [string, string]> = { running: ['运行中', 'green'], disabled: ['未启用', 'gray'], pending: ['待同步', 'arcoblue'], error: ['运行错误', 'red'], unsupported: ['平台不支持', 'orange'] };
const potStatusMap: Record<string, string> = { running: '在线', stopped: '离线', pending: '同步中', error: '异常', unsupported: '不支持' };
const darkIPStatusMap: Record<string, [string, string]> = { synced: ['空闲 IP 已同步', 'green'], pending: ['空闲 IP 同步中', 'arcoblue'], error: ['空闲 IP 同步失败', 'red'] };
const addressModeMap: Record<string, string> = { auto: '自动', public: '公网', private: '私网', custom: '自定义' };
const nodeRoleOptions = [
  { label: '标准节点', value: 'full' },
  { label: '边缘转发节点', value: 'edge_lite' },
  { label: '隔离沙箱节点', value: 'sandbox' },
];

function actualPotStatus(value?: string) { return potStatusMap[value || ''] || value || '未知'; }

function edgeReceiptOf(node: any) {
  return node?.edge_receipt || node?.labels?._edge_receipt || null;
}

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
          void copyText(address, '节点地址已复制');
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

function Command({ value, label = '安装命令' }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const onCopy = async () => {
    await copyText(value, `${label}已复制到剪贴板`);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };
  return (
    <div className="code-block" style={{ paddingRight: 44, wordBreak: 'normal', overflowWrap: 'anywhere' }}>
      {value}
      <Tooltip content={copied ? '已复制' : `复制${label}`} mini>
        <Button
          type="text"
          icon={copied ? <IconCheckCircle /> : <IconCopy />}
          aria-label={`复制${label}`}
          onClick={() => void onCopy()}
        />
      </Tooltip>
    </div>
  );
}

// Query only expanded nodes. The first global page of pots is not a
// reliable inventory for a node reached via a direct link.
function NodeDetails({ node, observedNow, hasMultiDomain, onOpenDomains, onOpenEdgeRoutes, onUnquarantine, unquarantining }: {
  node: any;
  observedNow: number;
  hasMultiDomain: boolean;
  onOpenDomains: (node: any) => void;
  onOpenEdgeRoutes: (node: any) => void;
  onUnquarantine: (id: string) => void;
  unquarantining: boolean;
}) {
  const role = useAuth((store) => store.user?.role);
  const canOperate = role === 'operator' || role === 'admin';
  const isQuarantined = node.status === 'quarantined';
  const nodeRole = String(node.role || 'full').trim().toLowerCase();
  const roleMeta = nodeRoleMeta(nodeRole);
  const supportsEdgeForward = (Array.isArray(node.capabilities) && node.capabilities.includes('steering.edge_forward')) || nodeRole === 'edge_lite';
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
  const edgeRevision = node.labels?._edge_revision;
  const edgeReceipt = edgeReceiptOf(node);
  const queuedEvents = Number(node.queued_events || 0);

  return <div className="node-expand-panel">
    <div className="node-expand-head">
      <div className="entity-cell">
        <Typography.Text bold>{node.name} · {count}</Typography.Text>
        <PotSync node={node} expanded />
      </div>
      <Space size={8} wrap>
        {canOperate && supportsEdgeForward && !isQuarantined && (
          <Button size="small" onClick={() => onOpenEdgeRoutes(node)}>边缘转发</Button>
        )}
        {canOperate && hasMultiDomain &&
          <Button size="small" onClick={() => onOpenDomains(node)}>多网卡域绑定</Button>}
        {canOperate && !isQuarantined && nodeRole !== 'edge_lite' && (
          <Button type="primary" size="small" icon={<IconPlus />} onClick={() => navigate(`/pots?node_id=${encodeURIComponent(node.id)}`)}>添加蜜罐服务</Button>
        )}
      </Space>
    </div>
    {isQuarantined && <Alert
      type="warning"
      showIcon
      style={{ marginBottom: 12 }}
      content="该节点处于安全隔离状态：已清空运行态蜜罐、诱饵与空闲 IP 租约，并阻断新事件上报。"
      action={canOperate ? (
        <Popconfirm title="确认解除隔离并恢复节点配置同步？" onOk={() => onUnquarantine(node.id)}>
          <Button size="mini" status="warning" loading={unquarantining}>解除隔离</Button>
        </Popconfirm>
      ) : undefined}
    />}
    <div className="node-meta-strip">
      <Tag size="small" color={roleMeta.color}>角色：{roleMeta.label}</Tag>
      <Tag size="small">{osLabel(node.os)} / {node.arch || '—'}</Tag>
      <Tag size="small" color="arcoblue">接入模式：{transportModeLabel(node.transport_mode)}</Tag>
      <Tag size="small" color={queuedEvents > 0 ? 'orange' : 'gray'}>
        本地积压队列：{queuedEvents.toLocaleString('zh-CN')} 条
      </Tag>
      {hasMultiDomain && <Tag size="small">主网络域：{node.primary_domain_name || '默认网络域'}</Tag>}
      {darkIPMeta && <Tooltip content={node.dark_ip_sync_error || `目标 v${node.dark_ip_revision} · 已确认 v${node.dark_ip_applied_revision ?? 0}`}>
        <Tag size="small" color={darkIPMeta[1]}>{darkIPMeta[0]} v{node.dark_ip_revision}</Tag>
      </Tooltip>}
      {edgeRevision ? (
        <Tooltip content={edgeReceipt?.applied_digest ? `回执摘要: ${edgeReceipt.applied_digest}` : '等待边缘节点回报应用摘要'}>
          <Tag size="small" color={edgeReceipt?.status === 'error' ? 'red' : edgeReceipt?.applied_digest ? 'green' : 'cyan'}>
            边缘路由目标 v{String(edgeRevision)}{edgeReceipt?.applied_digest ? ` · ${String(edgeReceipt.applied_digest).slice(0, 10)}…` : ''}
          </Tag>
        </Tooltip>
      ) : null}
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
    ))}</div> : (
      <Empty
        description={
          <Space direction="vertical" size={8} align="center">
            <span>{total ? '此页没有对应的蜜罐服务' : nodeRole === 'edge_lite' ? '边缘转发节点不在本地运行蜜罐（通过边缘转发连接至沙箱节点）' : '该节点尚未部署蜜罐服务'}</span>
            {!total && canOperate && !isQuarantined && nodeRole !== 'edge_lite' && (
              <Button size="small" type="primary" icon={<IconPlus />} onClick={() => navigate(`/pots?node_id=${encodeURIComponent(node.id)}`)}>
                在此节点部署蜜罐
              </Button>
            )}
          </Space>
        }
      />
    )}
    {total > pageSize && <Pagination simple className="node-pot-pages" current={page} pageSize={pageSize} total={total} onChange={setPage} />}
  </div>;
}

export default function Nodes() {
  const [visible, setVisible] = useState(false);
  const [senseVisible, setSenseVisible] = useState(false);
  const [addressVisible, setAddressVisible] = useState(false);
  const [domainVisible, setDomainVisible] = useState(false);
  const [domainNode, setDomainNode] = useState<any>();
  const [edgeVisible, setEdgeVisible] = useState(false);
  const [edgeNode, setEdgeNode] = useState<any>();
  const [edgeSaveReceipt, setEdgeSaveReceipt] = useState<{ revision?: number; pushed?: boolean } | null>(null);
  const [installerState, setInstallerState] = useState<{ node: any; role: string; payload: any; loading: boolean } | null>(null);
  const [installFlavor, setInstallFlavor] = useState<'binary' | 'docker'>('binary');
  const [addressMode, setAddressMode] = useState('auto');
  const [addressNode, setAddressNode] = useState<any>();
  const [senseLoading, setSenseLoading] = useState(false);
  const [senseNode, setSenseNode] = useState<any>();
  const [form] = Form.useForm();
  const [addressForm] = Form.useForm();
  const [senseForm] = Form.useForm();
  const [domainForm] = Form.useForm();
  const [edgeForm] = Form.useForm();
  const watchedTunnels = Form.useWatch('tunnels', edgeForm) as any[] | undefined;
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

  const allNodesForEdge = useQuery<any>({
    queryKey: ['nodes', 'edge-targets'],
    queryFn: ({ signal }) => api.get('/nodes', { params: { page: 1, page_size: 200 }, signal }),
    enabled: edgeVisible,
  });

  const allPotsForEdge = useQuery<any>({
    queryKey: ['pots', 'edge-targets'],
    queryFn: ({ signal }) => api.get('/pots', { params: { page: 1, page_size: 200 }, signal }),
    enabled: edgeVisible,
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

  const sandboxNodeOptions = useMemo(() => {
    const pool = (allNodesForEdge.data?.items || items) as any[];
    return pool
      .filter((n) => n.id !== edgeNode?.id && n.status !== 'revoked' && n.status !== 'quarantined')
      .sort((a, b) => {
        const aRank = a.role === 'sandbox' ? 0 : a.role === 'full' ? 1 : 2;
        const bRank = b.role === 'sandbox' ? 0 : b.role === 'full' ? 1 : 2;
        return aRank - bRank;
      })
      .map((n) => {
        const r = nodeRoleMeta(n.role).short;
        return {
          label: `${n.name} (${r} · ${n.ip || n.status})`,
          value: n.id,
        };
      });
  }, [allNodesForEdge.data, items, edgeNode?.id]);

  const edgePotsList = useMemo(() => (allPotsForEdge.data?.items || []) as any[], [allPotsForEdge.data]);
  const potMap = useMemo(() => new Map<string, any>(edgePotsList.map((p) => [p.id, p])), [edgePotsList]);

  const potOptionsForSandbox = (sandboxNodeID?: string) => {
    const filtered = sandboxNodeID
      ? edgePotsList.filter((p) => p.node_id === sandboxNodeID)
      : edgePotsList;
    const source = filtered.length > 0 ? filtered : edgePotsList;
    return source.map((pot) => ({
      label: `${pot.name} · ${pot.service_code}:${pot.port} (${pot.node?.name || pot.node_id?.slice(0, 8) || '节点'})`,
      value: pot.id,
    }));
  };

  const fetchInstallCommand = async (node: any, targetRole: string) => {
    setInstallerState((prev) => ({
      node,
      role: targetRole,
      payload: prev && prev.node?.id && prev.node.id === node.id ? prev.payload : null,
      loading: true,
    }));
    try {
      const payload = await api.get<unknown, any>(`/nodes/${encodeURIComponent(node.id)}/install-command`, {
        params: { role: targetRole },
      });
      setInstallerState({
        node: payload?.node || node,
        role: targetRole,
        payload,
        loading: false,
      });
    } catch (e) {
      setInstallerState((prev) => (prev ? { ...prev, loading: false } : null));
      Message.error(errorMessage(e));
    }
  };

  const create = useMutation({
    mutationFn: (value: any) => api.post('/nodes', value),
    onSuccess: (result: any) => {
      setVisible(false);
      form.resetFields();
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      const createdNode = result?.node || {};
      setInstallerState({
        node: createdNode,
        role: String(createdNode.role || 'full'),
        payload: result,
        loading: false,
      });
      setInstallFlavor('binary');
    },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const remove = useMutation({ mutationFn: (id: string) => api.delete(`/nodes/${id}`), onSuccess: () => queryClient.invalidateQueries({ queryKey: ['nodes'] }), onError: (e) => Message.error(errorMessage(e)) });
  const quarantine = useMutation({
    mutationFn: (id: string) => api.post(`/nodes/${encodeURIComponent(id)}/quarantine`, { reason: '疑似异常节点人工隔离' }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['nodes'] });
      void queryClient.invalidateQueries({ queryKey: ['pots'] });
      void queryClient.invalidateQueries({ queryKey: ['operations'] });
      Message.warning('节点已安全隔离，蜜罐与密钥下发已暂停');
    },
    onError: (e) => Message.error(errorMessage(e)),
  });
  const unquarantine = useMutation({
    mutationFn: (id: string) => api.delete(`/nodes/${encodeURIComponent(id)}/quarantine`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['nodes'] });
      void queryClient.invalidateQueries({ queryKey: ['pots'] });
      void queryClient.invalidateQueries({ queryKey: ['operations'] });
      Message.success('已解除节点隔离并恢复配置同步');
    },
    onError: (e) => Message.error(errorMessage(e)),
  });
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
    onSuccess: () => { setSenseVisible(false); queryClient.invalidateQueries({ queryKey: ['nodes'] }); Message.success('全端口扫描配置已保存'); },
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
  const saveEdgeRoutes = useMutation({
    mutationFn: ({ id, revision, tunnels }: { id: string; revision?: number; tunnels: any[] }) =>
      api.post<unknown, any>(`/nodes/${encodeURIComponent(id)}/edge-routes`, {
        ...(revision ? { revision } : {}),
        tunnels,
      }),
    onSuccess: (res) => {
      setEdgeSaveReceipt({ revision: res?.revision, pushed: res?.pushed });
      setEdgeVisible(false);
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      Message.success(`边缘转发路由已保存${res?.revision ? ` (v${res.revision})` : ''}`);
    },
    onError: (e) => Message.error(errorMessage(e)),
  });
  const openEdgeRoutes = (node: any) => {
    setEdgeNode(node);
    setEdgeSaveReceipt(null);
    const existing = Array.isArray(node?.labels?._edge_routes) ? node.labels._edge_routes : [];
    edgeForm.setFieldsValue({ tunnels: existing });
    setEdgeVisible(true);
  };
  const submitEdgeRoutes = () => edgeForm.validate().then((value) => {
    const tunnels = (Array.isArray(value.tunnels) ? value.tunnels : []).map((t: any) => ({
      route_id: t.route_id || undefined,
      network_domain_id: t.network_domain_id || edgeNode?.primary_domain_id || DEFAULT_DOMAIN_ID,
      listen_mode: t.listen_mode || 'port_bind',
      bind_ip: t.bind_ip?.trim() || undefined,
      protocol: t.protocol || 'tcp',
      listen_port: Number(t.listen_port ?? 0),
      sandbox_node_id: String(t.sandbox_node_id || '').trim(),
      sandbox_addr: t.sandbox_addr?.trim() || undefined,
      target_pot_id: String(t.target_pot_id || '').trim(),
      target_port: Number(t.target_port || 0),
      max_conns: t.max_conns ? Number(t.max_conns) : 1024,
      idle_timeout_sec: t.idle_timeout_sec ? Number(t.idle_timeout_sec) : 120,
    }));
    saveEdgeRoutes.mutate({ id: edgeNode.id, tunnels });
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
  const issueInstaller = async (node: any) => {
    setInstallFlavor('binary');
    await fetchInstallCommand(node, String(node.role || 'full'));
    queryClient.invalidateQueries({ queryKey: ['nodes'] });
  };
  const rotate = async (node: any) => {
    try {
      const result: any = await api.post(`/nodes/${node.id}/token`);
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      setInstallerState({
        node: result?.node || node,
        role: String(result?.node?.role || node.role || 'full'),
        payload: result,
        loading: false,
      });
      setInstallFlavor('binary');
    } catch (e) {
      Message.error(errorMessage(e));
    }
  };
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
    {
      title: '节点名称',
      width: 156,
      render: (_: unknown, node: any) => {
        const rMeta = nodeRoleMeta(node.role);
        return (
          <div className="entity-cell">
            <Typography.Text bold>{node.name}</Typography.Text>
            <Space size={4} wrap>
              <Tag size="small" color={rMeta.color}>{rMeta.short}</Tag>
              <Typography.Text type="secondary">{node.group || '默认分组'}</Typography.Text>
            </Space>
            {hasMultiDomain && <Tag size="small">{domainLabel(node.primary_domain_id, node.primary_domain_name, domainMap)}</Tag>}
          </div>
        );
      },
    },
    { title: '连接 / 业务健康', width: 150, render: (_: unknown, node: any) => {
      const { connection } = observation(node, observedNow);
      const [label, color] = statusMap[connection] || [connection || '未知', 'gray'];
      const statusBadge = connection === 'quarantined'
        ? <Tag className="risk-tag" color={riskMeta('high').color}>{label}</Tag>
        : <Tag color={color}>{label}</Tag>;
      return <div className="entity-cell node-summary">
        <Space size={8}>{statusBadge}<NodeHealth node={node} now={observedNow} /></Space>
        <small title="最近心跳">{formatTime(node.last_heartbeat_at)}</small>
      </div>;
    } },
    { title: '节点地址', width: 174, render: (_: unknown, node: any) => {
      const mode = addressModeMap[node.address_mode] || '自动';
      const addresses = `${mode} · 公网 ${node.public_ip || '未识别'} · 私网 ${node.private_ips?.length || 0} 个`;
      return <div className="node-address-cell">
        <NodeAddress value={node.ip} />
        <Tooltip content={addresses}><Typography.Text className="node-address-meta" type="secondary" ellipsis>{addresses}</Typography.Text></Tooltip>
      </div>;
    } },
    { title: 'Agent 版本', width: 148, render: (_: unknown, node: any) => <div className="entity-cell node-summary">
      <span>{node.version || '—'}</span>
      <small>{osLabel(node.os)} / {node.arch || '—'}</small>
    </div> },
    { title: '配置 / 上传', width: 146, render: (_: unknown, node: any) => {
      const { pending, delivery, lastKnown, forecast } = observation(node, observedNow);
      const rawQueued = Number(node.queued_events || 0);
      return <div className="entity-cell node-summary">
        <PotSync node={node} lastKnown={lastKnown} />
        {pending && pending > 0 ? (
          <small className={delivery?.high ? 'node-queue-high' : undefined}>
            待上传 {pending.toLocaleString()} 条{forecast && <span aria-label="队列增长中" title="队列增长中，展开查看估算"> ↗</span>}
          </small>
        ) : rawQueued > 0 ? (
          <small>积压队列 {rawQueued.toLocaleString()} 条</small>
        ) : null}
      </div>;
    } },
    { title: '扫描记录', width: 112, render: (_: unknown, node: any) => {
      const [label, color] = senseStatusMap[node.sense?.actual_status] || senseStatusMap.disabled;
      return <div className="entity-cell node-summary"><Tag color={color}>{label}</Tag>
        {node.sense?.detections > 0 && <small>{node.sense.detections} 次</small>}
      </div>;
    } },
    { title: '节点证书', width: 108, render: (_: unknown, node: any) => {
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
    { title: '操作', width: 208, fixed: 'right', render: (_: unknown, node: any) => {
      const isQuarantined = node.status === 'quarantined';
      const canContain = role !== 'viewer' && node.status !== 'revoked' && (isQuarantined || node.id !== BUILTIN_NODE_ID);
      return <div className="entity-cell" onClick={(e) => e.stopPropagation()}>
        <Space size={2}>
          <Button type="text" size="mini" disabled={role === 'viewer'} onClick={() => openAddress(node)}>地址</Button>
          <Button type="text" size="mini" disabled={role === 'viewer'} onClick={() => openSense(node)}>扫描设置</Button>
          {canContain && (isQuarantined ? (
            <Popconfirm title="确认解除隔离并恢复节点配置同步？" onOk={() => unquarantine.mutate(node.id)}>
              <Button type="text" size="mini" status="warning" loading={unquarantine.isPending && unquarantine.variables === node.id}>解除隔离</Button>
            </Popconfirm>
          ) : (
            <Popconfirm
              title="确认隔离此节点？隔离后将立即下线节点蜜罐与诱饵、剥离牵引密钥并阻断事件摄取。"
              okButtonProps={{ status: 'danger' }}
              onOk={() => quarantine.mutate(node.id)}
            >
              <Button type="text" size="mini" status="warning" loading={quarantine.isPending && quarantine.variables === node.id}>隔离节点</Button>
            </Popconfirm>
          ))}
        </Space>
        {node.id === BUILTIN_NODE_ID ? <span><Tag color="arcoblue">本机原生 Agent</Tag></span> : <Space size={2}>
          <Button type="text" size="mini" disabled={role === 'viewer'} onClick={() => void issueInstaller(node)}>安装</Button>
          <Button type="text" size="mini" disabled={role === 'viewer'} onClick={() => void rotate(node)}>重发令牌</Button>
          {role === 'admin' && <Popconfirm title="确认删除此节点？" onOk={() => remove.mutate(node.id)}>
            <Button type="text" size="mini" status="danger" aria-label="删除节点" icon={<IconDelete />} />
          </Popconfirm>}
        </Space>}
      </div>;
    } },
  ];

  const changeDomainFilter = (next?: string) => {
    const updated = new URLSearchParams(params);
    updated.delete('page');
    if (next) updated.set('network_domain_id', next);
    else updated.delete('network_domain_id');
    setParams(updated);
  };

  const rawInstallerPayload = installerState?.payload;
  const fallbackInstallCmd = rawInstallerPayload?.install_command || rawInstallerPayload?.command;
  const installerCommands = rawInstallerPayload?.install_commands
    || rawInstallerPayload?.commands
    || (rawInstallerPayload?.linux ? rawInstallerPayload : null)
    || (fallbackInstallCmd ? { linux: fallbackInstallCmd } : null);
  const installerOS = String(installerState?.node?.os || '').toLowerCase();
  const installerDefaultTab = installerOS === 'windows' ? 'windows' : installerOS === 'darwin' && installerCommands?.darwin ? 'darwin' : 'linux';
  const currentEdgeRev = edgeSaveReceipt?.revision ?? edgeNode?.labels?._edge_revision;
  const currentEdgeReceipt = edgeReceiptOf(edgeNode);

  return <>
    <PageHeader title="Agent 节点" description="管理已接入节点、在线状态、事件上传队列与边缘转发配置。" extra={<Space wrap>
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
        focusedID && query.isSuccess && !rows.length ? (
          <Empty
            description={
              <Space direction="vertical" size={8} align="center">
                <span>未找到对应节点，请核对节点 ID。</span>
                <Button size="small" type="primary" onClick={() => setParams({})}>查看全部节点</Button>
              </Space>
            }
          />
        ) :
        <Table key={JSON.stringify([focusedID, page])} rowKey="id" loading={query.isLoading} data={rows} columns={columns}
          noDataElement={
            <Empty
              description={
                <Space direction="vertical" size={8} align="center">
                  <span>{selectedDomain ? '当前网络域暂无纳管节点' : '暂无纳管节点'}</span>
                  <Space wrap>
                    {selectedDomain && <Button size="small" onClick={() => changeDomainFilter(undefined)}>清除筛选</Button>}
                    {role !== 'viewer' && <Button size="small" type="primary" icon={<IconPlus />} onClick={() => setVisible(true)}>增加节点</Button>}
                  </Space>
                </Space>
              }
            />
          }
          pagination={focusedID ? false : { pageSize, current: page, total, onChange: (next) => { const nextParams = new URLSearchParams(params); if (next === 1) nextParams.delete('page'); else nextParams.set('page', String(next)); setParams(nextParams); } }}
          defaultExpandedRowKeys={focusedID ? [focusedID] : []}
          expandedRowRender={(node: any) => <NodeDetails node={node} observedNow={observedNow} hasMultiDomain={hasMultiDomain} onOpenDomains={openDomains} onOpenEdgeRoutes={openEdgeRoutes} onUnquarantine={(id) => unquarantine.mutate(id)} unquarantining={unquarantine.isPending && unquarantine.variables === node.id} />}
          expandProps={{ expandRowByClick: true }} scroll={{ x: 1260 }} />}
    </div>

    <Modal title="新建蜜罐节点" visible={visible} onCancel={() => setVisible(false)} onOk={() => form.validate().then(create.mutate)} confirmLoading={create.isPending}>
      {query.data?.local_enrollment && <Alert type="warning" content={localEnrollmentHint} style={{ marginBottom: 12 }} />}
      <Form form={form} layout="vertical">
        <Form.Item label="节点名称" field="name" rules={[{ required: true }]}><Input placeholder="例如：上海办公网-01" /></Form.Item>
        <Form.Item
          label="节点角色"
          field="role"
          initialValue="full"
          extra="标准节点：运行蜜罐服务；边缘转发节点：仅转发流量，不在本地运行页面；隔离沙箱节点：承接边缘转发流量。"
        >
          <Select options={nodeRoleOptions} />
        </Form.Item>
        <Form.Item label="节点分组" field="group"><Input placeholder="默认分组" /></Form.Item>
        {hasMultiDomain && <Form.Item label="所属网络域" field="primary_domain_id" initialValue={DEFAULT_DOMAIN_ID}><Select options={domainOptions} /></Form.Item>}
        <Form.Item label="预期系统" field="os" initialValue="linux"><Select options={[{ label: 'Linux', value: 'linux' }, { label: 'macOS (Darwin)', value: 'darwin' }, { label: 'Windows', value: 'windows' }]} /></Form.Item>
        <Form.Item label="预设访问地址" field="ip" extra="可选；填写后按自定义地址保存，留空则自动优先选择 Server 识别到的公网地址"><Input placeholder="例如：203.0.113.10" /></Form.Item>
      </Form>
    </Modal>

    <Modal
      title="安装节点端"
      visible={Boolean(installerState)}
      onCancel={() => setInstallerState(null)}
      footer={<Button type="primary" onClick={() => setInstallerState(null)}>关闭</Button>}
      style={{ width: 740, maxWidth: 'calc(100vw - 24px)' }}
    >
      {installerState && (
        <div>
          {installerCommands?.local_enrollment && <Alert type="warning" content={localEnrollmentHint} style={{ marginBottom: 12 }} />}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
            <Space size={10} wrap>
              <Typography.Text bold>安装节点角色</Typography.Text>
              <Radio.Group
                type="button"
                size="small"
                value={installerState.role}
                onChange={(nextRole) => void fetchInstallCommand(installerState.node, String(nextRole))}
              >
                <Radio value="full">标准节点</Radio>
                <Radio value="edge_lite">边缘转发节点</Radio>
                <Radio value="sandbox">隔离沙箱节点</Radio>
              </Radio.Group>
            </Space>
            <Radio.Group
              type="button"
              size="small"
              value={installFlavor}
              onChange={(val) => setInstallFlavor(val as 'binary' | 'docker')}
            >
              <Radio value="binary">Binary 原生部署</Radio>
              <Radio value="docker">Docker 容器</Radio>
            </Radio.Group>
          </div>
          {installerState.role === 'sandbox' && (
            <Alert
              type="info"
              style={{ marginBottom: 12 }}
              content="隔离沙箱节点需配置 --sandbox-listen 与 --allowed-edge-nodes，仅接收授权边缘节点的加密转发流量。"
            />
          )}
          <Typography.Paragraph type="secondary">节点端是独立 Go 二进制，由系统服务或容器原生运行。注册令牌仅本次显示，30 分钟内有效；注册后事件、心跳与控制通道全部使用 TLS 1.3 双向证书认证（所属网络域的中继/代理参数已自动注入）。</Typography.Paragraph>
          <Spin loading={installerState.loading} style={{ display: 'block' }}>
            {installerCommands ? (
              installFlavor === 'docker' ? (
                <div>
                  <Typography.Paragraph type="secondary">
                    适用于不可变容器环境（自动禁用自升级并保留只读模板挂载；若使用主机网络或空闲 IP 引流能力请保持 <Typography.Text code>--network host</Typography.Text> 与 <Typography.Text code>NET_ADMIN/NET_RAW</Typography.Text>）。
                  </Typography.Paragraph>
                  {installerCommands.docker ? (
                    <Command value={installerCommands.docker} label="Docker 安装命令" />
                  ) : (
                    <Alert type="info" content="当前节点角色或服务端暂未生成独立 Docker 命令，请切换至 Binary 原生部署或手动配置容器启动参数。" />
                  )}
                </div>
              ) : (
                <Tabs defaultActiveTab={installerDefaultTab}>
                  <Tabs.TabPane key="linux" title="Linux">
                    <Typography.Paragraph type="secondary">支持 AMD64、ARM64、x86、ARMv7 与 LoongArch，自动注册 systemd 服务。</Typography.Paragraph>
                    <Command value={installerCommands.linux} label="Linux 安装命令" />
                  </Tabs.TabPane>
                  {installerCommands.darwin && <Tabs.TabPane key="darwin" title="macOS (Darwin)">
                    <Typography.Paragraph type="secondary">支持 Apple Silicon (ARM64) 与 Intel (AMD64)，注册为 launchd 守护进程。</Typography.Paragraph>
                    <Command value={installerCommands.darwin} label="macOS 安装命令" />
                  </Tabs.TabPane>}
                  <Tabs.TabPane key="windows" title="Windows">
                    <Typography.Paragraph type="secondary">支持 AMD64、ARM64 与 x86，请在管理员 PowerShell 中注册 Windows Service。</Typography.Paragraph>
                    <Command value={installerCommands.windows} label="Windows 安装命令" />
                  </Tabs.TabPane>
                </Tabs>
              )
            ) : (
              <Typography.Text type="secondary">正在生成安装命令…</Typography.Text>
            )}
          </Spin>
        </div>
      )}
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

    <Modal title={`${senseNode?.name || '节点'} · 全端口扫描记录`} visible={senseVisible} onCancel={() => setSenseVisible(false)} onOk={submitSense} confirmLoading={senseLoading || saveSense.isPending} style={{ width: 720 }}>
      <Alert type="info" content="Linux Agent 通过 AF_PACKET 被动观察入站 TCP SYN 与 UDP 探测，不开放端口、不修改防火墙。启用后需要 root 或 CAP_NET_RAW 权限；Windows Agent 暂不支持。" style={{ marginBottom: 20 }} />
      <Form form={senseForm} layout="vertical" disabled={senseLoading || role === 'viewer'}>
        <Grid.Row gutter={20}>
          <Grid.Col xs={24} sm={8}><Form.Item label="启用扫描记录" field="enabled" triggerPropName="checked"><Switch /></Form.Item></Grid.Col>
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

    <Modal
      title={`${edgeNode?.name || '边缘节点'} · 边缘转发路由`}
      visible={edgeVisible}
      onCancel={() => setEdgeVisible(false)}
      onOk={submitEdgeRoutes}
      confirmLoading={saveEdgeRoutes.isPending}
      style={{ width: 880, maxWidth: 'calc(100vw - 24px)' }}
    >
      <Alert type="info" style={{ marginBottom: 12 }} content="将边缘节点指定端口收到的流量加密转发至后端沙箱蜜罐，边缘节点本地不保存业务页面。" />
      <Descriptions
        border
        size="small"
        column={{ xs: 1, sm: 3 }}
        style={{ marginBottom: 14 }}
        data={[
          { label: '目标版本', value: currentEdgeRev ? <Tag color="arcoblue">v{String(currentEdgeRev)}</Tag> : '尚未配置' },
          { label: '已应用版本 / 状态', value: currentEdgeReceipt ? <Tag color={currentEdgeReceipt.status === 'error' ? 'red' : 'green'}>v{currentEdgeReceipt.applied_revision} · {currentEdgeReceipt.status}</Tag> : '等待回执' },
          {
            label: '回执摘要',
            value: currentEdgeReceipt?.applied_digest
              ? <Typography.Text code copyable>{String(currentEdgeReceipt.applied_digest)}</Typography.Text>
              : <Typography.Text type="secondary">待节点回执</Typography.Text>,
          },
        ]}
      />
      {Array.isArray(currentEdgeReceipt?.warnings) && currentEdgeReceipt.warnings.length > 0 && (
        <Alert type="warning" style={{ marginBottom: 12 }} content={`节点告警：${currentEdgeReceipt.warnings.join('；')}`} />
      )}
      {currentEdgeReceipt?.error && (
        <Alert type="error" style={{ marginBottom: 12 }} content={`节点回执错误：${currentEdgeReceipt.error}`} />
      )}
      <Form
        form={edgeForm}
        layout="vertical"
        onValuesChange={(changed) => {
          const changedTunnels = changed?.tunnels;
          if (!Array.isArray(changedTunnels)) return;
          changedTunnels.forEach((patch, idx) => {
            if (patch && Object.prototype.hasOwnProperty.call(patch, 'target_pot_id') && patch.target_pot_id) {
              const pot = potMap.get(patch.target_pot_id);
              if (pot?.port) {
                edgeForm.setFieldValue(`tunnels[${idx}].target_port`, Number(pot.port));
              }
            }
          });
        }}
      >
        <Form.List field="tunnels">
          {(fields, { add, remove }) => <>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
              <Typography.Text bold>边缘转发规则（{fields.length} 条）</Typography.Text>
              <Button
                size="small"
                icon={<IconPlus />}
                onClick={() => add({
                  network_domain_id: edgeNode?.primary_domain_id || DEFAULT_DOMAIN_ID,
                  listen_mode: 'port_bind',
                  bind_ip: '',
                  protocol: 'tcp',
                  listen_port: 8443,
                  sandbox_node_id: sandboxNodeOptions[0]?.value,
                  sandbox_addr: '',
                  target_port: 8443,
                  max_conns: 1024,
                  idle_timeout_sec: 120,
                })}
              >
                添加路由
              </Button>
            </div>
            {fields.length === 0 && <Empty description="暂无边缘转发规则，点击右上角添加路由" />}
            {fields.map((item, idx) => {
              const rowSandboxID = watchedTunnels?.[idx]?.sandbox_node_id;
              return (
                <div className="edge-route-card" key={item.key}>
                  <div className="edge-route-card-head">
                    <Typography.Text bold>路由 #{idx + 1}</Typography.Text>
                    <Button type="text" status="danger" size="mini" aria-label="移除路由" icon={<IconDelete />} onClick={() => remove(idx)}>
                      移除
                    </Button>
                  </div>
                  <div className="edge-route-grid">
                    <Form.Item label="所属网络域" field={`${item.field}.network_domain_id`} rules={[{ required: true }]}>
                      <Select options={domainOptions} />
                    </Form.Item>
                    <Form.Item label="监听模式" field={`${item.field}.listen_mode`} rules={[{ required: true }]}>
                      <Select options={[{ label: '端口监听', value: 'port_bind' }, { label: '空闲 IP 透明代理', value: 'darkip_tproxy' }]} />
                    </Form.Item>
                    <Form.Item label="监听绑定 IP" field={`${item.field}.bind_ip`}>
                      <Input allowClear placeholder="留空通配监听" />
                    </Form.Item>
                    <Form.Item label="协议" field={`${item.field}.protocol`} rules={[{ required: true }]}>
                      <Select options={[{ label: 'TCP', value: 'tcp' }, { label: 'UDP', value: 'udp' }]} />
                    </Form.Item>
                    <Form.Item label="边缘端口" field={`${item.field}.listen_port`} rules={[{ required: true }]}>
                      <InputNumber min={0} max={65535} precision={0} style={{ width: '100%' }} />
                    </Form.Item>
                    <Form.Item label="沙箱节点" field={`${item.field}.sandbox_node_id`} rules={[{ required: true, message: '请选择沙箱节点' }]}>
                      <Select showSearch placeholder="选择沙箱/承载节点" options={sandboxNodeOptions} />
                    </Form.Item>
                    <Form.Item label="直连沙箱地址" field={`${item.field}.sandbox_addr`}>
                      <Input allowClear placeholder="留空经 :8443 控制面中继" />
                    </Form.Item>
                    <Form.Item label="目标蜜罐实例" field={`${item.field}.target_pot_id`} rules={[{ required: true, message: '请选择目标蜜罐' }]}>
                      <Select showSearch placeholder="选择目标蜜罐实例" options={potOptionsForSandbox(rowSandboxID)} />
                    </Form.Item>
                    <Form.Item label="目标端口" field={`${item.field}.target_port`} rules={[{ required: true }]}>
                      <InputNumber min={1} max={65535} precision={0} style={{ width: '100%' }} />
                    </Form.Item>
                    <Form.Item label="最大并发连接" field={`${item.field}.max_conns`} initialValue={1024}>
                      <InputNumber min={1} max={65535} precision={0} style={{ width: '100%' }} />
                    </Form.Item>
                    <Form.Item label="空闲超时（秒）" field={`${item.field}.idle_timeout_sec`} initialValue={120}>
                      <InputNumber min={5} max={86400} precision={0} style={{ width: '100%' }} />
                    </Form.Item>
                  </div>
                </div>
              );
            })}
          </>}
        </Form.List>
      </Form>
    </Modal>
  </>;
}