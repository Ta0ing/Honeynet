import { useState } from 'react';
import {
  Alert, Button, Empty, Form, Input, InputNumber, Message, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Tooltip, Typography,
} from '@arco-design/web-react';
import { IconDelete, IconEdit, IconPlus, IconRefresh, IconStop, IconSync } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, errorCode, errorMessage } from '../api';
import { DEFAULT_DOMAIN_ID, domainLabel, type NetworkDomain } from '../domains';
import { formatHostPort } from '../presentation';
import { useAuth } from '../store';

const sessionStateMeta: Record<string, { label: string; color: string }> = {
  established: { label: '已建立', color: 'green' },
  connect: { label: '连接中', color: 'arcoblue' },
  active: { label: '尝试连接', color: 'arcoblue' },
  opensent: { label: '协商中', color: 'arcoblue' },
  openconfirm: { label: '协商中', color: 'arcoblue' },
  idle: { label: '空闲', color: 'gray' },
  error: { label: '连接异常', color: 'red' },
};

function formatUptime(seconds?: number) {
  const s = Number(seconds || 0);
  if (s <= 0) return '—';
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

function parseCommunities(raw: string): string[] {
  return raw
    .split(/[\s,，]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function isValidHostIPInput(value?: string): boolean {
  const text = String(value || '').trim();
  if (!text || text.includes('/')) return false;
  if (text.includes(':')) return /^[0-9a-fA-F:]+$/.test(text) && !text.includes(':::');
  const parts = text.split('.');
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

function formatAnnouncedPrefixLabel(prefixes: string[], count: number, peerIP?: string): string {
  const hasV6 = prefixes.some((p) => p.endsWith('/128') || p.includes(':'));
  const hasV4 = prefixes.some((p) => p.endsWith('/32') || (!p.includes(':') && p.length > 0));
  if (hasV6 && hasV4) return `${count} 条 /32·/128`;
  if (hasV6 || (count === 0 && String(peerIP || '').includes(':'))) return `${count} 条 /128`;
  return `${count} 条 /32`;
}

export default function SteeringBgpPanel({
  domainFilter,
  hasMultiDomain,
  domainMap,
  domainOptions,
  toolbarExtra,
  viewSelector,
}: {
  domainFilter: string;
  hasMultiDomain: boolean;
  domainMap: Map<string, NetworkDomain>;
  domainOptions: { label: string; value: string }[];
  toolbarExtra?: React.ReactNode;
  viewSelector: React.ReactNode;
}) {
  const role = useAuth((s) => s.user?.role);
  const isAdmin = role === 'admin';
  const canOperate = isAdmin || role === 'operator';
  const client = useQueryClient();

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<any>(null);
  const [withdrawTarget, setWithdrawTarget] = useState<any>(null);
  const [withdrawReason, setWithdrawReason] = useState('紧急撤回全部宣告路由');
  const [withdrawDisable, setWithdrawDisable] = useState(false);
  const [form] = Form.useForm();
  const nextHopMode = Form.useWatch('next_hop_mode', form);

  const peers = useQuery<any>({
    queryKey: ['steering', 'bgp-peers', domainFilter],
    queryFn: ({ signal }) => api.get('/steering/bgp/peers', {
      params: { network_domain_id: domainFilter || undefined },
      signal,
    }),
  });

  const invalidateAll = () => {
    void client.invalidateQueries({ queryKey: ['steering'] });
  };

  const openModal = (row?: any) => {
    setEditing(row || null);
    form.setFieldsValue(row ? {
      name: row.name,
      network_domain_id: row.network_domain_id || DEFAULT_DOMAIN_ID,
      enabled: row.enabled !== false,
      peer_ip: row.peer_ip,
      peer_port: row.peer_port || 179,
      peer_asn: row.peer_asn,
      local_asn: row.local_asn,
      router_id: row.router_id,
      next_hop_mode: row.next_hop_mode || 'node_ip',
      explicit_next_hop: row.explicit_next_hop || '',
      hold_time_seconds: row.hold_time_seconds ?? 90,
      keepalive_seconds: row.keepalive_seconds ?? 30,
      ebgp_multihop_ttl: row.ebgp_multihop_ttl ?? 2,
      communities_text: Array.isArray(row.communities) ? row.communities.join(', ') : '',
      local_pref: row.local_pref ?? 200,
      md5_password: '',
      auto_announce_dark_ips: row.auto_announce_dark_ips !== false,
    } : {
      name: '',
      network_domain_id: domainFilter || DEFAULT_DOMAIN_ID,
      enabled: true,
      peer_ip: '',
      peer_port: 179,
      peer_asn: 65000,
      local_asn: 65001,
      router_id: '',
      next_hop_mode: 'node_ip',
      explicit_next_hop: '',
      hold_time_seconds: 90,
      keepalive_seconds: 30,
      ebgp_multihop_ttl: 2,
      communities_text: '65000:666',
      local_pref: 200,
      md5_password: '',
      auto_announce_dark_ips: true,
    });
    setModalOpen(true);
  };

  const savePeer = useMutation({
    mutationFn: async () => {
      const v = await form.validate();
      const payload: Record<string, unknown> = {
        name: v.name.trim(),
        network_domain_id: v.network_domain_id || DEFAULT_DOMAIN_ID,
        enabled: v.enabled !== false,
        peer_ip: v.peer_ip.trim(),
        peer_port: Number(v.peer_port || 179),
        peer_asn: Number(v.peer_asn),
        local_asn: Number(v.local_asn),
        router_id: v.router_id.trim(),
        next_hop_mode: v.next_hop_mode || 'node_ip',
        explicit_next_hop: v.next_hop_mode === 'explicit' ? (v.explicit_next_hop?.trim() || '') : '',
        hold_time_seconds: Number(v.hold_time_seconds ?? 90),
        keepalive_seconds: Number(v.keepalive_seconds ?? 30),
        ebgp_multihop_ttl: Number(v.ebgp_multihop_ttl ?? 1),
        communities: parseCommunities(String(v.communities_text || '')),
        local_pref: Number(v.local_pref ?? 200),
        auto_announce_dark_ips: v.auto_announce_dark_ips !== false,
      };
      const pwd = String(v.md5_password || '').trim();
      if (pwd) payload.md5_password = pwd;
      else if (editing && editing.has_md5_password) payload.md5_password = '********';

      if (editing) {
        return api.put(`/steering/bgp/peers/${encodeURIComponent(editing.id)}`, {
          ...payload,
          revision: editing.revision,
        });
      }
      return api.post('/steering/bgp/peers', payload);
    },
    onSuccess: () => {
      setModalOpen(false);
      setEditing(null);
      form.resetFields();
      invalidateAll();
      Message.success(editing ? 'BGP 对等体配置已更新' : 'BGP 对等体已添加');
    },
    onError: (e) => {
      const code = errorCode(e);
      if (code === 'PROTECTED_ADDRESS') {
        Message.error('对等体或下一跳地址命中受保护地址，已阻断保存');
      } else if (code === 'BGP_PEER_EXISTS') {
        Message.error('同网络域内已存在相同对等体地址配置');
      } else {
        Message.error(errorMessage(e));
      }
    },
  });

  const removePeer = useMutation({
    mutationFn: (row: any) => api.delete(`/steering/bgp/peers/${encodeURIComponent(row.id)}`, {
      params: { revision: row.revision },
    }),
    onSuccess: () => {
      invalidateAll();
      Message.success('BGP 对等体已删除并撤回相关路由');
    },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const resyncPeer = useMutation({
    mutationFn: (id: string) => api.post<unknown, any>(`/steering/bgp/peers/${encodeURIComponent(id)}/resync`),
    onSuccess: (res: any) => {
      invalidateAll();
      Message.success(`BGP 路由重新同步完成（宣告 ${res?.announced ?? 0}，撤回 ${res?.withdrawn ?? 0}）`);
    },
    onError: (e) => {
      const code = errorCode(e);
      if (code === 'BGP_SESSION_NOT_ESTABLISHED') {
        Message.error('BGP 会话尚未建立，无法同步路由');
      } else if (code === 'BGP_PEER_DISABLED') {
        Message.error('该 BGP 对等体已停用，请先启用后再同步');
      } else {
        Message.error(errorMessage(e));
      }
    },
  });

  const withdrawAll = useMutation({
    mutationFn: () => api.post<unknown, any>(`/steering/bgp/peers/${encodeURIComponent(withdrawTarget.id)}/withdraw-all`, {
      reason: withdrawReason.trim() || '紧急撤回全部宣告路由',
      disable_peer: withdrawDisable,
    }),
    onSuccess: (res: any) => {
      setWithdrawTarget(null);
      invalidateAll();
      Message.success(`已撤回 ${res?.withdrawn_count ?? 0} 条主机路由`);
    },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const items: any[] = peers.data?.items || [];

  const columns: any[] = [
    {
      title: '对等体 / 网络域',
      width: 166,
      render: (_: unknown, r: any) => <div className="entity-cell">
        <Typography.Text bold>{r.name}</Typography.Text>
        <Typography.Text type="secondary" code style={{ whiteSpace: 'nowrap' }}>{formatHostPort(r.peer_ip, r.peer_port || 179)}</Typography.Text>
        {hasMultiDomain && <Typography.Text type="secondary">{domainLabel(r.network_domain_id, r.network_domain_name, domainMap)}</Typography.Text>}
      </div>,
    },
    {
      title: 'BGP 会话状态',
      width: 152,
      render: (_: unknown, r: any) => {
        const key = String(r.session_state || 'idle').toLowerCase();
        const meta = sessionStateMeta[key] || { label: r.session_state || '空闲', color: 'gray' };
        return <div className="entity-cell">
          <Space size={4}>
            <Tag size="small" color={meta.color}>{meta.label}</Tag>
            {!r.enabled && <Tag size="small" color="gray">已停用</Tag>}
          </Space>
          <Typography.Text type="secondary">在线：{formatUptime(r.uptime_seconds)}</Typography.Text>
          {r.last_error && <Tooltip content={r.last_error}><Typography.Text type="error" ellipsis={{ showTooltip: false }}>{r.last_error}</Typography.Text></Tooltip>}
        </div>;
      },
    },
    {
      title: 'ASN / Router ID',
      width: 175,
      render: (_: unknown, r: any) => <div className="entity-cell">
        <span>Local AS <b>{r.local_asn}</b> → Peer AS <b>{r.peer_asn}</b></span>
        <Typography.Text type="secondary" code>RID {r.router_id}</Typography.Text>
      </div>,
    },
    {
      title: '下一跳与策略属性',
      width: 205,
      render: (_: unknown, r: any) => {
        const md5Unsupported = Boolean(r.has_md5_password && r.md5_enforced === false && r.md5_unsupported_reason);
        return <div className="entity-cell">
          <Typography.Text type="secondary">
            {r.next_hop_mode === 'explicit' ? `指定 ${r.explicit_next_hop || '—'}` : '承接节点地址'} · LP {r.local_pref ?? 200}
          </Typography.Text>
          <Space size={4} wrap>
            {Array.isArray(r.communities) && r.communities.map((c: string) => <Tag key={c} size="small">{c}</Tag>)}
            {r.has_md5_password && (md5Unsupported
              ? <Tooltip content={r.md5_unsupported_reason}><Tag size="small" color="orange">TCP MD5 未生效</Tag></Tooltip>
              : <Tag size="small" color="arcoblue">TCP MD5</Tag>)}
          </Space>
          {md5Unsupported && <Tooltip content={r.md5_unsupported_reason}>
            <Typography.Text type="warning" style={{ fontSize: 12 }} ellipsis={{ showTooltip: false }}>{r.md5_unsupported_reason}</Typography.Text>
          </Tooltip>}
        </div>;
      },
    },
    {
      title: '已宣告主机前缀',
      width: 207,
      render: (_: unknown, r: any) => {
        const list: string[] = Array.isArray(r.announced_prefixes) ? r.announced_prefixes : [];
        const count = r.announced_count ?? list.length;
        return <Tooltip content={list.length ? list.join(', ') : '当前无已宣告前缀'}>
          <div className="entity-cell">
            <Tag color={count > 0 ? 'arcoblue' : 'gray'} style={{ alignSelf: 'flex-start' }}>{formatAnnouncedPrefixLabel(list, count, r.peer_ip)}</Tag>
            {list[0] && (
              <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 4 }}>
                <Typography.Text type="secondary" code style={{ overflowWrap: 'anywhere' }}>{list[0]}</Typography.Text>
                {list.length > 1 && <Tag size="small" color="gray" style={{ flexShrink: 0 }}>+{list.length - 1}</Tag>}
              </div>
            )}
          </div>
        </Tooltip>;
      },
    },
    ...(canOperate ? [{
      title: '操作',
      width: isAdmin ? 245 : 175,
      fixed: 'right',
      render: (_: unknown, r: any) => <Space size={4} wrap>
        <Button size="mini" type="text" icon={<IconSync />} loading={resyncPeer.isPending} onClick={() => resyncPeer.mutate(r.id)}>重新同步</Button>
        <Button size="mini" type="text" status="danger" icon={<IconStop />} onClick={() => {
          setWithdrawReason('紧急撤回全部宣告路由');
          setWithdrawDisable(false);
          setWithdrawTarget(r);
        }}>撤回全部路由</Button>
        {isAdmin && <>
          <Button size="mini" type="text" icon={<IconEdit />} onClick={() => openModal(r)}>编辑</Button>
          <Popconfirm title="确认删除该 BGP 对等体？删除前将自动撤回所有宣告路由。" onOk={() => removePeer.mutate(r)}>
            <Button size="mini" type="text" status="danger" aria-label="删除 BGP 对等体" icon={<IconDelete />} />
          </Popconfirm>
        </>}
      </Space>,
    }] : []),
  ];

  return <>
    <div className="steering-toolbar">
      {viewSelector}
      <Space wrap>
        {toolbarExtra}
        <Button size="small" icon={<IconRefresh />} loading={peers.isFetching} onClick={invalidateAll}>刷新会话</Button>
        {isAdmin && <Button size="small" type="primary" icon={<IconPlus />} onClick={() => openModal()}>添加 BGP 对等体</Button>}
      </Space>
    </div>

    <div className="table-panel">
      {peers.isError
        ? <Alert type="warning" content="BGP 对等体列表暂不可用。" style={{ margin: 12 }} />
        : <Table
          rowKey="id"
          loading={peers.isLoading}
          data={items}
          columns={columns}
          pagination={false}
          noDataElement={
            <Empty
              description={
                <Space direction="vertical" size={8} align="center">
                  <span>暂无 BGP 路由宣告对等体</span>
                  {isAdmin && (
                    <Button size="small" type="primary" icon={<IconPlus />} onClick={() => openModal()}>
                      添加 BGP 对等体
                    </Button>
                  )}
                </Space>
              }
            />
          }
          scroll={{ x: 1150 }}
        />}
    </div>

    <Modal title={editing ? '编辑 BGP 对等体' : '添加 BGP 对等体'} visible={modalOpen} style={{ width: 680 }} onCancel={() => setModalOpen(false)} onOk={() => savePeer.mutate()} confirmLoading={savePeer.isPending}>
      <Alert type="info" style={{ marginBottom: 14 }} content="仅宣告 IPv4 /32 与 IPv6 /128 单主机路由，宣告前自动校验受保护地址与已知活跃资产。" />
      {Boolean(editing?.has_md5_password && editing?.md5_enforced === false && editing?.md5_unsupported_reason) && (
        <Alert type="warning" style={{ marginBottom: 14 }} content={editing.md5_unsupported_reason} />
      )}
      <Form form={form} layout="vertical">
        <div className="steering-pair">
          <Form.Item label="对等体名称" field="name" rules={[{ required: true }]}><Input placeholder="例如：core-rr-dmz-01" /></Form.Item>
          {hasMultiDomain && <Form.Item label="所属网络域" field="network_domain_id"><Select options={domainOptions} /></Form.Item>}
        </div>
        <div className="steering-pair">
          <Form.Item label="对等体 IP (Peer IP)" field="peer_ip" rules={[{ required: true }, { validator: (v, cb) => (isValidHostIPInput(v) ? cb() : cb('请输入有效的 IPv4 或 IPv6 单机地址')) }]}>
            <Input placeholder="192.0.2.254 或 2001:db8::254" />
          </Form.Item>
          <Form.Item label="端口 (Peer Port)" field="peer_port"><InputNumber min={1} max={65535} style={{ width: '100%' }} /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="本地 AS 号 (Local ASN)" field="local_asn" rules={[{ required: true }]}><InputNumber min={1} max={4294967295} style={{ width: '100%' }} /></Form.Item>
          <Form.Item label="对等体 AS 号 (Peer ASN)" field="peer_asn" rules={[{ required: true }]}><InputNumber min={1} max={4294967295} style={{ width: '100%' }} /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="Router ID" field="router_id" rules={[{ required: true }]}><Input placeholder="192.0.2.10" /></Form.Item>
          <Form.Item label="下一跳模式" field="next_hop_mode">
            <Select options={[{ label: '承接节点地址', value: 'node_ip' }, { label: '手动指定下一跳', value: 'explicit' }]} />
          </Form.Item>
        </div>
        {nextHopMode === 'explicit' && <Form.Item label="显式下一跳 IP" field="explicit_next_hop" rules={[{ required: true }, { validator: (v, cb) => (isValidHostIPInput(v) ? cb() : cb('请输入有效的 IPv4 或 IPv6 下一跳地址')) }]}>
          <Input placeholder="192.0.2.12 或 2001:db8::12" />
        </Form.Item>}
        <div className="steering-pair">
          <Form.Item label="Communities（逗号分隔）" field="communities_text"><Input placeholder="65000:666" /></Form.Item>
          <Form.Item label="Local-Pref" field="local_pref"><InputNumber min={0} max={4294967295} style={{ width: '100%' }} /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="Hold Time (秒)" field="hold_time_seconds"><InputNumber min={0} max={65535} style={{ width: '100%' }} /></Form.Item>
          <Form.Item label="Keepalive (秒)" field="keepalive_seconds"><InputNumber min={0} max={21845} style={{ width: '100%' }} /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="eBGP Multihop TTL" field="ebgp_multihop_ttl"><InputNumber min={1} max={255} style={{ width: '100%' }} /></Form.Item>
          <Form.Item label="TCP MD5 认证密钥（可选）" field="md5_password">
            <Input.Password placeholder={editing?.has_md5_password ? '留空保留原密钥' : '可选'} />
          </Form.Item>
        </div>
        <Space size={24}>
          <Form.Item label="启用对等体" field="enabled" triggerPropName="checked"><Switch /></Form.Item>
          <Form.Item label="自动宣告活跃空闲 IP" field="auto_announce_dark_ips" triggerPropName="checked"><Switch /></Form.Item>
        </Space>
      </Form>
    </Modal>

    <Modal
      title={`紧急撤回全部宣告路由 · ${withdrawTarget?.name || ''}`}
      visible={Boolean(withdrawTarget)}
      onCancel={() => setWithdrawTarget(null)}
      onOk={() => withdrawAll.mutate()}
      okText="确认撤回全部路由"
      okButtonProps={{ status: 'danger' }}
      confirmLoading={withdrawAll.isPending}
    >
      <Space direction="vertical" style={{ width: '100%' }} size={12}>
        <Alert type="warning" content="将立即向 BGP 对等体撤回全部已宣告主机路由。" />
        <div>
          <Typography.Text style={{ display: 'block', marginBottom: 6 }}>撤回原因</Typography.Text>
          <Input value={withdrawReason} onChange={setWithdrawReason} />
        </div>
        <Space>
          <Switch checked={withdrawDisable} onChange={setWithdrawDisable} />
          <Typography.Text>同时停用该 BGP 对等体（阻止自动重连与自动宣告）</Typography.Text>
        </Space>
      </Space>
    </Modal>
  </>;
}
