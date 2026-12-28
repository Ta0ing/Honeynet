import { useState } from 'react';
import {
  Alert, Button, Checkbox, Drawer, Empty, Form, Input, InputNumber, Message, Modal,
  Popconfirm, Select, Space, Switch, Table, Tabs, Tag, Typography,
} from '@arco-design/web-react';
import { IconCode, IconCopy, IconDelete, IconEdit, IconPlus, IconStop } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, errorCode, errorMessage, formatTime } from '../api';
import { DEFAULT_DOMAIN_ID, domainLabel, parseAddressTokens, type NetworkDomain } from '../domains';
import { copyText } from '../presentation';
import { useAuth } from '../store';

type SubView = 'leases' | 'policies' | 'connectors';

const kindLabels: Record<string, string> = {
  openresty: 'OpenResty',
  nginx: 'Nginx',
  safeline: '雷池 SafeLine',
  envoy: 'Envoy',
  generic_waf: '通用 WAF',
};
const syncModeLabels: Record<string, string> = { pull: '拉取 Feed', push: 'Webhook 推送', dual: '双向同步' };
const triggerSourceLabels: Record<string, string> = {
  waf_webhook: 'WAF 告警联动',
  internal_detection: '本地规则命中',
  both: '双向自动联动',
};
const leaseStatusMeta: Record<string, [string, string]> = {
  active: ['牵引中', 'arcoblue'],
  revoked: ['已吊销', 'gray'],
  expired: ['已过期', 'gray'],
};

function remainingTTL(expiresAt: string | undefined, status: string, serverNow: number) {
  if (status !== 'active' || !expiresAt) return '—';
  const seconds = Math.max(0, Math.floor((Date.parse(expiresAt) - serverNow) / 1000));
  if (!Number.isFinite(seconds)) return '—';
  if (seconds < 60) return `${seconds} 秒`;
  const mins = Math.floor(seconds / 60);
  if (mins < 60) return `${mins} 分 ${seconds % 60} 秒`;
  return `${Math.floor(mins / 60)} 小时 ${mins % 60} 分`;
}

function SnippetBlock({ title, code }: { title: string; code?: string }) {
  if (!code) return <Typography.Text type="secondary">暂无 {title} 配置模板</Typography.Text>;
  return <div className="code-block">
    {code}
    <Button type="text" icon={<IconCopy />} aria-label={`复制 ${title}`} onClick={() => void copyText(code, `${title} 配置已复制`)} />
  </div>;
}

export default function SteeringWafTab({ domainFilter, hasMultiDomain, domainMap, domainOptions, serverNow }: {
  domainFilter: string;
  hasMultiDomain: boolean;
  domainMap: Map<string, NetworkDomain>;
  domainOptions: { label: string; value: string }[];
  serverNow: number;
}) {
  const role = useAuth((s) => s.user?.role);
  const isAdmin = role === 'admin';
  const canOperate = isAdmin || role === 'operator';
  const client = useQueryClient();

  const [view, setView] = useState<SubView>('leases');
  const [leaseStatus, setLeaseStatus] = useState<string>('active');
  const [attackerFilter, setAttackerFilter] = useState('');
  const [snippetTarget, setSnippetTarget] = useState<any>(null);
  const [secretsModal, setSecretsModal] = useState<Record<string, string> | null>(null);
  const [connVisible, setConnVisible] = useState(false);
  const [editingConn, setEditingConn] = useState<any>(null);
  const [policyVisible, setPolicyVisible] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<any>(null);
  const [leaseVisible, setLeaseVisible] = useState(false);
  const [killVisible, setKillVisible] = useState(false);

  const [connForm] = Form.useForm();
  const [policyForm] = Form.useForm();
  const [leaseForm] = Form.useForm();
  const [killForm] = Form.useForm();

  const connectors = useQuery<any>({
    queryKey: ['steering', 'waf-connectors', domainFilter],
    queryFn: ({ signal }) => api.get('/steering/traction/connectors', { params: { network_domain_id: domainFilter || undefined }, signal }),
  });
  const policies = useQuery<any>({
    queryKey: ['steering', 'waf-policies', domainFilter],
    queryFn: ({ signal }) => api.get('/steering/traction/policies', { params: { network_domain_id: domainFilter || undefined }, signal }),
  });
  const leases = useQuery<any>({
    queryKey: ['steering', 'waf-leases', domainFilter, leaseStatus, attackerFilter],
    queryFn: ({ signal }) => api.get('/steering/traction/leases', {
      params: {
        network_domain_id: domainFilter || undefined,
        status: leaseStatus || undefined,
        attacker_ip: attackerFilter.trim() || undefined,
      },
      signal,
    }),
  });
  const pots = useQuery<any>({
    queryKey: ['pots', 'steering-options'],
    queryFn: ({ signal }) => api.get('/pots', { params: { page: 1, page_size: 200 }, signal }),
    enabled: connVisible || policyVisible || leaseVisible,
  });
  const snippets = useQuery<any>({
    queryKey: ['steering', 'waf-snippets', snippetTarget?.id],
    queryFn: ({ signal }) => api.get(`/steering/traction/connectors/${encodeURIComponent(snippetTarget.id)}/snippets`, { signal }),
    enabled: Boolean(snippetTarget?.id),
    retry: false,
  });

  const connItems: any[] = connectors.data?.items || (Array.isArray(connectors.data) ? connectors.data : []);
  const policyItems: any[] = policies.data?.items || (Array.isArray(policies.data) ? policies.data : []);
  const leaseItems: any[] = leases.data?.items || (Array.isArray(leases.data) ? leases.data : []);
  const potOptions = ((pots.data?.items || []) as any[]).map((pot) => ({
    label: `${pot.name} · ${pot.node?.name || pot.node_id}:${pot.port}`,
    value: pot.id,
  }));

  const invalidateAll = () => {
    void client.invalidateQueries({ queryKey: ['steering'] });
  };

  const saveConn = useMutation({
    mutationFn: async () => {
      const v = await connForm.validate();
      const payload: any = {
        name: v.name.trim(),
        network_domain_id: v.network_domain_id || DEFAULT_DOMAIN_ID,
        kind: v.kind,
        sync_mode: v.sync_mode,
        enabled: v.enabled !== false,
        require_signature: v.require_signature !== false,
        trusted_proxy_cidrs: parseAddressTokens(v.trusted_proxy_cidrs),
        target_pot_id: v.target_pot_id || '',
        target_upstream: v.target_upstream?.trim() || '',
        config: {
          ...(v.push_url?.trim() ? { push_url: v.push_url.trim() } : {}),
          ...(v.inbound_secret?.trim() ? { inbound_secret: v.inbound_secret.trim() } : {}),
        },
        revision: editingConn?.revision,
      };
      if (editingConn) return api.put(`/steering/traction/connectors/${encodeURIComponent(editingConn.id)}`, payload);
      return api.post('/steering/traction/connectors', payload);
    },
    onSuccess: (res: any) => {
      setConnVisible(false);
      setEditingConn(null);
      connForm.resetFields();
      invalidateAll();
      Message.success(editingConn ? '连接器已更新' : '连接器已创建');
      if (res?.pull_token || res?.inbound_secret || res?.agent_hmac_secret) {
        setSecretsModal({
          pull_token: res.pull_token || '',
          inbound_secret: res.inbound_secret || '',
          agent_hmac_secret: res.agent_hmac_secret || '',
        });
      }
    },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const deleteConn = useMutation({
    mutationFn: (row: any) => api.delete(`/steering/traction/connectors/${encodeURIComponent(row.id)}`, { params: { revision: row.revision } }),
    onSuccess: () => { invalidateAll(); Message.success('连接器已删除'); },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const rotateSecrets = useMutation({
    mutationFn: (id: string) => api.post(`/steering/traction/connectors/${encodeURIComponent(id)}/rotate-secrets`),
    onSuccess: (res: any) => {
      invalidateAll();
      setSecretsModal({
        pull_token: res?.pull_token || '',
        inbound_secret: res?.inbound_secret || '',
        agent_hmac_secret: res?.agent_hmac_secret || '',
      });
      Message.success('密钥已轮换并同步目标节点版本');
    },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const testConn = useMutation({
    mutationFn: (id: string) => api.post(`/steering/traction/connectors/${encodeURIComponent(id)}/test`),
    onSuccess: () => Message.success('连接器校验通过'),
    onError: (e) => Message.error(errorMessage(e)),
  });

  const savePolicy = useMutation({
    mutationFn: async () => {
      const v = await policyForm.validate();
      const payload = {
        name: v.name.trim(),
        enabled: v.enabled !== false,
        network_domain_id: v.network_domain_id || DEFAULT_DOMAIN_ID,
        connector_id: v.connector_id,
        trigger_source: v.trigger_source,
        match_conditions: {
          min_severity: v.min_severity || 'high',
          event_types: parseAddressTokens(v.event_types),
          rule_keys: parseAddressTokens(v.rule_keys),
          waf_attack_types: parseAddressTokens(v.waf_attack_types),
          threshold: Number(v.threshold || 1),
          window_seconds: Number(v.window_seconds || 60),
        },
        target_pot_id: v.target_pot_id || '',
        target_upstream: v.target_upstream?.trim() || '',
        ttl_seconds: Number(v.ttl_seconds || 3600),
        revision: editingPolicy?.revision,
      };
      if (editingPolicy) return api.put(`/steering/traction/policies/${encodeURIComponent(editingPolicy.id)}`, payload);
      return api.post('/steering/traction/policies', payload);
    },
    onSuccess: () => {
      setPolicyVisible(false);
      setEditingPolicy(null);
      policyForm.resetFields();
      invalidateAll();
      Message.success(editingPolicy ? '牵引策略已保存' : '牵引策略已创建');
    },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const deletePolicy = useMutation({
    mutationFn: (row: any) => api.delete(`/steering/traction/policies/${encodeURIComponent(row.id)}`, { params: { revision: row.revision } }),
    onSuccess: () => { invalidateAll(); Message.success('牵引策略已删除'); },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const createLease = useMutation({
    mutationFn: async () => {
      const v = await leaseForm.validate();
      return api.post('/steering/traction/leases', {
        network_domain_id: v.network_domain_id || DEFAULT_DOMAIN_ID,
        attacker_ip: v.attacker_ip.trim(),
        connector_id: v.connector_id || undefined,
        target_pot_id: v.target_pot_id || undefined,
        target_upstream: v.target_upstream?.trim() || undefined,
        ttl_seconds: Number(v.ttl_seconds || 3600),
        reason: v.reason?.trim() || '控制台手动牵引',
      });
    },
    onSuccess: () => {
      setLeaseVisible(false);
      leaseForm.resetFields();
      invalidateAll();
      Message.success('牵引租约已创建并下发');
    },
    onError: (e) => {
      if (errorCode(e) === 'PROTECTED_ADDRESS') {
        Message.error('目标 IP 属于网络域受保护关键地址，已拒绝牵引');
      } else {
        Message.error(errorMessage(e));
      }
    },
  });

  const revokeLease = useMutation({
    mutationFn: (id: string) => api.post(`/steering/traction/leases/${encodeURIComponent(id)}/revoke`, { reason: '控制台人工吊销' }),
    onSuccess: () => { invalidateAll(); Message.success('租约已吊销'); },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const triggerKillSwitch = useMutation({
    mutationFn: async (body?: any) => {
      const v = body || await killForm.validate();
      return api.post('/steering/traction/kill-switch', {
        connector_id: v.connector_id || undefined,
        network_domain_id: v.network_domain_id || domainFilter || undefined,
        kill_switch: v.kill_switch !== false,
        revoke_active: v.revoke_active !== false,
        reason: v.reason?.trim() || '控制台紧急停用',
      });
    },
    onSuccess: (_, vars) => {
      setKillVisible(false);
      killForm.resetFields();
      invalidateAll();
      Message.warning(vars?.kill_switch === false ? '已恢复牵引' : '已紧急停用');
    },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const openConnModal = (row?: any) => {
    setEditingConn(row || null);
    connForm.setFieldsValue(row ? {
      name: row.name,
      network_domain_id: row.network_domain_id || DEFAULT_DOMAIN_ID,
      kind: row.kind,
      sync_mode: row.sync_mode,
      enabled: row.enabled,
      require_signature: row.require_signature,
      trusted_proxy_cidrs: (row.trusted_proxy_cidrs || []).join('\n'),
      target_pot_id: row.target_pot_id || undefined,
      target_upstream: row.target_upstream || '',
      push_url: row.config?.push_url === '********' ? '' : (row.config?.push_url || ''),
      inbound_secret: '',
    } : {
      name: '',
      network_domain_id: domainFilter || DEFAULT_DOMAIN_ID,
      kind: 'openresty',
      sync_mode: 'pull',
      enabled: true,
      require_signature: true,
      trusted_proxy_cidrs: '',
      target_upstream: '',
    });
    setConnVisible(true);
  };

  const openPolicyModal = (row?: any) => {
    setEditingPolicy(row || null);
    policyForm.setFieldsValue(row ? {
      name: row.name,
      enabled: row.enabled,
      network_domain_id: row.network_domain_id || DEFAULT_DOMAIN_ID,
      connector_id: row.connector_id,
      trigger_source: row.trigger_source,
      min_severity: row.match_conditions?.min_severity || 'high',
      event_types: (row.match_conditions?.event_types || []).join(', '),
      rule_keys: (row.match_conditions?.rule_keys || []).join(', '),
      waf_attack_types: (row.match_conditions?.waf_attack_types || []).join(', '),
      threshold: row.match_conditions?.threshold ?? 1,
      window_seconds: row.match_conditions?.window_seconds ?? 60,
      target_pot_id: row.target_pot_id || undefined,
      target_upstream: row.target_upstream || '',
      ttl_seconds: row.ttl_seconds || 3600,
    } : {
      name: '',
      enabled: true,
      network_domain_id: domainFilter || DEFAULT_DOMAIN_ID,
      connector_id: connItems[0]?.id,
      trigger_source: 'both',
      min_severity: 'high',
      threshold: 1,
      window_seconds: 60,
      ttl_seconds: 3600,
    });
    setPolicyVisible(true);
  };

  const leaseColumns: any[] = [
    { title: '攻击者 IP', width: 170, render: (_: unknown, r: any) => <div className="entity-cell">
      <Typography.Text code copyable>{r.attacker_ip}</Typography.Text>
      {hasMultiDomain && <Typography.Text type="secondary">{domainLabel(r.network_domain_id, r.network_domain_name, domainMap)}</Typography.Text>}
    </div> },
    { title: '目标蜜罐 / 上游', render: (_: unknown, r: any) => <div className="entity-cell">
      <Typography.Text code>{r.target_upstream || r.target_pot_id || '—'}</Typography.Text>
      <Typography.Text type="secondary">{r.source_waf || '控制台 / 本地策略'}</Typography.Text>
    </div> },
    { title: '命中与原因', render: (_: unknown, r: any) => <div className="entity-cell">
      <span>命中 {Number(r.hit_count || 0).toLocaleString('zh-CN')} 次</span>
      <Typography.Text type="secondary">{r.reason || '—'}</Typography.Text>
    </div> },
    { title: '剩余 TTL', width: 120, render: (_: unknown, r: any) => remainingTTL(r.expires_at, r.status, serverNow) },
    { title: '状态', width: 100, render: (_: unknown, r: any) => {
      const [label, color] = leaseStatusMeta[r.status] || [r.status || '未知', 'gray'];
      return <Tag color={color}>{label}</Tag>;
    } },
    ...(canOperate ? [{
      title: '操作', width: 100, fixed: 'right', render: (_: unknown, r: any) => r.status === 'active'
        ? <Popconfirm title={`确认立即吊销 ${r.attacker_ip} 的牵引租约？`} onOk={() => revokeLease.mutate(r.id)}>
          <Button size="mini" type="text" status="danger">吊销</Button>
        </Popconfirm>
        : <Typography.Text type="secondary">—</Typography.Text>,
    }] : []),
  ];

  const policyColumns: any[] = [
    { title: '策略名称', render: (_: unknown, r: any) => <div className="entity-cell">
      <Typography.Text bold>{r.name}</Typography.Text>
      {hasMultiDomain && <Typography.Text type="secondary">{domainLabel(r.network_domain_id, r.network_domain_name, domainMap)}</Typography.Text>}
    </div> },
    { title: '触发来源', width: 130, render: (_: unknown, r: any) => triggerSourceLabels[r.trigger_source] || r.trigger_source },
    { title: '匹配条件', render: (_: unknown, r: any) => <Typography.Text type="secondary">
      {[
        r.match_conditions?.min_severity && `级别 ≥ ${r.match_conditions.min_severity}`,
        r.match_conditions?.threshold > 1 && `${r.match_conditions.window_seconds || 60}s 内 ${r.match_conditions.threshold} 次`,
      ].filter(Boolean).join(' · ') || '命中即牵引'}
    </Typography.Text> },
    { title: '默认 TTL', width: 100, render: (_: unknown, r: any) => `${r.ttl_seconds || 3600} 秒` },
    { title: '状态', width: 90, render: (_: unknown, r: any) => <Tag color={r.enabled ? 'green' : 'gray'}>{r.enabled ? '启用' : '停用'}</Tag> },
    ...(isAdmin ? [{
      title: '操作', width: 140, fixed: 'right', render: (_: unknown, r: any) => <Space size={4}>
        <Button size="mini" type="text" icon={<IconEdit />} onClick={() => openPolicyModal(r)}>编辑</Button>
        <Popconfirm title="确认删除该牵引策略？" onOk={() => deletePolicy.mutate(r)}>
          <Button size="mini" type="text" status="danger" aria-label="删除策略" icon={<IconDelete />} />
        </Popconfirm>
      </Space>,
    }] : []),
  ];

  const connectorColumns: any[] = [
    { title: '连接器', width: 190, render: (_: unknown, r: any) => <div className="entity-cell">
      <Space size={6}><Typography.Text bold>{r.name}</Typography.Text><Tag size="small">{kindLabels[r.kind] || r.kind}</Tag></Space>
      {hasMultiDomain && <Typography.Text type="secondary">{domainLabel(r.network_domain_id, r.network_domain_name, domainMap)}</Typography.Text>}
    </div> },
    { title: '同步模式 / 校验', width: 165, render: (_: unknown, r: any) => <div className="entity-cell">
      <span>{syncModeLabels[r.sync_mode] || r.sync_mode}</span>
      <Typography.Text type="secondary">{r.require_signature ? 'HMAC 强制验签' : '可信 CIDR 模式'}</Typography.Text>
    </div> },
    { title: '目标蜜罐上游', width: 225, render: (_: unknown, r: any) => <Typography.Text code style={{ whiteSpace: 'nowrap' }}>{r.target_upstream || r.target_pot_id || '—'}</Typography.Text> },
    { title: '最近拉取', width: 170, render: (_: unknown, r: any) => r.last_pull_at
      ? <div className="entity-cell"><span>{formatTime(r.last_pull_at)}</span><Typography.Text type="secondary" code>{r.last_pull_ip || ''}</Typography.Text></div>
      : <Typography.Text type="secondary">尚未拉取</Typography.Text> },
    { title: '状态', width: 120, render: (_: unknown, r: any) => r.kill_switch
      ? <Tag color="red">已紧急停用</Tag>
      : <Tag color={r.enabled ? 'green' : 'gray'}>{r.enabled ? '运行中' : '已停用'}</Tag> },
    { title: '操作', width: isAdmin ? 290 : 120, fixed: 'right', render: (_: unknown, r: any) => <Space size={4} wrap>
      {canOperate && <Button size="mini" type="text" icon={<IconCode />} onClick={() => setSnippetTarget(r)}>接入代码</Button>}
      {canOperate && r.kill_switch && <Button size="mini" type="text" status="success" onClick={() => triggerKillSwitch.mutate({ connector_id: r.id, kill_switch: false, revoke_active: false, reason: '恢复牵引' })}>恢复</Button>}
      {isAdmin && <>
        <Button size="mini" type="text" onClick={() => rotateSecrets.mutate(r.id)}>轮换密钥</Button>
        <Button size="mini" type="text" onClick={() => testConn.mutate(r.id)}>测试</Button>
        <Button size="mini" type="text" icon={<IconEdit />} onClick={() => openConnModal(r)}>编辑</Button>
        <Popconfirm title="确认删除此 WAF 连接器？" onOk={() => deleteConn.mutate(r)}>
          <Button size="mini" type="text" status="danger" aria-label="删除连接器" icon={<IconDelete />} />
        </Popconfirm>
      </>}
    </Space> },
  ];

  return <>
    <div className="steering-toolbar">
      <div className="steering-seg" role="group" aria-label="WAF 牵引视图">
        <button type="button" aria-pressed={view === 'leases'} onClick={() => setView('leases')}>生效租约（{leaseItems.length}）</button>
        <button type="button" aria-pressed={view === 'policies'} onClick={() => setView('policies')}>牵引策略（{policyItems.length}）</button>
        <button type="button" aria-pressed={view === 'connectors'} onClick={() => setView('connectors')}>WAF 连接器（{connItems.length}）</button>
      </div>
      <Space wrap>
        {view === 'leases' && <>
          <Select size="small" style={{ width: 120 }} value={leaseStatus} onChange={setLeaseStatus} options={[
            { label: '仅牵引中', value: 'active' }, { label: '全部状态', value: '' },
            { label: '已吊销', value: 'revoked' }, { label: '已过期', value: 'expired' },
          ]} />
          <Input size="small" allowClear style={{ width: 165 }} placeholder="按攻击者 IP 筛选" value={attackerFilter} onChange={setAttackerFilter} />
          {canOperate && <Button size="small" type="primary" icon={<IconPlus />} onClick={() => {
            leaseForm.setFieldsValue({ network_domain_id: domainFilter || DEFAULT_DOMAIN_ID, connector_id: connItems[0]?.id, ttl_seconds: 3600 });
            setLeaseVisible(true);
          }}>手动牵引</Button>}
        </>}
        {view === 'policies' && isAdmin && <Button size="small" type="primary" icon={<IconPlus />} onClick={() => openPolicyModal()}>新建策略</Button>}
        {view === 'connectors' && isAdmin && <Button size="small" type="primary" icon={<IconPlus />} onClick={() => openConnModal()}>新建连接器</Button>}
        {canOperate && <Button size="small" status="danger" icon={<IconStop />} onClick={() => {
          killForm.setFieldsValue({ connector_id: undefined, kill_switch: true, revoke_active: true, reason: '紧急旁路恢复直连' });
          setKillVisible(true);
        }}>紧急停用</Button>}
      </Space>
    </div>

    <div className="table-panel">
      {view === 'leases' && (leases.isError
        ? <Alert type="warning" content="牵引租约暂不可用，请稍后刷新。" style={{ margin: 12 }} />
        : <Table rowKey="id" loading={leases.isLoading} data={leaseItems} columns={leaseColumns} pagination={{ pageSize: 15 }} noDataElement={
          <Empty
            description={
              <Space direction="vertical" size={8} align="center">
                <span>{(leaseStatus !== 'active' || attackerFilter.trim()) ? '没有符合筛选条件的牵引租约' : '暂无牵引租约'}</span>
                <Space wrap>
                  {(leaseStatus !== 'active' || attackerFilter.trim()) && (
                    <Button size="small" onClick={() => { setLeaseStatus('active'); setAttackerFilter(''); }}>重置筛选</Button>
                  )}
                  {canOperate && (
                    <Button size="small" type="primary" icon={<IconPlus />} onClick={() => {
                      leaseForm.setFieldsValue({ network_domain_id: domainFilter || DEFAULT_DOMAIN_ID, connector_id: connItems[0]?.id, ttl_seconds: 3600 });
                      setLeaseVisible(true);
                    }}>
                      手动牵引
                    </Button>
                  )}
                  {isAdmin && !connItems.length && (
                    <Button size="small" onClick={() => setView('connectors')}>配置 WAF 连接器</Button>
                  )}
                </Space>
              </Space>
            }
          />
        } scroll={{ x: 960 }} />)}
      {view === 'policies' && (policies.isError
        ? <Alert type="warning" content="牵引策略暂不可用。" style={{ margin: 12 }} />
        : <Table rowKey="id" loading={policies.isLoading} data={policyItems} columns={policyColumns} pagination={{ pageSize: 15 }} noDataElement={
          <Empty
            description={
              <Space direction="vertical" size={8} align="center">
                <span>暂无牵引策略</span>
                {isAdmin && (
                  <Button size="small" type="primary" icon={<IconPlus />} onClick={() => openPolicyModal()}>
                    新建策略
                  </Button>
                )}
              </Space>
            }
          />
        } scroll={{ x: 860 }} />)}
      {view === 'connectors' && (connectors.isError
        ? <Alert type="warning" content="WAF 连接器暂不可用。" style={{ margin: 12 }} />
        : <Table rowKey="id" loading={connectors.isLoading} data={connItems} columns={connectorColumns} pagination={false} noDataElement={
          <Empty
            description={
              <Space direction="vertical" size={8} align="center">
                <span>暂无 WAF 连接器，请先创建连接器并复制接入代码</span>
                {isAdmin && (
                  <Button size="small" type="primary" icon={<IconPlus />} onClick={() => openConnModal()}>
                    新建连接器
                  </Button>
                )}
              </Space>
            }
          />
        } scroll={{ x: 1160 }} />)}
    </div>

    <Drawer title={`${snippetTarget?.name || 'WAF'} · 接入代码`} width={640} visible={Boolean(snippetTarget)} footer={null} onCancel={() => setSnippetTarget(null)} unmountOnExit>
      {snippets.isError ? <Alert type="warning" content={errorMessage(snippets.error)} /> : snippets.data && <>
        <Alert type="info" style={{ marginBottom: 14 }} content="启用 HMAC 签名后，Agent 会校验时间戳与签名头，并验证请求来自可信代理 CIDR；取证前自动剥离签名头。" />
        <div className="detail-row"><Typography.Text type="secondary">Pull Feed 地址</Typography.Text><Typography.Text code copyable>{snippets.data.feed_url}</Typography.Text></div>
        <div className="detail-row" style={{ marginBottom: 14 }}><Typography.Text type="secondary">Webhook 触发地址</Typography.Text><Typography.Text code copyable>{snippets.data.trigger_url}</Typography.Text></div>
        <Tabs defaultActiveTab="openresty">
          <Tabs.TabPane key="openresty" title="OpenResty / Lua"><SnippetBlock title="OpenResty" code={snippets.data.openresty_lua} /></Tabs.TabPane>
          <Tabs.TabPane key="nginx" title="Nginx geo/map"><SnippetBlock title="Nginx" code={snippets.data.nginx_map} /></Tabs.TabPane>
          <Tabs.TabPane key="safeline" title="雷池 SafeLine"><SnippetBlock title="雷池 SafeLine" code={snippets.data.safeline} /></Tabs.TabPane>
          <Tabs.TabPane key="envoy" title="Envoy"><SnippetBlock title="Envoy" code={snippets.data.envoy} /></Tabs.TabPane>
        </Tabs>
      </>}
    </Drawer>

    <Modal title="一次性密钥凭证（仅本次显示）" visible={Boolean(secretsModal)} onCancel={() => setSecretsModal(null)} footer={<Button type="primary" onClick={() => setSecretsModal(null)}>我已妥善保存</Button>}>
      <Alert type="warning" style={{ marginBottom: 14 }} content="离开此窗口后将仅显示脱敏占位符，丢失可通过“轮换密钥”重新签发。" />
      <div className="steering-secret-box">
        {Object.entries(secretsModal || {}).filter(([, val]) => Boolean(val)).map(([key, val]) => (
          <div className="steering-secret-row" key={key}>
            <div><Typography.Text type="secondary">{key}</Typography.Text><br /><Typography.Text code>{val}</Typography.Text></div>
            <Button size="small" icon={<IconCopy />} onClick={() => void copyText(val, `${key} 已复制`)}>复制</Button>
          </div>
        ))}
      </div>
    </Modal>

    <Modal title={editingConn ? '编辑 WAF 连接器' : '新建 WAF 连接器'} visible={connVisible} style={{ width: 640 }} onCancel={() => setConnVisible(false)} onOk={() => saveConn.mutate()} confirmLoading={saveConn.isPending}>
      <Form form={connForm} layout="vertical">
        <div className="steering-pair">
          <Form.Item label="连接器名称" field="name" rules={[{ required: true }]}><Input placeholder="例如：DMZ-OpenResty" /></Form.Item>
          {hasMultiDomain && <Form.Item label="所属网络域" field="network_domain_id"><Select options={domainOptions} /></Form.Item>}
        </div>
        <div className="steering-pair">
          <Form.Item label="WAF 类型" field="kind" rules={[{ required: true }]}><Select options={Object.entries(kindLabels).map(([value, label]) => ({ value, label }))} /></Form.Item>
          <Form.Item label="同步模式" field="sync_mode" rules={[{ required: true }]}><Select options={Object.entries(syncModeLabels).map(([value, label]) => ({ value, label }))} /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="默认目标蜜罐实例" field="target_pot_id"><Select allowClear showSearch placeholder="选择目标蜜罐" options={potOptions} /></Form.Item>
          <Form.Item label="目标上游地址（可选）" field="target_upstream"><Input placeholder="http://192.0.2.12:18080" /></Form.Item>
        </div>
        <Form.Item label="可信 WAF 代理 CIDR" field="trusted_proxy_cidrs" extra="仅允许这些出口 IP 传递牵引头或 X-Forwarded-For"><Input.TextArea autoSize={{ minRows: 2, maxRows: 4 }} placeholder={'192.0.2.2/32'} /></Form.Item>
        <div className="steering-pair">
          <Form.Item label="Push Webhook URL（可选）" field="push_url"><Input placeholder={editingConn ? '留空保留原值' : 'https://waf.example.invalid/hook'} /></Form.Item>
          <Form.Item label="入站校验密钥（可选）" field="inbound_secret"><Input.Password placeholder={editingConn ? '留空保留原密钥' : '留空将自动生成高强度密钥'} /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="启用连接器" field="enabled" triggerPropName="checked"><Switch /></Form.Item>
          <Form.Item label="强制 HMAC 签名校验" field="require_signature" triggerPropName="checked"><Switch /></Form.Item>
        </div>
      </Form>
    </Modal>

    <Modal title={editingPolicy ? '编辑牵引策略' : '新建牵引策略'} visible={policyVisible} style={{ width: 640 }} onCancel={() => setPolicyVisible(false)} onOk={() => savePolicy.mutate()} confirmLoading={savePolicy.isPending}>
      <Form form={policyForm} layout="vertical">
        <div className="steering-pair">
          <Form.Item label="策略名称" field="name" rules={[{ required: true }]}><Input placeholder="例如：高危 SQLi 自动牵引" /></Form.Item>
          {hasMultiDomain && <Form.Item label="所属网络域" field="network_domain_id"><Select options={domainOptions} /></Form.Item>}
        </div>
        <div className="steering-pair">
          <Form.Item label="关联 WAF 连接器" field="connector_id" rules={[{ required: true }]}><Select options={connItems.map((c) => ({ label: c.name, value: c.id }))} /></Form.Item>
          <Form.Item label="触发来源" field="trigger_source" rules={[{ required: true }]}><Select options={Object.entries(triggerSourceLabels).map(([value, label]) => ({ value, label }))} /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="最低风险等级" field="min_severity"><Select options={['critical', 'high', 'medium', 'low'].map((v) => ({ label: v, value: v }))} /></Form.Item>
          <Form.Item label="默认租约 TTL（秒）" field="ttl_seconds" rules={[{ required: true }]}><InputNumber min={60} max={604800} style={{ width: '100%' }} /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="触发阈值（次数）" field="threshold"><InputNumber min={1} max={1000} style={{ width: '100%' }} /></Form.Item>
          <Form.Item label="统计窗口（秒）" field="window_seconds"><InputNumber min={1} max={86400} style={{ width: '100%' }} /></Form.Item>
        </div>
        <div className="steering-pair">
          <Form.Item label="匹配事件类型（可选，逗号分隔）" field="event_types"><Input placeholder="web.request, web.credential" /></Form.Item>
          <Form.Item label="匹配规则 Key（可选，逗号分隔）" field="rule_keys"><Input placeholder="rule-sqli, rule-xss" /></Form.Item>
        </div>
        <Form.Item label="匹配 WAF 攻击类型（可选，逗号分隔）" field="waf_attack_types"><Input placeholder="sqli, xss, rce" /></Form.Item>
        <div className="steering-pair">
          <Form.Item label="覆盖目标蜜罐（可选）" field="target_pot_id"><Select allowClear showSearch options={potOptions} /></Form.Item>
          <Form.Item label="覆盖目标上游（可选）" field="target_upstream"><Input placeholder="留空沿用连接器设置" /></Form.Item>
        </div>
        <Form.Item label="启用策略" field="enabled" triggerPropName="checked"><Switch /></Form.Item>
      </Form>
    </Modal>

    <Modal title="手动添加 WAF 牵引租约" visible={leaseVisible} onCancel={() => setLeaseVisible(false)} onOk={() => createLease.mutate()} confirmLoading={createLease.isPending}>
      <Form form={leaseForm} layout="vertical">
        {hasMultiDomain && <Form.Item label="所属网络域" field="network_domain_id" rules={[{ required: true }]}><Select options={domainOptions} /></Form.Item>}
        <Form.Item label="攻击者 IP" field="attacker_ip" rules={[{ required: true }]}><Input placeholder="198.51.100.24" /></Form.Item>
        <Form.Item label="WAF 连接器" field="connector_id"><Select allowClear options={connItems.map((c) => ({ label: c.name, value: c.id }))} /></Form.Item>
        <Form.Item label="目标蜜罐实例" field="target_pot_id"><Select allowClear showSearch options={potOptions} /></Form.Item>
        <Form.Item label="TTL（秒）" field="ttl_seconds" initialValue={3600} rules={[{ required: true }]}><InputNumber min={60} max={604800} style={{ width: '100%' }} /></Form.Item>
        <Form.Item label="牵引原因" field="reason"><Input placeholder="手动处置高危扫描源" /></Form.Item>
      </Form>
    </Modal>

    <Modal title="紧急停用" visible={killVisible} onCancel={() => setKillVisible(false)} onOk={() => triggerKillSwitch.mutate(undefined)} okButtonProps={{ status: 'danger' }} okText="确认停用" confirmLoading={triggerKillSwitch.isPending}>
      <Alert type="warning" style={{ marginBottom: 14 }} content="启用紧急停用后，对应 WAF 连接器的拉取列表将立即返回空集合并附加停用响应头，确保业务流量直接放行回源。" />
      <Form form={killForm} layout="vertical">
        <Form.Item label="作用连接器（留空按当前网络域全部停用）" field="connector_id"><Select allowClear placeholder="全部连接器" options={connItems.map((c) => ({ label: c.name, value: c.id }))} /></Form.Item>
        <Form.Item label="同时吊销当前生效租约" field="revoke_active" triggerPropName="checked"><Switch /></Form.Item>
        <Form.Item label="停用说明" field="reason"><Input placeholder="业务误报紧急旁路" /></Form.Item>
      </Form>
    </Modal>
  </>;
}
