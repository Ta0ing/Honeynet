import { useMemo, useState } from 'react';
import {
  Alert, Button, Empty, Form, Input, InputNumber, Message, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Tooltip, Typography,
} from '@arco-design/web-react';
import { IconDelete, IconEdit, IconPlus, IconRefresh, IconStop } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { api, errorCode, errorMessage, formatTime } from '../api';
import { DEFAULT_DOMAIN_ID, domainLabel, type NetworkDomain } from '../domains';
import {
  EPISODE_STAGES, formatBytes, isCanonicalHostIP, isValidSHA256,
  responseActionMeta, responseStatusMeta, type ResponseLease, type ResponsePolicy, stageMeta,
} from '../evolution';
import { useAuth } from '../store';
import ArtifactDownloadButton from './ArtifactDownloadButton';
import { LiveCountdown } from './LiveCountdown';

type ResponseView = 'leases' | 'policies';

export default function SteeringResponseTab({
  domainFilter,
  hasMultiDomain,
  domainMap,
  domainOptions,
  serverNow,
}: {
  domainFilter: string;
  hasMultiDomain: boolean;
  domainMap: Map<string, NetworkDomain>;
  domainOptions: { label: string; value: string }[];
  serverNow: number;
}) {
  const role = useAuth((state) => state.user?.role);
  const canOperate = role === 'admin' || role === 'operator';
  const client = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const view: ResponseView = searchParams.get('view') === 'policies' ? 'policies' : 'leases';
  const setView = (next: ResponseView) => {
    const updated = new URLSearchParams(searchParams);
    updated.set('tab', 'response');
    if (next === 'policies') updated.set('view', 'policies');
    else updated.delete('view');
    setSearchParams(updated, { replace: true });
  };
  const [statusFilter, setStatusFilter] = useState<string>('active');
  const [actionFilter, setActionFilter] = useState<string>('');
  const [ipFilter, setIpFilter] = useState<string>('');
  const [createVisible, setCreateVisible] = useState(false);
  const [policyVisible, setPolicyVisible] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<ResponsePolicy | null>(null);
  const [form] = Form.useForm();
  const [policyForm] = Form.useForm();

  const selectedAction = Form.useWatch('action', form) || 'block_ingress';
  const selectedLeaseNodeID = Form.useWatch('node_id', form) || '';
  const selectedPolicyAction = Form.useWatch('action', policyForm) || 'block_ingress';
  const selectedPolicyNodeID = Form.useWatch('node_id', policyForm) || '';

  const leasesQuery = useQuery<{ items: ResponseLease[]; total: number }>({
    queryKey: ['response-leases', domainFilter, statusFilter, actionFilter, ipFilter.trim()],
    queryFn: ({ signal }) => api.get('/response/leases', {
      params: {
        network_domain_id: domainFilter || undefined,
        status: statusFilter || undefined,
        action: actionFilter || undefined,
        attacker_ip: ipFilter.trim() || undefined,
        page_size: 100,
      },
      signal,
    }),
    refetchInterval: 15_000,
  });

  const policiesQuery = useQuery<{ items: ResponsePolicy[]; total: number } | ResponsePolicy[]>({
    queryKey: ['response-policies', domainFilter],
    queryFn: ({ signal }) => api.get('/response/policies', {
      params: {
        network_domain_id: domainFilter || undefined,
        page_size: 100,
      },
      signal,
    }),
    retry: false,
  });

  const nodesQuery = useQuery<{ items: any[] }>({
    queryKey: ['nodes', 'response-targets'],
    queryFn: ({ signal }) => api.get('/nodes', { params: { page: 1, page_size: 200 }, signal }),
  });

  const eligibleNodes = useMemo(
    () => (nodesQuery.data?.items || []).filter((n: any) => n.status !== 'revoked' && n.status !== 'quarantined'),
    [nodesQuery.data],
  );
  const nodeMap = useMemo(
    () => new Map<string, any>((nodesQuery.data?.items || []).map((n) => [n.id, n])),
    [nodesQuery.data],
  );

  const nodeOptions = useMemo(
    () => eligibleNodes.map((n: any) => {
      const caps: string[] = Array.isArray(n.capabilities) ? n.capabilities : [];
      const respCaps = caps.filter((c) => c.startsWith('response.')).map((c) => c.replace('response.', ''));
      const hasResp = respCaps.length > 0;
      return {
        label: `${n.name} (${n.ip || n.status})${hasResp ? ` · ${respCaps.join('/')}` : ' · 不支持封禁与响应（不可用）'}`,
        value: n.id,
        disabled: !hasResp,
        caps,
      };
    }),
    [eligibleNodes],
  );

  const enabledNodeOptions = useMemo(() => nodeOptions.filter((opt) => !opt.disabled), [nodeOptions]);
  const noCapableNodes = eligibleNodes.length > 0 && enabledNodeOptions.length === 0;

  const selectedLeaseNodeMissingAction = useMemo(() => {
    if (!selectedLeaseNodeID) return false;
    const node = nodeMap.get(selectedLeaseNodeID);
    const caps: string[] = Array.isArray(node?.capabilities) ? node.capabilities : [];
    return !caps.includes(`response.${selectedAction}`);
  }, [selectedLeaseNodeID, selectedAction, nodeMap]);

  const selectedPolicyNodeMissingAction = useMemo(() => {
    if (!selectedPolicyNodeID) return false;
    const node = nodeMap.get(selectedPolicyNodeID);
    const caps: string[] = Array.isArray(node?.capabilities) ? node.capabilities : [];
    return !caps.includes(`response.${selectedPolicyAction}`);
  }, [selectedPolicyNodeID, selectedPolicyAction, nodeMap]);

  const items = leasesQuery.data?.items || [];
  const policyItems: ResponsePolicy[] = Array.isArray(policiesQuery.data)
    ? policiesQuery.data
    : (policiesQuery.data?.items || []);

  const invalidate = () => {
    void client.invalidateQueries({ queryKey: ['response-leases'] });
    void client.invalidateQueries({ queryKey: ['response-policies'] });
    void client.invalidateQueries({ queryKey: ['steering'] });
  };

  const createLease = useMutation({
    mutationFn: async () => {
      const v = await form.validate();
      return api.post<unknown, ResponseLease>('/response/leases', {
        node_id: v.node_id,
        network_domain_id: v.network_domain_id || DEFAULT_DOMAIN_ID,
        attacker_ip: v.attacker_ip.trim(),
        action: v.action,
        ttl_seconds: Number(v.ttl_seconds || 900),
        rate_per_sec: v.action === 'rate_limit' ? Number(v.rate_per_sec || 10) : undefined,
        burst: v.action === 'rate_limit' ? Number(v.burst || 20) : undefined,
        pcap_max_bytes: v.action === 'capture_pcap' ? Number(v.pcap_max_bytes || 16 << 20) : undefined,
      });
    },
    onSuccess: () => {
      Message.success('封禁 / 限流处置已下发至节点');
      setCreateVisible(false);
      form.resetFields();
      invalidate();
    },
    onError: (err) => {
      if (errorCode(err) === 'PROTECTED_ADDRESS') {
        Message.error('目标 IP 属于受保护业务地址，已拒绝封禁');
      } else {
        Message.error(errorMessage(err));
      }
    },
  });

  const revokeLease = useMutation({
    mutationFn: (id: string) => api.post(`/response/leases/${encodeURIComponent(id)}/revoke`, {}),
    onSuccess: () => {
      Message.success('处置规则已撤销，正在通知节点清除规则');
      invalidate();
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const killSwitch = useMutation({
    mutationFn: () => api.post<unknown, any>('/response/kill-switch', {
      network_domain_id: domainFilter || undefined,
      reason: '控制台紧急停用全部处置',
    }),
    onSuccess: (res) => {
      Message.warning(`已紧急停用全部处置（已撤销 ${Number(res?.revoked_count || 0)} 条规则）`);
      invalidate();
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const savePolicy = useMutation({
    mutationFn: async () => {
      const v = await policyForm.validate();
      const durationSec = v.action === 'capture_pcap'
        ? Math.min(300, Math.max(60, Number(v.duration_sec || 180)))
        : Math.max(60, Number(v.duration_sec || 600));
      const payload = {
        name: String(v.name || '').trim(),
        enabled: v.enabled !== false,
        network_domain_id: v.network_domain_id || DEFAULT_DOMAIN_ID,
        trigger_stage: v.trigger_stage,
        min_risk_score: Number(v.min_risk_score ?? 85),
        action: v.action,
        duration_sec: durationSec,
        rate_per_sec: v.action === 'rate_limit' ? Number(v.rate_per_sec || 10) : 0,
        burst: v.action === 'rate_limit' ? Number(v.burst || 20) : 0,
        node_id: v.node_id ? String(v.node_id) : '',
        pcap_max_bytes: v.action === 'capture_pcap' ? Number(v.pcap_max_bytes || (16 << 20)) : 0,
      };
      if (editingPolicy) {
        return api.put(`/response/policies/${encodeURIComponent(editingPolicy.id)}`, payload);
      }
      return api.post('/response/policies', payload);
    },
    onSuccess: () => {
      Message.success(editingPolicy ? '自动响应策略已更新' : '自动响应策略已创建');
      setPolicyVisible(false);
      setEditingPolicy(null);
      policyForm.resetFields();
      invalidate();
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const deletePolicy = useMutation({
    mutationFn: (id: string) => api.delete(`/response/policies/${encodeURIComponent(id)}`),
    onSuccess: () => {
      Message.success('自动响应策略已删除');
      invalidate();
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const openPolicyModal = (row?: ResponsePolicy) => {
    setEditingPolicy(row || null);
    policyForm.setFieldsValue(row ? {
      name: row.name,
      enabled: row.enabled,
      network_domain_id: row.network_domain_id || DEFAULT_DOMAIN_ID,
      trigger_stage: row.trigger_stage || 'lateral_pivot',
      min_risk_score: row.min_risk_score ?? 85,
      action: row.action || 'capture_pcap',
      duration_sec: row.duration_sec || 300,
      rate_per_sec: row.rate_per_sec || 10,
      burst: row.burst || 20,
      node_id: row.node_id || undefined,
      pcap_max_bytes: row.pcap_max_bytes || (16 << 20),
    } : {
      name: '',
      enabled: true,
      network_domain_id: domainFilter || DEFAULT_DOMAIN_ID,
      trigger_stage: 'lateral_pivot',
      min_risk_score: 85,
      action: 'capture_pcap',
      duration_sec: 300,
      rate_per_sec: 10,
      burst: 20,
      node_id: undefined,
      pcap_max_bytes: 16 << 20,
    });
    setPolicyVisible(true);
  };

  const leaseColumns: any[] = [
    {
      title: '攻击者主机 IP',
      width: 190,
      render: (_: unknown, row: ResponseLease) => (
        <div className="entity-cell">
          <Typography.Text code copyable>{row.attacker_ip}</Typography.Text>
          <Space size={4} wrap>
            {hasMultiDomain && (
              <Tag size="small">{domainLabel(row.network_domain_id, row.network_domain_name, domainMap)}</Tag>
            )}
            {row.episode_id && (
              <Link to={`/alerts?tab=episodes&episode_id=${encodeURIComponent(row.episode_id)}`}>
                <Tag size="small" color="arcoblue">关联攻击事件</Tag>
              </Link>
            )}
          </Space>
        </div>
      ),
    },
    {
      title: '响应动作 / 参数',
      width: 195,
      render: (_: unknown, row: ResponseLease) => {
        const meta = responseActionMeta(row.action);
        return (
          <div className="entity-cell">
            <Tag size="small" color={meta.color}>{meta.label}</Tag>
            {row.action === 'rate_limit' && (
              <Typography.Text type="secondary">
                {row.rate_per_sec || 10} req/s · burst {row.burst || 20}
              </Typography.Text>
            )}
            {row.action === 'capture_pcap' && (
              <Space size={4} wrap>
                <Typography.Text type="secondary">上限 {formatBytes(row.pcap_max_bytes || (16 << 20))}</Typography.Text>
                {isValidSHA256(row.pcap_artifact_sha256) && (
                  <ArtifactDownloadButton sha256={row.pcap_artifact_sha256} kind="pcap_slice" label="下载 PCAP" />
                )}
              </Space>
            )}
          </div>
        );
      },
    },
    {
      title: '执行节点',
      width: 188,
      render: (_: unknown, row: ResponseLease) => {
        const node = nodeMap.get(row.node_id);
        return (
          <div className="entity-cell">
            <Typography.Text bold>{row.node_name || node?.name || row.node_id.slice(0, 8)}</Typography.Text>
            {node?.ip && <Typography.Text type="secondary" code>{node.ip}</Typography.Text>}
          </div>
        );
      },
    },
    {
      title: '受保护集合 / 策略摘要',
      width: 240,
      render: (_: unknown, row: ResponseLease) => {
        const bypassed = row.status === 'bypassed_protected' || row.protected_check === 'blocked_protected_ip' || row.protected_passed === false;
        return (
          <div className="entity-cell">
            <Tag size="small" color={bypassed ? 'red' : 'green'}>
              {bypassed ? '受保护地址已跳过' : '白名单校验通过'}
            </Tag>
            {row.applied_digest ? (
              <Tooltip content={row.applied_digest}>
                <Typography.Text code copyable={{ text: row.applied_digest }}>
                  摘要 {row.applied_digest.slice(0, 12)}…
                </Typography.Text>
              </Tooltip>
            ) : (
              <Typography.Text type="secondary">待节点回执摘要</Typography.Text>
            )}
          </div>
        );
      },
    },
    {
      title: '剩余 TTL',
      width: 125,
      render: (_: unknown, row: ResponseLease) => (
        <Typography.Text>
          <LiveCountdown expiresAt={row.expires_at} status={row.status} serverNow={serverNow} tabular />
        </Typography.Text>
      ),
    },
    {
      title: '状态',
      width: 110,
      render: (_: unknown, row: ResponseLease) => {
        const meta = responseStatusMeta(row.status);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    ...(canOperate ? [{
      title: '操作',
      width: 95,
      fixed: 'right',
      render: (_: unknown, row: ResponseLease) => row.status === 'active' ? (
        <Popconfirm title={`确认立即撤销对 ${row.attacker_ip} 的处置规则？`} onOk={() => revokeLease.mutate(row.id)}>
          <Button size="mini" type="text" status="danger" loading={revokeLease.isPending && revokeLease.variables === row.id}>
            吊销
          </Button>
        </Popconfirm>
      ) : (
        <Typography.Text type="secondary">—</Typography.Text>
      ),
    }] : []),
  ];

  const policyColumns: any[] = [
    {
      title: '策略名称 / 网络域',
      width: 220,
      render: (_: unknown, row: ResponsePolicy) => (
        <div className="entity-cell">
          <Typography.Text bold>{row.name}</Typography.Text>
          <Typography.Text type="secondary">{domainLabel(row.network_domain_id, row.network_domain_name, domainMap)}</Typography.Text>
        </div>
      ),
    },
    {
      title: '攻击阶段触发条件',
      width: 205,
      render: (_: unknown, row: ResponsePolicy) => {
        const st = stageMeta(row.trigger_stage);
        return (
          <Space size={4} wrap>
            <Tag size="small" color={st.color}>{st.label}</Tag>
            <Tag size="small" color="arcoblue">评分 ≥ {row.min_risk_score}</Tag>
          </Space>
        );
      },
    },
    {
      title: '自动响应动作',
      width: 200,
      render: (_: unknown, row: ResponsePolicy) => {
        const act = responseActionMeta(row.action);
        return (
          <div className="entity-cell">
            <Tag size="small" color={act.color}>{act.label}</Tag>
            {row.action === 'rate_limit' && (
              <Typography.Text type="secondary">{row.rate_per_sec || 10} req/s · burst {row.burst || 20}</Typography.Text>
            )}
            {row.action === 'capture_pcap' && (
              <Typography.Text type="secondary">上限 {formatBytes(row.pcap_max_bytes || (16 << 20))}</Typography.Text>
            )}
          </div>
        );
      },
    },
    {
      title: '目标节点',
      width: 155,
      render: (_: unknown, row: ResponsePolicy) => {
        if (!row.node_id) return <Typography.Text type="secondary">跟随命中节点自动执行</Typography.Text>;
        const node = nodeMap.get(row.node_id);
        return <Typography.Text bold>{node?.name || row.node_id.slice(0, 8)}</Typography.Text>;
      },
    },
    {
      title: '租约时长',
      width: 105,
      render: (_: unknown, row: ResponsePolicy) => `${row.duration_sec} 秒`,
    },
    {
      title: '最近触发',
      width: 165,
      render: (_: unknown, row: ResponsePolicy) => (row.last_triggered_at ? formatTime(row.last_triggered_at) : '尚未触发'),
    },
    {
      title: '状态',
      width: 85,
      render: (_: unknown, row: ResponsePolicy) => (
        <Tag color={row.enabled ? 'green' : 'gray'}>{row.enabled ? '启用' : '停用'}</Tag>
      ),
    },
    ...(canOperate ? [{
      title: '操作',
      width: 135,
      fixed: 'right',
      render: (_: unknown, row: ResponsePolicy) => (
        <Space size={4}>
          <Button size="mini" type="text" icon={<IconEdit />} onClick={() => openPolicyModal(row)}>编辑</Button>
          <Popconfirm title={`确认删除自动响应策略「${row.name}」？`} onOk={() => deletePolicy.mutate(row.id)}>
            <Button size="mini" type="text" status="danger" aria-label="删除响应策略" icon={<IconDelete />} />
          </Popconfirm>
        </Space>
      ),
    }] : []),
  ];

  return (
    <>
      <div className="steering-toolbar">
        <Space wrap>
          <div className="steering-seg" role="group" aria-label="封禁与响应视图">
            <button type="button" aria-pressed={view === 'leases'} onClick={() => setView('leases')}>
              生效中处置（{items.length}）
            </button>
            <button type="button" aria-pressed={view === 'policies'} onClick={() => setView('policies')}>
              自动响应策略（{policyItems.length}）
            </button>
          </div>
          {view === 'leases' && (
            <>
              <Select
                size="small"
                aria-label="处置状态"
                style={{ width: 120 }}
                value={statusFilter}
                onChange={setStatusFilter}
                options={[
                  { label: '仅生效中', value: 'active' },
                  { label: '全部状态', value: '' },
                  { label: '已撤销', value: 'revoked' },
                  { label: '已过期', value: 'expired' },
                  { label: '已紧急停用', value: 'killed' },
                ]}
              />
              <Select
                size="small"
                aria-label="响应动作"
                style={{ width: 135 }}
                value={actionFilter}
                onChange={setActionFilter}
                options={[
                  { label: '全部动作', value: '' },
                  { label: '入站封禁', value: 'block_ingress' },
                  { label: '连接限速', value: 'rate_limit' },
                  { label: '自动抓包', value: 'capture_pcap' },
                ]}
              />
              <Input
                size="small"
                allowClear
                aria-label="按攻击者 IP 筛选"
                style={{ width: 175 }}
                placeholder="按攻击者 IP 服务端筛选"
                value={ipFilter}
                onChange={setIpFilter}
              />
            </>
          )}
        </Space>
        <Space wrap>
          <Button
            size="small"
            icon={<IconRefresh />}
            loading={view === 'leases' ? leasesQuery.isFetching : policiesQuery.isFetching}
            onClick={() => (view === 'leases' ? void leasesQuery.refetch() : void policiesQuery.refetch())}
          >
            刷新
          </Button>
          {canOperate && view === 'leases' && (
            <Button
              size="small"
              type="primary"
              icon={<IconPlus />}
              onClick={() => {
                form.setFieldsValue({
                  network_domain_id: domainFilter || DEFAULT_DOMAIN_ID,
                  node_id: enabledNodeOptions[0]?.value,
                  action: 'block_ingress',
                  ttl_seconds: 900,
                  rate_per_sec: 10,
                  burst: 20,
                  pcap_max_bytes: 16 << 20,
                });
                setCreateVisible(true);
              }}
            >
              新建封禁 / 限流
            </Button>
          )}
          {canOperate && view === 'policies' && (
            <Button size="small" type="primary" icon={<IconPlus />} onClick={() => openPolicyModal()}>
              新建自动响应策略
            </Button>
          )}
          {canOperate && (
            <Popconfirm
              title={
                <div style={{ maxWidth: 280 }}>
                  <strong>确认紧急停用全部处置？</strong>
                  <div style={{ fontSize: 12, marginTop: 4, lineHeight: 1.5 }}>
                    将立即撤销{domainFilter ? '当前网络域' : '全网'}所有封禁、限速与自动抓包规则并清空节点下发表。
                  </div>
                </div>
              }
              okText="立即停用"
              okButtonProps={{ status: 'danger' }}
              onOk={() => killSwitch.mutate()}
            >
              <Button size="small" status="danger" icon={<IconStop />} loading={killSwitch.isPending}>
                紧急停用
              </Button>
            </Popconfirm>
          )}
        </Space>
      </div>

      {noCapableNodes && (
        <Alert
          type="warning"
          style={{ marginBottom: 12 }}
          content="当前可用节点均不支持入站封禁、连接限速或自动抓包，请升级 Agent 或启用响应能力后再试。"
        />
      )}

      <Alert
        type="info"
        style={{ marginBottom: 12 }}
        content="安全保护：仅允许封禁单个外部主机 IP（/32 或 /128），受保护业务地址与管理端口自动豁免，节点异常退出时自动解除封禁。"
      />

      {view === 'leases' ? (
        <div className="table-panel">
          {leasesQuery.isError ? (
            <Alert type="warning" content="生效中处置列表暂不可用，请稍后刷新。" style={{ margin: 12 }} />
          ) : (
            <Table
              rowKey="id"
              loading={leasesQuery.isLoading}
              data={items}
              columns={leaseColumns}
              pagination={{ pageSize: 15, hideOnSinglePage: true }}
              noDataElement={
                <Empty
                  description={
                    <Space direction="vertical" size={8} align="center">
                      <span>{(statusFilter !== 'active' || actionFilter || ipFilter.trim()) ? '没有符合筛选条件的处置规则' : '暂无生效中处置'}</span>
                      <Space wrap>
                        {(statusFilter !== 'active' || actionFilter || ipFilter.trim()) && (
                          <Button size="small" onClick={() => { setStatusFilter('active'); setActionFilter(''); setIpFilter(''); }}>重置筛选</Button>
                        )}
                        {canOperate && (
                          <Button
                            size="small"
                            type="primary"
                            icon={<IconPlus />}
                            onClick={() => {
                              form.setFieldsValue({
                                network_domain_id: domainFilter || DEFAULT_DOMAIN_ID,
                                node_id: enabledNodeOptions[0]?.value,
                                action: 'block_ingress',
                                ttl_seconds: 900,
                                rate_per_sec: 10,
                                burst: 20,
                                pcap_max_bytes: 16 << 20,
                              });
                              setCreateVisible(true);
                            }}
                          >
                            新建封禁 / 限流
                          </Button>
                        )}
                      </Space>
                    </Space>
                  }
                />
              }
              scroll={{ x: 1060 }}
            />
          )}
        </div>
      ) : (
        <div className="table-panel">
          {policiesQuery.isError ? (
            <Alert type="warning" content="自动响应策略列表暂不可用，请稍后刷新。" style={{ margin: 12 }} />
          ) : (
            <Table
              rowKey="id"
              loading={policiesQuery.isLoading}
              data={policyItems}
              columns={policyColumns}
              pagination={{ pageSize: 15, hideOnSinglePage: true }}
              noDataElement={
                <Empty
                  description={
                    <Space direction="vertical" size={8} align="center">
                      <span>暂未配置自动响应策略</span>
                      {canOperate && (
                        <Button size="small" type="primary" icon={<IconPlus />} onClick={() => openPolicyModal()}>
                          新建自动响应策略
                        </Button>
                      )}
                    </Space>
                  }
                />
              }
              scroll={{ x: 1120 }}
            />
          )}
        </div>
      )}

      <Modal
        title="新建封禁 / 限流"
        visible={createVisible}
        onCancel={() => setCreateVisible(false)}
        onOk={() => createLease.mutate()}
        confirmLoading={createLease.isPending}
        okButtonProps={{ disabled: noCapableNodes }}
        okText="校验并下发"
        style={{ width: 580, maxWidth: 'calc(100vw - 24px)' }}
      >
        {noCapableNodes && (
          <Alert
            type="warning"
            style={{ marginBottom: 12 }}
            content="当前无支持封禁与响应的节点，请在节点启用响应功能后再下发。"
          />
        )}
        {!noCapableNodes && selectedLeaseNodeMissingAction && (
          <Alert
            type="warning"
            style={{ marginBottom: 12 }}
            content="所选节点不支持当前响应动作，下发后可能无法执行。"
          />
        )}
        <Form form={form} layout="vertical">
          <div className="steering-pair">
            {hasMultiDomain && (
              <Form.Item label="所属网络域" field="network_domain_id" rules={[{ required: true }]}>
                <Select options={domainOptions} />
              </Form.Item>
            )}
            <Form.Item label="执行节点" field="node_id" rules={[{ required: true, message: '请选择具备响应能力的执行节点' }]}>
              <Select showSearch options={nodeOptions} placeholder="选择节点" />
            </Form.Item>
          </div>
          <div className="steering-pair">
            <Form.Item
              label="攻击者单主机 IP (/32 或 /128)"
              field="attacker_ip"
              rules={[
                { required: true, message: '请输入单个 IPv4 或 IPv6 主机地址' },
                {
                  validator: (val, cb) => {
                    if (!val || isCanonicalHostIP(String(val))) cb();
                    else cb('禁止输入 CIDR 网段，仅允许单个规范 IPv4 / IPv6 地址');
                  },
                },
              ]}
            >
              <Input placeholder="198.51.100.42" />
            </Form.Item>
            <Form.Item label="响应动作" field="action" rules={[{ required: true }]}>
              <Select
                options={[
                  { label: '入站封禁', value: 'block_ingress' },
                  { label: '连接限速', value: 'rate_limit' },
                  { label: '自动抓包', value: 'capture_pcap' },
                ]}
              />
            </Form.Item>
          </div>
          <Form.Item
            label="处置时长（秒）"
            field="ttl_seconds"
            rules={[{ required: true }]}
            extra={selectedAction === 'capture_pcap' ? '自动抓包时长上限 60–300 秒' : '强制有限生命周期 60–86400 秒，禁止永久封禁'}
          >
            <InputNumber min={60} max={selectedAction === 'capture_pcap' ? 300 : 86400} style={{ width: '100%' }} />
          </Form.Item>
          {selectedAction === 'rate_limit' && (
            <div className="steering-pair">
              <Form.Item label="速率上限 (req/s)" field="rate_per_sec" rules={[{ required: true }]}>
                <InputNumber min={1} max={10000} style={{ width: '100%' }} />
              </Form.Item>
              <Form.Item label="突发连接上限" field="burst" rules={[{ required: true }]}>
                <InputNumber min={1} max={20000} style={{ width: '100%' }} />
              </Form.Item>
            </div>
          )}
          {selectedAction === 'capture_pcap' && (
            <Form.Item label="抓包切片大小上限" field="pcap_max_bytes" rules={[{ required: true }]}>
              <Select
                options={[
                  { label: '4 MiB', value: 4 << 20 },
                  { label: '8 MiB', value: 8 << 20 },
                  { label: '16 MiB（上限）', value: 16 << 20 },
                ]}
              />
            </Form.Item>
          )}
        </Form>
      </Modal>

      <Modal
        title={editingPolicy ? '编辑自动响应策略' : '新建自动响应策略'}
        visible={policyVisible}
        onCancel={() => {
          setPolicyVisible(false);
          setEditingPolicy(null);
        }}
        onOk={() => savePolicy.mutate()}
        confirmLoading={savePolicy.isPending}
        okText="保存策略"
        style={{ width: 620, maxWidth: 'calc(100vw - 24px)' }}
      >
        <Alert
          type="info"
          style={{ marginBottom: 12 }}
          content="当攻击事件进入指定攻击阶段且风险评分达到阈值时，系统将自动创建限时封禁、限速或抓包规则，并自动豁免受保护地址。"
        />
        {selectedPolicyNodeMissingAction && (
          <Alert
            type="warning"
            style={{ marginBottom: 12 }}
            content="所选节点不支持当前响应动作，自动触发时可能无法执行。"
          />
        )}
        <Form form={policyForm} layout="vertical">
          <div className="steering-pair">
            <Form.Item label="策略名称" field="name" rules={[{ required: true, message: '请输入策略名称' }]}>
              <Input placeholder="例如：横向移动自动抓包" maxLength={128} />
            </Form.Item>
            <Form.Item label="启用策略" field="enabled" triggerPropName="checked">
              <Switch checkedText="启用" uncheckedText="停用" />
            </Form.Item>
          </div>
          <div className="steering-pair">
            {hasMultiDomain && (
              <Form.Item label="作用网络域" field="network_domain_id" rules={[{ required: true }]}>
                <Select options={domainOptions} />
              </Form.Item>
            )}
            <Form.Item label="指定执行节点（可选）" field="node_id" extra="留空表示在触发该攻击事件的最近节点自动下发">
              <Select allowClear showSearch options={nodeOptions} placeholder="跟随命中节点自动执行" />
            </Form.Item>
          </div>
          <div className="steering-pair">
            <Form.Item label="触发攻击阶段" field="trigger_stage" rules={[{ required: true }]}>
              <Select
                options={EPISODE_STAGES.map((st) => ({
                  label: st.label,
                  value: st.key,
                }))}
              />
            </Form.Item>
            <Form.Item label="最低威胁评分阈值 (0–100)" field="min_risk_score" rules={[{ required: true }]}>
              <InputNumber min={0} max={100} precision={0} style={{ width: '100%' }} />
            </Form.Item>
          </div>
          <div className="steering-pair">
            <Form.Item label="自动响应动作" field="action" rules={[{ required: true }]}>
              <Select
                options={[
                  { label: '自动抓包', value: 'capture_pcap' },
                  { label: '连接限速', value: 'rate_limit' },
                  { label: '入站封禁', value: 'block_ingress' },
                ]}
              />
            </Form.Item>
            <Form.Item
              label="生效时长（秒）"
              field="duration_sec"
              rules={[{ required: true }]}
              extra={selectedPolicyAction === 'capture_pcap' ? '抓包时长 60–300 秒' : '60–86400 秒'}
            >
              <InputNumber min={60} max={selectedPolicyAction === 'capture_pcap' ? 300 : 86400} precision={0} style={{ width: '100%' }} />
            </Form.Item>
          </div>
          {selectedPolicyAction === 'rate_limit' && (
            <div className="steering-pair">
              <Form.Item label="速率上限 (req/s)" field="rate_per_sec" rules={[{ required: true }]}>
                <InputNumber min={1} max={10000} style={{ width: '100%' }} />
              </Form.Item>
              <Form.Item label="突发连接上限" field="burst" rules={[{ required: true }]}>
                <InputNumber min={1} max={20000} style={{ width: '100%' }} />
              </Form.Item>
            </div>
          )}
          {selectedPolicyAction === 'capture_pcap' && (
            <Form.Item label="抓包切片大小上限" field="pcap_max_bytes" rules={[{ required: true }]}>
              <Select
                options={[
                  { label: '4 MiB', value: 4 << 20 },
                  { label: '8 MiB', value: 8 << 20 },
                  { label: '16 MiB（上限）', value: 16 << 20 },
                ]}
              />
            </Form.Item>
          )}
        </Form>
      </Modal>
    </>
  );
}