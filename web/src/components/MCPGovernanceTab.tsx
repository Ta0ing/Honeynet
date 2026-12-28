import { useMemo, useState } from 'react';
import {
  Alert, Button, Card, Checkbox, Descriptions, Empty, Form, Input, InputNumber, Message, Modal,
  Popconfirm, Select, Space, Table, Tag, Typography,
} from '@arco-design/web-react';
import {
  IconCheckCircle, IconCloseCircle, IconCopy, IconDelete, IconPlus, IconRefresh, IconSafe,
} from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, errorMessage, formatTime } from '../api';
import { DEFAULT_DOMAIN_ID, domainLabel, useNetworkDomains } from '../domains';
import {
  type ActionProposal, asRecord, asStringList, delegationScopeLabel, type DelegationToken,
  type MCPStatus, proposalActionKindLabel, proposalStatusMeta, protectedCheckMeta,
} from '../evolution';
import { copyText } from '../presentation';
import { useAuth } from '../store';
import { LiveCountdown, LiveExpiry, useIsExpired } from './LiveCountdown';

const roleLabels: Record<string, string> = { admin: '管理员', operator: '运营人员', viewer: '只读用户' };

function formatParamPairs(raw: unknown): { label: string; value: string }[] {
  const obj = asRecord(raw);
  const keyLabels: Record<string, string> = {
    scope: '影响范围',
    node_id: '目标节点',
    node_ids: '目标节点列表',
    network_domain_id: '网络域',
    attacker_ip: '目标主机 IP',
    action: '执行动作',
    ttl_seconds: '有效时长 (秒)',
    duration_sec: '持续时长 (秒)',
    rate_per_sec: '速率上限 (req/s)',
    burst: '突发容量',
    pcap_max_bytes: 'PCAP 上限 (字节)',
    episode_id: '关联攻击事件',
    dossier_id: '关联攻击者画像',
    affected_nodes: '影响节点',
    connector: '联动连接器',
    connector_id: 'WAF 连接器 ID',
    target_pot_id: '目标蜜罐实例',
    target_upstream: '目标上游地址',
    persona_id: '主机指纹配置',
    reason: '原因说明',
    quarantine: '节点隔离动作',
  };
  return Object.entries(obj)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => ({
      label: keyLabels[k] || k,
      value: Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v),
    }));
}

export default function MCPGovernanceTab() {
  const role = useAuth((state) => state.user?.role);
  const canOperate = role === 'admin' || role === 'operator';
  const client = useQueryClient();
  const { domainMap, options: domainOptions } = useNetworkDomains();

  const [proposalStatus, setProposalStatus] = useState<string>('');
  const [inspecting, setInspecting] = useState<ActionProposal | null>(null);
  const [confirmChecked, setConfirmChecked] = useState(false);
  const [rejectTarget, setRejectTarget] = useState<ActionProposal | null>(null);
  const [rejectReason, setRejectReason] = useState('');

  const [tokenModalOpen, setTokenModalOpen] = useState(false);
  const [revealedToken, setRevealedToken] = useState<string>('');
  const [tokenForm] = Form.useForm();

  const mcpStatusQuery = useQuery<MCPStatus>({
    queryKey: ['mcp', 'status'],
    queryFn: ({ signal }) => api.get('/mcp/status', { signal }),
    enabled: role !== 'viewer',
    retry: false,
    refetchInterval: 30_000,
  });

  const proposalsQuery = useQuery<{ items: ActionProposal[]; total: number }>({
    queryKey: ['proposals', 'list', proposalStatus],
    queryFn: ({ signal }) => api.get('/proposals', {
      params: { status: proposalStatus || undefined, page_size: 100 },
      signal,
    }),
    enabled: role !== 'viewer',
    refetchInterval: 15_000,
  });

  const tokensQuery = useQuery<DelegationToken[] | { items: DelegationToken[] }>({
    queryKey: ['delegation-tokens', 'list'],
    queryFn: ({ signal }) => api.get('/auth/delegation-tokens', { signal }),
    enabled: role !== 'viewer',
    refetchInterval: 30_000,
  });

  const executeProposal = useMutation({
    mutationFn: (proposal: ActionProposal) => api.post<unknown, any>(
      `/proposals/${encodeURIComponent(proposal.id)}/execute`,
      { confirm: true, proposal_sha256: proposal.proposal_sha256 },
    ),
    onSuccess: () => {
      Message.success('提案已通过人工确认并安全执行');
      setInspecting(null);
      setConfirmChecked(false);
      void client.invalidateQueries({ queryKey: ['proposals'] });
      void client.invalidateQueries({ queryKey: ['response-leases'] });
      void client.invalidateQueries({ queryKey: ['steering'] });
      void client.invalidateQueries({ queryKey: ['nodes'] });
      void client.invalidateQueries({ queryKey: ['pots'] });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const rejectProposal = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason?: string }) => api.post<unknown, any>(
      `/proposals/${encodeURIComponent(id)}/reject`,
      reason ? { reason } : {},
    ),
    onSuccess: () => {
      Message.success('操作请求已拒绝');
      setRejectTarget(null);
      setRejectReason('');
      setInspecting(null);
      setConfirmChecked(false);
      void client.invalidateQueries({ queryKey: ['proposals'] });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const createToken = useMutation({
    mutationFn: async () => {
      const v = await tokenForm.validate();
      return api.post<unknown, any>('/auth/delegation-tokens', {
        ttl_seconds: Number(v.ttl_seconds || 1800),
        network_domain_id: v.network_domain_id || DEFAULT_DOMAIN_ID,
        scopes: Array.isArray(v.scopes) && v.scopes.length > 0 ? v.scopes : ['investigation:read'],
      });
    },
    onSuccess: (res) => {
      const secret = String(res?.token || res?.plaintext_token || res?.secret || '').trim();
      setTokenModalOpen(false);
      tokenForm.resetFields();
      void client.invalidateQueries({ queryKey: ['delegation-tokens'] });
      if (secret) {
        setRevealedToken(secret);
      } else {
        Message.success('MCP 访问令牌已签发');
      }
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const revokeToken = useMutation({
    mutationFn: (id: string) => api.delete(`/auth/delegation-tokens/${encodeURIComponent(id)}`),
    onSuccess: () => {
      Message.success('MCP 访问令牌已吊销');
      void client.invalidateQueries({ queryKey: ['delegation-tokens'] });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const proposalItems = proposalsQuery.data?.items || [];
  const tokenItems = Array.isArray(tokensQuery.data)
    ? tokensQuery.data
    : (tokensQuery.data?.items || []);

  const mcpStatus = mcpStatusQuery.data;
  const mcpEndpoint = mcpStatus?.endpoint || '/api/v1/mcp';
  const mcpTools = useMemo(() => {
    const raw = mcpStatus?.tools || [];
    return raw.map((item) => (typeof item === 'string' ? { name: item } : item));
  }, [mcpStatus?.tools]);

  const mcpSnippet = useMemo(() => {
    const origin = typeof window !== 'undefined' ? window.location.origin : 'https://<console-host>';
    const path = mcpEndpoint.startsWith('/') ? mcpEndpoint : `/${mcpEndpoint}`;
    return [
      '# MCP 外部接入调用示例（Streamable HTTP / JSON-RPC 2.0）',
      `curl -fsS -X POST "${origin}${path}" \\`,
      '  -H "Authorization: Bearer <MCP_ACCESS_TOKEN>" \\',
      '  -H "Content-Type: application/json" \\',
      '  -d \'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\'',
    ].join('\n');
  }, [mcpEndpoint]);

  const openInspectModal = (row: ActionProposal) => {
    setConfirmChecked(false);
    setInspecting(row);
  };

  const openRejectModal = (row: ActionProposal) => {
    setRejectReason('');
    setRejectTarget(row);
  };

  const proposalColumns: any[] = [
    { title: '生成时间', dataIndex: 'created_at', width: 165, render: formatTime },
    {
      title: '目标与动作',
      width: 245,
      render: (_: unknown, row: ActionProposal) => {
        const params = asRecord(row.canonical_params);
        const targetText = String(params.attacker_ip || params.node_id || params.persona_id || params.connector_id || '');
        return (
          <div className="entity-cell">
            <Typography.Text bold>{proposalActionKindLabel(row.action_kind)}</Typography.Text>
            {targetText && <Typography.Text code>{targetText}</Typography.Text>}
          </div>
        );
      },
    },
    {
      title: '提议 / 确认记录',
      width: 215,
      render: (_: unknown, row: ActionProposal) => (
        <div className="entity-cell">
          <Typography.Text type="secondary">
            提议：{row.proposer_user_id || '—'}
            {row.delegation_id ? ` · 令牌 ${row.delegation_id.slice(0, 8)}` : ''}
          </Typography.Text>
          {row.confirmed_by ? (
            <Typography.Text type="secondary">
              确认：{row.confirmed_by} · {formatTime(row.confirmed_at || undefined)}
            </Typography.Text>
          ) : row.rejected_by ? (
            <Typography.Text type="secondary">
              拒绝：{row.rejected_by} · {formatTime(row.rejected_at || undefined)}
            </Typography.Text>
          ) : null}
        </div>
      ),
    },
    {
      title: '受保护地址校验',
      width: 150,
      render: (_: unknown, row: ActionProposal) => {
        const check = protectedCheckMeta(row.protected_check);
        return <Tag size="small" color={check.color}>{check.shortLabel}</Tag>;
      },
    },
    {
      title: '校验摘要',
      width: 165,
      render: (_: unknown, row: ActionProposal) => (
        <Typography.Text code copyable={{ text: row.proposal_sha256 }}>
          {row.proposal_sha256 ? `${row.proposal_sha256.slice(0, 12)}…` : '—'}
        </Typography.Text>
      ),
    },
    {
      title: '有效期',
      width: 120,
      render: (_: unknown, row: ActionProposal) => (
        <LiveCountdown expiresAt={row.expires_at} status={row.status} />
      ),
    },
    {
      title: '状态',
      width: 120,
      render: (_: unknown, row: ActionProposal) => {
        const meta = proposalStatusMeta(row.status);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '操作',
      width: 215,
      fixed: 'right',
      render: (_: unknown, row: ActionProposal) => {
        const pending = row.status === 'pending' || row.status === 'pending_confirm';
        return (
          <Space size={4} wrap>
            <Button
              size="small"
              type={pending && canOperate ? 'primary' : 'text'}
              onClick={() => openInspectModal(row)}
            >
              {pending && canOperate ? '审阅并确认' : '查看详情'}
            </Button>
            {pending && canOperate && (
              <Button size="small" type="text" status="danger" onClick={() => openRejectModal(row)}>
                拒绝
              </Button>
            )}
          </Space>
        );
      },
    },
  ];

  const tokenColumns: any[] = [
    {
      title: '令牌前缀',
      width: 145,
      render: (_: unknown, row: DelegationToken) => <Typography.Text code>{row.token_prefix}…</Typography.Text>,
    },
    {
      title: '角色上限 / 网络域',
      width: 205,
      render: (_: unknown, row: DelegationToken) => (
        <div className="entity-cell">
          <Tag size="small" color="arcoblue">{roleLabels[row.max_role] || row.max_role}</Tag>
          <Typography.Text type="secondary">{domainLabel(row.network_domain_id, row.network_domain_name, domainMap)}</Typography.Text>
        </div>
      ),
    },
    {
      title: '授权范围',
      render: (_: unknown, row: DelegationToken) => (
        <Space size={4} wrap>
          {asStringList(row.scopes).map((sc) => (
            <Tag key={sc} size="small" color={sc === 'response:propose' ? 'orange' : 'blue'}>
              {delegationScopeLabel(sc)}
            </Tag>
          ))}
        </Space>
      ),
    },
    {
      title: '最近使用',
      width: 165,
      render: (_: unknown, row: DelegationToken) => (
        row.last_used_at
          ? formatTime(row.last_used_at)
          : <Typography.Text type="secondary">尚未使用</Typography.Text>
      ),
    },
    {
      title: '到期时间',
      width: 165,
      dataIndex: 'expires_at',
      render: formatTime,
    },
    {
      title: '状态',
      width: 100,
      render: (_: unknown, row: DelegationToken) => {
        if (row.revoked_at) return <Tag color="gray">已吊销</Tag>;
        return <LiveExpiry expiresAt={row.expires_at} active={<Tag color="green">有效</Tag>} expired={<Tag color="gray">已过期</Tag>} />;
      },
    },
    ...(canOperate ? [{
      title: '操作',
      width: 90,
      fixed: 'right',
      render: (_: unknown, row: DelegationToken) => {
        if (row.revoked_at) return <Typography.Text type="secondary">—</Typography.Text>;
        return (
          <LiveExpiry
            expiresAt={row.expires_at}
            active={
              <Popconfirm title="确认吊销该 MCP 访问令牌？吊销后外部 MCP 客户端将立即失效。" onOk={() => revokeToken.mutate(row.id)}>
                <Button size="mini" type="text" status="danger" icon={<IconDelete />}>吊销</Button>
              </Popconfirm>
            }
            expired={<Typography.Text type="secondary">—</Typography.Text>}
          />
        );
      },
    }] : []),
  ];

  const inspectPending = Boolean(inspecting && (inspecting.status === 'pending' || inspecting.status === 'pending_confirm'));
  const inspectExpired = useIsExpired(inspecting?.expires_at, inspectPending);
  const inspectCheck = inspecting ? protectedCheckMeta(inspecting.protected_check) : null;
  const inspectParams = inspecting ? formatParamPairs(inspecting.canonical_params) : [];
  const inspectBlast = inspecting ? formatParamPairs(inspecting.blast_radius) : [];

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <Card
        title="MCP 外部接入状态（只读调查与仅提交待批请求）"
        className="panel-card"
        extra={
          <Space size={8}>
            <Tag color={mcpStatus?.enabled ? 'green' : 'gray'}>
              {mcpStatus?.enabled ? '已启用' : '未启用（默认关闭）'}
            </Tag>
            <Button size="small" icon={<IconRefresh />} loading={mcpStatusQuery.isFetching} onClick={() => void mcpStatusQuery.refetch()}>
              刷新
            </Button>
          </Space>
        }
      >
        {mcpStatusQuery.isError ? (
          <Alert type="warning" content="无法获取 MCP 状态（GET /api/v1/mcp/status），请确认 Server 版本或配置。" />
        ) : (
          <div style={{ display: 'grid', gap: 12 }}>
            <Descriptions
              border
              column={{ xs: 1, md: 3 }}
              data={[
                { label: '协议端点', value: <Typography.Text code copyable>{`POST ${mcpEndpoint}`}</Typography.Text> },
                { label: '提案 TTL', value: `${mcpStatus?.proposal_ttl_sec ?? 1800} 秒` },
                { label: '已注册工具', value: `${mcpTools.length} 个` },
              ]}
            />
            {mcpTools.length > 0 && (
              <Space size={6} wrap>
                {mcpTools.map((tool) => (
                  <Tag key={tool.name} size="small" color={tool.action_kind || tool.name.startsWith('propose_') ? 'orange' : 'arcoblue'}>
                    {tool.name}{tool.description ? ` · ${tool.description}` : ''}
                  </Tag>
                ))}
              </Space>
            )}
            <div>
              <Typography.Text type="secondary" style={{ display: 'block', marginBottom: 6, fontSize: 12 }}>
                客户端接入示例（请替换为下方签发的一次性 MCP 访问令牌；仅在服务端启用 MCP 后接受调用）：
              </Typography.Text>
              <div className="code-block" style={{ paddingRight: 44 }}>
                {mcpSnippet}
                <Button
                  type="text"
                  icon={<IconCopy />}
                  aria-label="复制 MCP 接入示例"
                  onClick={() => void copyText(mcpSnippet, 'MCP 接入示例已复制')}
                />
              </div>
            </div>
          </div>
        )}
      </Card>

      <Card
        title="待审批操作请求（需人工确认后执行）"
        className="panel-card"
        extra={
          <Space wrap>
            <Select
              size="small"
              aria-label="请求状态筛选"
              style={{ width: 145 }}
              value={proposalStatus}
              onChange={setProposalStatus}
              options={[
                { label: '全部状态', value: '' },
                { label: '待人工确认', value: 'pending' },
                { label: '已确认执行', value: 'executed' },
                { label: '已超时失效', value: 'expired' },
                { label: '已拒绝', value: 'rejected' },
              ]}
            />
            <Button size="small" icon={<IconRefresh />} loading={proposalsQuery.isFetching} onClick={() => void proposalsQuery.refetch()}>
              刷新
            </Button>
          </Space>
        }
      >
        <Alert
          type="info"
          style={{ marginBottom: 12 }}
          content="MCP 访问令牌仅限只读调查与仅提交待批请求（封禁与响应、流量牵引、节点隔离与主机指纹配置），不能直接执行；只有控制台人工会话才能确认执行。"
        />
        {proposalsQuery.isError ? (
          <Alert type="warning" content="待审批操作请求暂不可用，请稍后刷新。" />
        ) : (
          <Table
            rowKey="id"
            loading={proposalsQuery.isLoading}
            data={proposalItems}
            columns={proposalColumns}
            pagination={{ pageSize: 10, hideOnSinglePage: true }}
            noDataElement={<Empty description="暂无待审批操作请求" />}
            scroll={{ x: 1240 }}
          />
        )}
      </Card>

      <Card
        title="MCP 访问令牌（有效期 ≤ 3600 秒）"
        className="panel-card"
        extra={
          <Space>
            <Button size="small" icon={<IconRefresh />} loading={tokensQuery.isFetching} onClick={() => void tokensQuery.refetch()}>
              刷新
            </Button>
            {canOperate && (
              <Button
                size="small"
                type="primary"
                icon={<IconPlus />}
                onClick={() => {
                  tokenForm.setFieldsValue({
                    ttl_seconds: 1800,
                    network_domain_id: DEFAULT_DOMAIN_ID,
                    scopes: ['investigation:read'],
                  });
                  setTokenModalOpen(true);
                }}
              >
                签发令牌
              </Button>
            )}
          </Space>
        }
      >
        {tokensQuery.isError ? (
          <Alert type="warning" content="MCP 访问令牌列表暂不可用。" />
        ) : (
          <Table
            rowKey="id"
            loading={tokensQuery.isLoading}
            data={tokenItems}
            columns={tokenColumns}
            pagination={{ pageSize: 10, hideOnSinglePage: true }}
            noDataElement={<Empty description="暂无已签发的 MCP 访问令牌" />}
            scroll={{ x: 980 }}
          />
        )}
      </Card>

      <Modal
        title="待审批操作请求确认"
        visible={Boolean(inspecting)}
        onCancel={() => {
          setInspecting(null);
          setConfirmChecked(false);
        }}
        footer={
          inspecting ? (
            <Space style={{ width: '100%', justifyContent: 'flex-end' }}>
              <Button onClick={() => setInspecting(null)}>关闭</Button>
              {inspectPending && canOperate && (
                <>
                  <Button
                    status="danger"
                    icon={<IconCloseCircle />}
                    onClick={() => openRejectModal(inspecting)}
                  >
                    拒绝
                  </Button>
                  <Button
                    type="primary"
                    icon={<IconCheckCircle />}
                    disabled={!confirmChecked || !inspectCheck?.passed || inspectExpired}
                    loading={executeProposal.isPending}
                    onClick={() => executeProposal.mutate(inspecting)}
                  >
                    确认执行
                  </Button>
                </>
              )}
            </Space>
          ) : null
        }
        style={{ width: 720, maxWidth: 'calc(100vw - 24px)' }}
      >
        {inspecting && inspectCheck && (
          <div style={{ display: 'grid', gap: 14 }}>
            <Alert
              type={inspectCheck.passed && !inspectExpired ? 'info' : inspectCheck.state === 'error' || inspectExpired ? 'warning' : 'error'}
              icon={<IconSafe />}
              content={
                inspectExpired
                  ? `该请求已于 ${formatTime(inspecting.expires_at)} 过期，禁止执行，请拒绝后重新发起。`
                  : inspectCheck.passed
                    ? '请逐项核对目标、影响范围、受保护地址校验与恢复方式后再确认执行（仅限控制台人工会话）。'
                    : inspectCheck.state === 'error'
                      ? '受保护地址校验异常，禁止跳过校验直接执行。'
                      : '该请求命中受保护地址白名单，已被系统阻止执行。'
              }
            />

            <Card size="small" title="1. 目标与参数">
              <Descriptions
                border
                column={{ xs: 1, sm: 2 }}
                data={[
                  { label: '动作类型', value: <Tag color="arcoblue">{proposalActionKindLabel(inspecting.action_kind)}</Tag> },
                  { label: '所属网络域', value: domainLabel(inspecting.network_domain_id, inspecting.network_domain_name, domainMap) },
                  ...inspectParams,
                ]}
              />
            </Card>

            <Card size="small" title="2. 影响范围">
              {inspectBlast.length > 0 ? (
                <Descriptions border column={{ xs: 1, sm: 2 }} data={inspectBlast} />
              ) : (
                <Typography.Text type="secondary">仅影响单个目标，不扩散至网段。</Typography.Text>
              )}
            </Card>

            <Card size="small" title="3. 受保护地址校验">
              <Space wrap>
                <Tag color={inspectCheck.color}>{inspectCheck.label}</Tag>
                <Typography.Text type="secondary">
                  执行前会再次核对受保护地址白名单与校验摘要
                </Typography.Text>
              </Space>
            </Card>

            <Card size="small" title="4. 恢复方式">
              <pre style={{ margin: 0, whiteSpace: 'pre-wrap' }}>
                {inspecting.rollback_preview || '到期自动释放，或随时在「封禁与响应 / 流量牵引」中手动撤销。'}
              </pre>
            </Card>

            <Descriptions
              border
              column={{ xs: 1, sm: 2 }}
              data={[
                { label: '校验摘要', value: <Typography.Text code copyable>{inspecting.proposal_sha256}</Typography.Text>, span: 2 },
                { label: '当前状态', value: <Tag color={proposalStatusMeta(inspecting.status).color}>{proposalStatusMeta(inspecting.status).label}</Tag> },
                { label: '过期时间', value: formatTime(inspecting.expires_at) },
                { label: '提议人', value: inspecting.proposer_user_id || '—' },
                { label: 'MCP 访问令牌', value: inspecting.delegation_id || '控制台直接提交' },
                { label: '确认人', value: inspecting.confirmed_by || '—' },
                { label: '确认时间', value: inspecting.confirmed_at ? formatTime(inspecting.confirmed_at) : '—' },
                ...((inspecting.rejection_reason || inspecting.reject_reason)
                  ? [{ label: '拒绝原因', value: inspecting.rejection_reason || inspecting.reject_reason || '—', span: 2 }]
                  : []),
              ]}
            />

            {inspectPending && canOperate && inspectCheck.passed && !inspectExpired && (
              <Checkbox checked={confirmChecked} onChange={setConfirmChecked}>
                我已核对目标、影响范围、受保护地址校验与恢复方式，确认执行此操作。
              </Checkbox>
            )}
          </div>
        )}
      </Modal>

      <Modal
        title="拒绝待审批操作请求"
        visible={Boolean(rejectTarget)}
        onCancel={() => {
          setRejectTarget(null);
          setRejectReason('');
        }}
        onOk={() => {
          if (rejectTarget) {
            rejectProposal.mutate({ id: rejectTarget.id, reason: rejectReason.trim() || undefined });
          }
        }}
        confirmLoading={rejectProposal.isPending}
        okText="确认拒绝"
        okButtonProps={{ status: 'danger' }}
        style={{ width: 480, maxWidth: 'calc(100vw - 24px)' }}
      >
        <Typography.Paragraph type="secondary">
          拒绝后该请求将标记为「已拒绝」，不可再次执行（可选填写原因）。
        </Typography.Paragraph>
        <Input.TextArea
          value={rejectReason}
          onChange={setRejectReason}
          placeholder="可选：说明拒绝原因（例如：误判业务扫描、范围过大）"
          maxLength={512}
          autoSize={{ minRows: 2, maxRows: 4 }}
        />
      </Modal>

      <Modal
        title="签发 MCP 访问令牌"
        visible={tokenModalOpen}
        onCancel={() => setTokenModalOpen(false)}
        onOk={() => createToken.mutate()}
        confirmLoading={createToken.isPending}
        okText="生成一次性令牌"
        style={{ width: 520, maxWidth: 'calc(100vw - 24px)' }}
      >
        <Alert
          type="warning"
          style={{ marginBottom: 14 }}
          content="MCP 访问令牌受当前用户角色上限与最长 3600 秒有效期限制，且不能直接执行变更操作或下载原始样本。"
        />
        <Form form={tokenForm} layout="vertical">
          <Form.Item label="作用网络域" field="network_domain_id" rules={[{ required: true }]}>
            <Select options={domainOptions} />
          </Form.Item>
          <Form.Item label="有效时长（秒，上限 3600）" field="ttl_seconds" rules={[{ required: true }]}>
            <InputNumber min={60} max={3600} precision={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item label="权限范围" field="scopes" rules={[{ required: true, message: '请至少选择一项权限范围' }]}>
            <Checkbox.Group
              options={[
                { label: '脱敏只读调查', value: 'investigation:read' },
                { label: '仅提交待批请求', value: 'response:propose' },
              ]}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="一次性 MCP 访问令牌（仅本次显示）"
        visible={Boolean(revealedToken)}
        onCancel={() => setRevealedToken('')}
        footer={<Button type="primary" onClick={() => setRevealedToken('')}>我已妥善保存</Button>}
      >
        <Alert
          type="warning"
          style={{ marginBottom: 14 }}
          content="服务端仅存储该令牌的校验哈希，关闭窗口后无法再次查看明文。"
        />
        <div className="code-block" style={{ paddingRight: 44 }}>
          {revealedToken}
          <Button
            type="text"
            icon={<IconCopy />}
            aria-label="复制 MCP 访问令牌"
            onClick={() => void copyText(revealedToken, 'MCP 访问令牌已复制')}
          />
        </div>
      </Modal>
    </div>
  );
}