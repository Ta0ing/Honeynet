import { useMemo, useState } from 'react';
import {
  Alert, Button, Checkbox, Drawer, Empty, Form, Input, InputNumber, Message, Modal,
  Popconfirm, Select, Space, Table, Tag, Typography,
} from '@arco-design/web-react';
import { IconCopy, IconDelete, IconEye, IconPlus, IconRefresh, IconSearch, IconStop } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api, errorCode, errorMessage, formatTime } from '../api';
import { DEFAULT_DOMAIN_ID, domainLabel, useNetworkDomains } from '../domains';
import { copyText, preferredNodeAddress } from '../presentation';
import './canary.css';

export const CANARY_TOKEN_KINDS = [
  { value: 'db_password', label: '数据库口令 (db_password)' },
  { value: 'password', label: '登录密码 (password)' },
  { value: 'api_token', label: 'API 令牌 (api_token)' },
  { value: 'ssh_key', label: 'SSH 私钥指纹 (ssh_key)' },
  { value: 'kube_token', label: 'Kubeconfig 令牌 (kube_token)' },
  { value: 'git_pat', label: 'Git 访问令牌 (git_pat)' },
];

export const CANARY_TEMPLATE_FORMATS = [
  { value: 'env', label: '环境变量 (.env)', defaultPath: '/opt/app/.env', defaultKind: 'db_password' },
  { value: 'ssh_config', label: 'SSH 配置 (ssh_config)', defaultPath: '/root/.ssh/config', defaultKind: 'ssh_key' },
  { value: 'kubeconfig', label: 'Kubernetes 凭据 (kubeconfig)', defaultPath: '/root/.kube/config', defaultKind: 'kube_token' },
  { value: 'git_credentials', label: 'Git 凭据 (.git-credentials)', defaultPath: '/home/deploy/.git-credentials', defaultKind: 'git_pat' },
  { value: 'db_profile', label: '数据库连接配置 (db_profile)', defaultPath: '/etc/honeynet/db-backup.cnf', defaultKind: 'db_password' },
  { value: 'rdp_profile', label: 'RDP 连接配置 (rdp_profile)', defaultPath: 'C:\\Users\\Public\\prod-ops.rdp', defaultKind: 'password' },
];

const statusMeta: Record<string, { label: string; color: string }> = {
  active: { label: '生效中', color: 'green' },
  triggered: { label: '已触发失陷告警', color: 'red' },
  revoked: { label: '已吊销', color: 'gray' },
  expired: { label: '已过期', color: 'orange' },
};

const tokenKindLabels: Record<string, string> = Object.fromEntries(CANARY_TOKEN_KINDS.map((item) => [item.value, item.label]));

type CausalChainItem = {
  id: string;
  status: 'active' | 'triggered' | 'revoked';
  breadcrumbId?: string;
  sourceName: string;
  sourceIP?: string;
  decoyPath: string;
  decoyLastHit?: string;
  attackerIP?: string;
  matchedField?: string;
  tokenKind?: string;
  targetPotLabel: string;
  targetService?: string;
  hitCount?: number;
  timeToPivotSeconds?: number;
  sampleEventID?: string;
};

export default function CanaryBreadcrumbsPanel({ canManage }: { canManage: boolean }) {
  const navigate = useNavigate();
  const client = useQueryClient();
  const { domainMap, hasMultiDomain, options: domainOptions } = useNetworkDomains();

  const [domainFilter, setDomainFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [tokenKindFilter, setTokenKindFilter] = useState('');
  const [onlyTriggered, setOnlyTriggered] = useState(false);
  const [keyword, setKeyword] = useState('');
  const [page, setPage] = useState(1);

  const [createOpen, setCreateOpen] = useState(false);
  const [secretReveal, setSecretReveal] = useState<{ breadcrumb?: any; plaintext_token?: string; rendered_snippet?: string } | null>(null);
  const [form] = Form.useForm();

  const breadcrumbs = useQuery<any>({
    queryKey: ['canary', 'breadcrumbs', domainFilter, statusFilter, tokenKindFilter, keyword, page],
    queryFn: ({ signal }) => api.get('/canary/breadcrumbs', {
      params: {
        page,
        page_size: 20,
        network_domain_id: domainFilter || undefined,
        status: statusFilter || undefined,
        token_kind: tokenKindFilter || undefined,
        q: keyword.trim() || undefined,
      },
      signal,
    }),
  });

  const graph = useQuery<any>({
    queryKey: ['canary', 'graph', domainFilter, onlyTriggered],
    queryFn: ({ signal }) => api.get('/canary/graph', {
      params: {
        network_domain_id: domainFilter || undefined,
        only_triggered: onlyTriggered ? '1' : '0',
      },
      signal,
    }),
  });

  const nodes = useQuery<any>({
    queryKey: ['nodes', 'canary-form'],
    queryFn: ({ signal }) => api.get('/nodes', { params: { page_size: 200 }, signal }),
    enabled: canManage && createOpen,
  });

  const pots = useQuery<any>({
    queryKey: ['pots', 'canary-form'],
    queryFn: ({ signal }) => api.get('/pots', { params: { page_size: 200 }, signal }),
    enabled: canManage && createOpen,
  });

  const refreshAll = () => {
    void client.invalidateQueries({ queryKey: ['canary'] });
    void client.invalidateQueries({ queryKey: ['decoys'] });
  };

  const create = useMutation({
    mutationFn: async () => {
      const v = await form.validate();
      return api.post<unknown, any>('/canary/breadcrumbs', {
        name: v.name.trim(),
        network_domain_id: v.network_domain_id || DEFAULT_DOMAIN_ID,
        token_kind: v.token_kind,
        template_format: v.template_format || undefined,
        username: v.username?.trim() || '',
        token_value: v.token_value?.trim() || '',
        source_node_id: v.source_node_id || undefined,
        deployed_path: v.deployed_path?.trim() || '',
        target_pot_id: v.target_pot_id || undefined,
        target_host: v.target_host?.trim() || '',
        target_port: v.target_port ? Number(v.target_port) : undefined,
        ttl_seconds: Number(v.ttl_seconds || 0),
        notes: v.notes?.trim() || '',
      });
    },
    onSuccess: (res: any) => {
      setCreateOpen(false);
      form.resetFields();
      refreshAll();
      if (res?.plaintext_token || res?.rendered_snippet) {
        setSecretReveal(res);
      } else {
        Message.success('染色蜜饵信标已创建');
      }
    },
    onError: (err) => {
      if (errorCode(err) === 'TOKEN_COLLISION') {
        Message.error('该染色凭据已存在冲突，请更换或留空自动生成');
      } else {
        Message.error(errorMessage(err));
      }
    },
  });

  const revoke = useMutation({
    mutationFn: (row: any) => api.post(`/canary/breadcrumbs/${encodeURIComponent(row.id)}/revoke`, {
      reason: '控制台人工吊销信标',
      revision: row.revision,
    }),
    onSuccess: () => {
      refreshAll();
      Message.success('染色信标已吊销，实时匹配已摘除');
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const remove = useMutation({
    mutationFn: (row: any) => api.delete(`/canary/breadcrumbs/${encodeURIComponent(row.id)}`, {
      params: { revision: row.revision },
    }),
    onSuccess: () => {
      refreshAll();
      Message.success('染色信标记录已删除');
    },
    onError: (err) => {
      if (errorCode(err) === 'BREADCRUMB_IN_USE') {
        Message.error('该信标仍绑定于启用态蜜饵，请先停用或吊销后再删除');
      } else {
        Message.error(errorMessage(err));
      }
    },
  });

  const items: any[] = breadcrumbs.data?.items || [];
  const total = Number(breadcrumbs.data?.total || 0);
  const summary = graph.data?.summary || {};

  const causalChains = useMemo<CausalChainItem[]>(() => {
    const graphNodes = new Map<string, any>((graph.data?.nodes || []).map((n: any) => [n.id, n]));
    const edges: any[] = graph.data?.edges || [];
    const breadcrumbMap = new Map<string, any>(items.map((b) => [b.id, b]));
    const deployedByBreadcrumb = new Map<string, any>();
    const luresByBreadcrumb = new Map<string, any>();
    edges.forEach((edge) => {
      if (edge.kind === 'deployed_on' && edge.breadcrumb_id) deployedByBreadcrumb.set(edge.breadcrumb_id, edge);
      if (edge.kind === 'lures_to' && edge.breadcrumb_id) luresByBreadcrumb.set(edge.breadcrumb_id, edge);
    });

    const chains: CausalChainItem[] = [];
    const seenTriggered = new Set<string>();

    edges.filter((edge) => edge.kind === 'pivoted_to').forEach((edge) => {
      const bcID = edge.breadcrumb_id || '';
      if (bcID) seenTriggered.add(bcID);
      const deployed = deployedByBreadcrumb.get(bcID);
      const lure = luresByBreadcrumb.get(bcID);
      const sourceNode = graphNodes.get(edge.source_node_id ? `node:${edge.source_node_id}` : deployed?.from) || {};
      const decoyNode = graphNodes.get(edge.decoy_id ? `decoy:${edge.decoy_id}` : deployed?.to || lure?.from) || {};
      const attackerNode = graphNodes.get(edge.from) || {};
      const potNode = graphNodes.get(edge.to) || {};
      const bc = breadcrumbMap.get(bcID);
      chains.push({
        id: edge.id || `pivot-${bcID}-${attackerNode.ip || edge.from}`,
        status: bc?.status === 'revoked' ? 'revoked' : 'triggered',
        breadcrumbId: bcID,
        sourceName: sourceNode.label || bc?.source_node_name || '失陷源节点',
        sourceIP: sourceNode.ip || '',
        decoyPath: decoyNode.label || bc?.deployed_path || '未绑定路径',
        decoyLastHit: decoyNode.last_hit_at,
        attackerIP: attackerNode.ip || attackerNode.label || bc?.last_attacker_ip || '',
        matchedField: edge.matched_field || '',
        tokenKind: lure?.token_kind || bc?.token_kind || '',
        targetPotLabel: potNode.label || bc?.target_pot_name || (bc?.target_host ? `${bc.target_host}:${bc.target_port || ''}` : '蜜罐实例'),
        targetService: potNode.service || '',
        hitCount: edge.hit_count ?? bc?.hit_count,
        timeToPivotSeconds: edge.time_to_pivot_seconds,
        sampleEventID: edge.sample_event_id || bc?.last_event_id,
      });
    });

    if (!onlyTriggered) {
      edges.filter((edge) => edge.kind === 'lures_to' && !seenTriggered.has(edge.breadcrumb_id || '')).forEach((edge) => {
        const bcID = edge.breadcrumb_id || '';
        const deployed = deployedByBreadcrumb.get(bcID);
        const sourceNode = graphNodes.get(deployed?.from || '') || {};
        const decoyNode = graphNodes.get(edge.from || deployed?.to || '') || {};
        const potNode = graphNodes.get(edge.to || '') || {};
        const bc = breadcrumbMap.get(bcID);
        chains.push({
          id: edge.id || `lure-${bcID}`,
          status: bc?.status === 'revoked' ? 'revoked' : 'active',
          breadcrumbId: bcID,
          sourceName: sourceNode.label || bc?.source_node_name || '未绑定节点',
          sourceIP: sourceNode.ip || '',
          decoyPath: decoyNode.label || bc?.deployed_path || bc?.name || '染色诱饵',
          decoyLastHit: decoyNode.last_hit_at,
          tokenKind: edge.token_kind || bc?.token_kind,
          targetPotLabel: potNode.label || bc?.target_pot_name || (bc?.target_host ? `${bc.target_host}:${bc.target_port || ''}` : '目标蜜罐'),
          targetService: potNode.service || '',
        });
      });
    }
    return chains;
  }, [graph.data, items, onlyTriggered]);

  const openCreateModal = () => {
    form.resetFields();
    form.setFieldsValue({
      network_domain_id: domainFilter || DEFAULT_DOMAIN_ID,
      token_kind: 'db_password',
      template_format: 'env',
      deployed_path: '/opt/app/.env',
      ttl_seconds: 0,
    });
    setCreateOpen(true);
  };

  const onFormValuesChange = (changed: any) => {
    if (changed.template_format) {
      const preset = CANARY_TEMPLATE_FORMATS.find((item) => item.value === changed.template_format);
      if (preset) {
        form.setFieldValue('deployed_path', preset.defaultPath);
        form.setFieldValue('token_kind', preset.defaultKind);
      }
    }
    if (changed.target_pot_id) {
      const pot = (pots.data?.items || []).find((item: any) => item.id === changed.target_pot_id);
      if (pot) {
        const host = preferredNodeAddress(pot.node);
        if (host) form.setFieldValue('target_host', host);
        if (pot.port) form.setFieldValue('target_port', pot.port);
      }
    }
  };

  const columns: any[] = [
    {
      title: '信标名称 / 凭据类型',
      render: (_: unknown, r: any) => <div className="entity-cell">
        <Typography.Text bold>{r.name}</Typography.Text>
        <Space size={4} wrap>
          <Tag size="small" color="purple">{tokenKindLabels[r.token_kind] || r.token_kind}</Tag>
          {r.username && <Typography.Text code>{r.username}</Typography.Text>}
          {r.token_prefix && <Typography.Text type="secondary">{r.token_prefix}…</Typography.Text>}
        </Space>
      </div>,
    },
    {
      title: '失陷源节点 / 部署路径',
      render: (_: unknown, r: any) => <div className="entity-cell">
        <Typography.Text bold>{r.source_node_name || r.source_node_id || '手动投放'}</Typography.Text>
        <Typography.Text code>{r.deployed_path || '—'}</Typography.Text>
        {hasMultiDomain && <Typography.Text type="secondary">{domainLabel(r.network_domain_id, r.network_domain_name, domainMap)}</Typography.Text>}
      </div>,
    },
    {
      title: '诱捕目标蜜罐',
      render: (_: unknown, r: any) => <div className="entity-cell">
        <Typography.Text>{r.target_pot_name || r.target_pot_id || '任意蜜罐匹配'}</Typography.Text>
        {r.target_host && <Typography.Text type="secondary" code>{r.target_host}{r.target_port ? `:${r.target_port}` : ''}</Typography.Text>}
      </div>,
    },
    {
      title: '状态与触发',
      width: 190,
      render: (_: unknown, r: any) => {
        const meta = statusMeta[r.status] || { label: r.status || '未知', color: 'gray' };
        return <div className="entity-cell">
          <Tag color={meta.color}>{meta.label}</Tag>
          {r.hit_count > 0 && <Typography.Text type="secondary">命中 {r.hit_count} 次{r.last_attacker_ip ? ` · ${r.last_attacker_ip}` : ''}</Typography.Text>}
          {r.last_triggered_at && <Typography.Text type="secondary">{formatTime(r.last_triggered_at)}</Typography.Text>}
        </div>;
      },
    },
    {
      title: '操作',
      width: 170,
      fixed: 'right',
      render: (_: unknown, r: any) => <Space size={4}>
        {r.last_event_id && <Button size="mini" type="text" icon={<IconEye />} onClick={() => navigate(`/events?event_id=${encodeURIComponent(r.last_event_id)}`)}>溯源</Button>}
        {canManage && r.status !== 'revoked' && <Popconfirm title="确认吊销该染色信标？吊销后将立即停止匹配告警。" onOk={() => revoke.mutate(r)}>
          <Button size="mini" type="text" status="warning" icon={<IconStop />}>吊销</Button>
        </Popconfirm>}
        {canManage && <Popconfirm title="确认删除该染色信标记录？" onOk={() => remove.mutate(r)}>
          <Button size="mini" type="text" status="danger" aria-label="删除染色信标" icon={<IconDelete />} />
        </Popconfirm>}
      </Space>,
    },
  ];

  return <div className="canary-panel">
    <div className="canary-summary-strip">
      <div className="canary-stat">
        <span>染色信标总数</span>
        <strong>{summary.total_breadcrumbs ?? total}</strong>
      </div>
      <div className="canary-stat">
        <span>生效监控中</span>
        <strong>{summary.active_breadcrumbs ?? '—'}</strong>
      </div>
      <div className={`canary-stat${(summary.triggered_breadcrumbs ?? 0) > 0 ? ' is-alert' : ''}`}>
        <span>已触发失陷告警</span>
        <strong>{summary.triggered_breadcrumbs ?? 0}</strong>
      </div>
      <div className="canary-stat">
        <span>横向跳板 / 命中事件</span>
        <strong>{summary.distinct_attackers ?? 0} <small style={{ fontSize: 13, fontWeight: 400, color: 'var(--text-3)' }}>/ {summary.pivot_events ?? 0} 次</small></strong>
      </div>
    </div>

    <div className="canary-toolbar">
      <Space wrap>
        <Input allowClear style={{ width: 200 }} prefix={<IconSearch />} placeholder="搜索名称、路径或前缀" value={keyword} onChange={(v) => { setKeyword(v); setPage(1); }} />
        <Select allowClear style={{ width: 150 }} placeholder="全部状态" value={statusFilter || undefined} onChange={(v) => { setStatusFilter(v || ''); setPage(1); }} options={Object.entries(statusMeta).map(([value, m]) => ({ value, label: m.label }))} />
        <Select allowClear style={{ width: 175 }} placeholder="凭据类型" value={tokenKindFilter || undefined} onChange={(v) => { setTokenKindFilter(v || ''); setPage(1); }} options={CANARY_TOKEN_KINDS} />
        {hasMultiDomain && <Select allowClear style={{ width: 165 }} placeholder="全部网络域" value={domainFilter || undefined} onChange={(v) => { setDomainFilter(v || ''); setPage(1); }} options={domainOptions} />}
        <Checkbox checked={onlyTriggered} onChange={setOnlyTriggered}>仅看已触发失陷链路</Checkbox>
      </Space>
      <Space>
        <Button icon={<IconRefresh />} loading={breadcrumbs.isFetching || graph.isFetching} onClick={refreshAll}>刷新</Button>
        {canManage && <Button type="primary" icon={<IconPlus />} onClick={openCreateModal}>新建染色蜜饵</Button>}
      </Space>
    </div>

    <section className="canary-graph-panel" aria-label="失陷源因果溯源链">
      <div className="canary-graph-head">
        <div>
          <Typography.Title heading={6} style={{ margin: 0 }}>失陷源因果溯源图谱（Patient Zero Causal Chain）</Typography.Title>
          <Typography.Text type="secondary">追踪诱饵凭据从失陷源主机被窃取到横向命中蜜罐的完整因果链</Typography.Text>
        </div>
        {graph.data?.observed_at && <Typography.Text type="secondary">观测时间：{formatTime(graph.data.observed_at)}</Typography.Text>}
      </div>
      {graph.isError
        ? <Alert type="warning" content="因果图谱数据暂不可用。" />
        : causalChains.length === 0
          ? <Empty description={onlyTriggered ? '暂未检测到染色凭据横向移动触发事件' : '暂无染色信标因果链路'} />
          : <div className="canary-chain-list">
            {causalChains.map((chain) => <div key={chain.id} className={`canary-chain-card${chain.status === 'triggered' ? ' is-triggered' : ''}`}>
              <div className="canary-chain-meta">
                <Space wrap size={6}>
                  <Tag className={chain.status === 'triggered' ? 'canary-pivot-tag' : undefined} color={statusMeta[chain.status]?.color || 'gray'}>
                    {statusMeta[chain.status]?.label || chain.status}
                  </Tag>
                  {chain.tokenKind && <Tag size="small">{tokenKindLabels[chain.tokenKind] || chain.tokenKind}</Tag>}
                  {chain.matchedField && <Typography.Text type="secondary">匹配字段：<code>{chain.matchedField}</code></Typography.Text>}
                  {typeof chain.timeToPivotSeconds === 'number' && <Typography.Text type="secondary">潜伏横向耗时 {chain.timeToPivotSeconds} 秒</Typography.Text>}
                  {typeof chain.hitCount === 'number' && <Typography.Text type="secondary">命中 {chain.hitCount} 次</Typography.Text>}
                </Space>
                {chain.sampleEventID && <Button size="mini" type="outline" icon={<IconEye />} onClick={() => navigate(`/events?event_id=${encodeURIComponent(chain.sampleEventID!)}`)}>查看溯源事件</Button>}
              </div>
              <div className="canary-chain-flow">
                <div className="canary-hop">
                  <small>失陷源节点 (Patient Zero)</small>
                  <strong>{chain.sourceName}</strong>
                  {chain.sourceIP && <code>{chain.sourceIP}</code>}
                </div>
                <div className="canary-hop-arrow" aria-hidden="true">→</div>
                <div className="canary-hop">
                  <small>部署蜜饵路径</small>
                  <code>{chain.decoyPath}</code>
                  {chain.decoyLastHit && <small>最近读取：{formatTime(chain.decoyLastHit)}</small>}
                </div>
                {chain.attackerIP && <>
                  <div className="canary-hop-arrow" aria-hidden="true">→</div>
                  <div className="canary-hop is-attacker">
                    <small>攻击跳板 IP</small>
                    <code>{chain.attackerIP}</code>
                  </div>
                </>}
                <div className="canary-hop-arrow" aria-hidden="true">→</div>
                <div className="canary-hop">
                  <small>命中蜜罐服务</small>
                  <strong>{chain.targetPotLabel}</strong>
                  {chain.targetService && <small>服务：{chain.targetService}</small>}
                </div>
              </div>
            </div>)}
          </div>}
    </section>

    <div className="table-panel">
      {breadcrumbs.isError
        ? <Alert type="warning" content="染色信标台账暂不可用。" style={{ margin: 12 }} />
        : <Table
          rowKey="id"
          loading={breadcrumbs.isLoading}
          data={items}
          columns={columns}
          pagination={{ current: page, pageSize: 20, total, onChange: setPage, hideOnSinglePage: true }}
          noDataElement={<Empty description="暂无染色凭据信标" />}
          scroll={{ x: 960 }}
        />}
    </div>

    <Modal title="新建染色蜜饵" visible={createOpen && canManage} style={{ width: 640 }} onCancel={() => setCreateOpen(false)} onOk={() => create.mutate()} confirmLoading={create.isPending}>
      <Form form={form} layout="vertical" onValuesChange={onFormValuesChange}>
        <Form.Item label="信标名称" field="name" rules={[{ required: true, message: '请输入信标名称' }]}>
          <Input placeholder="例如：DMZ 应用数据库凭据信标" />
        </Form.Item>
        <div className="canary-pair">
          <Form.Item label="诱饵模板格式" field="template_format">
            <Select options={CANARY_TEMPLATE_FORMATS.map(({ value, label }) => ({ value, label }))} />
          </Form.Item>
          <Form.Item label="凭据令牌类型" field="token_kind" rules={[{ required: true }]}>
            <Select options={CANARY_TOKEN_KINDS} />
          </Form.Item>
        </div>
        <div className="canary-pair">
          <Form.Item label="伪账号 / 用户名（可选）" field="username">
            <Input placeholder="例如：app_ro_2026" />
          </Form.Item>
          <Form.Item label="自定义凭据值（留空自动生成）" field="token_value">
            <Input placeholder="留空将生成高熵拟真凭据" />
          </Form.Item>
        </div>
        <div className="canary-pair">
          <Form.Item label="失陷源部署节点（可选）" field="source_node_id">
            <Select allowClear showSearch placeholder="选择投放节点" options={(nodes.data?.items || []).map((n: any) => ({ label: `${n.name} (${preferredNodeAddress(n) || n.id})`, value: n.id }))} />
          </Form.Item>
          <Form.Item label="部署蜜饵文件路径" field="deployed_path">
            <Input placeholder="/opt/app/.env" />
          </Form.Item>
        </div>
        <div className="canary-pair">
          <Form.Item label="诱捕目标蜜罐（可选）" field="target_pot_id">
            <Select allowClear showSearch placeholder="关联蜜罐实例" options={(pots.data?.items || []).map((p: any) => ({ label: `${p.name} (${p.service_code}:${p.port})`, value: p.id }))} />
          </Form.Item>
          {hasMultiDomain && <Form.Item label="所属网络域" field="network_domain_id">
            <Select options={domainOptions} />
          </Form.Item>}
        </div>
        <div className="canary-pair">
          <Form.Item label="诱饵指向目标地址（可选）" field="target_host">
            <Input placeholder="192.0.2.40" />
          </Form.Item>
          <Form.Item label="诱饵指向端口（可选）" field="target_port">
            <InputNumber min={1} max={65535} style={{ width: '100%' }} placeholder="3306" />
          </Form.Item>
        </div>
        <div className="canary-pair">
          <Form.Item label="有效期（秒，0 为长期有效）" field="ttl_seconds" initialValue={0}>
            <InputNumber min={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item label="备注说明" field="notes">
            <Input placeholder="植入 DMZ 业务节点的只读账号诱饵" />
          </Form.Item>
        </div>
      </Form>
    </Modal>

    <Drawer
      title="一次性染色凭据与诱饵内容"
      width={560}
      visible={Boolean(secretReveal)}
      footer={<Button type="primary" onClick={() => setSecretReveal(null)}>我已妥善保存</Button>}
      onCancel={() => setSecretReveal(null)}
      unmountOnExit
    >
      {secretReveal && <div className="canary-secret-drawer">
        <Alert type="warning" content="明文凭据与生成片段仅在本次创建时展示一次。后续列表查询将统一脱敏为 ********。" />
        {secretReveal.breadcrumb?.name && <div><Typography.Text type="secondary">信标名称：</Typography.Text><Typography.Text bold>{secretReveal.breadcrumb.name}</Typography.Text></div>}
        {secretReveal.plaintext_token && <div className="canary-secret-field">
          <Typography.Text bold>一次性明文凭据（Plaintext Token）</Typography.Text>
          <div className="canary-secret-box">
            <span>{secretReveal.plaintext_token}</span>
            <Button size="mini" type="text" icon={<IconCopy />} onClick={() => void copyText(secretReveal.plaintext_token || '', '明文凭据已复制')}>复制</Button>
          </div>
        </div>}
        {secretReveal.rendered_snippet && <div className="canary-secret-field">
          <Space style={{ justifyContent: 'space-between', width: '100%' }}>
            <Typography.Text bold>诱饵文件渲染内容（可直接部署至 {secretReveal.breadcrumb?.deployed_path || '目标主机'}）</Typography.Text>
            <Button size="mini" type="text" icon={<IconCopy />} onClick={() => void copyText(secretReveal.rendered_snippet || '', '诱饵文件内容已复制')}>复制片段</Button>
          </Space>
          <pre className="code-block">{secretReveal.rendered_snippet}</pre>
        </div>}
      </div>}
    </Drawer>
  </div>;
}
