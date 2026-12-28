import { useMemo, useState } from 'react';
import {
  Alert, Button, Checkbox, Drawer, Empty, Form, Input, InputNumber, Message, Modal,
  Popconfirm, Select, Space, Table, Tag, Tooltip, Typography,
} from '@arco-design/web-react';
import { IconCopy, IconDelete, IconDownload, IconEye, IconPlus, IconRefresh, IconSearch, IconStop } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api, blobErrorMessage, errorCode, errorMessage, formatTime } from '../api';
import { DEFAULT_DOMAIN_ID, domainLabel, useNetworkDomains } from '../domains';
import { DECOY_TEMPLATE_CATEGORIES, type DecoyTemplateMeta, triggerBlobDownload } from '../evolution';
import { copyText, preferredNodeAddress } from '../presentation';
import './canary.css';

export const CANARY_TOKEN_KINDS = [
  { value: 'db_password', label: '数据库口令' },
  { value: 'password', label: '登录密码' },
  { value: 'api_token', label: 'API 令牌' },
  { value: 'ssh_key', label: 'SSH 私钥指纹' },
  { value: 'kube_token', label: 'Kubeconfig 令牌' },
  { value: 'git_pat', label: 'Git 访问令牌' },
];

export const CANARY_TEMPLATE_FORMATS: DecoyTemplateMeta[] = [
  { kind: 'env', category: 'endpoint_token', label: '环境变量 (.env)', default_filename: '.env.production', description: '应用环境变量配置与 API Bearer 令牌占位', token_kind: 'api_token', supports_docx: false },
  { kind: 'ssh_config', category: 'endpoint_token', label: 'SSH 配置 (ssh_config)', default_filename: 'ssh_config', description: 'OpenSSH 堡垒机配置与伴随私钥诱饵', token_kind: 'ssh_key', supports_docx: false },
  { kind: 'git_credentials', category: 'endpoint_token', label: 'Git 凭据 (.git-credentials)', default_filename: '.git-credentials', description: '明文 Git 凭据助手个人访问令牌', token_kind: 'git_pat', supports_docx: false },
  { kind: 'db_profile', category: 'endpoint_token', label: '数据库连接配置 (db_profile)', default_filename: 'db_profile.ini', description: 'INI 数据库客户端配置与只读口令占位', token_kind: 'db_password', supports_docx: true },
  { kind: 'aws_credentials', category: 'cloud_cred', label: 'AWS CLI Credentials', default_filename: '.aws/credentials', description: 'AWS INI 密钥配置文件（default / prod-readonly）', token_kind: 'api_token', supports_docx: true },
  { kind: 'terraform_tfstate', category: 'cloud_cred', label: 'Terraform State (v4)', default_filename: 'terraform.tfstate', description: 'Terraform v4 状态 JSON（含敏感库/API 凭据输出）', token_kind: 'db_password', supports_docx: true },
  { kind: 'kubeconfig', category: 'devops_config', label: 'Kubernetes Kubeconfig', default_filename: 'kubeconfig.yaml', description: '集群上下文 YAML 与 ServiceAccount Bearer 令牌', token_kind: 'kube_token', supports_docx: false },
  { kind: 'docker_config', category: 'devops_config', label: 'Docker Registry Config', default_filename: '.docker/config.json', description: 'Docker CLI auths 镜像仓库 Base64 认证凭据', token_kind: 'api_token', supports_docx: false },
  { kind: 'spring_application_yml', category: 'devops_config', label: 'Spring Boot Production Config', default_filename: 'application-prod.yml', description: 'Spring Boot 生产配置（Datasource/Redis/Nacos/JWT）', token_kind: 'db_password', supports_docx: false },
  { kind: 'npmrc', category: 'devops_config', label: 'npm Private Registry (.npmrc)', default_filename: '.npmrc', description: 'npm 私有仓库 _authToken 凭据配置', token_kind: 'api_token', supports_docx: false },
  { kind: 'rdp_profile', category: 'breadcrumb', label: 'RDP 连接配置 (.rdp)', default_filename: 'corp-jump.rdp', description: 'Windows 远程桌面跳板连接文件', token_kind: 'password', supports_docx: true },
  { kind: 'shell_history', category: 'breadcrumb', label: 'Shell 命令历史 (.bash_history)', default_filename: '.bash_history', description: '模拟运维命令历史（含 ssh/mysql/curl/kubectl 假凭据记录）', token_kind: 'password', supports_docx: false },
];

const defaultUnixPathByKind: Record<string, string> = {
  env: '/opt/app/.env',
  ssh_config: '/root/.ssh/config',
  git_credentials: '/home/deploy/.git-credentials',
  db_profile: '/etc/honeynet/db_profile.ini',
  aws_credentials: '/root/.aws/credentials',
  terraform_tfstate: '/opt/infra/terraform.tfstate',
  kubeconfig: '/root/.kube/config',
  docker_config: '/root/.docker/config.json',
  spring_application_yml: '/opt/app/application-prod.yml',
  npmrc: '/home/deploy/.npmrc',
  rdp_profile: 'C:\\Users\\Public\\corp-jump.rdp',
  shell_history: '/root/.bash_history',
};

export function templateDefaultPath(tpl?: Pick<DecoyTemplateMeta, 'kind' | 'default_filename'>, os?: string): string {
  const kind = tpl?.kind || 'file';
  const filename = (tpl?.default_filename || `${kind}.txt`).replace(/^\/+/, '');
  if (kind === 'rdp_profile') return `C:\\Users\\Public\\${filename.split('/').pop() || 'corp-jump.rdp'}`;
  if (os === 'windows') {
    const base = filename.split('/').pop() || `${kind}.txt`;
    return `C:\\ProgramData\\Honeynet\\decoys\\${base.replace(/^\.+/, '') || 'decoy.txt'}`;
  }
  return defaultUnixPathByKind[kind] || `/var/lib/honeynet/decoys/${filename}`;
}

export function useDecoyTemplates() {
  const query = useQuery<{ items: DecoyTemplateMeta[] }>({
    queryKey: ['decoys', 'templates'],
    queryFn: ({ signal }) => api.get('/decoys/templates', { signal }),
    staleTime: 60_000,
    retry: false,
  });
  const templates = useMemo(
    () => (Array.isArray(query.data?.items) && query.data.items.length > 0 ? query.data.items : CANARY_TEMPLATE_FORMATS),
    [query.data],
  );
  const docxKinds = useMemo(
    () => new Set(templates.filter((t) => t.supports_docx).map((t) => t.kind)),
    [templates],
  );
  return { ...query, templates, docxKinds, isLive: Boolean(query.isSuccess && query.data?.items?.length) };
}

export function isDocxCompatibleBreadcrumb(row: any, docxKinds: ReadonlySet<string>): boolean {
  if (!row) return false;
  if (typeof row.supports_docx === 'boolean') return row.supports_docx;
  const fmt = String(row.template_format || row.decoy_type || '').trim();
  return Boolean(fmt && docxKinds.has(fmt));
}

export async function downloadCanaryDocx(breadcrumbID: string, label?: string) {
  const blob = await api.get<unknown, Blob>(`/canary-breadcrumbs/${encodeURIComponent(breadcrumbID)}/docx`, {
    responseType: 'blob',
  });
  const safeBase = String(label || breadcrumbID)
    .trim()
    .replace(/[^a-zA-Z0-9._\u4e00-\u9fa5-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  const filename = `${safeBase || `canary-${breadcrumbID.slice(0, 8)}`}.docx`;
  triggerBlobDownload(blob instanceof Blob ? blob : new Blob([String(blob ?? '')]), filename);
}

const statusMeta: Record<string, { label: string; color: string }> = {
  active: { label: '生效中', color: 'green' },
  triggered: { label: '已触发告警', color: 'red' },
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
  const { templates, docxKinds } = useDecoyTemplates();

  const [domainFilter, setDomainFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [tokenKindFilter, setTokenKindFilter] = useState('');
  const [onlyTriggered, setOnlyTriggered] = useState(false);
  const [keyword, setKeyword] = useState('');
  const [page, setPage] = useState(1);
  const [downloadingDocxId, setDownloadingDocxId] = useState('');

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

  const handleDownloadDocx = async (row: any) => {
    if (!row?.id || downloadingDocxId) return;
    setDownloadingDocxId(row.id);
    try {
      await downloadCanaryDocx(row.id, row.name || row.id);
      Message.success('已导出诱饵文档 (.docx)');
    } catch (error) {
      Message.error(await blobErrorMessage(error));
    } finally {
      setDownloadingDocxId('');
    }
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
        Message.success('追踪令牌已创建');
      }
    },
    onError: (err) => {
      if (errorCode(err) === 'TOKEN_COLLISION') {
        Message.error('该追踪令牌已存在冲突，请更换或留空自动生成');
      } else {
        Message.error(errorMessage(err));
      }
    },
  });

  const revoke = useMutation({
    mutationFn: (row: any) => api.post(`/canary/breadcrumbs/${encodeURIComponent(row.id)}/revoke`, {
      reason: '控制台人工吊销令牌',
      revision: row.revision,
    }),
    onSuccess: () => {
      refreshAll();
      Message.success('追踪令牌已吊销，已停止匹配告警');
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const remove = useMutation({
    mutationFn: (row: any) => api.delete(`/canary/breadcrumbs/${encodeURIComponent(row.id)}`, {
      params: { revision: row.revision },
    }),
    onSuccess: () => {
      refreshAll();
      Message.success('追踪令牌记录已删除');
    },
    onError: (err) => {
      if (errorCode(err) === 'BREADCRUMB_IN_USE') {
        Message.error('该追踪令牌仍绑定于启用中的诱饵，请先停用或吊销后再删除');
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
        sourceName: sourceNode.label || bc?.source_node_name || '泄露源节点',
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
          decoyPath: decoyNode.label || bc?.deployed_path || bc?.name || '诱饵',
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
      const preset = templates.find((item) => item.kind === changed.template_format);
      if (preset) {
        form.setFieldValue('deployed_path', templateDefaultPath(preset));
        form.setFieldValue('token_kind', preset.token_kind);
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
      title: '令牌名称 / 类型',
      render: (_: unknown, r: any) => <div className="entity-cell">
        <Typography.Text bold>{r.name}</Typography.Text>
        <Space size={4} wrap>
          <Tag size="small" color="purple">{tokenKindLabels[r.token_kind] || r.token_kind}</Tag>
          {r.template_format && <Tag size="small" color="cyan">{r.template_format}</Tag>}
          {r.username && <Typography.Text code>{r.username}</Typography.Text>}
          {r.token_prefix && <Typography.Text type="secondary">{r.token_prefix}…</Typography.Text>}
        </Space>
      </div>,
    },
    {
      title: '泄露源节点 / 部署路径',
      render: (_: unknown, r: any) => <div className="entity-cell">
        <Typography.Text bold>{r.source_node_name || r.source_node_id || '手动投放'}</Typography.Text>
        <Typography.Text code>{r.deployed_path || '—'}</Typography.Text>
        {hasMultiDomain && <Typography.Text type="secondary">{domainLabel(r.network_domain_id, r.network_domain_name, domainMap)}</Typography.Text>}
      </div>,
    },
    {
      title: '关联目标蜜罐',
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
      width: 245,
      fixed: 'right',
      render: (_: unknown, r: any) => {
        const docxReady = canManage && isDocxCompatibleBreadcrumb(r, docxKinds) && r.status !== 'revoked';
        return <Space size={4}>
          {docxReady && (
            <Tooltip content="下载 Word 诱饵文档 (.docx)">
              <Button
                size="mini"
                type="text"
                icon={<IconDownload />}
                loading={downloadingDocxId === r.id}
                onClick={() => void handleDownloadDocx(r)}
              >
                .docx
              </Button>
            </Tooltip>
          )}
          {r.last_event_id && <Button size="mini" type="text" icon={<IconEye />} onClick={() => navigate(`/events?event_id=${encodeURIComponent(r.last_event_id)}`)}>溯源</Button>}
          {canManage && r.status !== 'revoked' && <Popconfirm title="确认吊销该追踪令牌？吊销后将立即停止匹配告警。" onOk={() => revoke.mutate(r)}>
            <Button size="mini" type="text" status="warning" icon={<IconStop />}>吊销</Button>
          </Popconfirm>}
          {canManage && <Popconfirm title="确认删除该追踪令牌记录？" onOk={() => remove.mutate(r)}>
            <Button size="mini" type="text" status="danger" aria-label="删除追踪令牌" icon={<IconDelete />} />
          </Popconfirm>}
        </Space>;
      },
    },
  ];

  return <div className="canary-panel">
    <div className="canary-summary-strip">
      <div className="canary-stat">
        <span>追踪令牌总数</span>
        <strong>{summary.total_breadcrumbs ?? total}</strong>
      </div>
      <div className="canary-stat">
        <span>生效监控中</span>
        <strong>{summary.active_breadcrumbs ?? '—'}</strong>
      </div>
      <div className={`canary-stat${(summary.triggered_breadcrumbs ?? 0) > 0 ? ' is-alert' : ''}`}>
        <span>追踪令牌命中</span>
        <strong>{summary.triggered_breadcrumbs ?? 0}</strong>
      </div>
      <div className="canary-stat">
        <span>来源 IP / 命中事件</span>
        <strong>{summary.distinct_attackers ?? 0} <small style={{ fontSize: 13, fontWeight: 400, color: 'var(--text-3)' }}>/ {summary.pivot_events ?? 0} 次</small></strong>
      </div>
    </div>

    <div className="canary-toolbar">
      <Space wrap>
        <Input allowClear style={{ width: 200 }} prefix={<IconSearch />} placeholder="搜索名称、路径或前缀" value={keyword} onChange={(v) => { setKeyword(v); setPage(1); }} />
        <Select allowClear style={{ width: 150 }} placeholder="全部状态" value={statusFilter || undefined} onChange={(v) => { setStatusFilter(v || ''); setPage(1); }} options={Object.entries(statusMeta).map(([value, m]) => ({ value, label: m.label }))} />
        <Select allowClear style={{ width: 175 }} placeholder="令牌类型" value={tokenKindFilter || undefined} onChange={(v) => { setTokenKindFilter(v || ''); setPage(1); }} options={CANARY_TOKEN_KINDS} />
        {hasMultiDomain && <Select allowClear style={{ width: 165 }} placeholder="全部网络域" value={domainFilter || undefined} onChange={(v) => { setDomainFilter(v || ''); setPage(1); }} options={domainOptions} />}
        <Checkbox checked={onlyTriggered} onChange={setOnlyTriggered}>仅看已命中链路</Checkbox>
      </Space>
      <Space>
        <Button icon={<IconRefresh />} loading={breadcrumbs.isFetching || graph.isFetching} onClick={refreshAll}>刷新</Button>
        {canManage && <Button type="primary" icon={<IconPlus />} onClick={openCreateModal}>新建追踪令牌</Button>}
      </Space>
    </div>

    <section className="canary-graph-panel" aria-label="诱饵泄露溯源图">
      <div className="canary-graph-head">
        <div>
          <Typography.Title heading={6} style={{ margin: 0 }}>诱饵泄露溯源图</Typography.Title>
          <Typography.Text type="secondary">追踪诱饵凭据从泄露源节点被读取到横向访问蜜罐的完整路径</Typography.Text>
        </div>
        {graph.data?.observed_at && <Typography.Text type="secondary">观测时间：{formatTime(graph.data.observed_at)}</Typography.Text>}
      </div>
      {graph.isError
        ? <Alert type="warning" content="溯源图数据暂不可用。" />
        : causalChains.length === 0
          ? (
            <Empty
              description={
                <Space direction="vertical" size={8} align="center">
                  <span>{onlyTriggered ? '暂未检测到追踪令牌命中事件' : '暂无追踪令牌溯源链路'}</span>
                  <Space wrap>
                    {onlyTriggered && <Button size="small" onClick={() => setOnlyTriggered(false)}>查看全部链路</Button>}
                    {canManage && <Button size="small" type="primary" icon={<IconPlus />} onClick={openCreateModal}>新建追踪令牌</Button>}
                  </Space>
                </Space>
              }
            />
          )
          : <div className="canary-chain-list">
            {causalChains.map((chain) => <div key={chain.id} className={`canary-chain-card${chain.status === 'triggered' ? ' is-triggered' : ''}`}>
              <div className="canary-chain-meta">
                <Space wrap size={6}>
                  <Tag className={chain.status === 'triggered' ? 'canary-pivot-tag' : undefined} color={statusMeta[chain.status]?.color || 'gray'}>
                    {statusMeta[chain.status]?.label || chain.status}
                  </Tag>
                  {chain.tokenKind && <Tag size="small">{tokenKindLabels[chain.tokenKind] || chain.tokenKind}</Tag>}
                  {chain.matchedField && <Typography.Text type="secondary">匹配字段：<code>{chain.matchedField}</code></Typography.Text>}
                  {typeof chain.timeToPivotSeconds === 'number' && <Typography.Text type="secondary">间隔耗时 {chain.timeToPivotSeconds} 秒</Typography.Text>}
                  {typeof chain.hitCount === 'number' && <Typography.Text type="secondary">命中 {chain.hitCount} 次</Typography.Text>}
                </Space>
                {chain.sampleEventID && <Button size="mini" type="outline" icon={<IconEye />} onClick={() => navigate(`/events?event_id=${encodeURIComponent(chain.sampleEventID!)}`)}>查看溯源事件</Button>}
              </div>
              <div className="canary-chain-flow">
                <div className="canary-hop">
                  <small>泄露源节点</small>
                  <strong>{chain.sourceName}</strong>
                  {chain.sourceIP && <code>{chain.sourceIP}</code>}
                </div>
                <div className="canary-hop-arrow" aria-hidden="true">→</div>
                <div className="canary-hop">
                  <small>诱饵文件路径</small>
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
        ? <Alert type="warning" content="追踪令牌列表暂不可用。" style={{ margin: 12 }} />
        : <Table
          rowKey="id"
          loading={breadcrumbs.isLoading}
          data={items}
          columns={columns}
          pagination={{ current: page, pageSize: 20, total, onChange: setPage, hideOnSinglePage: true }}
          noDataElement={
            <Empty
              description={
                <Space direction="vertical" size={8} align="center">
                  <span>{(keyword || statusFilter || tokenKindFilter || domainFilter) ? '没有符合筛选条件的追踪令牌' : '暂无追踪令牌'}</span>
                  <Space wrap>
                    {(keyword || statusFilter || tokenKindFilter || domainFilter) && (
                      <Button
                        size="small"
                        onClick={() => {
                          setKeyword('');
                          setStatusFilter('');
                          setTokenKindFilter('');
                          setDomainFilter('');
                          setPage(1);
                        }}
                      >
                        清除筛选
                      </Button>
                    )}
                    {canManage && <Button size="small" type="primary" icon={<IconPlus />} onClick={openCreateModal}>新建追踪令牌</Button>}
                  </Space>
                </Space>
              }
            />
          }
          scroll={{ x: 1020 }}
        />}
    </div>

    <Modal title="新建追踪令牌" visible={createOpen && canManage} style={{ width: 640 }} onCancel={() => setCreateOpen(false)} onOk={() => create.mutate()} confirmLoading={create.isPending}>
      <Form form={form} layout="vertical" onValuesChange={onFormValuesChange}>
        <Form.Item label="令牌名称" field="name" rules={[{ required: true, message: '请输入令牌名称' }]}>
          <Input placeholder="例如：DMZ 应用数据库追踪令牌" />
        </Form.Item>
        <div className="canary-pair">
          <Form.Item label={`诱饵模板格式（${templates.length} 类）`} field="template_format">
            <Select showSearch placeholder="选择诱饵模板">
              {DECOY_TEMPLATE_CATEGORIES.map((cat) => {
                const groupItems = templates.filter((t) => t.category === cat.value);
                if (!groupItems.length) return null;
                return (
                  <Select.OptGroup key={cat.value} label={cat.label}>
                    {groupItems.map((tpl) => (
                      <Select.Option key={tpl.kind} value={tpl.kind}>
                        {tpl.label} ({tpl.default_filename}){tpl.supports_docx ? ' · 支持 .docx' : ''}
                      </Select.Option>
                    ))}
                  </Select.OptGroup>
                );
              })}
            </Select>
          </Form.Item>
          <Form.Item label="追踪令牌类型" field="token_kind" rules={[{ required: true }]}>
            <Select options={CANARY_TOKEN_KINDS} />
          </Form.Item>
        </div>
        <div className="canary-pair">
          <Form.Item label="伪账号 / 用户名（可选）" field="username">
            <Input placeholder="例如：app_ro_2026" />
          </Form.Item>
          <Form.Item label="自定义凭据值（留空自动生成）" field="token_value">
            <Input placeholder="留空将自动生成高熵随机凭据" />
          </Form.Item>
        </div>
        <div className="canary-pair">
          <Form.Item label="泄露源节点（可选）" field="source_node_id">
            <Select allowClear showSearch placeholder="选择投放节点" options={(nodes.data?.items || []).map((n: any) => ({ label: `${n.name} (${preferredNodeAddress(n) || n.id})`, value: n.id }))} />
          </Form.Item>
          <Form.Item label="诱饵文件路径" field="deployed_path">
            <Input placeholder="/opt/app/.env" />
          </Form.Item>
        </div>
        <div className="canary-pair">
          <Form.Item label="关联目标蜜罐（可选）" field="target_pot_id">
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
      title="一次性追踪令牌与诱饵内容"
      width={560}
      visible={Boolean(secretReveal)}
      footer={
        <Space style={{ width: '100%', justifyContent: 'space-between' }}>
          {secretReveal?.breadcrumb?.id && isDocxCompatibleBreadcrumb(secretReveal.breadcrumb, docxKinds) ? (
            <Button
              icon={<IconDownload />}
              loading={downloadingDocxId === secretReveal.breadcrumb.id}
              onClick={() => void handleDownloadDocx(secretReveal.breadcrumb)}
            >
              下载诱饵文档 (.docx)
            </Button>
          ) : <span />}
          <Button type="primary" onClick={() => setSecretReveal(null)}>我已妥善保存</Button>
        </Space>
      }
      onCancel={() => setSecretReveal(null)}
      unmountOnExit
    >
      {secretReveal && <div className="canary-secret-drawer">
        <Alert type="warning" content="明文令牌与生成片段仅在本次创建时展示一次。后续列表查询将统一脱敏为 ********。" />
        {secretReveal.breadcrumb?.name && <div><Typography.Text type="secondary">令牌名称：</Typography.Text><Typography.Text bold>{secretReveal.breadcrumb.name}</Typography.Text></div>}
        {secretReveal.plaintext_token && <div className="canary-secret-field">
          <Typography.Text bold>一次性明文令牌</Typography.Text>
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
