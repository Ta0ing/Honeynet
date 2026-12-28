import { useEffect, useMemo, useState } from 'react';
import { Alert, Button, Card, Descriptions, Empty, Grid, Input, InputNumber, Message, Modal, Progress, Select, Space, Switch, Table, Tag, Tooltip, Typography } from '@arco-design/web-react';
import { IconApps, IconCheckCircle, IconCopy, IconDelete, IconEdit, IconPlus, IconRefresh, IconSearch, IconSend, IconStorage, IconThunderbolt, IconUpload } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import axios from 'axios';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import PageHeader from '../components/PageHeader';
import RiskTag from '../components/RiskTag';
import { DETECTION_RULE_CATEGORIES, detectionCategoryLabel } from '../evolution';
import { RISK_LEVELS, riskMeta } from '../presentation';
import { useAuth } from '../store';

type Pattern = { id: string; field: string; operator: string; value: string; nocase?: boolean; min_count?: number };
type RuleDraft = {
  key: string;
  name: string;
  description: string;
  category: string;
  severity: string;
  enabled: boolean;
  agent_enabled: boolean;
  server_enabled: boolean;
  condition: string;
  mitre_text: string;
  engage_text: string;
  patterns: Pattern[];
};

const emptyPattern = (): Pattern => ({ id: `feature_${Date.now()}`, field: 'raw', operator: 'contains', value: '', min_count: 1 });
const emptyRule = (): RuleDraft => ({
  key: '', name: '', description: '', category: '', severity: 'medium',
  enabled: true, agent_enabled: true, server_enabled: true,
  condition: '', mitre_text: '', engage_text: '',
  patterns: [emptyPattern()],
});

function parseTaxonomyInput(raw?: string): string[] {
  return Array.from(new Set(
    String(raw || '')
      .split(/[\s,，;；]+/)
      .map((item) => item.trim().toUpperCase())
      .filter(Boolean),
  ));
}

function patternPlaceholder(operator: string) {
  if (operator === 'hex') return '十六进制字节与通配，如 4D 5A ?? 00';
  if (operator === 'regexp') return 'RE2 正则表达式';
  return '匹配文本内容';
}

const sourceLabel = (value: string) => value === 'builtin' ? '内置规则' : value === 'custom' ? '自定义规则' : '导入规则';

async function loadAllDetectionRules(
  filters: { search?: string; category?: string; severity?: string; mitre?: string },
  signal?: AbortSignal,
): Promise<{ items: any[]; total: number }> {
  const baseParams = {
    page_size: 200,
    search: filters.search || undefined,
    category: filters.category || undefined,
    severity: filters.severity || undefined,
    mitre: filters.mitre || undefined,
  };
  const first: any = await api.get('/detection-rules', { params: { ...baseParams, page: 1 }, signal });
  const items: any[] = Array.isArray(first?.items) ? [...first.items] : [];
  const total = Number(first?.total ?? items.length);
  for (let page = 2; items.length < total && page <= 5; page += 1) {
    const next: any = await api.get('/detection-rules', { params: { ...baseParams, page }, signal });
    const nextItems: any[] = Array.isArray(next?.items) ? next.items : [];
    if (!nextItems.length) break;
    items.push(...nextItems);
  }
  return { items, total };
}

const pipelineStages = [
  { key: 'agent_scan', title: 'Agent 实时扫描', description: '攻击发生时用 YARA 兼容规则就地初筛、立即打标，降低告警延迟并分摊计算。', owner: '边缘节点', icon: <IconThunderbolt /> },
  { key: 'rule_distribution', title: '规则存储与下发', description: 'Server 在 MySQL 统一保存规则和版本，修改后推送在线 Agent，离线节点重连后补齐。', owner: '管理中心', icon: <IconSend /> },
  { key: 'server_review', title: '入库统一复核', description: '事件进入安全分析引擎前，Server 使用中心统一版本兜底重扫，补偿节点规则滞后。', owner: '管理中心', icon: <IconStorage /> },
  { key: 'alert_generation', title: '告警生成', description: '仅基于中心复核结果生成规则告警，保留 Agent 与 Server 两阶段命中证据。', owner: '管理中心', icon: <IconCheckCircle /> },
];

const NO_REVISION = '尚无版本';
const INEXACT_REVISION = '精确版本不可用';

// Revisions are Unix nanoseconds and exceed JavaScript's safe integer range.
// Only the decimal string emitted by the Server is authoritative in the UI.
function pipelineRevision(value: unknown) {
  if (typeof value !== 'string') return value == null ? NO_REVISION : INEXACT_REVISION;
  const revision = value.trim();
  return revision && revision !== '0' ? revision : NO_REVISION;
}

function compactRevision(value: unknown) {
  const revision = pipelineRevision(value);
  return /^\d+$/.test(revision) && revision.length > 14 ? `r${revision.slice(0, 6)}…${revision.slice(-6)}` : revision;
}

async function copyRevision(revision: string) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(revision);
    return;
  }
  const textarea = document.createElement('textarea');
  textarea.value = revision;
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.select();
  const copied = document.execCommand('copy');
  textarea.remove();
  if (!copied) throw new Error('copy failed');
}

function RevisionValue({ value, copyable = false }: { value: unknown; copyable?: boolean }) {
  const revision = pipelineRevision(value);
  return <div className="rule-revision-cell">
    <Tooltip content={<div className="rule-revision-tooltip"><span>完整规则版本</span><code>{revision}</code></div>} position="top">
      <span className="rule-revision-preview" aria-label={`规则版本 ${revision}`}><Typography.Text className="rule-revision-value" code>{compactRevision(value)}</Typography.Text></span>
    </Tooltip>
    {copyable && /^\d+$/.test(revision) && <Tooltip content="复制完整规则版本" mini><Button className="rule-revision-copy" type="text" size="mini" icon={<IconCopy />} aria-label="复制完整规则版本" onClick={() => copyRevision(revision).then(() => Message.success('完整规则版本已复制')).catch(() => Message.error('复制失败，请在悬浮提示中手动复制'))} /></Tooltip>}
  </div>;
}

const syncStatusMeta: Record<string, { label: string; color: string }> = {
  synced: { label: '已同步', color: 'green' },
  stale: { label: '版本滞后', color: 'orange' },
  pending: { label: '下发中', color: 'arcoblue' },
  error: { label: '同步失败', color: 'red' },
};

export default function DetectionRules() {
  const role = useAuth((state) => state.user?.role);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const [search, setSearch] = useState(() => searchParams.get('search') || '');
  const category = searchParams.get('category') || '';
  const severity = searchParams.get('severity') || '';
  const mitre = (searchParams.get('mitre') || '').trim().toUpperCase();
  const [mitreDraft, setMitreDraft] = useState(mitre);
  const [visible, setVisible] = useState(false);
  const [editing, setEditing] = useState<any>();
  const [draft, setDraft] = useState<RuleDraft>(emptyRule());

  useEffect(() => {
    setMitreDraft(mitre);
  }, [mitre]);

  const setFilterParams = (updates: Record<string, string | undefined>) => {
    const next = new URLSearchParams(searchParams);
    for (const [k, v] of Object.entries(updates)) {
      const cleaned = String(v || '').trim();
      if (cleaned) next.set(k, cleaned);
      else next.delete(k);
    }
    setSearchParams(next, { replace: true });
  };

  const hasFilters = Boolean(search.trim() || category || severity || mitre);

  const query = useQuery({
    queryKey: ['detection-rules', search.trim(), category, severity, mitre],
    queryFn: ({ signal }) => loadAllDetectionRules({
      search: search.trim(),
      category,
      severity,
      mitre,
    }, signal),
  });

  const packOverview = useQuery({
    queryKey: ['detection-rules', 'pack-overview'],
    queryFn: ({ signal }) => loadAllDetectionRules({}, signal),
    enabled: hasFilters,
    staleTime: 15_000,
  });

  const pipeline = useQuery<any>({
    queryKey: ['detection', 'pipeline', 'status'],
    queryFn: async () => {
      try { return await api.get('/detection/pipeline/status'); }
      catch (error) {
        if (axios.isAxiosError(error) && [404, 405].includes(error.response?.status || 0)) return null;
        throw error;
      }
    },
    retry: false,
    refetchInterval: 10_000,
  });

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ['detection-rules'] });
    void queryClient.invalidateQueries({ queryKey: ['mitre', 'matrix'] });
  };

  const save = useMutation({
    mutationFn: () => {
      const payload = {
        key: draft.key,
        name: draft.name,
        description: draft.description,
        category: draft.category.trim() || undefined,
        severity: draft.severity,
        enabled: draft.enabled,
        agent_enabled: draft.agent_enabled,
        server_enabled: draft.server_enabled,
        condition: draft.condition.trim(),
        mitre_techniques: parseTaxonomyInput(draft.mitre_text),
        engage_activities: parseTaxonomyInput(draft.engage_text),
        patterns: draft.patterns.map((p) => (p.operator === 'hex' ? { ...p, nocase: false } : p)),
      };
      return editing ? api.put(`/detection-rules/${editing.id}`, payload) : api.post('/detection-rules', payload);
    },
    onSuccess: () => { Message.success(editing ? '检测规则已更新并下发' : '检测规则已创建并下发'); setVisible(false); refresh(); },
    onError: (error) => Message.error(errorMessage(error)),
  });
  const update = useMutation({ mutationFn: ({ id, values }: any) => api.put(`/detection-rules/${id}`, values), onSuccess: refresh, onError: (error) => Message.error(errorMessage(error)) });
  const remove = useMutation({ mutationFn: (id: string) => api.delete(`/detection-rules/${id}`), onSuccess: () => { Message.success('规则已删除'); refresh(); }, onError: (error) => Message.error(errorMessage(error)) });
  const importer = useMutation({ mutationFn: () => api.post('/detection-rules/import-builtin'), onSuccess: (report: any) => { Message.success(`内置规则同步完成：${report.total} 条，${report.pending_review} 条待审核`); refresh(); }, onError: (error) => Message.error(errorMessage(error)) });

  const items = query.data?.items || [];
  const filteredTotal = query.data?.total ?? items.length;
  const stats = useMemo(() => ({ enabled: items.filter((item: any) => item.enabled).length, pending: items.filter((item: any) => item.validation_error).length }), [items]);

  const packSource = hasFilters ? packOverview.data : query.data;
  const packLoading = hasFilters ? packOverview.isPending : query.isPending;
  const packError = hasFilters ? packOverview.isError : query.isError;
  const packStats = useMemo(() => {
    const list = packSource?.items || [];
    const total = packSource?.total ?? list.length;
    let builtin = 0;
    let critical = 0;
    let enabled = 0;
    const mitreSet = new Set<string>();
    for (const rule of list) {
      if (rule.source === 'builtin') builtin += 1;
      if (rule.severity === 'critical') critical += 1;
      if (rule.enabled) enabled += 1;
      if (Array.isArray(rule.mitre_techniques)) {
        for (const tech of rule.mitre_techniques) {
          const clean = String(tech || '').trim().toUpperCase();
          if (clean) mitreSet.add(clean);
        }
      }
    }
    return { total, builtin, critical, enabled, mitreCount: mitreSet.size };
  }, [packSource]);

  const agentRules = pipeline.data?.agent_rules || {};
  const serverRules = pipeline.data?.server_rules || {};
  const nodeState = pipeline.data?.nodes || {};
  const totalNodes = Number(nodeState.total || 0);
  const syncedNodes = Number(nodeState.synced || 0);
  const staleNodes = Number(nodeState.stale || 0);
  const errorNodes = Number(nodeState.error || 0);
  const pendingNodes = Number(nodeState.pending || 0);
  const syncPercent = totalNodes ? Math.round(syncedNodes / totalNodes * 100) : 0;
  const nodeItems = Array.isArray(nodeState.items) ? nodeState.items : [];
  const agentRevisionText = pipelineRevision(agentRules.revision_text);
  const serverRevisionText = pipelineRevision(serverRules.revision_text);
  const ruleSetsSame = /^\d+$/.test(agentRevisionText) && agentRevisionText === serverRevisionText && Number(agentRules.rule_count || 0) === Number(serverRules.rule_count || 0);

  const open = (item?: any) => {
    setEditing(item);
    setDraft(item ? {
      key: item.key || item.rule_key || '',
      name: item.name || '',
      description: item.description || '',
      category: item.category || '',
      severity: item.severity || 'medium',
      enabled: Boolean(item.enabled),
      agent_enabled: Boolean(item.agent_enabled),
      server_enabled: Boolean(item.server_enabled),
      condition: typeof item.condition === 'string' ? item.condition : '',
      mitre_text: Array.isArray(item.mitre_techniques) ? item.mitre_techniques.join(', ') : '',
      engage_text: Array.isArray(item.engage_activities) ? item.engage_activities.join(', ') : '',
      patterns: Array.isArray(item.patterns) ? item.patterns : JSON.parse(item.patterns || '[]'),
    } : emptyRule());
    setVisible(true);
  };
  const patchPattern = (index: number, values: Partial<Pattern>) => setDraft((current) => ({
    ...current,
    patterns: current.patterns.map((pattern, position) => position === index ? { ...pattern, ...values } : pattern),
  }));
  const columns: any[] = [
    {
      title: '规则',
      render: (_: any, row: any) => {
        const mitreTechs: string[] = Array.isArray(row.mitre_techniques) ? row.mitre_techniques : [];
        const mitreTactics: string[] = Array.isArray(row.mitre_tactics) ? row.mitre_tactics : [];
        const engage: string[] = Array.isArray(row.engage_activities) ? row.engage_activities : [];
        const catText = detectionCategoryLabel(row.category);
        return <div className="entity-cell">
          <Typography.Text bold>{row.name}</Typography.Text>
          <Typography.Text type="secondary">{row.key || row.rule_key}</Typography.Text>
          {(catText || mitreTechs.length > 0 || mitreTactics.length > 0 || engage.length > 0) && <Space size={4} wrap>
            {catText && (
              <Tag
                size="small"
                color="cyan"
                style={{ cursor: 'pointer' }}
                onClick={() => setFilterParams({ category: category === row.category ? undefined : row.category })}
              >
                {catText}
              </Tag>
            )}
            {mitreTechs.map((tech) => (
              <Tag
                key={tech}
                size="small"
                color="arcoblue"
                style={{ cursor: 'pointer' }}
                onClick={() => setFilterParams({ mitre: mitre === tech.toUpperCase() ? undefined : tech.toUpperCase() })}
              >
                ATT&amp;CK {tech}
              </Tag>
            ))}
            {mitreTactics.slice(0, 2).map((tac) => <Tag key={tac} size="small">{tac}</Tag>)}
            {engage.map((act) => <Tag key={act} size="small" color="purple">Engage {act}</Tag>)}
          </Space>}
        </div>;
      },
    },
    { title: '版本', dataIndex: 'revision_text', width: 170, render: (value: unknown) => <RevisionValue value={value} copyable /> },
    { title: '级别', dataIndex: 'severity', width: 88, render: (value: string) => <RiskTag value={value} /> },
    { title: '来源', width: 120, render: (_: any, row: any) => <div><Tag>{sourceLabel(row.source)}</Tag>{row.external_id && <Typography.Text type="secondary" style={{ display: 'block', marginTop: 4 }}>{row.external_id}</Typography.Text>}</div> },
    {
      title: '特征',
      width: 110,
      render: (_: any, row: any) => <div className="entity-cell">
        <span>{`${row.patterns?.length || 0} 项`}</span>
        {row.condition && <Tooltip content={`YARA 条件：${row.condition}`}><Tag size="small" color="cyan">布尔条件</Tag></Tooltip>}
      </div>,
    },
    { title: '规则状态', width: 150, render: (_: any, row: any) => row.validation_error ? <Tag color="red">待审核</Tag> : <Space direction="vertical" size={2}><Tag color={row.agent_enabled ? 'green' : 'gray'}>Agent {row.agent_enabled ? '启用' : '关闭'}</Tag><Tag color={row.server_enabled ? 'arcoblue' : 'gray'}>Server {row.server_enabled ? '启用' : '关闭'}</Tag></Space> },
    { title: '总开关', width: 86, render: (_: any, row: any) => <Switch size="small" checked={row.enabled} disabled={role !== 'admin' || !!row.validation_error} onChange={(enabled) => update.mutate({ id: row.id, values: { enabled } })} /> },
    { title: '操作', width: 115, fixed: 'right', render: (_: any, row: any) => role === 'admin' && <Space><Button type="text" icon={<IconEdit />} onClick={() => open(row)} /><Button type="text" status="danger" icon={<IconDelete />} onClick={() => Modal.confirm({ title: '删除检测规则？', content: row.name, onOk: () => remove.mutate(row.id) })} /></Space> },
  ];

  return <>
    <PageHeader
      title="检测规则"
      description="管理节点本地初筛与服务端复核规则，查看 ATT&CK 覆盖情况并同步下发。"
      extra={<Space wrap>
        <Button icon={<IconApps />} onClick={() => navigate('/alerts?tab=mitre')}>ATT&amp;CK 矩阵</Button>
        <Button icon={<IconRefresh />} loading={query.isFetching || pipeline.isFetching} onClick={() => { refresh(); void pipeline.refetch(); }}>刷新</Button>
        {role === 'admin' && <Button icon={<IconUpload />} loading={importer.isPending} onClick={() => importer.mutate()}>同步内置规则</Button>}
        {role === 'admin' && <Button type="primary" icon={<IconPlus />} onClick={() => open()}>自定义规则</Button>}
      </Space>}
    />

    <div className="command-kpi-strip rules-kpi-strip" aria-label="规则库摘要">
      <button type="button" className="command-kpi-card" onClick={() => { setSearch(''); setFilterParams({ category: undefined, severity: undefined, mitre: undefined }); }}>
        <span>总规则</span>
        <strong>{packError ? '—' : packLoading ? '…' : packStats.total}</strong>
        <small>{packSource ? `启用 ${packStats.enabled} 条 · ${DETECTION_RULE_CATEGORIES.length} 类规则域` : '正在读取规则目录'}</small>
      </button>
      <button type="button" className="command-kpi-card is-ok" onClick={() => { setSearch(''); setFilterParams({ category: undefined, severity: undefined, mitre: undefined }); }}>
        <span>内置高信号</span>
        <strong>{packError ? '—' : packLoading ? '…' : packStats.builtin}</strong>
        <small>边界检测高信号内置规则</small>
      </button>
      <button
        type="button"
        className={`command-kpi-card${packStats.critical > 0 ? ' is-alert' : ''}`}
        onClick={() => setFilterParams({ severity: severity === 'critical' ? undefined : 'critical' })}
      >
        <span>紧急</span>
        <strong>{packError ? '—' : packLoading ? '…' : packStats.critical}</strong>
        <small>{severity === 'critical' ? '当前仅看紧急规则 · 点击取消' : '紧急级别规则 · 点击筛选'}</small>
      </button>
      <button type="button" className="command-kpi-card" onClick={() => navigate('/alerts?tab=mitre')}>
        <span>覆盖技术</span>
        <strong>{packError ? '—' : packLoading ? '…' : packStats.mitreCount}</strong>
        <small>ATT&amp;CK Enterprise v15 · 点击看矩阵</small>
      </button>
    </div>

    <Card className="panel-card detection-pipeline" title="边缘初筛 + 中心复核" extra={<Tag color="arcoblue">YARA 兼容规则</Tag>}>
      <Alert type="info" content="边缘初筛负责低延迟打标，中心复核使用统一版本兜底，避免离线或规则滞后的节点漏检；最终告警只由 Server 中心复核结果生成。" />
      <div className="pipeline-stage-grid">
        {pipelineStages.map((stage, index) => {
          const live = Array.isArray(pipeline.data?.stages) ? pipeline.data.stages.find((item: any) => item.key === stage.key) : null;
          return <div className="pipeline-stage" key={stage.key}>
            <div className="pipeline-stage-top"><span className="pipeline-index">{index + 1}</span><span className="pipeline-stage-icon">{stage.icon}</span><Tag size="small">{stage.owner}</Tag></div>
            <Typography.Title heading={6}>{live?.name || stage.title}</Typography.Title>
            <Typography.Paragraph type="secondary">{live?.purpose || stage.description}</Typography.Paragraph>
          </div>;
        })}
      </div>
      <Grid.Row gutter={[16, 16]}>
        <Grid.Col xs={24} xl={12}><div className="pipeline-status-box rule-version-panel"><Descriptions title="规则版本" border size="small" column={1} data={[
          { label: 'Agent 边缘规则', value: <RevisionValue value={agentRules.revision_text} copyable /> },
          { label: 'Agent 启用规则', value: `${agentRules.rule_count ?? stats.enabled} 条` },
          { label: 'Server 复核规则', value: <RevisionValue value={serverRules.revision_text} copyable /> },
          { label: 'Server 启用规则', value: `${serverRules.rule_count ?? stats.enabled} 条` },
          { label: '规则集关系', value: <Tooltip content="Agent 与 Server 可按规则分别启用，因此版本或数量不同不等于同步失败。节点同步状态只与 Agent 目标规则集比较。"><Tag color={ruleSetsSame ? 'green' : 'purple'}>{ruleSetsSame ? '完全一致' : '按职责存在差异'}</Tag></Tooltip> },
        ]} /></div></Grid.Col>
        <Grid.Col xs={24} xl={12}><div className="pipeline-status-box">
          <div className="node-sync-head"><div><Typography.Text bold>节点规则同步</Typography.Text><Typography.Text type="secondary"> {syncedNodes}/{totalNodes || 0} 个节点已同步</Typography.Text></div><Tag color={errorNodes ? 'red' : staleNodes || pendingNodes ? 'orange' : totalNodes ? 'green' : 'gray'}>{errorNodes ? '存在错误' : staleNodes || pendingNodes ? '待同步' : totalNodes ? '全部同步' : '暂无节点'}</Tag></div>
          <Progress percent={syncPercent} status={errorNodes ? 'error' : staleNodes || pendingNodes ? 'warning' : totalNodes ? 'success' : 'normal'} />
          <Space wrap size={[8, 8]}><Tag color="green">已同步 {syncedNodes}</Tag><Tag color="orange">滞后 {staleNodes}</Tag><Tag color="arcoblue">下发中 {pendingNodes}</Tag><Tag color="red">错误 {errorNodes}</Tag><Tag color="gray">待上传事件 {Number(nodeState.queued_events || 0)}</Tag></Space>
        </div></Grid.Col>
      </Grid.Row>
      {nodeItems.length > 0 && <Table
        style={{ marginTop: 16 }}
        rowKey="id"
        size="small"
        data={nodeItems}
        pagination={nodeItems.length > 5 ? { pageSize: 5, sizeCanChange: false } : false}
        scroll={{ x: 1040 }}
        columns={[
          { title: '节点', width: 220, render: (_: unknown, row: any) => <div><Space size={4}><Typography.Text bold>{row.name || row.id}</Typography.Text><Tag size="small" color={row.node_status === 'online' ? 'green' : row.node_status === 'quarantined' ? 'red' : row.node_status === 'degraded' ? 'orange' : 'gray'}>{row.node_status === 'online' ? '在线' : row.node_status === 'quarantined' ? '已隔离' : row.node_status === 'degraded' ? '降级' : '离线'}</Tag></Space><br /><Typography.Text type="secondary">{row.group || '未分组'} · Agent {row.agent_version || '未知'}</Typography.Text></div> },
          { title: '当前版本', dataIndex: 'revision_text', width: 180, render: (value: unknown) => <RevisionValue value={value} copyable /> },
          { title: '目标版本', dataIndex: 'target_revision_text', width: 180, render: (value: unknown) => <RevisionValue value={value} copyable /> },
          { title: '规则数量', dataIndex: 'rule_count', width: 95, render: (value: number) => `${Number(value || 0)} 条` },
          { title: '同步状态', dataIndex: 'sync_status', width: 110, render: (value: string) => { const meta = syncStatusMeta[value] || syncStatusMeta.pending; return <Tag color={meta.color}>{meta.label}</Tag>; } },
          { title: '最近同步', dataIndex: 'synced_at', width: 170, render: (value: string) => formatTime(value) },
          { title: '详情', render: (_: unknown, row: any) => row.error ? <Tooltip content={row.error}><Typography.Text type="error" ellipsis>{row.error}</Typography.Text></Tooltip> : <Typography.Text type="secondary">待上传 {Number(row.queued_events || 0)} 条事件</Typography.Text> },
        ]}
      />}
      {!pipeline.data && !pipeline.isLoading && <Typography.Text type="secondary" className="pipeline-fallback-hint">Server 暂未返回流水线状态，规则编辑与下发功能仍可正常使用；状态接口上线后此处会自动显示版本和节点同步率。</Typography.Text>}
    </Card>

    <div className="filter-bar" style={{ flexWrap: 'wrap' }}>
      <Space wrap size={10}>
        <Input allowClear prefix={<IconSearch />} value={search} onChange={setSearch} placeholder="搜索规则名称、CVE/XVE 或规则标识" style={{ width: 260 }} />
        <Select
          aria-label="规则分类"
          allowClear
          showSearch
          placeholder={`全部规则分类 (${DETECTION_RULE_CATEGORIES.length})`}
          style={{ width: 195 }}
          value={category || undefined}
          onChange={(val) => setFilterParams({ category: val || undefined })}
          options={DETECTION_RULE_CATEGORIES.map((c) => ({ value: c.value, label: `${c.label} (${c.value})` }))}
        />
        <Select
          aria-label="规则级别"
          allowClear
          placeholder="全部级别"
          style={{ width: 130 }}
          value={severity || undefined}
          onChange={(val) => setFilterParams({ severity: val || undefined })}
          options={RISK_LEVELS.map((value) => ({ label: riskMeta(value).label, value }))}
        />
        <Input
          aria-label="ATT&CK 技术筛选"
          allowClear
          placeholder="ATT&CK 如 T1190"
          style={{ width: 175 }}
          value={mitreDraft}
          onChange={(val) => {
            setMitreDraft(val);
            if (!val.trim()) setFilterParams({ mitre: undefined });
          }}
          onPressEnter={() => setFilterParams({ mitre: mitreDraft.trim().toUpperCase() || undefined })}
          onBlur={() => {
            const cleaned = mitreDraft.trim().toUpperCase();
            if (cleaned !== mitre) setFilterParams({ mitre: cleaned || undefined });
          }}
        />
        {hasFilters && (
          <Button
            size="small"
            type="text"
            onClick={() => {
              setSearch('');
              setMitreDraft('');
              setFilterParams({ category: undefined, severity: undefined, mitre: undefined, search: undefined });
            }}
          >
            清除筛选
          </Button>
        )}
      </Space>
      <Typography.Text type="secondary">
        匹配 {filteredTotal} 条（启用 {stats.enabled} 条{stats.pending ? ` · ${stats.pending} 条待审核` : ''}）
      </Typography.Text>
    </div>

    {mitre && (
      <Alert
        type="info"
        style={{ marginBottom: 12 }}
        content={`正在按 MITRE ATT&CK 技术 ${mitre} 过滤检测规则（命中 ${filteredTotal} 条）`}
        action={<Space size={6}>
          <Button size="mini" type="text" onClick={() => navigate('/alerts?tab=mitre')}>返回 ATT&amp;CK 矩阵</Button>
          <Button size="mini" type="text" onClick={() => setFilterParams({ mitre: undefined })}>取消技术过滤</Button>
        </Space>}
      />
    )}

    <div className="table-panel">
      <Table
        rowKey="id"
        loading={query.isLoading}
        data={items}
        columns={columns}
        pagination={{ pageSize: 20 }}
        scroll={{ x: 1180 }}
        noDataElement={
          <Empty
            description={
              <Space direction="vertical" size={8} align="center">
                <span>{hasFilters ? '没有符合筛选条件的检测规则' : '暂无检测规则'}</span>
                <Space wrap>
                  {hasFilters ? (
                    <Button
                      size="small"
                      onClick={() => {
                        setSearch('');
                        setMitreDraft('');
                        setFilterParams({ category: undefined, severity: undefined, mitre: undefined, search: undefined });
                      }}
                    >
                      清除筛选
                    </Button>
                  ) : (
                    role === 'admin' && (
                      <>
                        <Button size="small" type="primary" icon={<IconPlus />} onClick={() => open()}>自定义规则</Button>
                        <Button size="small" icon={<IconUpload />} loading={importer.isPending} onClick={() => importer.mutate()}>同步内置规则</Button>
                      </>
                    )
                  )}
                </Space>
              </Space>
            }
          />
        }
      />
    </div>

    <Modal title={editing ? '编辑检测规则' : '创建检测规则'} visible={visible} style={{ width: 880, maxWidth: 'calc(100vw - 24px)' }} confirmLoading={save.isPending} onOk={() => save.mutate()} onCancel={() => setVisible(false)}>
      {editing?.validation_error && <Alert type="warning" content={`原始规则未自动启用：${editing.validation_error}。保存后将按当前特征与布尔条件重新校验并启用。`} style={{ marginBottom: 14 }} />}
      <div className="rule-form-grid">
        <label>规则标识<Input value={draft.key} disabled={!!editing} onChange={(key) => setDraft({ ...draft, key })} placeholder="例: custom:web-example" /></label>
        <label>规则名称<Input value={draft.name} onChange={(name) => setDraft({ ...draft, name })} placeholder="例: Web 管理后台未授权探测" /></label>
        <label>风险级别<Select value={draft.severity} onChange={(severityVal) => setDraft({ ...draft, severity: severityVal })} options={RISK_LEVELS.map((value) => ({ label: riskMeta(value).label, value }))} /></label>
        <label>规则分类（可选）<Select allowClear allowCreate showSearch value={draft.category || undefined} onChange={(val) => setDraft({ ...draft, category: val || '' })} placeholder="选择或输入分类标识" options={DETECTION_RULE_CATEGORIES.map((c) => ({ value: c.value, label: `${c.label} (${c.value})` }))} /></label>
        <label>MITRE ATT&amp;CK 技术（可选）<Input value={draft.mitre_text} onChange={(mitre_text) => setDraft({ ...draft, mitre_text })} allowClear placeholder="例: T1190, T1059.004" /></label>
        <label>MITRE Engage 活动（可选）<Input value={draft.engage_text} onChange={(engage_text) => setDraft({ ...draft, engage_text })} allowClear placeholder="例: EAC0005" /></label>
        <label className="rule-description">描述<Input.TextArea value={draft.description} onChange={(description) => setDraft({ ...draft, description })} autoSize={{ minRows: 2, maxRows: 4 }} /></label>
        <label className="rule-condition">YARA 布尔条件（可选）<Input value={draft.condition} onChange={(condition) => setDraft({ ...draft, condition })} allowClear placeholder="留空默认全部命中，如 $p1 and any of ($s*)" /></label>
      </div>
      <div className="rule-scope"><Space><Switch checked={draft.enabled} onChange={(enabled) => setDraft({ ...draft, enabled })} />总开关<Switch checked={draft.agent_enabled} onChange={(agent_enabled) => setDraft({ ...draft, agent_enabled })} />Agent 本地匹配<Switch checked={draft.server_enabled} onChange={(server_enabled) => setDraft({ ...draft, server_enabled })} />Server 二次确认</Space></div>
      <div className="pattern-head"><Typography.Title heading={6}>{draft.condition.trim() ? '匹配特征（按布尔条件求值）' : '匹配特征（默认全部命中）'}</Typography.Title><Button size="small" icon={<IconPlus />} onClick={() => setDraft({ ...draft, patterns: [...draft.patterns, emptyPattern()] })}>增加特征</Button></div>
      <div className="pattern-labels"><span>特征标识</span><span>数据范围</span><span>运算</span><span>匹配内容</span><span>次数</span><span>忽略大小写</span><span /></div>
      <div className="pattern-list">{draft.patterns.map((pattern: Pattern, index: number) => <div className="pattern-row" key={`${pattern.id}-${index}`}><Input value={pattern.id} onChange={(id) => patchPattern(index, { id })} placeholder="特征标识" /><Select value={pattern.field} onChange={(field) => patchPattern(index, { field })} options={[['raw', '完整请求包'], ['method', '请求方法'], ['path', '请求路径'], ['headers', '请求头'], ['body', '请求正文'], ['event_type', '事件类型'], ['service', '蜜罐服务']].map(([value, label]) => ({ value, label }))} /><Select value={pattern.operator} onChange={(operator) => patchPattern(index, { operator, ...(operator === 'hex' ? { nocase: false } : {}) })} options={[{ value: 'contains', label: '包含' }, { value: 'regexp', label: '正则' }, { value: 'hex', label: '十六进制通配' }]} /><Input value={pattern.value} onChange={(value) => patchPattern(index, { value })} placeholder={patternPlaceholder(pattern.operator)} /><InputNumber min={1} max={100} value={pattern.min_count || 1} onChange={(value) => patchPattern(index, { min_count: Number(value) || 1 })} style={{ width: 82 }} /><Switch checked={pattern.operator !== 'hex' && !!pattern.nocase} disabled={pattern.operator === 'hex'} onChange={(nocase) => patchPattern(index, { nocase })} /><Button type="text" status="danger" icon={<IconDelete />} disabled={draft.patterns.length === 1} onClick={() => setDraft({ ...draft, patterns: draft.patterns.filter((_: Pattern, position: number) => position !== index) })} /></div>)}</div>
    </Modal>
  </>;
}
