import { useEffect, useMemo, useRef, useState } from 'react';
import { Alert, Badge, Button, Checkbox, Empty, Form, Input, InputNumber, Message, Modal, Popconfirm, Radio, Select, Space, Spin, Switch, Tag, Tooltip, Typography } from '@arco-design/web-react';
import { IconApps, IconDelete, IconDown, IconEdit, IconLaunch, IconPlayArrow, IconPlus, IconRight, IconSafe, IconStop } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, errorMessage } from '../api';
import PageHeader from '../components/PageHeader';
import PersonaProfilesDrawer from '../components/PersonaProfilesDrawer';
import PotSync from '../components/PotSync';
import ScenarioBlueprintsDrawer from '../components/ScenarioBlueprintsDrawer';
import { availableBuiltinPort, BUILTIN_NODE_ID, webTemplateServices, potAccessURL, isBrowserService, isLoopbackBind } from '../potAccess';
import { deriveScenarioGroups, type ScenarioBlueprint, type WebBundle } from '../evolution';
import { extractInterfaceIPs } from '../domains';
import { formatHostPort, preferredNodeAddress } from '../presentation';
import { loadAssetPage, LoadError, NodeAssetList, useNodeAssets } from './NodeAssets';
import { useNavigate } from 'react-router-dom';
import './pots.css';

const actualStatusColors: Record<string, string> = { running: 'green', pending: 'arcoblue', stopped: 'gray', unsupported: 'orange', error: 'red' };
const actualStatusLabels: Record<string, string> = { running: '运行中', pending: '等待节点同步', stopped: '已停止', unsupported: 'Agent 不支持', error: '运行错误' };
const statusOptions = [{ value: '', label: '全部实际状态' }, ...Object.entries(actualStatusLabels).map(([value, label]) => ({ value, label }))];
const supportsStatusPage = (code: string) => code === 'http' || code === 'https';
const supportsTerminal = (code: string) => code === 'ssh' || code === 'telnet';
const tlsProfileOptions = [
  { value: 'nginx-modern', label: 'nginx-modern (Nginx TLS 1.3)' },
  { value: 'iis-windows', label: 'iis-windows (Windows IIS 10.0)' },
  { value: 'tomcat-java', label: 'tomcat-java (Java 企业中间件)' },
  { value: 'appliance-legacy', label: 'appliance-legacy (传统网关设备)' },
];
const interactionsOff = { ai_defense: false, ai_interaction: false, ai_chat: false, ai_terminal: false };

const modelReports = {
  'decoy.model.configured': '已配置，可用性未核实。',
  'decoy.model.unconfigured': '未配置，启用交互后将使用本地模拟。',
  'decoy.model.invalid': '配置无效，启用交互后将使用本地模拟。',
};

function decoyModelHint(capabilities: ReadonlySet<string>, status?: string) {
  const reports = Object.entries(modelReports).filter(([key]) => capabilities.has(key));
  if (reports.length !== 1) return '蜜罐专用模型配置未知，节点未上报明确状态。';
  const source = status === 'online' || status === 'degraded' ? '节点最近上报' : '仅显示节点上次上报';
  return `${source} · 蜜罐专用模型${reports[0][1]}`;
}

function interactionMode(row: any) {
  const config = row.config;
  if (config?.ai_terminal === true) return '模拟终端';
  if (config?.ai_chat === true) return '业务页与对话';
  if (config?.ai_interaction === true) return '动态业务页';
  return config?.ai_defense === true ? '探测限流' : row.service?.depth || '—';
}

function potFilters(params: URLSearchParams) {
  const status = params.get('actual_status') || '';
  return {
    actual_status: Object.hasOwn(actualStatusLabels, status) ? status : undefined,
    unsettled: params.get('unsettled') === '1' ? '1' : undefined,
  };
}

// Port suggestions need the local node's full inventory, independently of list pagination.
async function builtinListeners(signal: AbortSignal) {
  const listeners = [];
  for (let page = 1; ; page++) {
    const { items, total } = await loadAssetPage('pots', BUILTIN_NODE_ID, page, 200, signal);
    listeners.push(...items);
    if (!items.length || page * 200 >= total) return listeners;
  }
}

function PotStatus({ row }: { row: any }) {
  const value = row.actual_status;
  const tag = <Tag color={actualStatusColors[value] || 'gray'}>{actualStatusLabels[value] || value || '未知'}</Tag>;
  return row.last_error ? <Tooltip content={row.last_error}><span tabIndex={0}>{tag}</span></Tooltip> : tag;
}

function ListenerEndpoint({ row }: { row: any }) {
  const protocol = row.service?.protocol?.toUpperCase() || 'TCP';
  const address = preferredNodeAddress(row.node);
  const accessURL = row.actual_status === 'running' ? potAccessURL(row) : '';
  let accessEndpoint = '';
  try { accessEndpoint = accessURL ? new URL(accessURL).host : ''; } catch { accessEndpoint = ''; }
  const listenerEndpoint = address ? formatHostPort(address, Number(row.port)) : '';
  const mapped = Boolean(accessEndpoint && listenerEndpoint && accessEndpoint !== listenerEndpoint);
  return <div className="endpoint-cell">
    <div className="endpoint-main"><Tag color={protocol === 'UDP' ? 'purple' : 'arcoblue'}>{protocol}</Tag><Typography.Text bold copyable={{ text: String(row.port) }}>监听 {row.port}</Typography.Text></div>
    <Typography.Text type="secondary" code copyable={Boolean(listenerEndpoint)}>{listenerEndpoint || '等待节点地址'}</Typography.Text>
    {mapped && <Typography.Text type="secondary">访问入口：{accessEndpoint}</Typography.Text>}
    {accessURL && <a className="endpoint-link" href={accessURL} target="_blank" rel="noreferrer" title={accessURL.startsWith('https://') ? '首次访问需要接受节点自签名证书' : undefined}><IconLaunch />访问蜜罐</a>}
    {!accessURL && isLoopbackBind(row.config?.bind) && <Typography.Text type="secondary">仅本机回环 ({String(row.config.bind).trim()})</Typography.Text>}
  </div>;
}

export default function Pots() {
  const navigate = useNavigate();
  const [visible, setVisible] = useState(false);
  const client = useQueryClient();
  const [personasOpen, setPersonasOpen] = useState(false);
  const [scenariosOpen, setScenariosOpen] = useState(false);
  const [editing, setEditing] = useState<any>();
  const [selectedNodeID, setSelectedNodeID] = useState('');
  const [selectedService, setSelectedService] = useState('');
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({});
  const [batchPendingGroup, setBatchPendingGroup] = useState('');
  const suppressFormChangeRef = useRef(false);
  const [form] = Form.useForm();
  const defenseEnabled = Form.useWatch('ai_defense', form) === true;
  const interactionEnabled = Form.useWatch('ai_interaction', form) === true;
  const selectedBundleSHA = String(Form.useWatch('web_bundle_sha256', form) || '').trim();
  const assets = useNodeAssets('pots', visible, selectedNodeID, potFilters);
  const { canManage, nodes, options, target, focusID, createID, params, setParams, refresh } = assets;
  const viewMode: 'list' | 'scenarios' = params.get('view') === 'scenarios' ? 'scenarios' : 'list';
  const setViewMode = (next: 'list' | 'scenarios') => {
    const updated = new URLSearchParams(params);
    if (next === 'scenarios') updated.set('view', 'scenarios');
    else updated.delete('view');
    setParams(updated, { replace: true });
  };
  const summary = useQuery<any>({
    queryKey: ['dashboard', 'summary'],
    queryFn: ({ signal }) => api.get('/dashboard/summary', { signal }),
    refetchInterval: 30_000,
    retry: false,
  });
  const coherenceCheck = useQuery<any>({
    queryKey: ['personas', 'coherence'],
    queryFn: ({ signal }) => api.get('/personas/coherence', { signal }),
    retry: false,
  });
  const bundleStats = useQuery<{ items: WebBundle[]; total: number }>({
    queryKey: ['web-bundles', 'pot-strip'],
    queryFn: ({ signal }) => api.get('/web-bundles', { params: { page: 1, page_size: 1 }, signal }),
    retry: false,
  });
  const scenarios = useQuery<{ items: ScenarioBlueprint[] }>({
    queryKey: ['scenarios', 'catalog'],
    queryFn: ({ signal }) => api.get('/scenarios', { signal }),
    staleTime: 60_000,
    retry: false,
  });
  const scenarioCount = Array.isArray(scenarios.data?.items) ? scenarios.data.items.length : null;
  const status = assets.filters?.actual_status || '';
  const unsettled = Boolean(assets.filters?.unsettled);
  const changeFilters = (nextStatus: string, nextUnsettled: boolean) => {
    const updated = new URLSearchParams(params);
    updated.delete('page');
    if (nextStatus) updated.set('actual_status', nextStatus);
    else updated.delete('actual_status');
    if (nextUnsettled) updated.set('unsettled', '1');
    else updated.delete('unsettled');
    setParams(updated);
  };
  const localDeployment = visible && !editing && selectedNodeID === BUILTIN_NODE_ID;
  const listeners = useQuery({
    queryKey: ['pots', 'builtin-listeners'],
    queryFn: ({ signal }) => builtinListeners(signal),
    enabled: Boolean(localDeployment),
    staleTime: 0,
  });
  const services = useQuery<any>({ queryKey: ['services'], queryFn: () => api.get('/pot-services?page_size=200') });
  const templates = useQuery<any>({ queryKey: ['templates', 'options'], queryFn: () => api.get('/pot-templates?page_size=200'), enabled: canManage && visible && selectedService === 'web-template' });
  const webBundles = useQuery<{ items: WebBundle[]; total: number }>({
    queryKey: ['web-bundles', 'options'],
    queryFn: ({ signal }) => api.get('/web-bundles', { params: { page_size: 100 }, signal }),
    enabled: canManage && visible && selectedService === 'web-template',
    retry: false,
  });
  const save = useMutation({
    mutationFn: async (value: any) => {
      const code = editing?.service_code || value.service_code;
      const config: Record<string, unknown> = { ...editing?.config, bind: value.bind };
      if (value.tls_profile) config.tls_profile = value.tls_profile;
      else delete config.tls_profile;
      if (value.ssh_banner?.trim()) config.ssh_banner = value.ssh_banner.trim();
      else delete config.ssh_banner;
      if (value.server_header?.trim()) config.server_header = value.server_header.trim();
      else delete config.server_header;
      if (value.scenario_group?.trim()) config.scenario_group = value.scenario_group.trim();
      else delete config.scenario_group;
      if (code === 'web-template' && value.web_bundle_sha256) config.web_bundle_sha256 = value.web_bundle_sha256;
      else delete config.web_bundle_sha256;
      if (value.stateful_sandbox === true) config.stateful_sandbox = true;
      else delete config.stateful_sandbox;
      if (isBrowserService(code)) config.ai_defense = value.ai_defense === true;
      if (supportsStatusPage(code)) {
        config.ai_interaction = config.ai_defense && value.ai_interaction === true;
        config.ai_chat = config.ai_interaction && value.ai_chat === true;
      }
      if (supportsTerminal(code)) config.ai_terminal = value.ai_terminal === true;
      const nextTemplateID = code === 'web-template'
        ? (config.web_bundle_sha256 ? '' : (value.template_id || ''))
        : undefined;
      if (editing) await api.put(`/pots/${editing.id}`, {
        name: value.name,
        port: value.port,
        config,
        ...(editing.service_code === 'web-template' ? { template_id: nextTemplateID } : {}),
      });
      else await api.post('/pots', { node_id: value.node_id, service_code: code, template_id: nextTemplateID, name: value.name, port: value.port, config, desired_status: 'running' });
    },
    onSuccess: () => {
      Message.success(editing ? '配置已保存，等待节点同步并重载' : '部署目标已保存，等待节点同步并启动');
      setVisible(false);
      setEditing(undefined);
      setSelectedNodeID('');
      setSelectedService('');
      form.resetFields();
      refresh();
    },
    onError: (error) => Message.error(errorMessage(error)),
  });
  const action = useMutation({
    mutationFn: ({ id, action: nextAction }: { id: string; action: string }) => api.post(`/pots/${id}/${nextAction}`),
    onSuccess: refresh,
    onError: (error) => Message.error(errorMessage(error)),
  });
  const remove = useMutation({ mutationFn: (id: string) => api.delete(`/pots/${id}`), onSuccess: refresh, onError: (error) => Message.error(errorMessage(error)) });

  const selectedNode = nodes.find((node) => node.id === selectedNodeID);
  const capabilitiesKnown = Array.isArray(selectedNode?.capabilities);
  const supportedCapabilities = useMemo(() => new Set<string>(Array.isArray(selectedNode?.capabilities) ? selectedNode.capabilities : []), [selectedNode]);
  const bindOptions = useMemo(() => {
    const nicIPs = extractInterfaceIPs((selectedNode as any)?.interfaces);
    const priv = Array.isArray(selectedNode?.private_ips) ? selectedNode.private_ips : [];
    const extraIPs = Array.from(new Set([...nicIPs, ...priv].filter(Boolean)));
    return [
      { label: '全部 IPv4 · 0.0.0.0', value: '0.0.0.0' },
      { label: 'IPv6 / 双栈 · ::', value: '::' },
      ...extraIPs.map((ip) => ({ label: `网卡地址 · ${ip}`, value: ip })),
    ];
  }, [selectedNode]);
  const supportsFreebind = supportedCapabilities.has('darkip.freebind');
  const serviceItems = services.data?.items || [];
  const supportedCount = serviceItems.filter((service: any) => supportedCapabilities.has(`pot.${service.code}`)).length;
  const serviceOptions = serviceItems.map((service: any) => {
    const supported = supportedCapabilities.has(`pot.${service.code}`);
    const suffix = !selectedNodeID ? ' · 请先选择节点' : !capabilitiesKnown ? ' · 能力未知' : !supported ? ' · 当前 Agent 不支持' : '';
    return {
      label: `${service.name} · ${service.protocol.toUpperCase()}/${service.default_port}${suffix}`,
      value: service.code,
      disabled: !selectedNodeID || !capabilitiesKnown || !supported,
      extra: service,
    };
  });

  const openCreate = (nodeID: string) => {
    if (!canManage || (nodeID && !target)) return;
    suppressFormChangeRef.current = true;
    try {
      form.resetFields();
      form.setFieldsValue({
        node_id: nodeID || undefined,
        bind: '0.0.0.0',
        tls_profile: undefined,
        ssh_banner: '',
        server_header: '',
        scenario_group: '',
        web_bundle_sha256: undefined,
        stateful_sandbox: false,
        ...interactionsOff,
      });
    } finally {
      suppressFormChangeRef.current = false;
    }
    setEditing(undefined);
    setSelectedNodeID(nodeID);
    setSelectedService('');
    setVisible(true);
  };
  const openEdit = (row: any) => {
    setEditing(row);
    setSelectedNodeID(row.node_id);
    setSelectedService(row.service_code);
    suppressFormChangeRef.current = true;
    try {
      form.setFieldsValue({
        node_id: row.node_id,
        service_code: row.service_code,
        template_id: row.template_id,
        web_bundle_sha256: row.config?.web_bundle_sha256 || undefined,
        name: row.name,
        port: row.port,
        bind: row.config?.bind || '0.0.0.0',
        tls_profile: row.config?.tls_profile || undefined,
        ssh_banner: row.config?.ssh_banner || '',
        server_header: row.config?.server_header || '',
        scenario_group: row.config?.scenario_group || '',
        stateful_sandbox: row.config?.stateful_sandbox === true,
        ai_defense: row.config?.ai_defense === true,
        ai_interaction: row.config?.ai_interaction === true,
        ai_chat: row.config?.ai_chat === true,
        ai_terminal: row.config?.ai_terminal === true,
      });
    } finally {
      suppressFormChangeRef.current = false;
    }
    setVisible(true);
  };
  const closeCreate = () => {
    setVisible(false);
    setEditing(undefined);
    setSelectedNodeID('');
    setSelectedService('');
    form.resetFields();
  };
  useEffect(() => {
    if (!createID || target?.id !== createID) return;
    openCreate(createID);
    const updated = new URLSearchParams(params);
    updated.delete('node_id');
    setParams(updated, { replace: true });
  }, [createID, target, params, setParams]);

  const prefillService = params.get('service_code') || '';
  const prefillBundle = params.get('web_bundle_sha256') || '';
  const [pendingPrefill, setPendingPrefill] = useState<{ serviceCode: string; bundleSHA: string } | null>(null);
  const prefillBuiltinPortPending = useRef(false);
  useEffect(() => {
    if (!canManage || (!prefillService && !prefillBundle)) return;
    suppressFormChangeRef.current = true;
    try { form.resetFields(); } finally { suppressFormChangeRef.current = false; }
    setEditing(undefined);
    const code = prefillService || 'web-template';
    setSelectedService(code);
    setVisible(true);
    setPendingPrefill({ serviceCode: code, bundleSHA: prefillBundle });
    const updated = new URLSearchParams(params);
    updated.delete('service_code');
    updated.delete('web_bundle_sha256');
    setParams(updated, { replace: true });
  }, [canManage, prefillService, prefillBundle, params, setParams, form]);

  useEffect(() => {
    if (!pendingPrefill || !visible || !nodes.length) return;
    const chosenNode = (focusID && target ? target : nodes.find((n) => n.status === 'online') || nodes[0]);
    if (!chosenNode) return;
    setSelectedNodeID(chosenNode.id);
    setSelectedService(pendingPrefill.serviceCode);
    const defaultPort = pendingPrefill.serviceCode === 'web-template' ? 8080 : undefined;
    let allocatedPort = defaultPort;
    if (chosenNode.id === BUILTIN_NODE_ID && defaultPort !== undefined) {
      if (listeners.isSuccess && listeners.data) {
        allocatedPort = availableBuiltinPort(pendingPrefill.serviceCode, defaultPort, listeners.data);
        prefillBuiltinPortPending.current = false;
      } else {
        prefillBuiltinPortPending.current = true;
      }
    } else {
      prefillBuiltinPortPending.current = false;
    }
    suppressFormChangeRef.current = true;
    try {
      form.setFieldsValue({
        node_id: chosenNode.id,
        service_code: pendingPrefill.serviceCode,
        template_id: undefined,
        web_bundle_sha256: pendingPrefill.bundleSHA || undefined,
        bind: '0.0.0.0',
        port: allocatedPort,
        scenario_group: pendingPrefill.bundleSHA ? '网页门户克隆' : '',
        stateful_sandbox: false,
        ...interactionsOff,
      });
    } finally {
      suppressFormChangeRef.current = false;
    }
    setPendingPrefill(null);
  }, [pendingPrefill, visible, nodes, focusID, target, form, listeners.isSuccess, listeners.data]);

  useEffect(() => {
    if (!localDeployment || !listeners.isSuccess || !listeners.data || !prefillBuiltinPortPending.current) return;
    const code = selectedService || 'web-template';
    const service = serviceItems.find((item: any) => item.code === code);
    const defaultPort = service?.default_port || (code === 'web-template' ? 8080 : 8080);
    const allocated = availableBuiltinPort(code, defaultPort, listeners.data);
    prefillBuiltinPortPending.current = false;
    form.setFieldValue('port', allocated);
  }, [localDeployment, listeners.isSuccess, listeners.data, selectedService, serviceItems, form]);
  const onFormChange = (changed: any) => {
    if (suppressFormChangeRef.current) return;
    if (Object.prototype.hasOwnProperty.call(changed, 'port')) prefillBuiltinPortPending.current = false;
    if (changed.ai_defense === false) form.setFieldsValue({ ai_interaction: false, ai_chat: false });
    if (changed.ai_interaction === false) form.setFieldValue('ai_chat', false);
    if (Object.prototype.hasOwnProperty.call(changed, 'node_id')) {
      setSelectedNodeID(changed.node_id || '');
      setSelectedService('');
      form.setFieldsValue({ service_code: undefined, template_id: undefined, web_bundle_sha256: undefined, ...interactionsOff });
    }
    if (changed.service_code) {
      setSelectedService(changed.service_code);
      form.setFieldsValue(interactionsOff);
      const service = serviceItems.find((item: any) => item.code === changed.service_code);
      if (service) {
        const localPort = localDeployment && listeners.isSuccess
          ? availableBuiltinPort(service.code, service.default_port, listeners.data)
          : undefined;
        form.setFieldValue('port', localPort || service.default_port);
      }
      if (changed.service_code !== 'web-template') {
        form.setFieldValue('template_id', undefined);
        form.setFieldValue('web_bundle_sha256', undefined);
      }
    }
    if (Object.prototype.hasOwnProperty.call(changed, 'web_bundle_sha256') && changed.web_bundle_sha256) {
      form.setFields({ template_id: { value: undefined, error: undefined } });
    }
    if (Object.prototype.hasOwnProperty.call(changed, 'template_id') && changed.template_id) {
      form.setFieldValue('web_bundle_sha256', undefined);
    }
  };

  const option = (field: keyof typeof interactionsOff, capability: string, label: string, detail: string) => {
    const supported = supportedCapabilities.has(capability);
    const selected = editing?.config?.[field] === true;
    const unavailable = selected ? '节点未上报该能力。可以关闭此项。' : '请升级 Agent，等待节点上报该能力。';
    return <Form.Item key={field} className="pot-option" field={field} initialValue={false} triggerPropName="checked"
      label={<span>{label}<small>{supported ? detail : unavailable}</small></span>}>
      <Switch aria-label={label} checkedText="开启" uncheckedText="关闭" disabled={!supported && !selected} />
    </Form.Item>;
  };
  const actions = (row: any) => <Space wrap size={4}>
    <Button size="small" type="text" icon={<IconEdit />} onClick={() => openEdit(row)}>编辑</Button>
    {row.desired_status === 'running'
      ? <Button size="small" type="text" icon={<IconStop />} onClick={() => action.mutate({ id: row.id, action: 'stop' })}>停止</Button>
      : <Button size="small" type="text" icon={<IconPlayArrow />} onClick={() => action.mutate({ id: row.id, action: 'start' })}>启动</Button>}
    <Popconfirm title="确认删除该实例？节点同步后将释放监听端口。" onOk={() => remove.mutate(row.id)}>
      <Button size="small" type="text" status="danger" aria-label="删除蜜罐" icon={<IconDelete />} />
    </Popconfirm>
  </Space>;
  const columns: any[] = [
    { title: '实例名称', dataIndex: 'name', width: 210, render: (value: string, row: any) => <div className="entity-cell"><Typography.Text bold>{value}</Typography.Text><Typography.Text type="secondary">{row.template ? `${row.template.name} · v${row.template.version}` : (row.service?.name || row.service_code)}</Typography.Text></div> },
    { title: '所属节点', width: 185, render: (_: unknown, row: any) => <div className="entity-cell">
      <Typography.Text bold>{row.node?.name || row.node_id}</Typography.Text>
      <Typography.Text type="secondary" code>{preferredNodeAddress(row.node) || '地址未上报'}</Typography.Text>
      <PotSync node={row.node} />
    </div> },
    { title: '监听端口', width: 205, render: (_: any, row: any) => <ListenerEndpoint row={row} /> },
    { title: '交互模式', render: (_: any, row: any) => <Space size={4} wrap>
      <Tag color={row.config?.ai_interaction === true || row.config?.ai_terminal === true ? 'arcoblue' : undefined}>{interactionMode(row)}</Tag>
      {row.config?.scenario_group && <Tag size="small" color="cyan">{row.config.scenario_group}</Tag>}
      {row.config?.web_bundle_sha256 && <Tag size="small" color="purple">克隆页面包</Tag>}
      {row.config?.tls_profile && <Tag size="small">{row.config.tls_profile}</Tag>}
      {row.config?.stateful_sandbox === true && <Tag size="small" color="green">会话沙箱</Tag>}
    </Space> },
    { title: '目标状态', dataIndex: 'desired_status', render: (value: string) => <Tag color={value === 'running' ? 'green' : 'gray'}>{value === 'running' ? '运行' : '停止'}</Tag> },
    { title: '实际状态', render: (_: unknown, row: any) => <PotStatus row={row} /> },
    ...(canManage ? [{ title: '操作', width: 205, fixed: 'right', render: (_: unknown, row: any) => actions(row) }] : []),
  ];

  const assetRows: any[] = assets.query.data?.items || [];
  const scenarioGroups = useMemo(() => deriveScenarioGroups(assetRows), [assetRows]);
  const mountedBundlesCount = useMemo(
    () => assetRows.filter((row) => Boolean(row.config?.web_bundle_sha256)).length,
    [assetRows],
  );
  const personaSummary = coherenceCheck.data?.summary;
  const runningPotsText = summary.isError || summary.data?.running_pots == null
    ? (assets.query.isError ? '—' : String(assetRows.filter((r) => r.actual_status === 'running').length))
    : `${summary.data.running_pots} / ${summary.data.pots ?? summary.data.running_pots}`;

  const runBatchScenarioAction = async (groupKey: string, groupRows: any[], nextAction: 'start' | 'stop') => {
    const targets = groupRows.filter((row) => (nextAction === 'start' ? row.desired_status !== 'running' : row.desired_status === 'running'));
    if (!targets.length) {
      Message.info(nextAction === 'start' ? '该业务分组实例已全部处于目标运行态' : '该业务分组实例已全部处于目标停止态');
      return;
    }
    setBatchPendingGroup(groupKey);
    try {
      const settled = await Promise.allSettled(targets.map((row) => api.post(`/pots/${row.id}/${nextAction}`)));
      const failed = settled.filter((res) => res.status === 'rejected').length;
      if (failed === 0) Message.success(`业务分组批量${nextAction === 'start' ? '启动' : '停止'} ${targets.length} 个实例完成`);
      else Message.warning(`已完成 ${targets.length - failed} 个实例，${failed} 个失败`);
      await client.invalidateQueries({ queryKey: ['pots'] });
      refresh();
    } finally {
      setBatchPendingGroup('');
    }
  };

  return <>
    <PageHeader
      title="蜜罐管理"
      description={unsettled ? '待核实的实例中，目标状态与节点上报不一致，或节点尚未同步配置。' : '创建和启停蜜罐实例，按业务分组查看监听端口、运行状态与配置同步情况。'}
      extra={<Space size={8} wrap>
        <Badge count={coherenceCheck.data?.summary?.contradictory_nodes || 0} dot>
          <Button icon={<IconSafe />} onClick={() => setPersonasOpen(true)}>主机指纹配置</Button>
        </Badge>
        <Button data-tour="pots-scenarios" icon={<IconApps />} onClick={() => setScenariosOpen(true)}>
          {scenarioCount != null ? `场景模板 (${scenarioCount})` : '场景模板'}
        </Button>
        {canManage && <Button type="primary" icon={<IconPlus />} disabled={Boolean(createID || (focusID && !target))} onClick={() => openCreate(focusID)}>创建蜜罐</Button>}
      </Space>}
    />
    <div className="command-kpi-strip pots-kpi-strip">
      <button type="button" className="command-kpi-card is-ok" onClick={() => changeFilters('running', false)}>
        <span>运行中</span>
        <strong>{runningPotsText}</strong>
        <small>{summary.data?.unsettled_pots ? `${summary.data.unsettled_pots} 个待核实` : '运行状态与配置同步核实'}</small>
      </button>
      <button type="button" className="command-kpi-card" onClick={() => setViewMode(viewMode === 'scenarios' ? 'list' : 'scenarios')}>
        <span>业务分组</span>
        <strong>{assets.query.isError ? '—' : scenarioGroups.length}</strong>
        <small>按业务场景或协议分组</small>
      </button>
      <button
        type="button"
        className={`command-kpi-card${personaSummary?.contradictory_nodes ? ' is-alert' : ''}`}
        onClick={() => setPersonasOpen(true)}
      >
        <span>指纹一致性</span>
        <strong>{coherenceCheck.isError || !personaSummary ? '—' : `${personaSummary.coherent_nodes}/${personaSummary.evaluated_nodes}`}</strong>
        <small>{personaSummary?.contradictory_nodes ? `${personaSummary.contradictory_nodes} 个节点存在特征矛盾` : '节点系统、TLS 与 SSH 特征匹配度'}</small>
      </button>
      <button type="button" className="command-kpi-card" onClick={() => navigate('/templates?tab=bundles')}>
        <span>克隆页面包</span>
        <strong>{bundleStats.isError ? '—' : (bundleStats.data?.total ?? '—')}</strong>
        <small>已挂载实例 {mountedBundlesCount} 个</small>
      </button>
    </div>
    <div className="filter-bar pots-toolbar">
      <Space wrap size={12}>
        <Radio.Group type="button" size="small" value={viewMode} onChange={(val) => setViewMode(val as 'list' | 'scenarios')}>
          <Radio value="list">实例清单</Radio>
          <Radio value="scenarios">业务分组</Radio>
        </Radio.Group>
        <Select aria-label="实际状态" size="small" style={{ width: 150 }} allowClear={false} options={statusOptions} value={status} onChange={(value) => changeFilters(value, unsettled)} />
        <Checkbox checked={unsettled} onChange={(checked) => changeFilters(status, checked)}>仅看待核实</Checkbox>
        {assets.filtered && <Button type="text" size="small" onClick={() => changeFilters('', false)}>清除筛选</Button>}
      </Space>
      <Typography.Text type="secondary">共 {(assets.query.data?.total ?? assetRows.length).toLocaleString('zh-CN')} 个实例</Typography.Text>
    </div>
    {viewMode === 'list' ? <NodeAssetList
      assets={assets}
      columns={columns}
      width={canManage ? 1180 : 960}
      emptyActions={
        <>
          {canManage && (
            <Button size="small" type="primary" icon={<IconPlus />} disabled={Boolean(createID || (focusID && !target))} onClick={() => openCreate(focusID)}>
              创建蜜罐
            </Button>
          )}
          <Button size="small" icon={<IconApps />} onClick={() => setScenariosOpen(true)}>
            从场景模板创建
          </Button>
        </>
      }
      mobileRow={(row) => <>
      <div className="node-asset-line"><Typography.Text bold>{row.name}</Typography.Text><PotStatus row={row} /></div>
      <div className="node-asset-line"><span>{row.node?.name || row.node_id}</span><PotSync node={row.node} /></div>
      <div>{row.template ? `${row.template.name} · v${row.template.version}` : row.service?.name || row.service_code} · {interactionMode(row)} · 目标{row.desired_status === 'running' ? '运行' : '停止'}</div>
      <ListenerEndpoint row={row} />
      {canManage && actions(row)}
    </>} /> : (
      <div className="pot-scenario-list">
        {assets.query.isLoading ? (
          <div className="panel" style={{ padding: 32, textAlign: 'center' }}><Spin /></div>
        ) : assets.query.isError ? (
          <LoadError message={errorMessage(assets.query.error)} retry={() => { void assets.query.refetch(); }} />
        ) : scenarioGroups.length === 0 ? (
          <div className="panel" style={{ padding: 32 }}>
            <Empty
              description={
                <Space direction="vertical" size={8} align="center">
                  <span>{assets.filtered ? '当前筛选条件下暂无业务分组' : '暂无业务分组'}</span>
                  <Space wrap>
                    {assets.filtered && <Button size="small" onClick={() => changeFilters('', false)}>清除筛选</Button>}
                    {canManage && <Button size="small" type="primary" icon={<IconPlus />} onClick={() => openCreate(focusID)}>创建蜜罐</Button>}
                    <Button size="small" icon={<IconApps />} onClick={() => setScenariosOpen(true)}>从场景模板创建</Button>
                  </Space>
                </Space>
              }
            />
          </div>
        ) : (
          scenarioGroups.map((group) => {
            const collapsed = collapsedGroups[group.key] === true;
            const runningCount = group.rows.filter((r) => r.actual_status === 'running').length;
            const busy = batchPendingGroup === group.key;
            return (
              <section className="panel pot-scenario-card" key={group.key}>
                <div className="pot-scenario-head">
                  <button
                    type="button"
                    className="pot-scenario-toggle"
                    aria-expanded={!collapsed}
                    onClick={() => setCollapsedGroups((prev) => ({ ...prev, [group.key]: !collapsed }))}
                  >
                    {collapsed ? <IconRight /> : <IconDown />}
                    <Typography.Text bold>{group.name}</Typography.Text>
                    <Tag size="small" color={group.source === 'tag' ? 'cyan' : group.source === 'persona' ? 'purple' : 'arcoblue'}>
                      {group.source === 'tag' ? '自定义标签' : group.source === 'persona' ? '指纹配置派生' : '协议分组'}
                    </Tag>
                    <Tag size="small" color={runningCount === group.rows.length ? 'green' : runningCount > 0 ? 'orange' : 'gray'}>
                      运行 {runningCount} / {group.rows.length}
                    </Tag>
                  </button>
                  {canManage && (
                    <Space size={6}>
                      <Button size="small" icon={<IconPlayArrow />} loading={busy} onClick={() => void runBatchScenarioAction(group.key, group.rows, 'start')}>
                        全部启动
                      </Button>
                      <Button size="small" icon={<IconStop />} loading={busy} onClick={() => void runBatchScenarioAction(group.key, group.rows, 'stop')}>
                        全部停止
                      </Button>
                    </Space>
                  )}
                </div>
                {!collapsed && (
                  <div className="pot-scenario-rows">
                    {group.rows.map((row) => (
                      <div className="pot-scenario-row" key={row.id}>
                        <div className="entity-cell">
                          <Typography.Text bold>{row.name}</Typography.Text>
                          <Typography.Text type="secondary">
                            {row.node?.name || row.node_id} · {row.template ? `${row.template.name} · v${row.template.version}` : row.service?.name || row.service_code}
                          </Typography.Text>
                        </div>
                        <ListenerEndpoint row={row} />
                        <Space size={4} wrap>
                          <PotStatus row={row} />
                          <Tag size="small">{interactionMode(row)}</Tag>
                        </Space>
                        {canManage ? actions(row) : <div />}
                      </div>
                    ))}
                  </div>
                )}
              </section>
            );
          })
        )}
      </div>
    )}
    <Modal className="pot-editor" title={editing ? '编辑蜜罐实例' : '创建蜜罐实例'} visible={visible && canManage} onCancel={closeCreate} onOk={() => form.validate().then(save.mutate)} confirmLoading={save.isPending} okText={editing ? '保存并重载' : '创建并启动'} style={{ width: 620 }}>
      <Form form={form} layout="vertical" onValuesChange={onFormChange}>
        {options.isError && <LoadError message="节点选项暂不可用。" retry={() => options.refetch()} />}
        {services.isError && <LoadError message="服务目录暂不可用。" retry={() => services.refetch()} />}
        {localDeployment && listeners.isError && <LoadError message="无法核对本机已用端口，请手动确认监听端口。" retry={() => listeners.refetch()} />}
        <div className="pot-pair">
          <Form.Item label="所属节点" field="node_id" rules={[{ required: true }]}>
            <Select {...assets.nodeSelect} disabled={Boolean(editing)} />
          </Form.Item>
          <Form.Item label="蜜罐服务" field="service_code" rules={[{ required: true }]}>
            <Select showSearch disabled={!selectedNodeID || Boolean(editing) || (localDeployment && listeners.isFetching)} placeholder="选择服务" options={serviceOptions} />
          </Form.Item>
        </div>
        {selectedNode && !capabilitiesKnown && <Alert type="warning" content="节点尚未上报能力，请安装或升级 Agent 并等待节点上线。" style={{ marginBottom: 16 }} />}
        {!editing && selectedNodeID && capabilitiesKnown && services.isSuccess &&
          <p className="pot-service-hint">节点最近上报支持 {supportedCount} / {services.data?.total || 0} 种服务，其他服务已禁用。</p>}
        {selectedService === 'web-template' && templates.isError && <LoadError message="模板目录暂不可用。" retry={() => templates.refetch()} />}
        {selectedService === 'web-template' && <Form.Item label={selectedBundleSHA ? 'Web 蜜罐模板（已选页面包，可选清空）' : 'Web 蜜罐模板'} field="template_id" rules={selectedBundleSHA ? [] : [{ required: true, message: '请选择 Web 蜜罐模板或挂载克隆页面包' }]}
          extra={selectedBundleSHA ? '已挂载克隆页面包，将优先直接托管该页面包（无需 YAML 模板）。' : (templates.isSuccess && (templates.data?.items?.length ? '模板更新后，运行中的实例会自动重载' : '暂无模板，可在下方直接选择克隆页面包，或前往“蜜罐模板”创建'))}>
          <Select allowClear showSearch loading={templates.isLoading} placeholder={selectedBundleSHA ? '已挂载克隆页面包（独立运行，无需模板）' : '选择要部署的模板'} options={(templates.data?.items || []).map((item: any) => ({ label: `${item.name} · v${item.version}`, value: item.id }))} />
        </Form.Item>}
        {selectedService === 'web-template' && <Form.Item label="挂载克隆页面包（可独立部署）" field="web_bundle_sha256"
          extra="选择已克隆并清理外链的离线页面包后，将清空 YAML 模板并直接托管该页面包。">
          <Select
            allowClear
            showSearch
            loading={webBundles.isLoading}
            placeholder="不使用克隆页面包（仅用 YAML 模板）"
            options={(webBundles.data?.items || []).map((bundle) => ({
              label: `${bundle.name} · ${bundle.file_count} 文件 (${bundle.sha256.slice(0, 10)})`,
              value: bundle.sha256,
            }))}
          />
        </Form.Item>}
        <div className="pot-pair">
          <Form.Item label="实例名称" field="name" rules={[{ required: true }]}><Input placeholder="例如：办公网邮件入口" /></Form.Item>
          <Form.Item label="监听端口" field="port" rules={[{ required: true }]} extra={selectedNodeID === BUILTIN_NODE_ID && webTemplateServices.has(selectedService) ? '本机节点会优先使用 20000–20099 空闲端口，启动后可从列表直接打开页面。' : undefined}><InputNumber min={1} max={65535} style={{ width: '100%' }} /></Form.Item>
        </div>
        <Form.Item label="监听地址 / 地址族" field="bind" initialValue="0.0.0.0" rules={[{ required: true }, { validator: (value, callback) => { const text = String(value || '').trim(); if (text === '0.0.0.0' || text === '::' || /^\d{1,3}(\.\d{1,3}){3}$/.test(text) || text.includes(':')) callback(); else callback('请输入有效 IPv4 或 IPv6 地址'); } }]} extra={`可选择节点网卡 IP 或手动输入。0.0.0.0 监听全部 IPv4，:: 通常同时接受 IPv4。${supportsFreebind ? '该节点支持 IP_FREEBIND，可直接绑定迁入的空闲 IP。' : ''}`}><Select allowCreate showSearch options={bindOptions} /></Form.Item>
        {(supportsStatusPage(selectedService) || supportsTerminal(selectedService)) &&
          <p className="pot-service-hint" role="status">{decoyModelHint(supportedCapabilities, selectedNode?.status)}</p>}
        {isBrowserService(selectedService) && option('ai_defense', 'web.ai_defense', 'AI 防御',
          '默认关闭。30 秒内第 3 次命中起，仅限制本实例同来源的同类请求。')}
        {supportsStatusPage(selectedService) && defenseEnabled && option('ai_interaction', 'web.ai_interaction', '动态业务交互',
          '在 /status 展示虚构队列。模型不可用时使用本地模拟数据。')}
        {supportsStatusPage(selectedService) && defenseEnabled && interactionEnabled && option('ai_chat', 'web.ai_chat', '业务对话',
          '在 /status/chat 追问队列状态、历史与总量。只记录问题类别和响应状态。')}
        {supportsTerminal(selectedService) && option('ai_terminal', 'terminal.ai_interaction', '模拟终端',
          '直接进入只读报表队列。无需口令，不执行系统命令，不保存输入原文。')}
        <details
          className="pot-advanced-group"
          open={Boolean(editing?.config?.tls_profile || editing?.config?.ssh_banner || editing?.config?.server_header || editing?.config?.scenario_group || editing?.config?.stateful_sandbox)}
          onToggle={(event) => {
            const el = event.currentTarget;
            if (el.open) {
              requestAnimationFrame(() => el.scrollIntoView({ block: 'nearest', behavior: 'smooth' }));
            }
          }}
        >
          <summary>拟真与指纹高级配置（业务分组 / TLS 特征 / Banner / 独立会话沙箱）</summary>
          <div className="pot-advanced-body">
            <Form.Item label="业务分组名称" field="scenario_group" extra="用于“业务分组”视图按业务场景（如：办公内网诱饵、财务结算区）聚合批量启停。">
              <Input placeholder="例如：财务内网演练组" />
            </Form.Item>
            <div className="pot-pair">
              <Form.Item label="TLS 握手特征" field="tls_profile">
                <Select allowClear placeholder="默认节点指纹" options={tlsProfileOptions} />
              </Form.Item>
              <Form.Item label="HTTP Server 响应头" field="server_header">
                <Input placeholder="例如：nginx/1.24.0 或 Microsoft-IIS/10.0" />
              </Form.Item>
            </div>
            <Form.Item
              label="SSH Banner"
              field="ssh_banner"
              rules={[{
                validator: (value, callback) => {
                  const text = String(value || '').trim();
                  if (!text) return callback();
                  const byteLen = new TextEncoder().encode(text).length;
                  if (byteLen > 253 || /[\r\n]/.test(text) || !/^SSH-2\.0-[\x20-\x7E]+$/.test(text)) {
                    return callback('必须为可打印 ASCII（≤253 字节）且以 SSH-2.0- 开头后接版本标识（禁止换行）');
                  }
                  callback();
                },
              }]}
            >
              <Input placeholder="例如：SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" />
            </Form.Item>
            <Form.Item className="pot-option" field="stateful_sandbox" initialValue={false} triggerPropName="checked"
              label={<span>独立会话沙箱<small>为同一攻击源维护独立会话状态，提升交互拟真度。</small></span>}>
              <Switch aria-label="独立会话沙箱" checkedText="开启" uncheckedText="关闭" />
            </Form.Item>
          </div>
        </details>
      </Form>
    </Modal>
    <PersonaProfilesDrawer
      visible={personasOpen}
      onClose={() => setPersonasOpen(false)}
      canManage={canManage}
      initialNodeID={focusID || undefined}
      onApplied={() => { void refresh(); }}
    />
    <ScenarioBlueprintsDrawer
      visible={scenariosOpen}
      onClose={() => setScenariosOpen(false)}
      canManage={canManage}
      initialNodeID={focusID || undefined}
      onDeployed={() => { void refresh(); }}
    />
  </>;
}
