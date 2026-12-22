import { useEffect, useMemo, useState } from 'react';
import { Alert, Badge, Button, Checkbox, Form, Input, InputNumber, Message, Modal, Popconfirm, Select, Space, Switch, Tag, Tooltip, Typography } from '@arco-design/web-react';
import { IconDelete, IconEdit, IconLaunch, IconPlayArrow, IconPlus, IconSafe, IconStop } from '@arco-design/web-react/icon';
import { useMutation, useQuery } from '@tanstack/react-query';
import { api, errorMessage } from '../api';
import PageHeader from '../components/PageHeader';
import PersonaProfilesDrawer from '../components/PersonaProfilesDrawer';
import PotSync from '../components/PotSync';
import { availableBuiltinPort, BUILTIN_NODE_ID, webTemplateServices, potAccessURL, isBrowserService, isLoopbackBind } from '../potAccess';
import { extractInterfaceIPs } from '../domains';
import { formatHostPort, preferredNodeAddress } from '../presentation';
import { loadAssetPage, LoadError, NodeAssetList, useNodeAssets } from './NodeAssets';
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
  const [visible, setVisible] = useState(false);
  const [personasOpen, setPersonasOpen] = useState(false);
  const [editing, setEditing] = useState<any>();
  const [selectedNodeID, setSelectedNodeID] = useState('');
  const [selectedService, setSelectedService] = useState('');
  const [form] = Form.useForm();
  const defenseEnabled = Form.useWatch('ai_defense', form) === true;
  const interactionEnabled = Form.useWatch('ai_interaction', form) === true;
  const assets = useNodeAssets('pots', visible, selectedNodeID, potFilters);
  const { canManage, nodes, options, target, focusID, createID, params, setParams, refresh } = assets;
  const coherenceCheck = useQuery<any>({
    queryKey: ['personas', 'coherence'],
    queryFn: ({ signal }) => api.get('/personas/coherence', { signal }),
    retry: false,
  });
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
      if (value.stateful_sandbox === true) config.stateful_sandbox = true;
      else delete config.stateful_sandbox;
      if (isBrowserService(code)) config.ai_defense = value.ai_defense === true;
      if (supportsStatusPage(code)) {
        config.ai_interaction = config.ai_defense && value.ai_interaction === true;
        config.ai_chat = config.ai_interaction && value.ai_chat === true;
      }
      if (supportsTerminal(code)) config.ai_terminal = value.ai_terminal === true;
      if (editing) await api.put(`/pots/${editing.id}`, {
        name: value.name,
        port: value.port,
        config,
        ...(editing.service_code === 'web-template' ? { template_id: value.template_id } : {}),
      });
      else await api.post('/pots', { node_id: value.node_id, service_code: code, template_id: value.template_id, name: value.name, port: value.port, config, desired_status: 'running' });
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
    form.resetFields();
    form.setFieldsValue({
      node_id: nodeID || undefined,
      bind: '0.0.0.0',
      tls_profile: undefined,
      ssh_banner: '',
      server_header: '',
      stateful_sandbox: false,
      ...interactionsOff,
    });
    setEditing(undefined);
    setSelectedNodeID(nodeID);
    setSelectedService('');
    setVisible(true);
  };
  const openEdit = (row: any) => {
    setEditing(row);
    setSelectedNodeID(row.node_id);
    setSelectedService(row.service_code);
    form.setFieldsValue({
      node_id: row.node_id,
      service_code: row.service_code,
      template_id: row.template_id,
      name: row.name,
      port: row.port,
      bind: row.config?.bind || '0.0.0.0',
      tls_profile: row.config?.tls_profile || undefined,
      ssh_banner: row.config?.ssh_banner || '',
      server_header: row.config?.server_header || '',
      stateful_sandbox: row.config?.stateful_sandbox === true,
      ai_defense: row.config?.ai_defense === true,
      ai_interaction: row.config?.ai_interaction === true,
      ai_chat: row.config?.ai_chat === true,
      ai_terminal: row.config?.ai_terminal === true,
    });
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
  const onFormChange = (changed: any) => {
    if (changed.ai_defense === false) form.setFieldsValue({ ai_interaction: false, ai_chat: false });
    if (changed.ai_interaction === false) form.setFieldValue('ai_chat', false);
    if (Object.prototype.hasOwnProperty.call(changed, 'node_id')) {
      setSelectedNodeID(changed.node_id || '');
      setSelectedService('');
      form.setFieldsValue({ service_code: undefined, template_id: undefined, ...interactionsOff });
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
      if (changed.service_code !== 'web-template') form.setFieldValue('template_id', undefined);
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
    { title: '实例名称', dataIndex: 'name', render: (value: string, row: any) => <div><Typography.Text bold>{value}</Typography.Text><br /><Typography.Text type="secondary">{row.template ? `${row.template.name} · v${row.template.version}` : (row.service?.name || row.service_code)}</Typography.Text></div> },
    { title: '所属节点', render: (_: unknown, row: any) => <div className="entity-cell">
      <Typography.Text bold>{row.node?.name || row.node_id}</Typography.Text>
      <Typography.Text type="secondary" code>{preferredNodeAddress(row.node) || '地址未上报'}</Typography.Text>
      <PotSync node={row.node} />
    </div> },
    { title: '监听端口', width: 230, render: (_: any, row: any) => <ListenerEndpoint row={row} /> },
    { title: '交互模式', render: (_: any, row: any) => <Space size={4} wrap>
      <Tag color={row.config?.ai_interaction === true || row.config?.ai_terminal === true ? 'arcoblue' : undefined}>{interactionMode(row)}</Tag>
      {row.config?.tls_profile && <Tag size="small">{row.config.tls_profile}</Tag>}
      {row.config?.stateful_sandbox === true && <Tag size="small" color="green">CoW 沙箱</Tag>}
    </Space> },
    { title: '目标状态', dataIndex: 'desired_status', render: (value: string) => <Tag color={value === 'running' ? 'green' : 'gray'}>{value === 'running' ? '运行' : '停止'}</Tag> },
    { title: '实际状态', render: (_: unknown, row: any) => <PotStatus row={row} /> },
    ...(canManage ? [{ title: '操作', width: 245, fixed: 'right', render: (_: unknown, row: any) => actions(row) }] : []),
  ];

  return <>
    <PageHeader
      title="蜜罐实例"
      description={unsettled ? '待核实的实例中，目标状态与节点上报不一致，或节点尚未同步配置。' : `服务目录收录 ${services.data?.total ?? '—'} 种服务，创建时仅可选择节点支持的服务。`}
      extra={<div className="pot-state-filters">
        <Select aria-label="实际状态" allowClear={false} options={statusOptions} value={status} onChange={(value) => changeFilters(value, unsettled)} />
        <Checkbox checked={unsettled} onChange={(checked) => changeFilters(status, checked)}>仅看待核实</Checkbox>
        {assets.filtered && <Button type="text" size="small" onClick={() => changeFilters('', false)}>清除筛选</Button>}
        <Badge count={coherenceCheck.data?.summary?.contradictory_nodes || 0} dot>
          <Button icon={<IconSafe />} onClick={() => setPersonasOpen(true)}>主机画像编排</Button>
        </Badge>
        {canManage && <Button type="primary" icon={<IconPlus />} disabled={Boolean(createID || (focusID && !target))} onClick={() => openCreate(focusID)}>创建蜜罐</Button>}
      </div>}
    />
    <NodeAssetList assets={assets} columns={columns} width={canManage ? 1110 : 900} mobileRow={(row) => <>
      <div className="node-asset-line"><Typography.Text bold>{row.name}</Typography.Text><PotStatus row={row} /></div>
      <div className="node-asset-line"><span>{row.node?.name || row.node_id}</span><PotSync node={row.node} /></div>
      <div>{row.template ? `${row.template.name} · v${row.template.version}` : row.service?.name || row.service_code} · {interactionMode(row)} · 目标{row.desired_status === 'running' ? '运行' : '停止'}</div>
      <ListenerEndpoint row={row} />
      {canManage && actions(row)}
    </>} />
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
        {selectedService === 'web-template' && <Form.Item label="Web 蜜罐模板" field="template_id" rules={[{ required: true, message: '请选择 Web 蜜罐模板' }]}
          extra={templates.isSuccess && (templates.data?.items?.length ? '模板更新后，运行中的实例会自动重载' : '暂无模板，请先在“自定义 Web 蜜罐”页面创建')}>
          <Select showSearch loading={templates.isLoading} placeholder="选择要部署的模板" options={(templates.data?.items || []).map((item: any) => ({ label: `${item.name} · v${item.version}`, value: item.id }))} />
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
        <details className="pot-advanced-group" open={Boolean(editing?.config?.tls_profile || editing?.config?.ssh_banner || editing?.config?.server_header || editing?.config?.stateful_sandbox)}>
          <summary>拟真与反指纹高级配置（TLS 画像 / Banner / 状态化沙箱）</summary>
          <div className="pot-advanced-body">
            <div className="pot-pair">
              <Form.Item label="TLS 拟真画像 (tls_profile)" field="tls_profile">
                <Select allowClear placeholder="默认节点指纹" options={tlsProfileOptions} />
              </Form.Item>
              <Form.Item label="HTTP Server 响应头 (server_header)" field="server_header">
                <Input placeholder="例如：nginx/1.24.0 或 Microsoft-IIS/10.0" />
              </Form.Item>
            </div>
            <Form.Item
              label="SSH Banner (ssh_banner)"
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
              label={<span>有界状态化沙箱 (stateful_sandbox)<small>为同一攻击源维护独立的写时复制（CoW）会话状态，提升深交互拟真度。</small></span>}>
              <Switch aria-label="有界状态化沙箱" checkedText="开启" uncheckedText="关闭" />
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
  </>;
}
