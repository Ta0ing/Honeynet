import { useEffect, useMemo, useState } from 'react';
import { Alert, Button, Checkbox, Form, Input, InputNumber, Message, Modal, Popconfirm, Select, Space, Switch, Tag, Tooltip, Typography } from '@arco-design/web-react';
import { IconDelete, IconEdit, IconLaunch, IconPlayArrow, IconPlus, IconStop } from '@arco-design/web-react/icon';
import { useMutation, useQuery } from '@tanstack/react-query';
import { api, errorMessage } from '../api';
import PageHeader from '../components/PageHeader';
import PotSync from '../components/PotSync';
import { availableBuiltinPort, BUILTIN_NODE_ID, webTemplateServices, potAccessURL, isBrowserService } from '../potAccess';
import { formatHostPort, preferredNodeAddress } from '../presentation';
import { loadAssetPage, LoadError, NodeAssetList, useNodeAssets } from './NodeAssets';

const localConsole = ['localhost', '127.0.0.1', '::1'].includes(window.location.hostname);
const actualStatusColors: Record<string, string> = { running: 'green', pending: 'arcoblue', stopped: 'gray', unsupported: 'orange', error: 'red' };
const actualStatusLabels: Record<string, string> = { running: '运行中', pending: '等待节点同步', stopped: '已停止', unsupported: 'Agent 不支持', error: '运行错误' };
const statusOptions = [{ value: '', label: '全部实际状态' }, ...Object.entries(actualStatusLabels).map(([value, label]) => ({ value, label }))];
const supportsStatusPage = (code: string) => code === 'http' || code === 'https';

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
  </div>;
}

export default function Pots() {
  const [visible, setVisible] = useState(false);
  const [editing, setEditing] = useState<any>();
  const [selectedNodeID, setSelectedNodeID] = useState('');
  const [selectedService, setSelectedService] = useState('');
  const [form] = Form.useForm();
  const defenseEnabled = Form.useWatch('ai_defense', form) === true;
  const assets = useNodeAssets('pots', visible, selectedNodeID, potFilters);
  const { canManage, nodes, options, target, focusID, createID, params, setParams, refresh } = assets;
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
  const localDeployment = visible && !editing && selectedNodeID === BUILTIN_NODE_ID && localConsole;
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
      const config = { ...editing?.config, bind: value.bind };
      if (isBrowserService(code)) config.ai_defense = value.ai_defense === true;
      if (supportsStatusPage(code)) config.ai_interaction = config.ai_defense && value.ai_interaction === true;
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
    form.setFieldsValue({ node_id: nodeID || undefined, bind: '0.0.0.0', ai_defense: false, ai_interaction: false });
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
      ai_defense: row.config?.ai_defense === true,
      ai_interaction: row.config?.ai_interaction === true,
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
    if (changed.ai_defense === false) form.setFieldValue('ai_interaction', false);
    if (Object.prototype.hasOwnProperty.call(changed, 'node_id')) {
      setSelectedNodeID(changed.node_id || '');
      setSelectedService('');
      form.setFieldsValue({ service_code: undefined, template_id: undefined, ai_defense: false, ai_interaction: false });
    }
    if (changed.service_code) {
      setSelectedService(changed.service_code);
      form.setFieldsValue({ ai_defense: false, ai_interaction: false });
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
    { title: '交互模式', render: (_: any, row: any) => row.config?.ai_interaction === true
      ? <Tag color="arcoblue">动态业务页</Tag>
      : <Tag>{row.config?.ai_defense === true ? '探测限流' : row.service?.depth || '—'}</Tag> },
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
        {canManage && <Button type="primary" icon={<IconPlus />} disabled={Boolean(createID || (focusID && !target))} onClick={() => openCreate(focusID)}>创建蜜罐</Button>}
      </div>}
    />
    <NodeAssetList assets={assets} columns={columns} width={canManage ? 1110 : 900} mobileRow={(row) => <>
      <div className="node-asset-line"><Typography.Text bold>{row.name}</Typography.Text><PotStatus row={row} /></div>
      <div className="node-asset-line"><span>{row.node?.name || row.node_id}</span><PotSync node={row.node} /></div>
      <div>{row.template ? `${row.template.name} · v${row.template.version}` : row.service?.name || row.service_code} · {row.service?.depth || '—'} · 目标{row.desired_status === 'running' ? '运行' : '停止'}</div>
      <ListenerEndpoint row={row} />
      {canManage && actions(row)}
    </>} />
    <Modal title={editing ? '编辑蜜罐实例' : '创建蜜罐实例'} visible={visible && canManage} onCancel={closeCreate} onOk={() => form.validate().then(save.mutate)} confirmLoading={save.isPending} okText={editing ? '保存并重载' : '创建并启动'} style={{ width: 620 }}>
      <Form form={form} layout="vertical" onValuesChange={onFormChange}>
        {options.isError && <LoadError message="节点选项暂不可用。" retry={() => options.refetch()} />}
        {services.isError && <LoadError message="服务目录暂不可用。" retry={() => services.refetch()} />}
        {localDeployment && listeners.isError && <LoadError message="无法核对本机已用端口，请手动确认监听端口。" retry={() => listeners.refetch()} />}
        <Form.Item label="所属节点" field="node_id" rules={[{ required: true }]}>
          <Select {...assets.nodeSelect} disabled={Boolean(editing)} />
        </Form.Item>
        {selectedNode && !capabilitiesKnown && <Alert type="warning" content="该节点尚未上报能力。请安装或升级 Agent，等待节点上线后再创建蜜罐。" style={{ marginBottom: 16 }} />}
        {selectedNodeID && capabilitiesKnown && services.isSuccess && <Alert type="info" content={`该节点当前可运行 ${supportedCount} / ${services.data?.total || 0} 种目录服务，不支持的服务已禁用。`} style={{ marginBottom: 16 }} />}
        <Form.Item label="蜜罐服务" field="service_code" rules={[{ required: true }]} extra="服务可用性来自 Agent 最近一次 hello/heartbeat 上报">
          <Select showSearch disabled={!selectedNodeID || Boolean(editing) || (localDeployment && listeners.isFetching)} placeholder="搜索并选择可运行服务" options={serviceOptions} />
        </Form.Item>
        {selectedService === 'web-template' && templates.isError && <LoadError message="模板目录暂不可用。" retry={() => templates.refetch()} />}
        {selectedService === 'web-template' && <Form.Item label="Web 蜜罐模板" field="template_id" rules={[{ required: true, message: '请选择 Web 蜜罐模板' }]}
          extra={templates.isSuccess && (templates.data?.items?.length ? '模板更新后，运行中的实例会自动重载' : '暂无模板，请先在“自定义 Web 蜜罐”页面创建')}>
          <Select showSearch loading={templates.isLoading} placeholder="选择要部署的模板" options={(templates.data?.items || []).map((item: any) => ({ label: `${item.name} · v${item.version}`, value: item.id }))} />
        </Form.Item>}
        {isBrowserService(selectedService) && <Form.Item label="AI 防御" field="ai_defense" initialValue={false} triggerPropName="checked" extra={supportedCapabilities.has('web.ai_defense') ? '默认关闭。30 秒内第 3 次命中探测信号时，仅对该来源在本实例的同类请求限流。命中信号无法确认访问者身份。' : '节点尚未上报防御能力，请升级 Agent 并等待节点上线。已开启的实例仍可关闭。'}>
          <Switch checkedText="开启" uncheckedText="关闭" disabled={!supportedCapabilities.has('web.ai_defense') && editing?.config?.ai_defense !== true} />
        </Form.Item>}
        {supportsStatusPage(selectedService) && defenseEnabled && <Form.Item label="动态业务交互" field="ai_interaction" initialValue={false} triggerPropName="checked"
          extra={supportedCapabilities.has('web.ai_interaction') ? '在 /status 提供虚构的业务状态、详情和历史记录。本机模型不可用时，使用本地模拟数据。关闭防御会同时关闭交互。' : '该节点尚未上报动态交互能力，已有配置可以关闭。'}>
          <Switch checkedText="开启" uncheckedText="关闭" disabled={!supportedCapabilities.has('web.ai_interaction') && editing?.config?.ai_interaction !== true} />
        </Form.Item>}
        <Form.Item label="实例名称" field="name" rules={[{ required: true }]}><Input placeholder="例如：办公网邮件入口" /></Form.Item>
        <Form.Item label="监听端口" field="port" rules={[{ required: true }]} extra={selectedNodeID === BUILTIN_NODE_ID && localConsole && webTemplateServices.has(selectedService) ? '本机节点会优先使用 20000–20099 空闲端口，启动后可从列表直接打开页面。' : undefined}><InputNumber min={1} max={65535} style={{ width: '100%' }} /></Form.Item>
        <Form.Item label="监听地址 / 地址族" field="bind" initialValue="0.0.0.0" rules={[{ required: true }, { validator: (value, callback) => { const text = String(value || '').trim(); if (text === '0.0.0.0' || text === '::' || /^\d{1,3}(\.\d{1,3}){3}$/.test(text) || text.includes(':')) callback(); else callback('请输入有效 IPv4 或 IPv6 地址'); } }]} extra="0.0.0.0 监听全部 IPv4；:: 在双栈系统监听 IPv6，并通常同时接受 IPv4。也可填写节点上的具体 IPv4/IPv6。"><Select allowCreate showSearch options={[{ label: '全部 IPv4 · 0.0.0.0', value: '0.0.0.0' }, { label: 'IPv6 / 双栈 · ::', value: '::' }]} /></Form.Item>
      </Form>
    </Modal>
  </>;
}
