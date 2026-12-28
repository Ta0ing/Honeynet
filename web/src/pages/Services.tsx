import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert, Button, Drawer, Empty, Form, Input, InputNumber, Message, Modal, Radio, Select, Space, Spin, Switch, Table, Tag, Typography,
} from '@arco-design/web-react';
import { IconCopy, IconEye, IconLink, IconPlayArrow, IconPlus, IconRefresh, IconSearch } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api, errorMessage } from '../api';
import PageHeader from '../components/PageHeader';
import WebBundlePanel from '../components/WebBundlePanel';
import { extractCveCodes, normalizeVulnerabilityNotes, type ServiceEnvSchemaParam } from '../evolution';
import { availableBuiltinPort, BUILTIN_NODE_ID, isBrowserService, potAccessURL } from '../potAccess';
import { useAuth } from '../store';

async function loadServices(category: string, keyword: string) {
  const params = { category: category || undefined, q: keyword || undefined, page_size: 100 };
  const first: any = await api.get('/pot-services', { params: { ...params, page: 1 } });
  const items: any[] = Array.isArray(first?.items) ? [...first.items] : [];
  const total = Number(first?.total ?? items.length);
  for (let page = 2; items.length < total && page <= 5; page += 1) {
    const next: any = await api.get('/pot-services', { params: { ...params, page } });
    const nextItems: any[] = Array.isArray(next?.items) ? next.items : [];
    if (!nextItems.length) break;
    items.push(...nextItems);
  }
  return { ...first, items, total };
}

function supports(node: any, serviceCode: string) {
  return Array.isArray(node?.capabilities) && node.capabilities.includes(`pot.${serviceCode}`);
}

function formatEnvDefault(param: ServiceEnvSchemaParam) {
  if (param.secret && param.default !== undefined && param.default !== null && String(param.default) !== '') {
    return '••••••';
  }
  if (typeof param.default === 'boolean') return param.default ? '开启 (true)' : '关闭 (false)';
  if (param.default === undefined || param.default === null || String(param.default) === '') return '默认留空';
  return String(param.default);
}

export default function Services() {
  const [category, setCategory] = useState('');
  const [keyword, setKeyword] = useState('');
  const [selected, setSelected] = useState<any>();
  const [previewKey, setPreviewKey] = useState(0);
  const [bundlesOpen, setBundlesOpen] = useState(false);
  const [deployVisible, setDeployVisible] = useState(false);
  const [selectedNodeID, setSelectedNodeID] = useState('');
  const [selectedServiceCode, setSelectedServiceCode] = useState('');
  const [form] = Form.useForm();
  const autoPort = useRef(false);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const role = useAuth((state) => state.user?.role);
  const query = useQuery<any>({ queryKey: ['services', 'catalog', category, keyword], queryFn: () => loadServices(category, keyword) });
  const allServices = useQuery<any>({ queryKey: ['services', 'deploy-catalog'], queryFn: () => loadServices('', '') });
  const pots = useQuery<any>({ queryKey: ['pots', 'service-counts'], queryFn: () => api.get('/pots?page_size=200'), refetchInterval: deployVisible ? 15_000 : 60_000 });
  const nodes = useQuery<any>({ queryKey: ['nodes', 'deploy-options'], queryFn: () => api.get('/nodes?page_size=200'), refetchInterval: 15_000 });
  const templates = useQuery<any>({ queryKey: ['templates', 'deploy-options'], queryFn: () => api.get('/pot-templates?page_size=200') });
  const bundleStats = useQuery<{ total: number }>({
    queryKey: ['web-bundles', 'services-hero'],
    queryFn: ({ signal }) => api.get('/web-bundles', { params: { page: 1, page_size: 1 }, signal }),
    retry: false,
  });

  const preview = useQuery<any>({
    queryKey: ['services', 'preview', selected?.code],
    queryFn: () => api.get(`/pot-services/${selected.code}/preview`),
    enabled: Boolean(selected?.code),
    retry: false,
  });

  useEffect(() => {
    setPreviewKey(0);
  }, [selected?.code]);

  const serviceItems = allServices.data?.items || [];
  const enterpriseCount = useMemo(
    () => serviceItems.filter((item: any) => Boolean(item.enterprise_persona)).length,
    [serviceItems],
  );
  const selectedNode = (nodes.data?.items || []).find((node: any) => node.id === selectedNodeID);
  const selectedService = serviceItems.find((service: any) => service.code === selectedServiceCode);
  const selectedDeploySchema: ServiceEnvSchemaParam[] = Array.isArray(selectedService?.env_schema) ? selectedService.env_schema : [];
  const capabilitiesKnown = Array.isArray(selectedNode?.capabilities);
  const supportedCount = serviceItems.filter((service: any) => supports(selectedNode, service.code)).length;
  const counts = useMemo(() => {
    const result = new Map<string, number>();
    (pots.data?.items || []).forEach((pot: any) => result.set(pot.service_code, (result.get(pot.service_code) || 0) + 1));
    return result;
  }, [pots.data]);
  const runningByService = useMemo(() => {
    const result = new Map<string, any>();
    (pots.data?.items || []).forEach((pot: any) => {
      if (pot.actual_status === 'running' && isBrowserService(pot.service_code) && !result.has(pot.service_code) && Boolean(potAccessURL(pot))) result.set(pot.service_code, pot);
    });
    return result;
  }, [pots.data]);

  const isWebSelected = Boolean(selected && (preview.data?.is_web ?? isBrowserService(selected.code)));
  const entryPath = preview.data?.entry_path || preview.data?.index_path || '';
  const selectedNotes = useMemo(() => normalizeVulnerabilityNotes(selected?.vulnerability_notes), [selected]);
  const selectedCVEs = useMemo(() => extractCveCodes(selectedNotes), [selectedNotes]);
  const selectedEnvSchema: ServiceEnvSchemaParam[] = useMemo(
    () => (Array.isArray(selected?.env_schema) ? selected.env_schema : []),
    [selected],
  );

  const closeDeploy = () => {
    setDeployVisible(false);
    setSelectedNodeID('');
    setSelectedServiceCode('');
    form.resetFields();
  };

  const setServiceDefaults = (service: any, nodeID: string) => {
    if (!service) return;
    const port = nodeID === BUILTIN_NODE_ID
      ? availableBuiltinPort(service.code, service.default_port, pots.data?.items || [])
      : service.default_port;
    const envDefaults: Record<string, unknown> = {};
    if (Array.isArray(service.env_schema)) {
      for (const param of service.env_schema as ServiceEnvSchemaParam[]) {
        if (param.default !== undefined) envDefaults[param.key] = param.default;
      }
    }
    form.setFieldsValue({
      service_code: service.code,
      name: `${service.name} 蜜罐`,
      port,
      template_id: undefined,
      env: Object.keys(envDefaults).length > 0 ? envDefaults : undefined,
    });
    autoPort.current = true;
    setSelectedServiceCode(service.code);
  };

  // Keep the suggested built-in port in step with the pot inventory (it may
  // still be loading when the modal opens) until the operator edits it.
  useEffect(() => {
    if (!deployVisible || !autoPort.current || selectedNodeID !== BUILTIN_NODE_ID || !selectedService || !pots.data) return;
    const port = availableBuiltinPort(selectedService.code, selectedService.default_port, pots.data.items || []);
    if (form.getFieldValue('port') !== port) form.setFieldValue('port', port);
  }, [deployVisible, selectedNodeID, selectedService, pots.data, form]);

  const openDeploy = (service?: any) => {
    form.resetFields();
    const candidates = nodes.data?.items || [];
    const node = candidates.find((item: any) => item.status === 'online' && (!service || supports(item, service.code)))
      || candidates.find((item: any) => item.status === 'online');
    const nodeID = node?.id || '';
    setSelectedNodeID(nodeID);
    setSelectedServiceCode(service?.code || '');
    setDeployVisible(true);
    form.setFieldsValue({ node_id: nodeID || undefined });
    if (service) setServiceDefaults(service, nodeID);
  };

  const deploy = useMutation({
    mutationFn: (values: any) => {
      const { env, ...rest } = values;
      const config: Record<string, unknown> = { bind: '0.0.0.0' };
      if (env && typeof env === 'object') {
        for (const [key, val] of Object.entries(env)) {
          if (val !== undefined && val !== null && String(val) !== '') {
            config[key] = val;
          } else if (typeof val === 'boolean') {
            config[key] = val;
          }
        }
      }
      return api.post('/pots', { ...rest, config, desired_status: 'running' });
    },
    onSuccess: (item: any) => {
      Message.success(`${item.name} 已下发到节点，正在启动`);
      closeDeploy();
      queryClient.invalidateQueries({ queryKey: ['pots'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
    },
    onError: (error) => Message.error(errorMessage(error)),
  });

  const cloneTemplate = useMutation({
    mutationFn: (code: string) => api.post(`/pot-services/${code}/clone-template`, {}),
    onSuccess: (item: any) => {
      Message.success(`已派生自定义模板「${item.name}」，正在打开编辑器`);
      setSelected(undefined);
      queryClient.invalidateQueries({ queryKey: ['templates'] });
      navigate(`/templates?edit=${encodeURIComponent(item.id)}`);
    },
    onError: (error) => Message.error(errorMessage(error)),
  });

  const onDeployChange = (changed: any) => {
    if (Object.prototype.hasOwnProperty.call(changed, 'port')) autoPort.current = false;
    if (Object.prototype.hasOwnProperty.call(changed, 'node_id')) {
      const nodeID = changed.node_id || '';
      setSelectedNodeID(nodeID);
      const serviceCode = form.getFieldValue('service_code');
      const service = serviceItems.find((item: any) => item.code === serviceCode);
      const node = (nodes.data?.items || []).find((item: any) => item.id === nodeID);
      if (service && !supports(node, service.code)) {
        form.setFieldsValue({ service_code: undefined, name: undefined, port: undefined, template_id: undefined, env: undefined });
        setSelectedServiceCode('');
      } else if (service) {
        setServiceDefaults(service, nodeID);
      }
    }
    if (Object.prototype.hasOwnProperty.call(changed, 'service_code')) {
      const service = serviceItems.find((item: any) => item.code === changed.service_code);
      if (service) setServiceDefaults(service, selectedNodeID);
      else setSelectedServiceCode('');
    }
  };

  const openRunning = (serviceCode: string) => {
    const url = potAccessURL(runningByService.get(serviceCode));
    if (!url) return;
    if (url.startsWith('https://')) Message.info('蜜罐使用节点自签名证书，浏览器首次访问时请选择“高级 → 继续访问”。');
    window.open(url, '_blank', 'noopener,noreferrer');
  };

  const refreshPreview = () => {
    setPreviewKey((current) => current + 1);
    preview.refetch();
  };

  const columns: any[] = [
    {
      title: '服务名称',
      dataIndex: 'name',
      width: 215,
      render: (value: string, row: any) => (
        <div className="entity-cell">
          <Space size={6} wrap>
            <Typography.Text bold>{value}</Typography.Text>
            {row.enterprise_persona && <Tag size="small" color="arcoblue">高拟真服务</Tag>}
          </Space>
          <Typography.Text type="secondary">{row.code}</Typography.Text>
        </div>
      ),
    },
    { title: '大类 / 协议', width: 135, render: (_: any, row: any) => <Space direction="vertical" size={2}><Tag color="arcoblue">{row.category}</Tag><Typography.Text type="secondary">{row.protocol?.toUpperCase()}</Typography.Text></Space> },
    { title: '交互类型', dataIndex: 'depth', width: 120, onHeaderCell: () => ({ style: { whiteSpace: 'nowrap' } }), render: (value: string) => <Tag color={value === '高交互' || value === 'high' ? 'red' : value === '中交互' || value === 'medium' ? 'orange' : 'green'}>{value || '低交互'}</Tag> },
    { title: '已部署', width: 95, render: (_: any, row: any) => `${counts.get(row.code) || 0} 个` },
    { title: '默认端口', width: 135, render: (_: any, row: any) => <Typography.Text code style={{ whiteSpace: 'nowrap' }}>{row.protocol?.toUpperCase()}/{row.default_port}</Typography.Text> },
    {
      title: '服务说明',
      dataIndex: 'description',
      render: (value: string, row: any) => {
        const notes = normalizeVulnerabilityNotes(row.vulnerability_notes);
        const cves = extractCveCodes(notes);
        const envCount = Array.isArray(row.env_schema) ? row.env_schema.length : 0;
        return (
          <div className="entity-cell">
            <Typography.Text type="secondary" ellipsis={{ rows: 2, showTooltip: true }}>{value}</Typography.Text>
            {(cves.length > 0 || notes.length > 0 || envCount > 0) && (
              <Space size={4} wrap>
                {cves.slice(0, 2).map((cve) => <Tag key={cve} size="small" color="orangered">{cve}</Tag>)}
                {cves.length > 2 && <Tag size="small">+{cves.length - 2} CVE</Tag>}
                {cves.length === 0 && notes.length > 0 && <Tag size="small" color="orange">含漏洞特征</Tag>}
                {envCount > 0 && <Tag size="small" color="cyan">可配参数 ({envCount})</Tag>}
              </Space>
            )}
          </div>
        );
      },
    },
    { title: '操作', width: 210, fixed: 'right', render: (_: any, row: any) => <Space size={2}><Button type="text" icon={<IconEye />} onClick={() => setSelected(row)}>详情</Button><Button type="text" icon={<IconPlus />} disabled={role === 'viewer'} onClick={() => openDeploy(row)}>部署</Button>{runningByService.has(row.code) && <Button type="text" icon={<IconPlayArrow />} onClick={() => openRunning(row.code)}>打开</Button>}</Space> },
  ];
  const categories = query.data?.categories || [];
  const serviceOptions = serviceItems.map((service: any) => ({
    label: `${service.name} · ${service.protocol?.toUpperCase()}/${service.default_port}${selectedNodeID && !supports(selectedNode, service.code) ? ' · 当前节点不支持' : ''}`,
    value: service.code,
    disabled: !selectedNodeID || !supports(selectedNode, service.code),
  }));
  const runnableCount = typeof allServices.data?.runnable_total === 'number'
    ? allServices.data.runnable_total
    : (typeof query.data?.runnable_total === 'number' ? query.data.runnable_total : null);
  const catalogTotal = allServices.data?.total ?? query.data?.total ?? 0;

  return <>
    <PageHeader
      title="服务目录"
      description="浏览平台支持的协议蜜罐与 Web 登录门户，支持界面预览与一键部署。"
      extra={<Space><Button icon={<IconLink />} onClick={() => setBundlesOpen(true)}>网页门户克隆</Button><Button onClick={() => navigate('/pots')}>蜜罐管理</Button>{role !== 'viewer' && <Button type="primary" icon={<IconPlus />} onClick={() => openDeploy()}>部署服务</Button>}</Space>}
    />
    <section className="hero-action-banner" aria-label="网页门户克隆">
      <div className="hero-action-copy">
        <div className="hero-action-title">
          <strong>网页门户克隆与服务目录</strong>
          <Tag size="small" color="arcoblue">
            {runnableCount != null ? `${runnableCount} 可运行 / ${catalogTotal} 目录` : `${catalogTotal || '—'} 项协议与门户`}
          </Tag>
          {enterpriseCount > 0 && (
            <Tag size="small" color="purple">高拟真服务 {enterpriseCount} 项</Tag>
          )}
          <Tag size="small" color="green">
            克隆页面包 {bundleStats.isError ? '—' : (bundleStats.data?.total ?? '…')}
          </Tag>
        </div>
        <p>输入内网登录页地址或导入离线 .har/.zip 包，自动清理外部链接并识别账号密码表单字段，也可直接部署内置协议与登录页蜜罐。</p>
      </div>
      <div className="hero-action-buttons">
        <Button type="primary" icon={<IconLink />} onClick={() => setBundlesOpen(true)}>
          打开网页门户克隆
        </Button>
        <Button onClick={() => navigate('/templates?tab=bundles')}>
          蜜罐模板
        </Button>
      </div>
    </section>
    <div className="service-category-bar"><Radio.Group type="button" value={category} onChange={setCategory}><Radio value="">全部服务</Radio>{categories.map((item: string) => <Radio key={item} value={item}>{item}</Radio>)}</Radio.Group></div>
    <div className="filter-bar"><Input allowClear prefix={<IconSearch />} placeholder="搜索服务名称或代码" value={keyword} onChange={setKeyword} style={{ width: 320 }} /><Typography.Text type="secondary">{query.data?.total || 0} 项服务</Typography.Text></div>
    <div className="table-panel">
      <Table
        rowKey="code"
        loading={query.isLoading}
        data={query.data?.items || []}
        columns={columns}
        pagination={{ pageSize: 20 }}
        scroll={{ x: 1280 }}
        noDataElement={
          <Empty
            description={
              <Space direction="vertical" size={8} align="center">
                <span>{(category || keyword.trim()) ? '没有符合筛选条件的服务' : '暂无可用服务'}</span>
                {(category || keyword.trim()) && (
                  <Button size="small" onClick={() => { setCategory(''); setKeyword(''); }}>清除筛选</Button>
                )}
              </Space>
            }
          />
        }
      />
    </div>

    <Drawer
      width={isWebSelected ? 780 : 540}
      style={{ maxWidth: '100vw' }}
      title="蜜罐服务详情"
      visible={!!selected}
      onCancel={() => setSelected(undefined)}
      footer={
        <Space style={{ width: '100%', justifyContent: 'flex-end', flexWrap: 'wrap' }}>
          <Button onClick={() => setSelected(undefined)}>关闭</Button>
          {selected && isWebSelected && !selected.enterprise_persona && selected.code !== 'web-template' && role !== 'viewer' && (
            <Button icon={<IconCopy />} loading={cloneTemplate.isPending} onClick={() => cloneTemplate.mutate(selected.code)}>
              派生为自定义模板
            </Button>
          )}
          <Button type="primary" disabled={role === 'viewer'} onClick={() => { const service = selected; setSelected(undefined); openDeploy(service); }}>部署到节点</Button>
          {selected && runningByService.has(selected.code) && <Button icon={<IconPlayArrow />} onClick={() => openRunning(selected.code)}>打开运行实例</Button>}
        </Space>
      }
    >
      {selected && (
        <div className="service-detail">
          <div className="service-hero">
            <Space size={8} wrap>
              <Tag color="arcoblue">{selected.category}</Tag>
              <Tag color={selected.depth === '高交互' ? 'red' : selected.depth === '中交互' ? 'orange' : 'green'}>{selected.depth || '低交互'}</Tag>
              {selected.enterprise_persona && <Tag color="arcoblue">高拟真服务</Tag>}
              {selected.enterprise_persona && <Tag color="cyan">原生协议仿真</Tag>}
              {isWebSelected && !selected.enterprise_persona && <Tag color="green">生产级原始页面资源</Tag>}
              {isWebSelected && !selected.enterprise_persona && <Tag color="cyan">原始响应头还原</Tag>}
              {isWebSelected && <Tag color="purple">多协议凭据捕获</Tag>}
            </Space>
            <Typography.Title heading={4}>{selected.name}</Typography.Title>
            <Typography.Text code>{selected.code}</Typography.Text>
          </div>

          {isWebSelected && !selected.enterprise_persona && (
            <div className="web-preview-frame">
              <div className="web-preview-bar">
                <div className="web-preview-chrome">
                  <span className="web-preview-dots" aria-hidden="true">
                    <i style={{ background: '#f53f3f' }} />
                    <i style={{ background: '#ff7d00' }} />
                    <i style={{ background: '#00b42a' }} />
                  </span>
                  <div className="web-preview-url">
                    {`${preview.data?.https === false ? 'http' : 'https'}://<节点地址>:${selected.default_port}/`}
                  </div>
                </div>
                <Button size="small" icon={<IconRefresh />} loading={preview.isFetching} onClick={refreshPreview}>
                  刷新预览
                </Button>
              </div>
              <div className="web-preview-stage">
                {preview.isLoading ? (
                  <div style={{ height: 420, display: 'grid', placeItems: 'center' }}><Spin tip="正在加载多资源沙箱预览..." /></div>
                ) : preview.isError ? (
                  <Alert type="warning" content={errorMessage(preview.error)} />
                ) : preview.data?.preview_url ? (
                  <iframe
                    key={`${selected.code}-${previewKey}`}
                    title="web-persona-preview"
                    sandbox="allow-scripts"
                    referrerPolicy="no-referrer"
                    src={preview.data.preview_url}
                    style={{ width: '100%', height: 420, border: 0, borderRadius: 6, background: '#fff', display: 'block' }}
                  />
                ) : (
                  <iframe
                    key={`${selected.code}-srcdoc-${previewKey}`}
                    title="web-persona-preview"
                    sandbox=""
                    srcDoc={preview.data?.html_preview || ''}
                    style={{ width: '100%', height: 420, border: 0, borderRadius: 6, background: '#fff', display: 'block' }}
                  />
                )}
              </div>
              {preview.data?.is_web && (
                <div className="web-preview-meta">
                  <Tag size="small" color="gray">独立源沙箱隔离</Tag>
                  {typeof preview.data.asset_count === 'number' && preview.data.asset_count > 0 && (
                    <Tag size="small" color="green">静态资源: {preview.data.asset_count} 项</Tag>
                  )}
                  {(preview.data.capture_fields || []).map((field: string) => (
                    <Tag key={field} size="small" color="arcoblue">捕获字段: {field}</Tag>
                  ))}
                  {entryPath && <Tag size="small" color="cyan">入口: {entryPath}</Tag>}
                </div>
              )}
            </div>
          )}

          <Detail label="协议 / 默认端口" value={`${selected.protocol?.toUpperCase()} / ${selected.default_port}`} />
          <Detail label="交互类型" value={selected.depth} />
          <Detail label="Agent 能力标识" value={selected.capability} />
          <Detail label="已部署实例" value={`${counts.get(selected.code) || 0} 个`} />

          {selectedNotes.length > 0 && (
            <>
              <Typography.Title heading={6}>漏洞与攻击面说明 (CVE / 攻击向量)</Typography.Title>
              {selectedCVEs.length > 0 && (
                <Space wrap size={6} style={{ marginBottom: 8 }}>
                  {selectedCVEs.map((cve) => <Tag key={cve} color="orangered">{cve}</Tag>)}
                </Space>
              )}
              <div className="service-notes-list">
                {selectedNotes.map((note, idx) => (
                  <div key={idx} className="service-note-item">{note}</div>
                ))}
              </div>
            </>
          )}

          {selectedEnvSchema.length > 0 && (
            <>
              <Typography.Title heading={6}>启动参数 ({selectedEnvSchema.length} 项)</Typography.Title>
              <div className="env-schema-list">
                {selectedEnvSchema.map((param) => (
                  <div key={param.key} className="env-schema-row">
                    <div className="env-schema-head">
                      <Space size={6} wrap>
                        <Typography.Text bold>{param.label}</Typography.Text>
                        <Typography.Text code>{param.key}</Typography.Text>
                        <Tag size="small">{param.type}</Tag>
                        {param.secret && <Tag size="small" color="orange">敏感字段</Tag>}
                      </Space>
                      <Typography.Text type="secondary" code>{formatEnvDefault(param)}</Typography.Text>
                    </div>
                    {param.description && (
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>{param.description}</Typography.Text>
                    )}
                  </div>
                ))}
              </div>
            </>
          )}

          {preview.data?.is_web && Array.isArray(preview.data.routes) && preview.data.routes.length > 0 && (
            <>
              <Typography.Title heading={6}>暴露路由与捕获入口</Typography.Title>
              <div className="service-route-list">
                {preview.data.routes.map((route: any, idx: number) => (
                  <div key={`${route.method}-${route.path}-${idx}`} className="service-route-item">
                    <Space size={8}>
                      <Tag size="small" color={route.method === 'POST' ? 'orangered' : 'arcoblue'}>{route.method}</Tag>
                      <Typography.Text code>{route.path}</Typography.Text>
                    </Space>
                    <Space size={6}>
                      <Tag size="small" color="green">HTTP {route.status || 200}</Tag>
                      <Typography.Text type="secondary">{route.content_type || 'text/html'}</Typography.Text>
                    </Space>
                  </div>
                ))}
              </div>
            </>
          )}

          {preview.data && !preview.data.is_web && (
            <>
              <Typography.Title heading={6}>协议握手样本</Typography.Title>
              <pre className="service-banner-box">{preview.data.sample_banner || '—'}</pre>
              {Array.isArray(preview.data.capabilities) && preview.data.capabilities.length > 0 && (
                <Space wrap size={6} style={{ marginBottom: 8 }}>
                  {preview.data.capabilities.map((cap: string) => <Tag key={cap} color="arcoblue">{cap}</Tag>)}
                </Space>
              )}
            </>
          )}

          <Typography.Title heading={6}>服务说明</Typography.Title>
          <Typography.Paragraph>{selected.description || '暂无说明'}</Typography.Paragraph>
        </div>
      )}
    </Drawer>

    <Modal title={selectedService ? `部署 ${selectedService.name}` : '部署蜜罐服务'} visible={deployVisible} onCancel={closeDeploy} onOk={() => form.validate().then(deploy.mutate)} confirmLoading={deploy.isPending} okText="部署并启动" style={{ width: 620, maxWidth: 'calc(100vw - 24px)' }}>
      <Form form={form} layout="vertical" onValuesChange={onDeployChange}>
        <Form.Item label="目标节点" field="node_id" rules={[{ required: true, message: '请选择部署节点' }]}><Select placeholder="选择在线节点" options={(nodes.data?.items || []).map((node: any) => ({ label: `${node.name} · ${node.status === 'online' ? '在线' : '离线'}`, value: node.id, disabled: node.status !== 'online' }))} /></Form.Item>
        {selectedNodeID && !capabilitiesKnown && <Alert type="warning" content="该节点尚未上报支持的服务，请升级 Agent 并等待节点上线。" style={{ marginBottom: 16 }} />}
        {selectedNodeID && capabilitiesKnown && <Alert type="info" content={`该节点当前支持 ${supportedCount} / ${allServices.data?.total || 0} 种目录服务。`} style={{ marginBottom: 16 }} />}
        <Form.Item label="蜜罐服务" field="service_code" rules={[{ required: true, message: '请选择蜜罐服务' }]} extra="只显示当前节点 Agent 确认支持的服务"><Select showSearch disabled={!selectedNodeID} placeholder="搜索服务名称或代码" options={serviceOptions} /></Form.Item>
        {selectedServiceCode === 'web-template' && <Form.Item label="Web 蜜罐模板" field="template_id" rules={[{ required: true, message: '请选择 Web 蜜罐模板' }]}><Select showSearch placeholder="选择模板" options={(templates.data?.items || []).map((item: any) => ({ label: `${item.name} · v${item.version}`, value: item.id }))} /></Form.Item>}
        <Form.Item label="实例名称" field="name" rules={[{ required: true, message: '请输入实例名称' }]}><Input placeholder="例如：办公网 Tomcat 入口" /></Form.Item>
        <Form.Item label="监听端口" field="port" rules={[{ required: true, message: '请输入监听端口' }]} extra={selectedNodeID === BUILTIN_NODE_ID && selectedService && isBrowserService(selectedService.code) ? '内置节点自动选择 20000–20099 可访问空闲端口。' : undefined}><InputNumber min={1} max={65535} style={{ width: '100%' }} /></Form.Item>
        {selectedDeploySchema.length > 0 && (
          <details className="pot-advanced-group">
            <summary>启动参数 ({selectedDeploySchema.length} 项)</summary>
            <div className="pot-advanced-body">
              {selectedDeploySchema.map((param) => {
                if (param.type === 'boolean') {
                  return (
                    <Form.Item key={param.key} label={param.label} field={`env.${param.key}`} triggerPropName="checked" extra={param.description}>
                      <Switch />
                    </Form.Item>
                  );
                }
                if (param.type === 'number') {
                  return (
                    <Form.Item key={param.key} label={param.label} field={`env.${param.key}`} extra={param.description}>
                      <InputNumber style={{ width: '100%' }} />
                    </Form.Item>
                  );
                }
                if (param.type === 'select' && Array.isArray(param.options)) {
                  return (
                    <Form.Item key={param.key} label={param.label} field={`env.${param.key}`} extra={param.description}>
                      <Select options={param.options.map((opt) => ({ value: opt, label: opt }))} />
                    </Form.Item>
                  );
                }
                return (
                  <Form.Item key={param.key} label={param.label} field={`env.${param.key}`} extra={param.description}>
                    {param.secret ? <Input.Password placeholder="敏感参数留空使用安全占位" /> : <Input />}
                  </Form.Item>
                );
              })}
            </div>
          </details>
        )}
      </Form>
    </Modal>

    <Drawer
      width={960}
      style={{ maxWidth: '100vw' }}
      title="网页门户克隆"
      visible={bundlesOpen}
      footer={null}
      onCancel={() => setBundlesOpen(false)}
      unmountOnExit
    >
      <WebBundlePanel onCloseDrawer={() => setBundlesOpen(false)} />
    </Drawer>
  </>;
}

function Detail({ label, value }: { label: string; value: string }) {
  return <div className="detail-row"><Typography.Text type="secondary">{label}</Typography.Text><Typography.Text>{value || '—'}</Typography.Text></div>;
}
