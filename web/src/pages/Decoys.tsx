import { useMemo, useState } from 'react';
import { Button, Form, Input, Message, Modal, Popconfirm, Select, Space, Switch, Tabs, Tag, Tooltip, Typography } from '@arco-design/web-react';
import { IconCopy, IconDelete, IconDownload, IconPlus } from '@arco-design/web-react/icon';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { api, blobErrorMessage, errorMessage, formatTime } from '../api';
import PageHeader from '../components/PageHeader';
import AssetMarkers from '../components/AssetMarkers';
import CanaryBreadcrumbsPanel, {
  CANARY_TOKEN_KINDS,
  downloadCanaryDocx,
  templateDefaultPath,
  useDecoyTemplates,
} from '../components/CanaryBreadcrumbsPanel';
import { DECOY_TEMPLATE_CATEGORIES, type DecoyTemplateMeta } from '../evolution';
import { copyText } from '../presentation';
import { LoadError, NodeAssetList, useNodeAssets } from './NodeAssets';

const baseTypeName: Record<string, string> = {
  credential: '凭据诱饵',
  file: '文件诱饵',
  network: '网络诱饵',
  env: '环境变量 (.env)',
  ssh_config: 'SSH 配置',
  kubeconfig: 'K8s 凭据',
  git_credentials: 'Git 凭据',
  db_profile: '数据库配置',
  rdp_profile: 'RDP 配置',
  aws_credentials: 'AWS 凭据',
  docker_config: 'Docker 配置',
  spring_application_yml: 'Spring 配置',
  shell_history: 'Shell 历史',
  npmrc: '.npmrc 凭据',
  terraform_tfstate: 'Terraform 状态',
};
const statusName: Record<string, string> = {
  pending: '等待节点同步', monitoring: '监控中', passive: '被动关联', stopped: '已停止', error: '部署失败',
};
const statusColor: Record<string, string> = { pending: 'orange', monitoring: 'green', passive: 'arcoblue', stopped: 'gray', error: 'red' };

function defaultToken() {
  return `honeynet-${crypto.randomUUID().replaceAll('-', '')}`;
}

function defaultPath(os: string | undefined, type: string, templates: DecoyTemplateMeta[]) {
  const preset = templates.find((item) => item.kind === type);
  if (preset) return templateDefaultPath(preset, os);
  return os === 'windows' ? 'C:\\ProgramData\\Honeynet\\decoys\\quarterly-report.txt' : '/var/lib/honeynet/decoys/quarterly-report.txt';
}

function DecoyStatus({ row }: { row: any }) {
  return <div>
    <Tag color={statusColor[row.actual_status] || 'gray'}>{statusName[row.actual_status] || row.actual_status || '未知'}</Tag>
    {row.last_error && <><br/><Typography.Text type="error">{row.last_error}</Typography.Text></>}
  </div>;
}

function DecoyTarget({ row }: { row: any }) {
  const value = String(row.managed_path || row.config?.path || row.config?.token || '').trim();
  if (!value) return <Typography.Text type="secondary">—</Typography.Text>;
  return (
    <div className="node-address-line">
      <Tooltip content={value} position="top">
        <Typography.Text className="node-address-value" code ellipsis>{value}</Typography.Text>
      </Tooltip>
      <Tooltip content="复制部署目标" mini>
        <Button
          className="node-address-copy"
          type="text"
          size="mini"
          icon={<IconCopy />}
          aria-label="复制部署目标"
          onClick={(event) => {
            event.stopPropagation();
            void copyText(value, '部署目标已复制');
          }}
        />
      </Tooltip>
    </div>
  );
}

function buildConfig(value: any) {
  if (value.type === 'network') {
    return { token: value.token?.trim(), description: value.description?.trim() || undefined };
  }
  const config: Record<string, unknown> = {
    path: value.path?.trim(), mode: value.mode,
    marker: value.marker?.trim() || undefined,
    content: value.content || undefined,
    create_parent: Boolean(value.create_parent),
    monitor_existing: Boolean(value.monitor_existing),
  };
  if (value.type === 'credential') {
    config.username = value.username?.trim();
    config.password = value.password?.trim();
  }
  return config;
}

export default function Decoys() {
  const [params, setParams] = useSearchParams();
  const activeTab = params.get('tab') === 'canary' ? 'canary' : 'decoys';
  const [visible, setVisible] = useState(false);
  const [selectedType, setSelectedType] = useState('file');
  const [downloadingDocxId, setDownloadingDocxId] = useState('');
  const [form] = Form.useForm();
  const canaryEnabled = Form.useWatch('canary_enabled', form) === true;
  const assets = useNodeAssets('decoys', visible);
  const { canManage, nodeSelect, options, focusID, target, refresh } = assets;
  const { templates, docxKinds } = useDecoyTemplates();

  const typeName = useMemo(() => {
    const map: Record<string, string> = { ...baseTypeName };
    for (const tpl of templates) {
      if (!map[tpl.kind]) map[tpl.kind] = tpl.label;
    }
    return map;
  }, [templates]);

  const groupedTemplates = useMemo(() => {
    return DECOY_TEMPLATE_CATEGORIES.map((cat) => ({
      ...cat,
      items: templates.filter((t) => t.category === cat.value),
    })).filter((g) => g.items.length > 0);
  }, [templates]);

  const pots = useQuery<any>({
    queryKey: ['pots', 'decoy-canary-options'],
    queryFn: ({ signal }) => api.get('/pots', { params: { page_size: 200 }, signal }),
    enabled: canManage && visible && canaryEnabled,
  });

  const changeTab = (next: string) => {
    const updated = new URLSearchParams(params);
    if (next === 'canary') updated.set('tab', 'canary');
    else updated.delete('tab');
    setParams(updated, { replace: true });
  };

  const create = useMutation({
    mutationFn: (value: any) => api.post('/decoys', {
      node_id: value.node_id,
      name: value.name,
      type: value.type,
      status: 'enabled',
      config: buildConfig(value),
      ...(value.canary_enabled ? {
        canary_enabled: true,
        target_pot_id: value.target_pot_id || undefined,
        canary_token_kind: value.canary_token_kind || undefined,
        canary_username: value.canary_username?.trim() || undefined,
      } : {}),
    }),
    onSuccess: () => {
      setVisible(false);
      form.resetFields();
      refresh();
      if (canaryEnabled) Message.success('诱饵与追踪令牌已创建并等待节点同步');
    },
    onError: (error) => Message.error(errorMessage(error)),
  });
  const toggle = async (item: any, enabled: boolean) => {
    try {
      await api.put(`/decoys/${item.id}`, { status: enabled ? 'enabled' : 'disabled' });
      refresh();
    } catch (error) {
      Message.error(errorMessage(error));
    }
  };
  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/decoys/${id}`),
    onSuccess: refresh,
    onError: (error) => Message.error(errorMessage(error)),
  });
  const open = (preset?: DecoyTemplateMeta) => {
    if (!canManage || (focusID && !target)) return;
    const initialType = preset?.kind || 'file';
    setSelectedType(initialType);
    form.setFieldsValue({
      name: preset ? `${preset.label} 诱饵` : '',
      node_id: target?.id,
      type: initialType,
      path: defaultPath(target?.os, initialType, templates),
      marker: 'honeynet-decoy', content: '', mode: preset ? '0600' : '0644', create_parent: true, monitor_existing: false,
      username: 'backup_service', password: `Backup-${Date.now()}`, token: defaultToken(), description: '',
      canary_enabled: Boolean(preset), target_pot_id: undefined, canary_token_kind: preset?.token_kind || 'db_password', canary_username: '',
    });
    setVisible(true);
  };
  const handleRowDocx = async (row: any) => {
    if (!row?.breadcrumb_id || downloadingDocxId) return;
    setDownloadingDocxId(row.breadcrumb_id);
    try {
      await downloadCanaryDocx(row.breadcrumb_id, row.name || row.breadcrumb_id);
      Message.success('已导出诱饵文档 (.docx)');
    } catch (error) {
      Message.error(await blobErrorMessage(error));
    } finally {
      setDownloadingDocxId('');
    }
  };
  const enabled = (row: any) => canManage
    ? <Switch size="small" aria-label={`启用${row.name}`} checked={row.status === 'enabled'} onChange={(value) => toggle(row, value)} />
    : <span>{row.status === 'enabled' ? '已启用' : '已禁用'}</span>;
  const rowActions = (row: any) => {
    const docxReady = canManage && Boolean(row.breadcrumb_id) && (row.supports_docx === true || (row.supports_docx !== false && docxKinds.has(row.type)));
    return (
      <Space size={4}>
        {docxReady && (
          <Tooltip content="下载 .docx 诱饵文档">
            <Button
              size="mini"
              type="text"
              icon={<IconDownload />}
              loading={downloadingDocxId === row.breadcrumb_id}
              onClick={() => void handleRowDocx(row)}
            >
              .docx
            </Button>
          </Tooltip>
        )}
        {canManage && (
          <Popconfirm title="确认删除该诱饵？Agent 创建且未被修改的文件会被清理。" onOk={() => remove.mutate(row.id)}>
            <Button type="text" status="danger" aria-label="删除诱饵" icon={<IconDelete/>}/>
          </Popconfirm>
        )}
      </Space>
    );
  };
  const columns: any[] = [
    { title: '诱饵名称', dataIndex: 'name', width: 205, render: (value: string, record: any) => <div className="entity-cell">
      <Typography.Text bold>{value}</Typography.Text>
      <Space size={4} wrap>
        <Tag className="decoy-type-tag" color="purple">{typeName[record.type] || record.type}</Tag>
        {record.breadcrumb_id && <Tag size="small" color="gold">含追踪令牌</Tag>}
      </Space>
    </div> },
    { title: '部署节点', width: 128, render: (_: unknown, record: any) => record.node?.name || record.node_id },
    { title: '部署目标', width: 245, render: (_: unknown, row: any) => <DecoyTarget row={row} /> },
    { title: '运行状态', width: 118, render: (_: unknown, row: any) => <DecoyStatus row={row} /> },
    { title: '命中', width: 170, render: (_: unknown, record: any) => <div><Typography.Text bold>{record.hit_count ?? '—'}</Typography.Text><br/><Typography.Text type="secondary">{record.last_hit_at ? formatTime(record.last_hit_at) : record.hit_count === 0 ? '尚未命中' : '时间未知'}</Typography.Text></div> },
    { title: '创建时间', width: 170, dataIndex: 'created_at', render: formatTime },
    { title: '启用', width: 84, render: (_: unknown, row: any) => enabled(row) },
    ...(canManage ? [{ title: '操作', width: 120, render: (_: unknown, row: any) => rowActions(row) }] : []),
  ];
  return <>
    <PageHeader title="诱饵管理" description="在主机或文档中投放假凭据与假文件，通过追踪令牌定位泄露源节点。"
      extra={<Space wrap><AssetMarkers />{canManage && <Button type="primary" icon={<IconPlus/>} disabled={Boolean(focusID && !target)} onClick={() => open()}>创建诱饵</Button>}</Space>} />
    <Tabs activeTab={activeTab} onChange={changeTab} className="view-tabs">
      <Tabs.TabPane key="decoys" title="主机与网络诱饵" />
      <Tabs.TabPane key="canary" title={activeTab === 'canary' ? '追踪令牌与溯源' : <span data-tour="decoys-canary">追踪令牌与溯源</span>} />
    </Tabs>
    {activeTab === 'canary' ? (
      <div data-tour="decoys-canary">
        <CanaryBreadcrumbsPanel canManage={canManage} />
      </div>
    ) : <>
      <NodeAssetList
        assets={assets}
        columns={columns}
        width={1240}
        emptyActions={
          <>
            {canManage && (
              <Button size="small" type="primary" icon={<IconPlus />} disabled={Boolean(focusID && !target)} onClick={() => open()}>
                创建诱饵
              </Button>
            )}
            <Button size="small" onClick={() => changeTab('canary')}>管理追踪令牌</Button>
          </>
        }
        mobileRow={(row) => <>
        <div className="node-asset-line"><Typography.Text bold>{row.name}</Typography.Text><DecoyStatus row={row} /></div>
        <div>{typeName[row.type] || row.type}{row.breadcrumb_id ? ' · 含追踪令牌' : ''} · {row.node?.name || row.node_id}</div>
        <DecoyTarget row={row} />
        <div>命中 {row.hit_count ?? '—'} 次{row.last_hit_at && ` · 最近 ${formatTime(row.last_hit_at)}`}</div>
        <div className="node-asset-line"><Typography.Text type="secondary">{formatTime(row.created_at)} 创建</Typography.Text>
          <Space>{enabled(row)}{rowActions(row)}</Space>
        </div>
      </>} />

      <section className="decoy-templates-panel" aria-label="诱饵模板库">
        <div className="decoy-templates-head">
          <div>
            <Typography.Title heading={6} style={{ margin: 0 }}>诱饵模板库（{templates.length} 类）</Typography.Title>
            <Typography.Text type="secondary">
              覆盖端点凭据、云凭据与配置、研发工具配置及远程桌面与命令历史，支持自动关联追踪令牌并导出 .docx 诱饵文档。
            </Typography.Text>
          </div>
          <Button size="small" type="outline" onClick={() => changeTab('canary')}>管理追踪令牌</Button>
        </div>
        <div className="decoy-template-groups">
          {groupedTemplates.map((group) => (
            <div key={group.value} className="decoy-template-group">
              <div className="decoy-template-group-head">
                <div>
                  <strong>{group.label}</strong>
                </div>
                <Tag size="small" color="arcoblue">{group.items.length} 类</Tag>
              </div>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>{group.description}</Typography.Text>
              <div className="decoy-template-list">
                {group.items.map((tpl) => (
                  <div key={tpl.kind} className="decoy-template-item">
                    <div className="decoy-template-item-top">
                      <div>
                        <Typography.Text bold>{tpl.label}</Typography.Text>
                        <Typography.Text code style={{ marginLeft: 6 }}>{tpl.default_filename}</Typography.Text>
                      </div>
                      {canManage && (
                        <Button size="mini" type="outline" disabled={Boolean(focusID && !target)} onClick={() => open(tpl)}>
                          使用模板
                        </Button>
                      )}
                    </div>
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>{tpl.description}</Typography.Text>
                    <Space size={4} wrap>
                      <Tag size="small" color="purple">{tpl.token_kind}</Tag>
                      {tpl.supports_docx && <Tag size="small" color="cyan">支持 .docx</Tag>}
                    </Space>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </section>
    </>}
    <Modal title="创建诱饵" visible={visible && canManage} style={{ width: 680 }} onCancel={() => setVisible(false)} onOk={() => form.validate().then(create.mutate)} confirmLoading={create.isPending}>
      <Form form={form} layout="vertical">
        {options.isError && <LoadError message="节点选项暂不可用。" retry={() => options.refetch()} />}
        <Form.Item label="诱饵名称" field="name" rules={[{ required: true }]}><Input placeholder="例如：生产数据库备份凭据" /></Form.Item>
        <Form.Item label="部署节点" field="node_id" rules={[{ required: true }]}>
          <Select {...nodeSelect} onChange={(id) => form.setFieldValue('path', defaultPath(nodeSelect.onChange(id)?.os, selectedType, templates))} />
        </Form.Item>
        <Form.Item label="诱饵类型" field="type" rules={[{ required: true }]}>
          <Select
            showSearch
            onChange={(value) => {
              setSelectedType(value);
              const nodeOS = options.data?.items?.find((n: any) => n.id === form.getFieldValue('node_id'))?.os;
              if (value !== 'network') {
                form.setFieldValue('mode', value === 'file' ? '0644' : '0600');
                form.setFieldValue('path', defaultPath(nodeOS, value, templates));
                const preset = templates.find((item) => item.kind === value);
                if (preset) {
                  form.setFieldValue('canary_enabled', true);
                  form.setFieldValue('canary_token_kind', preset.token_kind);
                }
              }
            }}
          >
            <Select.OptGroup label="基础诱饵">
              {['credential', 'file', 'network'].map((value) => (
                <Select.Option key={value} value={value}>{baseTypeName[value]}</Select.Option>
              ))}
            </Select.OptGroup>
            {groupedTemplates.map((group) => (
              <Select.OptGroup key={group.value} label={group.label}>
                {group.items.map((tpl) => (
                  <Select.Option key={tpl.kind} value={tpl.kind}>
                    {tpl.label} ({tpl.default_filename}){tpl.supports_docx ? ' · 支持 .docx' : ''}
                  </Select.Option>
                ))}
              </Select.OptGroup>
            ))}
          </Select>
        </Form.Item>
        {selectedType === 'network' ? <>
          <Form.Item label="唯一关联 Token" field="token" rules={[{ required: true }]} extra="将该 Token 嵌入虚假 URL、连接串或文档；它出现在节点攻击事件中时自动产生 decoy.network 高危事件"><Input /></Form.Item>
          <Form.Item label="投放说明" field="description"><Input.TextArea placeholder="例如：嵌入共享目录中的数据库连接说明" autoSize={{ minRows: 3, maxRows: 5 }} /></Form.Item>
        </> : <>
          <Form.Item label="节点绝对路径" field="path" rules={[{ required: true }]} extra="默认绝不覆盖已有文件；Agent 创建的文件会记录所有权"><Input /></Form.Item>
          {selectedType === 'credential' && <Space size={16} style={{ width: '100%' }}>
            <Form.Item label="伪用户名" field="username" rules={[{ required: true }]} style={{ flex: 1 }}><Input /></Form.Item>
            <Form.Item label="伪密码" field="password" rules={[{ required: true }]} style={{ flex: 1 }}><Input /></Form.Item>
          </Space>}
          <Form.Item label="自定义内容（可选）" field="content" extra="留空时根据诱饵类型生成带唯一标记的安全内容"><Input.TextArea autoSize={{ minRows: 4, maxRows: 8 }} /></Form.Item>
          <Space size={16} style={{ width: '100%' }}>
            <Form.Item label="文件权限" field="mode" rules={[{ required: true }]} style={{ width: 180 }}><Select options={['0400', '0440', '0600', '0640', '0644'].map((value) => ({ value, label: value }))} /></Form.Item>
            <Form.Item label="自动创建父目录" field="create_parent" triggerPropName="checked"><Switch /></Form.Item>
            <Form.Item label="仅监控已有文件" field="monitor_existing" triggerPropName="checked" extra="不会修改或删除已有文件"><Switch /></Form.Item>
          </Space>
          <Form.Item label="启用追踪令牌" field="canary_enabled" triggerPropName="checked" extra="开启后自动生成唯一追踪令牌，用于定位凭据泄露源与横向访问">
            <Switch />
          </Form.Item>
          {canaryEnabled && <div className="canary-pair">
            <Form.Item label="关联目标蜜罐（可选）" field="target_pot_id">
              <Select allowClear showSearch placeholder="选择目标蜜罐实例" options={(pots.data?.items || []).map((p: any) => ({ label: `${p.name} (${p.service_code}:${p.port})`, value: p.id }))} />
            </Form.Item>
            <Form.Item label="追踪令牌类型" field="canary_token_kind">
              <Select options={CANARY_TOKEN_KINDS} />
            </Form.Item>
            <Form.Item label="伪账号（可选）" field="canary_username">
              <Input placeholder="留空自动生成" />
            </Form.Item>
          </div>}
        </>}
      </Form>
    </Modal>
  </>;
}
