import { useState } from 'react';
import { Button, Form, Input, Message, Modal, Popconfirm, Select, Space, Switch, Tabs, Tag, Typography } from '@arco-design/web-react';
import { IconDelete, IconPlus } from '@arco-design/web-react/icon';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import PageHeader from '../components/PageHeader';
import AssetMarkers from '../components/AssetMarkers';
import CanaryBreadcrumbsPanel, { CANARY_TEMPLATE_FORMATS, CANARY_TOKEN_KINDS } from '../components/CanaryBreadcrumbsPanel';
import { LoadError, NodeAssetList, useNodeAssets } from './NodeAssets';

const typeName: Record<string, string> = {
  credential: '凭据蜜饵',
  file: '文件蜜饵',
  network: '网络蜜饵',
  env: '环境变量 (.env)',
  ssh_config: 'SSH 配置 (ssh_config)',
  kubeconfig: 'K8s 凭据 (kubeconfig)',
  git_credentials: 'Git 凭据 (.git-credentials)',
  db_profile: '数据库连接配置',
  rdp_profile: 'RDP 远程桌面配置',
};
const statusName: Record<string, string> = {
  pending: '等待节点同步', monitoring: '监控中', passive: '被动关联', stopped: '已停止', error: '部署失败',
};
const statusColor: Record<string, string> = { pending: 'orange', monitoring: 'green', passive: 'arcoblue', stopped: 'gray', error: 'red' };

function defaultToken() {
  return `honeynet-${crypto.randomUUID().replaceAll('-', '')}`;
}

function defaultPath(os?: string, type = 'file') {
  const preset = CANARY_TEMPLATE_FORMATS.find((item) => item.value === type);
  if (preset) {
    if (os === 'windows' && type !== 'rdp_profile') return `C:\\ProgramData\\Honeynet\\decoys\\${type}.txt`;
    return preset.defaultPath;
  }
  return os === 'windows' ? 'C:\\ProgramData\\Honeynet\\decoys\\quarterly-report.txt' : '/var/lib/honeynet/decoys/quarterly-report.txt';
}

function DecoyStatus({ row }: { row: any }) {
  return <div>
    <Tag color={statusColor[row.actual_status] || 'gray'}>{statusName[row.actual_status] || row.actual_status || '未知'}</Tag>
    {row.last_error && <><br/><Typography.Text type="error">{row.last_error}</Typography.Text></>}
  </div>;
}

function DecoyTarget({ row }: { row: any }) {
  return <Typography.Text code>{row.managed_path || row.config?.path || row.config?.token || '—'}</Typography.Text>;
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
  const [form] = Form.useForm();
  const canaryEnabled = Form.useWatch('canary_enabled', form) === true;
  const assets = useNodeAssets('decoys', visible);
  const { canManage, nodeSelect, options, focusID, target, refresh } = assets;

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
      if (canaryEnabled) Message.success('蜜饵与染色信标已创建并等待节点同步');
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
  const open = () => {
    if (!canManage || (focusID && !target)) return;
    setSelectedType('file');
    form.setFieldsValue({
      name: '', node_id: target?.id, type: 'file', path: defaultPath(target?.os, 'file'),
      marker: 'honeynet-decoy', content: '', mode: '0644', create_parent: true, monitor_existing: false,
      username: 'backup_service', password: `Backup-${Date.now()}`, token: defaultToken(), description: '',
      canary_enabled: false, target_pot_id: undefined, canary_token_kind: 'db_password', canary_username: '',
    });
    setVisible(true);
  };
  const enabled = (row: any) => canManage
    ? <Switch size="small" aria-label={`启用${row.name}`} checked={row.status === 'enabled'} onChange={(value) => toggle(row, value)} />
    : <span>{row.status === 'enabled' ? '已启用' : '已禁用'}</span>;
  const removeButton = (row: any) => <Popconfirm title="确认删除该蜜饵？Agent 创建且未被修改的文件会被清理。" onOk={() => remove.mutate(row.id)}>
    <Button type="text" status="danger" aria-label="删除蜜饵" icon={<IconDelete/>}/>
  </Popconfirm>;
  const columns: any[] = [
    { title: '蜜饵名称', dataIndex: 'name', render: (value: string, record: any) => <div>
      <Typography.Text bold>{value}</Typography.Text><br/>
      <Space size={4} wrap>
        <Tag color="purple">{typeName[record.type] || record.type}</Tag>
        {record.breadcrumb_id && <Tag size="small" color="gold">染色联动</Tag>}
      </Space>
    </div> },
    { title: '部署节点', render: (_: unknown, record: any) => record.node?.name || record.node_id },
    { title: '部署目标', width: 255, render: (_: unknown, row: any) => <DecoyTarget row={row} /> },
    { title: '运行状态', render: (_: unknown, row: any) => <DecoyStatus row={row} /> },
    { title: '命中', width: 178, render: (_: unknown, record: any) => <div><Typography.Text bold>{record.hit_count ?? '—'}</Typography.Text><br/><Typography.Text type="secondary">{record.last_hit_at ? formatTime(record.last_hit_at) : record.hit_count === 0 ? '尚未命中' : '时间未知'}</Typography.Text></div> },
    { title: '创建时间', width: 178, dataIndex: 'created_at', render: formatTime },
    { title: '启用', width: 90, render: (_: unknown, row: any) => enabled(row) },
    ...(canManage ? [{ title: '操作', width: 75, render: (_: unknown, row: any) => removeButton(row) }] : []),
  ];
  return <>
    <PageHeader title="蜜饵管理" description="核对文件、凭据、网络蜜饵与染色信标失陷溯源链路。"
      extra={<Space wrap><AssetMarkers />{activeTab === 'decoys' && canManage && <Button type="primary" icon={<IconPlus/>} disabled={Boolean(focusID && !target)} onClick={open}>创建蜜饵</Button>}</Space>} />
    <Tabs activeTab={activeTab} onChange={changeTab} className="view-tabs">
      <Tabs.TabPane key="decoys" title="主机与网络蜜饵" />
      <Tabs.TabPane key="canary" title="染色凭据与失陷溯源" />
    </Tabs>
    {activeTab === 'canary' ? <CanaryBreadcrumbsPanel canManage={canManage} /> : <>
      <NodeAssetList assets={assets} columns={columns} width={1080} mobileRow={(row) => <>
        <div className="node-asset-line"><Typography.Text bold>{row.name}</Typography.Text><DecoyStatus row={row} /></div>
        <div>{typeName[row.type] || row.type}{row.breadcrumb_id ? ' · 染色联动' : ''} · {row.node?.name || row.node_id}</div>
        <DecoyTarget row={row} />
        <div>命中 {row.hit_count ?? '—'} 次{row.last_hit_at && ` · 最近 ${formatTime(row.last_hit_at)}`}</div>
        <div className="node-asset-line"><Typography.Text type="secondary">{formatTime(row.created_at)} 创建</Typography.Text>
          <Space>{enabled(row)}{canManage && removeButton(row)}</Space>
        </div>
      </>} />
    </>}
    <Modal title="创建蜜饵" visible={visible && canManage} style={{ width: 680 }} onCancel={() => setVisible(false)} onOk={() => form.validate().then(create.mutate)} confirmLoading={create.isPending}>
      <Form form={form} layout="vertical">
        {options.isError && <LoadError message="节点选项暂不可用。" retry={() => options.refetch()} />}
        <Form.Item label="蜜饵名称" field="name" rules={[{ required: true }]}><Input placeholder="例如：生产数据库备份凭据" /></Form.Item>
        <Form.Item label="部署节点" field="node_id" rules={[{ required: true }]}>
          <Select {...nodeSelect} onChange={(id) => form.setFieldValue('path', defaultPath(nodeSelect.onChange(id)?.os, selectedType))} />
        </Form.Item>
        <Form.Item label="蜜饵类型" field="type" rules={[{ required: true }]}>
          <Select
            onChange={(value) => {
              setSelectedType(value);
              const nodeOS = options.data?.items?.find((n: any) => n.id === form.getFieldValue('node_id'))?.os;
              if (value !== 'network') {
                form.setFieldValue('mode', value === 'file' ? '0644' : '0600');
                form.setFieldValue('path', defaultPath(nodeOS, value));
                const preset = CANARY_TEMPLATE_FORMATS.find((item) => item.value === value);
                if (preset) {
                  form.setFieldValue('canary_enabled', true);
                  form.setFieldValue('canary_token_kind', preset.defaultKind);
                }
              }
            }}
            options={Object.entries(typeName).map(([value, label]) => ({ value, label }))}
          />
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
          <Form.Item label="自定义内容（可选）" field="content" extra="留空时根据蜜饵类型生成带唯一标记的安全内容"><Input.TextArea autoSize={{ minRows: 4, maxRows: 8 }} /></Form.Item>
          <Space size={16} style={{ width: '100%' }}>
            <Form.Item label="文件权限" field="mode" rules={[{ required: true }]} style={{ width: 180 }}><Select options={['0400', '0440', '0600', '0640', '0644'].map((value) => ({ value, label: value }))} /></Form.Item>
            <Form.Item label="自动创建父目录" field="create_parent" triggerPropName="checked"><Switch /></Form.Item>
            <Form.Item label="仅监控已有文件" field="monitor_existing" triggerPropName="checked" extra="不会修改或删除已有文件"><Switch /></Form.Item>
          </Space>
          <Form.Item label="启用染色凭据联动（Canary）" field="canary_enabled" triggerPropName="checked" extra="开启后自动生成高熵唯一信标并关联攻击者横向命中溯源">
            <Switch />
          </Form.Item>
          {canaryEnabled && <div className="canary-pair">
            <Form.Item label="诱捕目标蜜罐（可选）" field="target_pot_id">
              <Select allowClear showSearch placeholder="选择目标蜜罐实例" options={(pots.data?.items || []).map((p: any) => ({ label: `${p.name} (${p.service_code}:${p.port})`, value: p.id }))} />
            </Form.Item>
            <Form.Item label="染色凭据类型" field="canary_token_kind">
              <Select options={CANARY_TOKEN_KINDS} />
            </Form.Item>
            <Form.Item label="染色伪账号（可选）" field="canary_username">
              <Input placeholder="留空自动生成" />
            </Form.Item>
          </div>}
        </>}
      </Form>
    </Modal>
  </>;
}
