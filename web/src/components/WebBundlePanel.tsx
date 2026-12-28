import { useEffect, useMemo, useState } from 'react';
import {
  Alert, Button, Empty, Form, Input, InputNumber, Message, Modal, Popconfirm, Select, Space, Spin, Switch, Table, Tag, Tooltip, Typography,
} from '@arco-design/web-react';
import { IconDelete, IconEdit, IconEye, IconLaunch, IconLink, IconRefresh, IconUpload } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import { parseAddressTokens, useNetworkDomains } from '../domains';
import {
  extractBundleCaptureFields, extractBundleErrorProfile, formatBytes, type WebBundle,
} from '../evolution';
import { useAuth } from '../store';
import './web-bundle.css';

function parseCSVList(raw?: string): string[] {
  if (!raw?.trim()) return [];
  return Array.from(new Set(raw.split(/[\n,，]+/).map((item) => item.trim()).filter(Boolean)));
}

type PreviewTicketState = {
  bundle: WebBundle;
  preview_url: string;
  expires_at?: string;
};

export default function WebBundlePanel({ onCloseDrawer }: { onCloseDrawer?: () => void }) {
  const role = useAuth((state) => state.user?.role);
  const isAdmin = role === 'admin';
  const canOperate = isAdmin || role === 'operator';
  const client = useQueryClient();
  const navigate = useNavigate();
  const { domains, domainMap, hasMultiDomain, options: domainOptions } = useNetworkDomains();

  const [keyword, setKeyword] = useState('');
  const [cloneVisible, setCloneVisible] = useState(false);
  const [importVisible, setImportVisible] = useState(false);
  const [importName, setImportName] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [previewState, setPreviewState] = useState<PreviewTicketState | null>(null);
  const [previewKey, setPreviewKey] = useState(0);
  const [editingBundle, setEditingBundle] = useState<WebBundle | null>(null);
  const [cloneForm] = Form.useForm();
  const [editForm] = Form.useForm();

  const query = useQuery<{ items: WebBundle[]; total: number }>({
    queryKey: ['web-bundles', keyword],
    queryFn: ({ signal }) => api.get('/web-bundles', { params: { q: keyword.trim() || undefined, page_size: 100 }, signal }),
  });

  const cloneMutation = useMutation({
    mutationFn: async () => {
      const v = await cloneForm.validate();
      return api.post<unknown, WebBundle>('/web-bundles:clone-url', {
        name: v.name?.trim() || undefined,
        url: v.url.trim(),
        allowed_cidrs: parseAddressTokens(v.allowed_cidrs),
        allow_same_origin_scripts: v.allow_same_origin_scripts === true,
      }, { timeout: 25_000 });
    },
    onSuccess: (bundle) => {
      Message.success(`克隆页面包「${bundle.name}」生成完成（${bundle.file_count} 项资源）`);
      setCloneVisible(false);
      cloneForm.resetFields();
      void client.invalidateQueries({ queryKey: ['web-bundles'] });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const importMutation = useMutation({
    mutationFn: async () => {
      if (!selectedFile) throw new Error('请选择 .zip 或 .har 归档文件');
      const formData = new FormData();
      formData.append('file', selectedFile);
      if (importName.trim()) formData.append('name', importName.trim());
      return api.post<unknown, WebBundle>('/web-bundles:import-archive', formData, { timeout: 30_000 });
    },
    onSuccess: (bundle) => {
      Message.success(`克隆页面包「${bundle.name}」离线导入并通过安全校验`);
      setImportVisible(false);
      setImportName('');
      setSelectedFile(null);
      void client.invalidateQueries({ queryKey: ['web-bundles'] });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const previewMutation = useMutation({
    mutationFn: (bundle: WebBundle) => api.post<unknown, { preview_url: string; expires_at?: string }>(
      `/web-bundles/${encodeURIComponent(bundle.id)}/preview-ticket`,
    ),
    onSuccess: (res, bundle) => {
      if (!res?.preview_url) {
        Message.error('未获取到沙箱预览票据');
        return;
      }
      setPreviewKey((k) => k + 1);
      setPreviewState({ bundle, preview_url: res.preview_url, expires_at: res.expires_at });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const patchMutation = useMutation({
    mutationFn: async () => {
      if (!editingBundle) throw new Error('未选择克隆页面包');
      const v = await editForm.validate();
      const usernameFields = parseCSVList(v.username_fields);
      const passwordFields = parseCSVList(v.password_fields);
      const tokenFields = parseCSVList(v.token_fields);
      const explicitCapture = parseCSVList(v.capture_fields);
      const captureFields = explicitCapture.length > 0
        ? explicitCapture
        : Array.from(new Set([...usernameFields, ...passwordFields, ...tokenFields]));
      const capturePayload = {
        action_path: String(v.action_path || '').trim() || undefined,
        method: String(v.method || 'POST').trim().toUpperCase(),
        username_fields: usernameFields,
        password_fields: passwordFields,
        token_fields: tokenFields,
        capture_fields: captureFields,
        json_login_endpoints: parseCSVList(v.json_login_endpoints),
      };
      const hasErrorProfile = v.error_status_code || v.error_content_type?.trim() || v.error_language?.trim() || v.error_body?.trim();
      const errorProfilePayload = hasErrorProfile ? {
        status_code: v.error_status_code ? Number(v.error_status_code) : 401,
        content_type: String(v.error_content_type || '').trim() || 'application/json; charset=utf-8',
        language: String(v.error_language || '').trim() || undefined,
        body: String(v.error_body || ''),
      } : undefined;
      return api.patch<unknown, WebBundle>(
        `/web-bundles/${encodeURIComponent(editingBundle.id)}`,
        {
          capture_fields: capturePayload,
          ...(errorProfilePayload ? { error_profile: errorProfilePayload } : {}),
        },
      );
    },
    onSuccess: () => {
      Message.success('克隆页面包捕获字段与错误响应配置已更新');
      setEditingBundle(null);
      editForm.resetFields();
      void client.invalidateQueries({ queryKey: ['web-bundles'] });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const removeMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/web-bundles/${encodeURIComponent(id)}`),
    onSuccess: () => {
      Message.success('克隆页面包已删除');
      void client.invalidateQueries({ queryKey: ['web-bundles'] });
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  const openEditModal = (row: WebBundle) => {
    const cap = extractBundleCaptureFields(row.capture_fields);
    const errProfile = extractBundleErrorProfile(row.error_profile);
    editForm.setFieldsValue({
      action_path: cap.actionPath || '',
      method: cap.method || 'POST',
      username_fields: cap.usernameFields.join(', '),
      password_fields: cap.passwordFields.join(', '),
      token_fields: cap.tokenFields.join(', '),
      capture_fields: cap.fields.join(', '),
      json_login_endpoints: cap.jsonEndpoints.join(', '),
      error_status_code: errProfile?.status_code ?? undefined,
      error_content_type: errProfile?.content_type || '',
      error_language: errProfile?.language || '',
      error_body: errProfile?.body || '',
    });
    setEditingBundle(row);
  };

  const items = query.data?.items || [];

  const columns: any[] = [
    {
      title: '页面包名称 / 来源',
      width: 240,
      render: (_: unknown, row: WebBundle) => (
        <div className="entity-cell">
          <Typography.Text bold>{row.name}</Typography.Text>
          <Typography.Text type="secondary" ellipsis={{ showTooltip: true }}>
            {row.source_url || '离线 HAR/ZIP 导入'}
          </Typography.Text>
        </div>
      ),
    },
    {
      title: '文件摘要 / 站点图标',
      width: 220,
      render: (_: unknown, row: WebBundle) => (
        <div className="entity-cell">
          <Tooltip content={row.sha256}>
            <Typography.Text code copyable={{ text: row.sha256 }}>
              {row.sha256.slice(0, 14)}…
            </Typography.Text>
          </Tooltip>
          <Space size={4} wrap>
            <Tag size="small" color={row.favicon_mmh3 ? 'arcoblue' : 'gray'}>
              站点图标指纹: {row.favicon_mmh3 ?? 0}
            </Tag>
          </Space>
        </div>
      ),
    },
    {
      title: '资源规模',
      width: 135,
      render: (_: unknown, row: WebBundle) => (
        <div className="entity-cell">
          <span><strong>{row.file_count}</strong> 项文件</span>
          <Typography.Text type="secondary">{formatBytes(row.total_bytes)}</Typography.Text>
        </div>
      ),
    },
    {
      title: '凭据捕获字段',
      render: (_: unknown, row: WebBundle) => {
        const cap = extractBundleCaptureFields(row.capture_fields);
        const errProfile = extractBundleErrorProfile(row.error_profile);
        return (
          <div className="entity-cell">
            <Space size={4} wrap>
              {cap.actionPath && <Tag size="small" color="cyan">{cap.method} {cap.actionPath}</Tag>}
              {cap.fields.map((field) => (
                <Tag key={field} size="small" color="arcoblue">{field}</Tag>
              ))}
              {cap.fields.length === 0 && <Typography.Text type="secondary">静态展示页面</Typography.Text>}
            </Space>
            {errProfile?.status_code && (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                错误响应：HTTP {errProfile.status_code} · {errProfile.content_type || 'text/html'}
              </Typography.Text>
            )}
          </div>
        );
      },
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      width: 165,
      render: formatTime,
    },
    {
      title: '操作',
      width: 260,
      fixed: 'right',
      render: (_: unknown, row: WebBundle) => (
        <Space size={4}>
          <Button
            size="small"
            type="text"
            icon={<IconEye />}
            loading={previewMutation.isPending && previewMutation.variables?.id === row.id}
            onClick={() => previewMutation.mutate(row)}
          >
            预览
          </Button>
          {canOperate && (
            <Button
              size="small"
              type="text"
              icon={<IconEdit />}
              onClick={() => openEditModal(row)}
            >
              编辑
            </Button>
          )}
          {canOperate && (
            <Button
              size="small"
              type="text"
              icon={<IconLaunch />}
              onClick={() => {
                onCloseDrawer?.();
                navigate(`/pots?service_code=web-template&web_bundle_sha256=${encodeURIComponent(row.sha256)}`);
              }}
            >
              部署
            </Button>
          )}
          {isAdmin && (
            <Popconfirm title={`确认删除克隆页面包「${row.name}」？`} onOk={() => removeMutation.mutate(row.id)}>
              <Button size="small" type="text" status="danger" aria-label="删除页面包" icon={<IconDelete />} />
            </Popconfirm>
          )}
        </Space>
      ),
    },
  ];

  return (
    <div className="web-bundle-panel">
      <div className="filter-bar">
        <Space wrap>
          <Input
            allowClear
            style={{ width: 260 }}
            placeholder="搜索页面包名称、来源地址或摘要"
            value={keyword}
            onChange={setKeyword}
          />
          <Button icon={<IconRefresh />} loading={query.isFetching} onClick={() => void query.refetch()}>
            刷新
          </Button>
        </Space>
        <Space wrap>
          {canOperate && (
            <Button icon={<IconUpload />} onClick={() => setImportVisible(true)}>
              导入 .zip / .har
            </Button>
          )}
          {isAdmin && (
            <Button
              type="primary"
              icon={<IconLink />}
              onClick={() => {
                cloneForm.resetFields();
                cloneForm.setFieldsValue({ allow_same_origin_scripts: false });
                setCloneVisible(true);
              }}
            >
              克隆网页地址
            </Button>
          )}
        </Space>
      </div>

      <Alert
        type="info"
        style={{ marginBottom: 12 }}
        content="输入内网登录页地址或导入离线 .har/.zip 包，自动清理外部链接并识别账号密码表单字段。"
      />

      {query.isError ? (
        <Alert type="warning" content="克隆页面包列表暂不可用，请稍后重试。" />
      ) : (
        <div className="table-panel">
          <Table
            rowKey="id"
            loading={query.isLoading}
            data={items}
            columns={columns}
            pagination={{ pageSize: 12, hideOnSinglePage: true }}
            noDataElement={
              <Empty
                description={
                  <Space direction="vertical" size={8} align="center">
                    <span>{keyword.trim() ? '没有符合筛选条件的克隆页面包' : '暂无克隆页面包'}</span>
                    <Space wrap>
                      {keyword.trim() ? (
                        <Button size="small" onClick={() => setKeyword('')}>清除筛选</Button>
                      ) : (
                        <>
                          {isAdmin && (
                            <Button
                              size="small"
                              type="primary"
                              icon={<IconLink />}
                              onClick={() => {
                                cloneForm.resetFields();
                                cloneForm.setFieldsValue({ allow_same_origin_scripts: false });
                                setCloneVisible(true);
                              }}
                            >
                              克隆网页地址
                            </Button>
                          )}
                          {canOperate && (
                            <Button size="small" icon={<IconUpload />} onClick={() => setImportVisible(true)}>
                              导入 .zip / .har
                            </Button>
                          )}
                        </>
                      )}
                    </Space>
                  </Space>
                }
              />
            }
            scroll={{ x: 1120 }}
          />
        </div>
      )}

      <Modal
        title={`沙箱预览 · ${previewState?.bundle.name || ''}`}
        visible={Boolean(previewState)}
        onCancel={() => setPreviewState(null)}
        footer={
          previewState ? (
            <Space style={{ width: '100%', justifyContent: 'space-between', flexWrap: 'wrap' }}>
              <Space size={6}>
                <Tag size="small" color="gray">sandbox=&quot;allow-scripts&quot; 独立源隔离</Tag>
                {previewState.expires_at && (
                  <Tag size="small" color="arcoblue">票据有效至 {formatTime(previewState.expires_at)}</Tag>
                )}
              </Space>
              <Space>
                <Button
                  icon={<IconRefresh />}
                  loading={previewMutation.isPending}
                  onClick={() => previewMutation.mutate(previewState.bundle)}
                >
                  刷新预览票据
                </Button>
                <Button type="primary" onClick={() => setPreviewState(null)}>关闭</Button>
              </Space>
            </Space>
          ) : null
        }
        style={{ width: 820, maxWidth: 'calc(100vw - 24px)' }}
      >
        {previewState && (
          <div className="web-preview-frame" style={{ margin: 0 }}>
            <div className="web-preview-bar">
              <div className="web-preview-chrome">
                <span className="web-preview-dots" aria-hidden="true">
                  <i style={{ background: '#f53f3f' }} />
                  <i style={{ background: '#ff7d00' }} />
                  <i style={{ background: '#00b42a' }} />
                </span>
                <div className="web-preview-url">
                  {previewState.bundle.source_url || `bundle://${previewState.bundle.name}/`}
                </div>
              </div>
              <Tag size="small" color="green">独立源能力票据</Tag>
            </div>
            <div className="web-preview-stage">
              <iframe
                key={`${previewState.bundle.id}-${previewKey}`}
                title="web-bundle-preview"
                sandbox="allow-scripts"
                referrerPolicy="no-referrer"
                src={previewState.preview_url}
                style={{ width: '100%', height: 460, border: 0, borderRadius: 6, background: '#fff', display: 'block' }}
              />
            </div>
          </div>
        )}
      </Modal>

      <Modal
        title={`编辑捕获字段与错误响应 · ${editingBundle?.name || ''}`}
        visible={Boolean(editingBundle)}
        onCancel={() => {
          setEditingBundle(null);
          editForm.resetFields();
        }}
        onOk={() => patchMutation.mutate()}
        confirmLoading={patchMutation.isPending}
        okText="保存配置"
        style={{ width: 640, maxWidth: 'calc(100vw - 24px)' }}
      >
        <Form form={editForm} layout="vertical">
          <div className="bundle-edit-pair">
            <Form.Item label="表单提交路径" field="action_path">
              <Input placeholder="/api/login" />
            </Form.Item>
            <Form.Item label="请求方法" field="method">
              <Select options={[{ label: 'POST', value: 'POST' }, { label: 'GET', value: 'GET' }, { label: 'PUT', value: 'PUT' }]} />
            </Form.Item>
          </div>
          <div className="bundle-edit-pair">
            <Form.Item label="用户名字段" field="username_fields" extra="逗号分隔">
              <Input placeholder="username, user, email" />
            </Form.Item>
            <Form.Item label="密码字段" field="password_fields" extra="逗号分隔">
              <Input placeholder="password, passwd" />
            </Form.Item>
          </div>
          <div className="bundle-edit-pair">
            <Form.Item label="令牌或验证码字段" field="token_fields" extra="逗号分隔">
              <Input placeholder="otp_code, token" />
            </Form.Item>
            <Form.Item label="全部捕获字段" field="capture_fields" extra="留空时由上方字段自动汇总">
              <Input placeholder="username, password, otp_code" />
            </Form.Item>
          </div>
          <Form.Item label="JSON 登录接口" field="json_login_endpoints" extra="逗号分隔，例如 /api/v1/login, /auth/token">
            <Input placeholder="/api/login, /auth/token" />
          </Form.Item>
          <div className="bundle-edit-pair">
            <Form.Item label="登录失败状态码" field="error_status_code">
              <InputNumber min={200} max={599} precision={0} placeholder="401" style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item label="Content-Type" field="error_content_type">
              <Input placeholder="application/json; charset=utf-8" />
            </Form.Item>
          </div>
          <Form.Item label="响应语言" field="error_language">
            <Input placeholder="zh-CN / en-US" />
          </Form.Item>
          <Form.Item label="登录失败响应内容" field="error_body">
            <Input.TextArea autoSize={{ minRows: 2, maxRows: 5 }} placeholder='{"code":401,"message":"用户名或密码错误"}' />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="在线克隆网页门户"
        visible={cloneVisible}
        onCancel={() => setCloneVisible(false)}
        onOk={() => cloneMutation.mutate()}
        confirmLoading={cloneMutation.isPending}
        okText="抓取并生成页面包"
        style={{ width: 580, maxWidth: 'calc(100vw - 24px)' }}
      >
        <Alert
          type="warning"
          style={{ marginBottom: 14 }}
          content="仅允许抓取授权内网网段内的登录页面，自动阻断本机与元数据地址及跨域跳转（上限 25 MiB / 15 秒）。"
        />
        <Form form={cloneForm} layout="vertical">
          <Form.Item label="页面包名称（可选）" field="name" extra="留空将自动从域名生成，例如 corp-sso">
            <Input placeholder="corp-sso" />
          </Form.Item>
          <Form.Item label="授权目标 URL" field="url" rules={[{ required: true, message: '请输入目标内网登录页面 URL' }]}>
            <Input placeholder="https://sso.internal.example.invalid/login" />
          </Form.Item>
          {hasMultiDomain && (
            <Form.Item label="从网络域填充允许网段（可选）" field="domain_helper">
              <Select
                allowClear
                placeholder="选择网络域自动填充 CIDR"
                options={domainOptions}
                onChange={(did) => {
                  const d = domainMap.get(did);
                  if (d?.cidrs?.length) cloneForm.setFieldValue('allowed_cidrs', d.cidrs.join(', '));
                }}
              />
            </Form.Item>
          )}
          <Form.Item
            label="授权允许的目标 CIDR（可选）"
            field="allowed_cidrs"
            extra={domains.length ? '留空时默认使用已注册网络域的 CIDR 白名单；也可逗号或换行分隔显式指定（如 10.20.0.0/16）' : '留空时默认使用已注册网络域的 CIDR 白名单；支持逗号或换行分隔'}
          >
            <Input.TextArea autoSize={{ minRows: 2, maxRows: 4 }} placeholder="留空默认使用已注册网络域 CIDR，或输入 10.20.0.0/16" />
          </Form.Item>
          <Form.Item
            label="保留同源静态 UI 脚本"
            field="allow_same_origin_scripts"
            triggerPropName="checked"
            extra="默认关闭（剥离脚本保留纯静态表单样式）；外部统计脚本与第三方外链始终强制剥离"
          >
            <Switch />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="离线导入门户归档 (.zip / .har)"
        visible={importVisible}
        onCancel={() => {
          setImportVisible(false);
          setSelectedFile(null);
          setImportName('');
        }}
        onOk={() => importMutation.mutate()}
        confirmLoading={importMutation.isPending}
        okText="校验并导入"
        okButtonProps={{ disabled: !selectedFile }}
        style={{ width: 540, maxWidth: 'calc(100vw - 24px)' }}
      >
        <Alert
          type="info"
          style={{ marginBottom: 14 }}
          content="适用于离线部署环境：可上传浏览器导出的 .har 文件或静态网页 .zip 包（上限 32 MiB），导入时自动进行安全校验。"
        />
        <Form layout="vertical">
          <Form.Item label="页面包名称（可选）">
            <Input value={importName} onChange={setImportName} placeholder="留空则使用归档文件名" />
          </Form.Item>
          <Form.Item label="选择 .zip 或 .har 文件" required>
            <div className="bundle-file-picker">
              <input
                type="file"
                accept=".zip,.har,application/zip,application/json"
                aria-label="选择门户归档文件"
                onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
              />
              {selectedFile && (
                <Typography.Text type="secondary" style={{ display: 'block', marginTop: 6 }}>
                  已选：{selectedFile.name}（{formatBytes(selectedFile.size)}）
                </Typography.Text>
              )}
            </div>
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}