import { useEffect, useMemo, useState } from 'react';
import {
  Button, Empty, Form, Input, Message, Modal, Popconfirm, Radio, Space, Table, Tabs, Tag, Typography,
} from '@arco-design/web-react';
import { IconDelete, IconEdit, IconLink, IconPlus } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import PageHeader from '../components/PageHeader';
import WebBundlePanel from '../components/WebBundlePanel';
import { useAuth } from '../store';

const example = `name: enterprise-sso-portal
listen:
  port: 8080
pages:
  - path: /
    method: GET
    response:
      status: 200
      headers:
        Content-Type: text/html; charset=utf-8
      body: |
        <!doctype html>
        <html lang="zh-CN">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>企业统一身份认证门户</title>
        <style>
        *{box-sizing:border-box}
        body{margin:0;min-height:100vh;display:grid;place-items:center;background:linear-gradient(135deg,#0f172a,#1e3a8a);font:14px/1.55 "PingFang SC","Microsoft YaHei",system-ui,sans-serif;color:#1d2129}
        .card{width:380px;max-width:92vw;background:#fff;border-radius:10px;padding:30px 28px;box-shadow:0 20px 50px rgba(15,23,42,.35)}
        .brand{display:flex;align-items:center;gap:10px;margin-bottom:18px}
        .mark{width:34px;height:34px;border-radius:8px;background:#165dff;color:#fff;display:grid;place-items:center;font-weight:700}
        h1{margin:0;font-size:18px}
        .sub{margin:2px 0 0;color:#6b7280;font-size:12px}
        label{display:block;font-size:12px;color:#4e5969;margin:12px 0 5px;font-weight:500}
        input{width:100%;padding:10px 12px;border:1px solid #d1d5db;border-radius:6px;font-size:14px}
        button{width:100%;margin-top:18px;padding:11px;border:0;border-radius:6px;background:#165dff;color:#fff;font-weight:600;cursor:pointer}
        .foot{margin-top:16px;text-align:center;color:#86909c;font-size:12px}
        </style>
        </head>
        <body>
        <div class="card">
          <div class="brand">
            <div class="mark">ID</div>
            <div><h1>企业统一身份认证门户</h1><p class="sub">Single Sign-On · 内部应用统一入口</p></div>
          </div>
          <form method="post" action="/login">
            <label>企业账号 / 邮箱</label>
            <input name="username" placeholder="请输入工号或企业邮箱" autocomplete="username">
            <label>登录密码</label>
            <input name="password" type="password" placeholder="请输入登录密码" autocomplete="current-password">
            <button type="submit">登 录</button>
          </form>
          <div class="foot">受控办公网接入 · 请勿在公共终端保存登录状态</div>
        </div>
        </body>
        </html>
  - path: /login
    method: GET
    response:
      status: 200
      headers:
        Content-Type: text/html; charset=utf-8
      body: |
        <!doctype html>
        <html lang="zh-CN">
        <head>
        <meta charset="utf-8">
        <title>企业统一身份认证门户</title>
        <style>
        *{box-sizing:border-box}
        body{margin:0;min-height:100vh;display:grid;place-items:center;background:linear-gradient(135deg,#0f172a,#1e3a8a);font:14px/1.55 "PingFang SC","Microsoft YaHei",system-ui,sans-serif;color:#1d2129}
        .card{width:380px;max-width:92vw;background:#fff;border-radius:10px;padding:30px 28px;box-shadow:0 20px 50px rgba(15,23,42,.35)}
        h1{margin:0 0 16px;font-size:18px}
        input{width:100%;padding:10px 12px;margin:8px 0;border:1px solid #d1d5db;border-radius:6px}
        button{width:100%;margin-top:12px;padding:11px;border:0;border-radius:6px;background:#165dff;color:#fff;font-weight:600}
        </style>
        </head>
        <body>
        <div class="card">
          <h1>企业统一身份认证门户</h1>
          <form method="post" action="/login">
            <input name="username" placeholder="企业账号">
            <input name="password" type="password" placeholder="登录密码">
            <button type="submit">登 录</button>
          </form>
        </div>
        </body>
        </html>
  - path: /login
    method: POST
    capture:
      fields: [username, password]
      event_type: web.credential
    response:
      status: 200
      headers:
        Content-Type: text/html; charset=utf-8
      body: |
        <!doctype html>
        <html lang="zh-CN">
        <head>
        <meta charset="utf-8">
        <title>企业统一身份认证门户</title>
        <style>
        *{box-sizing:border-box}
        body{margin:0;min-height:100vh;display:grid;place-items:center;background:linear-gradient(135deg,#0f172a,#1e3a8a);font:14px/1.55 "PingFang SC","Microsoft YaHei",system-ui,sans-serif;color:#1d2129}
        .card{width:380px;max-width:92vw;background:#fff;border-radius:10px;padding:30px 28px;box-shadow:0 20px 50px rgba(15,23,42,.35)}
        h1{margin:0 0 14px;font-size:18px}
        input{width:100%;padding:10px 12px;margin:8px 0;border:1px solid #d1d5db;border-radius:6px}
        button{width:100%;margin-top:12px;padding:11px;border:0;border-radius:6px;background:#165dff;color:#fff;font-weight:600}
        </style>
        </head>
        <body>
        <div class="card">
          <h1>企业统一身份认证门户</h1>
          <div role="alert" style="margin:0 0 14px;padding:10px 12px;border-radius:6px;border:1px solid #fca5a5;background:#fef2f2;color:#b91c1c;font-size:13px;line-height:1.45">账号或密码错误，请核对后重新输入。</div>
          <form method="post" action="/login">
            <input name="username" placeholder="企业账号">
            <input name="password" type="password" placeholder="登录密码">
            <button type="submit">登 录</button>
          </form>
        </div>
        </body>
        </html>
`;

interface ParsedTemplatePage {
  key: string;
  method: string;
  path: string;
  status: number;
  body: string;
  location?: string;
  captureFields: string[];
}

function unquoteScalar(raw: string): string {
  const s = raw.trim();
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    try {
      return JSON.parse(s);
    } catch {
      return s.slice(1, -1).replace(/\\n/g, '\n').replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    }
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

function parseFlowArray(raw: string): string[] {
  const inner = raw.trim().replace(/^\[/, '').replace(/\]$/, '');
  if (!inner.trim()) return [];
  return inner.split(',').map((item) => unquoteScalar(item)).filter(Boolean);
}

function parseTemplatePreviewPages(yamlText: string): ParsedTemplatePage[] {
  const lines = (yamlText || '').replace(/\r\n/g, '\n').split('\n');
  const pages: ParsedTemplatePage[] = [];
  let inPages = false;
  let pagesIndent = -1;
  let current: ParsedTemplatePage | null = null;
  let itemIndent = -1;
  let section: '' | 'response' | 'capture' | 'headers' | 'fields' = '';
  let sectionIndent = -1;

  const flush = () => {
    if (current) {
      current.method = (current.method || 'GET').toUpperCase();
      current.path = current.path || '/';
      current.status = current.status || 200;
      current.key = `${current.method} ${current.path}`;
      pages.push(current);
      current = null;
    }
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;

    if (!inPages) {
      if (trimmed === 'pages:' || trimmed.startsWith('pages:')) {
        inPages = true;
        pagesIndent = indent;
      }
      continue;
    }
    if (indent <= pagesIndent && !trimmed.startsWith('-')) {
      break;
    }

    if (trimmed.startsWith('- ') && (itemIndent < 0 || indent <= itemIndent)) {
      flush();
      itemIndent = indent;
      section = '';
      sectionIndent = -1;
      current = { key: '', method: 'GET', path: '/', status: 200, body: '', captureFields: [] };
      const rest = trimmed.slice(2).trim();
      const colon = rest.indexOf(':');
      if (colon > 0) {
        const k = rest.slice(0, colon).trim();
        const v = rest.slice(colon + 1).trim();
        if (k === 'path') current.path = unquoteScalar(v);
        else if (k === 'method') current.method = unquoteScalar(v).toUpperCase();
      }
      continue;
    }

    if (!current) continue;

    if (section === 'fields' && trimmed.startsWith('- ') && indent >= sectionIndent) {
      const f = unquoteScalar(trimmed.slice(2));
      if (f) current.captureFields.push(f);
      continue;
    }

    const colon = trimmed.indexOf(':');
    if (colon <= 0) continue;
    const key = trimmed.slice(0, colon).trim();
    const val = trimmed.slice(colon + 1).trim();

    if (indent <= itemIndent + 2) {
      section = '';
      sectionIndent = -1;
      if (key === 'path') {
        current.path = unquoteScalar(val);
      } else if (key === 'method') {
        current.method = unquoteScalar(val).toUpperCase();
      } else if (key === 'response') {
        section = 'response';
        sectionIndent = indent;
        if (val.startsWith('{') && val.endsWith('}')) {
          const statusMatch = val.match(/status\s*:\s*(\d+)/);
          if (statusMatch) current.status = Number(statusMatch[1]);
          const bodyMatch = val.match(/body\s*:\s*("([^"\\]|\\.)*"|'([^']|'')*'|[^,}]+)/);
          if (bodyMatch) current.body = unquoteScalar(bodyMatch[1]);
        }
      } else if (key === 'capture') {
        section = 'capture';
        sectionIndent = indent;
      }
      continue;
    }

    if (section === 'capture' || section === 'fields') {
      if (key === 'fields') {
        if (val.startsWith('[')) {
          current.captureFields = parseFlowArray(val);
        } else {
          section = 'fields';
          sectionIndent = indent;
        }
      }
      continue;
    }

    if (section === 'headers') {
      if (indent <= sectionIndent) {
        section = 'response';
      } else {
        if (key.toLowerCase() === 'location') {
          current.location = unquoteScalar(val);
        }
        continue;
      }
    }

    if (section === 'response') {
      if (key === 'status') {
        const parsed = Number(val);
        if (!Number.isNaN(parsed) && parsed > 0) current.status = parsed;
      } else if (key === 'headers') {
        section = 'headers';
        sectionIndent = indent;
      } else if (key === 'body') {
        if (/^[|>][-+]?\d*$/.test(val)) {
          const folded = val.startsWith('>');
          const bodyLines: string[] = [];
          let blockIndent = -1;
          while (i + 1 < lines.length) {
            const next = lines[i + 1];
            const nextTrim = next.trim();
            const nextIndent = next.length - next.trimStart().length;
            if (nextTrim === '') {
              bodyLines.push('');
              i += 1;
              continue;
            }
            if (nextIndent <= indent) break;
            if (blockIndent < 0) blockIndent = nextIndent;
            bodyLines.push(next.slice(Math.min(blockIndent, nextIndent)));
            i += 1;
          }
          current.body = folded ? bodyLines.join(' ').trim() : bodyLines.join('\n').replace(/\n+$/, '\n');
        } else {
          current.body = unquoteScalar(val);
        }
      }
    }
  }
  flush();
  return pages;
}

function buildLivePreviewSrcDoc(page?: ParsedTemplatePage): string {
  if (!page) {
    return '<!doctype html><html><body style="font:14px system-ui,sans-serif;padding:24px;color:#4e5969">请在左侧 YAML 中定义至少一个 <code>pages</code> 路由以预览页面效果。</body></html>';
  }
  const raw = (page.body || '').trim();
  if (!raw) {
    if (page.location) {
      return `<!doctype html><html><body style="font:14px system-ui,sans-serif;padding:28px;color:#1d2129;background:#f7f8fa"><div style="background:#fff;border:1px solid #e5e6eb;border-radius:8px;padding:18px"><strong>HTTP ${page.status} Redirect</strong><p style="color:#4e5969;margin:8px 0 0">Location: <code>${page.location.replace(/</g, '&lt;')}</code></p></div></body></html>`;
    }
    return `<!doctype html><html><body style="font:14px system-ui,sans-serif;padding:28px;color:#4e5969">HTTP ${page.status}（空响应正文）</body></html>`;
  }
  if (/^\s*</.test(raw)) {
    return raw;
  }
  const escaped = raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return `<!doctype html><html><body style="margin:0;padding:20px;font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;color:#1d2129;background:#fff"><pre style="margin:0;white-space:pre-wrap;word-break:break-word">${escaped}</pre></body></html>`;
}

export default function Templates() {
  const [visible, setVisible] = useState(false);
  const [editing, setEditing] = useState<any>();
  const [yamlDraft, setYamlDraft] = useState(example);
  const [activeRouteKey, setActiveRouteKey] = useState('');
  const [form] = Form.useForm();
  const [searchParams, setSearchParams] = useSearchParams();
  const qc = useQueryClient();
  const role = useAuth((s) => s.user?.role);

  const query = useQuery<any>({
    queryKey: ['templates'],
    queryFn: () => api.get('/pot-templates?page_size=200'),
  });
  const bundlesSummary = useQuery<{ total: number }>({
    queryKey: ['web-bundles', 'templates-hero'],
    queryFn: ({ signal }) => api.get('/web-bundles', { params: { page: 1, page_size: 1 }, signal }),
    retry: false,
  });

  const save = useMutation({
    mutationFn: (value: any) => (editing ? api.put(`/pot-templates/${editing.id}`, value) : api.post('/pot-templates', value)),
    onSuccess: () => {
      Message.success(editing ? '模板已更新，关联实例将自动热重载' : '模板已创建');
      setVisible(false);
      setEditing(undefined);
      form.resetFields();
      qc.invalidateQueries({ queryKey: ['templates'] });
      qc.invalidateQueries({ queryKey: ['pots'] });
    },
    onError: (e) => Message.error(errorMessage(e)),
  });

  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/pot-templates/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['templates'] }),
    onError: (e) => Message.error(errorMessage(e)),
  });

  const open = (item?: any) => {
    const initialYAML = item ? item.yaml : example;
    setEditing(item);
    setYamlDraft(initialYAML);
    setActiveRouteKey('');
    form.setFieldsValue(item ? { name: item.name, yaml: initialYAML } : { name: '', yaml: initialYAML });
    setVisible(true);
  };

  const editID = searchParams.get('edit');
  useEffect(() => {
    if (!editID || !query.data?.items) return;
    const match = (query.data.items || []).find((item: any) => item.id === editID);
    if (match) {
      open(match);
      const next = new URLSearchParams(searchParams);
      next.delete('edit');
      setSearchParams(next, { replace: true });
    }
  }, [editID, query.data]);

  const parsedPages = useMemo(() => parseTemplatePreviewPages(yamlDraft), [yamlDraft]);
  const activePage = useMemo(
    () => parsedPages.find((p) => p.key === activeRouteKey) || parsedPages[0],
    [parsedPages, activeRouteKey],
  );
  const previewSrcDoc = useMemo(() => buildLivePreviewSrcDoc(activePage), [activePage]);

  const columns: any[] = [
    { title: '模板名称', dataIndex: 'name', render: (v: string) => <Typography.Text bold>{v}</Typography.Text> },
    { title: '版本', dataIndex: 'version', render: (v: number) => <Tag color="arcoblue">v{v}</Tag> },
    { title: '部署实例', dataIndex: 'instance_count', render: (v: number) => <Tag color={v ? 'green' : 'gray'}>{v || 0}</Tag> },
    { title: '最近更新', dataIndex: 'updated_at', render: formatTime },
    {
      title: '操作',
      render: (_: any, r: any) => role !== 'viewer' && (
        <Space>
          <Button type="text" icon={<IconEdit />} onClick={() => open(r)}>编辑</Button>
          <Popconfirm title={r.instance_count ? '模板仍有部署实例，无法删除' : '确认删除该模板？'} disabled={Boolean(r.instance_count)} onOk={() => remove.mutate(r.id)}>
            <Button type="text" status="danger" disabled={Boolean(r.instance_count)} icon={<IconDelete />} />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  const activeTab = searchParams.get('tab') === 'bundles' ? 'bundles' : 'yaml';
  const switchTab = (next: string) => {
    const updated = new URLSearchParams(searchParams);
    if (next === 'bundles') updated.set('tab', 'bundles');
    else updated.delete('tab');
    setSearchParams(updated, { replace: true });
  };

  return <>
    <PageHeader
      title="蜜罐模板"
      description="克隆内网真实登录页或编写 YAML 模板，用于生成高拟真 Web 蜜罐页面。"
      extra={activeTab === 'yaml' && role !== 'viewer' ? <Button type="primary" icon={<IconPlus />} onClick={() => open()}>新建模板</Button> : undefined}
    />
    <section className="hero-action-banner" data-tour="templates-clone" aria-label="网页门户克隆">
      <div className="hero-action-copy">
        <div className="hero-action-title">
          <strong>网页门户克隆</strong>
          <Tag size="small" color="arcoblue">自动清理外链</Tag>
          <Tag size="small" color="green">
            克隆页面包 {bundlesSummary.isError ? '—' : (bundlesSummary.data?.total ?? '…')}
          </Tag>
        </div>
        <p>输入内网登录页地址或导入离线 .har/.zip 包，自动清理外部链接并识别账号密码表单字段。</p>
      </div>
      <div className="hero-action-buttons">
        {activeTab !== 'bundles' ? (
          <Button type="primary" icon={<IconLink />} onClick={() => switchTab('bundles')}>
            打开网页门户克隆
          </Button>
        ) : (
          <Button onClick={() => switchTab('yaml')}>返回 YAML 页面模板</Button>
        )}
        {role !== 'viewer' && (
          <Button icon={<IconPlus />} onClick={() => open()}>
            新建 YAML 模板
          </Button>
        )}
      </div>
    </section>
    <Tabs activeTab={activeTab} onChange={switchTab} className="view-tabs">
      <Tabs.TabPane key="yaml" title="YAML 页面模板" />
      <Tabs.TabPane key="bundles" title="网页门户克隆" />
    </Tabs>
    {activeTab === 'bundles' ? <WebBundlePanel /> : <div className="table-panel">
      <Table
        rowKey="id"
        loading={query.isLoading}
        data={query.data?.items || []}
        columns={columns}
        pagination={false}
        scroll={{ x: 760 }}
        noDataElement={
          <Empty
            description={
              <Space direction="vertical" size={8} align="center">
                <span>暂无自定义 Web 模板</span>
                <Space wrap>
                  {role !== 'viewer' && <Button size="small" type="primary" icon={<IconPlus />} onClick={() => open()}>新建模板</Button>}
                  <Button size="small" icon={<IconLink />} onClick={() => switchTab('bundles')}>打开网页门户克隆</Button>
                </Space>
              </Space>
            }
          />
        }
      />
    </div>}
    <Modal
      title={editing ? `编辑 Web 蜜罐模板 · ${editing.name}` : '新建 Web 蜜罐模板'}
      visible={visible}
      style={{ width: 1040, maxWidth: 'calc(100vw - 32px)' }}
      onCancel={() => setVisible(false)}
      onOk={() => form.validate().then(save.mutate)}
      confirmLoading={save.isPending}
    >
      <div className="template-studio-grid">
        <div>
          <Form
            form={form}
            layout="vertical"
            onValuesChange={(changed) => {
              if (Object.prototype.hasOwnProperty.call(changed, 'yaml')) {
                setYamlDraft(changed.yaml || '');
              }
            }}
          >
            <Form.Item label="模板名称" field="name" rules={[{ required: true, message: '请输入唯一模板名称' }]}>
              <Input placeholder="唯一模板名称，例如 corp-sso-custom" />
            </Form.Item>
            <Form.Item label="YAML 定义" field="yaml" rules={[{ required: true, message: '请输入模板 YAML' }]} extra="listen.port 仅作默认说明；实例实际监听端口以蜜罐管理配置为准">
              <Input.TextArea className="yaml-editor" autoSize={{ minRows: 18, maxRows: 24 }} spellCheck={false} />
            </Form.Item>
          </Form>
        </div>
        <div className="template-studio-preview">
          <div className="template-studio-routes">
            <Typography.Text bold>实时沙箱预览</Typography.Text>
            {parsedPages.length > 0 && (
              <Radio.Group
                type="button"
                size="small"
                value={activePage?.key}
                onChange={(value) => setActiveRouteKey(value)}
              >
                {parsedPages.map((page) => (
                  <Radio key={page.key} value={page.key}>{page.key}</Radio>
                ))}
              </Radio.Group>
            )}
          </div>
          {parsedPages.length === 0 ? (
            <div className="web-preview-frame" style={{ padding: 36 }}>
              <Empty description="未解析到 pages 路由，请在左侧完善 YAML 定义" />
            </div>
          ) : (
            <div className="web-preview-frame" style={{ marginTop: 0 }}>
              <div className="web-preview-bar">
                <div className="web-preview-chrome">
                  <span className="web-preview-dots" aria-hidden="true">
                    <i style={{ background: '#f53f3f' }} />
                    <i style={{ background: '#ff7d00' }} />
                    <i style={{ background: '#00b42a' }} />
                  </span>
                  <div className="web-preview-url">
                    {`${activePage?.method || 'GET'} http://<节点地址>${activePage?.path || '/'}`}
                  </div>
                </div>
                <Tag size="small" color={activePage?.status && activePage.status >= 300 ? 'orange' : 'green'}>
                  HTTP {activePage?.status || 200}
                </Tag>
              </div>
              <div className="web-preview-stage">
                <iframe
                  title="template-live-preview"
                  sandbox=""
                  srcDoc={previewSrcDoc}
                  style={{ width: '100%', height: 420, border: 0, borderRadius: 6, background: '#fff', display: 'block' }}
                />
              </div>
              <div className="web-preview-meta">
                <Tag size="small" color="gray">sandbox=&quot;&quot; 离线隔离</Tag>
                {activePage?.captureFields && activePage.captureFields.length > 0 ? (
                  activePage.captureFields.map((field) => (
                    <Tag key={field} size="small" color="arcoblue">捕获字段: {field}</Tag>
                  ))
                ) : (
                  <Tag size="small" color="gray">静态展示路由</Tag>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </Modal>
  </>;
}
