// Deterministic browser fixture for Services Sandboxed Preview Studio,
// one-click Clone to Custom YAML, and Templates Live YAML Preview Studio
// across Light & Dark themes with zero horizontal overflow.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || '../web/node_modules/playwright-core/index.mjs');
const base = new URL(process.env.CONSOLE_URL || 'http://127.0.0.1:5186');
assert.ok(['localhost', '127.0.0.1', '[::1]'].includes(base.hostname));
const out = process.env.CONSOLE_SCREENSHOTS;
if (out) await mkdir(out, { recursive: true });

const defaultOAHTML = `<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>通达 OA 统一办公门户</title></head>
<body style="font-family:system-ui,sans-serif;padding:24px;background:#f5f7fa">
  <h2>通达 OA 统一办公门户</h2>
  <form method="post" action="/login">
    <input name="username" placeholder="用户名" />
    <input name="password" type="password" placeholder="密码" />
    <button type="submit">登录</button>
  </form>
</body>
</html>`;

const errorOAHTML = `<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>通达 OA 统一办公门户</title></head>
<body style="font-family:system-ui,sans-serif;padding:24px;background:#f5f7fa">
  <h2>通达 OA 统一办公门户</h2>
  <div role="alert" style="margin:0 0 14px;padding:10px 12px;border-radius:6px;border:1px solid #fca5a5;background:#fef2f2;color:#b91c1c;font-size:13px">账号或密码错误，请核对后重新输入。</div>
  <form method="post" action="/login">
    <input name="username" placeholder="用户名" />
    <input name="password" type="password" placeholder="密码" />
    <button type="submit">登录</button>
  </form>
</body>
</html>`;

const clonedYAML = `name: oa-tongda-custom
listen:
  port: 9099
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
        <head><meta charset="utf-8"><title>通达 OA 统一办公门户</title></head>
        <body><h1>通达 OA 统一办公门户</h1><form method="post" action="/login"><input name="username"><input name="password" type="password"></form></body>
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
        <head><meta charset="utf-8"><title>通达 OA 统一办公门户</title></head>
        <body><div role="alert">账号或密码错误，请核对后重新输入。</div></body>
        </html>
`;

const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 960 }, timezoneId: 'Asia/Shanghai' });
  await context.routeWebSocket('**/*', () => {});

  const errors = [];
  const clonedCalls = [];
  const previewCalls = [];

  const services = [
    {
      code: 'oa-tongda',
      name: '通达 OA',
      category: 'OA系统',
      protocol: 'tcp',
      default_port: 9099,
      depth: '中交互',
      capability: 'pot.oa-tongda',
      description: '内置高拟真 通达 OA Web 诱捕门户，支持表单凭据捕获与染色凭据会话放行',
    },
    {
      code: 'ssh',
      name: 'SSH 服务',
      category: '基础网络',
      protocol: 'tcp',
      default_port: 22,
      depth: '中交互',
      capability: 'pot.ssh',
      description: '模拟 SSH 服务 的低交互蜜罐服务',
    },
  ];

  const templates = [
    {
      id: 'tpl-starter-1',
      name: 'corp-sso-starter',
      version: 1,
      instance_count: 1,
      updated_at: '2026-12-22T01:00:00Z',
      yaml: clonedYAML,
    },
  ];

  await context.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname.replace(/^\/api\/v1/, '');
    const method = req.method();
    const reply = (data, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify({ data }) });
    const body = () => {
      try { return req.postDataJSON() || {}; } catch { return {}; }
    };

    if (path === '/platform/branding') return reply({ system_name: 'Honeynet', system_version: '0.31.0', copyright: '© Honeynet' });
    if (path === '/dashboard/summary') return reply({ server_healthy: true, version: '0.31.0', nodes: 1, online_nodes: 1, pots: 1, running_pots: 1, new_alerts: 0 });
    if (path === '/network-domains') return reply({ items: [{ id: '00000000-0000-4000-8300-000000000001', slug: 'default', name: '默认网络域', kind: 'flat', node_count: 1, revision: 1 }], total: 1 });
    if (path === '/nodes') return reply({ items: [{ id: 'node-1', name: 'builtin-node', ip: '127.0.0.1', status: 'online', capabilities: ['pot.oa-tongda', 'pot.ssh', 'pot.web-template'] }], total: 1 });
    if (path === '/pots') return reply({ items: [], total: 0 });

    if (path === '/pot-services' && method === 'GET') {
      return reply({ items: services, total: services.length, page: 1, page_size: 100, categories: ['OA系统', '基础网络'] });
    }
    if (path === '/pot-services/oa-tongda/preview' && method === 'GET') {
      previewCalls.push('oa-tongda');
      return reply({
        code: 'oa-tongda',
        name: '通达 OA',
        category: 'OA系统',
        protocol: 'tcp',
        default_port: 9099,
        is_web: true,
        https: true,
        index_path: 'index.html',
        csp_enforced: true,
        canary_gated: true,
        capture_fields: ['username', 'password'],
        routes: [
          { method: 'GET', path: '/', status: 200, content_type: 'text/html; charset=utf-8' },
          { method: 'POST', path: '/login', status: 200, content_type: 'text/html; charset=utf-8' },
        ],
        html_preview: defaultOAHTML,
        error_preview: errorOAHTML,
      });
    }
    if (path === '/pot-services/ssh/preview' && method === 'GET') {
      previewCalls.push('ssh');
      return reply({
        code: 'ssh',
        name: 'SSH 服务',
        category: '基础网络',
        protocol: 'tcp',
        default_port: 22,
        is_web: false,
        sample_banner: 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6',
        capabilities: ['交互式口令与公钥指纹捕获', '染色凭据失陷源溯源'],
      });
    }
    if (path === '/pot-services/oa-tongda/clone-template' && method === 'POST') {
      clonedCalls.push(body());
      const created = {
        id: 'tpl-cloned-oa-1',
        name: 'oa-tongda-custom',
        version: 1,
        instance_count: 0,
        updated_at: '2026-12-22T02:10:00Z',
        yaml: clonedYAML,
      };
      templates.unshift(created);
      return reply(created, 201);
    }

    if (path === '/pot-templates' && method === 'GET') {
      return reply({ items: templates, total: templates.length, page: 1, page_size: 100 });
    }
    if (path.startsWith('/pot-templates/') && method === 'PUT') {
      const id = path.split('/').pop();
      const b = body();
      const target = templates.find((t) => t.id === id);
      if (target) {
        target.name = b.name || target.name;
        target.yaml = b.yaml || target.yaml;
        target.version += 1;
      }
      return reply(target || {});
    }

    return reply({ items: [], total: 0 });
  });

  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (msg) => {
    if (msg.type() === 'error') errors.push(msg.text());
  });

  const checkNoHorizontalOverflow = async (label) => {
    const metrics = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    assert.ok(
      metrics.scrollWidth <= metrics.innerWidth + 1,
      `${label}: horizontal overflow detected (${metrics.scrollWidth} > ${metrics.innerWidth})`,
    );
  };

  const runFlowForTheme = async (theme) => {
    await page.goto(base.origin + '/login');
    await page.evaluate((mode) => {
      localStorage.setItem('honeynet_token', 'fixture-token');
      localStorage.setItem('honeynet_user', JSON.stringify({ id: 'admin-1', username: 'admin', role: 'admin' }));
      localStorage.setItem('honeynet_theme', mode);
      document.documentElement.dataset.theme = mode;
    }, theme);

    // 1. Services page: clean header description (no raw folder name) + Web persona preview drawer
    await page.goto(base.origin + '/services');
    await page.getByText('通达 OA', { exact: true }).waitFor();
    const pageText = await page.locator('.app-content').innerText();
    assert.ok(!pageText.includes('honeypot-templates-server'), `${theme}: raw folder name leaked in Services UI`);
    await checkNoHorizontalOverflow(`${theme}-services-list`);

    // Open non-Web service detail drawer (ssh)
    await page.locator('tr').filter({ hasText: 'SSH 服务' }).getByRole('button', { name: '详情' }).click();
    await page.getByText('协议握手样本').waitFor();
    await page.getByText('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6').waitFor();
    await checkNoHorizontalOverflow(`${theme}-services-ssh-drawer`);
    await page.locator('.arco-drawer:visible').getByRole('button', { name: '关闭' }).click();

    // Open Web persona detail drawer (oa-tongda)
    await page.locator('tr').filter({ hasText: '通达 OA' }).getByRole('button', { name: '详情' }).click();
    const iframe = page.locator('iframe[title="web-persona-preview"]');
    await iframe.waitFor();
    assert.equal(await iframe.getAttribute('sandbox'), '', `${theme}: preview iframe must have sandbox=""`);

    const defaultSrcDoc = await iframe.getAttribute('srcdoc');
    assert.ok(defaultSrcDoc && defaultSrcDoc.includes('通达 OA 统一办公门户'), `${theme}: default preview missing portal title`);
    assert.ok(!defaultSrcDoc.includes('账号或密码错误'), `${theme}: default preview should not show auth error`);
    await checkNoHorizontalOverflow(`${theme}-services-web-drawer-default`);
    if (out) await page.screenshot({ path: join(out, `services-preview-${theme}.png`), fullPage: true });

    // Toggle to auth-error preview
    await page.locator('.arco-drawer:visible').getByText('认证失败回显', { exact: true }).click();
    await page.waitForFunction(() => {
      const el = document.querySelector('iframe[title="web-persona-preview"]');
      return Boolean(el && (el.getAttribute('srcdoc') || '').includes('账号或密码错误'));
    });

    if (theme === 'light') {
      // One-click clone to custom template -> navigates to /templates?edit=... and opens 2-pane Studio Modal
      await page.locator('.arco-drawer:visible').getByRole('button', { name: '派生为自定义模板' }).click();
      await page.waitForURL('**/templates**');
    } else {
      await page.locator('.arco-drawer:visible').getByRole('button', { name: '关闭' }).click();
      await page.goto(base.origin + '/templates');
      await page.getByRole('button', { name: '新建模板' }).click();
    }

    // 2. Templates 2-pane YAML Editor + Live Sandboxed Preview
    const liveIframe = page.locator('iframe[title="template-live-preview"]');
    await liveIframe.waitFor();
    assert.equal(await liveIframe.getAttribute('sandbox'), '', `${theme}: template live preview iframe must have sandbox=""`);
    await checkNoHorizontalOverflow(`${theme}-templates-studio-modal`);

    // Switch route tab to POST /login and verify inline error preview
    const modal = page.locator('.arco-modal:visible');
    await modal.getByText('POST /login', { exact: true }).click();
    await page.waitForFunction(() => {
      const el = document.querySelector('iframe[title="template-live-preview"]');
      return Boolean(el && (el.getAttribute('srcdoc') || '').includes('账号或密码错误'));
    });

    // Live-edit YAML textarea and verify sandboxed iframe updates immediately
    const textarea = modal.locator('textarea');
    const currentYAML = await textarea.inputValue();
    const editedYAML = currentYAML.replace('账号或密码错误，请核对后重新输入。', `实时预览校验-${theme}`);
    await textarea.fill(editedYAML);
    await page.waitForFunction((marker) => {
      const el = document.querySelector('iframe[title="template-live-preview"]');
      return Boolean(el && (el.getAttribute('srcdoc') || '').includes(marker));
    }, `实时预览校验-${theme}`);

    if (out) await page.screenshot({ path: join(out, `templates-studio-${theme}.png`), fullPage: true });
    await modal.getByRole('button', { name: '取消' }).click();
  };

  await runFlowForTheme('light');
  await runFlowForTheme('dark');

  assert.ok(previewCalls.includes('oa-tongda'), 'expected preview call for oa-tongda');
  assert.ok(previewCalls.includes('ssh'), 'expected preview call for ssh');
  assert.equal(clonedCalls.length, 1, 'expected one clone-template API call');
  assert.deepEqual(errors, [], `unexpected console/page errors: ${errors.join('; ')}`);

  console.log(JSON.stringify({
    ok: true,
    themes: ['light', 'dark'],
    previewCalls,
    clonedCount: clonedCalls.length,
  }));
} finally {
  await browser.close();
}
