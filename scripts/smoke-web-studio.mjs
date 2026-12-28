// Deterministic browser fixture for Services Multi-Asset Sandboxed Preview Studio,
// one-click Clone to Custom YAML, and Templates Live YAML Preview Studio
// across Light & Dark themes with zero horizontal overflow.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || '../web/node_modules/playwright-core/index.mjs');
const base = new URL(process.env.CONSOLE_URL || 'http://127.0.0.1:5186');
assert.ok(['localhost', '127.0.0.1', '[::1]'].includes(base.hostname));
const out = process.env.CONSOLE_SCREENSHOTS;
if (out) await mkdir(out, { recursive: true });

const previewTicket = '1999999999.0123456789abcdef0123456789abcdef';
const previewPrefix = `/api/v1/pot-services/ruoyi/preview-site/${previewTicket}`;
const builtinNodeID = '00000000-0000-4000-8000-000000000001';
const remoteConsoleHost = 'honeynet-console.test';

// Render the preview entry and chunk through the real Go transform and sandbox
// shim so the iframe below exercises self==top neutralization, the in-memory
// document.cookie jar, ../ clamping, and dynamic <script src="/..."> rewriting.
const fixtureDir = await mkdtemp(join(tmpdir(), 'honeynet-studio-fixture-'));
execFileSync('go', ['test', '-count=1', './internal/httpapi', '-run', '^TestStudioPreviewSmokeFixture$'], {
  cwd: fileURLToPath(new URL('..', import.meta.url)),
  env: { ...process.env, STUDIO_PREVIEW_FIXTURE_DIR: fixtureDir, STUDIO_PREVIEW_FIXTURE_PREFIX: previewPrefix },
  stdio: ['ignore', 'ignore', 'inherit'],
});
const transformedPreviewHTML = await readFile(join(fixtureDir, 'index.html'), 'utf8');
const transformedPreviewJS = await readFile(join(fixtureDir, 'login.js'), 'utf8');
await rm(fixtureDir, { recursive: true, force: true });
assert.ok(transformedPreviewHTML.includes(`href="${previewPrefix}/static/css/login.min.css"`), 'Go transform must clamp ../ references into the preview prefix');
assert.ok(!/self\s*==\s*top/.test(transformedPreviewHTML), 'Go transform must neutralize self == top');

const ruoyiPreviewHTML = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>登录若依管理系统</title>
  <script>(function(){try{window.localStorage.getItem("_")}catch(e){var s=Object.create(null),mk={getItem:function(k){return s[k]||null},setItem:function(k,v){s[k]=String(v)},removeItem:function(k){delete s[k]},clear:function(){s=Object.create(null)}};Object.defineProperty(window,"localStorage",{value:mk,configurable:true});Object.defineProperty(window,"sessionStorage",{value:mk,configurable:true})}})();</script>
  <link rel="stylesheet" href="${previewPrefix}/static/css/login.min.css">
</head>
<body>
  <div class="ry-card">
    <h2>若依后台管理系统</h2>
    <p id="ry-js-status">正在初始化静态资源...</p>
    <form method="post" action="${previewPrefix}/login">
      <input name="username" placeholder="用户名" value="admin" />
      <input name="password" type="password" placeholder="密码" />
      <button type="submit">登录</button>
    </form>
  </div>
  <script src="static/js/login.js"></script>
</body>
</html>`;

const ruoyiPreviewCSS = `
body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #1e293b; color: #0f172a; display: grid; place-items: center; min-height: 100vh; }
.ry-card { width: 340px; padding: 24px; border-radius: 8px; background: #ffffff; box-shadow: 0 12px 28px rgba(0,0,0,0.28); }
.ry-card h2 { margin: 0 0 8px; font-size: 18px; }
.ry-card input { display: block; width: 100%; box-sizing: border-box; margin: 8px 0; padding: 8px 10px; border: 1px solid #cbd5e1; border-radius: 4px; }
.ry-card button { width: 100%; padding: 9px; background: #1ab394; color: #fff; border: 0; border-radius: 4px; font-weight: 600; }
`;

const clonedYAML = `name: ruoyi-custom
listen:
  port: 9213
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
        <head><meta charset="utf-8"><title>若依后台管理系统</title></head>
        <body><h1>若依后台管理系统</h1><form method="post" action="/login"><input name="username"><input name="password" type="password"></form></body>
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
        <head><meta charset="utf-8"><title>若依后台管理系统</title></head>
        <body><div role="alert">账号或密码错误，请核对后重新输入。</div></body>
        </html>
`;

const previewCSP = "sandbox allow-scripts allow-forms; default-src 'self' data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; font-src 'self' data:; frame-src 'self'; frame-ancestors 'self'; form-action 'self'; object-src 'none'";

const browser = await chromium.launch({
  headless: true,
  channel: process.env.CHROME_CHANNEL || 'chrome',
  args: [`--host-resolver-rules=MAP ${remoteConsoleHost} 127.0.0.1`],
});
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 960 }, timezoneId: 'Asia/Shanghai' });
  await context.routeWebSocket('**/*', () => {});

  const errors = [];
  const clonedCalls = [];
  const previewCalls = [];
  const previewAssetHits = [];

  const services = [
    {
      code: 'ruoyi',
      name: '若依管理系统',
      category: 'CRM/ERP',
      protocol: 'tcp',
      default_port: 9213,
      depth: '中交互',
      capability: 'pot.ruoyi',
      description: '内置高拟真 若依管理系统 Web 诱捕门户，完整还原真实响应头与多协议凭据捕获',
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

  const builtinNode = { id: builtinNodeID, name: '管理端内置节点', ip: '10.20.30.40', status: 'online', capabilities: ['pot.ac-sangfor', 'pot.http'] };
  const potRows = [
    { id: 'pot-ac', name: '深信服 AC 入口', node_id: builtinNodeID, node: builtinNode, service_code: 'ac-sangfor', port: 9222, desired_status: 'running', actual_status: 'running', service: { name: '深信服上网行为管理', protocol: 'tcp' }, config: { bind: '0.0.0.0' } },
    { id: 'pot-loop', name: '本机 HTTP 种子', node_id: builtinNodeID, node: builtinNode, service_code: 'http', port: 18080, desired_status: 'running', actual_status: 'running', service: { name: 'HTTP', protocol: 'tcp' }, config: { bind: '127.0.0.1' } },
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

    if (path.startsWith(`/pot-services/ruoyi/preview-site/${previewTicket}/`)) {
      const subPath = path.slice(`/pot-services/ruoyi/preview-site/${previewTicket}`.length);
      previewAssetHits.push(subPath);
      const previewHeaders = {
        'X-Frame-Options': 'SAMEORIGIN',
        'Content-Security-Policy': previewCSP,
        'Vary': 'Origin',
        ...(req.headers().origin === 'null' ? { 'Access-Control-Allow-Origin': 'null' } : {}),
        'Referrer-Policy': 'no-referrer',
        'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff',
      };
      if (subPath === '/index.html' || subPath === '/') {
        return route.fulfill({ status: 200, headers: previewHeaders, contentType: 'text/html; charset=utf-8', body: transformedPreviewHTML });
      }
      if (subPath === '/static/css/login.min.css') {
        return route.fulfill({ status: 200, headers: previewHeaders, contentType: 'text/css; charset=utf-8', body: ruoyiPreviewCSS });
      }
      if (subPath === '/static/js/login.js') {
        return route.fulfill({ status: 200, headers: previewHeaders, contentType: 'application/javascript; charset=utf-8', body: transformedPreviewJS });
      }
      return route.fulfill({ status: 404, headers: previewHeaders, contentType: 'text/plain', body: 'not found' });
    }

    if (path === '/platform/branding') return reply({ system_name: 'Honeynet', system_version: '0.31.2', copyright: '© Honeynet' });
    if (path === '/dashboard/summary') return reply({ server_healthy: true, version: '0.31.2', nodes: 1, online_nodes: 1, pots: 1, running_pots: 1, new_alerts: 0 });
    if (path === '/network-domains') return reply({ items: [{ id: '00000000-0000-4000-8300-000000000001', slug: 'default', name: '默认网络域', kind: 'flat', node_count: 1, revision: 1 }], total: 1 });
    if (path === '/nodes') return reply({ items: [{ id: 'node-1', name: 'builtin-node', ip: '127.0.0.1', status: 'online', capabilities: ['pot.ruoyi', 'pot.ssh', 'pot.web-template'] }], total: 1 });
    if (path === '/pots') return reply({ items: potRows, total: potRows.length });

    if (path === '/pot-services' && method === 'GET') {
      return reply({ items: services, total: services.length, page: 1, page_size: 100, categories: ['CRM/ERP', '基础网络'] });
    }
    if (path === '/pot-services/ruoyi/preview' && method === 'GET') {
      previewCalls.push('ruoyi');
      return reply({
        code: 'ruoyi',
        name: '若依管理系统',
        category: 'CRM/ERP',
        protocol: 'tcp',
        default_port: 9213,
        is_web: true,
        https: true,
        entry_path: 'index.html',
        index_path: 'index.html',
        preview_url: `${previewPrefix}/index.html`,
        asset_count: 30,
        capture_fields: ['username', 'password'],
        routes: [
          { method: 'GET', path: '/', status: 200, content_type: 'text/html; charset=utf-8' },
          { method: 'POST', path: '/login', status: 200, content_type: 'application/json; charset=utf-8' },
        ],
        html_preview: ruoyiPreviewHTML,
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
        capabilities: ['交互式口令与公钥指纹捕获', '追踪令牌泄露源定位'],
      });
    }
    if (path === '/pot-services/ruoyi/clone-template' && method === 'POST') {
      clonedCalls.push(body());
      const created = {
        id: 'tpl-cloned-ruoyi-1',
        name: 'ruoyi-custom',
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

    // 1. Services page: clean header description + Multi-Asset Sandboxed Preview Drawer
    await page.goto(base.origin + '/services');
    await page.getByText('若依管理系统', { exact: true }).waitFor();
    const pageText = await page.locator('.app-content').innerText();
    assert.ok(!pageText.includes('honeypot-templates-server'), `${theme}: raw folder name leaked in Services UI`);
    assert.ok(!pageText.includes('染色凭据会话放行'), `${theme}: retired synthetic badge text leaked in Services UI`);
    await checkNoHorizontalOverflow(`${theme}-services-list`);

    // Open non-Web service detail drawer (ssh)
    await page.locator('tr').filter({ hasText: 'SSH 服务' }).getByRole('button', { name: '详情' }).click();
    await page.getByText('协议握手样本').waitFor();
    await page.getByText('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6').waitFor();
    await checkNoHorizontalOverflow(`${theme}-services-ssh-drawer`);
    await page.locator('.arco-drawer:visible').getByRole('button', { name: '关闭' }).click();

    // Open Web persona detail drawer (ruoyi) -> opaque-origin sandbox="allow-scripts" src={preview_url}
    const hitsBefore = previewAssetHits.length;
    await page.locator('tr').filter({ hasText: '若依管理系统' }).getByRole('button', { name: '详情' }).click();
    const drawer = page.locator('.arco-drawer:visible');
    await drawer.getByText('生产级原始页面资源', { exact: true }).waitFor();
    await drawer.getByText('原始响应头还原', { exact: true }).waitFor();
    await drawer.getByText('多协议凭据捕获', { exact: true }).waitFor();
    await drawer.getByText('静态资源: 30 项', { exact: true }).waitFor();

    const drawerText = await drawer.innerText();
    assert.ok(!drawerText.includes('默认登录门户'), `${theme}: synthetic toggle should be removed`);
    assert.ok(!drawerText.includes('认证失败回显'), `${theme}: synthetic error toggle should be removed`);
    assert.ok(!drawerText.includes('离线 CSP 隔离'), `${theme}: synthetic CSP badge should be removed`);

    const iframe = page.locator('iframe[title="web-persona-preview"]');
    await iframe.waitFor();
    assert.equal(await iframe.getAttribute('sandbox'), 'allow-scripts', `${theme}: preview iframe must have sandbox="allow-scripts"`);
    assert.equal(await iframe.getAttribute('referrerpolicy'), 'no-referrer', `${theme}: preview iframe must have referrerPolicy="no-referrer"`);
    assert.equal(await iframe.getAttribute('src'), `${previewPrefix}/index.html`, `${theme}: preview iframe src mismatch`);

    // Wait for HTML + sub-resource CSS + sub-resource JS to load inside the opaque-origin sandboxed iframe
    await page.waitForFunction(
      () => true,
      null,
      { timeout: 5_000 },
    );
    const frameHandle = await iframe.elementHandle();
    const previewFrame = await frameHandle.contentFrame();
    await previewFrame.getByText('多资源沙箱就绪: ready / JSESSIONID=preview').waitFor();
    await previewFrame.getByText('frame-top-ok', { exact: true }).waitFor();
    assert.ok(previewFrame.url().includes(previewPrefix), `${theme}: preview frame escaped the preview prefix (${previewFrame.url()})`);
    assert.ok(previewAssetHits.slice(hitsBefore).includes('/static/css/login.min.css'), `${theme}: expected sub-asset CSS request`);
    assert.ok(previewAssetHits.slice(hitsBefore).includes('/static/js/login.js'), `${theme}: expected sub-asset JS request`);

    // Click Refresh Preview button and verify clean reload
    await drawer.getByRole('button', { name: '刷新预览' }).click();
    await checkNoHorizontalOverflow(`${theme}-services-web-drawer-preview`);
    if (out) await page.screenshot({ path: join(out, `services-preview-${theme}.png`), fullPage: true });

    if (theme === 'light') {
      // One-click clone to custom template -> navigates to /templates?edit=... and opens 2-pane Studio Modal
      await drawer.getByRole('button', { name: '派生为自定义模板' }).click();
      await page.waitForURL('**/templates**');
    } else {
      await drawer.getByRole('button', { name: '关闭' }).click();
      await page.goto(base.origin + '/templates');
      await page.locator('.page-header').getByRole('button', { name: '新建模板' }).click();
    }

    // 2. Templates 2-pane YAML Editor + Live Sandboxed Preview (remains sandbox="" + srcDoc)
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

  // Pot access links: native ports on the built-in node (ac-sangfor :9222)
  // and loopback-only binds that are reachable only from a local Console.
  const endpointLinks = async (target) => {
    await target.getByText('深信服 AC 入口', { exact: true }).first().waitFor();
    return target.locator('a.endpoint-link').evaluateAll((links) => links.map((a) => a.getAttribute('href')));
  };
  await page.goto(base.origin + '/pots');
  const localLinks = await endpointLinks(page);
  assert.ok(localLinks.includes('https://127.0.0.1:9222/'), `local console must link ac-sangfor on :9222, got ${localLinks}`);
  assert.ok(localLinks.includes('http://127.0.0.1:18080/'), `local console must link the loopback pot, got ${localLinks}`);

  const remotePage = await context.newPage();
  remotePage.on('pageerror', (e) => errors.push(e.message));
  const remoteOrigin = `${base.protocol}//${remoteConsoleHost}:${base.port}`;
  await remotePage.route(`${remoteOrigin}/**`, async (route) => {
    const target = new URL(route.request().url());
    if (target.pathname.startsWith('/api/v1/')) return route.fallback();
    target.host = base.host;
    return route.fulfill({ response: await route.fetch({ url: target.toString() }) });
  });
  await remotePage.goto(remoteOrigin + '/login');
  await remotePage.evaluate(() => {
    localStorage.setItem('honeynet_token', 'fixture-token');
    localStorage.setItem('honeynet_user', JSON.stringify({ id: 'admin-1', username: 'admin', role: 'admin' }));
  });
  await remotePage.goto(remoteOrigin + '/pots');
  const remoteLinks = await endpointLinks(remotePage);
  assert.deepEqual(remoteLinks, [`https://${remoteConsoleHost}:9222/`], `remote console links = ${remoteLinks}`);
  await remotePage.getByText('仅本机回环 (127.0.0.1)').first().waitFor();
  await remotePage.close();

  assert.ok(previewCalls.includes('ruoyi'), 'expected preview call for ruoyi');
  assert.ok(previewCalls.includes('ssh'), 'expected preview call for ssh');
  assert.equal(clonedCalls.length, 1, 'expected one clone-template API call');
  assert.deepEqual(errors, [], `unexpected console/page errors: ${errors.join('; ')}`);

  console.log(JSON.stringify({
    ok: true,
    themes: ['light', 'dark'],
    previewCalls,
    previewAssetHits: previewAssetHits.length,
    clonedCount: clonedCalls.length,
  }));
} finally {
  await browser.close();
}
