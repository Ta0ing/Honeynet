// Run against a local production build. No development proxy or live API.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import { preview } from 'vite';

const output = process.env.CONSOLE_SCREENSHOTS;
if (output) await mkdir(output, { recursive: true });
const ip = '2001:0db8:12ab:34cd:5678:90ef:1234:abcd';
const initial = {
  enabled: true, loaded: true, updating: false, record_count: 2, limited: true,
  source: '免费社区威胁情报库', lookup_mode: '兼容查询', ipv4_ipv6: true, download_ready: true,
  database_sha256: 'a'.repeat(64), metadata_verified: false, database_updated_at: '2026-12-12T10:30:00+08:00',
  geoip: { loaded: true, ipv4: true, ipv6: false, city: true, language: 'CN', node_count: 385083,
    database_sha256: 'b'.repeat(64), build_time: '2018-08-31T06:17:20Z' },
};
const full = {
  ...initial, limited: false, record_count: 100000, database_sha256: 'c'.repeat(64),
  metadata_verified: true, last_successful_at: '2026-12-12T10:35:00+08:00', next_update_at: '2026-12-13T10:35:00+08:00',
  geoip: { ...initial.geoip, ipv6: true, build_time: '2026-12-10T00:00:00Z' },
};
let status = initial, updates = 0;
const queries = [], errors = [];
const server = await preview({ configFile: false, root: fileURLToPath(new URL('../', import.meta.url)),
  preview: { host: '127.0.0.1', port: 0, strictPort: true } });
const base = 'http://127.0.0.1:' + server.httpServer.address().port;
let browser;
try {
  browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(() => {
    const role = localStorage.getItem('fixture-role') || 'admin';
    localStorage.setItem('honeynet_token', 'fixture');
    localStorage.setItem('honeynet_user', JSON.stringify({ role, id: role, username: role }));
    window.WebSocket = class { close() {} };
  });
  await context.route('**/*', async (route) => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin !== base) return route.abort();
    if (!url.pathname.startsWith('/api/v1/')) return route.continue();
    const path = url.pathname.slice('/api/v1'.length);
    let data = {};
    if (path === '/platform/branding') data = { system_name: 'Honeynet' };
    if (path === '/intel/database/status') data = status;
    if (path === '/intel/database/query') {
      queries.push(url.searchParams.get('ip'));
      data = { ip: queries.at(-1), matched: queries.at(-1) === ip, tags: ['中危', '自动化访问'] };
    }
    if (path === '/intel/database/update') {
      assert.equal(request.method(), 'POST');
      updates++;
      if (updates === 1) {
        status = { ...status, last_error: '候选情报库只有 2 条，低于完整库验收基线 100000 条，未安装' };
        return route.fulfill({ status: 502, json: { message: '更新失败' } });
      }
      data = status = full;
    } else if (request.method() !== 'GET') errors.push(path);
    return route.fulfill({ json: { data } });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on('pageerror', e => errors.push(e.message));
  const open = () => page.goto(base + '/intel?tab=database&ip=' + encodeURIComponent(ip));
  const button = name => page.getByRole('button', { name, exact: true });
  const address = page.getByRole('textbox', { name: '情报 IP' });
  const feed = page.getByRole('region', { name: '长亭威胁情报' });
  const geo = page.getByRole('region', { name: 'IPIP 城市定位' });
  const fit = async width => {
    await page.setViewportSize({ width, height: 900 });
    const clipped = await page.evaluate(() => Array.from(document.querySelectorAll(
      'html,.intel-page,.intel-database,.intel-db-tools,.intel-search,.intel-db-source,.intel-db-digest,.intel-lookup'
    )).filter(el => el.scrollWidth > el.clientWidth + 1).map(el => [el.className, el.scrollWidth, el.clientWidth]));
    assert.deepEqual(clipped, [], 'content overflow at ' + width);
  };
  const capture = async name => {
    if (!output) return;
    await page.mouse.move(0, 0);
    await page.screenshot({ path: output + '/' + name + '.png', fullPage: true, animations: 'disabled' });
  };
  await open();
  await feed.getByText('数据量有限').waitFor();
  await feed.getByText(/未命中不代表安全/).waitFor();
  await geo.getByText(/2018/).waitFor();
  await geo.getByText(/^[\d,]+ 天$/).waitFor();
  assert.match(await geo.innerText(), /385,083/);
  assert.doesNotMatch(await geo.innerText(), /IPv6/);
  assert.deepEqual(queries, []);
  assert.equal(updates, 0);
  await address.press('Enter');
  await page.getByText('命中情报').waitFor();
  assert.deepEqual(queries, [ip]);
  await capture('limited');
  await feed.getByText(/未核对安装记录/).click();
  await geo.getByText(/SHA-256 文件摘要/).click();
  await feed.getByText(initial.database_sha256).waitFor();
  await geo.getByText(initial.geoip.database_sha256).waitFor();
  await button('切换主题').click();
  await page.locator('html[data-theme=dark]').waitFor();
  for (const width of [1440, 1024, 820, 600, 390, 320]) await fit(width);
  await capture('limited-dark-mobile');
  await button('立即更新').click();
  await feed.getByText(/未安装/).waitFor();
  assert.equal(updates, 1);
  assert.ok(await page.getByText('命中情报').isVisible());
  await button('立即更新').click();
  await feed.getByText('数据库已就绪').waitFor();
  await feed.getByText(/与安装记录一致/).waitFor();
  assert.equal(await page.getByText('命中情报').count(), 0);
  assert.match(await geo.innerText(), /IPv4 \+ IPv6/);
  await fit(1280);
  await page.locator('.arco-message').first().waitFor({ state: 'hidden' });
  await capture('updated-dark');
  await address.fill('192.0.2.4');
  await button('查询').click();
  await page.getByText('未命中', { exact: true }).waitFor();
  status = { ...full, database_sha256: 'd'.repeat(64), geoip: { loaded: false } };
  await button('刷新').click();
  await geo.getByText('未加载', { exact: true }).waitFor();
  assert.equal(await page.getByText('未命中', { exact: true }).count(), 0);
  status = { ...full, enabled: false, loaded: false };
  await button('刷新').click();
  await feed.getByText('未启用', { exact: true }).waitFor();
  await geo.getByText('已加载').waitFor();
  assert.ok(await button('查询').isDisabled());
  assert.equal(await button('立即更新').count(), 0);
  for (const role of ['viewer', 'operator']) {
    status = full;
    await page.evaluate(role => localStorage.setItem('fixture-role', role), role);
    await open();
    await feed.getByText('数据库已就绪').waitFor();
    assert.equal(await button('立即更新').count(), 0);
  }
  assert.deepEqual(queries, [ip, '192.0.2.4']);
  assert.equal(updates, 2);
  assert.deepEqual(errors, []);
  console.log('PASS offline intel and IPIP status, versions, roles, manual queries and updates, dark mode and responsive layout.');
} finally {
  await browser?.close();
  await server.close();
}
