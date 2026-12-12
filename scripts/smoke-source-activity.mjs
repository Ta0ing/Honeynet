// All API traffic, including manual offline lookups, is intercepted locally.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:5181';
const out = process.env.CONSOLE_SCREENSHOTS || 'output/source-activity-2026-12-12';
await mkdir(out, { recursive: true });

const ipv4 = '203.0.113.7';
const ipv6 = '2001:0db8:12ab:34cd:5678:90ef:1234:abcd';
const ips = [ipv4, '198.51.100.24', '2001:db8:11::31', ipv4 + '2', '192.0.2.33', '203.0.113.15',
  '198.51.100.42', '192.0.2.115', '203.0.113.55', ipv6];
const locations = ['中国 · 上海', '新加坡', '', '中国 · 北京', '德国 · 法兰克福', '日本 · 东京',
  '美国 · 加利福尼亚', '中国 · 杭州', '韩国 · 首尔', ''];
const counts = [1842, 1468, 1041, 833, 547, 340, 208, 127, 68, 25];
const firstAnchor = '2026-12-12T07:42:18.127Z';
const nextAnchor = '2026-12-12T07:50:41.121Z';
const earlier = (to, seconds) => new Date(Date.parse(to) - seconds * 1000).toISOString();
let anchor = firstAnchor, mode = 'normal', loaded = true, databaseFailure = false, iocFailure = false;
const sources = (to) => ips.map((src_ip, i) => ({
  src_ip, count: counts[i], geo: locations[i],
  first_seen: earlier(to, 85237 - i * 6137), last_seen: i === 9 ? '' : earlier(to, 16 + i * 1631),
  node_count: [9, 6, 7, 5, 5, 3, 2, 2, 1, 1][i],
  service_count: [6, 4, 3, 4, 3, 2, 2, 1, 0, null][i],
  pot_count: [21, 15, 9, 11, 9, 5, 4, 2, 0, 0][i],
}));
const iocs = Array.from({ length: 21 }, (_, i) => ({
  id: String(i), type: 'ip', value: i ? '192.0.2.' + (i + 1) : ipv6, confidence: i < 3 ? 95 : 70,
  source: '本地事件', first_seen: earlier(anchor, 39456), last_seen: earlier(anchor, i * 531),
}));
const calls = [], errors = [];
const reads = (path) => calls.filter((item) => item.path === path);
const latest = (path) => reads(path).at(-1)?.params;
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1024 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(() => {
    const role = localStorage.getItem('fixture-role') || 'viewer';
    localStorage.setItem('honeynet_token', 'fixture-token');
    localStorage.setItem('honeynet_user', JSON.stringify({ role, id: 'source-test', username: role }));
    window.WebSocket = class { close() {} };
  });
  await context.route('**/api/v1/**', async (route) => {
    const request = route.request(), url = new URL(request.url());
    const path = url.pathname.slice('/api/v1'.length), params = Object.fromEntries(url.searchParams);
    calls.push({ path, params, method: request.method() });
    const fail = (status, code) => route.fulfill({ status, json: { code, message: 'test error' } });
    let data = { items: [], total: 0 };
    if (path === '/platform/branding') data = { system_name: 'Honeynet' };
    if (path === '/dashboard/summary') data = { nodes: 12, online_nodes: 12, pots: 38, running_pots: 38, server_healthy: true };
    if (path === '/dashboard/trends') data = [];
    if (path === '/intel/sources') {
      if (params.src_ip === 'invalid') return fail(400, 'INVALID_SOURCE');
      if (params.to === 'invalid') return fail(400, 'INVALID_TIME_RANGE');
      if (!['24h', '7d'].includes(params.window)) return fail(400, 'INVALID_WINDOW');
      if (mode === 'error') return fail(503);
      const to = new Date(params.to || anchor).toISOString();
      const from = earlier(to, (params.window === '7d' ? 7 : 1) * 86400);
      const items = mode === 'empty' ? [] : mode === 'mismatch' ? sources(to).slice(0, 1) :
        sources(to).filter((row) => !params.src_ip || row.src_ip === params.src_ip);
      data = { from, to, items };
    }
    if (path === '/events') data = { items: [], total: 0, total_known: true };
    if (path === '/intel/database/status' || path === '/intel/database/update') {
      if (databaseFailure) return fail(503);
      data = { enabled: true, loaded, limited: mode === 'limited', record_count: mode === 'limited' ? 2 : 160020, source: '离线测试数据', ipv4_ipv6: true, download_ready: true,
        updating: false, lookup_mode: '本地', installed_at: earlier(anchor, 13900), database_updated_at: earlier(anchor, 18000) };
    }
    if (path === '/intel/database/query') data = { ip: params.ip, matched: true, tags: ['中危', '自动化访问'] };
    if (path === '/intel/iocs') {
      if (iocFailure) return fail(503);
      const page = Number(params.page), size = Number(params.page_size);
      data = { total: iocs.length, items: iocs.slice((page - 1) * size, page * size) };
    }
    await route.fulfill({ json: { data } });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(12_000);
  page.setDefaultNavigationTimeout(60_000);
  page.on('pageerror', (error) => errors.push(error.message));
  const button = (name) => page.getByRole('button', { name, exact: true });
  const link = (name) => page.getByRole('link', { name, exact: true });
  const search = page.getByRole('textbox', { name: '来源 IP' });
  const address = page.getByRole('textbox', { name: '情报 IP' });
  const rows = page.locator('.source-rankings tbody tr');
  const query = () => Object.fromEntries(new URL(page.url()).searchParams);
  const screenshot = async (name) => {
    await page.mouse.move(0, 0);
    await page.waitForTimeout(160);
    await page.screenshot({ path: `${out}/${name}.png` });
  };
  const fit = async () => {
    const overflow = await page.evaluate(() => Array.from(document.querySelectorAll(
      'html, .intel-page, .intel-page .table-panel, .intel-page .arco-card, .intel-search, .intel-page tbody tr'
    )).filter((item) => item.scrollWidth > item.clientWidth + 1).map((item) => [item.className, item.clientWidth, item.scrollWidth]));
    assert.deepEqual(overflow, []);
  };
  const key = async (locator) => { await locator.focus(); await page.keyboard.press('Enter'); };
  const open = async (params = {}) => page.goto(`${base}/intel?${new URLSearchParams(params)}`);

  await page.goto(`${base}/intel`);
  await rows.nth(9).waitFor();
  await page.waitForURL((url) => url.searchParams.get('to') === firstAnchor);
  assert.deepEqual(latest('/intel/sources'), { window: '24h' });
  assert.deepEqual([...new Set(calls.filter(({ path }) => path.startsWith('/intel/')).map(({ path }) => path))], ['/intel/sources']);
  assert.equal(await rows.count(), 10);
  assert.match(await rows.first().innerText(), /1,842/);
  assert.match(await rows.last().innerText(), /位置未记录/);
  assert.match(await rows.last().innerText(), /—/);
  assert.equal((await rows.last().locator('.source-reach').allInnerTexts()).join(','), '1,—,0');
  await fit();
  await screenshot('sources');
  await key(button('7 天'));
  await page.waitForURL((url) => url.searchParams.get('window') === '7d');
  await page.locator('.source-range time[datetime="' + earlier(firstAnchor, 604800) + '"]').waitFor();
  await rows.nth(9).waitFor();
  assert.deepEqual(latest('/intel/sources'), { window: '7d', to: firstAnchor });
  await search.fill(ipv4);
  await search.press('Enter');
  await button('查看排行').waitFor();
  await rows.first().waitFor();
  assert.equal(await rows.count(), 1, 'a .72 address must not match a .7 search');
  assert.equal(latest('/intel/sources').src_ip, ipv4);
  await search.fill(ipv6);
  await search.press('Enter');
  await link(`查看 ${ipv6} 的事件`).waitFor();
  const pinned = { window: '7d', src_ip: ipv6, to: firstAnchor };
  assert.deepEqual(query(), pinned);
  assert.deepEqual(latest('/intel/sources'), pinned);
  await fit();
  await key(link(`查看 ${ipv6} 的事件`));
  await page.getByText('没有符合筛选条件的事件').first().waitFor();
  const expected = { src_ip: ipv6, src_ip_match: 'exact', from: earlier(firstAnchor, 604800), to: firstAnchor };
  assert.deepEqual(query(), { ...expected, view: 'raw' });
  for (const [name, value] of Object.entries(expected)) assert.equal(latest('/events')[name], value);
  await page.goBack();
  await rows.first().waitFor();
  assert.equal(await search.inputValue(), ipv6);
  assert.deepEqual(query(), pinned);
  await key(link(`查询 ${ipv6} 的离线情报`));
  await page.getByText('数据库已就绪').waitFor();
  assert.equal(await address.inputValue(), ipv6);
  assert.equal(reads('/intel/database/query').length, 0);
  assert.equal(reads('/intel/iocs').length, 0);
  assert.equal(await button('立即更新').count(), 0);
  await address.press('Enter');
  await page.getByText('命中情报').waitFor();
  assert.equal(latest('/intel/database/query').ip, ipv6);
  await screenshot('sources-offline');
  await address.fill(ipv4);
  assert.equal(await page.getByText('命中情报').count(), 0);
  await page.goBack();
  await rows.first().waitFor();
  assert.deepEqual(query(), pinned);
  await button('查看排行').click();
  await rows.nth(9).waitFor();
  assert.deepEqual(query(), { window: '7d', to: firstAnchor });
  await page.goBack();
  await rows.first().waitFor();
  assert.equal(await search.inputValue(), ipv6);
  await page.goBack();
  await rows.first().waitFor();
  assert.equal(await search.inputValue(), ipv4);
  await page.goBack();
  await rows.nth(9).waitFor();
  assert.equal(await search.inputValue(), '');
  anchor = nextAnchor;
  await button('更新至现在').click();
  await page.waitForURL((url) => url.searchParams.get('to') === nextAnchor);
  assert.deepEqual(latest('/intel/sources'), { window: '7d' });
  await page.goBack();
  await rows.first().waitFor();
  assert.deepEqual(query(), { window: '7d', to: firstAnchor });
  console.log('Source ranking, pinned exact drilldown and offline prefill passed.');

  await open({ ...pinned, to: '2026-12-12T15:42:18.127+08:00' });
  await rows.first().waitFor();
  assert.equal(await search.inputValue(), ipv6);
  assert.equal(await rows.count(), 1);
  assert.equal(await button('7 天').getAttribute('aria-pressed'), 'true');
  assert.equal(new URL(await link(`查看 ${ipv6} 的事件`).getAttribute('href'), base).searchParams.get('to'), firstAnchor);
  await open({ src_ip: '192.0.2.211' });
  await page.getByText('该时段内未记录此来源的事件').waitFor();
  await button('查看排行').click();
  await rows.nth(9).waitFor();
  mode = 'empty';
  await open();
  await page.getByText('该时段内没有记录来源 IP 的事件').waitFor();
  mode = 'error';
  await open();
  await page.getByText('来源统计暂不可用，请稍后重试。').waitFor();
  assert.equal(await rows.count(), 0);
  mode = 'normal';
  await button('重试').click();
  await rows.nth(9).waitFor();
  mode = 'mismatch';
  await open(pinned);
  await button('重试').waitFor();
  assert.equal(await rows.count(), 0, 'never show links for an ignored source filter');
  mode = 'normal';
  await open({ src_ip: 'invalid' });
  await page.getByText('请输入完整的 IPv4 或 IPv6 地址。').waitFor();
  await button('重置').click();
  await rows.nth(9).waitFor();
  assert.equal(await search.inputValue(), '');
  await open({ to: 'invalid' });
  await page.getByText('截止时间无效，请更新至现在。').waitFor();
  await button('更新至现在').click();
  await rows.nth(9).waitFor();

  for (const width of [1190, 1024, 820, 640]) {
    await page.setViewportSize({ width, height: 900 });
    await fit();
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await fit();
  await screenshot('sources-390');
  await button('切换主题').click();
  await page.locator('html[data-theme="dark"]').waitFor();
  await page.locator('.intel-page .page-header').click();
  await screenshot('sources-dark-390');
  await search.fill(ipv6);
  await search.press('Enter');
  await link(`查看 ${ipv6} 的事件`).waitFor();
  await fit();
  await screenshot('sources-ipv6-dark-390');
  await page.setViewportSize({ width: 320, height: 730 });
  await fit();
  await screenshot('sources-ipv6-dark-320');
  mode = 'limited';
  await link(`查询 ${ipv6} 的离线情报`).click();
  await page.getByText('数据量有限').waitFor();
  await page.getByText(/未命中不代表安全/).waitFor();
  mode = '';
  assert.equal(await address.inputValue(), ipv6);
  assert.equal(reads('/intel/database/query').length, 1);
  await button('查询').click();
  await page.getByText('命中情报').waitFor();
  await fit();
  await screenshot('sources-offline-dark-320');
  await link('私有 IOC').click();
  await page.getByText('共 21 条指标').waitFor();
  await fit();
  await screenshot('sources-iocs-dark-320');
  assert.deepEqual(latest('/intel/iocs'), { page: '1', page_size: '20' });
  await key(page.locator('.arco-pagination li').last());
  await page.getByText('192.0.2.21').waitFor();
  assert.equal(query().page, '2');
  assert.deepEqual(latest('/intel/iocs'), { page: '2', page_size: '20' });
  await link('来源排行').click();
  await rows.first().waitFor();
  assert.deepEqual(query(), { src_ip: ipv6, to: nextAnchor });
  await page.goBack();
  await page.getByText('192.0.2.21').waitFor();
  iocFailure = true;
  await button('刷新').click();
  await page.getByText('无法读取私有 IOC，请稍后刷新。').waitFor();
  iocFailure = false;
  await button('刷新').click();
  await page.getByText('192.0.2.21').waitFor();

  const dbURL = { tab: 'database', ip: ipv6 };
  const checks = reads('/intel/database/query').length;
  await page.evaluate(() => localStorage.setItem('fixture-role', 'operator'));
  await open(dbURL);
  await page.getByText('数据库已就绪').waitFor();
  assert.equal(await button('立即更新').count(), 0);
  loaded = false;
  await page.evaluate(() => localStorage.setItem('fixture-role', 'admin'));
  await open(dbURL);
  await page.getByText('等待首次更新').waitFor();
  assert.ok(await button('立即更新').isEnabled());
  assert.ok(await button('查询').isDisabled());
  await address.press('Enter');
  await fit();
  databaseFailure = true;
  await button('刷新').click();
  await page.getByText('无法读取数据库状态，请稍后刷新。').waitFor();
  assert.equal(await button('立即更新').count(), 0);
  assert.ok(await button('查询').isDisabled());
  assert.equal(reads('/intel/database/query').length, checks);
  assert.equal(reads('/intel/database/update').length, 0, 'no automatic database downloads');
  assert.deepEqual(calls.filter(({ method }) => method !== 'GET'), []);
  assert.deepEqual(errors, []);
  console.log('PASS source activity, exact windows, keyboard and history, offline roles, IOC pagination, mobile, dark mode, empty and failure states.');
} finally {
  await browser.close();
}
