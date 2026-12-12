// Deterministic UI checks. All API requests are intercepted in this browser.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:5181';
const out = process.env.CONSOLE_SCREENSHOTS || 'output/alert-evidence-2026-12-12';
await mkdir(out, { recursive: true });

const id = (n) => `00000000-1234-4567-8901-${String(n).padStart(12, '0')}`;
const event = {
  event_id: id(1), event_type: 'web.credential', ts: '2026-12-12T04:12:34.321Z',
  src_ip: '198.51.100.9', src_port: 45210, node_id: 'node-1', node_name: '办公网入口', pot_id: id(100),
  service: 'http', dst_ip: '192.0.2.4', observed_dst_ip: '192.0.2.4', display_dst_ip: '203.0.113.12', dst_port: 8080, geo: '未知位置',
  evidence_redacted: true, sensitive_visible: false, sensitive_reveal_audited: false,
  payload: { method: 'POST', path: '/login', password: '••••••••', body: { redacted: true, kind: 'text', byte_length: 30, sha256: 'a'.repeat(64) } },
  tags: ['credential'], detections: [
    { rule_key: 'info', name: '登录页访问', severity: 'info', stage: 'server', source: 'builtin' },
    { rule_key: 'login', name: '重复凭据尝试', severity: 'high', stage: 'server', source: 'builtin', confirmed: true },
  ],
};
const ipv6 = '2001:0db8:1234:1234:1234:1234:1234:1234';
const second = { ...event, event_id: id(2), pot_id: id(200), dst_ip: ipv6, observed_dst_ip: ipv6, ts: '2026-12-12T04:15:34.321Z', event_type: 'ssh.credential', service: 'ssh', dst_port: 22, payload: { protocol: 'ssh' }, detections: [] };
const rows = Array.from({ length: 20 }, (_, index) => ({
  id: `alert-${index + 1}`, event_id: index === 2 ? '' : id(index + 1),
  title: ['办公网入口出现重复凭据尝试', 'SSH 服务出现凭据尝试', '历史告警', '早期 Web 访问', '登录页访问', '事件引用待核对'][index] || `Web 服务访问记录 ${index + 1}`,
  description: index === 1 ? '登录凭据命中检测规则。' : '来源 198.51.100.9 访问目标端口 8080',
  level: index === 0 ? 'high' : 'medium', status: 'new', service: index === 1 ? 'ssh' : 'http',
  source_ip: event.src_ip, created_at: '2026-12-12T05:45:00.000Z',
}));
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(() => {
    const role = localStorage.getItem('fixture-role') || 'operator';
    localStorage.setItem('honeynet_token', 'fixture-token');
    localStorage.setItem('honeynet_user', JSON.stringify({ role, username: role, id: `fixture-${role}` }));
    window.WebSocket = class { close() {} };
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: async (value) => { window.fixtureClipboard = value; } } });
  });
  const requests = [], errors = [];
  const reveals = () => requests.filter((r) => r.params.include_sensitive === 'true');
  let unavailable = true, auditDenied = false, delayReveal, defaultRaw = false;
  await context.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const url = new URL(request.url()), path = url.pathname.slice('/api/v1'.length);
    const params = Object.fromEntries(url.searchParams);
    requests.push({ path, params, method: request.method() });
    const fail = (status, message) => route.fulfill({ status, json: { message } });
    let data = { items: [], total: 0 };
    if (path === '/platform/branding') data = { system_name: 'Honeynet' };
    if (path === '/dashboard/trends') data = [];
    if (path === '/dashboard/summary') data = { new_alerts: 40, nodes: 1, pots: 2, online_nodes: 1, running_pots: 2, server_healthy: true };
    if (path === '/pot-services') data = { items: [{ code: 'http', name: 'HTTP' }, { code: 'ssh', name: 'SSH' }] };
    if (path === '/nodes') data = { items: [{ id: 'node-1', name: '办公网入口', ip: event.dst_ip }] };
    if (path === '/ai/status') data = { enabled: false };
    if (path === '/alerts') data = params.status === 'acked'
      ? { total: 1, items: [{ ...rows[0], status: 'acked' }] } : { items: rows, total: 40 };
    if (path === '/events') {
      const items = params.risk_level === 'unrated' ? [] : [second, event].filter((item) =>
        (!params.dst_ip || params.dst_ip === item.dst_ip) && (!params.pot_id || params.pot_id === item.pot_id));
      data = { items, total: items.length, total_known: true, max_page: 100 };
    }
    if (path.startsWith('/events/')) {
      const eventID = path.split('/').at(-1);
      if (eventID === id(4)) return fail(404, '事件不存在');
      if (eventID === id(5) && unavailable) return fail(503, '服务暂不可用');
      data = { ...(eventID === id(2) ? second : event), event_id: eventID === id(6) ? id(7) : eventID };
      if (params.include_sensitive || defaultRaw) {
        if (delayReveal) await delayReveal;
        if (auditDenied) return fail(503, '审计暂不可用');
        data = { ...data, evidence_redacted: false, sensitive_visible: true, sensitive_reveal_audited: !defaultRaw,
          payload: { ...data.payload, password: 'fixture-secret' }, raw_packet: 'POST /login HTTP/1.1' };
      }
    }
    await route.fulfill({ json: { data } });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(12_000);
  page.setDefaultNavigationTimeout(60_000); // Allow a cold Vite server to compile the console.
  page.on('pageerror', (error) => errors.push(error.message));
  const drawer = page.locator('.evidence-drawer:visible');
  const button = (name) => page.getByRole('button', { name, exact: true });
  const queue = `${base}/alerts?status=new&page=2`;
  const openAlert = (index) => page.locator('tr, article').filter({ hasText: rows[index].title }).getByRole('button', { name: '查看证据' }).click();
  const close = async () => {
    await button('关闭事件详情').click();
    await drawer.waitFor({ state: 'hidden' });
  };
  const fit = async () => {
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'page overflows viewport');
    assert.ok(await page.locator('.event-target-condition').evaluateAll((tags) =>
      tags.every((tag) => tag.scrollWidth <= tag.clientWidth + 1 && tag.getBoundingClientRect().right <= innerWidth)
    ), 'target condition is clipped');
    if (await drawer.count()) {
      assert.ok(await drawer.locator('.arco-drawer-content').evaluate((element) => element.scrollWidth <= element.clientWidth + 1), 'drawer overflows viewport');
    }
  };
  const screenshot = async (name) => {
    await page.mouse.move(1, 1);
    await page.waitForTimeout(260);
    await page.screenshot({ path: `${out}/${name}.png` });
  };

  await page.goto(`${base}/dashboard`);
  await page.getByRole('link', { name: rows[0].title, exact: true }).click();
  await drawer.getByText(id(1), { exact: true }).waitFor();
  await close();
  assert.equal(page.url(), `${base}/alerts?status=new`);
  await page.goto(queue);
  await page.getByText('未关联事件', { exact: true }).waitFor();
  assert.equal(await button('查看证据').count(), rows.length - 1);
  await screenshot('alerts-1440');
  await openAlert(0);
  await drawer.getByText(id(1), { exact: true }).waitFor();
  const location = new URL(page.url());
  assert.deepEqual(Object.fromEntries(location.searchParams), { status: 'new', page: '2', event_id: id(1) });
  assert.ok(!requests.some((r) => r.path === '/events'), 'queue must not match by IP or page through events');
  assert.equal(reveals().length, 0);
  await drawer.getByText('此事件未保存原始请求包。', { exact: true }).waitFor();
  assert.ok(!(await drawer.innerText()).includes('HTTP/1.1'));
  await screenshot('evidence-1440');
  await button('查看敏感原文').click();
  await drawer.getByText('fixture-secret', { exact: true }).waitFor();
  assert.equal(reveals().length, 1);
  assert.equal(reveals()[0].path, `/events/${id(1)}`);
  await button('复制事件链接').click();
  const link = await page.evaluate(() => window.fixtureClipboard);
  assert.equal(link, `${base}/events?event_id=${id(1)}`);
  assert.ok(!page.url().includes('include_sensitive'));
  await page.goBack();
  await drawer.waitFor({ state: 'hidden' });
  assert.equal(page.url(), queue);
  await page.goForward();
  await button('查看敏感原文').waitFor();
  assert.equal(await drawer.getByText('fixture-secret').count(), 0);
  await button('同一来源 · 前后 15 分钟').click();
  await page.waitForURL('**/events?*');
  await page.locator('.event-browser').getByText('重复凭据尝试', { exact: true }).waitFor();
  const investigation = Object.fromEntries(new URL(page.url()).searchParams);
  assert.deepEqual(investigation, {
    src_ip: event.src_ip, src_ip_match: 'exact', view: 'raw',
    from: '2026-12-12T03:57:34.321Z', to: '2026-12-12T04:27:34.321Z',
  });
  const latestList = () => requests.filter((r) => r.path === '/events').at(-1).params;
  for (const key of ['src_ip', 'src_ip_match', 'from', 'to']) assert.equal(latestList()[key], investigation[key]);
  await page.getByText('已复制事件链接').waitFor({ state: 'hidden' });
  await screenshot('source-window-1440');
  await page.goBack();
  await drawer.getByText(id(1), { exact: true }).waitFor();
  await close();
  assert.equal(page.url(), queue);

  await openAlert(3);
  await drawer.getByText('未找到原始事件').waitFor();
  await close();
  await openAlert(4);
  await drawer.getByText('事件查询暂不可用').waitFor();
  unavailable = false;
  await drawer.getByRole('button', { name: '重试' }).click();
  await drawer.getByText(id(5), { exact: true }).waitFor();
  await close();
  await openAlert(5);
  await drawer.getByText('事件 ID 不一致，未展示证据').waitFor();
  assert.equal(await button('查看敏感原文').count(), 0);
  await close();
  await openAlert(19);
  await drawer.getByText(id(20), { exact: true }).waitFor();
  const before = await page.evaluate(() => window.scrollY);
  await close();
  assert.ok(before > 0 && Math.abs(before - await page.evaluate(() => window.scrollY)) < 5, 'queue scroll restored');

  // Closing the drawer must discard a late audit response, even when the
  // next opened event has the same source and service.
  let release;
  delayReveal = new Promise((resolve) => { release = resolve; });
  await openAlert(0);
  const pending = page.waitForRequest((request) => request.url().includes('include_sensitive=true'));
  await button('查看敏感原文').click();
  await pending;
  await close();
  await openAlert(1);
  await drawer.getByText(id(2), { exact: true }).waitFor();
  release();
  delayReveal = undefined;
  await page.waitForTimeout(150);
  assert.equal(await drawer.getByText('fixture-secret').count(), 0);
  auditDenied = true;
  await button('查看敏感原文').click();
  await page.getByText('审计暂不可用', { exact: true }).waitFor();
  assert.equal(await drawer.getByText('fixture-secret').count(), 0);
  auditDenied = false;
  await close();
  const afterActions = reveals().length;

  await page.goto(`${base}/alerts?status=acked`);
  await page.getByText(rows[0].title).waitFor();
  assert.equal(await button('确认').count(), 0);
  await openAlert(0);
  await drawer.getByText(id(1), { exact: true }).waitFor();
  await close();

  const filters = { risk_level: 'high', service: 'retired-http', event_type: 'legacy.file', view: 'raw', from: investigation.from, to: investigation.to };
  await page.goto(`${base}/events?${new URLSearchParams(filters)}`);
  await page.locator('.event-browser').getByText('重复凭据尝试', { exact: true }).waitFor();
  for (const key of ['risk_level', 'service', 'event_type', 'from', 'to']) assert.equal(latestList()[key], filters[key]);
  const controls = await page.locator('.event-filter-grid').innerText();
  for (const label of ['retired-http', 'legacy.file', '高危']) assert.ok(controls.includes(label), label);
  await button('详情').first().click();
  await drawer.getByText(id(2), { exact: true }).waitFor();
  await close();
  assert.deepEqual(Object.fromEntries(new URL(page.url()).searchParams), filters);
  await button('重置').click();
  await page.waitForURL(`${base}/events`);
  await page.getByText('聚合视图', { exact: true }).waitFor();
  await page.locator('tr').filter({ hasText: '办公网入口' }).first().click();
  await button('详情').first().click();
  await drawer.getByText(id(2), { exact: true }).waitFor();
  await close();
  assert.equal(latestList().risk_level, undefined);
  await page.goto(`${base}/events?risk_level=unrated&view=raw`);
  await page.getByText('没有符合筛选条件的事件').waitFor();
  assert.equal(latestList().risk_level, 'unrated');

  const target = { ...investigation, pot_id: event.pot_id, dst_ip: event.dst_ip, service: event.service, risk_level: 'high' };
  await page.goto(`${base}/events?${new URLSearchParams(target)}`);
  await page.getByText(`观测目标 ${event.dst_ip}`, { exact: true }).waitFor();
  await page.getByText(event.display_dst_ip, { exact: true }).waitFor();
  for (const [key, value] of Object.entries(target)) if (key !== 'view') assert.equal(latestList()[key], value);
  assert.equal(await button('详情').count(), 1);
  await screenshot('target-filters-1440');
  await button('详情').click();
  await drawer.getByText(id(1), { exact: true }).waitFor();
  await close();
  assert.deepEqual(Object.fromEntries(new URL(page.url()).searchParams), target);

  const changeTarget = async (action, expected) => {
    const request = page.waitForRequest((request) => new URL(request.url()).pathname === '/api/v1/events');
    await action();
    const sent = new URL((await request).url()).searchParams;
    for (const key of ['pot_id', 'dst_ip', 'src_ip', 'src_ip_match', 'service', 'risk_level', 'from', 'to']) {
      assert.equal(sent.get(key), expected[key] || null, key);
    }
    assert.deepEqual(Object.fromEntries(new URL(page.url()).searchParams), expected);
  };
  const { dst_ip, ...instanceOnly } = target;
  await changeTarget(() => button('清除目标 IP').click(), instanceOnly);
  await button('目标筛选').click();
  assert.equal(await page.getByPlaceholder('实例 ID').inputValue(), event.pot_id);
  await page.getByPlaceholder('目标 IP').fill(` ${dst_ip} `);
  await changeTarget(() => button('查询').click(), target);
  const { pot_id, ...addressOnly } = target;
  await changeTarget(() => button('清除实例 ID').click(), addressOnly);
  await button('目标筛选').click();
  await page.getByPlaceholder('实例 ID').fill(pot_id);
  await changeTarget(() => page.getByPlaceholder('实例 ID').press('Enter'), target);
  await changeTarget(() => button('重置').click(), {});
  assert.equal(await page.locator('.event-target-condition').count(), 0);

  await page.evaluate(() => localStorage.setItem('fixture-role', 'viewer'));
  await page.goto(`${link}&include_sensitive=true`);
  await drawer.getByText(id(1), { exact: true }).waitFor();
  assert.equal(await button('查看敏感原文').count(), 0);
  assert.equal(await drawer.getByText('fixture-secret').count(), 0);
  await close();
  assert.equal(page.url(), `${base}/events`);
  assert.equal(reveals().length, afterActions, 'links never trigger an audited reveal');
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(queue);
  await page.locator('article').first().waitFor();
  assert.equal(await button('确认').count(), 0);
  await fit();
  await screenshot('alerts-390');
  await openAlert(0);
  await drawer.getByText(id(1), { exact: true }).waitFor();
  await fit();
  await screenshot('evidence-390');
  await button('同一来源 · 前后 15 分钟').click();
  await page.waitForURL('**/events?*');
  await drawer.waitFor({ state: 'hidden' });
  await page.locator('.event-browser article').first().waitFor();
  await fit();
  await screenshot('source-window-390');
  await button('详情').first().click();
  await drawer.getByText(id(2), { exact: true }).waitFor();
  await close();
  assert.deepEqual(Object.fromEntries(new URL(page.url()).searchParams), investigation);
  await button('切换主题').click();
  await button('详情').last().click();
  await drawer.getByText(id(1), { exact: true }).waitFor();
  await screenshot('evidence-dark-390');
  await fit();
  await close();
  const mobileTarget = { view: 'raw', dst_ip: ipv6, pot_id: second.pot_id };
  await page.goto(`${base}/events?${new URLSearchParams(mobileTarget)}`);
  await page.locator('article').first().waitFor();
  assert.equal(latestList().dst_ip, ipv6);
  assert.equal(latestList().pot_id, second.pot_id);
  assert.equal(await page.locator('.event-target-condition').count(), 2);
  await fit();
  await screenshot('target-filters-390');
  await button('目标筛选').click();
  assert.equal(await page.getByPlaceholder('目标 IP').inputValue(), ipv6);
  await fit();
  await page.setViewportSize({ width: 320, height: 700 });
  await fit();
  await page.setViewportSize({ width: 390, height: 844 });
  await changeTarget(() => button('清除实例 ID').click(), { view: 'raw', dst_ip: ipv6 });
  await button('详情').click();
  await drawer.getByText(id(2), { exact: true }).waitFor();
  await close();
  assert.equal(new URL(page.url()).searchParams.get('dst_ip'), ipv6);
  defaultRaw = true;
  await page.goto(link);
  await drawer.getByText('fixture-secret', { exact: true }).waitFor();
  await drawer.getByText(/服务端未启用脱敏/).waitFor();
  assert.equal(reveals().length, afterActions);
  assert.deepEqual(requests.filter((r) => r.method !== 'GET'), []);
  assert.deepEqual(errors, []);
  console.log('PASS: alert evidence ID, queue state, sharing, history, raw and grouped events, exact source window, risk, IPv4/IPv6 target IP and instance filters, unavailable evidence, role and audit boundaries, mobile and dark mode.');
} finally { await browser.close(); }
