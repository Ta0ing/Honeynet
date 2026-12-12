// Run against the local console with all API reads replaced by fixtures.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:5182';
const out = process.env.CONSOLE_SCREENSHOTS;
if (out) await mkdir(out, { recursive: true });
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1100 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(() => {
    localStorage.setItem('honeynet_token', 'fixture-token');
    localStorage.setItem('honeynet_user', JSON.stringify({ id: 'viewer', username: 'viewer', role: 'viewer' }));
    window.WebSocket = class {
      constructor() { window.emitEvent = () => this.onmessage?.({ data: JSON.stringify({ type: 'event.new' }) }); }
      close() {}
    };
  });
  let observed = '2026-08-05T23:10:21.456Z';
  let mode = 'full';
  const insights = [], events = [], writes = [], errors = [], reads = [];
  const buckets = values => Object.entries(values).map(([name, count]) => ({ name, count }));
  const firstPot = '10203040-aaaa-4000-bbbb-000000000001';
  const secondPot = '10203040-aaaa-4000-bbbb-000000000002';
  const retiredPot = 'ffeeddcc-aaaa-4000-bbbb-000000000003';
  const ipv6 = '2001:0db8:1234:5678:eabc:0000:0000:0017';
  const data = {
    total: 1284,
    services: buckets({ http: 614, ssh: 281, mysql: 130, mqtt: 82, 'archive+v2&blue': 42 }),
    pots: buckets({ [firstPot]: 401, [secondPot]: 213, [retiredPot]: 145, 'abcd0004': 104, 'abcd0005': 28 }),
    pot_names: { [firstPot]: '办公网入口', [secondPot]: '办公网入口', abcd0004: '财务系统数据库', abcd0005: '设备消息服务' },
    target_ips: buckets({ '192.0.2.1': 415, '192.0.2.10': 302, '2001:db8:12:34::7': 172, [ipv6]: 139, '198.51.100.4': 84 }),
    event_types: buckets({ 'web.request': 481, 'ssh.credential': 302, 'mysql.query': 172, 'port.scan': 139, 'mqtt.publish': 84 }),
    risks: buckets({ unrated: 764, medium: 188, low: 186, high: 93, info: 47, critical: 6 }),
  };
  const windowFor = to => ({ from: new Date(Date.parse(to) - 86_400_000).toISOString(), to });
  await context.route('**/api/v1/**', async route => {
    const request = route.request();
    const url = new URL(request.url());
    const params = Object.fromEntries(url.searchParams);
    const path = url.pathname.slice('/api/v1'.length);
    reads.push(path);
    if (request.method() !== 'GET') writes.push(path);
    const reply = data => route.fulfill({ json: { data } });
    const unavailable = () => route.fulfill({ status: 503, json: { message: 'fixture unavailable' } });
    switch (path) {
      case '/platform/branding': return reply({ system_name: 'Honeynet' });
      case '/dashboard/summary': return mode === 'summary-failed' ? unavailable() : reply({
        observed_at: observed, events_24h: mode === 'empty' ? 0 : data.total, nodes: 3, online_nodes: 3,
        pots: 8, running_pots: 8, new_alerts: 0, unsettled_pots: 0, server_healthy: true,
      });
      case '/dashboard/trends': return reply([]);
      case '/dashboard/insights':
        insights.push(params);
        if (mode === 'error') return unavailable();
        if (mode === 'unrated') return reply({
          ...windowFor(observed), total: 8, services: [], pots: [], target_ips: [],
          event_types: buckets({ 'port.scan': 8 }), risks: buckets({ unrated: 8 }),
        });
        return reply({ ...windowFor(params.to || observed), ...(mode === 'empty'
          ? { total: 0, services: [], pots: [], target_ips: [], event_types: [], risks: [] } : data) });
      case '/pot-services':
        return reply({ items: ['http', 'ssh', 'mysql', 'mqtt'].map(code => ({ code, name: code.toUpperCase() })) });
      case '/events': {
        events.push(params);
        const key = params.service || params.pot_id || params.dst_ip || params.event_type || params.risk_level;
        const count = [...data.services, ...data.pots, ...data.target_ips, ...data.event_types, ...data.risks]
          .find(row => row.name === key)?.count ?? data.total;
        return reply({ items: [], total: count, total_known: true });
      }
      default: return reply({ items: [], total: 0 });
    }
  });

  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.setDefaultNavigationTimeout(30_000);
  page.on('pageerror', error => errors.push(error.message));
  await page.clock.install();
  const card = page.locator('.event-insights');
  const dashboard = async () => {
    await page.goto(`${base}/dashboard`);
    await card.getByText('HTTP', { exact: true }).waitFor();
  };
  await dashboard();
  assert.equal(await card.locator('.ei-ranking a').count(), 10);
  assert.equal(await card.locator('.ei-legend a').count(), 6);
  assert.equal(events.length, 0, 'the dashboard should not download a page of raw events');
  assert.equal(insights.at(-1).to, observed);
  const checkWidth = async (width, suffix = '') => {
    await page.setViewportSize({ width, height: 1100 });
    await card.scrollIntoViewIfNeeded();
    const overflow = await card.evaluate(element => [element, ...element.querySelectorAll('section, .ei-risk-body, .ei-legend')]
      .filter(el => el.scrollWidth > el.clientWidth + 1).map(el => el.className));
    assert.deepEqual(overflow, [], `overflow at ${width}px: ${overflow}`);
    if (out) await card.screenshot({ path: `${out}/event-insights-${width}${suffix}.png` });
  };

  // Local time and a websocket burst must not shift existing links or
  // repeatedly trigger a scan. The next read must pick up the latest clock.
  const previous = observed;
  const count = insights.length;
  for (const second of [23, 24, 25]) {
    await page.clock.fastForward(2100);
    observed = `2026-08-05T23:10:${second}.456Z`;
    const summary = page.waitForResponse(response => response.url().endsWith('/dashboard/summary'));
    await page.evaluate(() => window.emitEvent());
    await summary;
  }
  assert.equal(insights.length, count);
  assert.equal(new URL(await card.locator('.ei-all').getAttribute('href'), base).searchParams.get('to'), previous);
  await page.clock.fastForward(10_100);
  await card.locator(`time[datetime="${observed}"]`).waitFor();
  assert.equal(insights.length, count + 1);
  assert.equal(insights.at(-1).to, observed);

  for (const width of [1440, 1280, 1100, 820, 640, 390, 320]) await checkWidth(width);
  const switchTo = async name => {
    const button = card.getByRole('button', { name, exact: true });
    await button.click();
    assert.equal(await button.getAttribute('aria-pressed'), 'true');
  };
  const readCount = reads.length;
  await switchTo('蜜罐实例');
  await card.getByRole('link', { name: /办公网入口 …00000001/ }).waitFor();
  await card.getByRole('link', { name: /办公网入口 …00000002/ }).waitFor();
  await card.getByRole('link', { name: /实例 ffeeddcc/ }).waitFor();
  await checkWidth(320, '-instances');
  await switchTo('目标 IP');
  await card.getByText(ipv6, { exact: true }).waitFor();
  await checkWidth(320, '-targets');
  await checkWidth(1440, '-targets');
  await switchTo('蜜罐服务');
  assert.equal(reads.length, readCount, 'switching existing dimensions should not trigger any API calls');
  await page.getByRole('button', { name: '切换主题' }).click();
  await page.mouse.move(0, 0);
  await page.locator('html[data-theme="dark"]').waitFor();
  if (out) await card.screenshot({ path: `${out}/event-insights-dark.png` });

  // Hit the middle of the medium segment, independently of the legend.
  const ring = card.locator('.ei-ring');
  const { width } = await ring.boundingBox();
  const angle = 2 * Math.PI * (6 + 93 + 188 / 2) / data.total;
  await ring.click({ position: {
    x: width * (.5 + .43 * Math.sin(angle)), y: width * (.5 - .43 * Math.cos(angle)),
  } });
  await page.waitForURL('**/events?*risk_level=medium');
  await page.getByText('共 188 条事件', { exact: true }).waitFor();
  await page.goBack();
  await card.getByText('HTTP', { exact: true }).waitFor();
  for (const [label, filter, target, width] of [
    [/^蜜罐服务 HTTP，/, { service: 'http' }],
    [/^蜜罐服务 archive/, { service: 'archive+v2&blue' }],
    [/^行为类型 MQTT/, { event_type: 'mqtt.publish' }],
    [/^高危，/, { risk_level: 'high' }],
    [/^未评级，/, { risk_level: 'unrated' }],
    [/办公网入口 …00000002/, { pot_id: secondPot }, '蜜罐实例', 1440],
    [/目标 IP 192\.0\.2\.1，/, { dst_ip: '192.0.2.1' }, '目标 IP', 1440],
    [/实例 ffeeddcc/, { pot_id: retiredPot }, '蜜罐实例', 390],
    [/目标 IP 2001:0db8/, { dst_ip: ipv6 }, '目标 IP', 390],
    [/^查看全部/, {}],
  ]) {
    if (width) await page.setViewportSize({ width, height: 1100 });
    if (target) await switchTo(target);
    const link = card.getByRole('link', { name: label });
    const read = page.waitForResponse(response => {
      const url = new URL(response.url());
      return url.pathname === '/api/v1/events' && Object.entries(filter).every(([key, value]) => url.searchParams.get(key) === value);
    });
    if (target) await link.click();
    else await link.press('Enter');
    const requestParams = new URL((await read).url()).searchParams;
    const expected = { ...windowFor(observed), ...filter };
    assert.deepEqual(Object.fromEntries(new URL(page.url()).searchParams), { ...expected, view: 'raw' });
    assert.deepEqual(Object.fromEntries(requestParams), { ...expected, pagination: 'page', page: '1', page_size: '10', include_total: 'true' });
    if (target) await page.locator('.event-target-condition').getByText(filter.pot_id || filter.dst_ip, { exact: true }).waitFor();
    await page.goBack();
    await card.getByText('HTTP', { exact: true }).waitFor();
  }
  mode = 'error';
  await page.reload();
  await card.getByText('事件分布暂不可用。').waitFor();
  assert.equal(await card.getByRole('link').count(), 0);
  mode = 'empty';
  await card.getByRole('button', { name: '重试' }).click();
  await card.getByText('近 24 小时暂无事件').waitFor();
  assert.equal(await card.getByRole('link').count(), 0);
  mode = 'unrated';
  await page.reload();
  await card.getByText('暂无蜜罐服务事件').waitFor();
  for (const target of ['蜜罐实例', '目标 IP']) {
    await switchTo(target);
    await card.getByText(`暂无${target}事件`).waitFor();
  }
  assert.equal(await card.locator('.ei-legend a').count(), 1);
  assert.equal(await card.locator('.ei-ring circle').count(), 1);
  await card.getByRole('link', { name: '未评级，查看 8 条事件' }).waitFor();
  mode = 'summary-failed';
  await dashboard();
  assert.equal(insights.at(-1).to, undefined);
  assert.deepEqual(writes, []);
  assert.deepEqual(errors, []);
  console.log('Event insights: ranks, risk, time windows, throttling, links, responsive layout and recovery passed.');
} finally {
  await browser.close();
}
