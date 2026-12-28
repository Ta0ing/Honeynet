// Isolated viewer session. No request reaches a live API.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:5185';
const out = process.env.CONSOLE_SCREENSHOTS || 'output/screen';
await mkdir(out, { recursive: true });

const to = '2026-12-12T06:15:00Z';
const ips = ['203.0.113.42', '2001:db8::6', '198.51.100.38', '192.0.2.82', '203.0.113.117', '192.0.2.34', '198.51.100.22', '192.0.2.201'];
const sources = [1236, 865, 521, 413, 337, 264, 131, 97].map((count, index) => ({ src_ip: ips[index], count }));
const services = [
  ['web.request', 'http', 8080], ['ssh.credential', 'ssh', 22], ['dns.query', 'dns', 53],
  ['web.credential', 'http', 8080], ['mysql.connection', 'mysql', 3306], ['redis.command', 'redis', 6379],
];
const rows = Array.from({ length: 12 }, (_, index) => {
  const [event_type, service, dst_port] = services[index % services.length];
  return {
    event_id: 'event:' + index, event_type, service, dst_port, src_ip: ips[index % ips.length], src_port: 48310 + index,
    ts: new Date(Date.parse(to) - (index * 83 + 12) * 1000).toISOString(),
    node_name: index ? '办公网入口' : '研发网入口', node_address: '192.0.2.20', dst_ip: '192.0.2.41', display_dst_ip: '203.0.113.142',
    payload: { password: 'fixture-secret' }, raw_packet: 'fixture-packet',
  };
});
const trends = [1241, 833, 1108, 1812, 967, 1538, 1320].map((count, i) => ({ day: '2026-12-' + String(i + 6).padStart(2, '0'), count }));
const summary = { nodes: 18, online_nodes: 17, pots: 96, running_pots: 93, events_24h: 1528, new_alerts: 8, unsettled_pots: 2, server_healthy: true };
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(() => {
    localStorage.setItem('honeynet_token', 'fixture-token');
    localStorage.setItem('honeynet_user', JSON.stringify({ id: 'viewer', username: 'viewer', role: 'viewer' }));
    window.WebSocket = class { close() {} };
  });
  const requests = [], errors = [];
  let events = rows, ranking = sources;
  await context.route('**/api/v1/**', route => {
    const req = route.request(), url = new URL(req.url());
    const path = url.pathname.slice('/api/v1'.length);
    requests.push({ path, query: url.search, method: req.method(), screen: req.frame().url().endsWith('/screen') });
    let data = { items: [], total: 0 };
    if (path === '/platform/branding') data = { system_name: 'Honeynet' };
    if (path === '/dashboard/summary') data = summary;
    if (path === '/dashboard/trends') data = trends;
    if (path === '/dashboard/top-attackers') data = ranking;
    if (path === '/dashboard/recent-events') {
      if (!events) return route.fulfill({ status: 503, json: { message: 'unavailable' } });
      data = { items: events };
    }
    if (path.startsWith('/events/')) data = rows.find(row => row.event_id === decodeURIComponent(path.split('/').pop()));
    if (path === '/intel/sources') data = { from: '2026-12-05T06:15:00Z', to, items: sources.filter(row => row.src_ip === url.searchParams.get('src_ip')) };
    return route.fulfill({ json: { data } });
  });

  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.setDefaultNavigationTimeout(30_000);
  page.on('pageerror', error => errors.push(error.message));
  await page.clock.install({ time: new Date(to) });
  const open = () => page.goto(base + '/screen');
  const map = page.locator('.screen-map'), feed = page.locator('.screen-feed'), rank = page.locator('.screen-sources');
  const sourceURL = ip => '/intel?src_ip=' + encodeURIComponent(ip) + '&window=7d';
  const eventURL = id => '/events?event_id=' + encodeURIComponent(id) + '&view=raw';
  const fits = async () => {
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.deepEqual(await page.locator('.security-screen, .screen-grid, .screen-panel, .screen-route, .screen-feed, .screen-sources, .screen-chart')
      .evaluateAll(nodes => nodes.filter(n => n.scrollWidth > n.clientWidth).map(n => n.className)), []);
  };
  await open();
  await map.getByText('研发网入口').waitFor();
  await feed.locator('li').nth(11).waitFor();
  await rank.locator('li').nth(6).waitFor();
  await page.locator('.screen-chart > div').nth(6).waitFor();
  assert.equal(await rank.locator('li').count(), 7);
  assert.match(await map.innerText(), /14:14:48/);
  assert.match(await map.innerText(), /192\.0\.2\.41:8080/);
  assert.doesNotMatch(await map.innerText(), /办公网入口|203\.0\.113\.142/);
  assert.doesNotMatch(await page.locator('body').innerText(), /fixture-secret|fixture-packet|TCP\//);
  assert.equal(await map.getByText(ips[0]).getAttribute('href'), sourceURL(ips[0]));
  assert.equal(await map.getByText('查看事件详情').getAttribute('href'), eventURL(rows[0].event_id));
  assert.equal(await rank.getByText(ips[1]).getAttribute('href'), sourceURL(ips[1]));
  assert.equal(await feed.getByText(ips[1]).first().getAttribute('href'), sourceURL(ips[1]));
  await fits();
  await page.screenshot({ path: out + '/screen.png' });

  await rank.getByText(ips[1]).click();
  await page.locator('.source-rankings').getByText(ips[1], { exact: true }).waitFor();
  assert.equal(new URL(page.url()).searchParams.get('window'), '7d');
  await open();
  await feed.locator('li').nth(1).locator('a[href^="/events"]').click();
  await page.locator('.evidence-drawer').getByText(rows[1].event_id, { exact: true }).waitFor();
  assert.equal(page.url(), base + eventURL(rows[1].event_id));
  await open();
  await map.getByText('查看事件详情').click();
  await page.locator('.evidence-drawer').getByText(rows[0].event_id, { exact: true }).waitFor();
  assert.equal(page.url(), base + eventURL(rows[0].event_id));

  await open();
  await map.getByText('研发网入口').waitFor();
  for (const width of [1280, 1100, 800, 390]) {
    await page.setViewportSize({ width, height: 844 });
    await fits();
  }
  // Keep the whole mobile page in a single capture. Some Chrome versions tile the top viewport repeatedly.
  const height = await page.evaluate(() => document.documentElement.scrollHeight);
  await page.setViewportSize({ width: 390, height: height + 128 });
  await page.screenshot({ path: out + '/screen-390.png', clip: { x: 0, y: 0, width: 390, height } });
  await page.setViewportSize({ width: 390, height: 844 });
  await map.getByText(ips[0]).click();
  await page.locator('.source-rankings').getByText(ips[0], { exact: true }).waitFor();
  await open();
  await map.getByText('研发网入口').waitFor();
  const ipv6 = '2001:0db8:1234:abcd:1234:abcd:1234:abcd';
  events = [{ ...rows[0], dst_ip: ipv6, src_ip: ipv6, service: '', node_name: '研发中心'.repeat(12) }];
  await page.clock.fastForward(5100);
  await map.getByText(ipv6, { exact: true }).waitFor();
  assert.equal(await map.getByText(ipv6, { exact: true }).getAttribute('href'), sourceURL(ipv6));
  assert.ok((await map.innerText()).includes('[' + ipv6 + ']:8080'));
  await fits();
  await page.setViewportSize({ width: 320, height: 640 });
  await fits();

  // Missing fields must not be borrowed from a more complete, older event.
  events = [{ src_ip: ' ', event_id: '', ts: null, dst_port: 0 }, rows[1]];
  await page.clock.fastForward(5100);
  await map.getByText('时间未记录').waitFor();
  assert.match(await map.innerText(), /未知节点/);
  assert.doesNotMatch(await map.innerText(), /办公网入口|2001:db8::6|ssh|Invalid Date/);
  assert.equal(await map.locator('a').count(), 0);
  assert.equal(await feed.locator('li').first().locator('a').count(), 0);
  await fits();
  summary.metrics_available = { running_pots: false };
  summary.events_24h = 120_000_000;
  trends.forEach(item => { item.count *= 110_000; });
  await open();
  await page.locator('.screen-metrics').getByText('1.2亿').waitFor();
  await page.locator('.screen-stat').filter({ hasText: '运行中蜜罐' }).getByText('—', { exact: true }).waitFor();
  await page.locator('.screen-chart > div').nth(6).waitFor();
  await fits();
  events = null;
  await page.clock.fastForward(5100);
  await map.getByText('近期事件暂不可用').waitFor();
  assert.equal(await feed.count(), 0);
  events = [];
  ranking = [];
  await open();
  await map.getByText('暂无近期事件').waitFor();
  await page.getByText('暂无来源记录').waitFor();
  assert.equal(await page.locator('.screen-route, .screen-panel a:not(.screen-conv-item)').count(), 0);
  await fits();
  await page.setViewportSize({ width: 1440, height: 900 });
  await fits();
  await page.getByRole('button', { name: '关闭大屏' }).click();
  await page.waitForURL('**/dashboard');

  const screenReads = requests.filter(r => r.screen).map(r => r.path + r.query);
  assert.deepEqual([...new Set(screenReads)].sort(), [
    '/dashboard/recent-events',
    '/dashboard/summary',
    '/dashboard/top-attackers',
    '/dashboard/trends?days=7',
    '/dossiers?status=confirmed&page=1&page_size=1',
    '/episodes?status=active&page=1&page_size=1',
    '/platform/branding',
    '/response/leases?status=active&page=1&page_size=1',
    '/steering/summary',
  ]);
  assert.deepEqual(requests.filter(r => r.method !== 'GET' || r.query.includes('include_sensitive')), []);
  assert.deepEqual(errors, []);
  console.log('PASS: screen latest event, source and evidence links, 5s polling, missing fields, unavailable and empty states, desktop and mobile widths.');
} finally {
  await browser.close();
}
