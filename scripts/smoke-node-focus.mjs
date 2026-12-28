// Browser-only fixtures. No running agent, database or external API needed.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:5181';
const out = process.env.CONSOLE_SCREENSHOTS || 'output/node-focus-2026-12-12';
await mkdir(out, { recursive: true });

const target = {
  id: '14120000-aea7-40b8-a1ac-000000000025', name: '办公网入口', ip: '192.0.2.25',
  status: 'online', version: '2.0.0', os: 'linux', arch: 'arm64',
  pot_revision: 2, pot_applied_revision: 2, pot_sync_status: 'synced',
};
const first = Array.from({ length: 20 }, (_, i) => ({
  ...target, id: `old-${i}`, name: `旧节点 ${i + 1}`, ip: `192.0.2.${i + 1}`, capabilities: ['pot.http'],
}));
const allNodes = first.concat(target);
const makePot = (index) => ({
  id: `pot-${index}`, name: `门户服务 ${index}`, node_id: target.id, port: 8000 + index,
  actual_status: 'running', service: { name: 'HTTP', protocol: 'tcp' },
});
const estimate = { metric: 'events', seconds_to_high: 120, window_seconds: 60 };
const serverNow = () => Date.now() - 5 * 60_000;
const observe = ({ count = 6000, forecast = estimate, expired = false, reason = 'ok', ttl = 90_000, high = false, failed = false } = {}) => {
  const time = serverNow();
  target.last_heartbeat_at = new Date(time).toISOString();
  target.health = {
    state: failed ? 'unhealthy' : high ? 'degraded' : 'healthy', reason,
    observed_at: target.last_heartbeat_at, expires_at: new Date(time + ttl).toISOString(),
  };
  target.queued_events = count;
  target.delivery = {
    high, queued_bytes: count ? 18 << 20 : 0, rate: 4, ack_ms: 64, failures: 0,
    rejected: 0, retry_after_ms: 0, write_failed: failed,
  };
  target.queue_forecast = forecast;
  target.queue_forecast_expired = expired;
};
observe();
let potCount = 1, failPots = false, failNodes = false;
const reads = [], errors = [];
const focus = `${base}/nodes?node_id=${target.id}`;
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 980 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(() => {
    localStorage.setItem('honeynet_token', 'fixture-token');
    localStorage.setItem('honeynet_user', JSON.stringify({ id: 'viewer-1', role: 'viewer', username: 'viewer' }));
    window.WebSocket = class {
      constructor() { window.emitStatus = () => this.onmessage?.({ data: JSON.stringify({ type: 'node.status' }) }); }
      close() {}
    };
  });
  await context.route('**/api/v1/**', async (route) => {
    const url = new URL(route.request().url()), path = url.pathname.slice('/api/v1'.length);
    const params = Object.fromEntries(url.searchParams);
    reads.push({ path, params, method: route.request().method() });
    const page = Number(params.page || '1'), size = Number(params.page_size || '20');
    const slice = (items) => items.slice((page - 1) * size, page * size);
    let data = { items: [], total: 0 };
    if (path === '/platform/branding') data = { system_name: 'Honeynet' };
    if (path === '/dashboard/trends') data = [];
    if (path === '/operations/posture') {
      const now = serverNow();
      const deadline = Date.parse(target.health.observed_at) + target.queue_forecast?.seconds_to_high * 1000;
      const expired = now >= deadline;
      const validUntil = deadline > now ? Math.min(deadline, Date.parse(target.health.expires_at)) : Date.parse(target.health.expires_at);
      data = {
        snapshot: {
          observed_at: new Date(now).toISOString(), valid_until: new Date(validUntil).toISOString(), nodes: 1,
          coverage: { confirmed: 1, no_target: 0, unverified: 0, pending_decoys: 0 },
          delivery: {
            attention: 1, unknown: 0, approaching: Number(deadline > now), awaiting_sample: Number(expired),
            high: 0, write_failed: 0, failures: 0, queued: target.queued_events,
          },
        },
        items: [{
          ...target, node_id: target.id, coverage: 'confirmed', desired: 1, running: 1, pending_decoys: 0,
          queue_forecast: expired ? null : target.queue_forecast, queue_forecast_expired: expired,
        }],
        total: 1,
      };
    }
    if (path === '/dashboard/summary') data = { nodes: 21, online_nodes: 21, pots: 1, running_pots: 1, server_healthy: true };
    if (path === '/nodes') {
      if (failNodes) return route.fulfill({ status: 503, json: { message: 'unavailable' } });
      const list = params.node_id === 'ignored-by-old-server' ? first :
        params.node_id ? allNodes.filter((row) => row.id === params.node_id) : allNodes;
      data = { items: slice(list), total: list.length, local_enrollment: true, server_time: new Date(serverNow()).toISOString() };
    }
    if (path === '/pots') {
      if (failPots) return route.fulfill({ status: 503, json: { message: 'unavailable' } });
      const items = params.node_id === target.id ? Array.from({ length: potCount }, (_, i) => makePot(i + 1)) : [];
      data = { items: slice(items), total: items.length };
    }
    if (path === '/events/scan-1') data = {
      event_id: 'scan-1', event_type: 'port.scan', node_id: target.id, node_name: target.name,
      service: 'sense', evidence_redacted: true, ts: target.last_heartbeat_at,
    };
    await route.fulfill({ json: { data } });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(12_000);
  page.setDefaultNavigationTimeout(60_000); // Allow a cold Vite server to compile the console.
  page.on('pageerror', (error) => errors.push(error.message));
  const button = (name) => page.getByRole('button', { name, exact: true });
  const panel = page.locator('.node-expand-panel');
  const prediction = panel.locator('.node-queue-forecast');
  const latest = (path) => reads.filter((r) => r.path === path).at(-1).params;
  const screenshot = async (name) => {
    await page.mouse.move(0, 0);
    await page.waitForTimeout(160);
    await page.screenshot({ path: `${out}/${name}.png` });
  };
  const emit = async () => {
    const response = page.waitForResponse((r) => r.url().includes('/api/v1/nodes?'));
    await page.evaluate(() => window.emitStatus());
    await response;
  };

  await page.goto(`${focus}&page=5&status=offline&q=other`);
  await page.waitForURL(focus);
  await panel.getByText('门户服务 1', { exact: true }).waitFor();
  assert.deepEqual(latest('/nodes'), { node_id: target.id, page: '1', page_size: '1' });
  assert.equal(latest('/pots').node_id, target.id);
  assert.equal(await page.getByText('旧节点 1', { exact: true }).count(), 0);
  assert.equal(await button('添加蜜罐服务').count(), 0);
  await prediction.getByText('若增速不变，从观测时起约 2 分钟到高水位', { exact: true }).waitFor();
  assert.match(await prediction.innerText(), /待上传事件数/);
  await screenshot('node-forecast-1440');

  observe({ forecast: { metric: 'bytes', seconds_to_high: 45, window_seconds: 62 } });
  await emit();
  await prediction.getByText('若增速不变，从观测时起约 45 秒到高水位', { exact: true }).waitFor();
  assert.match(await prediction.innerText(), /1 分钟 2 秒的待上传数据量/);
  await page.setViewportSize({ width: 390, height: 844 });
  await screenshot('node-forecast-390');
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  for (const part of [prediction, panel.locator('.node-delivery'), panel.locator('.node-pot-card')]) {
    assert.ok(await part.evaluate((el) => el.getBoundingClientRect().right <= innerWidth && el.scrollWidth <= el.clientWidth + 1));
  }
  await page.setViewportSize({ width: 1440, height: 980 });
  // No new socket event or response is needed to retire a short projection.
  const awaiting = panel.getByText('预计到达时间已过，等待新心跳', { exact: true });
  observe({ forecast: { ...estimate, seconds_to_high: 1 } });
  await emit();
  await prediction.getByText(/从观测时起约 1 秒到高水位/).waitFor();
  await awaiting.waitFor({ timeout: 4000 });
  assert.equal(await prediction.count(), 0);
  assert.equal(await page.getByLabel('队列增长中').count(), 0);
  assert.equal(await panel.locator('.node-delivery').count(), 1);
  await panel.getByText('上次观测未达高水位', { exact: true }).waitFor();
  // A first read after the deadline carries only the server's expired flag.
  observe({ count: 6200, forecast: null, expired: true });
  await emit();
  await panel.locator('.node-delivery').getByText(/6,200 条/).waitFor();
  await awaiting.waitFor();
  observe({ high: true, count: 8200, reason: 'queue_high' });
  await emit();
  await panel.getByText('上传队列处于高位').waitFor();
  assert.equal(await awaiting.count(), 0);
  assert.equal(await prediction.count(), 0);
  observe({ failed: true, reason: 'queue_write_failed' });
  await emit();
  await panel.getByText('本地队列写入失败').waitFor();
  assert.equal(await prediction.count(), 0);
  observe({ count: 0 });
  await emit();
  await panel.getByText('0 条 · 0 B', { exact: true }).waitFor();
  assert.equal(await prediction.count(), 0);
  observe({ ttl: 1500 });
  await emit();
  await prediction.waitFor();
  await panel.getByText(/心跳已过期/).waitFor({ timeout: 5000 });
  assert.equal(await prediction.count(), 0);
  assert.equal(await panel.locator('.node-delivery').count(), 0);
  observe({ forecast: null });
  await emit();
  await panel.getByText('服务与投递正常', { exact: true }).waitFor();
  assert.equal(await prediction.count(), 0);

  await button('查看全部节点').click();
  await page.waitForURL(`${base}/nodes`);
  await page.getByText('旧节点 1', { exact: true }).waitFor();
  await page.getByText(/节点网关地址仅限本机/).waitFor();
  assert.equal(latest('/nodes').node_id, undefined);
  assert.equal(await panel.count(), 0);
  await page.locator('li.arco-pagination-item').filter({ hasText: /^2$/ }).click();
  await page.getByText(target.name, { exact: true }).waitFor();
  assert.equal(latest('/nodes').page, '2');
  assert.equal(await panel.count(), 0);
  await page.goBack();
  await page.getByText('旧节点 1', { exact: true }).waitFor();
  await page.goBack();
  await page.waitForURL(focus);
  await panel.getByText('门户服务 1', { exact: true }).waitFor();

  potCount = 13;
  await button('刷新').click();
  await panel.getByText(/13 个蜜罐服务/).waitFor();
  await panel.locator('.node-pot-pages .arco-pagination-item').last().click();
  await panel.getByText('门户服务 13', { exact: true }).waitFor();
  assert.equal(latest('/pots').page, '2');
  failPots = true;
  await button('刷新').click();
  await panel.getByText('蜜罐服务查询暂不可用。', { exact: true }).waitFor();
  assert.equal(await panel.getByText('该节点尚未部署蜜罐服务').count(), 0);
  failPots = false;
  await button('重试').click();
  await panel.getByText('门户服务 13', { exact: true }).waitFor();
  await page.goto(`${base}/nodes?node_id=ignored-by-old-server`);
  await page.getByText('未找到对应节点，请核对节点 ID。').waitFor();
  assert.equal(await panel.count(), 0);
  failNodes = true;
  await page.goto(focus);
  await page.getByText('节点查询暂不可用，请稍后刷新。').waitFor();
  failNodes = false;

  await page.goto(`${base}/events?event_id=scan-1`);
  await button('查看节点').click();
  await page.waitForURL(focus);
  await panel.getByText(/13 个蜜罐服务/).waitFor();
  await page.goBack();
  await page.locator('.evidence-drawer').getByText('scan-1', { exact: true }).waitFor();
  observe();
  await page.goto(`${base}/dashboard?check=delivery`);
  const check = page.locator('.operations-check');
  await check.getByRole('link', { name: '查看节点' }).click();
  await page.waitForURL(focus);
  await prediction.getByText('若增速不变，从观测时起约 2 分钟到高水位', { exact: true }).waitFor();
  await page.goBack();
  await page.waitForURL(`${base}/dashboard?check=delivery`);
  await check.getByRole('link', { name: '查看节点' }).waitFor();
  // Expire the aggregate at the projected instant, before the 30s poll.
  observe({ forecast: { ...estimate, seconds_to_high: 2 } });
  await button('刷新巡检').click();
  await check.getByText(/约 2 秒到达高水位/).waitFor();
  await check.getByText('预计到达时间已过，等待新心跳', { exact: true }).waitFor({ timeout: 6000 });
  await check.getByText(/1 个节点的预测已到期/).waitFor();
  assert.equal(await check.getByText('未见持续积压', { exact: true }).count(), 0);
  assert.equal(await check.getByText('队列持续增长', { exact: true }).count(), 0);
  assert.deepEqual(reads.filter((r) => r.method !== 'GET'), []);
  assert.deepEqual(errors, []);
  console.log('PASS: node links from events, exact focus, cache and history, node and service paging, forecast and expiry, high watermark, clearing and write errors, unavailable data, mobile layout.');
} finally { await browser.close(); }
