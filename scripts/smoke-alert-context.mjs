// Browser fixtures. All API calls, including the operator acknowledgement, are intercepted.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:5181';
const out = process.env.CONSOLE_SCREENSHOTS || 'output/alert-context';
await mkdir(out, { recursive: true });

const when = '2026-12-12T04:15:06Z';
const rows = ['办公网入口出现重复访问', '短时多次连接', '历史告警', '旧规则关联告警', '凭据尝试', '过期告警', '待核对告警'].map((title, i) => ({
  id: `a${i}`, title, status: i === 0 || i === 2 ? 'acked' : 'new', event_id: i === 2 ? '' : `event-${i}`,
  service: 'http', level: i ? 'medium' : 'high', source_ip: '198.51.100.9', created_at: '2026-12-12T04:14:00Z',
  description: '来源 198.51.100.9 访问目标端口 8080',
}));
const urgentRows = Array.from({ length: 21 }, (_, i) => ({
  ...rows[1], id: `u${i + 1}`, event_id: `event-u${i + 1}`, title: `重点告警 ${i + 1}`, level: i % 2 ? 'critical' : 'high',
}));
const channels = [
  { channel_name: '安全值班组', channel_type: 'wecom', status: 'sent', attempt: 1, delivered_at: when, next_attempt: when },
  { channel_name: '事件平台', channel_type: 'webhook', status: 'retrying', attempt: 2, last_attempt: when, next_attempt: '2026-12-12T04:15:36Z' },
  { channel_name: '值班邮箱', channel_type: 'email', status: 'failed', attempt: 4, last_attempt: when, last_error: 'private-error', config: { password: 'private-config' } },
];
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 960 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(() => {
    const role = localStorage.getItem('fixture-role') || 'viewer';
    localStorage.setItem('honeynet_token', 'fixture');
    localStorage.setItem('honeynet_user', JSON.stringify({ id: role, username: role, role }));
    window.WebSocket = class {
      constructor() { window.emitAlert = () => this.onmessage?.({ data: JSON.stringify({ type: 'alert.new', payload: { title: '模拟告警' } }) }); }
      close() {}
    };
  });
  const requests = [], errors = [];
  let unavailable = true, delay;
  await context.route('**/*', async (route) => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin !== new URL(base).origin) return route.abort();
    if (!url.pathname.startsWith('/api/v1/')) return route.continue();
    const path = url.pathname.slice('/api/v1'.length);
    requests.push({ method: request.method(), path, search: url.search });
    const fail = (status) => route.fulfill({ status, json: { code: status === 404 ? 'ALERT_NOT_FOUND' : 'ALERT_QUERY_FAILED', message: 'private-backend-error' } });
    let data = { items: [], total: 0 };
    if (path === '/platform/branding') data = { system_name: 'Honeynet' };
    if (path === '/ai/status') data = { enabled: false };
    if (path === '/pot-services') data = { items: [{ code: 'http', name: 'HTTP' }] };
    if (path === '/alerts') {
      const { status, focus, page, page_size } = Object.fromEntries(url.searchParams);
      const list = focus === 'urgent' ? urgentRows : focus === 'aging' ? [rows[3]] : rows.filter((item) => !status || item.status === status);
      data = { items: list.slice((page - 1) * page_size, page * page_size), total: list.length };
    }
    if (path === '/alerts/u21/ack' && request.method() === 'PUT') urgentRows.pop();
    if (path === '/events/event-0' || path === '/events/event-u21') {
      data = { event_id: path.split('/').at(-1), ts: when, service: 'http', event_type: 'web.request', evidence_redacted: true };
    }
    const row = rows.find((item) => path === `/alerts/${item.id}/context`);
    if (row) {
      data = { alert_id: row.id, status: row.status, acked_at: null, rule: { kind: 'none' }, deliveries: [] };
      switch (row.id) {
        case 'a0':
          data.acked_at = '2026-12-12T04:18:22Z';
          data.rule = { kind: 'detection', current_name: '入口异常访问检测' };
          data.deliveries = channels;
          break;
        case 'a1':
          if (delay) await delay;
          data.rule = { kind: 'threshold', current_name: '连接次数阈值' };
          data.deliveries = [
            { channel_name: '值班日志', channel_type: 'syslog', status: 'pending', attempt: 0, next_attempt: when },
            { channel_name: '开发组', channel_type: 'feishu', status: 'sending', attempt: 1, last_attempt: when },
            { channel_name: '运维组', channel_type: 'dingtalk', status: 'skipped', attempt: 1, last_attempt: when },
            { channel_name: 'A'.repeat(80), channel_type: 'legacy', status: 'unknown', attempt: -1, last_attempt: '0001-01-01T00:00:00Z' },
          ];
          break;
        case 'a3': data.rule = { kind: 'missing' }; break;
        case 'a4':
          if (unavailable) return fail(503);
          data.rule = { kind: 'ambiguous' };
          break;
        case 'a5': return fail(404);
        case 'a6': data.alert_id = 'a0'; data.rule = { kind: 'detection', current_name: 'private-wrong-alert' }; break;
      }
    }
    await route.fulfill({ json: { data } });
  });
  const page = await context.newPage();
  page.on('pageerror', (err) => errors.push(err.message));
  page.setDefaultNavigationTimeout(60_000);
  page.setDefaultTimeout(12_000);
  const detail = page.getByRole('region', { name: '告警详情' });
  const button = (name) => page.getByRole('button', { name, exact: true });
  const title = (i) => button(rows[i].title);
  const open = async (i, label) => {
    await title(i).click();
    await detail.getByText(label, { exact: true }).waitFor();
    assert.equal(await title(i).getAttribute('aria-expanded'), 'true');
    assert.equal(await detail.count(), 1);
    assert.equal(await detail.getByRole('button').count(), 0);
    assert.ok(!(await page.locator('body').innerText()).includes('private-'));
  };
  const fit = async () => {
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'viewport overflow');
    assert.ok(await detail.evaluate((el) => el.getBoundingClientRect().right <= innerWidth + 1
      && [...el.querySelectorAll('li, dd, .alert-channel')].every((item) => item.scrollWidth <= item.clientWidth + 1)), 'clipped context');
  };
  const shot = async (name) => {
    await page.mouse.move(1, 1);
    await page.getByText('切换亮色主题', { exact: true }).waitFor({ state: 'hidden' });
    await fit();
    await page.screenshot({ path: `${out}/${name}.png` });
  };

  await page.goto(`${base}/alerts`);
  await title(0).waitFor();
  assert.equal(requests.filter((r) => r.path.endsWith('/context')).length, 0);
  assert.equal(await button('确认').count(), 0);
  await open(0, '检测规则');
  const text = await detail.innerText();
  for (const label of ['关联规则（当前名称）', '入口异常访问检测', '首次确认时间', '12:18:22', '值班邮箱', '发送失败', '尝试 4 次', '已发送', '等待重试', '计划重试', '12:15:36']) {
    assert.ok(text.includes(label), label);
  }
  assert.ok(!text.includes('计划发送'));
  assert.equal(requests.filter((r) => r.path.startsWith('/events')).length, 0);
  await shot('alert-context-1440');
  await button('查看证据').first().click();
  await page.getByText('event-0', { exact: true }).waitFor();
  await button('关闭事件详情').click();
  await page.locator('.evidence-drawer').waitFor({ state: 'hidden' });
  await detail.getByText('检测规则').waitFor();
  assert.equal(page.url(), `${base}/alerts`);
  await open(1, '阈值规则');
  for (const label of ['待确认', '待发送', '尝试 0 次', '发送中', '已跳过', '状态未知', '次数未记录']) {
    await detail.getByText(label, { exact: true }).waitFor();
  }
  assert.ok(!(await detail.innerText()).includes('0001'));
  await fit();
  await open(2, '未关联规则');
  await detail.getByText('未记录', { exact: true }).waitFor();
  await detail.getByText('暂无投递记录').waitFor();
  await open(3, '未找到关联规则');
  await open(4, '告警详情暂不可用，请稍后重新展开。');
  assert.ok(!(await detail.innerText()).includes('暂无投递记录'));
  unavailable = false;
  await title(4).press('Enter');
  await detail.waitFor({ state: 'hidden' });
  await open(4, '规则 ID 冲突，无法确定');
  await open(5, '告警已不存在。');
  await open(6, '告警详情暂不可用，请稍后重新展开。');

  let release;
  delay = new Promise((resolve) => { release = resolve; });
  const pending = page.waitForRequest((r) => r.url().endsWith('/alerts/a1/context'));
  await title(1).click();
  await pending;
  await open(0, '检测规则');
  release();
  await page.setViewportSize({ width: 1024, height: 850 });
  await detail.getByText('检测规则').waitFor();
  await fit();
  await page.setViewportSize({ width: 390, height: 900 });
  await page.locator('article').first().waitFor();
  await detail.getByText('检测规则').waitFor();
  await shot('alert-context-390');
  await button('切换主题').click();
  await shot('alert-context-dark-390');
  await open(1, '阈值规则');
  await page.setViewportSize({ width: 320, height: 780 });
  await fit();
  await open(2, '未关联规则');
  assert.ok(!(await detail.innerText()).includes('入口异常访问检测'));

  const filter = page.getByRole('combobox', { name: '告警状态' });
  const latestList = () => Object.fromEntries(new URLSearchParams(requests.filter((r) => r.path === '/alerts').at(-1).search));
  const nextList = () => page.waitForResponse((r) => new URL(r.url()).pathname === '/api/v1/alerts');
  const urgent = `${base}/alerts?status=new&focus=urgent`;
  const aging = `${base}/alerts?status=new&focus=aging`;
  const second = `${urgent}&page=2`;
  const secondParams = { page_size: '20', page: '2', status: 'new', focus: 'urgent' };
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto(`${base}/alerts?status=new`);
  await title(1).waitFor();
  await filter.click();
  await page.getByRole('option', { name: '待确认 · 已满一小时' }).click();
  await page.waitForURL(aging);
  await open(3, '未找到关联规则');
  assert.deepEqual(latestList(), { page_size: '20', page: '1', status: 'new', focus: 'aging' });
  assert.ok(await filter.locator('.arco-select-view-value').evaluate((el) => el.scrollWidth <= el.clientWidth + 1));
  await shot('alert-focus-390');
  await filter.press('Enter');
  await page.locator('.arco-select-option-selected.arco-select-option-hover').waitFor();
  await filter.press('ArrowUp');
  await page.locator('.arco-select-option-hover').filter({ hasText: '待确认 · 高危及紧急' }).waitFor();
  await filter.press('Enter');
  await page.waitForURL(urgent);
  await button('重点告警 1').waitFor();
  assert.equal(await detail.count(), 0);
  await page.locator('.alert-queue .arco-pagination-item').last().click();
  await button('重点告警 21').waitFor();
  assert.equal(page.url(), second);
  assert.deepEqual(latestList(), secondParams);
  assert.equal(await button('确认').count(), 0);
  await button('查看证据').click();
  await page.getByText('event-u21', { exact: true }).waitFor();
  assert.equal(page.url(), `${second}&event_id=event-u21`);
  await page.goBack();
  await page.locator('.evidence-drawer').waitFor({ state: 'hidden' });
  assert.equal(page.url(), second);
  const live = nextList();
  await page.evaluate(() => window.emitAlert());
  await live;
  assert.deepEqual(latestList(), secondParams);
  await page.goto(`${second}&event_id=event-u21`);
  await page.getByText('event-u21', { exact: true }).waitFor();
  await button('关闭事件详情').click();
  await page.waitForURL(second);
  await filter.click();
  await page.getByRole('option', { name: '待确认', exact: true }).click();
  await page.waitForURL(`${base}/alerts?status=new`);
  await title(1).waitFor();
  assert.deepEqual(latestList(), { page_size: '20', page: '1', status: 'new' });
  await page.goto(`${base}/alerts?status=acked&focus=urgent&event_id=event-0`);
  await page.getByText('event-0', { exact: true }).waitFor();
  await button('关闭事件详情').click();
  await page.waitForURL(`${base}/alerts?status=acked`);
  await title(0).waitFor();
  assert.deepEqual(latestList(), { page_size: '20', page: '1', status: 'acked' });
  await page.goto(`${base}/alerts?status=new&focus=unknown`);
  await page.waitForURL(`${base}/alerts?status=new`);
  await title(1).waitFor();
  assert.deepEqual(latestList(), { page_size: '20', page: '1', status: 'new' });
  assert.deepEqual(requests.filter((r) => r.method !== 'GET' || r.search.includes('include_sensitive')
    || /\/(alert-deliveries|alert-rules|detection-rules|alert-channels)\b/.test(r.path)), []);

  // Acknowledging the only item on the last page must keep the same queue.
  await page.evaluate(() => localStorage.setItem('fixture-role', 'operator'));
  await page.setViewportSize({ width: 1440, height: 960 });
  await page.goto(second);
  await button('确认').click();
  await button('重点告警 1').waitFor();
  assert.equal(page.url(), `${urgent}&page=1`);
  assert.deepEqual(requests.filter((r) => r.method !== 'GET'), [{ path: '/alerts/u21/ack', method: 'PUT', search: '' }]);
  assert.deepEqual(latestList(), { ...secondParams, page: '1' });
  await page.clock.install();
  await page.goto(aging);
  await title(3).waitFor();
  const tick = nextList();
  await page.clock.fastForward(30_001);
  await tick;
  assert.deepEqual(latestList(), { page_size: '20', page: '1', status: 'new', focus: 'aging' });
  assert.deepEqual(errors, []);
  console.log('PASS: alert context and delivery states, evidence navigation, focused queues, realtime updates, acknowledgement, viewer, mobile and dark mode.');
} finally { await browser.close(); }
