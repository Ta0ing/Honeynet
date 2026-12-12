// Synthetic evidence only. All API traffic stays in the browser fixture.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:5175';
const output = process.env.CONSOLE_SCREENSHOTS || 'output/interaction';
await mkdir(output, { recursive: true });
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
const id = (step) => 'activity-' + step;
const webSteps = [
  { stage: 'overview', turn: 1, page: 1, source: 'model', reason: 'ok' },
  { stage: 'details', turn: 2, page: 1, source: 'fallback', reason: 'timeout' },
  { stage: 'history', turn: 3, page: 1, source: 'model', reason: 'ok' },
  { action: 'observe', hits: 1, pattern: 'single', signals: ['agent_discovery'] },
  { action: 'observe', hits: 2, pattern: 'discovery_then_protocol', prior_signals: ['agent_discovery'], signals: ['tool_protocol'] },
  { action: 'rate_limit', hits: 3, retry_after_seconds: 24, alert_count: 1 },
].map((item, index) => ({ ...item, step: index + 1, event_id: id(index+1), ts: new Date(Date.UTC(2026,11,12,3,25,4+index)).toISOString() }));
const requests = [], errors = [];
let steps = webSteps;
let fail = false, truncated = false;
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1050 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(() => {
    localStorage.setItem('honeynet_token', 'fixture-token');
    localStorage.setItem('honeynet_user', JSON.stringify({ id: 'viewer-1', username: 'viewer', role: 'viewer' }));
    window.WebSocket = class { close() {} };
  });
  await context.route('**/api/v1/**', async route => {
    const req = route.request(), url = new URL(req.url());
    const path = url.pathname.slice('/api/v1'.length);
    requests.push({ path, query: Object.fromEntries(url.searchParams), method: req.method() });
    let data = { items: [], total: 0 };
    if (path === '/platform/branding') data = { system_name: 'Honeynet' };
    const selected = steps.find(step => path === '/events/' + step.event_id);
    const terminal = selected?.stage === 'terminal';
    if (selected) data = {
      event_id: selected.event_id, ts: selected.ts, service: terminal ? 'ssh' : 'http', service_name: terminal ? 'SSH' : 'HTTP', node_name: '业务节点',
      event_type: terminal ? 'terminal.ai_interaction' : selected.stage === 'chat' ? 'web.ai_chat' : selected.stage ? 'web.ai_interaction' : 'web.ai_defense',
      src_ip: '198.51.100.9', src_port: 47012, dst_port: 8080, dst_ip: '192.0.2.8', node_id: 'node-a',
      sensitive_visible: false, evidence_redacted: true, payload: { ...selected, interaction_id: 'c'.repeat(32) },
    };
    if (path.endsWith('/interaction')) {
      if (fail) return route.fulfill({ status: 503, json: { message: 'unavailable' } });
      const total = steps.some(s => s.alert_count) ? 1 : 0;
      data = { items: steps, truncated, alerts: { total, acknowledged: 0, sent: total, pending: 0, failed: 0 } };
    }
    if (path === '/alerts') data = { total: 1, items: [{
      id: 'single', event_id: id(6), title: '业务入口重复探测', status: 'new', level: 'high', service: 'http',
      created_at: webSteps[5].ts, source_ip: '198.51.100.9',
    }] };
    await route.fulfill({ json: { data } });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  page.on('pageerror', error => errors.push(error.message));
  await page.goto(base + '/events?event_id=' + id(1) + '&include_sensitive=true');
  const trail = page.getByRole('region', { name: '交互轨迹' });
  await trail.getByText('HTTP 429', { exact: true }).waitFor();
  await trail.getByText('先发现后探测 · 第 2 次', { exact: true }).waitFor();
  await trail.getByText('工具协议', { exact: true }).waitFor();
  await trail.getByText(/无法确认访问者是否使用 AI/).waitFor();
  assert.equal(await trail.getByRole('listitem').count(), 6);
  await trail.getByText('告警 1 · 已确认 0', { exact: true }).waitFor();
  await trail.getByText(/通知已送达 1/).waitFor();
  await trail.getByText(/模型超时/).click();
  await page.waitForURL('**/events?event_id=activity-2');
  await trail.locator('li[aria-current="step"]').getByText(/模型超时/).waitFor();
  await page.screenshot({ path: output + '/interaction-1440.png' });
  fail = true;
  await trail.getByText('刷新', { exact: true }).click();
  await page.getByText('暂时无法核对本次交互').waitFor();
  fail = false;
  truncated = true;
  await page.getByText('刷新', { exact: true }).last().click();
  await trail.getByText(/步骤可能不完整/).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  await trail.scrollIntoViewIfNeeded();
  assert.ok(await trail.evaluate(el => el.scrollWidth <= el.clientWidth + 1));
  await trail.getByText('实例限流 · 当时剩余 24 秒', { exact: true }).waitFor();
  const list = trail.locator('ol');
  assert.ok(await list.evaluate(el => el.scrollHeight === el.clientHeight));
  await page.screenshot({ path: output + '/interaction-390.png' });
  await trail.getByText('查看告警 (1)').click();
  await page.getByText('仅显示此交互步骤触发的告警').waitFor();
  await page.getByText('业务入口重复探测', { exact: true }).first().waitFor();
  assert.equal(requests.filter(q => q.path === '/alerts').at(-1).query.related_event, id(6));
  await page.getByText('查看全部告警', { exact: true }).click();
  await page.waitForURL('**/alerts*');
  assert.ok(!new URL(page.url()).searchParams.has('related_event'));
  truncated = false;
  for (const [stage, fixed, dynamic, label] of [['chat', 'welcome', 'total', '业务对话 · 批次总量'], ['terminal', 'help', 'overview', '模拟终端 · 队列状态']]) {
    steps = [
      { intent: fixed, source: 'local', reason: 'fixed' },
      { intent: dynamic, source: 'model', reason: 'ok' },
      { intent: 'history', source: 'fallback', reason: 'invalid_response' },
    ].map((item, i) => ({ ...item, stage, turn: i + 1, step: i + 1, page: 1, event_id: id(stage + i), ts: webSteps[i].ts }));
    await page.goto(base + '/events?event_id=' + id(stage + 1));
    await trail.locator('li[aria-current="step"]').getByText('第 2 轮 · ' + label, { exact: true }).waitFor();
    for (const tag of ['固定回复', '本机模型', '本地回退']) await trail.getByText(tag, { exact: true }).waitFor();
    await trail.getByText(/输出校验失败/).waitFor();
    assert.equal(await trail.getByText(/限流|查看告警/).count(), 0);
    await trail.scrollIntoViewIfNeeded();
    assert.ok(await trail.evaluate(el => el.scrollWidth <= el.clientWidth + 1));
    await page.screenshot({ path: output + '/' + stage + '-390.png' });
  }
  steps = webSteps;
  truncated = true;
  for (let i = 7; i <= 64; i++) {
    steps.push({ ...steps[0], step: i, turn: i - 3, event_id: id(i) });
  }
  for (const [width, step] of [[320, 64], [390, 32], [1440, 63]]) {
    await page.setViewportSize({ width, height: 840 });
    await page.goto(base + '/events?event_id=' + id(step));
    const current = list.locator('li[aria-current="step"]');
    await current.getByText(`第 ${step - 3} 轮 · 业务概览`, { exact: true }).waitFor();
    assert.ok(await current.evaluate(el => {
      const row = el.getBoundingClientRect(), parent = el.parentElement;
      const box = parent.getBoundingClientRect();
      return parent.scrollHeight > parent.clientHeight && parent.scrollWidth <= parent.clientWidth + 1 &&
        row.top >= box.top - 1 && row.bottom <= box.bottom + 1;
    }), `selected step ${step} outside the list at ${width}px`);
  }
  assert.ok(requests.every(q => !q.query.include_sensitive && q.method === 'GET'));
  assert.deepEqual(errors, []);
  console.log('PASS interaction evidence, safe navigation, delivery vs acknowledgment, failure recovery and selected steps at 320/390/1440px');
} finally {
  await browser.close();
}
