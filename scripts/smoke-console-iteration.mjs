// Deterministic browser fixtures, not a live backend test.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:5175';
const out = process.env.CONSOLE_SCREENSHOTS || 'output/iteration-2026-12-12';
await mkdir(out, { recursive: true });
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
 const context = await browser.newContext({ viewport: { width: 1440, height: 1100 }, timezoneId: 'Asia/Shanghai' });
 await context.addInitScript(() => {
  localStorage.setItem('honeynet_token', 'fixture-token');
  localStorage.setItem('honeynet_user', JSON.stringify({ id: 'operator-1', username: 'operator', role: 'operator' }));
  window.WebSocket = class {
   constructor() { window.emitConsoleEvent = type => this.onmessage?.({ data: JSON.stringify({ type }) }); }
   close() {}
  };
 });
 let failed = false;
 const writes = [], reads = [];
 const node = { id: 'node-1', name: '办公网节点', ip: '192.0.2.12', status: 'online', os: 'linux', arch: 'arm64', version: '2.0.0',
  capabilities: ['pot.http', 'pot.ssh', 'pot.telnet', 'web.ai_defense', 'web.ai_interaction', 'web.ai_chat', 'terminal.ai_interaction', 'control.pot_receipt'], pot_revision: 8, pot_applied_revision: 7, pot_sync_status: 'pending' };
 const legacy = { ...node, id: 'node-2', ip: '192.0.2.13', name: '旧版节点', capabilities: ['pot.http'], pot_applied_revision: 0, version: '1.0.0' };
 // Skew the server clock on purpose. A client comparing expiry to its local
 // wall time would suppress fresh evidence or keep stale rows green.
 const serverTime = () => Date.now() - 5 * 60_000;
 const observe = (state, reason, delivery = {}, ttl = 90_000) => {
  const at = serverTime();
  node.last_heartbeat_at = new Date(at).toISOString();
  node.health = { state, reason, observed_at: node.last_heartbeat_at, expires_at: new Date(at + ttl).toISOString() };
  node.delivery = { rate: 4, ack_ms: 86, queued_bytes: 0, rejected: 0, write_failed: false, high: false, failures: 0, retry_after_ms: 0, ...delivery };
 };
 observe('unknown', 'pots_unverified');
 const pot = { id: 'pot-1', name: '办公网入口', node_id: node.id, node, service_code: 'http', port: 8088, desired_status: 'running', actual_status: 'running', service: { name: 'HTTP', protocol: 'tcp' }, config: { bind: '0.0.0.0', custom_banner: 'preserve-me', ai_defense: false } };
 await context.route('**/api/v1/**', async route => {
  const url = new URL(route.request().url()), path = url.pathname.replace('/api/v1', '');
  reads.push({ path, params: Object.fromEntries(url.searchParams) });
  let data = { items: [], total: 0 };
  if (path === '/platform/branding') data = { system_name: 'Honeynet' };
  if (path === '/dashboard/summary') data = { nodes: 3, online_nodes: 2, pots: 8, running_pots: 7, unsettled_pots: 1, events_24h: failed ? null : 1284, new_alerts: 2, urgent_alerts: 1, aging_alerts: 0, observed_at: new Date().toISOString(), server_healthy: true, metrics_available: { events_24h: !failed } };
  if (failed && ['/operations/posture', '/dashboard/insights'].includes(path)) {
   return route.fulfill({ status: 503, json: { message: 'fixture unavailable' } });
  }
  if (path === '/operations/posture') data = {
   items: [], total: 3, snapshot: {
    nodes: 3, observed_at: new Date().toISOString(), valid_until: new Date(Date.now() + 90000).toISOString(),
    coverage: { confirmed: 1, no_target: 1, unverified: 1, pending_decoys: 0 },
    delivery: { unknown: 1, attention: 0, approaching: 0, queued: 4, high: 0, write_failed: 0, failures: 0, awaiting_sample: 0 },
   },
  };
  if (path === '/dashboard/insights') {
   const buckets = values => Object.entries(values).map(([name, count]) => ({ name, count }));
   const to = url.searchParams.get('to') || new Date().toISOString();
   data = {
    total: 1284, from: new Date(Date.parse(to) - 86400000).toISOString(), to,
    services: buckets({ http: 870, ssh: 414 }), event_types: buckets({ 'web.request': 870, 'ssh.credential': 414 }),
    risks: buckets({ high: 124, medium: 165, low: 481, unrated: 514 }), pots: [], target_ips: [],
   };
  }
  if (path === '/dashboard/trends') {
   if (failed) return route.fulfill({ status: 503, json: { message: 'fixture unavailable' } });
   data = Array.from({ length: 7 }, (_, i) => { const d = new Date(); d.setUTCDate(d.getUTCDate() - 6 + i); return { day: d.toISOString().slice(0, 10), count: [12, 58, 29, 80, 42, 120, 64][i] }; });
  }
  if (path === '/alerts') {
   if (failed) return route.fulfill({ status: 503, json: { message: 'fixture unavailable' } });
   data = { total: 2, items: [{ id: 'a1', title: '办公网入口出现重复凭据尝试', level: 'high', source_ip: '198.51.100.24', created_at: new Date().toISOString(), status: 'new' }, { id: 'a2', title: '文件蜜饵被访问', level: 'medium', source_ip: '192.0.2.32', created_at: new Date().toISOString(), status: 'new' }] };
  }
  if (path === '/nodes') data = { items: [node, legacy], total: 2, server_time: new Date(serverTime()).toISOString() };
  if (path === '/agent-releases') data = [];
  if (path === '/upgrade-rollouts') data = [{
   rollout: { id: 'rollout-1', name: '办公网升级', version: '2.0.0', status: 'running' },
   counts: { succeeded: 2 }, progress: { total: 3, percent: 67 },
   tasks: [
    { id: 'task-1', node, status: 'succeeded', attempt: 1, confirmed_version: '2.0.0', confirmed_pot_revision: 8, confirmed_rule_digest: 'a'.repeat(64) },
    { id: 'task-2', node_id: '旧记录', status: 'succeeded', attempt: 1, confirmed_version: '2.0.0' },
    { id: 'task-3', node_id: '观察中节点', status: 'restarting', attempt: 1, last_error: 'waiting for stable business readiness' },
   ].map(task => ({ ...task, wave: 0, from_version: '1.0.0', target_version: '2.0.0' })),
  }];
  if (path === '/pot-services') data = { items: [
    { code: 'http', name: 'HTTP', protocol: 'tcp', default_port: 80 },
    { code: 'ssh', name: 'SSH', protocol: 'tcp', default_port: 22 },
    { code: 'telnet', name: 'Telnet', protocol: 'tcp', default_port: 23 },
  ], total: 3 };
  if (path === '/pots') data = { items: [pot], total: 1 };
  if (['PUT', 'POST'].includes(route.request().method())) { writes.push({ path, body: route.request().postDataJSON() }); data = pot; }
  await route.fulfill({ json: { data } });
 });
 const page = await context.newPage(), errors = [];
 page.on('pageerror', e => errors.push(e.message));
 const dashboard = async () => {
  await page.goto(`${base}/dashboard`);
  await page.locator('.command-kpi-card').filter({ hasText: /原始日志/ }).getByText('1,284', { exact: true }).waitFor();
  await page.locator('.ei-columns').waitFor();
  await page.getByText('1 / 3 个节点运行已核实').waitFor();
  await page.getByText('1 个节点缺少投递观测').waitFor();
  assert.equal(await page.locator('.overview-queues a').count(), 1);
 };
 await dashboard();
 await page.getByText('1 个实例待核实', { exact: true }).waitFor();
 assert.equal(await page.locator('.console-nav > .arco-menu-inner > .arco-menu-item, .console-nav > .arco-menu-inner > .arco-menu-inline').count(), 4);
 assert.equal(await page.getByText('攻击链', { exact: true }).count(), 0);
 await page.screenshot({ path: `${out}/overview-1440.png`, fullPage: true });
 await page.getByRole('button', { name: /原始日志/ }).click();
 await page.waitForURL('**/events?*');
 await page.getByPlaceholder('攻击者 IP').waitFor();
 const range = new URL(page.url()).searchParams;
 assert.equal(new Date(range.get('to')).getTime() - new Date(range.get('from')).getTime(), 24 * 60 * 60_000);
 const expectedPicker = await page.evaluate(from => { const d = new Date(from), p = n => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`; }, range.get('from'));
 assert.equal(await page.locator('.arco-picker-range input').first().inputValue(), expectedPicker);
 await page.getByRole('button', { name: '重置', exact: true }).click();
 assert.equal(new URL(page.url()).search, '');
 await page.goto(`${base}/events?event_type=web.ai_defense&from=invalid`);
 await page.getByPlaceholder('攻击者 IP').waitFor();
 await page.waitForTimeout(100);
 assert.equal(reads.filter(r => r.path === '/events').at(-1).params.event_type, 'web.ai_defense');
 assert.equal(reads.filter(r => r.path === '/events').at(-1).params.from, undefined);
 await dashboard();
 await page.getByRole('button', { name: /待确认告警.*2/ }).click();
 await page.waitForURL('**/alerts?status=new');
 await page.goto(`${base}/nodes`);
 await page.getByText('配置 v8 待确认', { exact: true }).waitFor();
 await page.getByText('暂不支持回执', { exact: true }).waitFor();
 const row = page.locator('tr').filter({ hasText: '办公网节点' }).filter({ has: page.locator('.node-health') });
 const details = page.locator('.node-expand-panel');
 await page.locator('tr').filter({ hasText: '旧版节点' }).getByText('待核实', { exact: true }).waitFor();
 Object.assign(node, { status: 'degraded', pot_sync_status: 'error', pot_sync_error: '端口已占用', queued_events: 3 });
 observe('unhealthy', 'pots_error', { queued_bytes: 1600 });
 Object.assign(pot, { actual_status: 'error', last_error: '端口已占用' });
 await page.evaluate(() => window.emitConsoleEvent('node.pots'));
 await page.getByText('待上传 3 条', { exact: true }).waitFor();
 await page.getByText('配置 v8 失败', { exact: true }).hover();
 await page.getByText(/最近确认 v7.*端口已占用/).waitFor();
 await page.locator('tr').filter({ hasText: '办公网节点' }).locator('.arco-table-expand-icon-cell button').click();
 await page.locator('.node-expand-panel').getByText(/最近确认 v7.*端口已占用/).waitFor();
 await row.getByText('异常', { exact: true }).waitFor();
 await details.getByText('蜜罐配置失败', { exact: true }).waitFor();
 await page.locator('.arco-tooltip:visible').waitFor({ state: 'hidden' });
 await page.screenshot({ path: `${out}/nodes-receipt-1440.png`, fullPage: true });
 const emitStatus = () => page.evaluate(() => window.emitConsoleEvent('node.status'));
 const old = { ...node };
 Object.assign(node, { status: 'online', pot_applied_revision: 8, pot_sync_status: 'synced', pot_sync_error: '', queued_events: 7300 });
 Object.assign(pot, { actual_status: 'running', last_error: '' });
 observe('degraded', 'queue_high', { high: true, queued_bytes: 22 << 20, rate: 14, rejected: 7 });
 await page.evaluate(() => window.emitConsoleEvent('node.pots'));
 await emitStatus();
 await row.getByText('承压', { exact: true }).waitFor();
 await details.getByText('上传队列处于高位').waitFor();
 await details.getByText('14 批/秒').waitFor();
 await details.getByText(/7,300 条 · 22.0 MiB/).waitFor();
 await details.getByText('7 条', { exact: true }).waitFor();
 await details.locator('.node-pot-card').getByText('在线', { exact: true }).waitFor();
 await page.screenshot({ path: `${out}/nodes-pressure-1440.png`, fullPage: true });
 await page.getByRole('button', { name: '切换主题', exact: true }).click();
 await page.mouse.move(10, 10);
 await page.waitForTimeout(250);
 await page.screenshot({ path: `${out}/nodes-pressure-dark-1440.png`, fullPage: true });
 await page.getByRole('button', { name: '切换主题', exact: true }).click();
 node.queued_events = 18;
 observe('degraded', 'upload_failures', { queued_bytes: 6400, rate: 1, failures: 3, retry_after_ms: 2300 });
 await emitStatus();
 await details.getByText('上传连续失败').waitFor();
 await details.getByText('3 次 · 上报时退避 3 秒').waitFor();
 observe('unhealthy', 'queue_write_failed', { queued_bytes: 6400, write_failed: true });
 await emitStatus();
 await details.getByText('本地队列写入失败').waitFor();
 node.queued_events = 0;
 observe('healthy', 'ok', { rejected: 7 }, 1500);
 await emitStatus();
 await row.getByText('健康', { exact: true }).waitFor();
 await details.getByText('服务与投递正常').waitFor();
 await details.getByText('86 ms').waitFor();
 await row.getByText('待核实', { exact: true }).waitFor({ timeout: 4500 });
 await row.getByText('心跳过期', { exact: true }).waitFor();
 await row.getByText('上次确认 v8', { exact: true }).waitFor();
 await details.getByText(/心跳已过期/).waitFor();
 await details.getByText('上次在线', { exact: true }).waitFor();
 assert.equal(await details.locator('.node-delivery').count(), 0);
 // An explicit server invalidation takes precedence over a future expiry.
 observe('healthy', 'ok');
 await emitStatus();
 await row.getByText('健康', { exact: true }).waitFor();
 observe('unknown', 'stale_heartbeat', { rate: 5 });
 await emitStatus();
 await row.getByText('心跳过期', { exact: true }).waitFor();
 assert.equal(await details.locator('.node-delivery').count(), 0);
 node.health = { state: 'unknown', reason: 'offline' };
 node.delivery = null;
 await emitStatus();
 await row.getByText('离线', { exact: true }).waitFor();
 await details.getByText(/控制连接已断开/).waitFor();
 Object.assign(node, old);
 Object.assign(pot, { actual_status: 'error', last_error: '端口已占用' });
 await page.goto(`${base}/releases`);
 await page.getByText('办公网升级', { exact: true }).waitFor();
 await page.locator('tr').filter({ hasText: '办公网升级' }).locator('.arco-table-expand-icon-cell button').click();
 await page.getByText('等待业务就绪', { exact: true }).waitFor();
 await page.getByText('正在确认服务持续稳定', { exact: true }).waitFor();
 assert.equal(await page.getByText(/业务已就绪 · 配置/).count(), 1);
 await page.screenshot({ path: `${out}/upgrade-readiness-1440.png`, fullPage: true });
 await page.goto(`${base}/pots`);
 await page.getByText('配置 v8 失败', { exact: true }).waitFor();
 Object.assign(node, { status: 'online', pot_sync_status: 'synced', pot_sync_error: '', pot_applied_revision: 8, pot_synced_at: new Date().toISOString(), queued_events: 0 });
 Object.assign(pot, { actual_status: 'running', last_error: '' });
 observe('healthy', 'ok');
 await page.evaluate(() => window.emitConsoleEvent('node.pots'));
 await page.getByText('配置 v8 已确认', { exact: true }).waitFor();
 await page.screenshot({ path: `${out}/pots-receipt-1440.png`, fullPage: true });
 node.status = 'offline';
 await page.evaluate(() => window.emitConsoleEvent('node.pots'));
 await page.getByText('上次确认 v8', { exact: true }).waitFor();
 node.status = 'online';
 await page.evaluate(() => window.emitConsoleEvent('node.pots'));
 await page.getByText('配置 v8 已确认', { exact: true }).waitFor();
 await page.getByRole('button', { name: '编辑', exact: true }).click();
 const modal = page.locator('.arco-modal');
 const defense = modal.locator('.arco-form-item').filter({ hasText: 'AI 防御' }).getByRole('switch');
 assert.equal(await defense.getAttribute('aria-checked'), 'false');
 const interactive = modal.locator('.arco-form-item').filter({ hasText: '动态业务交互' }).getByRole('switch');
 const chat = modal.locator('.arco-form-item').filter({ hasText: '业务对话' }).getByRole('switch');
 const terminal = modal.locator('.arco-form-item').filter({ hasText: '模拟终端' }).getByRole('switch');
 assert.equal(await interactive.count(), 0);
 await defense.click();
 assert.equal(await interactive.getAttribute('aria-checked'), 'false');
 assert.equal(await chat.count(), 0);
 await interactive.click();
 assert.equal(await chat.getAttribute('aria-checked'), 'false');
 await chat.click();
 await interactive.click();
 assert.equal(await chat.count(), 0);
 await interactive.click();
 assert.equal(await chat.getAttribute('aria-checked'), 'false');
 await chat.click();
 await defense.click();
 assert.equal(await interactive.count(), 0);
 assert.equal(await chat.count(), 0);
 await defense.click();
 assert.equal(await interactive.getAttribute('aria-checked'), 'false');
 await interactive.click();
 assert.equal(await chat.getAttribute('aria-checked'), 'false');
 await chat.click();
 assert.equal(await chat.getAttribute('aria-checked'), 'true');
 await page.screenshot({ path: `${out}/interaction-settings.png`, animations: 'disabled' });
 await page.setViewportSize({ width: 360, height: 740 });
 await chat.scrollIntoViewIfNeeded();
 assert.ok(await modal.evaluate(el => el.scrollWidth <= el.clientWidth + 1 &&
   [...el.querySelectorAll('.pot-option, .arco-modal-content')].every(row => row.scrollWidth <= row.clientWidth + 1)));
 await page.screenshot({ path: `${out}/interaction-settings-360.png`, animations: 'disabled' });
 await page.setViewportSize({ width: 1440, height: 1100 });
 await modal.getByRole('button', { name: '保存并重载', exact: true }).click();
 await page.waitForTimeout(300);
 assert.equal(writes.at(-1)?.body.config.ai_defense, true);
 assert.equal(writes.at(-1)?.body.config.ai_interaction, true);
 assert.equal(writes.at(-1)?.body.config.ai_chat, true);
 assert.equal(writes.at(-1)?.body.config.ai_terminal, undefined);
 assert.equal(writes.at(-1)?.body.config.custom_banner, 'preserve-me');
 const create = async () => {
  await page.getByRole('button', { name: '创建蜜罐', exact: true }).click();
  assert.equal(await modal.getByRole('switch').count(), 0);
  await modal.locator('.arco-form-item').filter({ hasText: '所属节点' }).locator('.arco-select-view').click();
  await page.locator('.arco-select-option').filter({ hasText: '办公网节点' }).click();
 };
 const selectService = async name => {
  await modal.locator('.arco-form-item').filter({ hasText: '蜜罐服务' }).locator('.arco-select-view').click();
  await page.locator('.arco-select-option').filter({ hasText: name }).click();
 };
 await create();
 await selectService('Telnet · TCP/23');
 assert.equal(await terminal.getAttribute('aria-checked'), 'false');
 await terminal.click();
 await selectService('SSH · TCP/22');
 assert.equal(await terminal.getAttribute('aria-checked'), 'false');
 assert.equal(await modal.getByRole('switch').count(), 1);
 await terminal.click();
 await modal.getByPlaceholder('例如：办公网邮件入口').fill('模拟终端实例');
 await page.screenshot({ path: `${out}/terminal-settings.png`, animations: 'disabled' });
 await modal.getByRole('button', { name: '创建并启动', exact: true }).click();
 await modal.waitFor({ state: 'hidden' });
 assert.equal(writes.at(-1)?.body.config.ai_terminal, true);
 assert.equal(writes.at(-1)?.body.config.ai_defense, undefined);
 assert.equal(writes.at(-1)?.body.config.ai_chat, undefined);
 await create();
 await selectService('SSH · TCP/22');
 await terminal.click();
 await selectService('HTTP · TCP/80');
 assert.equal(await terminal.count(), 0);
 assert.equal(await defense.getAttribute('aria-checked'), 'false');
 await modal.getByPlaceholder('例如：办公网邮件入口').fill('新实例');
 await modal.getByRole('button', { name: '创建并启动', exact: true }).click();
 await page.waitForTimeout(300);
 assert.equal(writes.at(-1)?.path, '/pots');
 assert.equal(writes.at(-1)?.body.config.ai_defense, false);
 assert.equal(writes.at(-1)?.body.config.ai_interaction, false);
 assert.equal(writes.at(-1)?.body.config.ai_chat, false);
 assert.equal(writes.at(-1)?.body.config.ai_terminal, undefined);
 await dashboard();
 await page.getByRole('button', { name: '切换主题', exact: true }).click();
 await page.waitForTimeout(200);
 await page.screenshot({ path: `${out}/overview-dark-1440.png`, fullPage: true });
 await page.getByRole('button', { name: '切换主题', exact: true }).click();
 await page.waitForTimeout(200);
 await page.setViewportSize({ width: 390, height: 844 });
 await page.mouse.move(0, 0);
 await page.waitForTimeout(300);
 assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
 await page.screenshot({ path: `${out}/overview-390.png`, fullPage: true });
 assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
 await page.getByRole('button', { name: '打开导航', exact: true }).click();
 await page.locator('.mobile-nav-drawer').getByText('蜜罐与防御', { exact: true }).click();
 await page.locator('.mobile-nav-drawer').getByText('蜜罐管理', { exact: true }).click();
 await page.waitForURL('**/pots');
 await page.getByText('配置 v8 已确认', { exact: true }).waitFor();
 const withinViewport = () => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
 assert.ok(await withinViewport(), 'mobile pot list overflows the page');
 await page.goto(`${base}/nodes`);
 await page.locator('tr').filter({ hasText: '办公网节点' }).locator('.arco-table-expand-icon-cell button').click();
 await page.locator('.node-expand-panel').getByText(/最近确认 v8/).waitFor();
 await details.getByText('服务与投递正常').waitFor();
 assert.ok(await withinViewport(), 'mobile receipt details overflow the page');
 assert.ok(await details.locator('.node-delivery').evaluate(el => el.getBoundingClientRect().right <= innerWidth), 'mobile delivery metrics require horizontal scrolling');
 await page.screenshot({ path: `${out}/nodes-health-390.png`, fullPage: true });
 await page.goto(`${base}/releases`);
 await page.locator('tr').filter({ hasText: '办公网升级' }).locator('.arco-table-expand-icon-cell button').click();
 await page.getByText(/业务已就绪 · 配置 v8/).waitFor();
 assert.ok(await withinViewport(), 'mobile upgrade details overflow the page');
 failed = true;
 await page.goto(`${base}/dashboard`);
 await page.getByText('部分指标暂不可用。破折号表示未知；恢复后将自动更新。', { exact: true }).waitFor();
 await page.getByText('告警暂不可用，请稍后刷新。', { exact: true }).waitFor();
 await page.getByText('趋势查询暂不可用，请稍后刷新。', { exact: true }).waitFor();
 await page.getByText('巡检数据暂不可用', { exact: true }).first().waitFor();
 await page.getByText('事件分布暂不可用。', { exact: true }).waitFor();
 assert.equal(await page.getByText('1 / 3 个节点运行已核实').count(), 0);
 assert.equal(await page.locator('.command-kpi-card').filter({ hasText: '原始日志 24h' }).locator('strong').innerText(), '—');
 await page.screenshot({ path: `${out}/overview-unavailable-390.png`, fullPage: true });
 assert.deepEqual(errors, []);
 console.log('PASS: navigation, time range, alerts, config receipts, health, watermarks, delivery recovery, expiry, legacy nodes, rollout evidence, default-off AI defense, mobile layout, unknown states, no page errors.');
} finally { await browser.close(); }
