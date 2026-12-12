// Isolated UI fixtures. Never configure a real destination or send a webhook.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:5181';
const out = process.env.CONSOLE_SCREENSHOTS || 'output/soar';
await mkdir(out, { recursive: true });
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 940 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(() => {
    const role = localStorage.getItem('role') || 'admin';
    localStorage.setItem('honeynet_token', 'fixture');
    localStorage.setItem('honeynet_user', JSON.stringify({ id: role, username: role, role }));
    window.WebSocket = class { close() {} };
  });
  const writes = [], errors = [], external = [];
  const rule = { id: 'rule', name: '短时重复访问', channel_ids: [], level: 'high', enabled: true, event_type: 'web.request' };
  const channel = { id: 'out', name: '值班平台', type: 'soar', enabled: false, updated_at: '2026-12-12T08:00:00Z',
    config: { url: '********', secret: '********' } };
  const refresh = Promise.withResolvers();
  let created = false;
  await context.route('**/*', async (route) => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin !== new URL(base).origin) { external.push(url.origin); return route.abort(); }
    if (!url.pathname.startsWith('/api/v1/')) return route.continue();
    const path = url.pathname.slice('/api/v1'.length), method = request.method();
    let data = { items: [], total: 0 };
    if (path === '/platform/branding') data = { system_name: 'Honeynet' };
    if (path === '/dashboard/summary') data = { version: '0.24.0' };
    if (path === '/analytics/status') data = { mysql: { healthy: true }, clickhouse: { enabled: false } };
    if (path === '/ai/status') data = { enabled: false };
    if (path === '/users') data = [];
    if (path === '/alert-rules') {
      if (rule.channel_ids.length) await refresh.promise;
      data = [rule];
    }
    if (path === '/alert-channels') data = created ? [channel] : [];
    if (method !== 'GET') {
      const payload = request.postData() ? request.postDataJSON() : null;
      writes.push({ method, path, payload });
      if (path === '/alert-channels') { created = true; data = channel; }
      if (path === '/alert-channels/out') { channel.enabled = payload.enabled; data = channel; }
      if (path === '/alert-rules/rule') { rule.channel_ids = payload.channel_ids; data = rule; }
      if (path === '/alert-channels/out/test') data = { message: '已模拟测试通知' };
    }
    return route.fulfill({ json: { data } });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on('pageerror', (error) => errors.push(error.message));
  const button = (name) => page.getByRole('button', { name, exact: true });
  const select = (name) => page.getByRole('combobox', { name, exact: true });
  const option = (name) => page.getByRole('option', { name, exact: true });
  const modal = page.locator('.arco-modal:visible');
  const apply = async () => {
    await modal.locator('.arco-modal-footer .arco-btn-primary').click();
    await modal.waitFor({ state: 'hidden' });
  };
  const shot = async (name) => {
    await page.mouse.move(1, 1);
    await page.locator('.arco-message').first().waitFor({ state: 'hidden' });
    assert.ok(await modal.evaluate((el) => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth));
    await page.screenshot({ path: out + '/' + name + '.png' });
  };
  await page.goto(base + '/system');
  await button('新建通道').click();
  await modal.getByPlaceholder('例如：SOC 告警群').fill(channel.name);
  await select('通道类型').click();
  await option('SOAR 签名通知').click();
  await option('SOAR 签名通知').waitFor({ state: 'hidden' });
  await select('通道状态').getByText('停用', { exact: true }).waitFor();
  await shot('soar-new');
  const config = { url: 'https://127.0.0.1:1/fixture', secret: 'private-synthetic-loopback-secret-only' };
  await modal.getByPlaceholder('https://soar.example.org/hooks/alerts').fill(config.url);
  await modal.getByPlaceholder('输入与接收端约定的密钥').fill(config.secret);
  await apply();
  await button('编辑').waitFor();
  assert.deepEqual(writes, [{ method: 'POST', path: '/alert-channels', payload: { name: channel.name, type: 'soar', enabled: false, config } }]);
  assert.ok(await button('测试').isDisabled());
  await button('编辑').click();
  await modal.getByPlaceholder('留空保留原密钥').waitFor();
  assert.equal(await modal.getByPlaceholder('留空保留原密钥').inputValue(), '');
  assert.equal(await modal.getByPlaceholder('留空保留原地址').inputValue(), '');
  await page.setViewportSize({ width: 390, height: 900 });
  await shot('soar-edit-mobile');
  await select('通道状态').click();
  await option('启用').click();
  await apply();
  assert.equal(writes[1].payload.enabled, true);
  assert.equal(writes[1].payload.updated_at, channel.updated_at);
  assert.equal(writes[1].payload.config.secret || '', '');
  assert.equal(writes[1].payload.config.url || '', '');
  await page.setViewportSize({ width: 1440, height: 940 });
  await select('短时重复访问的投递通道').click();
  const pending = page.waitForRequest((r) => new URL(r.url()).pathname === '/api/v1/alert-rules');
  await option('SOAR · 值班平台').click();
  await page.keyboard.press('Escape');
  await pending;
  await page.locator('.arco-select-disabled[aria-label="短时重复访问的投递通道"]').waitFor();
  refresh.resolve();
  await page.locator('.arco-select:not(.arco-select-disabled)[aria-label="短时重复访问的投递通道"]').waitFor();
  await button('测试').click();
  await page.getByText('已模拟测试通知').waitFor();
  assert.deepEqual(writes[2], { method: 'PUT', path: '/alert-rules/rule', payload: { channel_ids: ['out'] } });
  assert.equal(writes[3].path, '/alert-channels/out/test');
  for (const role of ['operator', 'viewer']) {
    await page.evaluate((v) => localStorage.setItem('role', v), role);
    await page.reload();
    await page.getByText(channel.name, { exact: true }).waitFor();
    for (const name of ['新建通道', '编辑', '测试']) assert.equal(await button(name).count(), 0);
    assert.equal(await select('短时重复访问的投递通道').count(), 0);
    const body = await page.locator('body').innerText();
    assert.ok(!body.includes(config.secret) && !body.includes(config.url));
  }
  assert.equal(writes.length, 4);
  assert.deepEqual(external, []);
  assert.deepEqual(errors, []);
  console.log('PASS: SOAR disabled by default, masked edit, opt-in binding, synthetic test and read-only roles.');
} finally { await browser.close(); }
