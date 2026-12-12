// All requests are intercepted. These are synthetic labels and fixture UUIDs.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = new URL(process.env.CONSOLE_URL || 'http://127.0.0.1:5183');
assert.ok(['localhost', '127.0.0.1', '[::1]'].includes(base.hostname));
const output = process.env.CONSOLE_SCREENSHOTS;
if (output) await mkdir(output, { recursive: true });
const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome', headless: true });
try {
  const context = await browser.newContext();
  await context.routeWebSocket('**/*', () => {});
  const writes = [], errors = [], markers = [], hits = [];
  let role, failed = false;
  const root = '/api/v1/asset-markers';
  const recordID = '00000000-0000-4000-8000-000000000001';
  await context.route('**/*', async route => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.origin !== base.origin) {
      errors.push('External request');
      return route.abort();
    }
    if (url.pathname === '/marker-fixture') return route.fulfill({ contentType: 'text/html', body: '<!doctype html>' });
    if (!url.pathname.startsWith('/api/')) return route.continue();
    const reply = data => route.fulfill({ json: { data } });
    if (!url.pathname.startsWith(root)) {
      if (req.method() !== 'GET') errors.push('Unexpected write ' + url.pathname);
      return reply(url.pathname.endsWith('/branding') ? { system_name: 'Honeynet' } : { items: [], total: 0 });
    }
    const path = url.pathname.slice(root.length);
    if (req.method() === 'GET') {
      if (failed) return route.fulfill({ status: 503, json: { message: 'unavailable' } });
      return reply(path ? { marker: markers[0], items: hits, total: hits.length } : { items: markers, total: markers.length });
    }
    const payload = req.postDataJSON();
    writes.push([role, req.method(), path]);
    if (path === '/import') {
      assert.deepEqual(payload, { label: 'LAB-IDENTITY-001234', record_id: recordID, observed_at: '2026-12-12T01:30:00.000Z', action: 'group_lookup' });
      if (hits.length) return reply({ matched: true, duplicate: true });
      hits.push({ ...payload, id: 'match', alert_id: 'alert-local', alert_status: 'acked' });
      markers[0].hit_count = 1;
      markers[0].last_hit_at = payload.observed_at;
      return reply({ matched: true, duplicate: false });
    }
    if (path === '/identity') {
      assert.deepEqual(payload, { revision: 1, enabled: true });
      Object.assign(markers[0], { enabled: true, revision: 2, active_since: '2026-12-12T00:00:00Z' });
      return reply({ success: true });
    }
    assert.deepEqual(payload, { label: 'LAB-IDENTITY-001234' });
    markers.push({ ...payload, id: 'identity', kind: 'identity', enabled: false, revision: 1, hit_count: 0 });
    return reply(markers[0]);
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  page.on('pageerror', error => errors.push(error.message));
  const panel = page.locator('.asset-markers');
  const button = name => panel.getByRole('button', { name, exact: true });
  const open = async (nextRole, width) => {
    role = nextRole;
    await page.setViewportSize({ width, height: 860 });
    await page.goto(base.origin + '/marker-fixture');
    await page.evaluate(role => {
      localStorage.setItem('honeynet_token', 'fixture-token');
      localStorage.setItem('honeynet_user', JSON.stringify({ role, id: role, username: role }));
      localStorage.setItem('honeynet_theme', role === 'viewer' ? 'dark' : 'light');
    }, role);
    await page.goto(base.origin + '/decoys');
    await page.getByRole('button', { name: '云资产与身份标记', exact: true }).click();
  };
  const fit = async name => {
    assert.ok(await panel.evaluate(el => [document.documentElement, el, el.parentElement].every(v => v.scrollWidth <= v.clientWidth + 1)));
    if (output) await page.screenshot({ path: output + '/' + name + '.png', animations: 'disabled' });
  };
  await open('admin', 1360);
  await panel.getByText('尚未登记合成标记').waitFor();
  await button('登记标记').click();
  await panel.getByText('身份', { exact: true }).click();
  await panel.getByPlaceholder('000123').fill('12345');
  await button('确认登记').click();
  await panel.getByText('编号须为六位数字').waitFor();
  assert.deepEqual(writes, []);
  await panel.getByPlaceholder('000123').fill('001234');
  await button('确认登记').click();
  await panel.getByText('身份 · 已停用').waitFor();
  await button('启用').click();
  await panel.getByText('身份 · 已启用').waitFor();
  await open('operator', 375);
  await panel.getByText('身份 · 已启用').waitFor();
  assert.equal(await button('登记标记').count() + await button('停用').count(), 0);
  for (const duplicate of [false, true]) {
    await button('手工导入').click();
    await panel.getByText('读取元数据', { exact: true }).waitFor();
    await panel.getByText('身份', { exact: true }).click();
    await panel.getByPlaceholder('000123').fill('001234');
    await panel.getByLabel('原记录 UUID').fill(recordID);
    await panel.getByLabel('观测时间（含时区）').fill('2026-12-12T09:30:00+08:00');
    await panel.getByText('查询组关系').click();
    if (!duplicate) await fit('manual-import');
    await button('导入并比对').click();
    await panel.getByText(duplicate ? /未重复创建告警/ : /已生成站内信息告警/).waitFor();
    await button('返回标记').click();
  }
  await open('viewer', 320);
  await button('匹配记录（1）').click();
  await panel.getByText('告警已确认').waitFor();
  assert.equal(await button('手工导入').count() + await button('登记标记').count(), 0);
  assert.equal(await panel.getByRole('link').count(), 0);
  await fit('manual-history');
  failed = true;
  await button('刷新标记').click();
  await panel.getByText('标记记录暂不可用，请刷新。').waitFor();
  assert.equal(await panel.getByText('告警已确认').count(), 0);
  assert.deepEqual(writes, [
    ['admin', 'POST', ''], ['admin', 'PUT', '/identity'],
    ['operator', 'POST', '/import'], ['operator', 'POST', '/import'],
  ]);
  assert.deepEqual(errors, []);
  console.log('Synthetic asset marker browser checks passed');
} finally {
  await browser.close();
}
