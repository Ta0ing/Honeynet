// Browser fixtures only. No request can reach a live API or external origin.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:5181';
const out = process.env.CONSOLE_SCREENSHOTS || 'output/incidents';
await mkdir(out, { recursive: true });

const when = '2026-12-12T04:15:00Z';
const scope = { source_ip: '2001:db8:100:200:300:400:500:6789', service: 'http' };
const entry = (i) => ({
  alert_id: '1f8adf49-7b81-40c0-a488-1123344556' + String(i).padStart(2, '0'),
  event_id: '96fb002b-9758-4dcc-bfaf-5544332211' + String(i).padStart(2, '0'),
  rule_id: 'rule-' + i, level: i % 2 ? 'medium' : 'high', triggered_at: new Date(Date.parse(when) + i * 60_000).toISOString(),
});
const anchor = entry(0), candidates = Array.from({ length: 11 }, (_, i) => entry(i + 1));
const alert = { id: anchor.alert_id, title: '门户收到重复访问', status: 'new', created_at: when, ...anchor, ...scope };
const incident = {
  ...scope, id: '8cad9910-f8c7-44b6-a206-fcb54479b200', anchor_id: alert.id,
  alert_count: 3, event_count: 3, created_at: when, first_at: when, last_at: entry(11).triggered_at,
};
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 940 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(() => {
    const role = localStorage.getItem('role') || 'operator';
    localStorage.setItem('honeynet_token', 'fixture');
    localStorage.setItem('honeynet_user', JSON.stringify({ id: role, username: role, role }));
    window.WebSocket = class { close() {} };
  });
  const requests = [], errors = [];
  let conflict = true, created = false, unavailable = false;
  await context.route('**/*', async (route) => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin !== new URL(base).origin) return route.abort();
    if (!url.pathname.startsWith('/api/v1/')) return route.continue();
    const path = url.pathname.slice('/api/v1'.length), method = request.method();
    const params = url.searchParams;
    requests.push({ path, method, query: url.search, body: request.postData() });
    const fail = (status) => route.fulfill({ status, json: { code: 'INCIDENT_CHANGED', message: 'private-error' } });
    let data = { items: [], total: 0 };
    if (path === '/platform/branding') data = { system_name: 'Honeynet' };
    if (path === '/ai/status') data = { enabled: false };
    if (path === '/pot-services') data = { items: [{ code: 'http', name: 'HTTP' }] };
    if (path === '/alerts') data = { items: [alert], total: 1 };
    if (path.endsWith('/context')) data = {
      alert_id: path.split('/')[2], status: 'new', rule: { kind: 'detection', current_name: '门户异常访问' }, deliveries: [],
    };
    if (path.endsWith('/related')) {
      const offset = (Number(params.get('page')) - 1) * 10;
      data = created ? { incident_id: incident.id } : { ...scope, anchor, items: candidates.slice(offset, offset + 10), total: candidates.length };
    }
    if (path === '/incidents' && method === 'POST') {
      if (conflict) { conflict = false; return fail(409); }
      created = true;
      data = incident;
    } else if (path === '/incidents') {
      if (unavailable) return fail(503);
      const show = created && (params.get('status') !== 'open' || !incident.archived_at);
      data = { items: show ? [incident] : [], total: Number(show) };
    }
    if (path === '/incidents/' + incident.id) data = { incident, items: [anchor, entry(1), entry(11)] };
    if (path.endsWith('/archive') && method === 'PUT') {
      incident.archived_at = when;
      data = { id: incident.id, archived_at: when };
    }
    if (path.startsWith('/events/')) data = {
      event_id: path.split('/')[2], ts: when, service: 'http', event_type: 'web.request', evidence_redacted: true,
    };
    return route.fulfill({ status: method === 'POST' ? 201 : 200, json: { data } });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on('pageerror', (e) => errors.push(e.message));
  const button = (name) => page.getByRole('button', { name, exact: true });
  const box = (i) => page.getByRole('checkbox', { name: '选择告警 ' + entry(i).alert_id, exact: true });
  const shot = async (name) => {
    await page.mouse.move(1, 1);
    await page.locator('.arco-message').first().waitFor({ state: 'hidden' });
    await page.getByText('切换亮色主题', { exact: true }).waitFor({ state: 'hidden' });
    await page.evaluate(() => window.scrollTo(0, 0));
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth
      && [...document.querySelectorAll('.incident-row,.incident-bar,.incident-controls,.incident-ids,.incident-meta')].every((el) =>
        el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1)), 'mobile content overflow');
    assert.ok(!(await page.locator('body').innerText()).includes('private-'));
    await page.screenshot({ path: out + '/' + name + '.png' });
  };
  const queue = base + '/alerts?status=new&focus=urgent';
  await page.goto(queue);
  await button(alert.title).click();
  await button('关联告警').click();
  await box(1).waitFor();
  assert.ok(await button('建立档案').isDisabled());
  await box(1).press('Space');
  await button('建立档案').click();
  await page.getByText('候选已变化，请重新选择。').waitFor();
  assert.ok(await button('建立档案').isDisabled());
  await box(1).check();
  await page.locator('.incident-center .arco-pagination-item').last().click();
  await box(11).check();
  await page.locator('.incident-picked summary').click();
  await page.locator('.incident-picked').getByText(entry(1).alert_id).waitFor();
  await page.getByText('已选 2 / 49 条关联告警').waitFor();
  await shot('selection');
  await button('建立档案').click();
  await button('归档').waitFor();
  const createdPath = page.url();
  assert.ok(createdPath.includes('incident=' + incident.id));
  const posts = requests.filter((r) => r.method === 'POST');
  assert.equal(posts.length, 2);
  assert.deepEqual(JSON.parse(posts[1].body), { anchor_id: alert.id, alert_ids: [entry(1).alert_id, entry(11).alert_id] });
  await button('规则与通知').nth(1).click();
  await page.getByText('门户异常访问').waitFor();
  await shot('detail');
  await button('查看证据').last().click();
  await page.locator('.evidence-drawer').getByText(entry(11).event_id, { exact: true }).waitFor();
  await button('关闭事件详情').click();
  await page.waitForURL(createdPath);
  await page.locator('.evidence-drawer').waitFor({ state: 'hidden' });
  await page.setViewportSize({ width: 390, height: 900 });
  await button('切换主题').click();
  await page.locator('.incident-center h4').click();
  await shot('detail-mobile');
  await button('归档').click();
  await button('取消').click();
  assert.equal(requests.filter((r) => r.method === 'PUT').length, 0);
  await button('归档').click();
  await button('确认归档').click();
  await page.getByText(/^已归档 ·/).waitFor();
  await button('事件档案').click();
  await button('查看档案').waitFor();
  await page.setViewportSize({ width: 320, height: 780 });
  await shot('archive-mobile');
  await page.getByRole('combobox', { name: '档案状态' }).click();
  await page.getByRole('option', { name: '待核查' }).click();
  await page.getByText('暂无符合条件的档案').waitFor();
  await button('返回告警').click();
  await page.waitForURL(queue);
  await button(alert.title).click();
  await button('关联告警').click();
  await button('查看档案').click();
  await page.getByText(/^已归档 ·/).waitFor();
  await page.evaluate(() => localStorage.setItem('role', 'viewer'));
  // A viewer cannot archive even when the fixture returns an open record.
  delete incident.archived_at;
  const beforeViewer = requests.length;
  await page.goto(base + '/alerts?relate=' + alert.id);
  await page.getByText('链接无效或当前账号没有关联权限。').waitFor();
  await page.goto(createdPath);
  await button('查看证据').first().waitFor();
  assert.equal(await button('归档').count(), 0);
  await button('返回告警').click();
  await button(alert.title).click();
  assert.equal(await button('关联告警').count(), 0);
  unavailable = true;
  await button('事件档案').click();
  await page.getByText('档案列表暂不可用，请稍后重试。').waitFor();
  assert.ok(!requests.slice(beforeViewer).some((r) => r.path.endsWith('related') || r.method !== 'GET'));
  assert.deepEqual(requests.filter((r) => r.method === 'PUT').map((r) => r.path), ['/incidents/' + incident.id + '/archive']);
  assert.ok(!requests.some((r) => r.query.includes('include_sensitive') || r.path.endsWith('/ack')));
  assert.deepEqual(errors, []);
  console.log('PASS: incident selection, conflict, evidence, rule, archive, viewer, mobile and dark mode.');
} finally {
  await browser.close();
}
