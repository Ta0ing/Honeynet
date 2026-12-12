// Deterministic review states. No model or application server is contacted.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = new URL(process.env.CONSOLE_URL || 'http://127.0.0.1:5183');
assert.ok(['localhost', '127.0.0.1', '[::1]'].includes(base.hostname));
const out = process.env.CONSOLE_SCREENSHOTS;
if (out) await mkdir(out, { recursive: true });

const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const ctx = await browser.newContext({ viewport: { width: 1360, height: 960 }, timezoneId: 'Asia/Shanghai' });
  const prefix = '/api/v1/operations/followups';
  const stamp = '2026-12-12T06:05:00Z';
  const items = [], errors = [], writes = [];
  const metrics = [['待确认告警', 12], ['其中高危和紧急', 3], ['其中已满一小时', 1]]
    .map(([label, value]) => ({ label, value }));
  const first = {
    id: 'alerts-id', topic: 'alerts', change: 'pending', from_pi: false, checks: 0, baseline: metrics, current: metrics,
    started_at: stamp, checked_at: stamp, next_check_at: '2026-12-12T06:10:00Z', finished_at: null,
  };
  let reads = 0, fail = true, conflict = true;
  await ctx.routeWebSocket('**/*', () => {});
  await ctx.route('**/*', async (route) => {
    const req = route.request(), url = new URL(req.url());
    if (url.origin !== base.origin) { errors.push('unexpected origin'); return route.abort(); }
    if (!url.pathname.startsWith('/api/')) {
      const bundle = process.env.CONSOLE_DIST;
      if (!bundle) return route.continue();
      if (req.isNavigationRequest()) return route.fulfill({ path: join(bundle, 'index.html') });
      if (/^\/assets\/[\w.-]+$/.test(url.pathname)) return route.fulfill({ path: join(bundle, url.pathname) });
      return route.abort();
    }
    const path = url.pathname;
    const reply = (data, status = 200) => route.fulfill({ status, json: { data } });
    if (path.startsWith('/api/v1/operations/pi') || path.startsWith('/api/v1/ai')) errors.push('unexpected model request');
    if (path === prefix && req.method() === 'GET') {
      reads++;
      if (url.searchParams.get('include_interaction') !== '1') errors.push('missing interaction opt-in');
      if (fail) { fail = false; return reply({}, 503); }
      return reply({ items, server_time: stamp });
    }
    if (req.method() !== 'GET') {
      writes.push([req.method(), path, req.postDataJSON()]);
      if (path === prefix) {
        items.push(first);
        return reply(first, 201);
      }
      if (path === prefix + '/alerts-id/check') {
        if (conflict) { conflict = false; return reply({}, 409); }
        first.checks = 1;
        first.change = 'mixed';
        first.current = metrics.map((m, i) => ({ ...m, value: m.value + [-3, 0, 1][i] }));
        first.history = [
          { at: stamp, via: 'manual', change: 'mixed', values: first.current },
        ];
        return reply({ id: first.id });
      }
      if (path === prefix + '/alerts-id/finish') {
        first.outcome = req.postDataJSON().outcome;
        first.finished_at = stamp;
        first.next_check_at = null;
        return reply({ id: first.id });
      }
      errors.push(req.method() + ' ' + path);
    }
    if (path.endsWith('/dashboard/trends')) return reply([]);
    if (path.endsWith('/platform/branding')) return reply({ system_name: 'Honeynet' });
    return reply({ items: [], total: 0 });
  });

  const page = await ctx.newPage();
  page.setDefaultTimeout(7_000);
  page.on('pageerror', (e) => errors.push(e.message));
  const button = (name) => page.getByRole('button', { name, exact: true });
  const open = async (role) => {
    await page.addInitScript(role => {
      localStorage.setItem('honeynet_token', 'fixture');
      localStorage.setItem('honeynet_user', JSON.stringify({ id: role, username: role, role }));
    }, role);
    await page.goto(base.origin + '/dashboard');
    await page.getByText('防护巡检', { exact: true }).waitFor();
  };
  await open('viewer');
  assert.equal(await button('我的跟进').count(), 0);
  await open('operator');
  assert.equal(reads, 0);
  await button('我的跟进').click();
  const drawer = page.locator('.followups');
  await drawer.getByText('重试', { exact: true }).click();
  await drawer.getByText('暂无进行中的跟进。').waitFor();
  assert.deepEqual(writes, []);
  await button('开始跟进').click();
  await drawer.getByText('待首次复核').waitFor();
  assert(await button('跟进中').isDisabled());
  await button('结束跟进').click();
  assert(await button('已核实').isDisabled());
  await button('取消').click();
  await button('立即复核').click();
  await page.getByText('已有跟进或记录已更新，请查看最新状态。').waitFor();
  await button('立即复核').click();
  await drawer.getByText('有增有减', { exact: true }).waitFor();
  await drawer.getByText('+1', { exact: true }).waitFor();
  await drawer.getByText('-3', { exact: true }).waitFor();
  assert.deepEqual(writes, [
    ['POST', prefix, { topic: 'alerts' }],
    ['POST', prefix + '/alerts-id/check', null], ['POST', prefix + '/alerts-id/check', null],
  ]);
  await drawer.getByText('最近 1 次复核').click();
  await drawer.getByText(/手动 · 有增有减/).waitFor();
  await drawer.getByText(/待确认告警 9，其中高危和紧急 3，其中已满一小时 2/).waitFor();
  await drawer.getByRole('link', { name: '待确认告警' }).click();
  await page.waitForURL('**/alerts?status=new');

  const coverage = ['待核实节点', '无运行目标', '未就绪蜜饵'].map((label, i) => ({ label, value: i + 1 }));
  const delivery = ['缺少观测节点', '需关注节点', '排队事件'].map((label, i) => ({ label, value: [1, 2, 1336][i] }));
  items.push(
    { ...first, source: 'snapshot', history: [], baseline: coverage, current: coverage, topic: 'coverage', id: 'coverage-id', change: 'scope_changed' },
    { ...first, history: [], baseline: delivery, current: delivery, topic: 'delivery', id: 'delivery-id', change: 'unknown' },
    { ...first, id: 'old', change: 'mixed', finished_at: stamp, next_check_at: null, from_pi: true }
  );
  await page.setViewportSize({ width: 390, height: 930 });
  await page.goto(base.origin + '/dashboard');
  await button('切换主题').click();
  await page.locator('html[data-theme="dark"]').waitFor();
  await button('我的跟进').click();
  await drawer.getByText('节点范围已变').waitFor();
  await drawer.getByText('观测不足').waitFor();
  for (const item of [1, 2]) {
    assert.deepEqual(await drawer.locator('article:visible').nth(item).locator('td:last-child').allTextContents(), ['—', '—', '—']);
  }
  const fit = async () => assert(await page.evaluate(() =>
    document.documentElement.scrollWidth <= innerWidth + 1 &&
    [...document.querySelectorAll('.followups,.arco-drawer-body,.followup-item')].every(el => el.scrollWidth <= el.clientWidth + 1)
  ));
  await fit();
  if (out) await page.screenshot({ path: join(out, 'comparison-dark-390.png'), animations: 'disabled' });
  await drawer.getByText('已结束（1）').click();
  const done = drawer.locator(':scope > details');
  await done.getByText('Pi 模型排序').waitFor();
  assert.equal(await done.getByRole('button').count(), 0);
  await page.setViewportSize({ width: 320, height: 720 });
  await fit();
  assert.equal(writes.length, 3);
  await drawer.getByText('本地简报').waitFor();
  const alerts = drawer.locator('article:visible').first();
  await alerts.getByRole('button', { name: '结束跟进' }).click();
  await fit();
  await alerts.getByRole('button', { name: '已转交' }).click();
  await drawer.getByText('已结束（2）').waitFor();
  await done.getByText('已转交', { exact: true }).waitFor();
  assert.deepEqual(writes[3], ['POST', prefix + '/alerts-id/finish', { checks: 1, outcome: 'handed_off' }]);
  await fit();
  const inventory = value => ({ label: '授权业务 IP（去重）', value, focus: 'addresses' });
  const addresses = items.find(row => row.topic === 'coverage');
  addresses.baseline = [...coverage, inventory(2), { label: '已确认覆盖 IP', value: 1 }, { label: '待核实业务 IP', value: 1 }];
  addresses.current = [...coverage, inventory(0)];
  await page.goto(base.origin + '/dashboard');
  await button('我的跟进').click();
  const changed = drawer.locator('.followup-item').filter({ hasText: '核查范围已变' });
  await changed.getByText(/暂无授权清单，业务 IP 覆盖未核实/).waitFor();
  assert.deepEqual(await changed.locator('td:last-child').allTextContents(), Array(6).fill('—'));
  assert.equal(await changed.getByRole('link', { name: '核对业务地址清单' }).getAttribute('href'), '/dashboard?check=addresses');
  await changed.getByRole('button', { name: '结束跟进' }).click();
  await changed.getByText(/仅表示完成人工核查/).waitFor();
  assert.equal(await changed.getByRole('button', { name: '已核实' }).isEnabled(), true);
  await fit();

  // A briefly downgraded scheduler could leave empty metrics in current
  // samples and history. A newer server could also return unfamiliar topics.
  const gap = { ...first, id: 'gap', topic: 'interaction', finished_at: null, outcome: undefined,
    change: 'decreased', current: null, history: [
      null, { at: stamp, via: 'scheduled', change: 'decreased', values: null },
      { at: stamp, via: 'manual', change: 'stable', values: [{ label: '排队事件', value: null }] },
    ] };
  items.splice(0, items.length, null, { ...first, topic: 'future' }, { ...first, topic: 'toString' }, gap,
    { ...gap, id: 'missing-baseline', topic: 'coverage', baseline: [], current: coverage, history: null },
    { ...gap, id: 'broken-metric', topic: 'delivery', baseline: delivery, current: [null], history: [] });
  await page.goto(base.origin + '/dashboard');
  await button('我的跟进').click();
  const review = drawer.locator('article').filter({ hasText: 'AI 交互核查' });
  await review.getByText('观测不足', { exact: true }).waitFor();
  assert.equal(await drawer.locator('article').count(), 3);
  assert.equal(await drawer.getByText('缺少基线或最近一次复核指标，无法比较。').count(), 3);
  assert.deepEqual(await review.locator('td:last-child').allTextContents(), ['—', '—', '—']);
  await review.getByText('最近 2 次复核').click();
  assert.equal(await review.getByText('本次没有可用指标。').count(), 2);
  assert.equal(await review.getByText(/(手动|自动) · 观测不足/).count(), 2);
  await review.getByRole('button', { name: '结束跟进' }).click();
  assert(await review.getByRole('button', { name: '已核实' }).isDisabled());
  assert(await review.getByRole('button', { name: '停止观察' }).isEnabled());
  assert.equal(writes.length, 4);
  await fit();
  assert.deepEqual(errors, []);
  console.log('Follow-ups passed: roles, local baseline, conflict recovery, deltas, missing data, archive and dark/mobile.');
} finally {
  await browser.close();
}
