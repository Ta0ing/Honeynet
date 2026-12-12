// Launched by TestOperationsBrowser. Fixture-only credentials and ephemeral
// IDs are created by the local Go test and never written into screenshots.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import path from 'node:path';

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const { CONSOLE_URL, TEST_OPERATOR_TOKEN, TEST_NODE_ID, TEST_EVENT_ID, CONSOLE_SCREENSHOTS } = process.env;
const base = new URL(CONSOLE_URL);
assert.equal(base.hostname, '127.0.0.1');
assert.ok(TEST_OPERATOR_TOKEN && TEST_NODE_ID && TEST_EVENT_ID);
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1050 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(token => {
    localStorage.setItem('honeynet_token', token);
    localStorage.setItem('honeynet_user', JSON.stringify({ username: 'operator', role: 'operator' }));
  }, TEST_OPERATOR_TOKEN);
  const errors = [], writes = [], tools = [];
  await context.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin !== base.origin) {
      errors.push('Unexpected external request');
      return route.abort();
    }
    return route.continue();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on('pageerror', error => errors.push(error.message));
  page.on('response', res => {
    const url = new URL(res.url());
    const name = url.pathname;
    if (res.status() >= 400) errors.push(`${res.status()} ${name}`);
    if (res.request().method() === 'POST') writes.push(name);
    if (name.includes('/evidence/')) tools.push(name.split('/').at(-1));
  });
  const button = name => page.getByRole('button', { name, exact: true });
  const screenshot = async name => {
    if (!CONSOLE_SCREENSHOTS) return;
    await mkdir(CONSOLE_SCREENSHOTS, { recursive: true });
    await page.screenshot({ path: path.join(CONSOLE_SCREENSHOTS, name + '.png'), fullPage: name.startsWith('dashboard'), animations: 'disabled' });
  };
  const fit = async () => assert.ok(await page.evaluate(() =>
    document.documentElement.scrollWidth <= innerWidth + 1 &&
    Array.from(document.querySelectorAll('.arco-drawer-body, .operations-check, .pi-briefing')).every(el => el.scrollWidth <= el.clientWidth + 1)
  ), 'content exceeds viewport');

  try {
    await page.goto(base.origin + '/dashboard');
    await page.getByText('1 / 3 个节点运行已核实').waitFor();
    await page.getByText('2 个节点缺少投递观测').waitFor();
    await page.locator('.ei-columns').waitFor();
    await page.getByRole('link', { name: '办公门户异常访问' }).waitFor();
    await fit();
    assert.equal(await page.locator('.overview-metric').filter({ hasText: '近 24 小时事件' }).locator('strong').textContent(), '220');
    await page.getByRole('link', { name: '查看全部 220 条事件' }).waitFor();
    await screenshot('dashboard');
    const queues = page.getByRole('navigation', { name: '筛选待确认告警' });
    for (const [key, label, title] of [
      ['urgent', '高危及紧急 1', '办公门户异常访问'],
      ['aging', '已满一小时 1', '来源行为变化'],
    ]) {
      const list = page.waitForResponse(res => {
        const url = new URL(res.url());
        return url.pathname === '/api/v1/alerts' && url.searchParams.get('focus') === key;
      });
      await queues.getByRole('link', { name: label }).click();
      assert.equal((await (await list).json()).data.total, 1);
      await page.locator('.alert-title').filter({ hasText: title }).first().waitFor();
      await page.goto(base.origin + '/dashboard');
    }
    await button('Pi 运营简报').click();
    await page.getByText('本地统计摘要').waitFor();
    await page.getByText(/本机 Pi 模型/).waitFor();
    assert.deepEqual(tools, []);
    assert.deepEqual(writes, ['/api/v1/operations/pi/snapshot']);
    const checkAddresses = async () => {
      await page.locator('.pi-summary').getByText(/暂无授权清单，业务 IP 覆盖未核实/).waitFor();
      assert.equal(await page.locator('.pi-summary a').getAttribute('href'), '/dashboard?check=addresses');
      for (const [label, count] of [['仅本机监听实例', '1'], ['运行待核实实例', '1'], ['授权业务 IP（去重）', '0']]) {
        const metric = page.locator('.pi-evidence dt').filter({ hasText: label });
        assert.equal(await metric.locator('..').locator('dd').textContent(), count);
      }
      assert.equal(await page.locator('.pi-evidence').getByText('已确认覆盖 IP').count(), 0);
    };
    await checkAddresses();
    await screenshot('pi-local');
    const followupURL = '/api/v1/operations/followups';
    const createFollowup = async (title) => {
      const created = page.waitForResponse(res => new URL(res.url()).pathname === followupURL && res.request().method() === 'POST');
      await page.locator('.pi-recommendations article').filter({ hasText: title }).getByRole('button', { name: '加入跟进' }).click();
      return (await (await created).json()).data;
    };
    const delivery = await createFollowup('检查上传队列');
    assert.equal(delivery.source, 'snapshot');
    assert.equal(delivery.from_pi, false);
    assert.deepEqual(delivery.baseline.map(({ value }) => value), [2, 0, 0]);
    await button('查看跟进').click();
    const tracking = page.locator('.followups');
    await tracking.getByText('本地简报').waitFor();
    await tracking.getByText('立即复核').click();
    await tracking.getByText('观测不足', { exact: true }).waitFor();
    await tracking.getByText('结束跟进').click();
    await tracking.getByRole('button', { name: '已转交' }).click();
    await tracking.getByText('已结束（1）').click();
    await tracking.getByText('已转交', { exact: true }).waitFor();
    await page.locator('.arco-drawer').filter({ has: tracking }).locator('.arco-drawer-close-icon').click();
    await tracking.waitFor({ state: 'hidden' });
    assert.deepEqual(tools, []);
    await button('开始研判').click();
    await page.getByText('Pi 模型排序').waitFor();
    assert.deepEqual(tools, ['coverage', 'delivery', 'alerts']);
    assert.equal(await page.locator('.pi-evidence article').count(), 3);
    assert.equal(await page.locator('.pi-evidence dt').filter({ hasText: '其中已满一小时' }).locator('..').locator('dd').textContent(), '1');
    for (const focus of ['urgent', 'aging']) {
      const link = page.locator(`.pi-evidence a[href="/alerts?status=new&focus=${focus}"]`);
      assert.equal(await link.textContent(), '1');
    }
    await checkAddresses();
    await screenshot('pi');
    const review = await createFollowup('复核待确认告警');
    assert.equal(review.topic, 'alerts');
    assert.equal(review.from_pi, true);
    assert.deepEqual(review.baseline.map(({ value }) => value), [3, 1, 1]);
    await button('查看跟进').waitFor();
    await page.getByRole('link', { name: '查看蜜罐运行状态' }).click();
    await page.waitForURL('**/dashboard?check=coverage');
    await page.getByText('运行已核实', { exact: true }).last().waitFor();
    const active = page.locator('.check-list li').filter({ hasText: '办公网节点' });
    assert.equal(await page.locator('.check-list li').count(), 3);
    assert.equal(await button('实时复核').count(), 1);
    await screenshot('coverage');
    const fresh = page.waitForResponse(res => new URL(res.url()).pathname.endsWith('/nodes/' + TEST_NODE_ID + '/recheck'));
    await active.getByText('实时复核').click();
    const response = await fresh;
    assert.equal(response.status(), 200);
    assert.equal((await response.json()).data.health.state, 'healthy');
    await page.getByText(/已收到新观测/).waitFor();
    await page.locator('.operations-check').getByText('事件投递', { exact: true }).click();
    await page.waitForURL('**/dashboard?check=delivery');
    await active.getByText('未见持续积压').waitFor();
    await active.getByRole('link', { name: '查看节点' }).click();
    await page.waitForURL('**/nodes?node_id=' + TEST_NODE_ID);
    await page.getByText('办公门户', { exact: true }).first().waitFor();
    await page.goto(base.origin + '/dashboard');
    await button('我的跟进').click();
    await tracking.getByText('待首次复核').waitFor();
    await tracking.getByText('立即复核').click();
    await tracking.getByText('指标持平', { exact: true }).waitFor();
    await fit();
    await screenshot('followups');
    await tracking.getByText('结束跟进').click();
    await button('已核实').click();
    await tracking.getByText('已结束（2）').click();
    await tracking.getByText('已核实', { exact: true }).waitFor();
    await tracking.locator('article').filter({ hasText: 'Pi 模型排序' }).getByText('最近 1 次复核').click();
    await tracking.getByText(/手动 · 指标持平/).waitFor();
    await screenshot('followups-archive');
    await page.locator('.arco-drawer:visible .arco-drawer-close-icon').last().click();
    await tracking.waitFor({ state: 'hidden' });
    await page.getByRole('link', { name: '办公门户异常访问' }).click();
    await page.waitForURL('**/alerts?status=new&event_id=' + TEST_EVENT_ID);
    await page.locator('.evidence-drawer').getByText('此事件未保存原始请求包。').waitFor();
    await screenshot('evidence');
    await button('关闭事件详情').click();
    const details = page.waitForResponse(res => new URL(res.url()).pathname.endsWith('/context'));
    await page.locator('.alert-title').filter({ hasText: '办公门户异常访问' }).first().click();
    assert.doesNotMatch(await (await details).text(), /internal-error-must-not-leak/);
    await page.locator('#alert-context .alert-channel').filter({ hasText: '值班通知' }).waitFor();
    await page.locator('#alert-context').getByText('已发送', { exact: true }).waitFor();
    await screenshot('alert');

    const assets = page.locator('.node-asset-list');
    const checkAssets = async (link, route, item) => {
      await page.goto(base.origin + '/dashboard?check=coverage');
      const target = page.locator('.check-list li').filter({ hasText: '研发网节点' });
      await target.getByRole('link', { name: link }).click();
      await page.waitForURL('**/' + route + '?focus_node=*');
      await assets.getByText(item, { exact: true }).first().waitFor();
      assert.equal(await assets.getByText('办公门户').count(), 0);
    };
    await checkAssets('核对蜜罐', 'pots', '研发门户');
    await checkAssets('查看蜜饵', 'decoys', '巡检样本');
    await page.goto(base.origin + '/dashboard');
    await page.locator('.overview-metric').filter({ hasText: '运行中蜜罐' }).click();
    await page.waitForURL('**/pots?actual_status=running');
    await assets.getByText('办公门户', { exact: true }).first().waitFor();
    assert.equal(await assets.getByText('研发门户').count(), 0);
    await page.goto(base.origin + '/dashboard');
    await page.locator('.ei-columns').waitFor();
    await page.locator('.overview-state').filter({ hasText: '核对运行状态' }).click();
    await page.waitForURL('**/pots?unsettled=1');
    await assets.getByText('研发门户', { exact: true }).first().waitFor();
    assert.equal(await assets.getByText('办公门户').count(), 0);

    const drillDown = async (selector, key, value, count) => {
      const target = new URL(await selector.getAttribute('href'), base);
      const query = target.searchParams;
      const events = page.waitForResponse(res => {
        const url = new URL(res.url());
        return url.pathname === '/api/v1/events' && url.searchParams.get(key) === query.get(key);
      });
      await selector.click();
      const eventPage = await events;
      const params = new URL(eventPage.url()).searchParams;
      if (value) assert.equal(params.get(key), value);
      else assert.ok(params.get(key));
      for (const t of ['from', 'to']) {
        assert.equal(Date.parse(params.get(t)), Date.parse(query.get(t)));
      }
      if (key === 'src_ip') assert.equal(params.get('src_ip_match'), 'exact');
      const result = (await eventPage.json()).data;
      assert.equal(result.total, count, key);
      assert.ok(result.items.length);
      if (key !== 'risk_level') assert.ok(result.items.every(row => row[key] === query.get(key)));
    };
    await page.goto(base.origin + '/dashboard');
    await button('目标 IP').click();
    await drillDown(page.locator('.ei-dst_ip a').first(), 'dst_ip', '192.0.2.90', 220);
    await page.goto(base.origin + '/dashboard');
    await button('蜜罐实例').click();
    await drillDown(page.locator('.ei-pot_id a').first(), 'pot_id', '', 220);
    await page.goto(base.origin + '/dashboard');
    await drillDown(page.getByRole('link', { name: '高危，查看 37 条事件' }), 'risk_level', 'high', 37);

    await page.goto(base.origin + '/intel');
    const source = page.getByRole('link', { name: '查看 192.0.2.1 的事件' });
    await source.waitFor();
    await page.waitForURL(url => url.searchParams.has('to'));
    assert.equal(await page.locator('.source-rankings tbody tr').count(), 10);
    await screenshot('sources');
    await drillDown(source, 'src_ip', '192.0.2.1', 11);
    const recent = page.waitForResponse(res => new URL(res.url()).pathname === '/api/v1/dashboard/recent-events');
    await page.goto(base.origin + '/screen');
    const feed = (await (await recent).json()).data.items;
    assert.equal(feed.length, 12);
    assert.equal(feed[0].event_id, TEST_EVENT_ID);
    assert.ok(feed.every(row => !('payload' in row || 'detections' in row || 'raw_packet' in row || 'credential' in row)));
    await page.locator('.screen-route').getByText('办公网节点', { exact: true }).waitFor();
    await page.locator('.screen-sources li').first().waitFor();
    await page.locator('.screen-chart').waitFor();
    await fit();
    await screenshot('screen');
    await page.locator('.screen-route').getByRole('link', { name: '192.0.2.1' }).click();
    await source.waitFor();
    assert.equal(new URL(page.url()).searchParams.get('window'), '7d');
    assert.equal(await page.locator('.source-rankings tbody tr').count(), 1);
    await page.goto(base.origin + '/screen');
    await page.locator('.screen-observation a').click();
    await page.waitForURL(url => url.searchParams.get('event_id') === TEST_EVENT_ID);
    await page.locator('.evidence-drawer').getByText('此事件未保存原始请求包。').waitFor();
    await page.goto(base.origin + '/dashboard?check=coverage');
    await page.locator('.check-list li').filter({ hasText: '研发网节点' }).getByRole('link', { name: '核对蜜罐' }).waitFor();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.evaluate(() => localStorage.setItem('honeynet_theme', 'dark'));
    await page.reload();
    await page.locator('.check-list li').first().waitFor();
    await fit();
    await screenshot('coverage-mobile');
    await page.goto(base.origin + '/dashboard');
    await page.locator('.ei-columns').waitFor();
    await queues.getByRole('link', { name: '高危及紧急 1' }).waitFor();
    await fit();
    await screenshot('dashboard-mobile');
    assert.deepEqual(writes.map(x => x.replace(/runs\/[^/]+/, 'runs/id')), [
      '/api/v1/operations/pi/snapshot', followupURL, followupURL + '/' + delivery.id + '/check', followupURL + '/' + delivery.id + '/finish',
      '/api/v1/operations/pi/plan', '/api/v1/operations/pi/runs/id/summary',
      followupURL, '/api/v1/operations/nodes/' + TEST_NODE_ID + '/recheck',
      followupURL + '/' + review.id + '/check', followupURL + '/' + review.id + '/finish',
    ]);
    assert.deepEqual(errors, []);
    console.log('Live Pi tools, node recheck, assets, alerts, rankings, source and screen drill-downs passed.');
  } catch (err) {
    console.error(errors, (await page.locator('body').innerText()).slice(-1000));
    await screenshot('live-error');
    throw err;
  }
} finally {
  await browser.close();
}
