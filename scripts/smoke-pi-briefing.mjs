// Run against the local console. All /api requests are intercepted.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = new URL(process.env.CONSOLE_URL || 'http://127.0.0.1:5183');
assert(['localhost', '127.0.0.1', '[::1]'].includes(base.hostname));
const out = process.env.CONSOLE_SCREENSHOTS;
if (out) await mkdir(out, { recursive: true });

const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1360, height: 940 }, timezoneId: 'Asia/Shanghai' });
  await context.routeWebSocket('**/api/v1/ws', () => {});
  const errors = [], requests = [], modules = [], snapshots = [], followups = [];
  const status = { enabled: false, configured: true };
  const run = '/operations/pi/runs/fixture';
  const topicPaths = { alerts: '/alerts?status=new', coverage: '/dashboard?check=coverage', delivery: '/dashboard?check=delivery' };
  const plan = {
    run_id: 'fixture', observed_at: new Date().toISOString(), expires_at: new Date(Date.now() + 180_000).toISOString(),
    topics: ['alerts', 'coverage', 'delivery'],
  };
  const metrics = {
    alerts: [{ label: '待确认告警', value: 2, focus: '../settings' }, { label: '高危告警', value: 0, focus: 'urgent' }, { label: '其中已满一小时', value: 1, focus: 'aging' }],
    coverage: [{ label: '蜜罐实例', value: 12 }, { label: '待核实实例', value: 1, focus: 'urgent' }],
    delivery: [{ label: '投递异常节点', value: 0 }, { label: '待上传事件', value: 1284 }],
  };
  let mode = '', release, interactions, reviewed = false, finished = false;
  const counts = { model: 0, fallback: 0, unconfigured: 0, local: 0, unknown: 0 };
  const deployment = {
    web: { configured: 2, applied: 1 }, chat: { configured: 1, applied: 0 }, terminal: { configured: 1, applied: 1 },
  };
  await context.route('**/*', async (route) => {
    const req = route.request(), url = new URL(req.url());
    if (url.origin !== base.origin) {
      errors.push('External request');
      return route.abort();
    }
    if (/piBriefingAgent|earendil/i.test(url.pathname)) modules.push(url.pathname);
    if (url.pathname === '/pi-test') return route.fulfill({ contentType: 'text/html', body: '<!doctype html>' });
    if (!url.pathname.startsWith('/api/')) {
      const bundle = process.env.CONSOLE_DIST;
      if (!bundle) return route.continue();
      if (req.isNavigationRequest()) return route.fulfill({ path: join(bundle, 'index.html') });
      if (/^\/assets\/[\w.-]+$/.test(url.pathname)) return route.fulfill({ path: join(bundle, url.pathname) });
      return route.abort();
    }
    const path = url.pathname.replace('/api/v1', '');
    let data = { items: [], total: 0 };
    if (path === '/platform/branding') data = { system_name: 'Honeynet' };
    if (path === '/dashboard/trends') data = [];
    if (path === '/ai/status') data = status;
    if (path === '/operations/coverage-scopes') data = { items: [], total: 0, observed_at: new Date().toISOString(),
      valid_until: new Date(Date.now() + 60_000).toISOString(),
      listeners: { loopback: 5, wildcard: 1, explicit: 0, unknown: 0, unverified: 0 } };
    if (path === '/operations/pi/snapshot') {
      const body = req.postDataJSON();
      snapshots.push([req.method(), body]);
      const topics = body.objective === 'shift' ? ['alerts', 'coverage', 'delivery'] : [body.objective];
      data = { ...plan, run_id: 'local-' + snapshots.length, topics, summary_source: 'snapshot', summary: '本地统计已更新。',
        records: topics.map(topic => ({ topic, metrics: metrics[topic] })),
        recommendations: topics.includes('alerts')
          ? [{ topic: 'alerts', reason: '2 条待确认。', action: '复核待确认告警', path: mode === 'badLocal' ? '//example.invalid' : topicPaths.alerts }]
          : [] };
      if (interactions) data.interactions = interactions;
      if (mode === 'noInventory') {
        data.summary = '1/1 个节点运行已核实，暂无授权清单，业务 IP 覆盖未核实。';
        data.recommendations = [];
      }
      if (mode === 'addressGap') {
        data.summary = '1/1 个节点运行已核实，1/2 个业务 IP 已确认覆盖。';
        data.recommendations = [{ topic: 'coverage', reason: '待核实业务 IP 1 个。', action: '核对业务地址清单', path: '/dashboard?check=addresses' }];
      }
      if (mode === 'stale') {
        data.observed_at = new Date(Date.now() - 181_000).toISOString();
        data.expires_at = new Date(Date.now() - 1_000).toISOString();
      }
    } else if (path === '/operations/followups' && req.method() === 'POST') {
      followups.push(req.postDataJSON());
      data = { id: 'fixture', source: 'snapshot', from_pi: false };
    } else if (path === '/operations/followups' && interactions) {
      const baseline = [{ label: '业务对话待核实', value: 1 }, { label: '模型响应', value: 3, focus: 'activity' }];
      data = { server_time: plan.observed_at, items: [{
        id: 'fixture', topic: 'interaction', source: 'model', from_pi: true, started_at: plan.observed_at, checked_at: plan.observed_at,
        checks: reviewed ? 1 : 0, change: reviewed ? 'decreased' : 'pending', next_check_at: plan.expires_at,
        baseline, current: reviewed ? [{ label: '业务对话待核实', value: 0 }, baseline[1]] : baseline,
        finished_at: finished ? plan.observed_at : null, outcome: finished ? 'verified' : undefined,
      }] };
    } else if (path === '/operations/followups/fixture/check') {
      assert.equal(req.method(), 'POST');
      reviewed = true;
    } else if (path === '/operations/followups/fixture/finish') {
      assert.equal(req.method(), 'POST');
      assert.deepEqual(req.postDataJSON(), { checks: 1, outcome: 'verified' });
      finished = true;
    } else if (path.startsWith('/operations/pi/')) {
      requests.push([req.method(), path, req.postDataJSON()]);
      if (path === '/operations/pi/plan') {
        if (mode === 'timeout') return route.fulfill({ status: 504, json: {} });
        if (mode === 'hold') await new Promise((resolve) => { release = resolve; });
        data = plan;
      } else if (path.startsWith(run + '/evidence/')) {
        const topic = path.split('/').pop();
        if (mode === 'expired') return route.fulfill({ status: 410, json: { message: 'do not echo' } });
        if (mode === 'pending') await new Promise((resolve) => { release = resolve; });
        data = { topic, receipt: mode === 'missing' ? '' : 'private-' + topic, metrics: metrics[topic] };
      } else if (path === run + '/summary') {
        data = { summary_source: 'model', summary: '有 2 条告警待确认，1 个蜜罐实例需要核实。', recommendations: [
          { topic: 'alerts', reason: '当前有两条告警待确认。', action: '先核对告警详情', path: mode === 'link' ? '//example.invalid' : topicPaths.alerts },
          { topic: 'coverage', reason: '有一个实例的状态待核实。', action: '核实蜜罐运行状态', path: topicPaths.coverage },
        ] };
        if (interactions) data.interactions = interactions;
        if (mode === 'healthy') data = { summary_source: 'snapshot', summary: '本次快照所选指标没有待跟进项。', recommendations: [] };
      } else errors.push('Unexpected Pi endpoint ' + path);
    } else if (req.method() !== 'GET') errors.push('Unexpected write ' + path);
    await route.fulfill({ json: { data } });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  page.on('pageerror', (error) => errors.push(error.message));
  const button = (name) => page.getByRole('button', { name, exact: true });
  const drawer = page.locator('.pi-briefing');
  const enter = button('Pi 运营简报');
  await page.goto(new URL('/pi-test', base).href);
  async function open(role, path = '/ai', dark = false) {
    await page.evaluate(({ role, dark }) => {
      localStorage.setItem('honeynet_token', 'fixture-token');
      localStorage.setItem('honeynet_user', JSON.stringify({ username: role, role, id: role }));
      localStorage.setItem('honeynet_theme', dark ? 'dark' : 'light');
    }, { role, dark });
    await page.goto(new URL(path, base).href, { timeout: 90_000 });
    await page.locator('.page-header').waitFor({ timeout: 60_000 });
    if (role !== 'viewer') {
      await enter.click();
      await drawer.getByText('本地统计摘要').waitFor();
    }
  }
  async function inspect(name) {
    const overflow = await drawer.evaluate((el) => el.scrollWidth > el.clientWidth || el.closest('.arco-drawer').getBoundingClientRect().left < 0);
    assert.equal(overflow, false);
    if (out) {
      await drawer.evaluate((el) => Promise.allSettled(el.closest('.arco-drawer').getAnimations({ subtree: true }).map((a) => a.finished)));
      await page.screenshot({ path: out + '/' + name + '.png' });
    }
  }

  await open('viewer');
  assert.equal(await enter.count(), 0);
  await open('admin');
  await drawer.getByText(/AI 分析尚未启用/).waitFor();
  assert.equal(await button('开始研判').count(), 0);
  assert(await drawer.getByRole('button', { name: '在线配置' }).isVisible());
  assert.deepEqual(snapshots, [['POST', { objective: 'shift' }]]);
  await button('加入跟进').click();
  await button('查看跟进').waitFor();
  assert.deepEqual(followups, [{ topic: 'alerts', run_id: 'local-1' }]);
  await inspect('pi-local');
  mode = 'stale';
  await button('刷新本地统计').click();
  await drawer.getByText(/已过期，请刷新/).waitFor();
  assert(await button('加入跟进').isDisabled());
  mode = 'badLocal';
  await button('刷新本地统计').click();
  await drawer.getByText(/无法读取本地统计/).waitFor();
  assert.equal(await button('加入跟进').count(), 0);
  mode = '';
  status.enabled = true;
  status.configured = false;
  await open('operator');
  await drawer.getByText(/模型配置不完整/).waitFor();
  assert.equal(await button('开始研判').count(), 0);
  assert.equal(requests.length, 0);
  assert.equal(modules.length, 0);

  status.enabled = false;
  status.pi_enabled = true;
  status.pi_configured = true;
  status.pi_local_only = true;
  await open('operator');
  await drawer.getByText(/本机 Pi 模型/).waitFor();
  await drawer.getByText('运行核查', { exact: true }).click();
  await drawer.getByText('本地统计摘要').waitFor();
  assert.deepEqual(snapshots.at(-1), ['POST', { objective: 'coverage' }]);
  assert.equal(await drawer.locator('.pi-evidence article').count(), 1);
  await inspect('pi-start');
  assert.equal(requests.length, 0);
  await button('开始研判').click();
  await drawer.getByText('Pi 模型排序').waitFor();
  assert(modules.length > 0);
  assert.deepEqual(requests, [
    ['POST', '/operations/pi/plan', { objective: 'coverage' }],
    ...plan.topics.map((topic) => ['GET', run + '/evidence/' + topic, null]),
    ['POST', run + '/summary', { evidence: plan.topics.map((topic) => ({ topic, receipt: 'private-' + topic })) }],
  ]);
  assert.equal(await drawer.locator('dd').filter({ hasText: /^0$/ }).count(), 2);
  assert.equal(await drawer.getByText(/private-/).count(), 0);
  assert.deepEqual(await drawer.locator('a').evaluateAll((items) => items.map((item) => item.getAttribute('href'))),
    [topicPaths.alerts, topicPaths.coverage, topicPaths.alerts + '&focus=aging']);
  await inspect('pi-report');

  requests.length = 0;
  mode = 'healthy';
  await button('重新研判').click();
  await drawer.getByText('Pi 已完成取证').waitFor();
  assert.equal(await drawer.getByText('Pi 模型排序').count(), 0);
  assert.equal(await button('加入跟进').count(), 0);
  assert.equal(requests.length, 5);
  requests.length = 0;
  mode = 'expired';
  await button('重新研判').click();
  await drawer.getByText(/取证已过期/).waitFor();
  assert.equal(requests.length, 2);
  assert.equal(await drawer.getByText('Pi 模型排序').count(), 0);
  mode = 'missing';
  await button('开始研判').click();
  await drawer.getByText(/取证数据不完整/).waitFor();
  assert.equal(requests.length, 4);
  mode = 'timeout';
  await button('开始研判').click();
  await drawer.getByText(/研判超时/).waitFor();
  assert.equal(requests.length, 5);
  mode = 'link';
  await button('开始研判').click();
  await drawer.getByText(/无法核验/).waitFor();
  await drawer.getByText('本地统计摘要').waitFor();
  assert.equal(await drawer.locator('a').count(), 0);

  for (const invalid of [['alerts', 'alerts'], ['unknown'], []]) {
    requests.length = 0;
    plan.topics = invalid;
    await button('开始研判').click();
    await drawer.getByText(/取证计划无效/).waitFor();
    assert.equal(requests.length, 1);
  }
  plan.topics = ['alerts', 'coverage'];
  mode = 'hold';
  requests.length = 0;
  const blocked = page.waitForRequest('**/operations/pi/plan');
  await button('开始研判').click();
  await blocked;
  await button('取消研判').click();
  await drawer.getByText('已取消研判。').waitFor();
  release();
  mode = '';
  await drawer.getByText('投递排查').click();
  await button('开始研判').click();
  await drawer.getByText(/取证计划无效/).waitFor();
  assert.equal(requests.length, 2);
  assert.deepEqual(requests[1][2], { objective: 'delivery' });
  plan.topics = ['alerts', 'coverage', 'delivery'];
  requests.length = 0;
  await button('开始研判').click();
  await drawer.getByText('Pi 模型排序').waitFor();
  assert.equal(requests.length, 5);
  assert.deepEqual(requests[0][2], { objective: 'delivery' });
  await drawer.getByText('查看待确认告警').click();
  await page.waitForURL('**/alerts?status=new');
  await drawer.waitFor({ state: 'detached' });

  await page.setViewportSize({ width: 375, height: 812 });
  await open('operator', '/dashboard', true);
  mode = 'pending';
  requests.length = 0;
  const reading = page.waitForRequest('**/evidence/alerts');
  await button('开始研判').click();
  await reading;
  await page.keyboard.press('Escape');
  await drawer.waitFor({ state: 'detached' });
  release();
  mode = '';
  await enter.click();
  await button('开始研判').click();
  await drawer.getByText('Pi 模型排序').waitFor();
  assert.equal(requests.length, 7);
  assert.deepEqual(requests.at(-5)[2], { objective: 'shift' });
  await inspect('pi-report-dark-mobile');
  await drawer.getByText('查看蜜罐运行状态').click();
  await page.waitForURL('**/dashboard?check=coverage');
  await drawer.waitFor({ state: 'detached' });
  status.pi_enabled = false;
  status.enabled = true;
  status.configured = true;
  await open('operator', '/dashboard', true);
  await drawer.getByText(/本机 Pi 模型暂不可用/).waitFor();
  assert.equal(await button('开始研判').count(), 0);
  const inventory = value => ({ label: '授权业务 IP（去重）', value, focus: 'addresses' });
  metrics.coverage = [{ label: '运行已核实节点', value: 1 }, { label: '仅本机监听实例', value: 5 },
    { label: '通配监听实例', value: 1 }, inventory(0), { label: '运行已核实 Web 蜜罐', value: 6 },
    { label: 'AI 探测防护已配置', value: 3 }, { label: '动态业务交互已配置', value: 2 },
    { label: 'AI 探测防护已生效', value: 3 }, { label: '动态业务交互已生效', value: 1 },
    { label: 'AI 探测防护待核实', value: 0 }, { label: '动态业务交互待核实', value: 1 }];
  mode = 'noInventory';
  await drawer.getByText('运行核查', { exact: true }).click();
  await drawer.getByText(/暂无授权清单，业务 IP 覆盖未核实/).waitFor();
  await drawer.getByText(/AI 防御默认关闭.*模型是否参与响应/).waitFor();
  for (const metric of metrics.coverage.slice(-7)) {
    const row = drawer.locator('dl > div').filter({ hasText: metric.label });
    assert.equal(await row.locator('dd').textContent(), String(metric.value));
  }
  assert.equal(await drawer.locator('.pi-recommendations').count(), 0);
  await inspect('pi-no-inventory');
  await drawer.getByRole('button', { name: '加入跟进' }).click();
  await drawer.getByRole('button', { name: '查看跟进' }).waitFor();
  assert.deepEqual(followups.at(-1), { topic: 'coverage', run_id: 'local-' + snapshots.length });
  await drawer.getByRole('link', { name: '核对业务地址清单' }).click();
  await page.waitForURL('**/dashboard?check=addresses');
  await page.locator('.coverage-scopes').getByText('暂无授权清单，请联系管理员').waitFor();
  await page.locator('.arco-drawer').filter({ has: page.locator('.coverage-scopes') }).locator('.arco-drawer-close-icon').click();
  await page.waitForURL('**/dashboard');
  mode = 'addressGap';
  metrics.coverage = [{ label: '运行已核实节点', value: 1 }, inventory(2),
    { label: '已确认覆盖 IP', value: 1 }, { label: '待核实业务 IP', value: 1 }];
  await enter.click();
  await drawer.getByText(/1\/2 个业务 IP 已确认覆盖/).waitFor();
  assert.equal(await drawer.getByRole('button', { name: '加入跟进' }).count(), 1);
  await inspect('pi-inventory-gap');
  await drawer.getByRole('link', { name: '查看业务地址清单' }).click();
  await page.waitForURL('**/dashboard?check=addresses');
  await page.locator('.coverage-scopes').waitFor();
  mode = '';
  interactions = { ...deployment };
  await open('operator', '/dashboard', true);
  const review = drawer.locator('.pi-interactions');
  await review.getByText(/事件统计暂不可用/).waitFor();
  assert.equal(await review.getByText(/蜜罐专用模型/).count(), 0); // Older server.
  const modelConfig = { configured: 1, unconfigured: 1, invalid: 1, unverified: 0 };
  interactions.model_config = { ...modelConfig, unverified: 1 }; // Chat cannot count twice.
  await button('刷新本地统计').click();
  await drawer.getByText(/无法读取本地统计/).waitFor();
  assert.equal(await review.count(), 0);
  interactions.model_config = modelConfig;
  interactions.activity = { web: counts, chat: counts, terminal: counts };
  await button('刷新本地统计').click();
  await review.getByText(/没有交互事件/).waitFor();
  await review.getByText(/蜜罐专用模型（节点心跳，按实例）已配置 1 · 未配置 1 · 配置无效 1 · 未核实 0/).waitFor();
  interactions.activity.terminal = { ...counts, local: 5 };
  await button('刷新本地统计').click();
  await review.getByText(/未观测到模型响应/).waitFor();
  interactions.activity.chat = { ...counts, fallback: 1, unconfigured: 2 };
  await button('刷新本地统计').click();
  await drawer.getByText(/无法读取本地统计/).waitFor();
  assert.equal(await review.count(), 0);

  status.pi_enabled = true;
  interactions.model_config = { ...modelConfig, unconfigured: 0, unverified: 1 };
  interactions.activity.chat = { ...counts, model: 3, fallback: 2, unconfigured: 1, unknown: 1, path: '//example.invalid' };
  interactions.activity.probes = { observed: 9, limited: 2, unknown: 1, path: '//example.invalid' };
  await open('operator', '/dashboard', true);
  requests.length = 0;
  await button('开始研判').click();
  await drawer.getByText('Pi 模型排序').waitFor();
  await review.getByText(/已配置 1 · 未配置 0 · 配置无效 1 · 未核实 1/).waitFor();
  await review.getByText(/其中 1 条因未配置模型而回退/).waitFor();
  const rows = name => review.getByRole('table', { name }).locator('tbody tr').evaluateAll(
    list => list.map(row => Array.from(row.cells, cell => cell.textContent.trim())));
  assert.deepEqual(await rows('交互能力部署'), [
    ['动态业务交互', '2', '1', '1'], ['业务对话', '1', '0', '1'], ['模拟终端', '1', '1', '0'],
  ]);
  assert.deepEqual(await rows('交互响应来源'), [
    ['业务对话', '3', '2', '0', '1'], ['模拟终端', '0', '0', '5', '0'],
  ]);
  const chatEvents = review.getByRole('link', { name: '业务对话' });
  const link = new URL(await chatEvents.getAttribute('href'), base);
  assert.equal(link.origin, base.origin);
  assert.equal(link.pathname, '/events');
  assert.deepEqual(Object.fromEntries(link.searchParams), { view: 'raw', event_type: 'web.ai_chat',
    from: new Date(Date.parse(plan.observed_at) - 86400000).toISOString(), to: plan.observed_at });
  await review.getByText(/仅观察 9 条 · 首次限流 2 条 · 待核实 1 条/).waitFor();
  const probeLink = new URL(link);
  probeLink.searchParams.set('event_type', 'web.ai_defense');
  assert.equal(await review.getByRole('link', { name: '查看探测记录' }).getAttribute('href'), probeLink.pathname + probeLink.search);
  assert.equal(await review.getByRole('link', { name: '查看蜜罐实例' }).getAttribute('href'), '/pots');
  assert.deepEqual(requests.at(-1)[2], { evidence: plan.topics.map(topic => ({ topic, receipt: 'private-' + topic })) });
  await review.scrollIntoViewIfNeeded();
  await inspect('pi-interactions-mobile');
  await review.getByRole('button', { name: '加入跟进' }).click();
  await review.getByRole('button', { name: '查看跟进' }).click();
  assert.deepEqual(followups.at(-1), { topic: 'interaction', run_id: 'fixture' });
  const follow = page.locator('.followups');
  await follow.getByText('待首次复核').waitFor();
  await follow.getByRole('button', { name: '立即复核' }).click();
  await follow.getByText('指标下降').waitFor();
  await follow.getByRole('button', { name: '结束跟进' }).click();
  await follow.getByRole('button', { name: '已核实' }).click();
  await follow.getByText('已结束（1）').click();
  await follow.getByText('已完成人工核查').waitFor();
  assert.equal(await follow.evaluate(el => el.scrollWidth > el.clientWidth), false);
  assert.equal(requests.length, 5);
  await follow.getByRole('link', { name: '业务对话' }).click();
  await page.waitForURL(link.href);
  await drawer.waitFor({ state: 'detached' });
  assert.deepEqual(errors, []);
  console.log('Pi briefing checks passed with mocked API responses.');
} finally {
  await browser.close();
}
