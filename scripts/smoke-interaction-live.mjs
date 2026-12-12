// Run only from TestInteractionBrowser against disposable loopback listeners.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const { CONSOLE_URL, TEST_DECOY_URL, TEST_HTTP_EVENT, TEST_SSH_EVENT, TEST_TELNET_EVENT,
  TEST_RESPONSE_SOURCE, TEST_PI_REVIEW, CONSOLE_SCREENSHOTS } = process.env;
for (const url of [CONSOLE_URL, TEST_DECOY_URL]) assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/);
let token = '';
for await (const chunk of process.stdin) token += chunk;
token = token.trim();
assert.ok(token);
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
const errors = [];
async function isolatedPage(origin, locale) {
  const context = await browser.newContext({ viewport: { width: 1400, height: 990 }, locale,
    timezoneId: 'Asia/Shanghai', serviceWorkers: 'block', reducedMotion: 'reduce' });
  await context.route('**/*', route => {
    const req = route.request();
    const url = new URL(req.url());
    const write = origin === CONSOLE_URL
      ? /^\/api\/v1\/operations\/(pi\/snapshot|followups(\/[\da-f-]+\/(check|finish))?)$/.test(url.pathname) ||
        (TEST_PI_REVIEW === 'model' && /^\/api\/v1\/operations\/pi\/(plan|runs\/[\da-f-]+\/summary)$/.test(url.pathname))
      : url.pathname === '/status/chat';
    if (url.origin === origin && (req.method() === 'GET' || (write && req.method() === 'POST'))) return route.continue();
    errors.push('unexpected request');
    return route.abort();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  page.on('pageerror', err => errors.push(err.name));
  page.on('response', r => { if (r.status() >= 400) errors.push([r.status(), new URL(r.url()).pathname]); });
  return page;
}
async function shot(page, name) {
  if (!CONSOLE_SCREENSHOTS) return;
  const dir = join(CONSOLE_SCREENSHOTS, 'interaction-live');
  await mkdir(dir, { recursive: true });
  await page.screenshot({ path: join(dir, name + '.png'), animations: 'disabled' });
}
try {
  const consolePage = await isolatedPage(CONSOLE_URL, 'zh-CN');
  await consolePage.addInitScript(token => {
    localStorage.setItem('honeynet_token', token);
    localStorage.setItem('honeynet_user', JSON.stringify({ username: 'operator', role: 'operator' }));
  }, token);
  const button = (scope, name) => scope.getByRole('button', { name, exact: true });
  const model = TEST_RESPONSE_SOURCE === 'model';
  for (const [id, kind] of [[TEST_HTTP_EVENT, '业务对话'], [TEST_SSH_EVENT, '模拟终端'], [TEST_TELNET_EVENT, '模拟终端']]) {
    await consolePage.goto(CONSOLE_URL + '/events?event_id=' + id);
    const trail = consolePage.getByRole('region', { name: '交互轨迹' });
    await trail.locator('[aria-current="step"]').getByText(new RegExp(kind)).waitFor();
    await consolePage.getByText('此交互事件仅记录行为摘要，未保存输入原文。').waitFor();
    assert.equal(await button(consolePage, '查看敏感原文').count(), 0);
    assert.equal(await trail.getByRole('listitem').count(), 3);
    assert.equal(await trail.getByText(model ? '本机模型' : '本地回退', { exact: true }).count(), id === TEST_HTTP_EVENT ? 2 : 1);
    await shot(consolePage, id === TEST_HTTP_EVENT ? 'chat-trail' : id === TEST_SSH_EVENT ? 'ssh-trail' : 'telnet-trail');
  }
  await consolePage.goto(CONSOLE_URL + '/dashboard');
  await button(consolePage, 'Pi 运营简报').click();
  const review = consolePage.locator('.pi-interactions');
  const rows = name => review.getByRole('table', { name }).locator('tbody tr').evaluateAll(
    list => list.map(row => Array.from(row.cells, cell => cell.textContent.trim())));
  await review.getByRole('table', { name: '交互响应来源' }).waitFor();
  if (TEST_PI_REVIEW === 'model') {
    await button(consolePage, '开始研判').click();
    // All targets are healthy. Pi completes the tools without fabricating a ranked incident.
    await consolePage.getByText('Pi 已完成取证', { exact: true }).waitFor({ timeout: 35_000 });
    assert.equal(await consolePage.locator('.pi-evidence article').count(), 3);
    await review.getByRole('table', { name: '交互响应来源' }).waitFor();
  }
  assert.deepEqual(await rows('交互能力部署'), [['动态业务交互', '1', '1', '0'], ['业务对话', '1', '1', '0'], ['模拟终端', '2', '2', '0']]);
  const amounts = (total, fixed) => [model ? total : '0', model ? '0' : total, fixed];
  assert.deepEqual(await rows('交互响应来源'), [
    ['动态业务交互', ...amounts('1', '0')], ['业务对话', ...amounts('1', '1')], ['模拟终端', ...amounts('2', '4')],
  ]);
  await review.scrollIntoViewIfNeeded();
  await shot(consolePage, 'pi-summary');
  await button(review, '加入跟进').click();
  await button(review, '查看跟进').click();
  const follow = consolePage.locator('.followups');
  await button(follow, '立即复核').click();
  await follow.getByText('指标持平', { exact: true }).first().waitFor();
  await button(follow, '结束跟进').click();
  await button(follow, '已核实').click();
  await follow.getByText('已结束（1）').click();
  await follow.getByText('已完成人工核查').waitFor();
  await shot(consolePage, 'pi-verified');

  const visitor = await isolatedPage(TEST_DECOY_URL, 'en-US');
  await visitor.goto(TEST_DECOY_URL + '/status');
  const queue = (await visitor.locator('body').innerText()).match(/RD-\d{4}/)?.[0];
  assert.ok(queue);
  await visitor.locator('a[href="/status/chat"]').click();
  const ask = async (message, expected, shortcut) => {
    if (!shortcut) await visitor.locator('#message').fill(message);
    const response = visitor.waitForResponse(r => r.request().method() === 'POST');
    await (shortcut ? button(visitor, message) : visitor.locator('.send')).click();
    assert.equal((await response).status(), 200);
    await visitor.getByRole('heading', { name: expected, exact: true }).waitFor();
    const text = await visitor.locator('body').innerText();
    assert.ok(text.includes(queue) && !text.includes('private-scene-input'));
    assert.ok(await visitor.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  };
  await ask('为什么有延迟？ private-scene-input', '投递详情');
  await ask('历史', '投递记录', true);
  await visitor.setViewportSize({ width: 320, height: 844 });
  await ask('再查一次', '投递记录', true);
  await shot(visitor, 'chat-cn');
  await visitor.setViewportSize({ width: 1100, height: 900 });
  await ask('How many are waiting?', 'Queue status');
  await shot(visitor, 'chat-en');
  assert.deepEqual(errors, []);
  console.log('PASS browser timelines, Pi activity and human closure, bilingual queue continuity and visitor isolation');
} finally {
  await browser.close();
}
