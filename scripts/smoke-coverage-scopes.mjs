// All API calls are intercepted, including writes to this in-memory inventory.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || '../web/node_modules/playwright-core/index.mjs');
const base = new URL(process.env.CONSOLE_URL || 'http://127.0.0.1:5183');
assert.ok(['localhost', '127.0.0.1', '[::1]'].includes(base.hostname));
const bundle = process.env.CONSOLE_DIST;
const output = process.env.CONSOLE_SCREENSHOTS;
if (output) await mkdir(output, { recursive: true });

const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1320, height: 930 }, serviceWorkers: 'block' });
  await context.routeWebSocket('**/*', () => {});
  const path = '/api/v1/operations/coverage-scopes';
  const scopes = [];
  const errors = [], writes = [];
  let role = 'admin', conflict = true, unavailable = false, missingEvidence = false, expireNext = false;
  await context.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== base.origin) {
      errors.push('Unexpected external request');
      return route.abort();
    }
    if (url.pathname === '/scope-fixture') return route.fulfill({ contentType: 'text/html', body: '<!doctype html>' });
    if (!url.pathname.startsWith('/api/')) {
      if (!bundle) return route.continue();
      if (request.isNavigationRequest()) return route.fulfill({ path: join(bundle, 'index.html') });
      if (/^\/assets\/[\w.-]+$/.test(url.pathname)) return route.fulfill({ path: join(bundle, url.pathname) });
      return route.abort();
    }
    const reply = (data, status = 200) => route.fulfill({ status, json: status < 400 ? { data } : { message: data } });
    if (!url.pathname.startsWith(path)) {
      if (request.method() !== 'GET') errors.push('Unexpected write');
      if (url.pathname.endsWith('/dashboard/trends')) return reply([]);
      if (url.pathname.endsWith('/platform/branding')) return reply({ system_name: 'Honeynet' });
      return reply({ items: [], total: 0 });
    }
    const id = url.pathname.slice(path.length + 1);
    if (request.method() !== 'GET') {
      if (role !== 'admin') errors.push('Non-admin write');
      writes.push(request.method());
      if (request.method() === 'DELETE') {
        assert.equal(url.searchParams.get('revision'), '2');
        scopes.splice(scopes.findIndex(item => item.id === id), 1);
        return reply({ success: true });
      }
      const payload = request.postDataJSON();
      assert.equal(payload.cidr, '192.0.2.0/24');
      assert.deepEqual(payload.addresses, Array.from({ length: 9 }, (_, i) => '192.0.2.' + (i + 1)));
      if (id && conflict) {
        conflict = false;
        return reply('清单已变更，请重新读取后再操作', 409);
      }
      assert.equal(payload.vlan, id ? null : 101);
      const addresses = [...new Set(payload.addresses)];
      const row = { ...payload, id: 'office', revision: id ? 2 : 1, addresses, count: addresses.length, confirmed: 1 };
      scopes.splice(0, id ? 1 : 0, row);
      return reply(row, id ? 200 : 201);
    }
    if (unavailable) return reply('temporarily unavailable', 503);
    const page = Number(url.searchParams.get('page')), size = Number(url.searchParams.get('page_size'));
    const scope = scopes.find(item => item.id === id);
    if (id && !scope) return reply('清单不存在或已移除', 404);
    const now = Date.now() - 300_000; // skew the browser clock
    const states = [
      { status: 'confirmed', node_id: 'abc', node_name: '办公节点', matches: missingEvidence ? undefined : 2, observed_at: new Date(now - 5000).toISOString() },
      { status: 'ambiguous' },
      { status: 'unverified', reason: 'incomplete_heartbeat', node_id: 'c', node_name: '库房' },
      { status: 'no_binding', node_id: 'd', node_name: '研发节点' },
      { status: 'no_binding', reason: 'loopback_only', node_id: 'e', node_name: '本机' },
      { status: 'no_binding', reason: 'wildcard', node_id: 'f', node_name: '办公网关' },
      { status: 'candidate', node_id: 'g', node_name: '备选节点' },
      { status: 'unmanaged' },
      { status: 'ambiguous', reason: 'vlan_conflict' },
    ];
    const gaps = url.searchParams.get('view') === 'gaps';
    const rows = id ? scope.addresses.map((ip, i) => ({ ip, ...states[i] })).filter(item => !gaps || item.status !== 'confirmed') :
      scopes.map(({ addresses, ...summary }) => summary);
    const ttl = expireNext ? 300 : 60000;
    if (expireNext) { unavailable = true; expireNext = false; }
    return reply({
      listeners: scopes.length
        ? { loopback: 1, explicit: 3, wildcard: 1, unknown: 0, unverified: 1 }
        : { loopback: 5, explicit: 0, wildcard: 0, unknown: 0, unverified: 0 },
      scope: scope && { ...scope, addresses: role === 'admin' ? scope.addresses : undefined },
      items: rows.slice((page - 1) * size, page * size), total: rows.length,
      observed_at: new Date(now).toISOString(), valid_until: new Date(now + ttl).toISOString(),
    });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  page.on('pageerror', error => errors.push(error.message));
  const button = name => page.getByRole('button', { name, exact: true });
  const panel = page.locator('.coverage-scopes');
  const open = async (nextRole, width = 1320) => {
    role = nextRole;
    await page.setViewportSize({ width, height: 930 });
    await page.goto(base.origin + '/scope-fixture');
    await page.evaluate(role => {
      localStorage.setItem('honeynet_token', 'fixture-token');
      localStorage.setItem('honeynet_user', JSON.stringify({ id: role, username: role, role }));
      localStorage.setItem('honeynet_theme', role === 'viewer' ? 'dark' : 'light');
    }, role);
    await page.goto(base.origin + '/dashboard');
    await button('网段与 VLAN').click();
  };
  const fit = async name => {
    const overflow = await page.locator('.coverage-scopes,.scope-editor').evaluate(element =>
      [element, element.parentElement, document.documentElement].some(el => el.scrollWidth > el.clientWidth + 1));
    assert.equal(overflow, false, 'Overflow: ' + name);
    if (output) await page.screenshot({ path: output + '/' + name + '.png', animations: 'disabled' });
  };
  const summary = panel.getByText('1 / 9', { exact: true });
  const choose = async (content, name = 'hosts.csv') => {
    const event = page.waitForEvent('filechooser');
    await button('导入 IP 文件').click();
    await (await event).setFiles({ name, buffer: Buffer.from(content), mimeType: 'text/plain' });
  };
  await open('admin');
  await panel.getByText('尚无清单，请添加已授权的 IP 地址').waitFor();
  await panel.getByText('已核实运行的 5 个实例只监听本机').waitFor();
  assert.equal(await panel.locator('.scope-count').count(), 0);
  await fit('coverage-local');
  await button('新建清单').click();
  const hosts = page.getByLabel('需保护的 IP 地址');
  await choose('2001:db8::1\n2001:db8::01', 'hosts.txt');
  await page.getByText(/已追加 1 个 IP，跳过 1 个重复项/).waitFor();
  await hosts.fill('192.0.2.1');
  await choose('ip,name\n192.0.2.2,other');
  await page.getByText(/第 1 行有误/).waitFor();
  await choose('x'.repeat(16 * 1024 + 1));
  await page.getByText(/文件请控制在/).waitFor();
  await choose(Buffer.from([0xff, 0xfe]));
  await page.getByText(/文件读取失败/).waitFor();
  await choose(Array.from({ length: 256 }, (_, i) => '2001:db8::' + (i+1)).join('\n'));
  await page.getByText(/合并后超过/).waitFor();
  assert.equal(await hosts.inputValue(), '192.0.2.1');
  await choose('\uFEFF"ip"\r\n' + Array.from({ length: 9 }, (_, i) => '"192.0.2.' + (i + 1) + '"').join('\r\n'));
  await page.getByText(/已追加 8 个 IP，跳过 1 个重复项/).waitFor();
  assert.equal((await hosts.inputValue()).split('\n').length, 9);
  await page.getByLabel('清单名称').fill('办公区');
  await page.getByLabel('网段 CIDR').fill('192.0.2.0/24');
  await page.getByLabel('VLAN（可选）').fill('4095');
  await fit('coverage-import');
  await button('保存清单').click();
  await page.getByText(/VLAN 须为/).waitFor();
  assert.deepEqual(writes, []);
  await page.getByLabel('VLAN（可选）').fill('101');
  await button('保存清单').click();
  await summary.waitFor();
  await panel.getByText('地址归属冲突').waitFor();
  await panel.getByText('仅监听本机', { exact: true }).waitFor();
  await panel.getByText('通配监听，未确认此 IP').waitFor();
  await panel.getByText('心跳数据不完整').waitFor();
  await panel.getByText('2 个实例精确绑定').waitFor();
  assert.equal(await panel.getByRole('link', { name: '办公节点' }).getAttribute('href'), '/nodes?node_id=abc');
  assert.equal(await panel.getByRole('link', { name: '核对或接入节点' }).getAttribute('href'), '/nodes');
  assert.equal(await panel.locator('li').filter({ hasText: '仅监听本机' }).getByRole('link', { name: '核对蜜罐' }).getAttribute('href'), '/pots?focus_node=e');
  await fit('coverage-detail');
  await panel.locator('.arco-pagination-item-next').click();
  await panel.getByText('192.0.2.9').waitFor();
  await summary.waitFor();
  await button('仅看待核实（8）').click();
  await panel.getByText('192.0.2.2').waitFor();
  await panel.getByText('同一 IP 标注了不同 VLAN').waitFor();
  assert.equal(await panel.locator('li code').count(), 8);
  assert.equal(await panel.getByText('192.0.2.1', { exact: true }).count(), 0);
  await summary.waitFor();
  await fit('coverage-gaps');
  await button('编辑').click();
  assert.equal((await hosts.inputValue()).split('\n').length, 9);
  await page.getByLabel('VLAN（可选）').fill('');
  await button('保存清单').click();
  await page.getByText('清单已变更，请重新读取后再操作').waitFor();
  await button('取消').click();
  await button('编辑').click();
  await page.getByLabel('VLAN（可选）').fill('');
  await button('保存清单').click();
  await summary.waitFor();
  assert.equal(await panel.getByText(/VLAN 101/).count(), 0);
  missingEvidence = true;
  await button('刷新清单').click();
  await panel.getByText(/巡检结果暂不可用/).waitFor();
  assert.equal(await summary.count(), 0);
  missingEvidence = false;
  expireNext = true;
  await button('刷新清单').click();
  await summary.waitFor();
  await panel.getByText(/巡检结果暂不可用/).waitFor();
  assert.equal(await summary.count(), 0);
  unavailable = false;
  for (let i = 0; i < 8; i++) scopes.push({ ...scopes[0], id: 'lab-' + i, name: '研发楼 ' + i });
  for (const next of ['operator', 'viewer']) {
    await open(next, next === 'viewer' ? 320 : 390);
    await panel.getByText('办公区', { exact: true }).waitFor();
    await panel.getByText('仅本机 1 · 通配 1 · 指定 IP 3').waitFor();
    assert.equal(await button('新建清单').count(), 0);
    assert.equal(await page.locator('input[type=file]').count(), 0);
    await panel.locator('.arco-pagination-item-next').click();
    await panel.getByText('研发楼 7').click();
    await panel.getByText('未明确绑定此 IP').waitFor();
    assert.equal(await button('编辑').count() + await button('移除').count(), 0);
    assert.equal(await panel.getByRole('link', { name: '核对或接入节点' }).count(), role === 'viewer' ? 0 : 1);
    await fit('coverage-' + next);
    await button('返回清单').click();
    await panel.getByText('研发楼 7').waitFor();
  }
  await open('admin');
  await panel.getByText('办公区', { exact: true }).click();
  await button('移除').click();
  await button('确认移除').click();
  await panel.getByText('研发楼 0').waitFor();
  assert.deepEqual(writes, ['POST', 'PUT', 'PUT', 'DELETE']);
  assert.deepEqual(errors, []);
  console.log('Coverage inventory browser checks passed');
} finally {
  await browser.close();
}
