// Playwright fixtures for the node inventory drill-down. All API calls are intercepted.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:5185';
const out = process.env.CONSOLE_SCREENSHOTS || 'output/node-assets';
await mkdir(out, { recursive: true });
const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 980 }, timezoneId: 'Asia/Shanghai' });
  await context.addInitScript(() => {
    localStorage.setItem('honeynet_token', 'fixture-token');
    localStorage.setItem('honeynet_user', JSON.stringify({ id: 'person', username: 'operator', role: localStorage.getItem('role') || 'operator' }));
    window.WebSocket = class {
      constructor() { window.emitConsoleEvent = type => this.onmessage?.({ data: JSON.stringify({ type }) }); }
      close() {}
    };
  });
  const target = { id: 'edge-201', name: '西区办公网', ip: '192.0.2.201', status: 'online', os: 'windows',
    capabilities: ['pot.http', 'pot.https', 'web.ai_defense', 'web.ai_interaction', 'web.ai_chat', 'control.pot_receipt', 'decoy.model.configured'],
    pot_revision: 5, pot_applied_revision: 5, pot_sync_status: 'synced' };
  const local = { ...target, id: '00000000-0000-4000-8000-000000000001', name: '本机', ip: '127.0.0.1', os: 'linux' };
  const other = { ...target, id: 'edge-20', name: '研发网', ip: '192.0.2.20', os: 'linux', capabilities: undefined, pot_applied_revision: 4, pot_sync_status: 'pending' };
  const empty = { ...target, id: 'edge-202', name: '新节点', ip: '192.0.2.202' };
  const terminal = ['pot.ssh', 'pot.telnet', 'terminal.ai_interaction'];
  const terminalNodes = [
    { name: '仓储网', capabilities: [...terminal, 'decoy.model.unconfigured'] },
    { name: '门店网', status: 'offline', capabilities: [...terminal, 'decoy.model.invalid'] },
    { name: '旧版节点', capabilities: terminal },
    { name: '冲突节点', capabilities: [...terminal, 'decoy.model.configured', 'decoy.model.invalid'] },
  ];
  const nodes = [local, other, ...Array.from({ length: 198 }, (_, i) => ({
    ...target, id: 'node-' + i, name: '节点 ' + i, ip: '198.51.100.' + i, ...terminalNodes[i],
  })), target, empty];
  const asset = (kind, node, index) => ({
    id: node.id + '-' + index, node_id: node.id, node, name: (kind === 'pots' ? '站点 ' : '文档 ') + index,
    status: 'enabled', actual_status: kind === 'pots' ? 'running' : 'monitoring',
    port: index === 201 ? 20000 : 8000 + index, desired_status: 'running', service_code: 'http',
    service: { name: 'HTTP', protocol: 'tcp', depth: '低交互' }, type: 'file', hit_count: index, last_hit_at: '2026-12-12T06:03:20Z',
    config: { path: '/var/lib/honeynet/decoys/quarterly-report.txt' }, created_at: '2026-12-11T09:01:10Z',
  });
  const reads = [], writes = [], errors = [];
  let unavailable = '', ignored = '', count = 101;
  await context.route('**/api/v1/**', async route => {
    const request = route.request(), url = new URL(request.url());
    const path = url.pathname.slice('/api/v1/'.length);
    const { node_id, q, actual_status, unsettled, page: number = '1', page_size: size = '20' } = Object.fromEntries(url.searchParams);
    if (request.method() !== 'GET') {
      writes.push({ path, body: request.postDataJSON() });
      return route.fulfill({ json: { data: {} } });
    }
    reads.push({ path, node_id, number, size, q, actual_status, unsettled });
    if (path === unavailable) return route.fulfill({ status: 503, json: { message: 'unavailable' } });
    const paged = rows => ({ items: rows.slice((number - 1) * size, number * size), total: rows.length });
    let data = { items: [], total: 0 };
    if (path === 'platform/branding') data = { system_name: 'Honeynet' };
    if (path === 'nodes') data = paged(nodes.filter(node =>
      (!node_id || node.id === node_id) && (!q || node.name.includes(q) || node.ip.includes(q))));
    if (path === 'pot-services') data = paged([
      { name: 'HTTP', code: 'http', protocol: 'tcp', default_port: 80 },
      { name: 'HTTPS', code: 'https', protocol: 'tcp', default_port: 443 },
      { name: 'SSH', code: 'ssh', protocol: 'tcp', default_port: 22 },
      { name: 'Telnet', code: 'telnet', protocol: 'tcp', default_port: 23 },
    ]);
    if (path === 'pots' || path === 'decoys') {
      const all = [asset(path, other, 999), ...Array.from({ length: count }, (_, i) => asset(path, target, i + 1))];
      if (path === 'pots') {
        for (let i = 2; i <= 26; i++) all[i].desired_status = 'stopped';
        ['stopped', 'pending', 'error', 'unsupported'].forEach((status, i) => { all[26 + i].actual_status = status; });
        all.push(...Array.from({ length: 201 }, (_, i) => asset(path, local, i + 1)));
      }
      data = paged(all.filter(row => (!node_id || path === ignored || row.node_id === node_id) &&
        (!actual_status || row.actual_status === actual_status) &&
        (!unsettled || row.actual_status !== row.desired_status || row.node.pot_sync_status !== 'synced')));
    }
    await route.fulfill({ json: { data } });
  });

  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.setDefaultNavigationTimeout(30_000);
  page.on('pageerror', error => errors.push(error.message));
  const button = name => page.getByRole('button', { name, exact: true });
  const text = name => page.getByText(name, { exact: true });
  const list = page.locator('.node-asset-list');
  const modal = page.locator('.arco-modal:visible');
  const checkSelected = name => modal.locator('.arco-select-view-value').filter({ hasText: name }).waitFor({ state: 'attached' });
  const selectService = async (name = 'HTTP · TCP/80') => {
    await modal.locator('.arco-form-item').filter({ hasText: '蜜罐服务' }).locator('.arco-select-view').click();
    const option = page.locator('.arco-select-option:visible').filter({ hasText: name });
    await option.click();
    await option.waitFor({ state: 'hidden' });
    assert.equal(await modal.getByRole('switch').getAttribute('aria-checked'), 'false');
  };
  const inspect = (kind, id = target.id, extra = '') => page.goto(base + '/' + kind + '?focus_node=' + encodeURIComponent(id) + extra);
  const entries = [['pots', '蜜罐', '站点 '], ['decoys', '诱饵', '文档 ']];
  for (const [kind, label, name] of entries) {
    await inspect(kind, target.id, '&node_id=' + other.id);
    await page.locator('.node-asset-focus').getByText(target.name, { exact: true }).waitFor();
    await text(name + '1').waitFor();
    assert.equal(await text(name + '999').count(), 0);
    assert.equal(await modal.count(), 0);
    assert.ok(reads.some(r => r.path === kind && r.node_id === target.id && r.size === '20'));
    await list.locator('.arco-pagination').getByText('6', { exact: true }).click();
    await text(name + '101').waitFor();
    assert.equal(new URL(page.url()).searchParams.get('page'), '6');
    assert.equal(new URL(page.url()).searchParams.get('focus_node'), target.id);
    await page.screenshot({ path: out + '/' + kind + '-focused.png' });
    await button('查看全部' + label).click();
    await text(name + '999').waitFor();
    assert.equal(new URL(page.url()).search, '');
    assert.equal(await modal.count(), 0);
    await page.goBack();
    await text(name + '101').waitFor();

    // A server-side deletion shrinks page 6. Websocket refresh must move back to the final valid page.
    count = 100;
    await page.evaluate(type => window.emitConsoleEvent(type), kind === 'pots' ? 'node.pots' : 'decoy.hit');
    await text(name + '81').waitFor();
    assert.equal(new URL(page.url()).searchParams.get('page'), '5');
    count = 101;
    await inspect(kind, empty.id);
    await text('该节点尚未部署' + label).waitFor();
    assert.equal(await modal.count(), 0);
    await inspect(kind, 'removed');
    await text('未找到对应节点，请核对节点 ID。').waitFor();
    const headerCreate = page.locator('.page-header').getByRole('button', { name: '创建' + label, exact: true });
    assert.equal(await headerCreate.isDisabled(), true);
    assert.equal(await text('该节点尚未部署' + label).count(), 0);
    unavailable = 'nodes';
    await inspect(kind, empty.id);
    await text('节点信息暂不可用。').waitFor();
    assert.equal(await headerCreate.isDisabled(), true);
    assert.equal(await text('该节点尚未部署' + label).count(), 0);
    unavailable = '';
    await button('重试').click();
    await text('该节点尚未部署' + label).waitFor();
    assert.equal(await headerCreate.isEnabled(), true);
    unavailable = kind;
    await inspect(kind);
    await text(label + '列表暂不可用。').waitFor();
    assert.equal(await text('该节点尚未部署' + label).count(), 0);
    unavailable = '';
    await button('重试').click();
    await text(name + '1').waitFor();
    ignored = kind;
    await inspect(kind);
    await text(label + '列表暂不可用。').waitFor();
    assert.equal(await text(name + '999').count(), 0);
    ignored = '';
  }
  assert.deepEqual(writes, []);

  const filters = page.locator('.pots-toolbar');
  const onlyUnsettled = filters.getByText('仅看待核实', { exact: true });
  const selectStatus = async label => {
    await filters.locator('.arco-select-view').click();
    await page.locator('.arco-select-option:visible').filter({ hasText: label }).click();
  };
  const params = () => Object.fromEntries(new URL(page.url()).searchParams);
  await page.goto(base + '/pots?actual_status=running');
  await text('站点 999').waitFor();
  assert.equal(reads.filter(r => r.path === 'pots').at(-1).actual_status, 'running');
  await page.goto(base + '/pots?unsettled=1');
  await text('配置 v5 待确认').waitFor();
  assert.equal(await text('站点 1').count(), 0);
  await inspect('pots', target.id, '&actual_status=running&page=2');
  await text('站点 21').waitFor();
  await onlyUnsettled.click();
  await text('站点 2').waitFor();
  assert.deepEqual(params(), { focus_node: target.id, actual_status: 'running', unsettled: '1' });
  assert.equal(await text('站点 1').count(), 0);
  await list.locator('.arco-pagination').getByText('2', { exact: true }).click();
  await text('站点 22').waitFor();
  assert.ok(reads.some(r => r.path === 'pots' && r.node_id === target.id && r.number === '2' &&
    r.actual_status === 'running' && r.unsettled === '1'));
  assert.equal(await text('站点 26').count(), 0);
  await page.screenshot({ path: out + '/pots-filtered.png' });
  await selectStatus('运行错误');
  await text('站点 28').waitFor();
  assert.deepEqual(params(), { focus_node: target.id, actual_status: 'error', unsettled: '1' });
  await selectStatus('已停止');
  await text('没有符合筛选条件的蜜罐').waitFor();
  assert.equal(await text('该节点尚未部署蜜罐').count(), 0);
  await page.goBack();
  await text('站点 28').waitFor();
  assert.deepEqual(params(), { focus_node: target.id, actual_status: 'error', unsettled: '1' });
  await button('清除筛选').click();
  await text('站点 1').waitFor();
  assert.deepEqual(params(), { focus_node: target.id });
  await selectStatus('等待节点同步');
  await text('站点 27').waitFor();
  await selectStatus('Agent 不支持');
  await text('站点 29').waitFor();
  await button('查看全部节点').click();
  await text('站点 29').waitFor();
  assert.deepEqual(params(), { actual_status: 'unsupported' });
  await button('清除筛选').click();
  await text('站点 999').waitFor();
  assert.deepEqual(params(), {});

  // The model report is read-only and belongs to the selected node, even when the list is focused elsewhere.
  const modelHint = modal.getByRole('status').filter({ hasText: '蜜罐专用模型' });
  await list.getByRole('button', { name: '编辑', exact: true }).first().click();
  await modal.getByText(/节点尚未上报能力/).waitFor();
  assert.match(await modelHint.innerText(), /配置未知/);
  assert.ok(await modal.getByRole('switch').isDisabled());
  await inspect('pots');
  await button('创建蜜罐').click();
  await checkSelected(target.name);
  assert.equal(await modelHint.count(), 0);
  await selectService('HTTPS · TCP/443');
  assert.match(await modelHint.innerText(), /节点最近上报.*已配置，可用性未核实/);
  await modal.getByRole('switch', { name: 'AI 防御' }).click();
  await modal.getByRole('switch', { name: '动态业务交互' }).click();
  assert.equal(await modal.getByRole('switch', { name: '业务对话' }).getAttribute('aria-checked'), 'false');
  assert.equal(await modelHint.count(), 1);
  for (const [name, service, expected] of [
    ['仓储网', 'SSH · TCP/22', /未配置.*将使用本地模拟/],
    ['门店网', 'Telnet · TCP/23', /上次上报.*配置无效.*将使用本地模拟/],
    ['旧版节点', 'SSH · TCP/22', /配置未知/],
    ['冲突节点', 'SSH · TCP/22', /配置未知/],
  ]) {
    await modal.locator('.arco-form-item').filter({ hasText: '所属节点' }).locator('.arco-select-view').click();
    await page.locator('.arco-select-option:visible').filter({ hasText: name }).click();
    await checkSelected(name);
    assert.equal(await modelHint.count(), 0);
    await selectService(service);
    assert.match(await modelHint.innerText(), expected);
    assert.ok(await modal.getByRole('switch', { name: '模拟终端' }).isEnabled());
  }
  assert.deepEqual(writes, []);

  // A manually selected search result outside the first 200 must survive closing and searching again.
  for (const [kind, label] of entries) {
    await inspect(kind, other.id);
    await button('创建' + label).click();
    await checkSelected(other.name);
    const field = modal.locator('.arco-form-item').filter({ hasText: kind === 'pots' ? '所属节点' : '部署节点' });
    const nodeOption = name => page.locator('.arco-select-option:visible').filter({ hasText: name });
    await field.locator('.arco-select-view').click();
    await nodeOption(local.name).waitFor();
    assert.equal(await nodeOption(target.name).count(), 0);
    const q = kind === 'pots' ? target.name : target.ip;
    await field.locator('input').fill(q.slice(0, 1));
    await field.locator('input').fill(q);
    await nodeOption(target.name).click();
    await checkSelected(target.name);
    assert.ok(reads.some(r => r.path === 'nodes' && r.q === q && !r.node_id));
    await field.locator('.arco-select-view').click();
    await field.locator('input').fill(empty.name);
    await nodeOption(empty.name).waitFor();
    await field.locator('input').press('Escape');
    await nodeOption(empty.name).waitFor({ state: 'hidden' });
    await checkSelected(target.name);
    if (kind === 'pots') await selectService();
    else assert.ok((await modal.locator('.arco-form-item').filter({ hasText: '节点绝对路径' }).locator('input').inputValue()).startsWith('C:'));
    assert.equal(new URL(page.url()).searchParams.get('focus_node'), other.id);
  }
  assert.deepEqual(writes, []);
  await inspect('pots');
  await button('创建蜜罐').click();
  await checkSelected(target.name);
  await selectService();
  assert.match(await modelHint.innerText(), /已配置，可用性未核实/);
  await page.screenshot({ path: out + '/pots-create.png' });
  await modal.getByPlaceholder('例如：办公网邮件入口').fill('测试站点');
  await modal.getByRole('button', { name: '创建并启动' }).click();
  await modal.waitFor({ state: 'hidden' });
  assert.equal(writes.length, 1);
  assert.equal(writes[0].body.node_id, target.id);
  assert.deepEqual(writes[0].body.config, { bind: '0.0.0.0', ai_defense: false, ai_interaction: false, ai_chat: false });
  await inspect('decoys');
  await button('创建诱饵').click();
  await checkSelected(target.name);
  const path = modal.locator('.arco-form-item').filter({ hasText: '节点绝对路径' }).locator('input');
  assert.ok((await path.inputValue()).startsWith('C:'));
  await modal.getByPlaceholder('例如：生产数据库备份凭据').fill('财务目录');
  await modal.getByRole('button', { name: /确.*定/ }).click();
  await modal.waitFor({ state: 'hidden' });
  assert.equal(writes.length, 2);
  assert.equal(writes[1].body.node_id, target.id);
  assert.ok(writes[1].body.config.path.startsWith('C:'));

  await page.goto(base + '/pots?node_id=' + target.id);
  await checkSelected(target.name);
  assert.equal(new URL(page.url()).search, '');
  await selectService();
  await page.goto(base + '/pots?node_id=' + local.id);
  await checkSelected(local.name);
  await selectService();
  assert.ok(reads.some(r => r.path === 'pots' && r.node_id === local.id && r.number === '2' && r.size === '200'));
  assert.equal(await modal.locator('.arco-input-number input').inputValue(), '20001');

  await page.evaluate(() => localStorage.setItem('role', 'viewer'));
  await page.setViewportSize({ width: 390, height: 844 });
  await inspect('pots', target.id, '&actual_status=running&unsettled=1&page=2');
  await text('站点 22').waitFor();
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.screenshot({ path: out + '/pots-filtered-390.png' });
  await onlyUnsettled.click();
  await text('站点 1').waitFor();
  assert.deepEqual(params(), { focus_node: target.id, actual_status: 'running' });
  await button('清除筛选').click();
  assert.deepEqual(params(), { focus_node: target.id });
  await page.goto(base + '/pots?node_id=' + target.id);
  await text('站点 999').waitFor();
  assert.equal(await modal.count(), 0);
  for (const [kind, label, name] of entries) {
    await page.setViewportSize({ width: 390, height: 844 });
    await inspect(kind, target.id, '&page=6');
    await text(name + '101').waitFor();
    assert.equal(await button('创建' + label).count(), 0);
    assert.equal(await list.getByRole('switch').count(), 0);
    assert.equal(await list.getByRole('button', { name: /编辑|启动|停止|删除/ }).count(), 0);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.screenshot({ path: out + '/' + kind + '-viewer-390.png' });
    await button('切换主题').click();
    await page.mouse.move(0, 0);
    await page.screenshot({ path: out + '/' + kind + '-viewer-dark-390.png', animations: 'disabled' });
    await button('切换主题').click();
    await button('查看全部' + label).click();
    await text(name + '999').waitFor();
  }
  assert.equal(writes.length, 2);
  assert.deepEqual(errors, []);
  console.log('PASS: exact inventory, status and unsettled filters, history, pagination, last-page shrink, retry, empty and missing nodes, remote node search, deep links, operator prefill, read-only model reports, default-off AI, port suggestions, mobile viewer.');
} finally {
  await browser.close();
}
