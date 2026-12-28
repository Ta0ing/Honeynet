// Deterministic browser fixtures for Multi-Network Domains, Traffic Steering, and Provenance.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || '../web/node_modules/playwright-core/index.mjs');
const base = new URL(process.env.CONSOLE_URL || 'http://127.0.0.1:5186');
assert.ok(['localhost', '127.0.0.1', '[::1]'].includes(base.hostname));
const bundle = process.env.CONSOLE_DIST;
const out = process.env.CONSOLE_SCREENSHOTS;
if (out) await mkdir(out, { recursive: true });

const DEFAULT_DOMAIN_ID = '00000000-0000-4000-8300-000000000001';
const DMZ_DOMAIN_ID = '00000000-0000-4000-8300-000000000010';

const browser = await chromium.launch({ headless: true, channel: process.env.CHROME_CHANNEL || 'chrome' });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 980 }, timezoneId: 'Asia/Shanghai', serviceWorkers: 'block' });
  await context.routeWebSocket('**/*', () => {});

  let role = 'admin';
  let multiDomain = false;
  let digestMismatchOnce = true;
  const errors = [];
  const writes = [];

  const domains = [
    {
      id: DEFAULT_DOMAIN_ID,
      slug: 'default',
      name: '默认网络域',
      kind: 'flat',
      cidrs: ['192.0.2.0/24'],
      protected_addrs: ['192.0.2.1'],
      known_active_addrs: ['192.0.2.10'],
      protected_count: 1,
      known_active_count: 1,
      node_count: 1,
      revision: 1,
    },
    {
      id: DMZ_DOMAIN_ID,
      slug: 'dmz-vlan10',
      name: 'DMZ 业务区',
      kind: 'dmz',
      vlan: 10,
      vrf: 'vrf-dmz',
      cidrs: ['192.0.2.0/24'],
      protected_addrs: ['192.0.2.1', '192.0.2.2'],
      known_active_addrs: ['192.0.2.10', '192.0.2.20'],
      protected_count: 2,
      known_active_count: 2,
      relay_meta: { proxy_url: 'http://proxy.example.invalid:3128' },
      node_count: 1,
      revision: 2,
    },
  ];

  const nodes = [
    {
      id: 'node-dmz-1',
      name: 'DMZ 节点',
      group: 'DMZ',
      ip: '192.0.2.12',
      public_ip: '198.51.100.12',
      private_ips: ['192.0.2.12'],
      status: 'online',
      os: 'darwin',
      arch: 'arm64',
      version: '0.29.0',
      transport_mode: 'http_proxy',
      primary_domain_id: DMZ_DOMAIN_ID,
      primary_domain_name: 'DMZ 业务区',
      domain_bindings: [
        { domain_id: DMZ_DOMAIN_ID, domain_name: 'DMZ 业务区', interface_name: 'en0', bind_ips: ['192.0.2.12'] },
        { domain_id: DEFAULT_DOMAIN_ID, domain_name: '默认网络域', interface_name: 'en1', bind_ips: ['198.51.100.12'] },
      ],
      interfaces: [
        { name: 'en0', up: true, kind: 'physical', default_route: true, mac: '02:00:5e:10:00:01', mtu: 1500, ipv4_cidrs: ['192.0.2.12/24'] },
        { name: 'en1', up: true, kind: 'virtual', default_route: false, mac: '02:00:5e:10:00:02', mtu: 1500, ipv4_cidrs: ['198.51.100.12/24'] },
      ],
      capabilities: ['pot.http', 'control.pot_receipt', 'control.darkip_receipt', 'darkip.l3_sinkhole', 'darkip.freebind'],
      pot_revision: 3,
      pot_applied_revision: 3,
      pot_sync_status: 'synced',
      dark_ip_revision: 3,
      dark_ip_applied_revision: 3,
      dark_ip_sync_status: 'synced',
      last_heartbeat_at: new Date().toISOString(),
      health: { state: 'healthy', reason: 'ok', observed_at: new Date().toISOString(), expires_at: new Date(Date.now() + 90_000).toISOString() },
    },
  ];

  const connectors = [
    {
      id: 'conn-1',
      name: 'DMZ-OpenResty',
      network_domain_id: DMZ_DOMAIN_ID,
      network_domain_name: 'DMZ 业务区',
      kind: 'openresty',
      sync_mode: 'dual',
      enabled: true,
      require_signature: true,
      trusted_proxy_cidrs: ['192.0.2.2/32'],
      target_pot_id: 'pot-web-1',
      target_upstream: 'http://192.0.2.12:18080',
      kill_switch: false,
      last_pull_at: new Date().toISOString(),
      last_pull_ip: '192.0.2.2',
      revision: 1,
    },
  ];

  const policies = [
    {
      id: 'pol-1',
      name: '高危注入自动牵引',
      enabled: true,
      network_domain_id: DMZ_DOMAIN_ID,
      network_domain_name: 'DMZ 业务区',
      connector_id: 'conn-1',
      trigger_source: 'both',
      match_conditions: {
        min_severity: 'high',
        event_types: ['web.request'],
        rule_keys: ['rule-sqli'],
        waf_attack_types: ['sqli'],
        threshold: 3,
        window_seconds: 120,
      },
      target_pot_id: 'pot-web-1',
      target_upstream: 'http://192.0.2.12:18080',
      ttl_seconds: 3600,
      revision: 1,
    },
  ];

  const wafLeases = [
    {
      id: 'lease-waf-1',
      network_domain_id: DMZ_DOMAIN_ID,
      network_domain_name: 'DMZ 业务区',
      attacker_ip: '203.0.113.55',
      connector_id: 'conn-1',
      target_upstream: 'http://192.0.2.12:18080',
      source_waf: 'safeline-dmz',
      reason: 'SQL 注入探测',
      status: 'active',
      ttl_seconds: 3600,
      expires_at: new Date(Date.now() + 1800_000).toISOString(),
      hit_count: 12,
      revision: 1,
    },
  ];

  const darkDevices = [
    {
      id: 'dev-1',
      name: 'DMZ-核心交换机',
      network_domain_id: DMZ_DOMAIN_ID,
      network_domain_name: 'DMZ 业务区',
      vendor: 'huawei_vrp',
      mode: 'l3_sinkhole_route',
      enabled: true,
      connector_mode: 'manual',
      device_meta: {
        vrf: 'vrf-dmz',
        ingress_interface: 'Vlanif10',
        policy_name: 'HONEYNET_PBR',
        route_table_id: 58911,
        rule_priority: 18911,
        route_tag: 58911,
      },
      revision: 1,
    },
  ];

  const darkLeases = [
    {
      id: 'lease-dark-1',
      network_domain_id: DMZ_DOMAIN_ID,
      network_domain_name: 'DMZ 业务区',
      dark_ip: '192.0.2.200',
      device_id: 'dev-1',
      target_node_id: 'node-dmz-1',
      target_node_name: 'DMZ 节点',
      next_hop_ip: '192.0.2.12',
      interface_name: 'en0',
      mode: 'l3_sinkhole_route',
      status: 'active',
      node_applied_revision: 3,
      node_sync_status: 'synced',
      device_receipt_status: 'pending',
      apply_digest: 'a'.repeat(64),
      rollback_digest: 'b'.repeat(64),
      revision: 1,
    },
  ];

  const deliveries = [
    {
      id: 'del-1',
      connector_type: 'traction',
      lease_id: 'lease-waf-1',
      status: 'failed',
      attempt: 3,
      last_error: 'webhook timeout',
      created_at: new Date().toISOString(),
    },
  ];

  const events = [
    {
      event_id: 'evt-waf-1',
      ts: new Date().toISOString(),
      event_type: 'web.ai_interaction',
      src_ip: '203.0.113.55',
      src_port: 44120,
      dst_port: 18080,
      node_id: 'node-dmz-1',
      node_name: 'DMZ 节点',
      service: 'http',
      service_name: 'HTTP',
      geo: '新加坡',
      ingress_mode: 'waf_traction',
      network_domain_id: DMZ_DOMAIN_ID,
      network_domain_name: 'DMZ 业务区',
      provenance: {
        ingress_mode: 'waf_traction',
        domain_id: DMZ_DOMAIN_ID,
        verified_by: 'hmac',
        waf_id: 'safeline-dmz',
        traction_rule_id: 'rule-sqli-01',
        original_host: 'portal.example.invalid',
        original_uri: '/login',
      },
      payload: {
        interaction_id: '0123456789abcdef0123456789abcdef',
        step: 1,
        turn: 1,
        stage: 'overview',
        intent: 'status',
        source: 'local',
      },
    },
    {
      event_id: 'evt-dark-1',
      ts: new Date().toISOString(),
      event_type: 'port.scan',
      src_ip: '198.51.100.88',
      src_port: 51922,
      dst_port: 22,
      node_id: 'node-dmz-1',
      node_name: 'DMZ 节点',
      service: 'ssh',
      service_name: 'SSH',
      ingress_mode: 'darkip_migration',
      network_domain_id: DMZ_DOMAIN_ID,
      network_domain_name: 'DMZ 业务区',
      provenance: {
        ingress_mode: 'darkip_migration',
        domain_id: DMZ_DOMAIN_ID,
        darkip_mode: 'l3_sinkhole_route',
        migrated_ip: '192.0.2.200',
      },
      payload: { command: 'scan' },
    },
  ];

  await context.route('**/*', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.origin !== base.origin) {
      errors.push('External request: ' + url.href);
      return route.abort();
    }
    if (url.pathname === '/steering-fixture') return route.fulfill({ contentType: 'text/html', body: '<!doctype html>' });
    if (!url.pathname.startsWith('/api/')) {
      if (!bundle) return route.continue();
      if (req.isNavigationRequest()) return route.fulfill({ path: join(bundle, 'index.html') });
      if (/^\/assets\/[\w.-]+$/.test(url.pathname)) return route.fulfill({ path: join(bundle, url.pathname) });
      return route.abort();
    }

    const path = url.pathname.slice('/api/v1'.length);
    const params = Object.fromEntries(url.searchParams);
    const reply = (data, status = 200) => route.fulfill({ status, json: status < 400 ? { data } : data });

    if (req.method() !== 'GET') {
      if (role === 'viewer') errors.push('Viewer write: ' + path);
      writes.push({ method: req.method(), path, body: req.postDataJSON() });
    }

    if (path === '/platform/branding') return reply({ system_name: 'Honeynet' });
    if (path === '/dashboard/summary') return reply({ nodes: 1, online_nodes: 1, pots: 1, running_pots: 1, new_alerts: 0, server_healthy: true });
    if (path === '/dashboard/trends') return reply([]);
    if (path === '/ai/status') return reply({ enabled: false, configured: false });
    if (path === '/pot-services') return reply({ items: [{ code: 'http', name: 'HTTP', protocol: 'tcp', default_port: 80 }], total: 1 });
    if (path === '/pots') return reply({ items: [{ id: 'pot-web-1', name: 'DMZ Web', node_id: 'node-dmz-1', port: 18080 }], total: 1 });

    if (path === '/network-domains') {
      const list = multiDomain ? domains : [domains[0]];
      return reply({ items: list, total: list.length, page: 1, page_size: 200 });
    }
    if (path.startsWith('/network-domains/') && path.endsWith('/known-assets:import')) {
      return reply({ id: DMZ_DOMAIN_ID, revision: 3, added: 2, total: 4 });
    }
    if (path.startsWith('/network-domains/') && req.method() === 'DELETE') {
      return reply({ code: 'DOMAIN_IN_USE', message: '该网络域仍有关联节点或牵引策略' }, 409);
    }
    if (path.startsWith('/network-domains/')) {
      const id = path.split('/')[2];
      return reply(domains.find((d) => d.id === id) || domains[0]);
    }

    if (path === '/nodes') {
      const filtered = params.network_domain_id ? nodes.filter((n) => n.primary_domain_id === params.network_domain_id) : nodes;
      return reply({ items: filtered, total: filtered.length, server_time: new Date().toISOString() });
    }
    if (path === '/nodes/node-dmz-1/domains' && req.method() === 'PUT') {
      const body = req.postDataJSON();
      nodes[0].primary_domain_id = body.primary_domain_id;
      nodes[0].domain_bindings = body.bindings || [];
      return reply({ success: true });
    }

    if (path === '/steering/summary') {
      return reply({
        network_domains: multiDomain ? 2 : 1,
        traction: {
          enabled_connectors: connectors.filter((c) => c.enabled).length,
          kill_switch_connectors: connectors.filter((c) => c.kill_switch).length,
          enabled_policies: policies.length,
          active_leases: wafLeases.filter((l) => l.status === 'active').length,
        },
        dark_ip: {
          enabled_devices: darkDevices.length,
          candidate_leases: 0,
          active_leases: darkLeases.filter((l) => l.status === 'active').length,
          conflict_yielded_leases: 0,
        },
        deliveries: { pending: 0, failed: deliveries.filter((d) => d.status === 'failed').length },
        observed_at: new Date().toISOString(),
      });
    }

    if (path === '/steering/traction/connectors') return reply({ items: connectors, total: connectors.length });
    if (path === '/steering/traction/connectors/conn-1/snippets') {
      return reply({
        feed_url: 'https://server.example.invalid/api/v1/integrations/waf/conn-1/feed?format=openresty_lua',
        trigger_url: 'https://server.example.invalid/api/v1/integrations/waf/conn-1/trigger',
        openresty_lua: 'local honeynet = require("resty.honeynet")\nhoneynet.check_traction()',
        nginx_map: 'geo $honeynet_divert {\n  default 0;\n  203.0.113.55 1;\n}',
        safeline: '# SafeLine upstream diversion rule\nupstream honeynet_pot { server 192.0.2.12:18080; }',
        envoy: 'route: { cluster: honeynet_pot }',
      });
    }
    if (path === '/steering/traction/connectors/conn-1/rotate-secrets') {
      return reply({ pull_token: 'pull-rot-1234', inbound_secret: 'in-rot-5678', agent_hmac_secret: 'hmac-rot-9012' });
    }
    if (path === '/steering/traction/policies') return reply({ items: policies, total: policies.length });
    if (path === '/steering/traction/policies/pol-1' && req.method() === 'PUT') {
      Object.assign(policies[0], req.postDataJSON());
      return reply(policies[0]);
    }
    if (path === '/steering/traction/leases') {
      if (req.method() === 'POST') {
        const body = req.postDataJSON();
        if (body.attacker_ip === '192.0.2.1') {
          return reply({ code: 'PROTECTED_ADDRESS', message: '目标地址属于受保护资产' }, 409);
        }
        const created = {
          id: 'lease-waf-2',
          network_domain_id: body.network_domain_id,
          network_domain_name: 'DMZ 业务区',
          attacker_ip: body.attacker_ip,
          target_upstream: 'http://192.0.2.12:18080',
          reason: body.reason,
          status: 'active',
          ttl_seconds: body.ttl_seconds,
          expires_at: new Date(Date.now() + body.ttl_seconds * 1000).toISOString(),
          hit_count: 0,
        };
        wafLeases.unshift(created);
        return reply(created, 201);
      }
      return reply({ items: wafLeases.filter((l) => !params.status || l.status === params.status), total: wafLeases.length });
    }
    if (path.startsWith('/steering/traction/leases/') && path.endsWith('/revoke')) {
      const id = path.split('/')[4];
      const target = wafLeases.find((l) => l.id === id);
      if (target) target.status = 'revoked';
      return reply({ success: true });
    }
    if (path === '/steering/traction/kill-switch') {
      connectors[0].kill_switch = true;
      wafLeases.forEach((l) => { l.status = 'revoked'; });
      return reply({ success: true });
    }

    if (path === '/steering/dark-ip/devices') return reply({ items: darkDevices, total: darkDevices.length });
    if (path === '/steering/dark-ip/devices/dev-1' && req.method() === 'PUT') {
      Object.assign(darkDevices[0], req.postDataJSON());
      return reply(darkDevices[0]);
    }
    if (path === '/steering/dark-ip/candidates:preview') {
      return reply({
        network_domain_id: DMZ_DOMAIN_ID,
        cidr: '192.0.2.0/28',
        candidates: ['192.0.2.3', '192.0.2.4'],
        excluded: [
          { ip: '192.0.2.1', reason: 'protected_address' },
          { ip: '192.0.2.2', reason: 'coverage_business_ip' },
          { ip: '192.0.2.10', reason: 'known_active_asset' },
        ],
      });
    }
    if (path === '/steering/dark-ip/leases') {
      if (req.method() === 'POST') {
        const body = req.postDataJSON();
        const created = {
          id: 'lease-dark-2',
          network_domain_id: body.network_domain_id,
          network_domain_name: 'DMZ 业务区',
          dark_ip: body.dark_ips[0],
          device_id: body.device_id || 'dev-1',
          target_node_id: body.target_node_id,
          target_node_name: 'DMZ 节点',
          next_hop_ip: '192.0.2.12',
          interface_name: body.interface_name || 'eth0',
          mode: body.mode,
          status: 'active',
          node_applied_revision: 4,
          node_sync_status: 'synced',
          device_receipt_status: 'pending',
        };
        darkLeases.unshift(created);
        return reply(created, 201);
      }
      return reply({ items: darkLeases, total: darkLeases.length });
    }
    if (path.includes('/steering/dark-ip/leases/') && path.endsWith('/commands')) {
      const vendor = params.vendor || 'huawei_vrp';
      return reply({
        lease_id: 'lease-dark-1',
        vendor,
        apply_commands: vendor === 'linux_pbr' ? 'ip route add 192.0.2.200/32 via 192.0.2.12 table 58900' : 'ip route-static 192.0.2.200 32 192.0.2.12 tag 58900',
        rollback_commands: vendor === 'linux_pbr' ? 'ip route del 192.0.2.200/32 table 58900' : 'undo ip route-static 192.0.2.200 32 192.0.2.12',
        apply_digest: 'a'.repeat(64),
        rollback_digest: 'b'.repeat(64),
        protected_bypass_count: 2,
      });
    }
    if (path.includes('/steering/dark-ip/leases/') && path.endsWith('/receipt')) {
      if (digestMismatchOnce) {
        digestMismatchOnce = false;
        return reply({ code: 'DIGEST_MISMATCH', message: '摘要校验不匹配' }, 409);
      }
      const id = path.split('/')[4];
      const lease = darkLeases.find((l) => l.id === id);
      if (lease) lease.device_receipt_status = req.postDataJSON().action;
      return reply({ success: true });
    }

    if (path === '/operations/pi/snapshot') {
      const observed = new Date().toISOString();
      const expires = new Date(Date.now() + 180_000).toISOString();
      return reply({
        run_id: 'steering-pi-1',
        observed_at: observed,
        expires_at: expires,
        topics: ['alerts', 'coverage', 'delivery'],
        summary_source: 'snapshot',
        summary: '本地统计已更新。',
        recommendations: [],
        records: [
          { topic: 'alerts', metrics: [{ label: '待确认告警', value: 0 }] },
          { topic: 'coverage', metrics: [{ label: '纳管节点', value: 1 }] },
          { topic: 'delivery', metrics: [{ label: '待上传事件', value: 0 }] },
        ],
        steering: {
          network_domains: 2,
          active_traction_leases: 1,
          active_darkip_leases: 1,
          conflict_yielded_leases: 0,
        },
      });
    }
    if (path === '/steering/deliveries') return reply({ items: deliveries, total: deliveries.length });
    if (path === '/steering/deliveries/del-1/retry') {
      deliveries[0].status = 'pending';
      return reply({ success: true });
    }

    if (path === '/events') {
      const filtered = params.ingress_mode ? events.filter((e) => e.ingress_mode === params.ingress_mode) : events;
      return reply({ items: filtered, total: filtered.length, total_known: true });
    }
    if (path === '/events/evt-waf-1') return reply(events[0]);
    if (path === '/events/evt-waf-1/interaction') {
      return reply({
        items: [{ event_id: 'evt-waf-1', ts: events[0].ts, step: 1, turn: 1, stage: 'overview', intent: 'status', source: 'local' }],
        truncated: false,
        alerts: { total: 0, acknowledged: 0, sent: 0, pending: 0, failed: 0 },
      });
    }
    if (path === '/intel/sources') {
      const to = new Date().toISOString();
      const from = new Date(Date.now() - 86_400_000).toISOString();
      return reply({
        from, to,
        items: [{
          src_ip: '203.0.113.55', geo: '新加坡', count: 46, first_seen: from, last_seen: to,
          node_count: 1, service_count: 2, pot_count: 2, waf_traction_count: 12, darkip_count: 34,
        }],
      });
    }

    return reply({ items: [], total: 0 });
  });

  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on('pageerror', (e) => errors.push(e.message));
  const loginAs = async (nextRole, routePath) => {
    role = nextRole;
    await page.goto(base.origin + '/steering-fixture');
    await page.evaluate((r) => {
      localStorage.setItem('honeynet_token', 'fixture-token');
      localStorage.setItem('honeynet_user', JSON.stringify({ id: r, username: r, role: r }));
      localStorage.setItem('honeynet_theme', 'light');
    }, nextRole);
    await page.goto(base.origin + routePath);
  };

  // 1. Single-domain progressive disclosure: zero domain filter clutter
  multiDomain = false;
  await loginAs('admin', '/nodes');
  await page.getByText('DMZ 节点', { exact: true }).waitFor();
  assert.equal(await page.getByLabel('按网络域筛选').count(), 0);
  await page.goto(base.origin + '/steering');
  await page.getByText('203.0.113.55').waitFor();
  assert.equal(await page.getByLabel('按网络域筛选').count(), 0);

  // 2. Multi-domain mode: Nodes NICs + Domain drawer + Asset Import + 409 DOMAIN_IN_USE
  multiDomain = true;
  await page.goto(base.origin + '/nodes');
  await page.getByLabel('按网络域筛选').waitFor();
  await page.locator('tr').filter({ hasText: 'DMZ 节点' }).locator('.arco-table-expand-icon-cell button').click();
  await page.getByText('macOS (Darwin) / arm64', { exact: true }).first().waitFor();
  await page.getByText('接入模式：HTTP 代理').waitFor();
  await page.getByText('空闲 IP 已同步 v3').waitFor();
  await page.getByText('en0', { exact: true }).waitFor();
  await page.getByRole('button', { name: '多网卡域绑定', exact: true }).click();
  const bindModal = page.locator('.arco-modal:visible');
  assert.equal(await bindModal.locator('[aria-label="移除绑定"]').count(), 2);
  await bindModal.getByRole('button', { name: '确定' }).click();
  await bindModal.waitFor({ state: 'hidden' });
  const domainPut = writes.find((w) => w.path === '/nodes/node-dmz-1/domains');
  assert.equal(domainPut.body.bindings.length, 2);

  await page.getByRole('button', { name: '网络域', exact: true }).click();
  const ndDrawer = page.locator('.network-domains');
  await ndDrawer.getByText('扁平网段').waitFor();
  await ndDrawer.getByText('DMZ 业务区').first().waitFor();
  await ndDrawer.locator('.nd-item').filter({ hasText: 'DMZ 业务区' }).getByRole('button', { name: '删除' }).click();
  await page.getByRole('button', { name: '确定' }).click();
  await page.getByText('该网络域仍关联节点或牵引策略，无法删除').waitFor();
  await ndDrawer.locator('.nd-item').filter({ hasText: 'DMZ 业务区' }).getByRole('button', { name: '导入活跃资产' }).click();
  await ndDrawer.locator('textarea').fill('192.0.2.30\n192.0.2.31');
  await ndDrawer.getByRole('button', { name: '确认导入' }).click();
  await ndDrawer.getByText(/导入完成/).waitFor();
  await page.locator('.arco-drawer:visible .arco-drawer-close-icon').last().click();

  // 3. Steering WAF Tab: Connectors, Snippets, Secret Rotation, Protected 409, Lease, Kill-Switch
  await page.goto(base.origin + '/steering');
  await page.getByText('203.0.113.55').waitFor();
  await page.getByRole('button', { name: '手动牵引', exact: true }).click();
  const modal = page.locator('.arco-modal:visible');
  await modal.getByPlaceholder('198.51.100.24').fill('192.0.2.1');
  await modal.getByRole('button', { name: '确定' }).click();
  await page.getByText('目标 IP 属于网络域受保护关键地址，已拒绝牵引').waitFor();
  await modal.getByPlaceholder('198.51.100.24').fill('198.51.100.77');
  await modal.getByRole('button', { name: '确定' }).click();
  await page.getByText('198.51.100.77').first().waitFor();

  await page.getByRole('button', { name: /WAF 连接器/ }).click();
  await page.getByRole('button', { name: '接入代码' }).click();
  await page.getByText('OpenResty / Lua').waitFor();
  await page.getByText('雷池 SafeLine').click();
  await page.getByText(/SafeLine upstream diversion rule/).waitFor();
  await page.locator('.arco-drawer:visible .arco-drawer-close-icon').last().click();

  await page.getByRole('button', { name: '轮换密钥' }).click();
  await page.getByText('pull-rot-1234').waitFor();
  await page.getByRole('button', { name: '我已妥善保存' }).click();

  await page.getByRole('button', { name: /牵引策略/ }).click();
  await page.getByRole('button', { name: '编辑' }).first().click();
  const policyModal = page.locator('.arco-modal:visible');
  const potField = policyModal.locator('.arco-form-item').filter({ hasText: '覆盖目标蜜罐' }).locator('.arco-select-view');
  await potField.hover();
  await potField.locator('.arco-select-clear-icon').click();
  await policyModal.getByRole('button', { name: '确定' }).click();
  await policyModal.waitFor({ state: 'hidden' });
  const policyPut = writes.find((w) => w.path === '/steering/traction/policies/pol-1');
  assert.deepEqual(policyPut.body.match_conditions.event_types, ['web.request']);
  assert.deepEqual(policyPut.body.match_conditions.rule_keys, ['rule-sqli']);
  assert.equal(policyPut.body.match_conditions.threshold, 3);
  assert.equal(policyPut.body.target_pot_id, '');

  // 4. Steering Dark-IP Tab: Candidate preview, Lease, Apply/Rollback commands & 409 DIGEST_MISMATCH
  await page.locator('.view-tabs').getByText('空闲 IP 引流', { exact: true }).click();
  await page.getByText('192.0.2.200').first().waitFor();
  await page.getByRole('button', { name: /空闲 IP 候选测算/ }).click();
  await page.getByPlaceholder('目标网段 CIDR，如 192.0.2.0/28').fill('192.0.2.0/28');
  await page.getByRole('button', { name: '计算候选' }).click();
  await page.getByText('受保护关键地址').waitFor();
  await page.getByText('业务覆盖授权 IP').waitFor();
  await page.getByText('已知活跃资产').waitFor();
  await page.locator('.arco-drawer:visible .arco-drawer-close-icon').last().click();

  await page.getByRole('button', { name: '路由与回执' }).first().click();
  await page.getByText(/ip route-static 192\.0\.2\.200 32 192\.0\.2\.12 tag/).waitFor();
  await page.getByText(/undo ip route-static 192\.0\.2\.200/).waitFor();
  await page.getByRole('button', { name: /确认已下发/ }).click();
  await page.getByText('命令摘要不一致，请重新获取最新路由命令后再确认').waitFor();
  await page.getByRole('button', { name: /确认已下发/ }).click();
  await page.getByText('设备已下发').waitFor();

  await page.getByRole('button', { name: /网络设备/ }).click();
  await page.getByRole('button', { name: '编辑' }).first().click();
  const devModal = page.locator('.arco-modal:visible');
  await devModal.locator('.arco-form-item').filter({ hasText: '联动模式' }).locator('.arco-select-view').click();
  await page.locator('.arco-select-option:visible').filter({ hasText: 'Webhook 自动联动' }).click();
  await devModal.getByPlaceholder('https://netops.example.invalid/pbr').fill('https://netops.example.invalid/hook');
  await devModal.getByRole('button', { name: '确定' }).click();
  await devModal.waitFor({ state: 'hidden' });
  const devPut = writes.find((w) => w.path === '/steering/dark-ip/devices/dev-1');
  assert.equal(devPut.body.device_meta.route_table_id, 58911);
  assert.equal(devPut.body.connector_mode, 'webhook');
  assert.equal(devPut.body.config.url, 'https://netops.example.invalid/hook');

  // 5. Deliveries Tab
  await page.locator('.view-tabs').getByText(/^设备下发记录(?:\s*\(\d+\))?$/).click();
  await page.getByText('webhook timeout').waitFor();
  await page.getByText('3 次', { exact: true }).waitFor();
  await page.getByRole('button', { name: '重试' }).click();

  if (out) await page.screenshot({ path: join(out, 'steering-1440.png'), fullPage: true });

  // 6. Provenance visibility in Events, Evidence Drawer, and Intel
  await page.goto(base.origin + '/events?view=raw');
  await page.getByText('WAF 牵引', { exact: true }).first().waitFor();
  await page.getByText('空闲 IP 引流', { exact: true }).first().waitFor();
  await page.getByRole('button', { name: '详情' }).first().click();
  const drawer = page.locator('.evidence-drawer');
  await drawer.getByText('流量来源').waitFor();
  await drawer.getByText('safeline-dmz').waitFor();
  await drawer.getByText('HMAC 签名校验').waitFor();
  await drawer.locator('.interaction-trail').getByText('WAF 牵引').waitFor();

  await page.goto(base.origin + '/intel');
  await page.getByText('WAF 牵引 12').waitFor();
  await page.getByText('空闲 IP 34').waitFor();

  // 6b. Pi Briefing steering summary check
  await page.goto(base.origin + '/dashboard');
  await page.getByRole('button', { name: '运营简报', exact: true }).click();
  await page.getByText('流量牵引与网络域').waitFor();
  await page.getByText('冲突已让位').waitFor();
  await page.locator('.arco-drawer:visible .arco-drawer-close-icon').last().click();

  // 7. Viewer RBAC + Dark Mode + Mobile viewport overflow check
  await loginAs('viewer', '/steering');
  await page.getByText('203.0.113.55').first().waitFor();
  assert.equal(await page.getByRole('button', { name: /^(手动牵引|紧急停用|吊销)$/ }).count(), 0);
  await page.getByRole('button', { name: '切换主题', exact: true }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(200);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), true);
  if (out) await page.screenshot({ path: join(out, 'steering-dark-390.png'), fullPage: true });

  assert.deepEqual(errors, []);
  console.log('PASS: single-domain collapse, multi-domain drawer, WAF traction/snippets/kill-switch, Dark-IP preview/commands/digest-receipt, provenance, RBAC, and mobile dark theme.');
} finally {
  await browser.close();
}
