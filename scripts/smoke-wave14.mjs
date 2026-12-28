// Browser fixture smoke test for Wave 14 UI surfaces.
// Zero live backend or external network requests are permitted.
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

async function loadPlaywright() {
  const explicit = process.env.PLAYWRIGHT_MODULE;
  if (explicit) return import(explicit);
  try {
    return await import('playwright-core');
  } catch {
    const localEntry = path.resolve('web/node_modules/playwright-core/index.mjs');
    if (existsSync(localEntry)) return import(pathToFileURL(localEntry).href);
    throw new Error('playwright-core not found; set PLAYWRIGHT_MODULE or run from repo root with web/node_modules installed');
  }
}

const { chromium } = await loadPlaywright();
const base = process.env.CONSOLE_URL || 'http://127.0.0.1:4173';
const origin = new URL(base).origin;

const when = '2026-12-27T08:30:00Z';
const earlier = '2026-12-27T06:10:00Z';

const browser = await chromium.launch({
  headless: true,
  channel: process.env.CHROME_CHANNEL || 'chrome',
});

try {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 920 },
    timezoneId: 'Asia/Shanghai',
  });

  await context.addInitScript(() => {
    if (window.self !== window.top) return;
    const role = localStorage.getItem('w14_role') || 'operator';
    localStorage.setItem('honeynet_token', 'w14-fixture-token');
    localStorage.setItem('honeynet_user', JSON.stringify({ id: role, username: role, display_name: role, role }));
    window.WebSocket = class {
      close() {}
    };
  });

  const requests = [];
  const consoleErrors = [];
  const pageErrors = [];

  let brandingFixture = {
    system_name: 'Honeynet',
    system_version: '0.25.0-ops.20261212',
    build_version: '1.1.0',
    copyright: '© Honeynet',
    revision: 1,
  };
  let platformSettingsFixture = {
    system_name: '企业蜜网平台',
    system_version: '1.1.0',
    copyright: '© Honeynet',
    customer_service_phone: '',
    customer_service_email: '',
    official_website_url: '',
    product_documentation_url: '',
    revision: 1,
  };
  let summaryVersion = '1.1.0';
  let strictComplianceCreds = false;
  let legacyEpisodesMode = false;
  let multiDomainMode = false;
  let credsTotalCount = 1;

  const sampleEpisode = {
    id: 'ep-w14-001',
    network_domain_id: 'dom-corp',
    network_domain_name: '办公网段',
    dossier_id: 'dos-w14-001',
    source_ip: '203.0.113.45',
    stage: 'credential_access',
    status: 'active',
    risk_score: 86,
    actor_class: 'interactive_human',
    raw_event_count: 142,
    alert_count: 5,
    distinct_services: 3,
    distinct_targets: 4,
    ingress_modes: ['direct'],
    mitre_techniques: ['T1110', 'T1021'],
    sequence_hits: ['recon_to_cred'],
    canary_ids: ['canary-01'],
    artifact_sha256s: [],
    first_seen_at: earlier,
    last_seen_at: when,
  };

  const reportsStore = [
    {
      id: 'rep-w14-partial',
      title: '2026年第52周安全运营周报',
      period_type: 'weekly',
      period_start: '2026-12-21T00:00:00Z',
      period_end: '2026-12-27T23:59:59Z',
      timezone: 'Asia/Shanghai',
      status: 'partial',
      partial_data: true,
      data_warnings: ['分析库 ClickHouse 暂不可用，统计基于主库回退采集'],
      summary: {
        period_type: 'weekly',
        total_events: 1234,
        total_alerts: 56,
        pending_alerts: 9,
        episode_count: 12,
        high_risk_episodes: 4,
        dossier_count: 3,
        credential_count: 28,
        canary_hits: 2,
        online_nodes: 2,
        total_nodes: 3,
        partial_data: true,
        warning_count: 1,
      },
      created_by: 'operator',
      created_by_name: '运营人员',
      generated_at: when,
      created_at: when,
    },
  ];

  const schedulesStore = [
    {
      id: 'sch-w14-001',
      name: '每日安全运营简报',
      period_type: 'daily',
      timezone: 'Asia/Shanghai',
      run_hour: 8,
      run_minute: 30,
      network_domain_id: 'dom-corp',
      channel_ids: ['ch-wecom'],
      enabled: true,
      next_run_at: '2026-12-28T00:30:00Z',
      last_run_at: when,
      last_report_id: 'rep-w14-partial',
      last_status: 'partial',
      last_error: '推送部分失败: wecom timeout',
      revision: 1,
    },
  ];

  const sampleSnapshot = {
    title: '2026年第52周安全运营周报',
    period: {
      period_type: 'weekly',
      start: '2026-12-21T00:00:00Z',
      end: '2026-12-27T23:59:59Z',
      display_start: '2026-12-21',
      display_end: '2026-12-27',
      timezone: 'Asia/Shanghai',
      label: '本周',
    },
    previous_period: {
      period_type: 'weekly',
      start: '2026-12-14T00:00:00Z',
      end: '2026-12-20T23:59:59Z',
      display_start: '2026-12-14',
      display_end: '2026-12-20',
      timezone: 'Asia/Shanghai',
      label: '上周',
    },
    deltas: {
      label: '较上周',
      total_events: { current: 1234, previous: 1000, delta: 234, pct: 23.4 },
      total_alerts: { current: 56, previous: 64, delta: -8, pct: -12.5 },
      pending_alerts: { current: 9, previous: 9, delta: 0, pct: 0 },
      episode_count: { current: 12, previous: 10, delta: 2, pct: 20 },
      high_risk_episodes: { current: 4, previous: 2, delta: 2, pct: 100 },
      dossier_count: { current: 3, previous: 3, delta: 0, pct: 0 },
      credential_count: { current: 28, previous: 20, delta: 8, pct: 40 },
    },
    posture_snapshot_at: when,
    generated_at: when,
    partial_data: true,
    data_warnings: ['分析库 ClickHouse 暂不可用，统计基于主库回退采集'],
    kpis: {
      total_events: 1234,
      total_alerts: 56,
      pending_alerts: 9,
      critical_alerts: 3,
      high_alerts: 11,
      episode_count: 12,
      active_episodes: 7,
      high_risk_episodes: 4,
      dossier_count: 3,
      confirmed_dossiers: 2,
      credential_count: 28,
      canary_hits: 2,
      canary_period_triggered: 1,
      total_nodes: 3,
      online_nodes: 2,
      total_pots: 10,
      running_pots: 8,
      mitre_covered_techniques: 42,
      mitre_total_techniques: 68,
    },
    event_trends: [
      { day: '2026-12-25', count: 140 },
      { day: '2026-12-26', count: 210 },
      { day: '2026-12-27', count: 320 },
    ],
    alert_severity: [
      { label: 'high', count: 11 },
      { label: 'medium', count: 25 },
    ],
    episode_stages: [
      { label: 'recon', count: 5 },
      { label: 'credential_access', count: 7 },
    ],
    service_distribution: [
      { label: 'ssh', count: 680 },
      { label: 'http', count: 420 },
    ],
    top_alerts: [
      {
        id: 'alt-rep-001',
        created_at: when,
        level: 'high',
        status: 'new',
        title: 'SSH 暴力破解高频触发',
        source_ip: '203.0.113.45',
        service: 'ssh',
      },
    ],
    top_episodes: [
      {
        id: 'ep-w14-001',
        source_ip: '203.0.113.45',
        stage: 'credential_access',
        risk_score: 86,
        actor_class: 'interactive_human',
      },
    ],
    top_attackers: [
      {
        source_ip: '203.0.113.45',
        geo: '美国',
        event_count: 312,
      },
    ],
    credentials: [
      {
        event_id: 'evt-cred-001',
        username: 'root',
        password: '••••••••',
        service: 'ssh',
        source_ip: '203.0.113.45',
      },
    ],
    canary_summary: [
      {
        name: '内网数据库配置令牌',
        token_kind: 'env',
        source_node_name: 'edge-01',
        hit_count: 2,
      },
    ],
    recommendations: ['优先封禁高频暴力破解来源 203.0.113.45'],
  };

  await context.route('**/*', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.origin !== origin) return route.abort();
    if (!url.pathname.startsWith('/api/v1/')) return route.continue();

    const apiPath = url.pathname.slice('/api/v1'.length);
    const method = req.method();
    const params = url.searchParams;
    const rawBody = req.postData();
    requests.push({ path: apiPath, method, search: url.search, body: rawBody });

    const roleHeader = await context.cookies().then(() => undefined);
    void roleHeader;

    if (apiPath === '/platform/branding') {
      return route.fulfill({ status: 200, json: { data: brandingFixture } });
    }
    if (apiPath === '/platform/settings' && method === 'GET') {
      return route.fulfill({ status: 200, json: { data: platformSettingsFixture } });
    }
    if (apiPath === '/platform/settings' && method === 'PUT') {
      const payload = rawBody ? JSON.parse(rawBody) : {};
      platformSettingsFixture = { ...platformSettingsFixture, ...payload, revision: platformSettingsFixture.revision + 1 };
      return route.fulfill({ status: 200, json: { data: platformSettingsFixture } });
    }
    if (apiPath === '/alert-channels' && method === 'GET') {
      return route.fulfill({
        status: 200,
        json: {
          data: [
            { id: 'ch-wecom', name: 'SOC 企业微信群', type: 'wecom', enabled: true },
            { id: 'ch-soar', name: 'SOAR 编排中心', type: 'soar', enabled: true },
          ],
        },
      });
    }
    if (apiPath === '/dashboard/summary') {
      return route.fulfill({
        status: 200,
        json: {
          data: {
            server_healthy: true,
            version: summaryVersion,
            online_nodes: 2,
            nodes: 3,
            running_pots: 8,
            pots: 10,
            new_alerts: 2,
            events_24h: 320,
            metrics_available: {
              online_nodes: true,
              nodes: true,
              running_pots: true,
              pots: true,
              new_alerts: true,
              events_24h: true,
            },
          },
        },
      });
    }
    if (apiPath === '/network-domains') {
      const items = multiDomainMode
        ? [{ id: 'dom-corp', name: '办公网段' }, { id: 'dom-dmz', name: 'DMZ 网段' }]
        : [{ id: 'dom-corp', name: '办公网段' }];
      return route.fulfill({ status: 200, json: { data: { items, total: items.length } } });
    }
    if (apiPath === '/pot-services') {
      return route.fulfill({ status: 200, json: { data: { items: [{ code: 'ssh', name: 'SSH 服务' }, { code: 'http', name: 'HTTP 门户' }], total: 2 } } });
    }
    if (apiPath === '/dashboard/trends') {
      return route.fulfill({ status: 200, json: { data: [{ day: '2026-12-27', count: 120 }] } });
    }
    if (apiPath === '/dashboard/top-attackers') {
      return route.fulfill({ status: 200, json: { data: [{ src_ip: '203.0.113.45', count: 80 }] } });
    }
    if (apiPath === '/dashboard/recent-events') {
      return route.fulfill({ status: 200, json: { data: { items: [] } } });
    }
    if (apiPath === '/alerts' || apiPath === '/nodes' || apiPath === '/pots' || apiPath === '/decoys' || apiPath === '/detection-rules') {
      return route.fulfill({ status: 200, json: { data: { items: [], total: 0 } } });
    }

    // Episodes
    if (apiPath === '/episodes' && method === 'GET') {
      if (params.get('page_size') === '1' && params.get('status') === 'active') {
        return route.fulfill({ status: 200, json: { data: { items: [], total: 7, page: 1, page_size: 1 } } });
      }
      if (legacyEpisodesMode) {
        return route.fulfill({
          status: 200,
          json: { data: { items: [sampleEpisode], total: 1, page: 1, page_size: 15 } },
        });
      }
      return route.fulfill({
        status: 200,
        json: {
          data: {
            items: [sampleEpisode],
            total: 12,
            page: 1,
            page_size: 15,
            stage_counts: {
              recon: 3,
              probing: 2,
              credential_access: 4,
              lateral_pivot: 1,
              payload_staging: 2,
            },
            stage_total: 12,
            summary: {
              total: 12,
              high_risk: 4,
              distinct_sources: 7,
              total_targets: 19,
              active_count: 5,
            },
          },
        },
      });
    }
    if (apiPath === '/episodes/ep-w14-001' && method === 'GET') {
      if (legacyEpisodesMode) {
        return route.fulfill({ status: 200, json: { data: { episode: sampleEpisode, dossier: null } } });
      }
      return route.fulfill({
        status: 200,
        json: {
          data: {
            episode: sampleEpisode,
            dossier: {
              id: 'dos-w14-001',
              status: 'confirmed',
              episode_count: 3,
              total_events: 410,
              observed_ips: ['203.0.113.45', '203.0.113.46'],
            },
            timeline: [
              {
                kind: 'event',
                id: 'evt-tl-01',
                ts: earlier,
                event_type: 'ssh.authentication',
                service: 'ssh',
                title: 'SSH 密码登录尝试',
                dst_ip: '10.0.1.12',
                dst_port: 22,
                node_id: 'node-01',
                node_name: '边缘节点-01',
                summary: '尝试使用 root 口令登录',
              },
              {
                kind: 'alert',
                id: 'alt-tl-02',
                ts: when,
                level: 'high',
                service: 'ssh',
                title: '高频暴力破解告警',
                dst_ip: '10.0.1.12',
                dst_port: 22,
                node_id: 'node-01',
                node_name: '边缘节点-01',
                summary: '2 分钟内连续失败 20 次',
              },
            ],
            targets: [
              {
                dst_ip: '10.0.1.12',
                node_id: 'node-01',
                node_name: '边缘节点-01',
                services: ['ssh', 'http'],
                event_count: 95,
                first_seen_at: earlier,
                last_seen_at: when,
              },
            ],
          },
        },
      });
    }

    // Credentials
    if (apiPath === '/credential-resources' && method === 'GET') {
      const includeSensitive = params.get('include_sensitive') === '1';
      const showPlain = !strictComplianceCreds || includeSensitive;
      const reqPage = Number(params.get('page') || 1);
      const reqPageSize = Number(params.get('page_size') || 20);
      const rowID = reqPage === 2 ? 'evt-cred-page2-021' : 'evt-cred-001';
      const rowUser = reqPage === 2 ? 'user-page2-101' : 'admin';
      return route.fulfill({
        status: 200,
        json: {
          data: {
            items: [
              {
                event_id: rowID,
                ts: when,
                src_ip: '203.0.113.45',
                geo: '美国',
                username: rowUser,
                password: showPlain ? 'Sup3rSecret!23' : '••••••••',
                auth_response: showPlain ? 'NTLM-RESP-HEX' : '••••••••',
                mechanism: 'password',
                service_code: params.get('service') || 'ssh',
                service_name: params.get('service') === 'http' ? 'HTTP 门户' : 'SSH 服务',
              },
            ],
            total: credsTotalCount,
            page: reqPage,
            page_size: reqPageSize,
            sensitive_visible: showPlain,
            top_usernames: [{ value: 'admin', count: 14 }],
            // Deliberate duplicate value to verify index-prefixed React keys.
            top_passwords: [
              { value: showPlain ? '123456' : '••••••••', count: 9 },
              { value: showPlain ? '123456' : '••••••••', count: 5 },
            ],
          },
        },
      });
    }

    // Reports (11 locked routes)
    if (apiPath === '/reports/overview' && method === 'GET') {
      return route.fulfill({ status: 200, json: { data: sampleSnapshot } });
    }
    if (apiPath === '/reports' && method === 'GET') {
      return route.fulfill({ status: 200, json: { data: { items: reportsStore, total: reportsStore.length, page: 1, page_size: 15 } } });
    }
    if (apiPath === '/reports' && method === 'POST') {
      const payload = rawBody ? JSON.parse(rawBody) : {};
      const created = {
        ...reportsStore[0],
        id: 'rep-w14-created',
        title: payload.title || '新建安全运营周报',
        period_type: payload.period_type || 'weekly',
        status: 'ready',
        partial_data: false,
        data_warnings: [],
        snapshot: { ...sampleSnapshot, partial_data: false, data_warnings: [] },
      };
      reportsStore.unshift(created);
      return route.fulfill({ status: 201, json: { data: created } });
    }
    if (apiPath.startsWith('/reports/') && apiPath.endsWith('/export') && method === 'GET') {
      const fmt = params.get('format') || 'html';
      if (fmt === 'html') {
        return route.fulfill({
          status: 200,
          headers: {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Disposition': "inline; filename*=UTF-8''%E5%AE%89%E5%85%A8%E8%BF%90%E8%90%A5%E5%91%A8%E6%8A%A5.html",
            'X-Content-Type-Options': 'nosniff',
          },
          body: '<!doctype html><html><body><h1>安全运营报告 HTML 预览</h1><p>203.0.113.45 暴力破解分析</p></body></html>',
        });
      }
      return route.fulfill({
        status: 200,
        headers: {
          'Content-Type': 'application/pdf',
          'Content-Disposition': "attachment; filename*=UTF-8''%E5%AE%89%E5%85%A8%E8%BF%90%E8%90%A5%E5%91%A8%E6%8A%A5.pdf",
        },
        body: '%PDF-1.4\n% fixture\n',
      });
    }
    if (apiPath.startsWith('/reports/') && method === 'GET') {
      const id = decodeURIComponent(apiPath.slice('/reports/'.length));
      const found = reportsStore.find((r) => r.id === id) || reportsStore[0];
      return route.fulfill({ status: 200, json: { data: { ...found, snapshot: found.snapshot || sampleSnapshot } } });
    }
    if (apiPath.startsWith('/reports/') && method === 'DELETE') {
      const id = decodeURIComponent(apiPath.slice('/reports/'.length));
      const idx = reportsStore.findIndex((r) => r.id === id);
      if (idx >= 0) reportsStore.splice(idx, 1);
      return route.fulfill({ status: 200, json: { data: { success: true } } });
    }

    if (apiPath === '/report-schedules' && method === 'GET') {
      const reqPage = Number(params.get('page') || 1);
      const reqPageSize = Number(params.get('page_size') || 20);
      return route.fulfill({ status: 200, json: { data: { items: schedulesStore, total: schedulesStore.length, page: reqPage, page_size: reqPageSize } } });
    }
    if (apiPath === '/report-schedules' && method === 'POST') {
      const payload = rawBody ? JSON.parse(rawBody) : {};
      const created = {
        id: 'sch-w14-002',
        ...payload,
        timezone: payload.timezone || 'Asia/Shanghai',
        last_status: '',
        last_error: '',
        revision: 1,
      };
      schedulesStore.push(created);
      return route.fulfill({ status: 201, json: { data: created } });
    }
    if (apiPath.startsWith('/report-schedules/') && apiPath.endsWith('/run') && method === 'POST') {
      const sched = schedulesStore[0];
      const report = { ...reportsStore[0], id: 'rep-w14-scheduled', title: '定时生成报告', snapshot: sampleSnapshot };
      reportsStore.unshift(report);
      return route.fulfill({ status: 200, json: { data: { schedule: sched, report, notifications_sent: 1, notification_errors: [] } } });
    }
    if (apiPath.startsWith('/report-schedules/') && method === 'PUT') {
      const id = decodeURIComponent(apiPath.slice('/report-schedules/'.length));
      const payload = rawBody ? JSON.parse(rawBody) : {};
      const idx = schedulesStore.findIndex((s) => s.id === id);
      if (idx >= 0) schedulesStore[idx] = { ...schedulesStore[idx], ...payload, revision: (schedulesStore[idx].revision || 1) + 1 };
      return route.fulfill({ status: 200, json: { data: schedulesStore[idx] || payload } });
    }
    if (apiPath.startsWith('/report-schedules/') && method === 'DELETE') {
      return route.fulfill({ status: 200, json: { data: { success: true } } });
    }

    return route.fulfill({ status: 200, json: { data: { items: [], total: 0 } } });
  });

  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on('pageerror', (err) => pageErrors.push(err.message));
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });

  // 1. Verify Requirement #2: Footer redesign + live v1.1.0 overriding stale 0.25.0-ops.20261212
  await page.goto(`${base}/dashboard`);
  const siderFoot = page.locator('.sider-foot');
  await siderFoot.waitFor();
  const footText = await siderFoot.innerText();
  assert.ok(footText.includes('运行正常'), `Expected 运行正常 in .sider-foot, got: ${footText}`);
  assert.ok(footText.includes('v1.1.0'), `Expected v1.1.0 in .sider-foot, got: ${footText}`);
  assert.ok(!footText.includes('0.25.0-ops.20261212'), 'Stale 0.25.0-ops.20261212 leaked into .sider-foot');
  assert.ok(!footText.includes('运行指标已更新'), 'Old cramped status text leaked into .sider-foot');

  const footMetrics = await siderFoot.evaluate((el) => {
    const version = el.querySelector('.sider-version-tag');
    return {
      footHeight: el.getBoundingClientRect().height,
      footOverflow: el.scrollWidth > el.clientWidth + 1,
      versionHeight: version ? version.getBoundingClientRect().height : 0,
    };
  });
  assert.ok(footMetrics.footHeight <= 56, `Footer too tall/wrapped: ${footMetrics.footHeight}`);
  assert.ok(!footMetrics.footOverflow, 'Footer has horizontal overflow');
  assert.ok(footMetrics.versionHeight <= 28, `Version pill wrapped: ${footMetrics.versionHeight}`);

  await siderFoot.hover();
  await page.getByText('版本：v1.1.0', { exact: true }).waitFor();
  await page.getByText('节点在线：2/3 · 蜜罐运行：8/10', { exact: true }).waitFor();
  await page.mouse.move(1, 1);

  // Also test long version string stays crisp without wrapping.
  summaryVersion = '1.1.0-ops.20261227.longhash';
  await page.goto(`${base}/dashboard`);
  await siderFoot.waitFor();
  const longMetrics = await siderFoot.evaluate((el) => ({
    footHeight: el.getBoundingClientRect().height,
    statusOverflow: el.querySelector('.sider-status-text')?.getBoundingClientRect().height || 0,
    versionHeight: el.querySelector('.sider-version-tag')?.getBoundingClientRect().height || 0,
  }));
  assert.ok(longMetrics.footHeight <= 56, 'Long version wrapped .sider-foot');
  assert.ok(longMetrics.versionHeight <= 28, 'Long version wrapped .sider-version-tag');

  // Test explicit custom OEM branding version wins when revision > 1 & non-0.x.
  brandingFixture = { ...brandingFixture, system_version: '2026.9', revision: 2 };
  await page.goto(`${base}/dashboard`);
  await siderFoot.getByText('v2026.9', { exact: true }).waitFor();
  brandingFixture = { ...brandingFixture, system_version: '0.25.0-ops.20261212', revision: 1 };
  summaryVersion = '1.1.0';

  // 2. Verify Requirement #3: Upgraded AttackEpisodesTab
  requests.length = 0;
  await page.goto(`${base}/alerts?tab=episodes`);
  await page.locator('.episode-kpi-strip').waitFor();
  await page.getByText('203.0.113.45').first().waitFor();
  const episodeListCalls = requests.filter((r) => r.method === 'GET' && r.path === '/episodes' && new URLSearchParams(r.search).get('page_size') !== '1');
  assert.equal(episodeListCalls.length, 1, `Expected single /episodes query, got ${episodeListCalls.length}`);
  const kpiText = await page.locator('.episode-kpi-strip').innerText();
  assert.ok(kpiText.includes('12') && kpiText.includes('4') && kpiText.includes('7') && kpiText.includes('19'), `Unexpected KPI strip: ${kpiText}`);

  await page.getByRole('combobox', { name: '风险等级' }).click();
  await page.getByRole('option', { name: '低危 (≤39 分)' }).click();
  await page.waitForTimeout(150);
  assert.ok(requests.some((r) => r.path === '/episodes' && r.search.includes('max_risk=39')), 'Expected max_risk=39 filter request');

  await page.getByRole('combobox', { name: '时间窗' }).click();
  await page.getByRole('option', { name: '近 24 小时' }).click();
  await page.waitForTimeout(150);
  assert.ok(requests.some((r) => r.path === '/episodes' && r.search.includes('window=24h')), 'Expected window=24h filter request');

  await page.getByRole('button', { name: '详情' }).first().click();
  await page.locator('.episode-flow-banner').waitFor();
  await page.locator('.episode-timeline').waitFor();
  await page.getByText('边缘节点-01').first().waitFor();
  await page.getByText('SSH 密码登录尝试').waitFor();
  await page.getByText('高频暴力破解告警').waitFor();
  assert.ok(await page.locator('.episode-timeline-item .risk-tag', { hasText: '高危' }).count() >= 1, 'Expected localized RiskTag 高危 instead of raw high');
  await page.getByRole('button', { name: '详情' }).last().click();
  await page.locator('.episode-timeline-expand').first().waitFor();
  assert.ok(await page.locator('a[href="/events?event_id=evt-tl-01&view=raw"]').count() >= 1, 'Expected timeline event link to /events');
  await page.locator('.episode-stage-pill', { hasText: '凭据尝试' }).click();
  await page.getByRole('button', { name: '显示全部阶段' }).waitFor();
  await page.locator('.arco-drawer-close-icon').click();

  // Verify legacy fallback (no summary/stage_counts/timeline/targets -> shows — instead of 0)
  legacyEpisodesMode = true;
  await page.goto(`${base}/alerts?tab=episodes&episode_id=ep-w14-001`);
  await page.getByText('当前事件暂无可展示的时间线明细').waitFor();
  const stageCountsText = await page.locator('.episode-stage-count').allInnerTexts();
  assert.ok(stageCountsText.every((t) => t.trim() === '—'), `Expected — for stages when stage_counts absent, got: ${stageCountsText.join(',')}`);
  legacyEpisodesMode = false;

  // 3. Verify Requirement #4: Credentials plaintext + duplicate key safety + reveal toggle + >100 server paging + debounce
  credsTotalCount = 125;
  strictComplianceCreds = false;
  await page.goto(`${base}/credentials`);
  await page.getByText('Sup3rSecret!23').waitFor();
  await page.getByText('NTLM-RESP-HEX').waitFor();
  assert.equal(await page.getByRole('button', { name: '点击查看原文' }).count(), 0, 'Should not show reveal button when sensitive_visible=true');
  assert.ok(await page.locator('a[href="/events?event_id=evt-cred-001&view=raw"]').count() >= 1, 'Expected /events?event_id deep link on Credentials');
  assert.ok(await page.getByRole('button', { name: '导出 CSV' }).isEnabled(), 'Expected CSV export enabled');

  // Server-side page 2 check (>100 rows reachable)
  requests.length = 0;
  await page.locator('.arco-pagination-item', { hasText: '2' }).click();
  await page.getByText('user-page2-101').waitFor();
  assert.ok(
    requests.some((r) => r.path === '/credential-resources' && r.search.includes('page=2') && r.search.includes('page_size=20')),
    'Expected server-side page=2&page_size=20 request on Credentials',
  );

  // Service filter check
  await page.getByRole('combobox', { name: '筛选服务' }).click();
  await page.getByRole('option', { name: 'HTTP 门户' }).click();
  await page.waitForTimeout(150);
  assert.ok(requests.some((r) => r.path === '/credential-resources' && r.search.includes('service=http')), 'Expected service=http filter request');

  // Strict compliance reveal + debounced search (must NOT spam include_sensitive=1 per keystroke)
  strictComplianceCreds = true;
  await page.goto(`${base}/credentials`);
  await page.getByRole('button', { name: '点击查看原文' }).first().waitFor();
  await page.getByRole('button', { name: '点击查看原文' }).first().click();
  await page.getByText('Sup3rSecret!23').waitFor();
  assert.ok(requests.some((r) => r.path === '/credential-resources' && r.search.includes('include_sensitive=1')));
  requests.length = 0;
  const searchInput = page.getByPlaceholder('攻击 IP、用户名、密码、认证方式或服务');
  await searchInput.pressSequentially('admin', { delay: 35 });
  await page.waitForTimeout(650);
  const sensitiveSearchHits = requests.filter((r) => r.path === '/credential-resources' && r.search.includes('include_sensitive=1'));
  assert.equal(sensitiveSearchHits.length, 1, `Expected 1 debounced sensitive query after typing 'admin', got ${sensitiveSearchHits.length}`);
  credsTotalCount = 1;

  // Viewer mode on Credentials
  await page.evaluate(() => localStorage.setItem('w14_role', 'viewer'));
  await page.goto(`${base}/credentials`);
  await page.getByText('只读账号已脱敏').first().waitFor();
  assert.equal(await page.getByRole('button', { name: '点击查看原文' }).count(), 0, 'Viewer must never see reveal button');

  // 4. Verify Dashboard collapsed sidebar + /reports entry + CommandPalette /intel?src_ip=
  await page.evaluate(() => localStorage.setItem('w14_role', 'operator'));
  await page.goto(`${base}/dashboard`);
  await page.locator('.overview-kpi-strip').waitFor();
  assert.equal(await page.locator('#desktop-nav').getByText('报告管理', { exact: true }).isVisible(), false, '威胁分析 should NOT auto-expand on /dashboard');
  await page.getByRole('button', { name: '打开全局命令面板' }).click();
  await page.getByLabel('搜索命令、路由、节点、蜜罐或 IP').fill('203.0.113.45');
  await page.getByRole('option', { name: /查来源与情报 · 203\.0\.113\.45/ }).click();
  await page.waitForURL((u) => u.pathname === '/intel' && u.searchParams.get('src_ip') === '203.0.113.45');

  // Navigate to /reports via Dashboard header button
  await page.goto(`${base}/dashboard`);
  await page.getByRole('button', { name: '报告管理' }).click();
  await page.waitForURL(`${base}/reports`);
  await page.locator('.reports-kpi-grid').waitFor();
  await page.getByText('部分数据受限').first().waitFor();
  assert.equal(await page.locator('.reports-quick-bar').getByText('导出包含凭据明文').count(), 0, 'Sensitive export checkbox must NOT sit in quick-generate bar');
  await page.getByText('较上周 ↑ +234 (+23.4%)').waitFor();
  await page.getByText('告警级别分布').waitFor();
  await page.getByText('攻击事件阶段分布').waitFor();
  await page.getByText('被攻击服务分布').waitFor();
  await page.getByText('SSH 暴力破解高频触发').waitFor();
  assert.ok(await page.getByText('导出文件含凭据明文').count() >= 1, 'Expected exportIncludeSensitive checkbox in Report Library toolbar');

  // Custom range with empty strings must keep generate button disabled
  await page.locator('.reports-quick-bar').getByText('自定义区间').click();
  assert.equal(await page.getByRole('button', { name: '立即生成自定义' }).isDisabled(), true, 'Custom range generate must be disabled until start & end are selected');
  await page.locator('.reports-quick-bar').getByText('周报').click();

  await page.getByRole('button', { name: '立即生成周报' }).click();
  await page.locator('iframe.reports-preview-frame').waitFor();
  const sandboxAttr = await page.locator('iframe.reports-preview-frame').getAttribute('sandbox');
  assert.equal(sandboxAttr, '', `Preview iframe must use strict empty sandbox, got: ${sandboxAttr}`);
  assert.ok(await page.locator('.arco-drawer-footer').getByText('下载含凭据明文').count() >= 1, 'Expected exportIncludeSensitive mirrored inside Preview Drawer footer');
  await page.getByText('结构化摘要', { exact: true }).click();
  await page.locator('#report-sec-kpis').waitFor();
  assert.equal(await page.locator('#report-sec-kpis .reports-kpi-card').count(), 6, 'Preview Drawer structured summary must show all 6 KPIs');
  await page.getByText('优先封禁高频暴力破解来源 203.0.113.45').waitFor();
  await page.locator('.arco-drawer-close-icon').click();

  await page.getByRole('button', { name: 'PDF' }).first().click();
  await page.waitForTimeout(200);
  assert.ok(requests.some((r) => r.path.endsWith('/export') && r.search.includes('format=pdf')));

  // Schedules tab CRUD + channel_ids + preserve domain_id when !hasMultiDomain + Run Now
  assert.ok(
    requests.some((r) => r.path === '/report-schedules' && r.search.includes('page=1') && r.search.includes('page_size=20')),
    'Expected paginated GET /report-schedules',
  );
  multiDomainMode = false;
  requests.length = 0;
  await page.getByRole('tab', { name: /定时任务/ }).click();
  await page.getByText('每日安全运营简报').waitFor();
  await page.getByText('推送 1 通道').waitFor();
  await page.getByText('推送异常').waitFor();
  assert.equal(await page.getByText('含凭据明文', { exact: true }).count(), 0, 'Dead schedule include_sensitive badge must be removed');

  // Edit existing schedule while !hasMultiDomain -> must preserve dom-corp
  await page.getByRole('button', { name: '编辑' }).first().click();
  assert.equal(await page.locator('.arco-modal').getByText('包含凭据明文', { exact: true }).count(), 0, 'Dead include_sensitive Switch must be removed from schedule modal');
  assert.equal(await page.getByPlaceholder('例如：每周一安全运营周报').getAttribute('maxlength'), '128', 'Schedule name maxLength must be 128');
  await page.getByRole('button', { name: '保存任务' }).click();
  await page.waitForTimeout(200);
  const putReq = requests.find((r) => r.method === 'PUT' && r.path === '/report-schedules/sch-w14-001');
  assert.ok(putReq && JSON.parse(putReq.body || '{}').network_domain_id === 'dom-corp', 'Editing schedule with !hasMultiDomain must preserve network_domain_id');

  // Create new schedule with channel_ids (SOAR excluded from options)
  await page.getByRole('button', { name: '新建定时任务' }).click();
  await page.getByPlaceholder('例如：每周一安全运营周报').fill('每周一运营周报');
  await page.getByRole('combobox', { name: '推送告警通道' }).click();
  await page.getByRole('option', { name: 'SOC 企业微信群' }).waitFor();
  assert.equal(await page.getByRole('option', { name: /SOAR/ }).count(), 0, 'SOAR channel must be excluded from report schedule notifications');
  await page.getByRole('option', { name: 'SOC 企业微信群' }).click();
  await page.getByPlaceholder('例如：每周一安全运营周报').click();
  await page.getByRole('button', { name: '保存任务' }).click();
  await page.getByText('每周一运营周报').waitFor();
  const postSchedReq = requests.find((r) => r.method === 'POST' && r.path === '/report-schedules');
  assert.ok(postSchedReq && JSON.parse(postSchedReq.body || '{}').channel_ids?.includes('ch-wecom'), 'Expected channel_ids in POST /report-schedules payload');

  await page.getByRole('button', { name: '立即生成' }).first().click();
  await page.locator('iframe.reports-preview-frame').waitFor();
  await page.locator('.arco-drawer-close-icon').click();

  // 375px mobile overflow & card layout check on /reports
  await page.setViewportSize({ width: 375, height: 812 });
  await page.waitForTimeout(200);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'Horizontal overflow on /reports 375px schedules tab');
  await page.getByRole('tab', { name: '报告库' }).click();
  await page.waitForTimeout(200);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'Horizontal overflow on /reports 375px library tab');
  await page.setViewportSize({ width: 1440, height: 920 });

  // Dark mode smoke check
  await page.getByRole('button', { name: '切换主题' }).click();
  const hasOverflowDark = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  assert.ok(!hasOverflowDark, 'Horizontal overflow on /reports in dark mode');

  // Viewer mode on /reports hides mutations
  await page.evaluate(() => localStorage.setItem('w14_role', 'viewer'));
  await page.goto(`${base}/reports`);
  await page.locator('.reports-kpi-grid').waitFor();
  assert.equal(await page.getByRole('button', { name: /立即生成/ }).count(), 0, 'Viewer must not see generate button');
  assert.equal(await page.getByText('导出文件含凭据明文').count(), 0, 'Viewer must not see plaintext opt-in');
  await page.getByRole('tab', { name: /定时任务/ }).click();
  assert.equal(await page.getByRole('button', { name: '新建定时任务' }).count(), 0, 'Viewer must not see create schedule');

  // 5. Verify /platform-config admin guard -> /forbidden (403) and admin OEM screen (keeps 蜜网)
  await page.evaluate(() => localStorage.setItem('w14_role', 'operator'));
  await page.goto(`${base}/platform-config`);
  await page.waitForURL(`${base}/forbidden`);
  await page.getByText('没有访问权限').waitFor();
  await page.getByRole('button', { name: '返回首页' }).waitFor();

  await page.goto(`${base}/forbidden`);
  await page.getByText('当前账号没有执行此操作的权限。').waitFor();

  await page.evaluate(() => localStorage.setItem('w14_role', 'admin'));
  await page.goto(`${base}/platform-config`);
  const sysNameInput = page.getByPlaceholder('例如：企业蜜网平台');
  await sysNameInput.waitFor();
  const platformNameVal = await sysNameInput.inputValue();
  assert.ok(platformNameVal.includes('企业蜜网平台'), `Expected 企业蜜网平台 OEM value, got: ${platformNameVal}`);

  // Ensure all /reports API calls stay strictly within the 11 locked routes
  const reportPaths = requests.filter((r) => r.path.startsWith('/reports') || r.path.startsWith('/report-schedules'));
  assert.ok(reportPaths.length > 0, 'Expected Report Center API requests');
  for (const req of reportPaths) {
    assert.match(
      req.path,
      /^\/(reports(\/overview|\/[^/]+(\/export)?)?|report-schedules(\/[^/]+(\/run)?)?)$/,
      `Unexpected non-contract report API route called: ${req.method} ${req.path}`,
    );
  }

  assert.deepEqual(pageErrors, [], `Page errors detected: ${pageErrors.join(' | ')}`);
  const reactKeyErrors = consoleErrors.filter((line) => line.includes('same key') || line.includes('Warning:'));
  assert.deepEqual(reactKeyErrors, [], `Console React/key warnings detected: ${reactKeyErrors.join(' | ')}`);
  assert.deepEqual(consoleErrors, [], `Console errors detected: ${consoleErrors.join(' | ')}`);

  console.log('smoke-wave14 PASS:', {
    requests: requests.length,
    reportRequests: reportPaths.length,
    pageErrors: 0,
    consoleErrors: 0,
  });
} finally {
  await browser.close();
}
