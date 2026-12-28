import { Suspense, useEffect, useMemo, useState, type ReactNode } from 'react';
import { Avatar, Badge, Breadcrumb, Button, Drawer, Dropdown, Layout, Menu, Message, Space, Tooltip } from '@arco-design/web-react';
import {
  IconBook, IconClose, IconCloud, IconCompass, IconDashboard, IconDesktop, IconExperiment, IconMenu, IconMenuFold, IconMenuUnfold,
  IconMoonFill, IconNotification, IconPlayArrow, IconPoweroff, IconQuestionCircle, IconRobot, IconSafe, IconSearch,
  IconSettings, IconSunFill, IconThunderbolt,
} from '@arco-design/web-react/icon';
import { Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../api';
import { activeEpisodesCountQuery } from '../queries';
import { useAuth, useTheme } from '../store';
import { formatVersionTag, publicExternalURL, resolveDisplayVersion, usePlatformBranding } from '../branding';
import AppErrorBoundary from './AppErrorBoundary';
import BrandLogo from './BrandLogo';
import CommandPalette from './CommandPalette';
import { OnboardingProvider, useOnboarding } from './OnboardingTour';
import { useQuickStartProgress } from './QuickStartChecklist';
import './navigation.css';

type NavItem = {
  key: string;
  label: string;
  adminOnly?: boolean;
  badgeKey?: 'new_alerts' | 'active_episodes';
};

type NavigationGroup = {
  key: string;
  label: string;
  icon: ReactNode;
  pages: NavItem[];
};

const topOverview = { key: '/dashboard', label: '安全总览', icon: <IconDashboard /> };

const groups: NavigationGroup[] = [
  {
    key: 'convergence',
    label: '威胁分析',
    icon: <IconThunderbolt />,
    pages: [
      { key: '/alerts?tab=episodes', label: '攻击事件', badgeKey: 'active_episodes' },
      { key: '/intel?tab=dossiers', label: '攻击者画像' },
      { key: '/intel', label: '来源与情报' },
      { key: '/alerts', label: '告警中心', badgeKey: 'new_alerts' },
      { key: '/alerts?tab=mitre', label: 'ATT&CK 矩阵' },
      { key: '/events', label: '原始日志' },
      { key: '/scanners', label: '扫描记录' },
      { key: '/credentials', label: '捕获凭据' },
      { key: '/reports', label: '报告管理' },
    ],
  },
  {
    key: 'deception',
    label: '蜜罐与防御',
    icon: <IconSafe />,
    pages: [
      { key: '/steering', label: '流量牵引' },
      { key: '/steering?tab=response', label: '封禁与响应' },
      { key: '/pots', label: '蜜罐管理' },
      { key: '/templates', label: '蜜罐模板' },
      { key: '/services', label: '服务目录' },
      { key: '/nodes', label: 'Agent 节点' },
      { key: '/decoys', label: '诱饵管理' },
      { key: '/assets', label: '蜜罐资产' },
    ],
  },
  {
    key: 'governance',
    label: '系统管理',
    icon: <IconRobot />,
    pages: [
      { key: '/ai', label: 'AI 助手' },
      { key: '/detection-rules', label: '检测规则' },
      { key: '/releases', label: 'Agent 升级' },
      { key: '/system', label: '账号与系统' },
      { key: '/platform-config', label: '平台配置', adminOnly: true },
    ],
  },
];

function resolveNavLocation(pathname: string, search: string): {
  activeKey: string;
  groupKey?: string;
  pageLabel?: string;
} {
  const path = pathname.replace(/\/+$/, '') || '/dashboard';
  const params = new URLSearchParams(search);
  const tab = params.get('tab');

  if (path === '/dashboard') {
    return { activeKey: '/dashboard', pageLabel: topOverview.label };
  }
  if (path === '/alerts') {
    const activeKey = tab === 'episodes'
      ? '/alerts?tab=episodes'
      : tab === 'mitre'
        ? '/alerts?tab=mitre'
        : '/alerts';
    const item = groups[0].pages.find((p) => p.key === activeKey);
    return { activeKey, groupKey: 'convergence', pageLabel: item?.label || '告警中心' };
  }
  if (path === '/intel') {
    if (tab === 'dossiers') {
      return { activeKey: '/intel?tab=dossiers', groupKey: 'convergence', pageLabel: '攻击者画像' };
    }
    const intelSubLabels: Record<string, string> = {
      database: '离线情报库',
      iocs: '私有威胁指标',
    };
    return {
      activeKey: '/intel',
      groupKey: 'convergence',
      pageLabel: (tab && intelSubLabels[tab]) || '来源与情报',
    };
  }
  if (path === '/steering') {
    const activeKey = tab === 'response' ? '/steering?tab=response' : '/steering';
    const item = groups[1].pages.find((p) => p.key === activeKey);
    return { activeKey, groupKey: 'deception', pageLabel: item?.label || '流量牵引' };
  }

  for (const group of groups) {
    const match = group.pages.find((p) => p.key === path);
    if (match) {
      return { activeKey: match.key, groupKey: group.key, pageLabel: match.label };
    }
  }
  return { activeKey: path };
}

type NavigationProps = {
  activeKey: string;
  groupKey?: string;
  navigate: (path: string) => void;
  isAdmin: boolean;
  badges: Partial<Record<'new_alerts' | 'active_episodes', number>>;
  collapsed?: boolean;
};

function NavigationMenu({ activeKey, groupKey, navigate, isAdmin, badges, collapsed }: NavigationProps) {
  const [openKeys, setOpenKeys] = useState<string[]>(groupKey ? [groupKey] : []);
  useEffect(() => {
    setOpenKeys(groupKey ? [groupKey] : []);
  }, [activeKey, groupKey]);

  return (
    <Menu
      aria-label="主导航"
      className="console-nav"
      accordion
      levelIndent={26}
      selectedKeys={[activeKey]}
      openKeys={openKeys}
      onClickSubMenu={(_, keys) => setOpenKeys(keys)}
      onClickMenuItem={(key) => navigate(key)}
    >
      <Menu.Item key={topOverview.key} aria-current={activeKey === topOverview.key ? 'page' : undefined}>
        {topOverview.icon}
        <span>{topOverview.label}</span>
      </Menu.Item>
      {groups.map((group) => (
        <Menu.SubMenu key={group.key} title={<>{group.icon}<span>{group.label}</span></>}>
          {group.pages.filter((page) => !page.adminOnly || isAdmin).map((page) => {
            const badgeCount = page.badgeKey ? badges[page.badgeKey] : undefined;
            return (
              <Menu.Item key={page.key} aria-current={activeKey === page.key ? 'page' : undefined}>
                <span className="nav-item-row">
                  <span className="nav-item-label">{page.label}</span>
                  {!collapsed && badgeCount != null && badgeCount > 0 && (
                    <span className={`nav-item-badge${page.badgeKey === 'new_alerts' ? ' is-alert' : ''}`}>
                      {badgeCount > 99 ? '99+' : badgeCount}
                    </span>
                  )}
                </span>
              </Menu.Item>
            );
          })}
        </Menu.SubMenu>
      ))}
    </Menu>
  );
}

function isMacOS() {
  return typeof navigator !== 'undefined' && /mac|iphone|ipad/i.test(navigator.platform || navigator.userAgent);
}

function ConsoleShell() {
  const { pathname, search } = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { user, logout } = useAuth();
  const { mode, toggle } = useTheme();
  const branding = usePlatformBranding().data!;
  const {
    checklistDismissed,
    checklistForcedOpen,
    setChecklistDismissed,
    reopenChecklist,
    startTour,
    setCommandPaletteOpen,
    setShortcutsOpen,
  } = useOnboarding();
  const [siderCollapsed, setSiderCollapsed] = useState(() => window.matchMedia('(max-width: 991px)').matches);
  const [mobileNav, setMobileNav] = useState(false);
  const [guideMenuOpen, setGuideMenuOpen] = useState(false);
  const [realtime, setRealtime] = useState<'connecting' | 'online' | 'offline'>('connecting');
  const summary = useQuery<any>({ queryKey: ['dashboard', 'summary'], queryFn: () => api.get('/dashboard/summary'), refetchInterval: 30_000 });
  const activeEpisodes = useQuery(activeEpisodesCountQuery);

  const role = useMemo(() => ({ admin: '管理员', operator: '运营人员', viewer: '只读用户' }[user?.role || 'viewer']), [user]);
  const resolved = useMemo(() => resolveNavLocation(pathname, search), [pathname, search]);
  const isDashboard = resolved.activeKey === '/dashboard';
  const canViewChecklist = user?.role === 'admin' || user?.role === 'operator';
  const shouldLoadChecklist = canViewChecklist && (
    guideMenuOpen || checklistForcedOpen || (isDashboard && !checklistDismissed)
  );
  const checklistProgress = useQuickStartProgress({ enabled: shouldLoadChecklist });
  const group = groups.find((entry) => entry.key === resolved.groupKey && !isDashboard);
  const displayedVersion = resolveDisplayVersion(branding, summary.data?.version);
  const fullVersionTag = formatVersionTag(displayedVersion);
  const data = summary.isError ? undefined : summary.data;
  const metric = (key: string) => (data?.metrics_available?.[key] === false ? undefined : data?.[key]);
  const badges = useMemo(() => ({
    new_alerts: typeof metric('new_alerts') === 'number' ? Number(metric('new_alerts')) : undefined,
    active_episodes: !activeEpisodes.isError && typeof activeEpisodes.data?.total === 'number' ? activeEpisodes.data.total : undefined,
  }), [data, activeEpisodes.isError, activeEpisodes.data?.total]);

  const checklistHidden = !canViewChecklist || (!checklistForcedOpen && (checklistDismissed || checklistProgress.allComplete));
  const hasChecklistProgress = checklistProgress.resolvedCount === checklistProgress.totalSteps
    || (shouldLoadChecklist && checklistProgress.isSettled);
  const checklistPillText = !canViewChecklist || !hasChecklistProgress
    ? ''
    : `${checklistProgress.doneCount}/${checklistProgress.totalSteps}`;

  const menuProps = {
    activeKey: resolved.activeKey,
    groupKey: resolved.groupKey,
    isAdmin: user?.role === 'admin',
    badges,
  };
  const website = publicExternalURL(branding.official_website_url);
  const documentation = publicExternalURL(branding.product_documentation_url);
  const status = summary.isPending ? 'processing'
    : data?.server_healthy === false || Object.values(data?.metrics_available ?? {}).includes(false) ? 'warning'
    : data?.server_healthy === true ? 'success' : 'default';
  const statusText = {
    processing: '读取中', warning: '部分待关注', success: '运行正常', default: '状态未知',
  }[status];
  const nodeSummary = `${metric('online_nodes') ?? '—'}/${metric('nodes') ?? '—'}`;
  const potSummary = `${metric('running_pots') ?? '—'}/${metric('pots') ?? '—'}`;
  const siderFooterTooltip = (
    <div style={{ display: 'grid', gap: 2, fontSize: 12 }}>
      <div>平台状态：{statusText}</div>
      <div>版本：{fullVersionTag || (summary.isPending ? '读取中' : '未提供')}</div>
      <div>节点在线：{nodeSummary} · 蜜罐运行：{potSummary}</div>
    </div>
  );

  useEffect(() => {
    const token = localStorage.getItem('honeynet_token');
    if (!token) return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const WS_INVALIDATE_COALESCE_MS = 750;
    const WS_SUMMARY_INTERVAL_MS = 2_000;
    const WS_RECONNECT_BASE_MS = 1_000;
    const WS_RECONNECT_MAX_MS = 30_000;
    let ws: WebSocket | undefined;
    let retry: number | undefined;
    let stopped = false;
    let reconnectAttempt = 0;
    let nextSummary = 0;
    let flushTimer: number | undefined;
    let summaryTimer: number | undefined;
    const pendingKeys = new Set<string>();
    const pendingSummaryKeys = new Set<string>();

    const flushSummary = () => {
      summaryTimer = undefined;
      if (stopped || document.hidden || pendingSummaryKeys.size === 0) return;
      nextSummary = performance.now() + WS_SUMMARY_INTERVAL_MS;
      const keys = Array.from(pendingSummaryKeys);
      pendingSummaryKeys.clear();
      for (const key of keys) {
        void queryClient.invalidateQueries({ queryKey: [key] }, { cancelRefetch: false });
      }
    };

    const scheduleSummary = () => {
      if (stopped || document.hidden || pendingSummaryKeys.size === 0 || summaryTimer !== undefined) return;
      const wait = nextSummary - performance.now();
      if (wait <= 0) flushSummary();
      else summaryTimer = window.setTimeout(flushSummary, wait);
    };

    const flushInvalidations = () => {
      flushTimer = undefined;
      if (stopped || document.hidden) return;
      if (pendingKeys.size > 0) {
        const keys = Array.from(pendingKeys);
        pendingKeys.clear();
        for (const key of keys) {
          void queryClient.invalidateQueries({ queryKey: [key] }, { cancelRefetch: false });
        }
      }
      scheduleSummary();
    };

    const queueInvalidation = (keys: string[]) => {
      for (const key of keys) pendingKeys.add(key);
      if (document.hidden || flushTimer !== undefined) return;
      flushTimer = window.setTimeout(flushInvalidations, WS_INVALIDATE_COALESCE_MS);
    };

    const queueSummary = (includeOperations: boolean) => {
      pendingSummaryKeys.add('dashboard');
      if (includeOperations) pendingSummaryKeys.add('operations');
      if (document.hidden) return;
      scheduleSummary();
    };

    const onVisibilityChange = () => {
      if (document.hidden || stopped) return;
      if (flushTimer !== undefined) {
        window.clearTimeout(flushTimer);
        flushTimer = undefined;
      }
      if (summaryTimer !== undefined) {
        window.clearTimeout(summaryTimer);
        summaryTimer = undefined;
      }
      if (pendingKeys.size > 0 || pendingSummaryKeys.size > 0) {
        flushInvalidations();
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    const connect = () => {
      setRealtime('connecting');
      ws = new WebSocket(`${proto}//${window.location.host}/api/v1/ws`, token);
      ws.onopen = () => {
        if (stopped) return;
        reconnectAttempt = 0;
        setRealtime('online');
      };
      ws.onmessage = (event) => {
        if (stopped) return;
        let message: any;
        try { message = JSON.parse(event.data); } catch { return; }
        const keys: string[] = [];
        if (message.type === 'alert.new') {
          Message.warning(`新告警：${message.payload.title}`);
          keys.push('alerts');
        }
        if (message.type === 'event.new') keys.push('events');
        if (['node.status', 'node.capabilities', 'sense.status', 'node.pots', 'pot.desired', 'node.darkip'].includes(message.type)) keys.push('nodes');
        if (['pot.status', 'pot.desired', 'node.pots'].includes(message.type)) keys.push('pots');
        if (message.type === 'decoy.status' || message.type === 'decoy.hit') keys.push('decoys');
        if (message.type === 'canary.triggered') {
          const srcName = message.payload?.source_node_name || message.payload?.source_node_id || '未知节点';
          const attacker = message.payload?.attacker_ip || '';
          Message.warning(`追踪令牌命中：泄露源 ${srcName}${attacker ? ` · 来源 ${attacker}` : ''}`);
          keys.push('decoys', 'canary', 'events', 'alerts');
        }
        if (message.type === 'upgrade.status') keys.push('upgrade-rollouts');
        if (message.type === 'domain.updated') {
          keys.push('network-domains', 'nodes', 'steering');
        }
        if (['steering.status', 'steering.lease', 'steering.receipt', 'node.darkip', 'bgp.status', 'response.lease', 'response.receipt'].includes(message.type)) {
          keys.push('steering', 'response-leases');
          if (message.type === 'steering.receipt') keys.push('nodes');
        }
        if (message.type === 'episode.updated') {
          keys.push('episodes');
        }
        if (message.type === 'dossier.confirmed') {
          const ips = Array.isArray(message.payload?.observed_ips) ? message.payload.observed_ips[0] : '';
          Message.warning(`已确认跨 IP 攻击者关联${ips ? `：${ips}` : ''}`);
          keys.push('dossiers', 'episodes');
        }
        if (message.type === 'proposal.updated') {
          keys.push('proposals');
        }
        if (keys.length > 0) queueInvalidation(keys);
        const includeOperations = ['node.status', 'node.pots', 'pot.status', 'pot.desired', 'decoy.status', 'canary.triggered', 'episode.updated', 'dossier.confirmed', 'response.lease'].includes(message.type);
        queueSummary(includeOperations);
      };
      ws.onclose = () => {
        if (stopped) return;
        setRealtime('offline');
        const exp = Math.min(WS_RECONNECT_MAX_MS, WS_RECONNECT_BASE_MS * (2 ** reconnectAttempt));
        const jitter = exp * 0.2 * Math.random();
        const delay = Math.min(WS_RECONNECT_MAX_MS, Math.round(exp + jitter));
        reconnectAttempt += 1;
        retry = window.setTimeout(connect, delay);
      };
    };
    connect();
    return () => {
      stopped = true;
      document.removeEventListener('visibilitychange', onVisibilityChange);
      window.clearTimeout(retry);
      window.clearTimeout(flushTimer);
      window.clearTimeout(summaryTimer);
      ws?.close();
    };
  }, [queryClient]);

  const guideMenu = (
    <Menu
      onClickMenuItem={(key) => {
        if (key === 'tour') startTour(0);
        if (key === 'checklist') {
          if (checklistHidden) {
            reopenChecklist();
            if (!isDashboard) navigate('/dashboard');
          } else {
            setChecklistDismissed(true);
          }
        }
        if (key === 'docs') {
          if (documentation) window.open(documentation, '_blank', 'noopener,noreferrer');
          else Message.info('尚未在平台配置中设置产品文档链接');
        }
        if (key === 'shortcuts') setShortcutsOpen(true);
      }}
    >
      <Menu.Item key="tour">
        <IconPlayArrow /> 功能导览
      </Menu.Item>
      {canViewChecklist && (
        <Menu.Item key="checklist">
          <IconCompass /> {checklistHidden ? '显示上线清单' : '隐藏上线清单'}
          {checklistPillText && <span className={`guide-menu-pill${checklistProgress.allComplete ? ' is-done' : ''}`}>{checklistPillText}</span>}
        </Menu.Item>
      )}
      <Menu.Item key="docs">
        <IconBook /> 操作手册
      </Menu.Item>
      <Menu.Item key="shortcuts">
        <IconSearch /> 快捷键说明
      </Menu.Item>
    </Menu>
  );

  const accountMenu = (
    <Menu
      onClickMenuItem={(key) => {
        if (key === 'logout') {
          void api.post('/auth/logout').catch(() => undefined).finally(() => { logout(); navigate('/login'); });
        }
        if (key === 'system') navigate('/system');
        if (key === 'platform-config') navigate('/platform-config');
      }}
    >
      <div className="account-menu-meta">
        <strong>{user?.display_name || user?.username}</strong>
        <span>{role}权限</span>
      </div>
      <Menu.Item key="system"><IconSettings />账号与系统</Menu.Item>
      {menuProps.isAdmin && <Menu.Item key="platform-config"><IconSettings />平台配置</Menu.Item>}
      <Menu.Item key="logout"><IconPoweroff />退出登录</Menu.Item>
    </Menu>
  );

  return (
    <Layout className="app-layout">
      <Layout.Sider
        className="app-sider"
        width={220}
        collapsedWidth={64}
        collapsible
        collapsed={siderCollapsed}
        breakpoint="lg"
        trigger={null}
        onCollapse={(next) => setSiderCollapsed(next)}
      >
        <div className="brand">
          <BrandLogo src={branding.system_logo_url} alt={`${branding.system_name} Logo`} className="brand-mark" />
          <div className="brand-copy"><strong title={branding.system_name}>{branding.system_name}</strong><span>欺骗防御平台</span></div>
        </div>
        <nav id="desktop-nav" className="menu-scroll" data-tour="sidebar-nav">
          <NavigationMenu {...menuProps} collapsed={siderCollapsed} navigate={navigate} />
        </nav>
        <Tooltip position="top" content={siderFooterTooltip}>
          <div className="sider-foot" role="status" aria-label={`平台状态：${statusText}${fullVersionTag ? `，版本 ${fullVersionTag}` : ''}`}>
            <span className="sider-status">
              <Badge status={status} />
              <span className="sider-status-text">{statusText}</span>
            </span>
            <span className="sider-version-tag">
              {fullVersionTag || (summary.isPending ? '…' : '—')}
            </span>
          </div>
        </Tooltip>
      </Layout.Sider>
      <Layout className="app-main">
        <Layout.Header className="app-header">
          <Button className="mobile-nav-trigger" aria-label="打开导航" aria-expanded={mobileNav} type="text" shape="circle" icon={<IconMenu />} onClick={() => setMobileNav(true)} />
          <Button
            className="desktop-nav-trigger"
            aria-label={siderCollapsed ? '展开导航' : '收起导航'}
            aria-expanded={!siderCollapsed}
            aria-controls="desktop-nav"
            type="text"
            shape="circle"
            icon={siderCollapsed ? <IconMenuUnfold /> : <IconMenuFold />}
            onClick={() => setSiderCollapsed(!siderCollapsed)}
          />
          {!isDashboard && (
            <div className="header-location">
              <Breadcrumb>
                {group && <Breadcrumb.Item>{group.label}</Breadcrumb.Item>}
                <Breadcrumb.Item>{resolved.pageLabel ?? branding.system_name}</Breadcrumb.Item>
              </Breadcrumb>
            </div>
          )}
          <div className="header-actions">
            <div className="runtime-indicator"><IconCloud /><span>节点</span><b>{metric('online_nodes') ?? '—'}/{metric('nodes') ?? '—'}</b></div>
            <div className="runtime-indicator"><IconExperiment /><span>蜜罐</span><b>{metric('running_pots') ?? '—'}/{metric('pots') ?? '—'}</b></div>
            <button
              type="button"
              className="cmdk-trigger-btn"
              data-tour="cmdk-trigger"
              aria-label="打开全局命令面板"
              onClick={() => setCommandPaletteOpen(true)}
            >
              <IconSearch aria-hidden="true" />
              <span className="cmdk-trigger-text">快速跳转 / 查 IP</span>
              <kbd>{isMacOS() ? '⌘K' : 'Ctrl+K'}</kbd>
            </button>
            <Dropdown
              droplist={guideMenu}
              position="br"
              trigger="click"
              popupVisible={guideMenuOpen}
              onVisibleChange={setGuideMenuOpen}
            >
              <button type="button" className="guide-trigger-btn" aria-label="打开新手引导菜单">
                <IconQuestionCircle aria-hidden="true" />
                <span className="guide-trigger-label">新手引导</span>
                {checklistHidden && checklistPillText && (
                  <span className={`guide-pill-count${checklistProgress.allComplete ? ' is-done' : ''}`}>
                    {checklistPillText}
                  </span>
                )}
              </button>
            </Dropdown>
            <Button size="small" className="screen-shortcut-btn" icon={<IconDesktop />} onClick={() => navigate('/screen')}>
              监控大屏
            </Button>
            <Tooltip content={mode === 'light' ? '切换暗黑主题' : '切换亮色主题'}>
              <Button aria-label="切换主题" type="text" shape="circle" icon={mode === 'light' ? <IconMoonFill /> : <IconSunFill />} onClick={toggle} />
            </Tooltip>
            <Tooltip content={`实时通道：${realtime === 'online' ? '已连接' : realtime === 'connecting' ? '连接中' : '正在重连'}`}>
              <span className="realtime-pill" aria-label={`实时通道${realtime === 'online' ? '已连接' : realtime === 'connecting' ? '连接中' : '正在重连'}`}>
                <Badge status={realtime === 'online' ? 'success' : realtime === 'connecting' ? 'processing' : 'warning'} />
              </span>
            </Tooltip>
            <Tooltip content={metric('new_alerts') == null ? '待确认告警数量未知' : '告警中心'}>
              <span className="header-bell-wrap">
                <Badge count={metric('new_alerts')} maxCount={99} offset={[-4, 4]}>
                  <Button aria-label="告警中心" type="text" shape="circle" icon={<IconNotification />} onClick={() => navigate('/alerts')} />
                </Badge>
              </span>
            </Tooltip>
            <Dropdown droplist={accountMenu} position="br" trigger="click">
              <button className="account-trigger" aria-label={`账号菜单，${user?.display_name || user?.username}，${role}`}>
                <Avatar size={30}>{user?.username.slice(0, 1).toUpperCase()}</Avatar>
                <span>{user?.display_name || user?.username}</span>
              </button>
            </Dropdown>
          </div>
        </Layout.Header>
        <Layout.Content className="app-content">
          <AppErrorBoundary key={pathname} resetKey={pathname} onNavigateHome={() => navigate('/dashboard')}>
            <Suspense fallback={<div className="route-loading" role="status" aria-live="polite"><span className="route-loading-spinner" aria-hidden="true" /><span>正在加载…</span></div>}>
              <Outlet />
            </Suspense>
          </AppErrorBoundary>
        </Layout.Content>
        <Layout.Footer className="app-footer">
          <div className="app-footer-brand"><BrandLogo src={branding.company_logo_url} alt="公司 Logo" kind="company" className="footer-company-logo" /><span>{branding.copyright}</span></div>
          <Space wrap size={14}>
            {branding.customer_service_phone && <a href={`tel:${branding.customer_service_phone}`}>{branding.customer_service_phone}</a>}
            {branding.customer_service_email && <a href={`mailto:${branding.customer_service_email}`}>{branding.customer_service_email}</a>}
            {website && <a href={website} target="_blank" rel="noreferrer">官方网站</a>}
            {documentation && <a href={documentation} target="_blank" rel="noreferrer">产品文档</a>}
          </Space>
        </Layout.Footer>
        <Drawer
          className="mobile-nav-drawer" width={280} placement="left" title={`${branding.system_name} 导航`}
          visible={mobileNav} maskClosable focusLock autoFocus unmountOnExit onCancel={() => setMobileNav(false)} footer={null}
          closeIcon={<Button type="text" shape="circle" aria-label="关闭导航" icon={<IconClose />} />}
        >
          <NavigationMenu {...menuProps} navigate={(target) => { setMobileNav(false); navigate(target); }} />
        </Drawer>
        <CommandPalette />
      </Layout>
    </Layout>
  );
}

export default function ConsoleLayout() {
  return (
    <OnboardingProvider>
      <ConsoleShell />
    </OnboardingProvider>
  );
}
