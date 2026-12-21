import { Suspense, useEffect, useMemo, useState, type ReactNode } from 'react';
import { Avatar, Badge, Breadcrumb, Button, Drawer, Dropdown, Layout, Menu, Message, Space, Tag, Tooltip, Typography } from '@arco-design/web-react';
import {
  IconClose, IconCloud, IconDashboard, IconExperiment, IconMenu, IconMenuFold, IconMenuUnfold, IconMoonFill,
  IconNotification, IconPoweroff, IconSafe, IconSearch, IconSettings, IconSunFill,
} from '@arco-design/web-react/icon';
import { Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../api';
import { useAuth, useTheme } from '../store';
import { publicExternalURL, usePlatformBranding } from '../branding';
import BrandLogo from './BrandLogo';
import './navigation.css';

const primaryPages = [
  { path: '/dashboard', label: '概览', icon: <IconDashboard /> },
  { path: '/alerts', label: '告警', icon: <IconNotification /> },
];

type NavigationGroup = {
  key: string;
  label: string;
  icon: ReactNode;
  pages: { path: string; label: string; adminOnly?: boolean }[];
};

const groups: NavigationGroup[] = [
  {
    key: 'investigation', label: '调查', icon: <IconSearch />,
    pages: [
      { path: '/events', label: '攻击事件' },
      { path: '/intel', label: '攻击来源' },
      { path: '/scanners', label: '扫描感知' },
      { path: '/credentials', label: '账号资源' },
      { path: '/ai', label: 'AI 研判' },
    ],
  },
  {
    key: 'honeynet', label: '蜜网', icon: <IconSafe />,
    pages: [
      { path: '/nodes', label: '节点管理' },
      { path: '/pots', label: '蜜罐实例' },
      { path: '/steering', label: '流量牵引' },
      { path: '/decoys', label: '蜜饵管理' },
      { path: '/assets', label: '资产视图' },
      { path: '/services', label: '服务管理' },
      { path: '/templates', label: 'Web 模板' },
    ],
  },
  {
    key: 'settings', label: '设置', icon: <IconSettings />,
    pages: [
      { path: '/detection-rules', label: '检测规则' },
      { path: '/releases', label: 'Agent 升级' },
      { path: '/system', label: '账号与系统' },
      { path: '/platform-config', label: '平台配置', adminOnly: true },
    ],
  },
];

type NavigationProps = {
  path: string;
  groupKey?: string;
  navigate: (path: string) => void;
  isAdmin: boolean;
};

function NavigationMenu({ path, groupKey, navigate, isAdmin }: NavigationProps) {
  const [openKeys, setOpenKeys] = useState(groupKey ? [groupKey] : []);
  useEffect(() => {
    setOpenKeys(groupKey ? [groupKey] : []);
  }, [path, groupKey]);

  return <Menu
    aria-label="主导航"
    className="console-nav"
    accordion
    levelIndent={28}
    selectedKeys={[path]}
    openKeys={openKeys}
    onClickSubMenu={(_, keys) => setOpenKeys(keys)}
    onClickMenuItem={(key) => navigate(key)}
  >
    {primaryPages.map((page) =>
      <Menu.Item key={page.path} aria-current={path === page.path ? 'page' : undefined}>{page.icon}{page.label}</Menu.Item>
    )}
    {groups.map((group) =>
      <Menu.SubMenu key={group.key} title={<>{group.icon}{group.label}</>}>
        {group.pages.filter((page) => !page.adminOnly || isAdmin).map((page) =>
          <Menu.Item key={page.path} aria-current={path === page.path ? 'page' : undefined}>{page.label}</Menu.Item>
        )}
      </Menu.SubMenu>
    )}
  </Menu>;
}

export default function ConsoleLayout() {
  const { pathname } = useLocation();
  const path = pathname.replace(/\/+$/, '');
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { user, logout } = useAuth();
  const { mode, toggle } = useTheme();
  const branding = usePlatformBranding().data!;
  const [siderCollapsed, setSiderCollapsed] = useState(() => window.matchMedia('(max-width: 991px)').matches);
  const [mobileNav, setMobileNav] = useState(false);
  const [realtime, setRealtime] = useState<'connecting' | 'online' | 'offline'>('connecting');
  const summary = useQuery<any>({ queryKey: ['dashboard', 'summary'], queryFn: () => api.get('/dashboard/summary'), refetchInterval: 30_000 });
  const role = useMemo(() => ({ admin: '管理员', operator: '运营', viewer: '只读' }[user?.role || 'viewer']), [user]);
  const group = groups.find((entry) => entry.pages.some((page) => page.path === path));
  const page = (group?.pages ?? primaryPages).find((entry) => entry.path === path);
  const menuProps = { path, groupKey: group?.key, isAdmin: user?.role === 'admin' };
  const website = publicExternalURL(branding.official_website_url);
  const documentation = publicExternalURL(branding.product_documentation_url);
  const displayedVersion = branding.system_version || summary.data?.version || '';
  const data = summary.isError ? undefined : summary.data;
  const metric = (key: string) => data?.metrics_available?.[key] === false ? undefined : data?.[key];
  const status = summary.isPending ? 'processing'
    : data?.server_healthy === false || Object.values(data?.metrics_available ?? {}).includes(false) ? 'warning'
    : data?.server_healthy === true ? 'success' : 'default';
  const statusText = {
    processing: '正在读取指标', warning: '部分指标缺失', success: '运行指标已更新', default: '运行指标暂不可用',
  }[status];

  useEffect(() => {
    const token = localStorage.getItem('honeynet_token');
    if (!token) return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    let ws: WebSocket | undefined;
    let retry: number | undefined;
    let stopped = false;
    // Keep the leading update responsive and coalesce the tail of a burst.
    // Fleet heartbeats and individual events must not fan out into full scans.
    let nextSummary = 0;
    let summaryTimer: number | undefined;
    let postureChanged = false;
    const refreshSummary = () => {
      summaryTimer = undefined;
      nextSummary = performance.now() + 2_000;
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] }, { cancelRefetch: false });
      if (postureChanged) void queryClient.invalidateQueries({ queryKey: ['operations'] }, { cancelRefetch: false });
      postureChanged = false;
    };
    const connect = () => {
      setRealtime('connecting');
      ws = new WebSocket(`${proto}//${window.location.host}/api/v1/ws`, token);
      ws.onopen = () => { if (!stopped) setRealtime('online'); };
      ws.onmessage = (event) => {
        if (stopped) return;
        let message: any;
        try { message = JSON.parse(event.data); } catch { return; }
        if (message.type === 'alert.new') {
          Message.warning(`新告警：${message.payload.title}`);
          queryClient.invalidateQueries({ queryKey: ['alerts'] });
        }
        if (message.type === 'event.new') queryClient.invalidateQueries({ queryKey: ['events'] });
        if (['node.status', 'node.capabilities', 'sense.status', 'node.pots', 'pot.desired', 'node.darkip'].includes(message.type)) queryClient.invalidateQueries({ queryKey: ['nodes'] });
        if (['pot.status', 'pot.desired', 'node.pots'].includes(message.type)) queryClient.invalidateQueries({ queryKey: ['pots'] });
        if (message.type === 'decoy.status' || message.type === 'decoy.hit') queryClient.invalidateQueries({ queryKey: ['decoys'] });
        if (message.type === 'canary.triggered') {
          const srcName = message.payload?.source_node_name || message.payload?.source_node_id || '未知节点';
          const attacker = message.payload?.attacker_ip || '';
          Message.warning(`染色蜜饵命中：失陷源 ${srcName}${attacker ? ` · 跳板 ${attacker}` : ''}`);
          queryClient.invalidateQueries({ queryKey: ['decoys'] });
          queryClient.invalidateQueries({ queryKey: ['canary'] });
          queryClient.invalidateQueries({ queryKey: ['events'] });
          queryClient.invalidateQueries({ queryKey: ['alerts'] });
        }
        if (message.type === 'upgrade.status') queryClient.invalidateQueries({ queryKey: ['upgrade-rollouts'] });
        if (message.type === 'domain.updated') {
          queryClient.invalidateQueries({ queryKey: ['network-domains'] });
          queryClient.invalidateQueries({ queryKey: ['nodes'] });
          queryClient.invalidateQueries({ queryKey: ['steering'] });
        }
        if (['steering.status', 'steering.lease', 'node.darkip', 'bgp.status'].includes(message.type)) {
          queryClient.invalidateQueries({ queryKey: ['steering'] });
        }
        postureChanged ||= ['node.status', 'node.pots', 'pot.status', 'pot.desired', 'decoy.status', 'canary.triggered'].includes(message.type);
        if (summaryTimer === undefined) {
          const wait = nextSummary - performance.now();
          if (wait <= 0) refreshSummary();
          else summaryTimer = window.setTimeout(refreshSummary, wait);
        }
      };
      ws.onclose = () => {
        if (stopped) return;
        setRealtime('offline');
        retry = window.setTimeout(connect, 3000);
      };
    };
    connect();
    return () => {
      stopped = true;
      clearTimeout(retry);
      clearTimeout(summaryTimer);
      ws?.close();
    };
  }, [queryClient]);

  const accountMenu = <Menu onClickMenuItem={(key) => {
    if (key === 'logout') { void api.post('/auth/logout').catch(() => undefined).finally(() => { logout(); navigate('/login'); }); }
    if (key === 'system') navigate('/system');
    if (key === 'platform-config') navigate('/platform-config');
  }}>
    <Menu.Item key="system"><IconSettings />账号与系统</Menu.Item>
    {menuProps.isAdmin && <Menu.Item key="platform-config"><IconSettings />平台配置</Menu.Item>}
    <Menu.Item key="logout"><IconPoweroff />退出登录</Menu.Item>
  </Menu>;

  return <Layout className="app-layout">
    <Layout.Sider
      className="app-sider"
      width={210}
      collapsedWidth={64}
      collapsible
      collapsed={siderCollapsed}
      breakpoint="lg"
      trigger={null}
      onCollapse={(next) => setSiderCollapsed(next)}
    >
      <div className="brand">
        <BrandLogo src={branding.system_logo_url} alt={`${branding.system_name} Logo`} className="brand-mark" />
        <div className="brand-copy"><strong title={branding.system_name}>{branding.system_name}</strong><span>威胁捕捉与诱骗系统</span></div>
      </div>
      <nav id="desktop-nav" className="menu-scroll"><NavigationMenu {...menuProps} navigate={navigate} /></nav>
      <div className="sider-foot" title={statusText} role="status">
        <Badge status={status} text={statusText} />
        <Typography.Text type="secondary">{displayedVersion ? `${/^v/i.test(displayedVersion) ? '' : 'v'}${displayedVersion}` : summary.isPending ? '版本读取中' : '版本未知'}</Typography.Text>
      </div>
    </Layout.Sider>
    <Layout className="app-main">
      <Layout.Header className="app-header">
        <Button className="mobile-nav-trigger" aria-label="打开导航" aria-expanded={mobileNav} type="text" shape="circle" icon={<IconMenu />} onClick={() => setMobileNav(true)} />
        <Button className="desktop-nav-trigger" aria-label={siderCollapsed ? '展开导航' : '收起导航'} aria-expanded={!siderCollapsed} aria-controls="desktop-nav"
          type="text" shape="circle" icon={siderCollapsed ? <IconMenuUnfold /> : <IconMenuFold />} onClick={() => setSiderCollapsed(!siderCollapsed)} />
        <div className="header-location">
          <Breadcrumb>
            {group && <Breadcrumb.Item>{group.label}</Breadcrumb.Item>}
            <Breadcrumb.Item>{page?.label ?? branding.system_name}</Breadcrumb.Item>
          </Breadcrumb>
        </div>
        <div className="header-actions">
          {path !== '/dashboard' && <>
            <div className="runtime-indicator"><IconCloud /><span>节点</span><b>{metric('online_nodes') ?? '—'}/{metric('nodes') ?? '—'}</b></div>
            <div className="runtime-indicator"><IconExperiment /><span>蜜罐</span><b>{metric('running_pots') ?? '—'}/{metric('pots') ?? '—'}</b></div>
          </>}
          <Tooltip content={mode === 'light' ? '切换暗黑主题' : '切换亮色主题'}><Button aria-label="切换主题" type="text" shape="circle" icon={mode === 'light' ? <IconMoonFill /> : <IconSunFill />} onClick={toggle} /></Tooltip>
          <Tooltip content={`实时通道：${realtime === 'online' ? '已连接' : realtime === 'connecting' ? '连接中' : '正在重连'}`}><Badge status={realtime === 'online' ? 'success' : realtime === 'connecting' ? 'processing' : 'warning'} /></Tooltip>
          <Tooltip content={metric('new_alerts') == null ? '待确认告警数量未知' : '告警中心'}><Badge count={metric('new_alerts')} maxCount={99}><Button aria-label="告警中心" type="text" shape="circle" icon={<IconNotification />} onClick={() => navigate('/alerts')} /></Badge></Tooltip>
          <Tag color="arcoblue">{role}</Tag>
          <Dropdown droplist={accountMenu} position="br" trigger="click">
            <button className="account-trigger" aria-label={`账号菜单，${user?.display_name || user?.username}，${role}`}><Avatar size={30}>{user?.username.slice(0, 1).toUpperCase()}</Avatar><span>{user?.display_name || user?.username}</span></button>
          </Dropdown>
        </div>
      </Layout.Header>
      <Layout.Content className="app-content">
        <Suspense fallback={<Typography.Text type="secondary" role="status">正在加载…</Typography.Text>}><Outlet /></Suspense>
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
    </Layout>
  </Layout>;
}
