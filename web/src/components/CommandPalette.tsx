import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  IconApps,
  IconArrowRight,
  IconCloud,
  IconCompass,
  IconDashboard,
  IconDesktop,
  IconExperiment,
  IconFile,
  IconMoonFill,
  IconPlayArrow,
  IconRobot,
  IconSafe,
  IconSearch,
  IconSettings,
  IconSunFill,
  IconThunderbolt,
} from '@arco-design/web-react/icon';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api } from '../api';
import { useAuth, useTheme } from '../store';
import { useOnboarding } from './OnboardingTour';
import './onboarding.css';

type CommandItem = {
  id: string;
  group: string;
  title: string;
  subtitle: string;
  keywords: string;
  meta?: string;
  icon: ReactNode;
  onSelect: () => void;
};

type NodeBrief = { id: string; name?: string; hostname?: string; ip?: string; public_ip?: string; status?: string };
type PotBrief = { id: string; name?: string; service_code?: string; actual_status?: string; listen_port?: number };

function isValidIPv4(value: string) {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
}

function isIPLike(raw: string) {
  const q = raw.trim();
  if (!q || q.includes(' ')) return false;
  if (isValidIPv4(q)) return true;
  if (q.includes(':') && /^[0-9a-fA-F:]+$/.test(q) && q.split(':').length >= 3) return true;
  return false;
}

function fuzzyScore(rawQuery: string, haystack: string): number {
  const query = rawQuery.trim().toLowerCase();
  if (!query) return 1;
  const text = haystack.toLowerCase();
  if (text === query) return 1000;
  if (text.startsWith(query)) return 700;
  const directIdx = text.indexOf(query);
  if (directIdx >= 0) return 500 - Math.min(directIdx, 200);

  const tokens = query.split(/\s+/).filter(Boolean);
  if (tokens.length > 1 && tokens.every((tok) => text.includes(tok))) {
    return 360;
  }

  // Subsequence match
  let qi = 0;
  let score = 0;
  let lastMatch = -1;
  for (let i = 0; i < text.length && qi < query.length; i += 1) {
    if (text[i] === query[qi]) {
      score += lastMatch === i - 1 ? 8 : 3;
      lastMatch = i;
      qi += 1;
    }
  }
  return qi === query.length ? score : 0;
}

export default function CommandPalette() {
  const navigate = useNavigate();
  const user = useAuth((s) => s.user);
  const { mode, toggle } = useTheme();
  const {
    commandPaletteOpen: open,
    setCommandPaletteOpen: setOpen,
    startTour,
    reopenChecklist,
    setShortcutsOpen,
  } = useOnboarding();

  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const isAdmin = user?.role === 'admin';

  // Live nodes/pots lookup runs strictly while palette is open, cached cleanly.
  const nodesQuery = useQuery<{ items?: NodeBrief[] }>({
    queryKey: ['nodes', 'cmdk'],
    queryFn: ({ signal }) => api.get('/nodes', { params: { page: 1, page_size: 100 }, signal }),
    enabled: open,
    staleTime: 60_000,
    retry: false,
  });
  const potsQuery = useQuery<{ items?: PotBrief[] }>({
    queryKey: ['pots', 'cmdk'],
    queryFn: ({ signal }) => api.get('/pots', { params: { page: 1, page_size: 100 }, signal }),
    enabled: open,
    staleTime: 60_000,
    retry: false,
  });

  useEffect(() => {
    const onGlobalKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setOpen(!open);
      }
    };
    window.addEventListener('keydown', onGlobalKey);
    return () => window.removeEventListener('keydown', onGlobalKey);
  }, [open, setOpen]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIndex(0);
      window.requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  const staticItems = useMemo<CommandItem[]>(() => {
    const go = (path: string) => () => {
      setOpen(false);
      navigate(path);
    };
    const routes: CommandItem[] = [
      { id: 'r-dashboard', group: '页面导航', title: '安全总览', subtitle: '查看蜜罐运行状态、待确认告警与重点攻击来源', keywords: 'dashboard overview 首页 总览 安全总览', meta: '/dashboard', icon: <IconDashboard />, onSelect: go('/dashboard') },
      { id: 'r-episodes', group: '威胁分析', title: '攻击事件', subtitle: '自动归并的多步探测、凭据尝试与横向移动过程', keywords: 'alerts episodes 攻击事件 攻击阶段', meta: '/alerts?tab=episodes', icon: <IconThunderbolt />, onSelect: go('/alerts?tab=episodes') },
      { id: 'r-dossiers', group: '威胁分析', title: '攻击者画像', subtitle: '基于关键关联依据的跨 IP 攻击者关联记录', keywords: 'intel dossiers 攻击者画像 跨IP 关联', meta: '/intel?tab=dossiers', icon: <IconThunderbolt />, onSelect: go('/intel?tab=dossiers') },
      { id: 'r-intel', group: '威胁分析', title: '来源与情报 · 来源排行', subtitle: '高频来源分布、地理位置与活跃趋势', keywords: 'intel sources 来源排行 情报 来源画像', meta: '/intel', icon: <IconCompass />, onSelect: go('/intel') },
      { id: 'r-intel-db', group: '威胁分析', title: '来源与情报 · 离线情报库', subtitle: '本地离线威胁情报数据库状态', keywords: 'intel database 离线情报库', meta: '/intel?tab=database', icon: <IconCompass />, onSelect: go('/intel?tab=database') },
      { id: 'r-intel-ioc', group: '威胁分析', title: '来源与情报 · 私有威胁指标', subtitle: '私有威胁指标与命中记录', keywords: 'intel iocs 私有威胁指标 ioc', meta: '/intel?tab=iocs', icon: <IconCompass />, onSelect: go('/intel?tab=iocs') },
      { id: 'r-alerts', group: '威胁分析', title: '告警中心', subtitle: '待确认与高危安全告警处置队列', keywords: 'alerts 告警中心 待确认', meta: '/alerts', icon: <IconThunderbolt />, onSelect: go('/alerts') },
      { id: 'r-mitre', group: '威胁分析', title: 'ATT&CK 矩阵', subtitle: '按 MITRE ATT&CK 战术与技术查看规则覆盖与命中分布', keywords: 'mitre attck matrix 矩阵 战术 技术', meta: '/alerts?tab=mitre', icon: <IconApps />, onSelect: go('/alerts?tab=mitre') },
      { id: 'r-events', group: '威胁分析', title: '原始日志', subtitle: '按时间检索协议请求、命令交互与捕获样本', keywords: 'events 原始日志 日志 样本', meta: '/events', icon: <IconThunderbolt />, onSelect: go('/events') },
      { id: 'r-scanners', group: '威胁分析', title: '扫描记录', subtitle: '节点被动记录的端口探测行为', keywords: 'scanners 扫描记录 探测', meta: '/scanners', icon: <IconSearch />, onSelect: go('/scanners') },
      { id: 'r-credentials', group: '威胁分析', title: '捕获凭据', subtitle: '各蜜罐服务捕获的用户名、密码与认证方式', keywords: 'credentials 捕获凭据 凭据 口令', meta: '/credentials', icon: <IconSafe />, onSelect: go('/credentials') },
      { id: 'r-reports', group: '威胁分析', title: '报告管理', subtitle: '生成与导出日报、周报、月报、季报、年报及管理定时任务', keywords: 'reports report 报告管理 报告 日报 周报 月报 季报 年报 导出 word pdf excel html 定时', meta: '/reports', icon: <IconFile />, onSelect: go('/reports') },
      { id: 'r-steering', group: '蜜罐与防御', title: '流量牵引 · WAF 连接器', subtitle: 'WAF 攻击引流配置与接入代码', keywords: 'steering waf 流量牵引 连接器', meta: '/steering', icon: <IconSafe />, onSelect: go('/steering') },
      { id: 'r-steering-darkip', group: '蜜罐与防御', title: '流量牵引 · 空闲 IP 引流', subtitle: '空闲 IP 候选测算与引流配置', keywords: 'steering darkip 空闲 IP 引流 pbr', meta: '/steering?tab=darkip', icon: <IconSafe />, onSelect: go('/steering?tab=darkip') },
      { id: 'r-steering-deliveries', group: '蜜罐与防御', title: '流量牵引 · 设备下发与 BGP', subtitle: '网络设备下发回执与 BGP 对等体状态', keywords: 'steering deliveries bgp 设备下发', meta: '/steering?tab=deliveries', icon: <IconSafe />, onSelect: go('/steering?tab=deliveries') },
      { id: 'r-response', group: '蜜罐与防御', title: '封禁与响应', subtitle: '限时入站封禁、连接限速与受保护地址白名单', keywords: 'response 封禁与响应 封禁 限速 策略', meta: '/steering?tab=response', icon: <IconSafe />, onSelect: go('/steering?tab=response') },
      { id: 'r-pots', group: '蜜罐与防御', title: '蜜罐管理', subtitle: '实例列表、运行状态与端口配置', keywords: 'pots 蜜罐管理 实例', meta: '/pots', icon: <IconExperiment />, onSelect: go('/pots') },
      { id: 'r-scenarios', group: '蜜罐与防御', title: '场景模板', subtitle: '多蜜罐业务场景模板一键部署', keywords: 'scenarios blueprint 场景模板 模板 部署', meta: '/pots?view=scenarios', icon: <IconExperiment />, onSelect: go('/pots?view=scenarios') },
      { id: 'r-templates', group: '蜜罐与防御', title: '蜜罐模板', subtitle: 'YAML 页面模板与网页门户克隆', keywords: 'templates 蜜罐模板 门户克隆 模板', meta: '/templates', icon: <IconApps />, onSelect: go('/templates') },
      { id: 'r-services', group: '蜜罐与防御', title: '服务目录', subtitle: '协议蜜罐与高交互 Web 门户目录', keywords: 'services 服务目录 目录', meta: '/services', icon: <IconApps />, onSelect: go('/services') },
      { id: 'r-nodes', group: '蜜罐与防御', title: 'Agent 节点', subtitle: '节点接入、健康状态与隔离控制', keywords: 'nodes agent 节点 边缘', meta: '/nodes', icon: <IconCloud />, onSelect: go('/nodes') },
      { id: 'r-decoys', group: '蜜罐与防御', title: '诱饵管理', subtitle: '主机与网络诱饵投放记录', keywords: 'decoys 诱饵管理 诱饵 资产标记', meta: '/decoys', icon: <IconSafe />, onSelect: go('/decoys') },
      { id: 'r-canary', group: '蜜罐与防御', title: '追踪令牌与溯源', subtitle: '跨蜜罐追踪令牌与诱饵泄露溯源', keywords: '追踪令牌 诱饵 泄露溯源', meta: '/decoys?tab=canary', icon: <IconSafe />, onSelect: go('/decoys?tab=canary') },
      { id: 'r-assets', group: '蜜罐与防御', title: '蜜罐资产', subtitle: '按主机汇总已部署节点、开放端口与诱饵分布', keywords: 'assets 蜜罐资产', meta: '/assets', icon: <IconCloud />, onSelect: go('/assets') },
      { id: 'r-ai', group: '系统管理', title: 'AI 助手', subtitle: '辅助调查、规则优化建议与需人工确认的外部 MCP 接入', keywords: 'ai mcp 助手 调查 审批', meta: '/ai', icon: <IconRobot />, onSelect: go('/ai') },
      { id: 'r-ai-inv', group: '系统管理', title: 'AI 助手 · 攻击调查', subtitle: '基于事件与攻击者画像的辅助调查工作台', keywords: 'ai investigation 攻击调查', meta: '/ai?tab=investigation', icon: <IconRobot />, onSelect: go('/ai?tab=investigation') },
      { id: 'r-rules', group: '系统管理', title: '检测规则', subtitle: '检测规则库与节点同步下发', keywords: 'detection rules 检测规则 yara', meta: '/detection-rules', icon: <IconThunderbolt />, onSelect: go('/detection-rules') },
      { id: 'r-releases', group: '系统管理', title: 'Agent 升级', subtitle: '节点分批灰度升级与版本管理', keywords: 'releases upgrade agent 升级', meta: '/releases', icon: <IconCloud />, onSelect: go('/releases') },
      { id: 'r-system', group: '系统管理', title: '账号与系统', subtitle: '用户权限、告警通知渠道与审计日志', keywords: 'system 账号 系统 api key', meta: '/system', icon: <IconSettings />, onSelect: go('/system') },
      { id: 'r-screen', group: '系统管理', title: '监控大屏', subtitle: '全屏实时运行监控视图', keywords: 'screen 大屏 监控大屏', meta: '/screen', icon: <IconDesktop />, onSelect: go('/screen') },
    ];
    if (isAdmin) {
      routes.push({
        id: 'r-platform-config',
        group: '系统管理',
        title: '平台配置',
        subtitle: '品牌名称、Logo 与帮助文档链接',
        keywords: 'platform config 平台配置 品牌',
        meta: '/platform-config',
        icon: <IconSettings />,
        onSelect: go('/platform-config'),
      });
    }

    const actions: CommandItem[] = [
      {
        id: 'a-tour',
        group: '快捷操作',
        title: '新手引导 · 功能导览',
        subtitle: '分步浏览平台 8 项核心功能',
        keywords: '新手引导 onboarding tour 导览 帮助 引导',
        icon: <IconPlayArrow />,
        onSelect: () => {
          setOpen(false);
          startTour(0);
        },
      },
      {
        id: 'a-checklist',
        group: '快捷操作',
        title: '显示上线清单',
        subtitle: '在安全总览顶部打开 6 步上线准备清单',
        keywords: 'checklist 上线清单 新手清单 快速开始',
        icon: <IconCompass />,
        onSelect: () => {
          setOpen(false);
          reopenChecklist();
          navigate('/dashboard');
        },
      },
      {
        id: 'a-shortcuts',
        group: '快捷操作',
        title: '快捷键说明',
        subtitle: '查看命令面板与功能导览快捷键',
        keywords: 'shortcuts 快捷键 帮助',
        icon: <IconApps />,
        onSelect: () => {
          setOpen(false);
          setShortcutsOpen(true);
        },
      },
      {
        id: 'a-theme',
        group: '快捷操作',
        title: mode === 'light' ? '切换为暗黑主题' : '切换为亮色主题',
        subtitle: '即时切换控制台界面配色',
        keywords: 'theme dark light 主题 暗黑 亮色',
        icon: mode === 'light' ? <IconMoonFill /> : <IconSunFill />,
        onSelect: () => {
          toggle();
          setOpen(false);
        },
      },
    ];

    return [...routes, ...actions];
  }, [isAdmin, mode, navigate, reopenChecklist, setOpen, setShortcutsOpen, startTour, toggle]);

  const items = useMemo<CommandItem[]>(() => {
    const trimmed = query.trim();
    const ipActions: CommandItem[] = isIPLike(trimmed)
      ? [
        {
          id: 'ip-events',
          group: 'IP 快速直达',
          title: `查原始日志 · ${trimmed}`,
          subtitle: '在原始日志中精确筛选该来源 IP',
          keywords: trimmed,
          meta: '/events',
          icon: <IconThunderbolt />,
          onSelect: () => {
            setOpen(false);
            navigate(`/events?src_ip=${encodeURIComponent(trimmed)}&src_ip_match=exact`);
          },
        },
        {
          id: 'ip-intel',
          group: 'IP 快速直达',
          title: `查来源与情报 · ${trimmed}`,
          subtitle: '在来源与情报中检索该 IP 记录',
          keywords: trimmed,
          meta: '/intel',
          icon: <IconCompass />,
          onSelect: () => {
            setOpen(false);
            navigate(`/intel?src_ip=${encodeURIComponent(trimmed)}`);
          },
        },
        {
          id: 'ip-ai',
          group: 'IP 快速直达',
          title: `AI 分析 · ${trimmed}`,
          subtitle: '带入 IP 上下文启动辅助调查',
          keywords: trimmed,
          meta: '/ai',
          icon: <IconRobot />,
          onSelect: () => {
            setOpen(false);
            navigate(`/ai?tab=investigation&ip=${encodeURIComponent(trimmed)}`);
          },
        },
      ]
      : [];

    const rankedStatic = staticItems
      .map((item) => ({
        item,
        score: fuzzyScore(trimmed, `${item.title} ${item.subtitle} ${item.keywords} ${item.meta || ''}`),
      }))
      .filter((entry) => entry.score > 0)
      .sort((a, b) => b.score - a.score)
      .map((entry) => entry.item);

    const dynamicItems: CommandItem[] = [];
    if (trimmed) {
      const nodes = Array.isArray(nodesQuery.data?.items) ? nodesQuery.data!.items : [];
      for (const node of nodes) {
        const name = node.name || node.hostname || node.id;
        const ip = node.public_ip || node.ip || '';
        const score = fuzzyScore(trimmed, `${name} ${node.hostname || ''} ${ip} ${node.id}`);
        if (score > 0) {
          dynamicItems.push({
            id: `node-${node.id}`,
            group: '节点',
            title: name,
            subtitle: [ip, node.status === 'online' ? '在线' : node.status || ''].filter(Boolean).join(' · ') || 'Agent 节点',
            keywords: name,
            meta: '节点',
            icon: <IconCloud />,
            onSelect: () => {
              setOpen(false);
              navigate(`/nodes?node_id=${encodeURIComponent(node.id)}`);
            },
          });
        }
        if (dynamicItems.length >= 6) break;
      }

      const pots = Array.isArray(potsQuery.data?.items) ? potsQuery.data!.items : [];
      let potCount = 0;
      for (const pot of pots) {
        const name = pot.name || pot.service_code || pot.id;
        const score = fuzzyScore(trimmed, `${name} ${pot.service_code || ''} ${pot.listen_port || ''} ${pot.id}`);
        if (score > 0) {
          dynamicItems.push({
            id: `pot-${pot.id}`,
            group: '蜜罐实例',
            title: name,
            subtitle: [pot.service_code, pot.listen_port ? `:${pot.listen_port}` : '', pot.actual_status || ''].filter(Boolean).join(' · ') || '蜜罐实例',
            keywords: name,
            meta: '蜜罐',
            icon: <IconExperiment />,
            onSelect: () => {
              setOpen(false);
              navigate(pot.actual_status === 'running' ? '/pots?actual_status=running' : '/pots');
            },
          });
          potCount += 1;
        }
        if (potCount >= 6) break;
      }
    }

    return [...ipActions, ...rankedStatic, ...dynamicItems];
  }, [query, staticItems, nodesQuery.data, potsQuery.data, navigate, setOpen]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query, open]);

  useEffect(() => {
    if (!open || !listRef.current) return;
    const activeEl = listRef.current.querySelector<HTMLElement>('[data-cmdk-active="true"]');
    activeEl?.scrollIntoView({ block: 'nearest' });
  }, [activeIndex, open, items.length]);

  if (!open) return null;

  const grouped: { group: string; entries: { item: CommandItem; flatIndex: number }[] }[] = [];
  items.forEach((item, flatIndex) => {
    const existing = grouped.find((g) => g.group === item.group);
    if (existing) existing.entries.push({ item, flatIndex });
    else grouped.push({ group: item.group, entries: [{ item, flatIndex }] });
  });

  const handleKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      setOpen(false);
    } else if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (items.length > 0) setActiveIndex((idx) => (idx + 1) % items.length);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (items.length > 0) setActiveIndex((idx) => (idx - 1 + items.length) % items.length);
    } else if (event.key === 'Enter') {
      const target = event.target as HTMLElement | null;
      if (target && target.tagName === 'BUTTON') return;
      event.preventDefault();
      const selected = items[activeIndex];
      if (selected) selected.onSelect();
    }
  };

  return (
    <div
      className="hn-cmdk-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="全局命令面板"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) setOpen(false);
      }}
    >
      <div className="hn-cmdk-dialog" onKeyDown={handleKeyDown}>
        <div className="hn-cmdk-input-row">
          <IconSearch aria-hidden="true" />
          <input
            ref={inputRef}
            className="hn-cmdk-input"
            type="text"
            placeholder="跳转页面、搜索节点 / 蜜罐，或输入 IPv4/IPv6 快速查看…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="搜索命令、路由、节点、蜜罐或 IP"
          />
          <kbd className="hn-kbd">Esc</kbd>
        </div>

        <div ref={listRef} className="hn-cmdk-list" role="listbox">
          {items.length === 0 ? (
            <div className="hn-cmdk-empty">
              未找到与「{query}」匹配的页面、节点或蜜罐
            </div>
          ) : (
            grouped.map((section) => (
              <div key={section.group}>
                <div className="hn-cmdk-group-label">{section.group}</div>
                {section.entries.map(({ item, flatIndex }) => {
                  const isActive = flatIndex === activeIndex;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      role="option"
                      aria-selected={isActive}
                      data-cmdk-active={isActive ? 'true' : undefined}
                      className={`hn-cmdk-item${isActive ? ' is-active' : ''}`}
                      onMouseEnter={() => setActiveIndex(flatIndex)}
                      onClick={item.onSelect}
                    >
                      <span className="hn-cmdk-item-icon" aria-hidden="true">{item.icon}</span>
                      <span className="hn-cmdk-item-body">
                        <span className="hn-cmdk-item-title">{item.title}</span>
                        <span className="hn-cmdk-item-sub">{item.subtitle}</span>
                      </span>
                      {item.meta && <span className="hn-cmdk-item-meta">{item.meta}</span>}
                      {isActive && <IconArrowRight style={{ fontSize: 12, color: 'var(--accent-text)', flexShrink: 0 }} />}
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>

        <div className="hn-cmdk-foot">
          <div className="hn-cmdk-hints">
            <span><kbd className="hn-kbd">↑</kbd><kbd className="hn-kbd">↓</kbd> 选择</span>
            <span><kbd className="hn-kbd">Enter</kbd> 执行</span>
            <span><kbd className="hn-kbd">Esc</kbd> 关闭</span>
          </div>
          <span>输入 IPv4 / IPv6 可直达日志、情报与 AI 分析</span>
        </div>
      </div>
    </div>
  );
}
