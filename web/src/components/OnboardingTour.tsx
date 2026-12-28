import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { Button, Modal } from '@arco-design/web-react';
import { IconClose, IconLeft, IconRight } from '@arco-design/web-react/icon';
import { useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../store';
import './onboarding.css';

export type TourStep = {
  id: string;
  route: string;
  selector: string;
  title: string;
  description: string;
};

export const TOUR_STEPS: TourStep[] = [
  {
    id: 'dashboard-kpis',
    route: '/dashboard',
    selector: '[data-tour="dashboard-kpis"]',
    title: '安全总览核心指标',
    description: '一屏汇总运行中蜜罐、蜜罐分组、近 24 小时原始日志、待确认告警、进行中事件与攻击者画像。点击任一指标卡片可直达对应列表。',
  },
  {
    id: 'dashboard-funnel',
    route: '/dashboard',
    selector: '[data-tour="dashboard-funnel"]',
    title: '日志降噪与关联概览',
    description: '直观展示从原始日志、安全告警、攻击事件到攻击者画像的逐层降噪比与各层转化情况。',
  },
  {
    id: 'dashboard-triage',
    route: '/dashboard',
    selector: '[data-tour="dashboard-triage"]',
    title: '优先处置 Top-5',
    description: '自动融合攻击者画像、高风险攻击事件与待确认告警，按来源 IP 去重排序，支持一键查看证据或发起 AI 分析。',
  },
  {
    id: 'alerts-episodes',
    route: '/alerts?tab=episodes',
    selector: '[data-tour="alerts-episodes"]',
    title: '攻击事件与 ATT&CK 矩阵',
    description: '将离散告警按攻击阶段自动归并为完整攻击过程，并可切换至 ATT&CK 矩阵查看规则覆盖与命中分布。',
  },
  {
    id: 'intel-dossiers',
    route: '/intel?tab=dossiers',
    selector: '[data-tour="intel-dossiers"]',
    title: '攻击者画像与关键关联依据',
    description: '通过追踪令牌、WAF 会话标识、SSH 公钥指纹等关键关联依据，将跨 IP 活动关联到同一攻击者，每条关联均可核验依据。',
  },
  {
    id: 'pots-scenarios',
    route: '/pots',
    selector: '[data-tour="pots-scenarios"]',
    title: '场景模板一键部署与诱饵追踪',
    description: '选择业务场景模板即可批量创建多蜜罐实例，并配合追踪令牌定位泄露源节点与横向移动路径。',
  },
  {
    id: 'steering-response',
    route: '/steering?tab=response',
    selector: '[data-tour="steering-response"]',
    title: '流量牵引与封禁响应',
    description: '统一管理 WAF 引流、空闲 IP 引流与限时封禁策略。受保护地址自动豁免并支持超时自动解除，避免误伤生产业务。',
  },
  {
    id: 'ai-mcp',
    route: '/ai',
    selector: '[data-tour="ai-mcp"]',
    title: 'MCP 接入与人工审批',
    description: 'AI 辅助调查与外部 MCP 工具默认关闭；涉及变更或封禁的写操作必须经过人工确认后执行，并保留完整执行记录。',
  },
];

type PersistedOnboardingState = {
  tour_completed: boolean;
  tour_completed_at?: string;
  checklist_dismissed: boolean;
  checklist_collapsed: boolean;
};

const DEFAULT_PERSISTED: PersistedOnboardingState = {
  tour_completed: false,
  checklist_dismissed: false,
  checklist_collapsed: false,
};

function storageKeyFor(userId: string) {
  return `hn:onboarding:v1:${userId}`;
}

function readPersisted(userId: string): PersistedOnboardingState {
  try {
    const raw = localStorage.getItem(storageKeyFor(userId));
    if (!raw) return DEFAULT_PERSISTED;
    const parsed = JSON.parse(raw);
    return {
      tour_completed: Boolean(parsed?.tour_completed),
      tour_completed_at: typeof parsed?.tour_completed_at === 'string' ? parsed.tour_completed_at : undefined,
      checklist_dismissed: Boolean(parsed?.checklist_dismissed),
      checklist_collapsed: Boolean(parsed?.checklist_collapsed),
    };
  } catch {
    return DEFAULT_PERSISTED;
  }
}

function writePersisted(userId: string, state: PersistedOnboardingState) {
  try {
    localStorage.setItem(storageKeyFor(userId), JSON.stringify(state));
  } catch {
    // Ignore storage quota or private-mode errors.
  }
}

type OnboardingContextValue = {
  tourOpen: boolean;
  tourStepIndex: number;
  tourCompleted: boolean;
  startTour: (stepIndex?: number) => void;
  closeTour: (completed?: boolean) => void;
  checklistDismissed: boolean;
  checklistCollapsed: boolean;
  checklistForcedOpen: boolean;
  setChecklistDismissed: (dismissed: boolean) => void;
  setChecklistCollapsed: (collapsed: boolean) => void;
  reopenChecklist: () => void;
  commandPaletteOpen: boolean;
  setCommandPaletteOpen: (open: boolean) => void;
  shortcutsOpen: boolean;
  setShortcutsOpen: (open: boolean) => void;
};

const OnboardingContext = createContext<OnboardingContextValue | null>(null);

export function useOnboarding() {
  const ctx = useContext(OnboardingContext);
  if (!ctx) throw new Error('useOnboarding must be used inside OnboardingProvider');
  return ctx;
}

export function OnboardingProvider({ children }: { children: ReactNode }) {
  const user = useAuth((s) => s.user);
  const userId = user?.id || user?.username || 'anon';
  const [persisted, setPersisted] = useState<PersistedOnboardingState>(() => readPersisted(userId));
  const [tourOpen, setTourOpen] = useState(false);
  const [tourStepIndex, setTourStepIndex] = useState(0);
  const [checklistForcedOpen, setChecklistForcedOpen] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);

  useEffect(() => {
    setPersisted(readPersisted(userId));
    setChecklistForcedOpen(false);
  }, [userId]);

  const updatePersisted = useCallback((patch: Partial<PersistedOnboardingState>) => {
    setPersisted((prev) => {
      const next = { ...prev, ...patch };
      writePersisted(userId, next);
      return next;
    });
  }, [userId]);

  const startTour = useCallback((stepIndex = 0) => {
    const clamped = Math.max(0, Math.min(TOUR_STEPS.length - 1, stepIndex));
    setCommandPaletteOpen(false);
    setShortcutsOpen(false);
    setTourStepIndex(clamped);
    setTourOpen(true);
  }, []);

  const closeTour = useCallback((completed = false) => {
    setTourOpen(false);
    if (completed) {
      updatePersisted({
        tour_completed: true,
        tour_completed_at: new Date().toISOString(),
      });
    }
  }, [updatePersisted]);

  const setChecklistDismissed = useCallback((dismissed: boolean) => {
    updatePersisted({ checklist_dismissed: dismissed });
    if (dismissed) setChecklistForcedOpen(false);
  }, [updatePersisted]);

  const setChecklistCollapsed = useCallback((collapsed: boolean) => {
    updatePersisted({ checklist_collapsed: collapsed });
  }, [updatePersisted]);

  const reopenChecklist = useCallback(() => {
    setChecklistForcedOpen(true);
    updatePersisted({ checklist_dismissed: false, checklist_collapsed: false });
  }, [updatePersisted]);

  const value = useMemo<OnboardingContextValue>(() => ({
    tourOpen,
    tourStepIndex,
    tourCompleted: persisted.tour_completed,
    startTour,
    closeTour,
    checklistDismissed: persisted.checklist_dismissed,
    checklistCollapsed: persisted.checklist_collapsed,
    checklistForcedOpen,
    setChecklistDismissed,
    setChecklistCollapsed,
    reopenChecklist,
    commandPaletteOpen,
    setCommandPaletteOpen,
    shortcutsOpen,
    setShortcutsOpen,
  }), [
    tourOpen,
    tourStepIndex,
    persisted,
    startTour,
    closeTour,
    checklistForcedOpen,
    setChecklistDismissed,
    setChecklistCollapsed,
    reopenChecklist,
    commandPaletteOpen,
    shortcutsOpen,
  ]);

  return (
    <OnboardingContext.Provider value={value}>
      {children}
      <OnboardingTour
        stepIndex={tourStepIndex}
        onStepChange={setTourStepIndex}
        open={tourOpen}
        onClose={closeTour}
      />
      <KeyboardShortcutsModal open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
    </OnboardingContext.Provider>
  );
}

type Rect = { top: number; left: number; width: number; height: number };

function clamp(val: number, min: number, max: number) {
  return Math.max(min, Math.min(max, val));
}

function isReducedMotion() {
  return typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function isRouteMatched(currentPathname: string, currentSearch: string, targetRoute: string) {
  const [targetPath, targetQuery = ''] = targetRoute.split('?');
  const normalizedCurrent = currentPathname.replace(/\/+$/, '') || '/';
  const normalizedTarget = targetPath.replace(/\/+$/, '') || '/';
  if (normalizedCurrent !== normalizedTarget) return false;
  if (!targetQuery) return true;
  const cur = new URLSearchParams(currentSearch);
  const exp = new URLSearchParams(targetQuery);
  for (const [k, v] of exp.entries()) {
    if (cur.get(k) !== v) return false;
  }
  return true;
}

function OnboardingTour({
  open,
  stepIndex,
  onStepChange,
  onClose,
}: {
  open: boolean;
  stepIndex: number;
  onStepChange: (next: number) => void;
  onClose: (completed?: boolean) => void;
}) {
  const navigate = useNavigate();
  const location = useLocation();
  const popoverRef = useRef<HTMLDivElement>(null);
  const [targetRect, setTargetRect] = useState<Rect | null>(null);
  const [targetMissing, setTargetMissing] = useState(false);
  const [popoverSize, setPopoverSize] = useState({ width: 376, height: 256 });
  const [viewport, setViewport] = useState(() => ({
    width: typeof window !== 'undefined' ? window.innerWidth : 1280,
    height: typeof window !== 'undefined' ? window.innerHeight : 800,
  }));

  const step = TOUR_STEPS[stepIndex] || TOUR_STEPS[0];
  const isFirst = stepIndex === 0;
  const isLast = stepIndex === TOUR_STEPS.length - 1;
  const isMobile = viewport.width <= 720;

  useEffect(() => {
    if (!open) return;
    if (!isRouteMatched(location.pathname, location.search, step.route)) {
      navigate(step.route);
    }
  }, [open, step.route, location.pathname, location.search, navigate]);

  useEffect(() => {
    if (!open) return;
    const onResize = () => setViewport({ width: window.innerWidth, height: window.innerHeight });
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    let active = true;
    let scrolled = false;
    let observer: MutationObserver | undefined;
    let pollTimer: number | undefined;
    const startedAt = Date.now();

    setTargetRect(null);
    setTargetMissing(false);

    const measure = (): boolean => {
      if (!active) return false;
      const el = document.querySelector<HTMLElement>(step.selector);
      if (!el) return false;
      const rect = el.getBoundingClientRect();
      if (rect.width <= 1 || rect.height <= 1) return false;

      if (!scrolled) {
        scrolled = true;
        const offscreen = rect.top < 72 || rect.bottom > window.innerHeight - 24;
        if (offscreen) {
          el.scrollIntoView({ behavior: isReducedMotion() ? 'auto' : 'smooth', block: 'center', inline: 'nearest' });
        }
      }

      const fresh = el.getBoundingClientRect();
      const pad = 6;
      const clippedTop = Math.max(8, fresh.top - pad);
      const clippedLeft = Math.max(8, fresh.left - pad);
      const clippedRight = Math.min(window.innerWidth - 8, fresh.right + pad);
      const clippedBottom = Math.min(window.innerHeight - 8, fresh.bottom + pad);
      if (clippedRight - clippedLeft <= 4 || clippedBottom - clippedTop <= 4) {
        setTargetRect(null);
        setTargetMissing(true);
        return true;
      }

      setTargetMissing(false);
      setTargetRect({
        top: clippedTop,
        left: clippedLeft,
        width: clippedRight - clippedLeft,
        height: clippedBottom - clippedTop,
      });
      return true;
    };

    const tick = () => {
      const found = measure();
      if (!found && Date.now() - startedAt > 2400) {
        setTargetMissing(true);
        if (pollTimer !== undefined) {
          window.clearInterval(pollTimer);
          pollTimer = undefined;
        }
      }
    };

    // Wait one frame for route outlet to swap.
    const rafId = window.requestAnimationFrame(tick);
    pollTimer = window.setInterval(tick, 140);
    observer = new MutationObserver(() => {
      if (active) measure();
    });
    observer.observe(document.body, { childList: true, subtree: true });

    const onScrollOrResize = () => {
      if (active) measure();
    };
    window.addEventListener('scroll', onScrollOrResize, true);
    window.addEventListener('resize', onScrollOrResize);

    return () => {
      active = false;
      window.cancelAnimationFrame(rafId);
      if (pollTimer !== undefined) window.clearInterval(pollTimer);
      observer?.disconnect();
      window.removeEventListener('scroll', onScrollOrResize, true);
      window.removeEventListener('resize', onScrollOrResize);
    };
  }, [open, step.selector, step.route, location.pathname, location.search]);

  useLayoutEffect(() => {
    if (!open || !popoverRef.current) return;
    const rect = popoverRef.current.getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) {
      setPopoverSize((prev) => (
        Math.abs(prev.width - rect.width) > 2 || Math.abs(prev.height - rect.height) > 2
          ? { width: rect.width, height: rect.height }
          : prev
      ));
    }
  }, [open, stepIndex, targetMissing, viewport.width]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const isEditable = target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable);
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose(false);
        return;
      }
      if (isEditable) return;
      if (event.key === 'ArrowRight') {
        event.preventDefault();
        if (isLast) onClose(true);
        else onStepChange(stepIndex + 1);
      } else if (event.key === 'ArrowLeft' && !isFirst) {
        event.preventDefault();
        onStepChange(stepIndex - 1);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, stepIndex, isFirst, isLast, onClose, onStepChange]);

  if (!open) return null;

  const centered = isMobile || !targetRect || targetMissing;
  const popoverStyle: React.CSSProperties = {};
  if (!centered && targetRect) {
    const gap = 14;
    const margin = 16;
    const popW = Math.min(popoverSize.width || 376, viewport.width - margin * 2);
    const popH = Math.min(popoverSize.height || 260, viewport.height - margin * 2);
    const spaceBelow = viewport.height - (targetRect.top + targetRect.height) - margin;
    const spaceAbove = targetRect.top - margin;
    const spaceRight = viewport.width - (targetRect.left + targetRect.width) - margin;
    const spaceLeft = targetRect.left - margin;

    let top = targetRect.top + targetRect.height + gap;
    let left = clamp(targetRect.left, margin, viewport.width - popW - margin);

    if (spaceBelow >= popH + gap) {
      top = targetRect.top + targetRect.height + gap;
    } else if (spaceAbove >= popH + gap) {
      top = targetRect.top - popH - gap;
    } else if (spaceRight >= popW + gap) {
      left = targetRect.left + targetRect.width + gap;
      top = clamp(targetRect.top, margin, viewport.height - popH - margin);
    } else if (spaceLeft >= popW + gap) {
      left = targetRect.left - popW - gap;
      top = clamp(targetRect.top, margin, viewport.height - popH - margin);
    } else {
      top = clamp(viewport.height - popH - margin, margin, viewport.height - popH - margin);
    }
    popoverStyle.top = `${Math.round(top)}px`;
    popoverStyle.left = `${Math.round(left)}px`;
  }

  const progressPct = ((stepIndex + 1) / TOUR_STEPS.length) * 100;

  return (
    <div className="hn-tour-root" role="dialog" aria-modal="true" aria-label={`新手引导：${step.title}`}>
      {centered ? (
        <div className="hn-tour-backdrop" onClick={() => onClose(false)} />
      ) : (
        <>
          <div className="hn-tour-backdrop" style={{ background: 'transparent' }} onClick={() => onClose(false)} />
          <div
            className="hn-tour-spotlight"
            aria-hidden="true"
            style={{
              top: `${targetRect.top}px`,
              left: `${targetRect.left}px`,
              width: `${targetRect.width}px`,
              height: `${targetRect.height}px`,
            }}
          />
        </>
      )}
      <div
        ref={popoverRef}
        className={`hn-tour-popover${centered ? ' is-centered' : ''}`}
        style={popoverStyle}
      >
        <div className="hn-tour-popover-head">
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
            <span className="hn-tour-step-badge">{stepIndex + 1} / {TOUR_STEPS.length}</span>
            <span className="hn-tour-route-chip" title={step.route}>{step.route}</span>
          </div>
          <button type="button" className="hn-tour-close" aria-label="跳过引导" onClick={() => onClose(false)}>
            <IconClose />
          </button>
        </div>

        <h3 className="hn-tour-title">{step.title}</h3>
        <p className="hn-tour-desc">{step.description}</p>
        {targetMissing && (
          <div className="hn-tour-missing-note">
            当前视图暂未定位到对应区块，可直接点击「下一步」继续浏览核心工作流。
          </div>
        )}

        <div className="hn-tour-progress" aria-hidden="true">
          <i style={{ width: `${progressPct}%` }} />
        </div>

        <div className="hn-tour-dots" role="tablist" aria-label="引导步骤">
          {TOUR_STEPS.map((entry, idx) => (
            <button
              key={entry.id}
              type="button"
              role="tab"
              aria-selected={idx === stepIndex}
              aria-label={`第 ${idx + 1} 步：${entry.title}`}
              className={`hn-tour-dot${idx === stepIndex ? ' is-active' : idx < stepIndex ? ' is-done' : ''}`}
              onClick={() => onStepChange(idx)}
            />
          ))}
        </div>

        <div className="hn-tour-foot">
          <Button size="small" type="text" onClick={() => onClose(false)}>
            跳过
          </Button>
          <div className="hn-tour-foot-nav">
            <Button
              size="small"
              icon={<IconLeft />}
              disabled={isFirst}
              onClick={() => onStepChange(stepIndex - 1)}
            >
              上一步
            </Button>
            <Button
              size="small"
              type="primary"
              onClick={() => (isLast ? onClose(true) : onStepChange(stepIndex + 1))}
            >
              {isLast ? '完成' : <>下一步 <IconRight /></>}
            </Button>
          </div>
        </div>

        <div className="hn-tour-kbd-hint">
          <span>
            <kbd className="hn-kbd">←</kbd> <kbd className="hn-kbd">→</kbd> 切换步骤
          </span>
          <span>
            <kbd className="hn-kbd">Esc</kbd> 退出导览
          </span>
        </div>
      </div>
    </div>
  );
}

export function KeyboardShortcutsModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const rows = [
    { label: '打开全局命令面板（跳转页面 / 搜节点 / 查 IP）', keys: ['⌘', 'K'] },
    { label: 'Windows / Linux 打开命令面板', keys: ['Ctrl', 'K'] },
    { label: '命令面板内上下选择并确认', keys: ['↑', '↓', 'Enter'] },
    { label: '功能导览切换上一步 / 下一步', keys: ['←', '→'] },
    { label: '关闭命令面板或退出导览', keys: ['Esc'] },
  ];
  return (
    <Modal
      visible={open}
      title="键盘快捷键说明"
      footer={<Button type="primary" onClick={onClose}>知道了</Button>}
      onCancel={onClose}
      style={{ width: 460 }}
    >
      <div className="hn-shortcuts-list">
        {rows.map((row) => (
          <div className="hn-shortcut-row" key={row.label}>
            <span>{row.label}</span>
            <span className="hn-shortcut-keys">
              {row.keys.map((k) => <kbd className="hn-kbd" key={k}>{k}</kbd>)}
            </span>
          </div>
        ))}
      </div>
    </Modal>
  );
}
