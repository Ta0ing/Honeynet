import { Button } from '@arco-design/web-react';
import { IconCheck, IconClose, IconDown, IconPlayArrow, IconUp } from '@arco-design/web-react/icon';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../store';
import { useOnboarding } from './OnboardingTour';
import './onboarding.css';

type Summary = {
  nodes?: number | null;
  pots?: number | null;
  metrics_available?: Record<string, boolean>;
};

type ListCount = { total?: number; items?: unknown[] } | unknown[];

function extractTotal(data: ListCount | undefined): number | null {
  if (!data) return null;
  if (Array.isArray(data)) return data.length;
  if (typeof data.total === 'number' && Number.isFinite(data.total)) return data.total;
  if (Array.isArray(data.items)) return data.items.length;
  return null;
}

type SteeringSummary = {
  traction?: { enabled_connectors?: number; enabled_policies?: number; active_leases?: number };
  dark_ip?: { enabled_devices?: number; active_leases?: number };
  bgp?: { total_peers?: number };
};

export type ChecklistStep = {
  key: string;
  label: string;
  route: string;
  done: boolean | null;
  hint: string;
};

export function useQuickStartProgress({ enabled = true }: { enabled?: boolean } = {}) {
  const role = useAuth((s) => s.user?.role);
  const canQuery = enabled && (role === 'admin' || role === 'operator');
  const summary = useQuery<Summary>({
    queryKey: ['dashboard', 'summary'],
    queryFn: () => api.get('/dashboard/summary'),
    refetchInterval: 30_000,
    enabled: canQuery,
  });
  const canary = useQuery<ListCount>({
    queryKey: ['canary', 'checklist-total'],
    queryFn: ({ signal }) => api.get('/canary/breadcrumbs', { params: { page: 1, page_size: 1 }, signal }),
    staleTime: 60_000,
    retry: false,
    enabled: canQuery,
  });
  const steering = useQuery<SteeringSummary>({
    queryKey: ['steering', 'summary'],
    queryFn: ({ signal }) => api.get('/steering/summary', { signal }),
    staleTime: 60_000,
    retry: false,
    enabled: canQuery,
  });
  const responsePolicies = useQuery<ListCount>({
    queryKey: ['response-policies', 'checklist-total'],
    queryFn: ({ signal }) => api.get('/response/policies', { params: { page: 1, page_size: 1 }, signal }),
    staleTime: 60_000,
    retry: false,
    enabled: canQuery,
  });
  const episodes = useQuery<ListCount>({
    queryKey: ['episodes', 'checklist-total'],
    queryFn: ({ signal }) => api.get('/episodes', { params: { page: 1, page_size: 1 }, signal }),
    staleTime: 60_000,
    retry: false,
    enabled: canQuery,
  });
  const rules = useQuery<ListCount>({
    queryKey: ['detection-rules', 'checklist-total'],
    queryFn: ({ signal }) => api.get('/detection-rules', { params: { page: 1, page_size: 1 }, signal }),
    staleTime: 60_000,
    retry: false,
    enabled: canQuery,
  });

  const summaryData = summary.isError ? undefined : summary.data;
  const nodeCount = summaryData && summaryData.metrics_available?.nodes !== false && typeof summaryData.nodes === 'number'
    ? summaryData.nodes
    : null;
  const potCount = summaryData && summaryData.metrics_available?.pots !== false && typeof summaryData.pots === 'number'
    ? summaryData.pots
    : null;
  const canaryTotal = canary.isError ? null : extractTotal(canary.data);
  const policyTotal = responsePolicies.isError ? null : extractTotal(responsePolicies.data);
  const steeringCount = steering.isError || !steering.data
    ? null
    : Number(steering.data.traction?.enabled_policies ?? 0)
      + Number(steering.data.traction?.enabled_connectors ?? 0)
      + Number(steering.data.dark_ip?.enabled_devices ?? 0)
      + Number(steering.data.bgp?.total_peers ?? 0);
  const episodesTotal = episodes.isError ? null : extractTotal(episodes.data);
  const rulesTotal = rules.isError ? null : extractTotal(rules.data);

  const steeringDone = policyTotal == null && steeringCount == null
    ? null
    : (policyTotal ?? 0) > 0 || (steeringCount ?? 0) > 0;

  const steps: ChecklistStep[] = [
    {
      key: 'nodes',
      label: '接入 Agent 节点',
      route: '/nodes',
      done: nodeCount == null ? null : nodeCount > 0,
      hint: nodeCount == null ? '—' : `${nodeCount} 个节点`,
    },
    {
      key: 'pots',
      label: '部署蜜罐或场景模板',
      route: '/pots',
      done: potCount == null ? null : potCount > 0,
      hint: potCount == null ? '—' : `${potCount} 个实例`,
    },
    {
      key: 'canary',
      label: '投放追踪令牌',
      route: '/decoys?tab=canary',
      done: canaryTotal == null ? null : canaryTotal > 0,
      hint: canaryTotal == null ? '—' : `${canaryTotal} 条令牌`,
    },
    {
      key: 'steering',
      label: '配置流量牵引或封禁策略',
      route: '/steering',
      done: steeringDone,
      hint: steeringDone == null ? '—' : steeringDone ? '已配置策略' : '待配置',
    },
    {
      key: 'episodes',
      label: '查看攻击事件与 ATT&CK 矩阵',
      route: '/alerts?tab=mitre',
      done: episodesTotal == null ? null : episodesTotal > 0,
      hint: episodesTotal == null ? '—' : `${episodesTotal} 起事件`,
    },
    {
      key: 'rules',
      label: '核查检测规则',
      route: '/detection-rules',
      done: rulesTotal == null ? null : rulesTotal > 0,
      hint: rulesTotal == null ? '—' : `${rulesTotal} 条规则`,
    },
  ];

  const resolvedCount = steps.filter((s) => s.done !== null).length;
  const doneCount = steps.filter((s) => s.done === true).length;
  const hasError = summary.isError || canary.isError || episodes.isError || rules.isError || (steering.isError && responsePolicies.isError);
  const allComplete = resolvedCount === steps.length && doneCount === steps.length && !hasError;
  const anyPending = canQuery && (
    summary.isPending || canary.isPending || steering.isPending || responsePolicies.isPending || episodes.isPending || rules.isPending
  );
  const isLoading = resolvedCount === 0 && anyPending;
  const isSettled = !anyPending && resolvedCount > 0;

  return {
    steps,
    doneCount,
    totalSteps: steps.length,
    resolvedCount,
    hasError,
    allComplete,
    isLoading,
    isSettled,
  };
}

export default function QuickStartChecklist() {
  const navigate = useNavigate();
  const role = useAuth((s) => s.user?.role);
  const canView = role === 'admin' || role === 'operator';
  const {
    checklistDismissed,
    checklistCollapsed,
    checklistForcedOpen,
    setChecklistDismissed,
    setChecklistCollapsed,
    startTour,
  } = useOnboarding();
  const visible = canView && (checklistForcedOpen || !checklistDismissed);
  const progress = useQuickStartProgress({ enabled: visible });

  // Auto-hide for viewers, or once dismissed or fully completed unless reopened via header ? menu.
  if (!visible || (!checklistForcedOpen && progress.allComplete)) {
    return null;
  }

  const labelText = progress.isLoading || (progress.resolvedCount === 0 && progress.hasError)
    ? '已完成 — / 6'
    : `已完成 ${progress.doneCount} / ${progress.totalSteps}`;
  const pct = progress.resolvedCount > 0 ? Math.round((progress.doneCount / progress.totalSteps) * 100) : 0;

  return (
    <section className={`quickstart-card${checklistCollapsed ? ' is-collapsed' : ''}`} aria-label="上线准备清单">
      <div className="quickstart-head">
        <div className="quickstart-title-group">
          <h2 className="quickstart-title">上线准备清单（6 步）</h2>
          <span className={`quickstart-progress-pill${progress.allComplete ? ' is-done' : ''}`}>
            {labelText}
          </span>
          <div className="quickstart-progress-track" aria-hidden="true">
            <i style={{ width: `${pct}%` }} />
          </div>
          {progress.hasError && progress.resolvedCount > 0 && (
            <span className="quickstart-partial-hint">部分指标暂不可用</span>
          )}
        </div>
        <div className="quickstart-actions">
          <Button
            type="primary"
            size="small"
            icon={<IconPlayArrow />}
            onClick={() => startTour(0)}
          >
            开始功能导览
          </Button>
          <Button
            type="text"
            size="small"
            icon={checklistCollapsed ? <IconDown /> : <IconUp />}
            onClick={() => setChecklistCollapsed(!checklistCollapsed)}
          >
            {checklistCollapsed ? '展开' : '收起'}
          </Button>
          <Button
            type="text"
            size="small"
            aria-label="隐藏上线清单"
            icon={<IconClose />}
            onClick={() => setChecklistDismissed(true)}
          >
            暂不显示
          </Button>
        </div>
      </div>

      {!checklistCollapsed && (
        <div className="quickstart-grid" role="list">
          {progress.steps.map((step, index) => (
            <button
              key={step.key}
              type="button"
              role="listitem"
              className={`quickstart-step${step.done === true ? ' is-done' : ''}`}
              onClick={() => navigate(step.route)}
            >
              <div className="quickstart-step-top">
                <span className="quickstart-step-index" aria-hidden="true">
                  {step.done === true ? <IconCheck /> : index + 1}
                </span>
                <span className="quickstart-step-status">
                  {step.done === null ? '—' : step.done ? '已完成' : '待完成'}
                </span>
              </div>
              <span className="quickstart-step-label">{step.label}</span>
              <span className="quickstart-step-hint">{step.hint}</span>
            </button>
          ))}
        </div>
      )}
    </section>
  );
}
