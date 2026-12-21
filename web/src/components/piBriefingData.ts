import { api } from '../api';

export const addressPath = '/dashboard?check=addresses';
const links = {
  coverage: '/dashboard?check=coverage',
  delivery: '/dashboard?check=delivery',
  alerts: '/alerts?status=new',
} as const;

export const interactionKinds = {
  web: { label: '动态业务交互', type: 'web.ai_interaction' },
  chat: { label: '业务对话', type: 'web.ai_chat' },
  terminal: { label: '模拟终端', type: 'terminal.ai_interaction' },
} as const;
export type InteractionKind = keyof typeof interactionKinds;
export const interactionKeys = Object.keys(interactionKinds) as InteractionKind[];
type Deployment = { configured: number; applied: number };
type ModelConfig = { configured: number; unconfigured: number; invalid: number; unverified: number };
type Counts = { model: number; fallback: number; unconfigured: number; local: number; unknown: number };
type Activity = Record<InteractionKind, Counts> & { probes?: { observed: number; limited: number; unknown: number } };
export type InteractionReview = Record<InteractionKind, Deployment> & { model_config?: ModelConfig; activity?: Activity };

export function interactionPath(kind: InteractionKind | 'probes', observedAt: string) {
  const to = new Date(observedAt);
  const from = new Date(to.getTime() - 24 * 60 * 60 * 1000);
  return '/events?' + new URLSearchParams({
    view: 'raw', event_type: kind === 'probes' ? 'web.ai_defense' : interactionKinds[kind].type,
    from: from.toISOString(), to: to.toISOString(),
  });
}

const isCount = (n: number) => Number.isSafeInteger(n) && n >= 0;
function validInteractions(review: InteractionReview) {
  const m = review?.model_config;
  if (m !== undefined) {
    if (!m || ![m.configured, m.unconfigured, m.invalid, m.unverified].every(isCount)) return false;
    const total = m.configured + m.unconfigured + m.invalid + m.unverified;
    if (!isCount(total) || total !== review.web?.configured + review.terminal?.configured) return false;
  }
  const p = review?.activity?.probes;
  if (p !== undefined && (!p || ![p.observed, p.limited, p.unknown].every(isCount))) return false;
  return interactionKeys.every(key => {
    const d = review?.[key];
    if (!d || !isCount(d.configured) || !isCount(d.applied) || d.applied > d.configured) return false;
    if (review.activity === undefined) return true;
    const c = review.activity?.[key];
    return c && [c.model, c.fallback, c.unconfigured, c.local, c.unknown].every(isCount) && c.unconfigured <= c.fallback;
  }) && (review.web.configured > 0 || review.terminal.configured > 0) &&
    review.chat.configured <= review.web.configured && review.chat.applied <= review.web.applied;
}

export type Topic = keyof typeof links;
export type Objective = 'shift' | 'coverage' | 'delivery';
type Metric = { label: string; value: number; focus?: 'urgent' | 'aging' | 'addresses' };
export type Evidence = { topic: Topic; metrics: Metric[] };
export type Snapshot = { observedAt: string; topics: Topic[]; records: Evidence[] };
export type SteeringSummarySnapshot = {
  network_domains?: number;
  active_traction_leases?: number;
  active_darkip_leases?: number;
  conflict_yielded_leases?: number;
};
export type Briefing = {
  runID: string;
  expiresAt: string;
  summary_source: 'snapshot' | 'model';
  summary: string;
  interactions?: InteractionReview;
  steering?: SteeringSummarySnapshot;
  recommendations: { topic: Topic; reason: string; action: string; path: string }[];
};
export type Plan = { run_id: string; observed_at: string; expires_at: string; topics: Topic[] };
export const topics = Object.keys(links) as Topic[];
export const hasText = (value: unknown): value is string => typeof value === 'string' && !!value.trim();

export type Report = Omit<Briefing, 'runID' | 'expiresAt'>;
export type LocalResult = { report: Briefing; snapshot: Snapshot };

export function validPlan(plan: Plan, objective: Objective) {
  return hasText(plan?.run_id) && /^[a-zA-Z0-9_-]{1,80}$/.test(plan.run_id) &&
    Date.parse(plan.expires_at) > Date.parse(plan.observed_at) && Array.isArray(plan.topics) &&
    plan.topics.length > 0 && new Set(plan.topics).size === plan.topics.length &&
    plan.topics.every((topic) => topics.includes(topic)) && (objective === 'shift' || plan.topics.includes(objective));
}

export function readMetrics(item: Evidence, topic: Topic) {
  if (item?.topic !== topic || !Array.isArray(item.metrics) || !item.metrics.length ||
      !item.metrics.every((metric) => hasText(metric?.label) && isCount(metric.value))) return;
  return item.metrics.map(({ label, value, focus }) => ({
    label, value, focus: topic === 'alerts' && (focus === 'urgent' || focus === 'aging') ||
      topic === 'coverage' && focus === 'addresses' ? focus : undefined,
  }));
}

function validSteering(steering: SteeringSummarySnapshot | undefined) {
  if (steering === undefined) return true;
  return Boolean(steering) && [
    steering.network_domains,
    steering.active_traction_leases,
    steering.active_darkip_leases,
    steering.conflict_yielded_leases,
  ].every((v) => v === undefined || isCount(v));
}

export function readReport(answer: Report, plan: Plan): Briefing | undefined {
  if (!hasText(answer?.summary) || !['snapshot', 'model'].includes(answer.summary_source) ||
      (answer.interactions !== undefined && (!plan.topics.includes('coverage') || !validInteractions(answer.interactions))) ||
      !validSteering(answer.steering) ||
      !Array.isArray(answer.recommendations) || !answer.recommendations.every((item) =>
        plan.topics.includes(item?.topic) && hasText(item.reason) && hasText(item.action) &&
        (item.path === links[item.topic] || item.topic === 'coverage' && item.path === addressPath)) ||
      new Set(answer.recommendations.map(({ topic }) => topic)).size !== answer.recommendations.length) return;
  return { summary: answer.summary, summary_source: answer.summary_source, recommendations: answer.recommendations,
    interactions: answer.interactions, steering: answer.steering, runID: plan.run_id, expiresAt: plan.expires_at };
}

// Keep the local path independent of the lazily loaded Pi runtime.
export async function localBriefing(objective: Objective, signal: AbortSignal): Promise<LocalResult> {
  const data = await api.post<unknown, Plan & Report & { records: Evidence[] }>('/operations/pi/snapshot', { objective }, { signal });
  const invalid = new Error('本地统计不完整，请刷新。');
  if (!validPlan(data, objective) || data.summary_source !== 'snapshot' || data.topics.length !== (objective === 'shift' ? 3 : 1) ||
      !Array.isArray(data.records) || data.records.length !== data.topics.length) throw invalid;
  const report = readReport(data, data);
  if (!report) throw invalid;
  const records = data.topics.map((topic, index) => {
    const metrics = readMetrics(data.records[index], topic);
    if (!metrics) throw invalid;
    return { topic, metrics };
  });
  return { report, snapshot: { observedAt: data.observed_at, topics: data.topics, records } };
}
