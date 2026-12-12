import { api } from '../api';

export const addressPath = '/dashboard?check=addresses';
const links = {
  coverage: '/dashboard?check=coverage',
  delivery: '/dashboard?check=delivery',
  alerts: '/alerts?status=new',
} as const;

export type Topic = keyof typeof links;
export type Objective = 'shift' | 'coverage' | 'delivery';
type Metric = { label: string; value: number; focus?: 'urgent' | 'aging' | 'addresses' };
export type Evidence = { topic: Topic; metrics: Metric[] };
export type Snapshot = { observedAt: string; topics: Topic[]; records: Evidence[] };
export type Briefing = {
  runID: string;
  expiresAt: string;
  summary_source: 'snapshot' | 'model';
  summary: string;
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
      !item.metrics.every((metric) => hasText(metric?.label) && Number.isSafeInteger(metric.value) && metric.value >= 0)) return;
  return item.metrics.map(({ label, value, focus }) => ({
    label, value, focus: topic === 'alerts' && (focus === 'urgent' || focus === 'aging') ||
      topic === 'coverage' && focus === 'addresses' ? focus : undefined,
  }));
}

export function readReport(answer: Report, plan: Plan): Briefing | undefined {
  if (!hasText(answer?.summary) || !['snapshot', 'model'].includes(answer.summary_source) ||
      !Array.isArray(answer.recommendations) || !answer.recommendations.every((item) =>
        plan.topics.includes(item?.topic) && hasText(item.reason) && hasText(item.action) &&
        (item.path === links[item.topic] || item.topic === 'coverage' && item.path === addressPath)) ||
      new Set(answer.recommendations.map(({ topic }) => topic)).size !== answer.recommendations.length) return;
  return { summary: answer.summary, summary_source: answer.summary_source, recommendations: answer.recommendations,
    runID: plan.run_id, expiresAt: plan.expires_at };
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
