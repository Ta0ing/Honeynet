import { Agent, type AgentTool } from '@earendil-works/pi-agent-core';
import { createAssistantMessageEventStream, type AssistantMessage, type Model } from '@earendil-works/pi-ai';
import { isAxiosError } from 'axios';
import { api } from '../api';

import { hasText, readMetrics, readReport, topics, validPlan, type Briefing, type Evidence, type Objective, type Plan, type Report, type Snapshot } from './piBriefingData';

// Pi needs a model descriptor and usage fields. The Go adapter handles all
// provider calls and doesn't expose credentials, token limits or billing.
const cost = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };
const model: Model<'honeynet'> = {
  id: 'operations', name: 'Honeynet', api: 'honeynet', provider: 'honeynet', baseUrl: '/api/v1/operations/pi',
  input: ['text'], reasoning: false, contextWindow: 0, maxTokens: 0, cost,
};

function response(content: AssistantMessage['content'], stopReason: 'toolUse' | 'stop') {
  const stream = createAssistantMessageEventStream();
  const partial: AssistantMessage = {
    role: 'assistant', model: model.id, api: model.api, provider: model.provider, timestamp: Date.now(),
    usage: { ...cost, totalTokens: 0, cost: { ...cost, total: 0 } }, stopReason: 'pending', content: [],
  };
  stream.push({ type: 'start', partial });
  stream.push({ type: 'done', reason: stopReason, message: { ...partial, stopReason, content } });
  stream.end();
  return stream;
}

function requestError(error: unknown) {
  if (isAxiosError(error)) {
    const status = error.response?.status;
    if (error.response?.data?.code === 'AI_DISABLED') return 'AI 未启用或配置不完整，请重新检查模型状态。';
    if (error.response?.data?.code === 'PI_INVALID_RESPONSE') return 'Pi 排序无法核验，未采用模型结果。';
    if (status === 403) return '当前账号没有运营研判权限。';
    if (status === 404 || status === 410) return '本次取证已过期或不可用，请重新生成。';
    if (status === 429) return '研判请求过于频繁，请稍后重试。';
    if (error.code === 'ECONNABORTED' || status === 504) return '研判超时，请重新生成。';
  }
  return '研判服务暂不可用，请稍后重试。';
}

export async function runBriefing(objective: Objective, signal: AbortSignal, update: (snapshot: Snapshot) => void): Promise<Briefing> {
  signal.throwIfAborted();
  let plan: Plan | undefined;
  let report: Briefing | undefined;
  let failure = '';
  const records: Evidence[] = [];

  // Agent converts tool exceptions into toolResult messages. Stop on the
  // first failure so no further evidence or synthesis request is issued.
  function stop(message: string): never {
    failure ||= message;
    throw new Error(failure);
  }
  async function request<T>(path: string, data?: object) {
    signal.throwIfAborted();
    if (failure) throw new Error(failure);
    try {
      return await api.request<unknown, T>({ url: '/operations/pi/' + path, method: data ? 'POST' : 'GET', data, signal, timeout: 125_000 });
    } catch (error) {
      return stop(requestError(error));
    }
  }

  const tools: AgentTool[] = topics.map((topic) => ({
    name: topic, label: topic, description: `Read the frozen ${topic} counters for the current run.`,
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    async execute(id) {
      if (!plan || id !== topic || plan.topics[records.length] !== topic) return stop('取证范围与本次计划不符。');
      const item = await request<Evidence & { receipt: string }>(`runs/${plan.run_id}/evidence/${topic}`);
      const metrics = readMetrics(item, topic);
      if (!metrics || !hasText(item.receipt)) return stop('取证数据不完整，请重新生成。');
      records.push({ topic, metrics });
      return { content: [{ type: 'text', text: JSON.stringify(metrics) }], details: item.receipt };
    },
  }));

  const agent = new Agent({
    initialState: { tools, model },
    toolExecution: 'sequential',
    streamFn: async (_, { messages }) => {
      if (!plan) {
        const next = await request<Plan>('plan', { objective });
        if (!validPlan(next, objective)) return stop('取证计划无效，已停止研判。');
        plan = next;
        update({ observedAt: plan.observed_at, topics: plan.topics, records: [] });
        return response(plan.topics.map((topic) => ({ type: 'toolCall', name: topic, id: topic, arguments: {} })), 'toolUse');
      }

      const results = messages.filter((message) => message.role === 'toolResult');
      if (report || results.length !== plan.topics.length) return stop('工具结果不完整，已停止研判。');
      const evidence = plan.topics.map((topic, index) => {
        const { toolName, toolCallId, isError, details } = results[index];
        if (isError || toolName !== topic || toolCallId !== topic || !hasText(details)) return stop('取证失败，请重新生成。');
        return { topic, receipt: details };
      });
      const answer = await request<Report>(`runs/${plan.run_id}/summary`, { evidence });
      report = readReport(answer, plan);
      if (!report) return stop('研判结果无法核验，请重新生成。');
      return response([{ type: 'text', text: answer.summary }], 'stop');
    },
  });
  const abort = () => agent.abort();
  signal.addEventListener('abort', abort, { once: true });
  const unsubscribe = agent.subscribe((event) => {
    if (event.type !== 'tool_execution_end' || !plan || signal.aborted) return;
    if (event.isError) {
      failure ||= '取证失败，请重新生成。';
      agent.abort();
    } else {
      update({ observedAt: plan.observed_at, topics: plan.topics, records: [...records] });
    }
  });
  try {
    await agent.prompt(objective);
    signal.throwIfAborted();
    if (failure || !report || agent.state.errorMessage) throw new Error(failure || '研判未能完成，请重试。');
    return report;
  } finally {
    unsubscribe();
    signal.removeEventListener('abort', abort);
  }
}
