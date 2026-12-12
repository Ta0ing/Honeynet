import { useState } from 'react';
import { Alert, Button, Drawer, Message, Select, Space } from '@arco-design/web-react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { isAxiosError } from 'axios';
import { Link } from 'react-router-dom';
import { api, formatTime } from '../api';
import { useAuth } from '../store';
import { addressPath, interactionKeys, interactionKinds, interactionPath, type Topic as BriefingTopic } from './piBriefingData';
import './followups.css';

const path = '/operations/followups';
type Topic = BriefingTopic | 'interaction';
const topics = {
  alerts: { label: '待确认告警', to: '/alerts?status=new' },
  coverage: { label: '运行核查', to: '/dashboard?check=coverage' },
  delivery: { label: '事件投递', to: '/dashboard?check=delivery' },
};
const changes = {
  pending: '待首次复核', unknown: '观测不足', scope_changed: '节点范围已变', mixed: '有增有减',
  increased: '指标上升', decreased: '指标下降', stable: '指标持平',
};

const outcomes = { verified: '已核实', handed_off: '已转交', stopped: '停止观察' };
type Outcome = keyof typeof outcomes;
type Counter = { label: string; value: number; focus?: string };
type Followup = {
  id: string; topic: Topic; from_pi: boolean; change: keyof typeof changes; checks: number;
  started_at: string; checked_at: string; next_check_at: string | null; finished_at: string | null;
  baseline: Counter[]; current: Counter[]; source?: 'manual' | 'model' | 'snapshot'; outcome?: Outcome;
  history?: { at: string; via: 'manual' | 'scheduled'; change: keyof typeof changes; values: Counter[] }[];
};
type List = { items: Followup[]; server_time: string };
type Action = { topic: Topic; run_id?: string } | { id: string; action: 'check' }
  | { id: string; action: 'finish'; checks: number; outcome: Outcome };

// An older server may have sampled a topic it did not understand. Missing
// or malformed metrics invalidate the comparison, including historical ones.
function counters(values: Counter[]) {
  return Array.isArray(values) && values.every(v => typeof v?.label === 'string' && v.label.trim() &&
    Number.isSafeInteger(v.value) && v.value >= 0) ? values : [];
}

function reviewForDisplay(row: Followup): Followup {
  const baseline = counters(row.baseline);
  const current = counters(row.current);
  const trend = (values: Counter[], change: Followup['change']) =>
    baseline.length && values.length && Object.hasOwn(changes, change) ? change : 'unknown';
  const history = Array.isArray(row.history) ? row.history.filter(record => record?.at).map(record => {
    const values = counters(record.values);
    return { ...record, values, change: trend(values, record.change) };
  }) : [];
  return { ...row, baseline, current, history, change: trend(current, row.change) };
}

function useReview() {
  const owner = useAuth((s) => s.user?.id);
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (request: Action) => {
      if ('topic' in request) await api.post(path, request);
      else await api.post(path + '/' + encodeURIComponent(request.id) + '/' + request.action,
        request.action === 'finish' ? { checks: request.checks, outcome: request.outcome } : undefined);
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['followups', owner] }),
    onError: (err) => {
      const status = isAxiosError(err) && err.response?.status;
      Message.error(status === 410 ? '建议已过期或已跟进，请刷新本地统计。'
        : status === 409 ? '已有跟进或记录已更新，请查看最新状态。'
        : status === 404 ? '记录已结束或不存在。' : '跟进操作失败，请稍后重试。');
    },
  });
}

export function FollowSuggestion({ topic, runID, expired, onNavigate }: {
  topic: Topic; runID: string; expired: boolean; onNavigate: () => void;
}) {
  const create = useReview();
  const status = isAxiosError(create.error) && create.error.response?.status;
  if (create.isSuccess || status === 409) return <Followups initial={topic} onNavigate={onNavigate} />;
  if (topic === 'interaction' && expired) return <small>已过期，请刷新本地统计</small>;
  return <Button type="text" size="small" loading={create.isPending} disabled={expired || status === 410}
    onClick={() => create.mutate({ topic, run_id: runID }, {
      onSuccess: () => Message.success('已加入跟进，每 5 分钟复核本地指标。'),
    })}>加入跟进</Button>;
}

function Comparison({ item, now, close, submit }: {
  item: Followup; now: string; close: () => void; submit: ReturnType<typeof useReview>;
}) {
  const [ending, setEnding] = useState(false);
  const pending = item.checks === 0;
  const missing = !item.baseline.length || !item.current.length;
  const late = item.next_check_at && Date.parse(item.next_check_at) + 90_000 < Date.parse(now);
  const comparable = !pending && item.change !== 'unknown' && item.change !== 'scope_changed';
  const kind = item.topic;
  const interaction = kind === 'interaction';
  const topic = interaction ? { label: 'AI 交互核查', to: '/pots' } : topics[kind];
  const finished = item.finished_at;
  const addresses = item.topic === 'coverage' && item.current.find(metric => metric.focus === 'addresses');
  const changeText = (value: Followup['change']) => value === 'scope_changed' && (addresses || interaction) ? '核查范围已变' : changes[value];
  const labels = new Set([...item.baseline, ...item.current].map(metric => metric.label));
  return <article className="followup-item">
    <header>
      <h3><Link to={topic.to} onClick={close}>{topic.label}</Link>{item.from_pi ? <small>{interaction ? 'Pi 取证 · 本地统计' : 'Pi 模型排序'}</small> : item.source === 'snapshot' && <small>本地简报</small>}</h3>
      <span className={'followup-state ' + (late ? 'late' : item.change)}>
        {late ? '复核延迟' : finished && pending ? '未复核' : changeText(item.change)}
      </span>
    </header>
    <p>基线 {formatTime(item.started_at)} · 复核 {item.checks} 次</p>
    {missing && <p>缺少基线或最近一次复核指标，无法比较。</p>}
    {addresses && <p>{addresses.value === 0 && '暂无授权清单，业务 IP 覆盖未核实。'}
      <Link to={addressPath} onClick={close}>核对业务地址清单</Link>
    </p>}
    {interaction && <>
      <p>趋势只比较待核实的部署数。各次复核统计此前 24 小时的全站交互事件。</p>
      {item.current.some(metric => metric.focus === 'activity')
        ? <div className="followup-events"><Space size={8} wrap><span>查看本次事件</span>{interactionKeys.map(key => <Link key={key}
          to={interactionPath(key, item.checked_at)} onClick={close}>{interactionKinds[key].label}</Link>)}</Space></div>
        : <p>本次没有可用的事件统计。</p>}
    </>}
    <table>
      <thead><tr><th>指标</th><th>基线</th><th>最近</th><th>变化</th></tr></thead>
      <tbody>{[...labels].map(label => {
        const before = item.baseline.find(metric => metric.label === label);
        const current = item.current.find(metric => metric.label === label);
        const delta = before && current ? current.value - before.value : undefined;
        return <tr key={label}>
          <th scope="row">{label}</th>
          <td>{before?.value.toLocaleString() ?? '—'}</td>
          <td>{pending ? '—' : current?.value.toLocaleString() ?? '—'}</td>
          <td>{comparable && delta !== undefined ? (delta > 0 ? '+' : '') + delta.toLocaleString() : '—'}</td>
        </tr>;
      })}</tbody>
    </table>
    {!!item.history?.length && <details className="followup-history">
      <summary>最近 {item.history.length} 次复核</summary>
      <ol>{[...item.history].reverse().map((record, i) => <li key={i}>
        <div>{formatTime(record.at)} · {record.via === 'scheduled' ? '自动' : '手动'} · {changeText(record.change)}</div>
        <p>{record.values.map(({ label, value }) => label + ' ' + value.toLocaleString()).join('，') || '本次没有可用指标。'}</p>
      </li>)}</ol>
    </details>}
    <footer>
      {finished
        ? <><strong>{(addresses || interaction) && item.outcome === 'verified' ? '已完成人工核查' : item.outcome ? outcomes[item.outcome] : '已结束'}</strong><span>结束于 {formatTime(finished)}</span></>
        : <>
          <span>{pending ? '首次计划 ' + formatTime(item.next_check_at || '') : '复核于 ' + formatTime(item.checked_at)}</span>
          <Space size={4}>
            {!ending && <Button type="text" size="small" disabled={submit.isPending}
              onClick={() => submit.mutate({ id: item.id, action: 'check' })}>立即复核</Button>}
            <Button type="secondary" size="small" disabled={submit.isPending}
              onClick={() => setEnding(!ending)}>{ending ? '取消' : '结束跟进'}</Button>
          </Space>
        </>}
    </footer>
    {ending && !finished && <div className="followup-finish">
      <p>选择结论后停止复核并归档。转交仅作记录。{(addresses || interaction) && '“已核实”仅表示完成人工核查。'}</p>
      <Space size={4} wrap>
        {(Object.keys(outcomes) as Outcome[]).map((outcome) =>
          <Button key={outcome} size="small" disabled={submit.isPending || (pending || missing) && outcome === 'verified'}
            onClick={() => submit.mutate({ id: item.id, action: 'finish', checks: item.checks, outcome })}>
            {outcomes[outcome]}
          </Button>)}
      </Space>
    </div>}
  </article>;
}

type ReviewProps = { initial?: Topic; onNavigate?: () => void };
export default function Followups(props: ReviewProps) {
  const user = useAuth((s) => s.user);
  if (user?.role !== 'operator' && user?.role !== 'admin') return null;
  return <Reviews key={user.id} owner={user.id} {...props} />;
}

function Reviews({ owner, initial, onNavigate }: ReviewProps & { owner: string }) {
  const [open, setOpen] = useState(false);
  const [topic, setTopic] = useState<Topic>(initial ?? 'alerts');
  const close = () => setOpen(false);
  const navigate = () => { close(); onNavigate?.(); };
  const submit = useReview();
  const list = useQuery({
    queryKey: ['followups', owner], enabled: open, retry: false, refetchInterval: open ? 60_000 : false,
    queryFn: ({ signal }) => api.get<unknown, List>(path, { signal, params: { include_interaction: 1 } }),
  });
  const items = Array.isArray(list.data?.items) ? list.data.items
    .filter(item => item?.topic === 'interaction' || Object.hasOwn(topics, item?.topic))
    .map(reviewForDisplay) : [];
  const active = items.filter((item) => !item.finished_at);
  if (initial) active.sort((a, b) => Number(b.topic === initial) - Number(a.topic === initial));
  const done = items.filter((item) => item.finished_at);
  const existing = active.some((item) => item.topic === topic);
  const show = (item: Followup) => <Comparison key={item.id + '-' + item.checks} item={item} now={list.data!.server_time} close={navigate} submit={submit} />;
  return <>
    <Button type="text" size="small" onClick={() => setOpen(true)}>{initial ? '查看跟进' : '我的跟进'}</Button>
    <Drawer title="我的跟进" width={510} visible={open} onCancel={close} unmountOnExit footer={null}>
      <div className="followups">
        <p>每 5 分钟在本地复核，不调用模型。指标变化仅供对照。</p>
        {initial !== 'interaction' && <div className="followup-create">
          <Select value={topic} onChange={setTopic} aria-label="跟进主题"
            options={Object.entries(topics).map(([value, { label }]) => ({ value, label }))} />
          <Button type="primary" disabled={existing || !list.isSuccess || submit.isPending}
            onClick={() => submit.mutate({ topic })}>{existing ? '跟进中' : '开始跟进'}</Button>
        </div>}
        {list.isError ? <Alert type="error" content={<>无法读取跟进。<Button type="text" size="small" onClick={() => list.refetch()}>重试</Button></>} />
          : list.isPending ? <p role="status">正在读取…</p> : <>
            {active.length ? active.map(show) : <p role="status">暂无进行中的跟进。</p>}
            {!!done.length && <details><summary>已结束（{done.length}）</summary>{done.map(show)}</details>}
            {items.length === 20 && <p>仅显示最近 20 条，进行中的跟进排在前面。</p>}
          </>}
      </div>
    </Drawer>
  </>;
}
