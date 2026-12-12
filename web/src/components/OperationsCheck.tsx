import { useEffect, useReducer } from 'react';
import { Alert, Button, Drawer, Empty, Message, Pagination, Radio } from '@arco-design/web-react';
import { IconArrowRight, IconRefresh } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import { useAuth } from '../store';
import { observation, type NodeObservation } from './NodeHealth';
import './operations-check.css';

type Topic = 'coverage' | 'delivery';
type Snapshot = {
  observed_at: string; valid_until: string; nodes: number;
  coverage: { confirmed: number; no_target: number; unverified: number; pending_decoys: number };
  delivery: { attention: number; awaiting_sample: number; unknown: number; approaching: number; high: number; write_failed: number; failures: number; queued: number };
};
type NodeCheck = NodeObservation & {
  node_id: string; name: string; can_recheck: boolean;
  coverage: 'not_deployed' | 'stopped' | 'confirmed' | 'unverified';
  desired: number; running: number; pending_decoys: number;
};
type Posture = { snapshot: Snapshot; items: NodeCheck[]; total: number };

const tabs: { label: string; value: Topic }[] = [{ label: '节点运行', value: 'coverage' }, { label: '事件投递', value: 'delivery' }];
const pageSize = 8;
const coverageLabel = { confirmed: '运行已核实', unverified: '运行待核实', not_deployed: '未部署蜜罐', stopped: '已设为停用' };

function coverageBasis(node: NodeCheck, detail: string, lastKnown: boolean) {
  switch (node.coverage) {
    case 'confirmed': return `${node.desired} 个目标均在运行，配置与规则已核实`;
    case 'not_deployed': return '请核对该节点是否需要部署蜜罐';
    case 'stopped': return '没有需要运行的蜜罐';
    case 'unverified':
      if (!node.desired) return node.running
        ? `已要求全部停用，最近仍有 ${node.running} 个实例运行` : '尚未确认停用或删除结果';
      if (lastKnown) return `目标运行 ${node.desired} 个 · ${detail}`;
      if (node.running !== node.desired) return `目标运行 ${node.desired} 个，最近报告运行 ${node.running} 个`;
      return detail;
  }
}

function diagnosis(node: NodeCheck, topic: Topic, now: number) {
  const { delivery, detail, forecast, forecastExpired, pending, lastKnown } = observation(node, now);
  if (topic === 'coverage') {
    const basis = coverageBasis(node, detail, lastKnown);
    return [coverageLabel[node.coverage], node.pending_decoys ? `${basis} · ${node.pending_decoys} 个蜜饵待就绪` : basis];
  }
  if (!delivery) return ['投递待核实', detail];
  const title = delivery.write_failed ? '本地写入失败' : delivery.high ? '队列处于高水位'
    : delivery.failures >= 3 ? '连续上传失败' : forecast ? '队列持续增长'
      : forecastExpired ? '预计到达时间已过，等待新心跳' : '未见持续积压';
  return [title, [
    `${pending?.toLocaleString() ?? '—'} 条待上传`,
    `上限 ${delivery.rate} 批/秒`,
    delivery.failures && `连续失败 ${delivery.failures} 次`,
    forecast && `按观测时的${forecast.metric === 'bytes' ? '数据量' : '条数'}增速估算，约 ${forecast.seconds_to_high} 秒到达高水位`,
  ].filter(Boolean).join(' · ')];
}

function CheckList({ data, topic, now }: { data: Posture; topic: Topic; now: number }) {
  const role = useAuth(state => state.user?.role);
  const canOperate = role === 'admin' || role === 'operator';
  const client = useQueryClient();
  const check = useMutation({
    mutationFn: (id: string) => api.post<unknown, NodeObservation>(`/operations/nodes/${encodeURIComponent(id)}/recheck`),
    retry: false,
    onSuccess: result => {
      if (!result?.health?.observed_at) return Message.warning('未收到有效的复核结果');
      const { state, detail } = observation(result, Date.parse(result.health.observed_at));
      const message = `已收到新观测 · ${detail}`;
      if (state === 'healthy') Message.success(message);
      else Message.warning(message);
    },
    onError: error => { Message.warning(errorMessage(error)); },
    onSettled: () => {
      void client.invalidateQueries({ queryKey: ['operations'] });
      void client.invalidateQueries({ queryKey: ['nodes'] });
    },
  });
  if (!data.total) return <Empty description="暂无纳管节点" />;
  return <ul className="check-list">{data.items.map(node => {
    const id = encodeURIComponent(node.node_id);
    const [title, detail] = diagnosis(node, topic, now);
    const loading = check.isPending && check.variables === node.node_id;
    return <li key={node.node_id}>
      <div className="check-node"><strong>{node.name}</strong><span>{title}</span></div>
      <p>{detail}</p>
      <small>{node.health?.observed_at ? `观测于 ${formatTime(node.health.observed_at)}` : '尚无有效观测'}</small>
      <div className="check-actions">
        <Link to={`/nodes?node_id=${id}`}>查看节点</Link>
        {topic === 'coverage' && <Link to={`/pots?focus_node=${id}`}>核对蜜罐</Link>}
        {topic === 'coverage' && node.pending_decoys > 0 && <Link to={`/decoys?focus_node=${id}`}>查看蜜饵</Link>}
        {canOperate && node.can_recheck && <Button size="small" loading={loading} disabled={check.isPending && !loading}
          onClick={() => check.mutate(node.node_id)}>实时复核</Button>}
      </div>
    </li>;
  })}</ul>;
}

function CheckSummary({ topic, data }: { topic: Topic; data: Snapshot }) {
  const { nodes, coverage: c, delivery: d } = data;
  const rows = topic === 'coverage'
    ? [['运行已核实', c.confirmed], ['运行待核实', c.unverified], ['无运行目标', c.no_target], ['未就绪蜜饵', c.pending_decoys]]
    : [['需关注节点', d.attention], ['接近高水位', d.approaching], ['已达高水位', d.high], ['缺少观测', d.unknown]];
  return <>
    <dl className="check-kpis">{rows.map(([label, count]) => <div key={label}><dt>{label}</dt><dd>{count}</dd></div>)}</dl>
    <p className="check-note">{topic === 'coverage'
      ? '仅统计纳管节点最近 90 秒内核实的实例运行、配置与规则。业务地址覆盖请查看「网段与 VLAN」。'
      : `有 ${nodes - d.unknown} 个节点报告了 ${d.queued.toLocaleString()} 条待上传事件。连续两个采样区间增长时才预估未来 5 分钟的风险。${d.awaiting_sample ? `另有 ${d.awaiting_sample} 个节点的预测已到期，等待新观测。` : ''}`}</p>
    <small>截至 {formatTime(data.observed_at)} · {nodes} 个节点</small>
  </>;
}

function overview(topic: Topic, data?: Snapshot) {
  if (!data || !data.nodes) return { label: topic === 'coverage' ? '节点运行' : '事件投递', note: data && '暂无纳管节点' };
  const { nodes, coverage: c, delivery: d } = data;
  if (topic === 'coverage') return {
    label: `${c.confirmed} / ${nodes} 个节点运行已核实`,
    note: `${c.unverified} 个待核实 · ${c.no_target} 个无运行目标` + (c.pending_decoys ? ` · ${c.pending_decoys} 个蜜饵待就绪` : ''),
    attention: c.unverified || c.pending_decoys,
  };
  if (d.attention) return {
    label: `${d.attention} 个节点投递需关注`,
    note: `${d.approaching} 个接近高水位 · ${d.unknown} 个缺少观测`,
    attention: true,
  };
  return {
    label: d.unknown ? `${d.unknown} 个节点缺少投递观测` : '未见持续积压',
    note: `${nodes - d.unknown} / ${nodes} 个节点已上报` + (nodes > d.unknown ? ` · ${d.queued.toLocaleString()} 条待上传` : ''),
    attention: d.unknown,
  };
}

export default function OperationsCheck() {
  const [params, setParams] = useSearchParams();
  const selected = params.get('check');
  const open = selected === 'delivery' || selected === 'coverage';
  const topic: Topic = selected === 'delivery' ? 'delivery' : 'coverage';
  const current = Number(params.get('check_page'));
  const page = open && Number.isSafeInteger(current) && current > 0 ? current : 1;
  const select = (next?: Topic, index = 1, replace = false) => {
    const search = new URLSearchParams(params);
    if (next) search.set('check', next); else search.delete('check');
    if (index > 1) search.set('check_page', String(index)); else search.delete('check_page');
    setParams(search, { replace });
  };
  const query = useQuery<Posture>({
    queryKey: ['operations', 'posture', topic, page],
    queryFn: async ({ signal }) => {
      const response = await api.get<unknown, Posture>('/operations/posture', { params: { topic, page, page_size: pageSize }, signal });
      if (!response?.snapshot?.coverage || !response?.snapshot?.delivery || !Array.isArray(response.items)) throw new Error('巡检数据不完整');
      return response;
    },
    refetchInterval: 30_000,
    retry: false,
  });
  const snapshot = query.data?.snapshot;
  const start = Date.parse(snapshot?.observed_at || '');
  const now = start + Math.max(0, Date.now() - query.dataUpdatedAt);
  const expires = Date.parse(snapshot?.valid_until || '');
  const [, redraw] = useReducer((n: number) => n + 1, 0);
  const { refetch, dataUpdatedAt } = query;
  // Do not keep a green aggregate on screen past the earliest server expiry.
  useEffect(() => {
    const delay = expires - start + dataUpdatedAt - Date.now();
    if (!Number.isFinite(delay) || delay <= 0) return;
    const timer = window.setTimeout(() => { redraw(); void refetch(); }, delay + 1);
    return () => window.clearTimeout(timer);
  }, [dataUpdatedAt, expires, start, refetch]);
  const lastPage = Math.max(1, Math.ceil((query.data?.total ?? 0) / pageSize));
  useEffect(() => {
    if (query.isSuccess && page > lastPage) select(topic, lastPage, true);
  }, [page, lastPage, query.isSuccess, topic]);
  const fresh = !query.isError && snapshot && now < expires;
  const unavailable = query.isPending || query.isFetching ? '正在读取巡检数据…' : '巡检数据暂不可用';
  return <>
    {tabs.map(tab => {
      const { label, note, attention } = overview(tab.value, fresh ? snapshot : undefined);
      return <button key={tab.value} className="overview-state" onClick={() => select(tab.value)}>
        <span className={`overview-state-dot${attention ? ' attention' : ''}`} />
        <div><strong>{label}</strong><small>{note || unavailable}</small></div><IconArrowRight />
      </button>;
    })}
    <Drawer title="节点巡检" visible={open} width={560} footer={null} onCancel={() => select(undefined, 1, true)} unmountOnExit>
      <div className="operations-check">
        <div className="check-tools">
          <Radio.Group type="button" value={topic} options={tabs} onChange={(value: Topic) => select(value, 1, true)} />
          <Button size="small" aria-label="刷新巡检" icon={<IconRefresh />} loading={query.isFetching} onClick={() => void refetch()} />
        </div>
        {!fresh || !query.data ? <Alert type={query.isFetching ? 'info' : 'warning'} content={unavailable} /> : <>
          <CheckSummary topic={topic} data={snapshot} />
          <CheckList data={query.data} topic={topic} now={now} />
          {lastPage > 1 && <Pagination simple total={query.data.total} current={page} pageSize={pageSize}
            onChange={next => select(topic, next, true)} />}
        </>}
      </div>
    </Drawer>
  </>;
}
