import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Drawer, Radio, Space } from '@arco-design/web-react';
import { IconArrowRight, IconLoading, IconRobot, IconSafe } from '@arco-design/web-react/icon';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api, formatTime } from '../api';
import { useAuth } from '../store';
import { addressPath, localBriefing, type Briefing, type LocalResult, type Objective, type Snapshot, type Topic } from './piBriefingData';
import { FollowSuggestion } from './Followups';
import PiBriefingInteractions from './PiBriefingInteractions';
import './piBriefing.css';

const objectives = [
  { value: 'shift', label: '值班简报' },
  { value: 'coverage', label: '运行核查' },
  { value: 'delivery', label: '投递排查' },
];
const labels: Record<Topic, string> = { alerts: '待确认告警', coverage: '蜜罐运行状态', delivery: '事件投递' };
type Props = { onConfigure?: () => void };
type Status = { enabled: boolean; configured: boolean; pi_enabled?: boolean; pi_configured?: boolean; pi_local_only?: boolean };
type Result = { snapshot?: Snapshot; report?: Briefing; error?: string; running?: boolean; cancelled?: boolean; loading?: boolean; usedModel?: boolean };

function EvidenceList({ snapshot, onOpen }: { snapshot: Snapshot; onOpen?: () => void }) {
  return <section className="pi-evidence">
    <h3>核查统计记录 <small>采集于 {formatTime(snapshot.observedAt)}</small></h3>
    {snapshot.records.map(({ topic, metrics }) => <article key={topic}>
      <h4>{labels[topic]}</h4>
      <dl>{metrics.map(({ label, value, focus }) => {
        const count = value.toLocaleString('zh-CN');
        return <div key={label}>
          <dt>{label}</dt>
          <dd>{onOpen && focus && focus !== 'addresses' && value > 0
            ? <Link to={`/alerts?status=new&focus=${focus}`} onClick={onOpen} aria-label={`查看${focus === 'urgent' ? '高危及紧急' : '已满一小时'}的待确认告警 ${count} 条`}>{count}</Link>
            : count}</dd>
        </div>;
      })}</dl>
      {topic === 'coverage' && metrics.some(item => item.label === '运行已核实 Web 蜜罐') && <p><small>
        AI 防御默认关闭，业务对话和模拟终端需单独启用。未启用不影响覆盖核查。节点能力、配置回执和运行心跳均已核实才计为“已生效”。模型是否参与响应，请查看交互事件。
      </small></p>}
    </article>)}
  </section>;
}

export default function PiBriefing(props: Props) {
  const user = useAuth((state) => state.user);
  const role = user?.role;
  if (!user || (role !== 'admin' && role !== 'operator')) return null;
  return <BriefingDrawer key={user.id} {...props} admin={role === 'admin'} />;
}

function BriefingDrawer({ admin, onConfigure }: Props & { admin: boolean }) {
  const [visible, setVisible] = useState(false);
  const [objective, setObjective] = useState<Objective>('shift');
  const [{ snapshot, report, error, running, loading, cancelled, usedModel }, setResult] = useState<Result>({});
  const local = useRef<LocalResult>();
  const active = useRef<AbortController>();
  const [expired, setExpired] = useState(false);
  const status = useQuery({
    queryKey: ['ai', 'status'], enabled: visible, staleTime: 0, retry: false, refetchOnWindowFocus: false,
    queryFn: ({ signal }) => api.get<unknown, Status>('/ai/status', { signal }),
  });
  const settings = status.data;
  const enabled = settings?.pi_enabled ?? settings?.enabled;
  const configured = settings?.pi_configured ?? settings?.configured;
  const ready = status.isSuccess && enabled === true && configured === true;
  const checking = status.isPending || status.isFetching;

  useEffect(() => () => active.current?.abort(), []);
  useEffect(() => {
    setExpired(false);
    if (!visible || !report) return;
    const timer = window.setTimeout(() => setExpired(true), Math.max(0, Date.parse(report.expiresAt) - Date.now()));
    return () => window.clearTimeout(timer);
  }, [visible, report]);
  function cancel() {
    active.current?.abort();
    active.current = undefined;
  }
  function close() {
    cancel();
    setVisible(false);
  }
  async function refresh(goal: Objective) {
    cancel();
    setObjective(goal);
    const controller = new AbortController();
    active.current = controller;
    local.current = undefined;
    setResult({ loading: true });
    try {
      const result = await localBriefing(goal, controller.signal);
      if (controller.signal.aborted) return;
      local.current = result;
      setResult(result);
    } catch {
      if (!controller.signal.aborted) setResult({ error: '无法读取本地统计，请刷新后重试。' });
    } finally {
      if (active.current === controller) active.current = undefined;
    }
  }
  async function start() {
    if (active.current || !ready || checking) return;
    const controller = new AbortController();
    const { signal } = controller;
    active.current = controller;
    setResult({ running: true });
    try {
      const { runBriefing } = await import('./piBriefingAgent');
      const result = await runBriefing(objective, signal, (progress) => {
        if (!signal.aborted) setResult({ running: true, snapshot: progress });
      });
      if (!signal.aborted) setResult((state) => ({ snapshot: state.snapshot, report: result, usedModel: true }));
    } catch (cause) {
      if (signal.aborted) return;
      const message = cause instanceof Error && !(cause instanceof TypeError) ? cause.message : '无法加载简报组件，请刷新页面后重试。';
      setResult({ ...local.current, error: message });
      void status.refetch();
    } finally {
      if (active.current === controller) active.current = undefined;
    }
  }

  const next = snapshot?.topics[snapshot.records.length];
  const progress = !snapshot ? '正在选择核查主题…' : next
    ? `正在读取${labels[next]}（${snapshot.records.length + 1}/${snapshot.topics.length}）…`
    : '正在按紧急程度排序…';
  const ranked = report?.summary_source === 'model';
  const inventory = snapshot?.records.find(row => row.topic === 'coverage')?.metrics.find(metric => metric.focus === 'addresses');
  const review = report?.recommendations.find(item => item.topic === 'coverage');
  return <>
    <Button icon={<IconRobot />} onClick={() => { setVisible(true); void refresh('shift'); }}>运营简报</Button>
    <Drawer className="pi-briefing-drawer" title="运营简报" width={520} visible={visible} onCancel={close} unmountOnExit
      footer={running ? <Button onClick={() => { cancel(); setResult({ ...local.current, cancelled: true }); }}>取消研判</Button> : <Space>
        <Button type={ready ? 'secondary' : 'primary'} loading={loading} onClick={() => refresh(objective)}>刷新本地统计</Button>
        {ready && <Button type="primary" disabled={checking || loading} onClick={start}>{usedModel ? '重新研判' : '开始研判'}</Button>}
      </Space>}>
      <div className="pi-briefing">
        <div className="pi-objective-bar">
          <Radio.Group name="pi-objective" type="button" options={objectives} value={objective} disabled={running} onChange={refresh} />
        </div>
        <p className="pi-boundary"><IconSafe /><span>
          {status.isError ? <>无法读取模型状态。<Button type="text" size="small" onClick={() => status.refetch()}>重新检查</Button></>
            : checking ? '正在检查模型状态…'
            : ready ? <>手动研判时，{settings?.pi_local_only ? '本地模型' : '辅助模型'}仅接收目标和统计计数，选择并排列核查主题。</>
            : settings?.pi_local_only ? '本地模型暂不可用，可继续查看本地统计。'
            : <>{enabled ? '模型配置不完整。' : 'AI 分析尚未启用。'}本地统计和跟进可用。
              {admin && (onConfigure
                ? <Button type="text" size="small" onClick={() => { close(); onConfigure(); }}>在线配置</Button>
                : <Link to="/ai" onClick={close}>配置模型</Link>)}
            </>}
        </span></p>
        <div role="status" aria-live="polite">
          {loading || running ? <p className="pi-progress"><IconLoading /> {loading ? '正在读取本地统计…' : progress}</p>
            : error ? <Alert type="warning" content={error} />
            : cancelled && <p>已取消研判。</p>}
        </div>
        {report && <>
          <section className="pi-summary">
            <h3>{ranked ? '模型辅助排序' : '本地统计摘要'}<small>{ranked ? '指标来自本地快照' : usedModel ? '已完成数据汇总' : '按快照计数生成'}</small></h3>
            <p>{report.summary}</p>
            {inventory && review?.path !== addressPath && <div className="pi-follow-action">
              <Link to={addressPath} onClick={close}>核对业务地址清单 <IconArrowRight /></Link>
              {inventory.value === 0 && !review && (expired ? <small>已过期，请刷新本地统计</small> :
                <FollowSuggestion key={report.runID} runID={report.runID} topic="coverage" expired={expired} onNavigate={close} />)}
            </div>}
          </section>
          {report.recommendations.length > 0 && <section className="pi-recommendations">
            <h3>建议核查 <small>{expired ? '已过期，请刷新本地统计' : `可加入跟进至 ${new Date(report.expiresAt).toLocaleTimeString('zh-CN', { hour12: false })}`}</small></h3>
            {report.recommendations.map(({ topic, reason, action, path }) => <article key={report.runID + topic}>
              <strong>{action}</strong>
              <p>{reason}</p>
              <div className="pi-follow-action">
                <Link to={path} onClick={close}>查看{path === addressPath ? '业务地址清单' : labels[topic]} <IconArrowRight /></Link>
                <FollowSuggestion runID={report.runID} topic={topic} expired={expired} onNavigate={close} />
              </div>
            </article>)}
          </section>}
          {report.interactions && snapshot && <PiBriefingInteractions key={report.runID} review={report.interactions}
            observedAt={snapshot.observedAt} runID={report.runID} expired={expired} onOpen={close} />}
          {report.steering && <section className="pi-evidence">
            <h3>流量牵引与网络域 <small>本地统计</small></h3>
            <article>
              <dl>
                {report.steering.network_domains !== undefined && <div><dt>纳管网络域</dt><dd>{report.steering.network_domains.toLocaleString('zh-CN')}</dd></div>}
                {report.steering.active_traction_leases !== undefined && <div><dt>WAF 生效引流</dt><dd>{report.steering.active_traction_leases.toLocaleString('zh-CN')}</dd></div>}
                {report.steering.active_darkip_leases !== undefined && <div><dt>空闲 IP 引流</dt><dd>{report.steering.active_darkip_leases.toLocaleString('zh-CN')}</dd></div>}
                {report.steering.conflict_yielded_leases !== undefined && <div><dt>冲突已让位</dt><dd>{report.steering.conflict_yielded_leases.toLocaleString('zh-CN')}</dd></div>}
              </dl>
              <div className="pi-follow-action">
                <Link to="/steering" onClick={close}>查看流量牵引 <IconArrowRight /></Link>
              </div>
            </article>
          </section>}
        </>}
        {!!snapshot?.records.length && <EvidenceList snapshot={snapshot} onOpen={report ? close : undefined} />}
        {snapshot?.topics.includes('coverage') && <p className="pi-boundary">{inventory
          ? '业务 IP 在所有授权清单中去重。仅本机和通配监听不计入已确认覆盖。绑定记录无法证明业务身份或外部可达性。'
          : '运行核查仅反映节点回执，业务地址覆盖请查看授权清单。'}</p>}
      </div>
    </Drawer>
  </>;
}
