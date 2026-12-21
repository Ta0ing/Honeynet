import { useLayoutEffect, useRef } from 'react';
import { Alert, Button, Space, Spin, Tag, Typography } from '@arco-design/web-react';
import { useQuery } from '@tanstack/react-query';
import { Link, useLocation } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../store';
import { ingressModeMeta, interactionSummary, interactionValue } from './eventPresentation';

type Step = {
  event_id: string; ts: string; step: number; turn?: number; page?: number; stage?: string;
  source?: string; reason?: string; hits?: number; action?: string; retry_after_seconds?: number;
  intent?: string; signals?: string[]; pattern?: string; alert_count?: number;
};
type Trail = {
  items: Step[]; truncated: boolean;
  alerts: { total: number; acknowledged: number; sent: number; pending: number; failed: number };
};

export default function InteractionTrail({ eventID, ingressMode, domainName }: { eventID: string; ingressMode?: string; domainName?: string }) {
  const user = useAuth((state) => state.user);
  const location = useLocation();
  const query = useQuery({
    queryKey: ['interaction', eventID, user?.id, user?.role],
    queryFn: ({ signal }) => api.get<unknown, Trail>(`/events/${encodeURIComponent(eventID)}/interaction`, { signal }),
    retry: false, gcTime: 0, refetchOnWindowFocus: false,
  });
  const view = query.data;
  const selected = useRef<HTMLLIElement>(null);
  useLayoutEffect(() => {
    // Keep the selected step in view without moving the drawer or the page.
    const row = selected.current, list = row?.parentElement;
    if (!row || !list || list.scrollHeight <= list.clientHeight) return;
    const top = row.offsetTop, bottom = top + row.offsetHeight;
    if (top < list.scrollTop || bottom > list.scrollTop + list.clientHeight) {
      list.scrollTop = top - (list.clientHeight - row.offsetHeight) / 2;
    }
  }, [eventID, view?.items, query.isError]);
  const reload = <Button size="mini" type="text" loading={query.isFetching} onClick={() => query.refetch()}>刷新</Button>;
  if (query.isError) return <Alert type="warning" content="暂时无法核对本次交互" action={reload} />;
  if (!view) return <Spin />;
  const { items, alerts } = view;
  const stepLink = (id: string) => {
    const params = new URLSearchParams(location.search);
    params.delete('include_sensitive');
    params.set('event_id', id);
    return '?' + params.toString();
  };
  const mode = (s: Step) => s.source === 'model' ? <Tag color="arcoblue">本机模型</Tag>
    : s.source === 'local' ? <Tag>固定回复</Tag>
    : s.source === 'fallback' ? <Tag color="gray">本地回退</Tag>
      : s.action === 'rate_limit' ? <Tag color="orange">HTTP 429</Tag> : <Tag>已观察</Tag>;
  const provenanceMeta = ingressMode === 'waf_traction' || ingressMode === 'darkip_migration' ? ingressModeMeta(ingressMode) : null;
  return <section className="interaction-trail" aria-label="交互轨迹">
    <div className="evidence-heading">
      <Space size={6} wrap>
        <Typography.Text bold>交互轨迹</Typography.Text>
        {provenanceMeta && <Tag size="small" color={provenanceMeta.color}>{provenanceMeta.label}</Tag>}
        {domainName && provenanceMeta && <Tag size="small">{domainName}</Tag>}
      </Space>{reload}
    </div>
    {view.truncated && <Typography.Paragraph type="secondary">步骤可能不完整。下方仅统计本次展示的记录，最多 64 条。</Typography.Paragraph>}
    <ol>{items.map((step) => {
      const current = step.event_id === eventID;
      const title = interactionSummary(step);
      return <li key={step.event_id} ref={current ? selected : undefined} aria-current={current ? 'step' : undefined}>
        <time dateTime={step.ts}>{new Date(step.ts).toLocaleTimeString('zh-CN', { hour12: false })}</time>
        <div>{current ? <strong>{title}</strong>
          : <Link to={stepLink(step.event_id)} replace state={location.state}>{title}</Link>}
          {!!step.alert_count && <Link className="interaction-alert" to={`/alerts?related_event=${encodeURIComponent(step.event_id)}`}>查看告警 ({step.alert_count})</Link>}
          {!!step.signals?.length && <div className="interaction-signals">{interactionValue('signals', step.signals)}</div>}
        </div>
        {mode(step)}
      </li>;
    })}</ol>
    <div className="interaction-result">
      <span>告警 {alerts.total} · 已确认 {alerts.acknowledged}</span>
      {alerts.total > 0 && <span>通知已送达 {alerts.sent} · 待投递 {alerts.pending} · 失败 {alerts.failed}</span>}
    </div>
    {items.some(s => s.action) &&
      <Typography.Text type="secondary">同一来源可能由多人共用。探测信号无法确认访问者是否使用 AI。{items.some(s => s.action === 'rate_limit') && '限流仅作用于该实例的同类请求。'}</Typography.Text>}
  </section>;
}
