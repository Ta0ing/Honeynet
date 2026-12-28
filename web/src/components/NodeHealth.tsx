import { useEffect, useReducer } from 'react';
import { Tooltip } from '@arco-design/web-react';
import { formatTime } from '../api';

type Health = {
  state: 'healthy' | 'degraded' | 'unhealthy' | 'unknown';
  reason: string;
  observed_at?: string;
  expires_at?: string;
};

type QueueForecast = {
  metric: 'events' | 'bytes';
  seconds_to_high: number;
  window_seconds: number;
};

export type NodeObservation = {
  status: string;
  health?: Health;
  queued_events?: number;
  queue_forecast?: QueueForecast | null;
  queue_forecast_expired?: boolean;
  delivery?: {
    queued_bytes: number;
    high: boolean;
    rejected: number;
    write_failed: boolean;
    rate: number;
    ack_ms: number;
    failures: number;
    retry_after_ms: number;
  } | null;
};

const labels = { healthy: '健康', degraded: '承压', unhealthy: '异常', unknown: '待核实' };
const reasons: Record<string, string> = {
  ok: '服务与投递正常', offline: '控制连接已断开', quarantined: '节点已安全隔离，暂停配置下发与事件摄取',
  no_heartbeat: '等待本次连接的心跳',
  stale_heartbeat: '心跳已过期', incomplete_heartbeat: '心跳缺少完整的投递数据',
  pots_unverified: '等待核实配置和监听', rules_unverified: '等待核实检测规则',
  agent_unhealthy: '节点自检异常', pots_error: '蜜罐配置失败', rules_error: '检测规则应用失败',
  queue_write_failed: '本地队列写入失败', queue_high: '上传队列处于高位', upload_failures: '上传连续失败',
};

function forecastDeadline(node: NodeObservation) {
  const forecast = node.queue_forecast;
  if (!forecast || !Number.isInteger(forecast.seconds_to_high) || forecast.seconds_to_high <= 0
    || forecast.seconds_to_high > 300 || !Number.isInteger(forecast.window_seconds) || forecast.window_seconds <= 0
    || (forecast.metric !== 'events' && forecast.metric !== 'bytes')) return NaN;
  return Date.parse(node.health?.observed_at || '') + forecast.seconds_to_high * 1000;
}

// Schedule one update at the next expiry, even when the console socket is
// silent. Use the server clock so a desktop clock offset cannot age a sample.
export function useObservationTime(page: { server_time?: string; items: NodeObservation[] } | undefined, updatedAt: number) {
  const [, refresh] = useReducer(n => n + 1, 0);
  const server = Date.parse(page?.server_time || '');
  const offset = Number.isFinite(server) ? server - updatedAt : 0;
  const now = Date.now() + offset;
  let next = Infinity;
  for (const node of page?.items ?? []) {
    const end = Date.parse(node.health?.expires_at || '');
    if (end > now) {
      next = Math.min(next, end);
      const deadline = forecastDeadline(node);
      if (deadline > now) next = Math.min(next, deadline);
    }
  }
  useEffect(() => {
    if (!Number.isFinite(next)) return;
    const timer = window.setTimeout(refresh, Math.max(1, next - offset - Date.now() + 1));
    return () => window.clearTimeout(timer);
  }, [next, offset]);
  return now;
}

export function observation(node: NodeObservation, now: number) {
  const h = node.health;
  const active = node.status === 'online' || node.status === 'degraded';
  const connected = active && h?.reason !== 'offline';
  const stale = h?.reason === 'stale_heartbeat' || (!!h?.expires_at && !(Date.parse(h.expires_at) > now));
  const fresh = connected && !!h?.expires_at && !stale;
  const state = fresh ? h.state : 'unknown';
  let connection = node.status;
  if (active && !connected) connection = 'offline';
  else if (connected && stale) connection = 'stale';
  else if (fresh && state !== 'unknown') connection = 'online';
  let reason = h?.reason || 'incomplete_heartbeat';
  if (node.status === 'quarantined') reason = 'quarantined';
  else if (!connected) reason = 'offline';
  else if (stale) reason = 'stale_heartbeat';
  else if (!fresh && h?.state === 'healthy') reason = 'no_heartbeat';
  const delivery = fresh ? node.delivery : null;
  const pending = connected && !stale ? node.queued_events : undefined;
  const lastKnown = !connected || stale || reason === 'no_heartbeat';
  // The deadline can pass while the original heartbeat is still fresh.
  const usable = !!delivery && !delivery.high && !delivery.write_failed && (pending ?? 0) > 0
    && Date.parse(h?.observed_at || '') <= now;
  const deadline = forecastDeadline(node);
  const forecastExpired = usable && (node.queue_forecast_expired === true || deadline <= now);
  const forecast = usable && !forecastExpired && deadline > now ? node.queue_forecast : undefined;
  const detail = reason === 'ok' && forecastExpired ? '上次观测未达高水位' : reasons[reason] ?? '等待有效观测';
  return { connection, lastKnown, state, detail, delivery, pending, forecast, forecastExpired, observed: h?.observed_at };
}

function size(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MiB`;
}

function duration(seconds: number) {
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return [minutes && `${minutes} 分钟`, rest && `${rest} 秒`].filter(Boolean).join(' ');
}

export default function NodeHealth({ node, now, expanded }: { node: NodeObservation; now: number; expanded?: boolean }) {
  const { state, detail, delivery, pending, forecast, forecastExpired, observed } = observation(node, now);
  const estimate = forecastExpired ? '预计到达时间已过，等待新心跳'
    : forecast && `若增速不变，从观测时起约 ${duration(forecast.seconds_to_high)}到高水位`;
  const hint = [detail, observed && formatTime(observed), estimate].filter(Boolean).join(' · ');
  if (!expanded) return <Tooltip content={hint}>
    <span className={`node-health ${state}`} tabIndex={0} aria-label={`业务${labels[state]}，${hint}`}>{labels[state]}</span>
  </Tooltip>;
  if (!delivery) return <div className="node-observation-note">{hint}</div>;
  const metrics = [
    ['业务状态', detail],
    [delivery.high ? '待上传 · 高水位' : '待上传', `${pending?.toLocaleString() ?? '—'} 条 · ${size(delivery.queued_bytes)}`],
    ['速率上限', `${delivery.rate} 批/秒`],
    ['平均确认延迟', delivery.ack_ms ? `${delivery.ack_ms} ms` : '暂无样本'],
    ['连续失败', `${delivery.failures} 次` + (delivery.retry_after_ms ? ` · 上报时退避 ${Math.ceil(delivery.retry_after_ms / 1000)} 秒` : '')],
    ['队满拒收 · 本次启动', `${delivery.rejected.toLocaleString()} 条`],
  ];
  return <>
    <dl className="node-delivery" aria-label="业务健康与事件上传">
      {metrics.map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}
    </dl>
    {forecastExpired && <div className="node-observation-note">{estimate}</div>}
    {forecast && <div className="node-queue-forecast">
      <strong>{estimate}</strong>
      <span>以 {formatTime(observed)} 的观测为起点，按此前 {duration(forecast.window_seconds)}的{forecast.metric === 'bytes' ? '待上传数据量' : '待上传事件数'}变化估算。</span>
    </div>}
  </>;
}
