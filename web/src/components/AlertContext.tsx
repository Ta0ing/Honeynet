import { Spin, Tag } from '@arco-design/web-react';
import { useQuery } from '@tanstack/react-query';
import axios from 'axios';
import { api, formatTime } from '../api';
import './alertContext.css';

type Delivery = {
  channel_name: string; channel_type: string; status: string; attempt: number;
  last_attempt?: string; next_attempt?: string; delivered_at?: string;
};
type ContextData = {
  alert_id: string; status: string; acked_at: string | null;
  rule: { kind: string; current_name?: string };
  deliveries: Delivery[];
};

const channels = new Map([
  ['webhook', 'Webhook'], ['soar', 'SOAR 签名通知'], ['email', '邮件'], ['syslog', 'Syslog'],
  ['wecom', '企业微信'], ['dingtalk', '钉钉'], ['feishu', '飞书'],
]);
const states = new Map([
  ['sent', ['已发送', 'green']], ['failed', ['发送失败', 'red']], ['skipped', ['已跳过', 'gray']],
  ['pending', ['待发送', 'blue']], ['sending', ['发送中', 'arcoblue']], ['retrying', ['等待重试', 'orange']],
]);

function recordedTime(value?: string | null) {
  return typeof value === 'string' && !value.startsWith('0001-') && Number.isFinite(Date.parse(value))
    ? <time dateTime={value}>{formatTime(value)}</time> : '未记录';
}

function ruleName(rule: ContextData['rule']) {
  switch (rule.kind) {
    case 'threshold':
    case 'detection':
      return <><Tag>{rule.kind === 'threshold' ? '阈值规则' : '检测规则'}</Tag>{rule.current_name?.trim() || '名称不可用'}</>;
    case 'none': return '未关联规则';
    case 'missing': return '未找到关联规则';
    case 'ambiguous': return '规则 ID 冲突，无法确定';
    default: return '关联规则未知';
  }
}

function Channel({ item }: { item: Delivery }) {
  const [status, color] = states.get(item.status) || ['状态未知', 'gray'];
  const type = channels.get(item.channel_type) || '未知类型';
  return <li>
    <span className="alert-channel">{item.channel_name.trim() || '渠道名称不可用'}<small>{type}</small></span>
    <Tag color={color}>{status}</Tag>
    <span>{Number.isSafeInteger(item.attempt) && item.attempt >= 0 ? `尝试 ${item.attempt} 次` : '次数未记录'}</span>
    <div className="alert-delivery-times">
      {item.status === 'sent' ? <span>发送时间 {recordedTime(item.delivered_at)}</span>
        : item.status !== 'pending' && <span>最近尝试 {recordedTime(item.last_attempt)}</span>}
      {item.status === 'pending' && <span>计划发送 {recordedTime(item.next_attempt)}</span>}
      {item.status === 'retrying' && <span>计划重试 {recordedTime(item.next_attempt)}</span>}
    </div>
  </li>;
}

export default function AlertContext({ alertID, status }: { alertID: string; status: string }) {
  const query = useQuery({
    queryKey: ['alert-context', alertID, status],
    queryFn: async ({ signal }) => {
      const data = await api.get<unknown, ContextData>(`/alerts/${encodeURIComponent(alertID)}/context`, { signal });
      if (data?.alert_id !== alertID || typeof data.rule?.kind !== 'string'
        || (data.rule.current_name != null && typeof data.rule.current_name !== 'string') || !Array.isArray(data.deliveries)
        || data.deliveries.some((d) => typeof d?.channel_name !== 'string')) {
        throw new Error('无法核对告警详情');
      }
      return data;
    },
    retry: false, staleTime: 0, gcTime: 0, refetchOnWindowFocus: false, refetchOnReconnect: false,
  });
  const data = query.data;
  const missing = axios.isAxiosError(query.error) && query.error.response?.status === 404
    && query.error.response.data?.code === 'ALERT_NOT_FOUND';
  return <section id="alert-context" aria-label="告警详情" aria-live="polite">
    {query.isPending ? <Spin size={16} tip="正在读取告警详情" />
      : query.isError || !data ? <span role="alert">{missing ? '告警已不存在。' : '告警详情暂不可用，请稍后重新展开。'}</span>
        : <div className="alert-context-content">
          <dl>
            <dt>关联规则（当前名称）</dt>
            <dd>{ruleName(data.rule)}</dd>
            <dt>首次确认时间</dt>
            <dd>{data.status === 'new' ? '待确认' : data.status === 'acked' ? recordedTime(data.acked_at) : '状态未知'}</dd>
          </dl>
          <div className="alert-deliveries">
            <div>通知投递</div>
            {data.deliveries.length ? <ul>{data.deliveries.map((item, index) => <Channel key={index} item={item} />)}</ul>
              : <span>暂无投递记录</span>}
          </div>
        </div>}
  </section>;
}
