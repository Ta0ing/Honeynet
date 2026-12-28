import { Fragment, useEffect, useState } from 'react';
import { Alert, Button, Empty, Input, Spin, Tag } from '@arco-design/web-react';
import { IconArrowRight, IconClockCircle, IconRefresh, IconSearch } from '@arco-design/web-react/icon';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { isAxiosError } from 'axios';
import { Link, useSearchParams } from 'react-router-dom';
import { api, formatTime } from '../api';
import { useAuth } from '../store';

type Source = {
  src_ip: string;
  geo: string;
  count: number;
  first_seen: string;
  last_seen: string;
  node_count: number;
  service_count: number;
  pot_count: number;
  waf_traction_count?: number;
  darkip_count?: number;
};
type Activity = { from: string; to: string; items: Source[] };

const metric = (value: number) => Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString('zh-CN') : '—';
const seen = (value: string) => Number.isFinite(Date.parse(value)) ? formatTime(value) : '—';
const activityKey = (period: string, ip: string, to: string | null, userId?: string) =>
  ['intel', 'sources', userId, period, ip, to];

function addressText(ip: string) {
  return ip.split(':').map((part, index) => <Fragment key={index}>{index > 0 && <>:<wbr /></>}{part}</Fragment>);
}

function sourceParams(period: string, ip: string, to: string | null) {
  const params = new URLSearchParams();
  if (period !== '24h') params.set('window', period);
  if (ip) params.set('src_ip', ip);
  if (to !== null) params.set('to', to);
  return params;
}

function SourceRows({ data, period, ip }: { data: Activity; period: string; ip: string }) {
  const highest = data.items[0].count;
  return <table className="source-rankings" aria-label="来源活动">
    <thead><tr>
      <th scope="col">来源 IP</th><th scope="col">事件数</th>
      <th scope="col">触达节点</th><th scope="col">蜜罐服务</th><th scope="col">实例</th>
      <th scope="col">时段内活动</th><th scope="col">调查</th>
    </tr></thead>
    <tbody>{data.items.map((row, index) => {
      const events = new URLSearchParams({
        src_ip: row.src_ip, src_ip_match: 'exact', from: data.from, to: data.to, view: 'raw',
      });
      const lookup = sourceParams(period, ip, data.to);
      lookup.set('tab', 'database');
      lookup.set('ip', row.src_ip);
      return <tr key={row.src_ip}>
        <th scope="row">
          <div className="source-identity">
            {!ip && <span className="source-rank">{index + 1}</span>}
            <div>
              <strong>{addressText(row.src_ip)}</strong>
              <small>{row.geo?.trim() || '位置未记录'}</small>
              {(Number(row.waf_traction_count) > 0 || Number(row.darkip_count) > 0) && <div className="source-provenance">
                {Number(row.waf_traction_count) > 0 && <Tag size="small" color="arcoblue">WAF 牵引 {metric(Number(row.waf_traction_count))}</Tag>}
                {Number(row.darkip_count) > 0 && <Tag size="small" color="purple">空闲 IP {metric(Number(row.darkip_count))}</Tag>}
              </div>}
            </div>
          </div>
        </th>
        <td className="source-volume">
          <strong>{metric(row.count)}</strong><span> 条事件</span>
          {!ip && highest > 0 && row.count > 0 && <div className="source-volume-meter" aria-hidden="true">
            <div style={{ width: `${Math.min(row.count / highest * 100, 100)}%` }} />
          </div>}
        </td>
        <td className="source-reach"><span>节点</span>{metric(row.node_count)}</td>
        <td className="source-reach"><span>服务</span>{metric(row.service_count)}</td>
        <td className="source-reach"><span>实例</span>{metric(row.pot_count)}</td>
        <td className="source-times">
          <div><span>首次</span>{seen(row.first_seen)}</div><div><span>最近</span>{seen(row.last_seen)}</div>
        </td>
        <td className="source-actions">
          <Link to={`/events?${events}`} aria-label={`查看 ${row.src_ip} 的事件`}>查看事件 <IconArrowRight /></Link>
          <Link to={`?${lookup}`} aria-label={`查询 ${row.src_ip} 的离线情报`}>查情报</Link>
        </td>
      </tr>;
    })}</tbody>
  </table>;
}

export default function SourceActivity() {
  const [params, navigate] = useSearchParams();
  const userId = useAuth((state) => state.user?.id);
  const period = params.get('window') ?? '24h';
  const ip = (params.get('src_ip') || params.get('ip') || '').trim();
  const to = params.get('to');
  const [draft, setDraft] = useState(ip);
  useEffect(() => setDraft(ip), [ip]);

  const client = useQueryClient();
  const query = useQuery({
    queryKey: activityKey(period, ip, to, userId),
    queryFn: async ({ signal }) => {
      const result = await api.get<unknown, Activity>('/intel/sources', {
        params: { window: period, src_ip: ip || undefined, to: to ?? undefined }, signal,
      });
      const span = (period === '7d' ? 7 : 1) * 86_400_000;
      // Never build event links from a different source or observation window.
      if (Date.parse(result?.to) - Date.parse(result?.from) !== span ||
        (to !== null && Date.parse(result.to) !== Date.parse(to)) ||
        !Array.isArray(result.items) || result.items.length > (ip ? 1 : 10) ||
        result.items.some((row) => typeof row?.src_ip !== 'string' || !row.src_ip.trim() || (ip && row.src_ip !== ip))) {
        throw new Error('来源统计与查询条件不符');
      }
      return result;
    },
    retry: false, refetchOnWindowFocus: false,
    staleTime: to === null ? 0 : 30_000, gcTime: to === null ? 0 : 300_000,
  });
  const data = query.isSuccess && !(to === null && query.isFetching) ? query.data : undefined;
  useEffect(() => {
    // Pin "now" to the server clock so a round trip through Events keeps the same interval.
    if (to !== null || !data) return;
    client.setQueryData(activityKey(period, ip, data.to, userId), data);
    navigate(sourceParams(period, ip, data.to), { replace: true });
  }, [data, period, ip, to, userId, client, navigate]);

  const change = (nextPeriod: string, nextIP: string, nextTo: string | null) => {
    if (period === nextPeriod && ip === nextIP && to === nextTo) void query.refetch();
    else navigate(sourceParams(nextPeriod, nextIP, nextTo));
  };
  const failure = isAxiosError(query.error) ? query.error.response : undefined;
  const invalid = failure?.status === 400;
  const invalidReason = invalid && failure.data?.code;
  return <section className="table-panel source-activity" aria-label="本地来源活动">
    <div className="source-tools">
      <div className="source-window" role="group" aria-label="统计时长">
        {['24h', '7d'].map((value) => <button key={value} type="button" aria-pressed={period === value}
          onClick={() => change(value, ip, to)}>{value === '24h' ? '24 小时' : '7 天'}</button>)}
      </div>
      <form className="intel-search" onSubmit={(event) => {
        event.preventDefault();
        change(period, draft.trim(), to);
      }}>
        <Input aria-label="来源 IP" value={draft} onChange={setDraft} allowClear placeholder="精确查询 IPv4 或 IPv6" />
        <Button type="primary" htmlType="submit" icon={<IconSearch />} loading={query.isFetching}>查询</Button>
      </form>
      <Button className="source-latest" type="text" icon={<IconRefresh />} onClick={() => change(period, ip, null)}>更新至现在</Button>
    </div>
    <div className="source-range" role="status">
      {data && <span><IconClockCircle /> <time dateTime={data.from}>{seen(data.from)}</time> 至 <time dateTime={data.to}>{seen(data.to)}</time></span>}
      {ip ? <div className="source-current">
        {data?.items.length ? '精确匹配' : <span>来源仅限 {addressText(ip)}</span>}
        <Button size="small" type="text"
        onClick={() => { setDraft(''); change(period, '', to); }}>查看排行</Button></div> :
        data && <span>按事件数排序，最多显示 10 个来源</span>}
    </div>
    {query.isError ? <Alert type={invalid ? 'warning' : 'error'} showIcon
      content={invalidReason === 'INVALID_SOURCE' ? '请输入完整的 IPv4 或 IPv6 地址。' :
        invalidReason === 'INVALID_TIME_RANGE' ? '截止时间无效，请更新至现在。' :
        invalid ? '请检查来源 IP、统计时长和截止时间。' : '来源统计暂不可用，请稍后重试。'}
      action={invalid ? <Button size="small" onClick={() => change('24h', '', null)}>重置</Button> :
        <Button size="small" onClick={() => query.refetch()}>重试</Button>} /> :
      !data ? <div className="intel-loading"><Spin tip="正在统计来源…" /></div> :
      data.items.length ? <SourceRows data={data} period={period} ip={ip} /> :
        <Empty description={ip ? '该时段内未记录此来源的事件' : '该时段内没有记录来源 IP 的事件'} />}
  </section>;
}
