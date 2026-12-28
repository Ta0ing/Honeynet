import { useEffect, useState } from 'react';
import { Alert, Button, Empty, Message, Pagination, Select, Spin, Tag } from '@arco-design/web-react';
import { IconEye, IconLeft } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import axios from 'axios';
import { api, formatTime } from '../api';
import { useAuth } from '../store';
import PageHeader from './PageHeader';
import RiskTag from './RiskTag';
import AlertContext from './AlertContext';
import { useOpenEvidence } from './EventEvidence';
import { useNarrowEventList } from './eventPresentation';
import './IncidentCenter.css';

type Scope = { source_ip: string; service: string };
type Entry = { alert_id: string; event_id: string; rule_id?: string; level: string; triggered_at: string };
type Incident = Scope & {
  id: string; anchor_id: string; first_at: string; last_at: string;
  alert_count: number; event_count: number; created_at: string; archived_at?: string;
};
type Page<T> = { items: T[]; total: number };
type Candidates = (Page<Entry> & Scope & { anchor: Entry }) | { incident_id: string };
type Detail = { incident: Incident; items: Entry[] };
type Catalog = { serviceNames: Map<string, string> };

const pageSize = 10;
const validID = (id: string) => /^[a-zA-Z0-9][\w.:-]{0,35}$/.test(id);
const fresh = { staleTime: 0, gcTime: 0, retry: false, refetchOnWindowFocus: false } as const;
const statusOf = (error: unknown) => axios.isAxiosError(error) ? error.response?.status : undefined;

function useIncidentNav() {
  const [params, setParams] = useSearchParams();
  return (changes: Record<string, string> = {}, keepList = false, replace = false) => {
    const next = new URLSearchParams();
    for (const key of ['status', 'focus', 'page', ...(keepList ? ['incident_page', 'incident_status'] : [])]) {
      const value = params.get(key);
      if (value) next.set(key, value);
    }
    for (const [key, value] of Object.entries(changes)) if (value) next.set(key, value);
    setParams(next, { replace });
  };
}

function Entries({ rows, anchor, selected, toggle }: {
  rows: Entry[]; anchor: string;
  selected?: Map<string, Entry>; toggle?: (entry: Entry) => void;
}) {
  const [expanded, setExpanded] = useState('');
  const openEvidence = useOpenEvidence();
  return <section aria-label="告警记录" className="incident-entries">
    {rows.map((item) => {
      const id = item.alert_id;
      const active = expanded === id;
      const checked = selected?.has(id);
      return <article key={id} className="incident-entry">
        <div className="incident-row">
          <div className="incident-controls">
            {id === anchor ? <Tag color="arcoblue">发起告警</Tag>
              : selected && toggle && <label className="incident-check">
                <input type="checkbox" checked={checked} aria-label={`选择告警 ${id}`}
                  disabled={!checked && selected.size >= 49} onChange={() => toggle(item)} />
                关联
              </label>}
            <RiskTag value={item.level} /><time>{formatTime(item.triggered_at)}</time>
          </div>
          <div className="incident-ids">
            <span>事件 <code>{item.event_id}</code></span>
            <span>告警 <code>{id}</code></span>
          </div>
          <div className="incident-controls">
            <Button type="text" icon={<IconEye />} onClick={() => openEvidence(item.event_id)}>查看证据</Button>
            <Button type="text" aria-expanded={active} aria-controls={active ? 'alert-context' : undefined}
              onClick={() => setExpanded(active ? '' : id)}>{active ? '收起详情' : '规则与通知'}</Button>
          </div>
        </div>
        {active && <div className="incident-context">
          {item.rule_id && <div className="incident-rule">关联规则 ID <code>{item.rule_id}</code></div>}
          <AlertContext alertID={id} status="incident" />
        </div>}
      </article>;
    })}
  </section>;
}

function ScopeLabel({ row, serviceNames }: ScopeProps) {
  return <div className="incident-scope"><strong>{row.source_ip}</strong><Tag>{serviceNames.get(row.service) || row.service}</Tag></div>;
}

type ScopeProps = Catalog & { row: Scope };

function Related({ id, serviceNames }: Catalog & { id: string }) {
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState(new Map<string, Entry>());
  const narrow = useNarrowEventList();
  const go = useIncidentNav();
  const query = useQuery({
    ...fresh, queryKey: ['incident-candidates', id, page],
    queryFn: async ({ signal }) => {
      const data = await api.get<unknown, Candidates>(`/alerts/${encodeURIComponent(id)}/related`, { signal, params: { page, page_size: pageSize } });
      if ('incident_id' in data ? !validID(data.incident_id) : data.anchor?.alert_id !== id || !Array.isArray(data.items)) {
        throw new Error('无法核对关联告警');
      }
      return data;
    },
  });
  const create = useMutation({
    mutationFn: () => api.post<unknown, Incident>('/incidents', { anchor_id: id, alert_ids: [...selected.keys()] }),
    onSuccess: (row) => go({ incident: row.id }, false, true),
    onError: (error) => {
      if (statusOf(error) === 409) {
        Message.warning('候选已变化，请重新选择。');
        setSelected(new Map());
        void query.refetch();
      } else Message.error('创建工单结果暂时无法核实，请先查看调查工单。');
    },
  });
  const data = query.data;
  const toggle = (entry: Entry) => setSelected((before) => {
    const next = new Map(before);
    if (before.has(entry.alert_id)) next.delete(entry.alert_id);
    else if (next.size < 49) next.set(entry.alert_id, entry);
    return next;
  });
  if (query.isPending) return <Spin tip="正在核对关联告警" />;
  if (query.isError || !data) return <Alert type="warning" content={statusOf(query.error) === 400
    ? '缺少有效的来源 IP、服务或关联事件，无法创建工单。' : '关联告警暂不可用，请返回后重试。'} />;
  if ('incident_id' in data) return <div className="table-panel incident-bar">
    此告警已关联工单。<Button type="primary" onClick={() => go({ incident: data.incident_id })}>查看工单</Button>
  </div>;
  return <div className="table-panel">
    <div className="incident-bar">
      <ScopeLabel row={data} serviceNames={serviceNames} />
      <div className="incident-controls">
        <span aria-live="polite">已选 {selected.size} / 49 条关联告警</span>
        <Button disabled={!selected.size} type="primary" loading={create.isPending} onClick={() => create.mutate()}>创建工单</Button>
      </div>
    </div>
    {selected.size > 0 && <details className="incident-picked">
      <summary>核对已选告警</summary>
      {[...selected.values()].map((entry) => <div key={entry.alert_id}>
        <time>{formatTime(entry.triggered_at)}</time><code>{entry.alert_id}</code>
        <Button size="mini" type="text" onClick={() => toggle(entry)}>移除</Button>
      </div>)}
    </details>}
    <Entries anchor={id} rows={[data.anchor, ...data.items]} selected={selected} toggle={toggle} />
    {!data.items.length && <Empty description="本页没有可关联的其他事件" />}
    {(data.total > pageSize || page > 1) && <div className="table-pagination">
      <Pagination simple={narrow} current={page} pageSize={pageSize} total={data.total} onChange={setPage} />
    </div>}
  </div>;
}

function IncidentDetail({ id, staff, serviceNames }: Catalog & { id: string; staff: boolean }) {
  const [confirm, setConfirm] = useState(false);
  const client = useQueryClient();
  const query = useQuery({
    ...fresh, queryKey: ['incident', id],
    queryFn: async ({ signal }) => {
      const data = await api.get<unknown, Detail>(`/incidents/${encodeURIComponent(id)}`, { signal });
      if (data.incident?.id !== id || !Array.isArray(data.items) || data.incident.alert_count !== data.items.length) {
        throw new Error('无法核对工单内容');
      }
      return data;
    },
  });
  const archive = useMutation({
    mutationFn: () => api.put(`/incidents/${encodeURIComponent(id)}/archive`),
    onSuccess: () => Message.success('工单已归档，告警状态保持不变。'),
    onError: (error) => Message.warning(statusOf(error) === 409 ? '工单状态已变化。' : '归档结果暂时无法核实，请刷新后查看。'),
    onSettled: () => {
      setConfirm(false);
      return client.invalidateQueries({ queryKey: ['incident', id] });
    },
  });
  if (query.isPending) return <Spin tip="正在读取调查工单" />;
  if (query.isError || !query.data) return <Alert type="warning" content={statusOf(query.error) === 404 ? '未找到这张工单。' : '工单详情暂不可用，请稍后重试。'} />;
  const { incident, items } = query.data;
  return <div className="table-panel">
    <div className="incident-bar">
      <ScopeLabel row={incident} serviceNames={serviceNames} />
      <div>{incident.event_count} 条事件 · {incident.alert_count} 条告警</div>
      {incident.archived_at ? <span>已归档 · {formatTime(incident.archived_at)}</span>
        : !staff ? <Tag>待核查</Tag> : !confirm ? <Button onClick={() => setConfirm(true)}>归档</Button>
          : <div className="incident-controls">
            <span>归档后保留记录，告警状态不变。</span>
            <Button onClick={() => setConfirm(false)} disabled={archive.isPending}>取消</Button>
            <Button type="primary" loading={archive.isPending} onClick={() => archive.mutate()}>确认归档</Button>
          </div>}
    </div>
    <div className="incident-meta">工单 {incident.id} · 创建于 {formatTime(incident.created_at)}</div>
    <Entries anchor={incident.anchor_id} rows={items} />
  </div>;
}

function IncidentList({ serviceNames }: Catalog) {
  const [params] = useSearchParams();
  const go = useIncidentNav();
  const narrow = useNarrowEventList();
  const filter = params.get('incident_status');
  const status = filter === 'archived' || filter === 'open' ? filter : '';
  const page = Math.max(1, Number.parseInt(params.get('incident_page') || '1', 10) || 1);
  const navigate = (state: string, p: number) => go({ incidents: '1', incident_status: state, incident_page: String(p) });
  const query = useQuery({
    ...fresh, queryKey: ['incidents', status, page],
    queryFn: ({ signal }) => api.get<unknown, Page<Incident>>('/incidents', { signal, params: { page, page_size: pageSize, status } }),
  });
  const total = query.data?.total || 0;
  useEffect(() => {
    const last = Math.max(1, Math.ceil(total / pageSize));
    if (query.isSuccess && page > last && !params.has('event_id')) {
      go({ incidents: '1', incident_status: status, incident_page: String(last) }, false, true);
    }
  }, [query.isSuccess, page, status, total, params, go]);
  return <div className="table-panel">
    <div className="incident-bar">
      <Select style={{ width: 152 }} aria-label="工单状态" value={status} onChange={(s) => navigate(s, 1)}
        options={[{ label: '全部工单', value: '' }, { label: '待核查', value: 'open' }, { label: '已归档', value: 'archived' }]} />
      {query.isSuccess && <span>共 {total} 张工单</span>}
    </div>
    {query.isPending ? <Spin tip="正在读取调查工单" /> : query.isError || !query.data
      ? <Alert type="warning" content="工单列表暂不可用，请稍后重试。" />
      : !total ? <Empty description="暂无符合条件的工单" />
        : query.data.items.map((item) => <article className="incident-row" key={item.id}>
          <div><ScopeLabel row={item} serviceNames={serviceNames} />
            <span>{item.event_count} 条事件 · {item.alert_count} 条告警</span>
          </div>
          <div className="incident-ids">
            <span>首次触发　{formatTime(item.first_at)}</span>
            <span>末次触发　{formatTime(item.last_at)}</span>
          </div>
          <div className="incident-controls">
            <Tag color={item.archived_at ? 'gray' : 'orange'}>{item.archived_at ? '已归档' : '待核查'}</Tag>
            <Button type="text" onClick={() => go({ incident: item.id }, true)}>查看工单</Button>
          </div>
        </article>)}
    {total > pageSize && <div className="table-pagination">
      <Pagination simple={narrow} current={page} total={total} pageSize={pageSize} onChange={(p) => navigate(status, p)} />
    </div>}
  </div>;
}

export default function IncidentCenter({ serviceNames }: Catalog) {
  const [params] = useSearchParams();
  const go = useIncidentNav();
  const role = useAuth((state) => state.user?.role);
  const staff = role === 'admin' || role === 'operator';
  const detail = params.get('incident');
  const relate = params.get('relate');
  const invalid = detail !== null && !validID(detail) || relate !== null && (!validID(relate) || !staff || detail !== null);
  const title = detail ? '工单详情' : relate ? '关联告警' : '调查工单';
  const description = detail ? '按触发时间查看关联事件，逐条核对证据、当前规则和通知记录。'
    : relate ? '仅列出同一来源 IP、同一服务、发起告警前后各 15 分钟的其他事件。共享出口可能对应不同操作者。'
      : staff ? '在告警中心展开告警，选择「关联告警」创建工单。归档工单不会确认告警。' : '按来源和服务复查关联事件及当前规则。';
  return <section className="incident-center">
    <PageHeader title={title} description={description} extra={<div className="incident-controls">
      {detail && <Button onClick={() => go({ incidents: '1' }, true)}>调查工单</Button>}
      <Button onClick={() => go({ tab: 'episodes' })}>攻击事件</Button>
      <Button icon={<IconLeft />} onClick={() => go()}>返回告警</Button>
    </div>} />
    {invalid ? <Alert type="warning" content="链接无效或当前账号没有关联权限。" />
      : detail ? <IncidentDetail id={detail} staff={staff} serviceNames={serviceNames} />
        : relate ? <Related id={relate} serviceNames={serviceNames} />
          : <IncidentList serviceNames={serviceNames} />}
  </section>;
}
