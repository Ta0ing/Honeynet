import { useEffect, useReducer, useRef, useState } from 'react';
import { Alert, Button, Drawer, Empty, Input, Message, Pagination, Popconfirm, Select } from '@arco-design/web-react';
import { IconArrowRight, IconRefresh } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import { DEFAULT_DOMAIN_ID, domainLabel, useNetworkDomains } from '../domains';
import { useAuth } from '../store';
import { importAddresses } from './CoverageScopesImport';
import './coverage-scopes.css';

const endpoint = '/operations/coverage-scopes';
const pageSize = 8;
const statusLabels = {
  confirmed: '已确认绑定', unmanaged: '没有匹配节点', ambiguous: '地址归属冲突', candidate: '仅为候选地址',
  offline: '节点离线', no_target: '无运行目标', unverified: '运行状态待核实', no_binding: '未明确绑定此 IP',
};
const reasonLabels: Record<string, string> = {
  loopback_only: '仅监听本机', wildcard: '通配监听，未确认此 IP', unknown_bind: '监听地址不明',
  vlan_conflict: '同一 IP 标注了不同 VLAN', domain_mismatch: '节点所属网络域与清单不一致',
  stale_heartbeat: '心跳已过期', no_heartbeat: '等待当前连接的心跳',
  incomplete_heartbeat: '心跳数据不完整', pots_unverified: '配置或监听待核实', rules_unverified: '检测规则待核实',
};
type Scope = {
  id: string; name: string; cidr: string; vlan: number | null; count: number;
  confirmed: number; revision: number; addresses?: string[];
  network_domain_id?: string; network_domain_name?: string;
};
type Address = {
  ip: string; status: keyof typeof statusLabels; reason?: string; node_id?: string; node_name?: string;
  matches?: number; observed_at?: string;
};
type Listeners = { loopback: number; wildcard: number; explicit: number; unknown: number; unverified: number };
type Result = { observed_at: string; valid_until: string; total: number; listeners: Listeners } & (
  { scope: Scope; items: Address[] } | { scope?: never; items: Scope[] }
);
type Draft = { id?: string; revision?: number; name: string; cidr: string; vlan: string; network_domain_id?: string; hosts: string };
const blank: Draft = { name: '', cidr: '', vlan: '', network_domain_id: '', hosts: '' };

function completeInventory(data: Result, id: string, gaps: boolean) {
  const counts = data?.listeners;
  if (!counts || !Array.isArray(data?.items) || !Number.isSafeInteger(data.total) || data.total < 0) return false;
  if ([counts.loopback, counts.wildcard, counts.explicit, counts.unknown, counts.unverified]
    .some(n => !Number.isSafeInteger(n) || n < 0)) return false;
  const valid = (s: Scope) => Number.isInteger(s.count) && s.count > 0 && s.count <= 256 &&
    Number.isInteger(s.confirmed) && s.confirmed >= 0 && s.confirmed <= Math.min(s.count, counts.explicit);
  if (!data.scope) return !id && data.items.every(valid);
  const s = data.scope;
  if (s.id !== id || !valid(s) || data.total !== s.count - (gaps ? s.confirmed : 0)) return false;
  return data.items.every(row => row.status !== 'confirmed' ||
    (!gaps && row.node_id && Number.isInteger(row.matches) && (row.matches ?? 0) > 0 &&
      (row.matches ?? 0) <= counts.explicit && Number.isFinite(Date.parse(row.observed_at || ''))));
}

function ListenerSummary({ counts }: { counts: Listeners }) {
  const { loopback, wildcard, explicit, unknown, unverified } = counts;
  const running = loopback + wildcard + explicit + unknown;
  return <div className="scope-listeners">
    <strong>{running > 0 && running === loopback
      ? `已核实运行的 ${running} 个实例只监听本机`
      : `全平台已核实运行 ${running} 个实例`}</strong>
    {unverified > 0 && <span>另有 {unverified} 个待核实</span>}
    {running > 0 && <div>{running === loopback ? '回环监听不计入业务地址覆盖。' :
      `仅本机 ${loopback} · 通配 ${wildcard} · 指定 IP ${explicit}${unknown ? ` · 地址不明 ${unknown}` : ''}`}</div>}
  </div>;
}

function AddressRow({ row, canManage }: { row: Address; canManage: boolean }) {
  const id = row.node_id && encodeURIComponent(row.node_id);
  const match = row.status === 'confirmed';
  const inspectPots = id && (match || row.status === 'no_binding' || row.status === 'no_target');
  return <li>
    <div><code>{row.ip}</code>
      {id && <Link to={`/nodes?node_id=${id}`}>{row.node_name || '查看节点'}</Link>}
    </div>
    <div className="scope-finding">
      {match ? <>
        <span className="scope-ok">{row.matches} 个实例精确绑定</span>
        <time dateTime={row.observed_at}>{formatTime(row.observed_at)}</time>
      </> : <span>{reasonLabels[row.reason || ''] || statusLabels[row.status] || '待核实'}</span>}
      {inspectPots && <Link to={`/pots?focus_node=${id}`}>核对蜜罐</Link>}
      {!id && <Link to="/nodes">{row.status === 'unmanaged' && canManage ? '核对或接入节点' : '核对节点归属'}</Link>}
    </div>
  </li>;
}

function ScopeName({ scope, showDomain }: { scope: Scope; showDomain?: boolean }) {
  return <div className="scope-name">
    <strong>{scope.name}</strong>
    <span>
      {scope.cidr}
      {scope.vlan ? ` · VLAN ${scope.vlan}` : ''}
      {showDomain && (scope.network_domain_name || scope.network_domain_id) ? ` · ${domainLabel(scope.network_domain_id, scope.network_domain_name)}` : ''}
    </span>
  </div>;
}

function CoverageCount({ scope }: { scope: Scope }) {
  return <div className="scope-count">
    <strong>{scope.confirmed} / {scope.count}</strong>
    <span>地址覆盖 {Math.floor(100 * scope.confirmed / scope.count)}%</span>
  </div>;
}

function ScopePanel() {
  const user = useAuth(s => s.user);
  const admin = user?.role === 'admin';
  const client = useQueryClient();
  const [listPage, setListPage] = useState(1);
  const [detailPage, setDetailPage] = useState(1);
  const [id, setID] = useState('');
  const [domainFilter, setDomainFilter] = useState('');
  const [gaps, setGaps] = useState(false);
  const [draft, setDraft] = useState<Draft | null>(null);
  const { hasMultiDomain, options: domainOptions } = useNetworkDomains();
  const file = useRef<HTMLInputElement>(null);
  const [importing, setImporting] = useState(false);
  const [notice, setNotice] = useState<{ error?: boolean; text: string }>();
  const [, redraw] = useReducer((n: number) => n + 1, 0);
  const page = id ? detailPage : listPage;
  const changePage = id ? setDetailPage : setListPage;
  const select = (next: string) => { setID(next); setGaps(false); setDetailPage(1); };
  const query = useQuery({
    queryKey: ['operations', 'coverage-scopes', user?.id, user?.role, id, page, gaps, domainFilter],
    enabled: !draft,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      const start = Date.now();
      const data = await api.get<unknown, Result>(id ? `${endpoint}/${encodeURIComponent(id)}` : endpoint, {
        params: { page, page_size: pageSize, view: gaps ? 'gaps' : undefined, network_domain_id: !id && domainFilter ? domainFilter : undefined }, signal,
      });
      const expires = start + (Date.parse(data?.valid_until) - Date.parse(data?.observed_at));
      if (!Number.isFinite(expires) || !completeInventory(data, id, gaps)) {
        throw new Error('清单数据不完整');
      }
      return { data, expires };
    },
    retry: false, refetchInterval: 30_000,
  });
  const { refetch } = query;
  const data = query.data?.data;
  const expires = query.data?.expires ?? 0;
  useEffect(() => {
    const delay = expires - Date.now();
    if (draft || delay <= 0) return;
    const timer = window.setTimeout(() => { redraw(); void refetch(); }, delay + 1);
    return () => window.clearTimeout(timer);
  }, [expires, refetch, draft]);
  useEffect(() => {
    const last = Math.max(1, Math.ceil((data?.total ?? 0) / pageSize));
    if (query.isSuccess && page > last) changePage(last);
  }, [data?.total, page, query.isSuccess, changePage]);
  const write = useMutation({
    mutationFn: async (change: { remove: Scope } | { save: Draft }) => {
      if ('remove' in change) {
        await api.delete(`${endpoint}/${encodeURIComponent(change.remove.id)}`, { params: { revision: change.remove.revision } });
        return '';
      }
      const d = change.save;
      const addresses = d.hosts.split(/[\s,，]+/).filter(Boolean);
      if (!d.name.trim() || !d.cidr.trim() || !addresses.length || addresses.length > 256) {
        throw new Error('请填写清单名称、网段和 1 至 256 个 IP 地址');
      }
      if (d.vlan && (!/^\d+$/.test(d.vlan) || +d.vlan < 1 || +d.vlan > 4094)) throw new Error('VLAN 须为 1 至 4094 之间的整数');
      const payload: Record<string, unknown> = { name: d.name.trim(), cidr: d.cidr.trim(), vlan: d.vlan ? +d.vlan : null, addresses, revision: d.revision };
      if (hasMultiDomain || d.network_domain_id) payload.network_domain_id = d.network_domain_id || DEFAULT_DOMAIN_ID;
      const saved = d.id
        ? await api.put<unknown, { id: string }>(`${endpoint}/${encodeURIComponent(d.id)}`, payload)
        : await api.post<unknown, { id: string }>(endpoint, payload);
      return saved.id;
    },
    onSuccess: next => {
      setDraft(null);
      select(next);
      Message.success(next ? '清单已保存' : '清单已移除');
      void client.invalidateQueries({ queryKey: ['operations', 'coverage-scopes'], refetchType: 'none' });
    },
    retry: false,
  });
  const edit = (s?: Scope) => {
    write.reset();
    setNotice(undefined);
    setDraft(s ? {
      id: s.id, revision: s.revision, name: s.name, cidr: s.cidr,
      vlan: s.vlan?.toString() ?? '', network_domain_id: s.network_domain_id || '', hosts: s.addresses!.join('\n'),
    } : { ...blank, network_domain_id: domainFilter || (hasMultiDomain ? DEFAULT_DOMAIN_ID : '') });
  };
  const appendFile = async (source: File) => {
    if (!draft) return;
    write.reset();
    setImporting(true);
    setNotice(undefined);
    try {
      const next = await importAddresses(source, draft.hosts);
      setDraft(current => current && { ...current, hosts: next.hosts });
      setNotice({ text: next.notice });
    } catch (error) {
      setNotice({ text: errorMessage(error), error: true });
    } finally {
      setImporting(false);
    }
  };
  if (draft && admin) return <form className="scope-editor" onSubmit={e => {
    e.preventDefault();
    if (!importing && !write.isPending) write.mutate({ save: draft });
  }}>
    <strong>{draft.id ? '编辑清单' : '新建清单'}</strong>
    <label>清单名称<Input autoFocus maxLength={64} value={draft.name} placeholder="例如 研发办公区" onChange={name => setDraft({ ...draft, name })} /></label>
    {hasMultiDomain && <label>所属网络域
      <Select value={draft.network_domain_id || DEFAULT_DOMAIN_ID} options={domainOptions}
        onChange={network_domain_id => setDraft({ ...draft, network_domain_id })} />
    </label>}
    <label>网段 CIDR<Input value={draft.cidr} placeholder="192.0.2.0/24 或 2001:db8::/64" onChange={cidr => setDraft({ ...draft, cidr })} /></label>
    <label>VLAN（可选）<Input inputMode="numeric" value={draft.vlan} placeholder="1 至 4094" onChange={vlan => setDraft({ ...draft, vlan })} /></label>
    <label>需保护的 IP 地址<Input.TextArea rows={6} disabled={importing || write.isPending} value={draft.hosts}
      placeholder={'192.0.2.10\n192.0.2.11'} onChange={hosts => { setDraft({ ...draft, hosts }); setNotice(undefined); }} /></label>
    <input hidden ref={file} aria-label="选择 IP 清单文件" type="file" accept=".txt,.csv" onChange={event => {
      const source = event.target.files?.[0];
      event.target.value = '';
      if (source) void appendFile(source);
    }} />
    <div className="scope-import">
      <Button size="small" loading={importing} disabled={write.isPending} onClick={() => file.current?.click()}>导入 IP 文件</Button>
      <span>单列 CSV 或 TXT · UTF-8 · 最多 16 KiB</span>
    </div>
    <p>每行一个授权 IP，最多 256 项。导入只追加到草稿，保存时去重，不发起网络探测。</p>
    {notice && <Alert type={notice.error ? 'error' : 'info'} content={notice.text} />}
    {write.isError && <Alert type="error" content={errorMessage(write.error)} />}
    <div className="scope-tools">
      <Button disabled={importing || write.isPending} onClick={() => { write.reset(); setDraft(null); void refetch(); }}>取消</Button>
      <Button type="primary" htmlType="submit" disabled={importing} loading={write.isPending}>保存清单</Button>
    </div>
  </form>;
  const scope = data?.scope;
  const fresh = data && !query.isError && Date.now() < expires;
  return <section className="coverage-scopes">
    <div className="scope-tools">
      {id && <Button size="small" onClick={() => { write.reset(); select(''); }}>返回清单</Button>}
      {!id && admin && <Button type="primary" size="small" onClick={() => edit()}>新建清单</Button>}
      {!id && hasMultiDomain && <Select allowClear size="small" placeholder="全部网络域" aria-label="筛选网络域" style={{ width: 155 }}
        value={domainFilter || undefined} options={domainOptions} onChange={next => { setDomainFilter(next || ''); setListPage(1); }} />}
      {fresh && scope && admin && <>
        <Button size="small" disabled={write.isPending || scope.addresses?.length !== scope.count} onClick={() => edit(scope)}>编辑</Button>
        <Popconfirm title="移除这份清单？节点和蜜罐保持不变。" okText="确认移除" onOk={() => write.mutate({ remove: scope })}>
          <Button status="danger" size="small" loading={write.isPending}>移除</Button>
        </Popconfirm>
      </>}
      <Button className="scope-refresh" size="small" aria-label="刷新清单" icon={<IconRefresh />} loading={query.isFetching} onClick={() => void refetch()} />
    </div>
    {write.isError && <Alert type="error" content={errorMessage(write.error)} />}
    {!fresh || !data ? <Alert type={query.isFetching ? 'info' : 'warning'} content={query.isFetching ? '正在读取清单…' : '清单或巡检结果暂不可用，请刷新。'} /> :
      <>
        {data.scope ? <>
          <div className="scope-heading"><ScopeName scope={data.scope} showDomain={hasMultiDomain} /><CoverageCount scope={data.scope} /></div>
          <p>只计入唯一匹配节点主地址、实例明确绑定且运行已核实的 IP。通配监听不计入，未验证网络可达性或业务身份。</p>
          <Button size="small" type={gaps ? 'primary' : 'secondary'} aria-pressed={gaps}
            onClick={() => { setGaps(!gaps); setDetailPage(1); }}>仅看待核实（{data.scope.count - data.scope.confirmed}）</Button>
          {gaps && data.total === 0 ? <Empty description="清单内暂无待核实地址" /> :
            <ul>{data.items.map(row => <AddressRow key={row.ip} row={row} canManage={admin || user?.role === 'operator'} />)}</ul>}
        </> : <>
          <ListenerSummary counts={data.listeners} />
          <p>业务地址覆盖率按每份清单内的去重 IP 计算。VLAN 为手工标签，结果不代表整段网络。</p>
          {data.total === 0 ? <Empty description={admin ? '尚无清单，请添加已授权的 IP 地址' : '暂无授权清单，请联系管理员'} /> :
          <ul>{data.items.map(row => <li key={row.id}><button type="button" className="scope-open" onClick={() => select(row.id)}>
            <ScopeName scope={row} showDomain={hasMultiDomain} /><CoverageCount scope={row} /><IconArrowRight />
          </button></li>)}</ul>}
        </>}
        {data.total > pageSize && <Pagination simple current={page} total={data.total} pageSize={pageSize} onChange={changePage} />}
        <small>观测时间 {formatTime(data.observed_at)}</small>
      </>}
  </section>;
}

export default function CoverageScopes() {
  const [params, setParams] = useSearchParams();
  const open = params.get('check') === 'addresses';
  function setOpen(next: boolean) {
    const search = new URLSearchParams(params);
    if (next) search.set('check', 'addresses'); else search.delete('check');
    search.delete('check_page');
    setParams(search, { replace: !next });
  }
  return <>
    <Button type="text" size="small" onClick={() => setOpen(true)}>网段与 VLAN</Button>
    <Drawer title="业务地址覆盖" width={560} visible={open} footer={null} onCancel={() => setOpen(false)} unmountOnExit>
      {open && <ScopePanel />}
    </Drawer>
  </>;
}
