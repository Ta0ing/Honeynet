import { useEffect, useState } from 'react';
import { Alert, Button, Drawer, Empty, Input, Message, Pagination, Radio } from '@arco-design/web-react';
import { IconPlus, IconRefresh, IconUpload } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, errorMessage, formatTime } from '../api';
import { useAuth } from '../store';
import './asset-markers.css';

const root = '/asset-markers';
const kinds = { cloud: '云资产', identity: '身份' };
const actions = { resource_list: '列举资源', metadata_read: '读取元数据', directory_lookup: '查询目录', group_lookup: '查询组关系' };
type Action = keyof typeof actions;
type Kind = keyof typeof kinds;
const supported: Record<Kind, Action[]> = { cloud: ['resource_list', 'metadata_read'], identity: ['directory_lookup', 'group_lookup'] };
type Marker = {
  id: string; label: string; kind: Kind; revision: number; enabled: boolean;
  active_since: string | null; hit_count: number; last_hit_at: string | null;
};
type Hit = { id: string; action: Action; observed_at: string; record_id: string; alert_id: string; alert_status: string };
type Page = { total: number } & ({ marker: Marker; items: Hit[] } | { marker?: never; items: Marker[] });
type Result = { matched: boolean; duplicate: boolean };
const size = 8;

function MarkerForm({ importing, close }: { importing: boolean; close: () => void }) {
  const [kind, setKind] = useState<Kind>('cloud');
  const [digits, setDigits] = useState('');
  const [record, setRecord] = useState('');
  const [observed, setObserved] = useState('');
  const [action, setAction] = useState<Action>('resource_list');
  const prefix = kind === 'cloud' ? 'LAB-CLOUD-' : 'LAB-IDENTITY-';
  const client = useQueryClient();
  const write = useMutation({
    mutationFn: async () => {
      if (!/^\d{6}$/.test(digits)) throw new Error('编号须为六位数字');
      const label = prefix + digits;
      if (!importing) {
        await api.post(root, { label });
        return null;
      }
      if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(record.trim())) throw new Error('请输入原记录的 UUID');
      const time = Date.parse(observed);
      if (!Number.isFinite(time) || !/(Z|[+-]\d\d:\d\d)$/.test(observed)) throw new Error('请填写包含时区的观测时间');
      return api.post<unknown, Result>(root + '/import', {
        label, action, record_id: record.trim().toLowerCase(), observed_at: new Date(time).toISOString(),
      });
    },
    onSuccess: result => {
      if (!result) Message.success('已登记，启用后才能匹配');
      if (result?.matched && !result.duplicate) {
        void client.invalidateQueries({ queryKey: ['alerts'] });
        void client.invalidateQueries({ queryKey: ['dashboard'] });
      }
      void client.invalidateQueries({ queryKey: ['asset-markers'] });
      if (!result) close();
    },
    retry: false,
  });
  const result = write.data;
  if (result) return <>
    <Alert type={result.matched ? 'success' : 'info'} content={!result.matched ? '未匹配启用期间的标记，没有新增记录或告警。'
      : result.duplicate ? '此记录已导入，未重复创建告警。' : '手工导入记录与标记匹配，已生成站内信息告警，请人工复核。'} />
    <Button onClick={close}>返回标记</Button>
  </>;
  return <form className="marker-form" onSubmit={e => { e.preventDefault(); if (!write.isPending) write.mutate(); }}>
    <strong>{importing ? '手工导入脱敏记录' : '登记合成标记'}</strong>
    <p>仅限我方授权的合成编号。请勿填写真实账号、密钥、令牌或原始日志。</p>
    <Radio.Group type="button" value={kind} onChange={(next: Kind) => { setKind(next); setAction(supported[next][0]); }}>
      <Radio value="cloud">云资产</Radio><Radio value="identity">身份</Radio>
    </Radio.Group>
    <label>六位编号<Input addBefore={prefix} inputMode="numeric" value={digits} placeholder="000123" onChange={setDigits} /></label>
    {importing && <>
      <label>原记录 UUID<Input placeholder="小写 UUID，重试请沿用原编号" value={record} onChange={setRecord} /></label>
      <label>观测时间（含时区）<Input placeholder="2026-12-12T09:30:00+08:00" value={observed} onChange={setObserved} /></label>
      <Radio.Group value={action} onChange={setAction}>
        {supported[kind].map(v => <Radio key={v} value={v}>{actions[v]}</Radio>)}
      </Radio.Group>
      <p>只比对本次启用之后的记录。匹配时在告警中心生成一条待复核信息，不发送外部通知。</p>
    </>}
    {write.isError && <Alert type="error" content={errorMessage(write.error)} />}
    <div className="marker-tools">
      <Button disabled={write.isPending} onClick={close}>取消</Button>
      <Button type="primary" htmlType="submit" loading={write.isPending}>{importing ? '导入并比对' : '确认登记'}</Button>
    </div>
  </form>;
}

function MarkerPanel() {
  const user = useAuth(s => s.user);
  const admin = user?.role === 'admin';
  const staff = admin || user?.role === 'operator';
  const [form, setForm] = useState<'create' | 'import'>();
  const [selected, setSelected] = useState('');
  const [listPage, setListPage] = useState(1);
  const [hitPage, setHitPage] = useState(1);
  const page = selected ? hitPage : listPage;
  const changePage = selected ? setHitPage : setListPage;
  const client = useQueryClient();
  const query = useQuery({
    queryKey: ['asset-markers', user?.id, selected, page],
    queryFn: async ({ signal }) => {
      const data = await api.get<unknown, Page>(selected ? `${root}/${encodeURIComponent(selected)}/hits` : root,
        { params: { page, page_size: size }, signal });
      if (!Array.isArray(data?.items) || (selected && data.marker?.id !== selected)) throw new Error('标记记录不完整');
      return data;
    },
    retry: false, enabled: !form,
  });
  const data = query.data;
  useEffect(() => {
    const last = Math.max(1, Math.ceil((data?.total ?? 0) / size));
    if (query.isSuccess && page > last) changePage(last);
  }, [data?.total, query.isSuccess, page, changePage]);
  const toggle = useMutation({
    mutationFn: (marker: Marker) => api.put(`${root}/${encodeURIComponent(marker.id)}`, { enabled: !marker.enabled, revision: marker.revision }),
    onError: error => Message.error(errorMessage(error)),
    onSettled: () => client.invalidateQueries({ queryKey: ['asset-markers'] }), retry: false,
  });
  if (form && (form === 'create' ? admin : staff)) return <MarkerForm importing={form === 'import'}
    close={() => { setForm(undefined); setListPage(1); }} />;
  return <>
    <div className="marker-tools">
      {selected ? <Button size="small" onClick={() => setSelected('')}>返回标记</Button> : <>
        {admin && <Button type="primary" size="small" icon={<IconPlus />} onClick={() => setForm('create')}>登记标记</Button>}
        {staff && <Button size="small" icon={<IconUpload />} onClick={() => setForm('import')}>手工导入</Button>}
      </>}
      <Button size="small" aria-label="刷新标记" icon={<IconRefresh />} loading={query.isFetching} onClick={() => void query.refetch()} />
    </div>
    <p>仅比对手工导入的脱敏记录，不连接云平台或身份系统。匹配结果需要人工复核。</p>
    {query.isError ? <Alert type="warning" content="标记记录暂不可用，请刷新。" /> :
      !data ? <p>正在读取标记…</p> : <>
        {data.marker ? <>
          <strong>{data.marker.label} · {data.total} 条匹配</strong>
          {!data.total && <Empty description="尚无手工导入匹配记录" />}
          {data.items.map(hit => <article key={hit.id}>
            <div className="marker-heading"><strong>{actions[hit.action]}</strong>
              <span>{hit.alert_status === 'acked' ? '告警已确认' : hit.alert_status === 'new' ? '告警待确认' : '告警状态未知'}</span>
            </div>
            <small>手工导入 · 观测于 {formatTime(hit.observed_at)}</small>
            <small>原记录 {hit.record_id}</small><small>告警编号 {hit.alert_id}</small>
          </article>)}
        </> : <>
          {!data.total && <Empty description="尚未登记合成标记" />}
          {data.items.map(item => <article key={item.id}>
            <div className="marker-heading"><strong>{item.label}</strong><span>{kinds[item.kind]} · {item.enabled ? '已启用' : '已停用'}</span></div>
            {item.enabled && <small>启用时间 {formatTime(item.active_since ?? undefined)}</small>}
            <small>{item.last_hit_at ? '最近匹配 ' + formatTime(item.last_hit_at) : '尚无匹配'}</small>
            <div className="marker-tools">
              <Button size="small" disabled={item.hit_count === 0} onClick={() => { setSelected(item.id); setHitPage(1); }}>匹配记录（{item.hit_count}）</Button>
              {admin && <Button size="small" disabled={toggle.isPending} onClick={() => toggle.mutate(item)}>{item.enabled ? '停用' : '启用'}</Button>}
            </div>
          </article>)}
        </>}
        {data.total > size && <Pagination simple current={page} total={data.total} pageSize={size} onChange={changePage} />}
      </>}
  </>;
}

export default function AssetMarkers() {
  const [open, setOpen] = useState(false);
  return <>
    <Button onClick={() => setOpen(true)}>云资产与身份标记</Button>
    <Drawer title="云资产与身份标记" width={510} visible={open} onCancel={() => setOpen(false)} footer={null} unmountOnExit>
      {open && <section className="asset-markers"><MarkerPanel /></section>}
    </Drawer>
  </>;
}
