import { useState } from 'react';
import { Alert, Button, Card, Descriptions, Empty, Input, Message, Pagination, Space, Spin, Tag, Typography } from '@arco-design/web-react';
import { IconRefresh, IconSearch } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import PageHeader from '../components/PageHeader';
import SourceActivity from '../components/SourceActivity';
import { useAuth } from '../store';
import './intel.css';

type DatabaseStatus = {
  enabled: boolean; loaded: boolean; updating: boolean; download_ready: boolean; source: string;
  record_count: number; limited?: boolean; ipv4_ipv6: boolean; lookup_mode?: string; database_updated_at?: string;
  installed_at?: string; last_successful_at?: string; next_update_at?: string; last_error?: string;
};
type Lookup = { ip: string; matched: boolean; tags: string[] };
type Indicator = {
  id: string; type: string; value: string; confidence: number; source: string; first_seen: string; last_seen: string;
};

function OfflineIntel({ initialIP }: { initialIP: string }) {
  const [address, setAddress] = useState(initialIP);
  const user = useAuth((state) => state.user);
  const client = useQueryClient();
  const databaseKey = ['intel', 'database', user?.id];
  const database = useQuery({
    queryKey: databaseKey,
    queryFn: ({ signal }) => api.get<unknown, DatabaseStatus>('/intel/database/status', { signal }),
    retry: false,
  });
  const search = useMutation({
    mutationFn: (ip: string) => api.get<unknown, Lookup>('/intel/database/query', { params: { ip } }),
    onError: (error) => Message.error(errorMessage(error)),
  });
  const update = useMutation({
    mutationFn: () => api.post<unknown, DatabaseStatus>('/intel/database/update', undefined, { timeout: 60_000 }),
    onSuccess: (status) => {
      Message.success('威胁情报数据库已更新');
      client.setQueryData(databaseKey, status);
      search.reset();
    },
    onError: (error) => { Message.error(errorMessage(error)); void database.refetch(); },
  });
  const status = database.isSuccess ? database.data : undefined;
  const statusColor = status?.loaded && !status.limited ? 'green' : status?.enabled ? 'orange' : 'gray';
  const statusText = status?.limited ? '数据量有限' : status?.loaded ? '数据库已就绪' : status?.enabled ? '等待首次更新' : '未启用';
  const canSearch = status?.loaded && address.trim() && !search.isPending && !update.isPending;
  const lookup = status?.loaded && search.variables === address.trim() && search.data;
  return <div className="intel-database">
    <Card title="IP 情报查询">
      <form className="intel-search" onSubmit={(event) => {
        event.preventDefault();
        if (canSearch) search.mutate(address.trim());
      }}>
        <Input value={address} onChange={setAddress} aria-label="情报 IP" allowClear placeholder="输入 IPv4 或 IPv6 地址" />
        <Button type="primary" htmlType="submit" icon={<IconSearch />} disabled={!canSearch} loading={search.isPending}>查询</Button>
      </form>
      {lookup && <div className="intel-lookup" role="status">
        <Space wrap>
          <Typography.Text code copyable>{lookup.ip}</Typography.Text>
          <Tag color={lookup.matched ? 'red' : 'gray'}>{lookup.matched ? '命中情报' : '未命中'}</Tag>
        </Space>
        {lookup.matched && <Space wrap>{(lookup.tags || []).map((tag) => <Tag key={tag}
          color={tag.includes('高危') ? 'red' : tag.includes('中危') ? 'orange' : 'arcoblue'}>{tag}</Tag>)}</Space>}
      </div>}
    </Card>
    <Card title="离线情报数据库" extra={<Button type="text" size="small" icon={<IconRefresh />}
      loading={database.isFetching} onClick={() => database.refetch()}>刷新</Button>}>
      {database.isError ? <Alert type="warning" content="无法读取数据库状态，请稍后刷新。" /> :
        !status ? <Spin /> : <>
          <div className="intel-db-status">
            <Tag color={statusColor}>{statusText}</Tag>
            {user?.role === 'admin' && status.enabled && <Button size="small"
              disabled={!status.download_ready || status.updating || search.isPending}
              loading={update.isPending || status.updating} onClick={() => update.mutate()}>立即更新</Button>}
          </div>
          {status.last_error && <Alert type="warning" showIcon content={status.last_error} />}
          {status.limited && <Alert type="warning" content="记录数低于完整库验收基线（10 万条），请核对数据来源。未命中不代表安全。" />}
          <Descriptions column={{ xs: 1, sm: 2 }} layout="vertical" data={[
            { label: '数据来源', value: status.source || '免费社区威胁情报库' },
            { label: '地址支持', value: status.ipv4_ipv6 ? 'IPv4 + IPv6' : 'IPv4' },
            { label: '情报记录', value: status.record_count?.toLocaleString('zh-CN') ?? '—' },
            { label: '查询模式', value: status.lookup_mode || '—' },
            { label: '数据导出时间', value: formatTime(status.database_updated_at) },
            { label: '最近更新成功', value: formatTime(status.last_successful_at || status.installed_at) },
            { label: '下次自动更新', value: formatTime(status.next_update_at) },
            { label: '更新状态', value: status.updating || update.isPending ? '正在下载并验证' : '空闲' },
          ]} />
        </>}
    </Card>
  </div>;
}

function Indicators() {
  const [params, navigate] = useSearchParams();
  const userId = useAuth((state) => state.user?.id);
  const selected = Number(params.get('page'));
  const page = Number.isSafeInteger(selected) && selected > 0 ? selected : 1;
  const pageSize = 20;
  const query = useQuery({
    queryKey: ['intel', 'iocs', userId, page, pageSize],
    queryFn: ({ signal }) => api.get<unknown, { items: Indicator[]; total: number }>('/intel/iocs', {
      params: { page, page_size: pageSize }, signal,
    }),
    retry: false,
  });
  const rows = query.data?.items || [];
  const total = query.data?.total || 0;
  return <section className="table-panel intel-indicators" aria-label="私有 IOC">
    <div className="intel-ioc-tools">
      <span role="status">{query.isSuccess && `共 ${total.toLocaleString('zh-CN')} 条指标`}</span>
      <Button type="text" icon={<IconRefresh />} loading={query.isFetching} onClick={() => query.refetch()}>刷新</Button>
    </div>
    {query.isError ? <Alert type="warning" content="无法读取私有 IOC，请稍后刷新。" /> :
      !query.data ? <div className="intel-loading"><Spin /></div> : <>
        {!rows.length ? <Empty description={page > 1 ? '本页没有指标' : '暂无私有 IOC'} /> :
          <table className="intel-ioc-list">
            <thead><tr>
              <th scope="col">类型</th><th scope="col">指标值</th><th scope="col">来源</th>
              <th scope="col">置信度</th><th scope="col">首次发现</th><th scope="col">最近发现</th>
            </tr></thead>
            <tbody>{rows.map((row) => <tr key={row.id}>
              <td><Tag color="purple">{row.type.toUpperCase()}</Tag></td>
              <td><Typography.Text code copyable>{row.value}</Typography.Text></td>
              <td><span className="ioc-label">来源</span>{row.source || '—'}</td>
              <td><span className="ioc-label">置信度</span><Tag color={row.confidence >= 80 ? 'red' : row.confidence >= 60 ? 'orange' : 'blue'}>{row.confidence}%</Tag></td>
              <td><span className="ioc-label">首次发现</span>{formatTime(row.first_seen)}</td>
              <td><span className="ioc-label">最近发现</span>{formatTime(row.last_seen)}</td>
            </tr>)}</tbody>
          </table>}
        {(total > pageSize || page > 1) && <Pagination current={page} pageSize={pageSize} total={total} simple onChange={(next) => {
          const updated = new URLSearchParams(params);
          if (next > 1) updated.set('page', String(next));
          else updated.delete('page');
          navigate(updated);
        }} />}
      </>}
  </section>;
}

const sections = [
  { key: 'sources', name: '来源排行', description: '按来源 IP 汇总本地事件。位置取自时段内最近的有效记录，同一 IP 可能由多人共用。' },
  { key: 'database', name: '离线情报', description: '查询只访问服务器的离线数据库，来源 IP 不会发送到外部服务。' },
  { key: 'iocs', name: '私有 IOC', description: '按最近发现时间查看本地事件中积累的威胁指标。' },
];

export default function Intel() {
  const [params] = useSearchParams();
  const active = sections.find((section) => section.key === params.get('tab')) || sections[0];
  const initialIP = params.get('ip') || params.get('src_ip') || '';
  return <div className="intel-page">
    <PageHeader title="攻击来源" description={active.description} />
    <nav className="intel-sections" aria-label="来源调查">
      {sections.map(({ key, name }) => {
        const next = new URLSearchParams(params);
        next.delete('ip');
        next.delete('page');
        if (key === 'sources') next.delete('tab');
        else next.set('tab', key);
        return <Link key={key} to={active.key === key ? { search: params.toString() } : { search: next.toString() }}
          aria-current={active.key === key ? 'page' : undefined}>{name}</Link>;
      })}
    </nav>
    {active.key === 'database' ? <OfflineIntel key={initialIP} initialIP={initialIP} /> :
      active.key === 'iocs' ? <Indicators /> : <SourceActivity />}
  </div>;
}
