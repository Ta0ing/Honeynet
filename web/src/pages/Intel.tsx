import { useState } from 'react';
import { Alert, Button, Empty, Input, Message, Pagination, Space, Spin, Tag, Typography } from '@arco-design/web-react';
import { IconApps, IconDownload, IconLocation, IconRefresh, IconSafe, IconSearch } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { api, blobErrorMessage, errorMessage, formatTime } from '../api';
import PageHeader from '../components/PageHeader';
import SourceActivity from '../components/SourceActivity';
import AttackerDossiersTab from '../components/AttackerDossiersTab';
import { triggerBlobDownload } from '../evolution';
import { useAuth } from '../store';
import './intel.css';

type GeoStatus = {
  loaded: boolean; build_time?: string; language?: string; ipv4: boolean; ipv6: boolean;
  city: boolean; node_count?: number; database_sha256?: string;
};
type DatabaseStatus = {
  enabled: boolean; loaded: boolean; updating: boolean; download_ready: boolean; source: string;
  record_count: number; limited?: boolean; ipv4_ipv6: boolean; lookup_mode?: string; database_updated_at?: string;
  installed_at?: string; last_successful_at?: string; next_update_at?: string; last_error?: string;
  database_sha256?: string; metadata_verified?: boolean; geoip?: GeoStatus;
};
type Lookup = { ip: string; matched: boolean; tags: string[] };
type Indicator = {
  id: string; type: string; value: string; confidence: number; source: string; first_seen: string; last_seen: string;
};

function DatabaseDigest({ digest, verified }: { digest?: string; verified?: boolean }) {
  if (!digest || !/^[a-f0-9]{64}$/i.test(digest)) return <p className="intel-db-note">未提供文件摘要</p>;
  return <details className="intel-db-digest">
    <summary>SHA-256{verified === undefined ? ' 文件摘要' : verified ? ' · 与安装记录一致' : ' · 未核对安装记录'}</summary>
    <Typography.Text className="intel-db-value" copyable={{ text: digest }}><span>{digest}</span></Typography.Text>
    <p className="intel-db-note">{verified
      ? '当前库文件与安装时的摘要一致。此项检查不验证发布者签名或数据覆盖。'
      : '可与可信来源提供的 SHA-256 核对，确认当前加载的文件版本。'}</p>
  </details>;
}

function GeoDatabase({ geo }: { geo?: GeoStatus }) {
  const families = [geo?.ipv4 && 'IPv4', geo?.ipv6 && 'IPv6'].filter(Boolean).join(' + ');
  const age = Math.floor((Date.now() - Date.parse(geo?.build_time || '')) / 86_400_000);
  return <section className="intel-db-source" aria-label="IPIP 城市定位">
    <header>
      <h3><IconLocation />IPIP 城市定位</h3>
      <Tag color={geo?.loaded ? 'arcoblue' : 'gray'}>{!geo ? '状态未知' : geo.loaded ? '已加载' : '未加载'}</Tag>
    </header>
    {!geo?.loaded ? <p className="intel-db-note">{geo
      ? '服务器未加载 IPIP 库，无法通过该库补全事件来源位置。'
      : '服务器未返回定位库状态。'}</p> : <>
      <p className="intel-db-note">用于补全事件来源位置。定位精度取决于库版本和区域覆盖。</p>
      <dl>
        <div><dt>索引节点</dt><dd>{geo.node_count?.toLocaleString('zh-CN') ?? '—'}</dd></div>
        <div><dt>构建时间</dt><dd>{formatTime(geo.build_time)}</dd></div>
        <div><dt>地址支持</dt><dd>{families || '—'}</dd></div>
        <div><dt>城市字段</dt><dd>{geo.city ? '包含' : '不包含'}</dd></div>
        <div><dt>查询语言</dt><dd>{geo.language || '—'}</dd></div>
        <div><dt>构建距今</dt><dd>{!Number.isFinite(age) ? '—' : age < 0 ? '晚于本机时间' : `${age.toLocaleString('zh-CN')} 天`}</dd></div>
      </dl>
      <DatabaseDigest digest={geo.database_sha256} />
    </>}
  </section>;
}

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
    mutationFn: ({ ip }: { ip: string; version?: string }) => api.get<unknown, Lookup>('/intel/database/query', { params: { ip } }),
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
  const limited = status?.loaded && (status.limited || status.record_count < 100_000);
  const statusColor = status?.loaded && !limited && !status.last_error ? 'green' : status?.enabled ? 'orange' : 'gray';
  const statusText = limited ? '数据量有限' : status?.loaded ? (status.last_error ? '当前库可查询' : '数据库已就绪')
    : status?.enabled ? '等待首次更新' : '未启用';
  const canSearch = status?.loaded && address.trim() && !search.isPending && !update.isPending;
  const version = status?.database_sha256 || status?.database_updated_at;
  const lookup = status?.loaded && search.variables?.ip === address.trim() && search.variables.version === version && search.data;
  return <section className="table-panel intel-database" aria-label="离线情报数据库">
    <div className="intel-db-tools">
      <h2>IP 情报查询</h2>
      <form className="intel-search" onSubmit={(event) => {
        event.preventDefault();
        if (canSearch) search.mutate({ ip: address.trim(), version });
      }}>
        <Input value={address} onChange={setAddress} aria-label="情报 IP" allowClear placeholder="输入 IPv4 或 IPv6 地址" />
        <Button type="primary" htmlType="submit" icon={<IconSearch />} disabled={!canSearch} loading={search.isPending}>查询</Button>
      </form>
      <Button type="text" icon={<IconRefresh />} loading={database.isFetching}
        disabled={update.isPending} onClick={() => database.refetch()}>刷新</Button>
    </div>
    {lookup && <div className="intel-lookup" role="status">
      <Typography.Text className="intel-db-value" copyable={{ text: lookup.ip }}><span>{lookup.ip}</span></Typography.Text>
      <Tag color={lookup.matched ? 'red' : 'gray'}>{lookup.matched ? '命中情报' : '未命中'}</Tag>
      {lookup.matched ? <Space wrap>{(lookup.tags || []).map((tag) => <Tag key={tag}
        color={tag.includes('高危') ? 'red' : tag.includes('中危') ? 'orange' : 'arcoblue'}>{tag}</Tag>)}</Space>
        : <span>请结合事件证据判断风险。</span>}
    </div>}
    {database.isError ? <Alert type="warning" content="无法读取数据库状态，请稍后刷新。" /> :
      !status ? <div className="intel-loading"><Spin /></div> : <div className="intel-db-sources">
        <section className="intel-db-source" aria-label="长亭威胁情报">
          <header>
            <h3><IconSafe />长亭威胁情报</h3>
            <Tag color={statusColor}>{statusText}</Tag>
            {user?.role === 'admin' && status.enabled && <Button size="small"
              disabled={!status.download_ready || status.updating || search.isPending}
              loading={update.isPending || status.updating} onClick={() => update.mutate()}>立即更新</Button>}
          </header>
          <p className="intel-db-note">{status.enabled
            ? `${status.source || '免费社区威胁情报库'} · ${status.ipv4_ipv6 ? 'IPv4 + IPv6' : 'IPv4'}`
            : '服务器未启用威胁情报库，暂时无法查询 IP 风险。'}</p>
          {status.last_error && <Alert type="warning" content={status.last_error} />}
          {limited && <Alert type="warning" content="当前库少于 10 万条，覆盖有限。未命中不代表安全。" />}
          {status.enabled && <dl>
            {status.loaded && <>
              <div><dt>情报记录</dt><dd>{status.record_count?.toLocaleString('zh-CN') ?? '—'}</dd></div>
              <div><dt>数据导出时间</dt><dd>{formatTime(status.database_updated_at)}</dd></div>
              <div><dt>查询模式</dt><dd>{status.lookup_mode || '—'}</dd></div>
              <div><dt>最近更新成功</dt><dd>{formatTime(status.last_successful_at || status.installed_at)}</dd></div>
            </>}
            <div><dt>更新状态</dt><dd>{status.updating || update.isPending ? '正在下载并验证' : status.download_ready ? '空闲' : '未配置下载'}</dd></div>
            <div><dt>下次自动更新</dt><dd>{formatTime(status.next_update_at)}</dd></div>
          </dl>}
          {status.loaded && <DatabaseDigest digest={status.database_sha256} verified={!!status.metadata_verified} />}
        </section>
        <GeoDatabase geo={status.geoip} />
      </div>}
  </section>;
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
  return <section className="table-panel intel-indicators" aria-label="私有威胁指标">
    <div className="intel-ioc-tools">
      <span role="status">{query.isSuccess && `共 ${total.toLocaleString('zh-CN')} 条指标`}</span>
      <Button type="text" icon={<IconRefresh />} loading={query.isFetching} onClick={() => query.refetch()}>刷新</Button>
    </div>
    {query.isError ? <Alert type="warning" content="无法读取私有威胁指标，请稍后刷新。" /> :
      !query.data ? <div className="intel-loading"><Spin /></div> : <>
        {!rows.length ? (
          <Empty
            description={
              <Space direction="vertical" size={8} align="center">
                <span>{page > 1 ? '本页没有指标' : '暂无私有威胁指标'}</span>
                {page > 1 && (
                  <Button
                    size="small"
                    onClick={() => {
                      const updated = new URLSearchParams(params);
                      updated.delete('page');
                      navigate(updated);
                    }}
                  >
                    返回第一页
                  </Button>
                )}
              </Space>
            }
          />
        ) :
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
  { key: 'sources', name: '来源排行', description: '按来源 IP 汇总本地日志。位置取自时段内最近的有效记录，同一 IP 可能由多人共用。' },
  { key: 'dossiers', name: '攻击者画像', description: '通过追踪令牌、会话标识、SSH 公钥或独有样本，将跨 IP 活动关联到同一攻击者。' },
  { key: 'database', name: '离线情报库', description: '查询只访问服务器的离线数据库，来源 IP 不会发送到外部服务。' },
  { key: 'iocs', name: '私有威胁指标', description: '按最近发现时间查看本地日志中积累的威胁指标。' },
];

const INTEL_EXPORT_HOURS = 168;

export default function Intel() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [exporting, setExporting] = useState<'edl' | 'stix' | null>(null);
  const active = sections.find((section) => section.key === params.get('tab')) || sections[0];
  const initialIP = params.get('ip') || params.get('src_ip') || '';

  const exportFeed = async (format: 'edl' | 'stix') => {
    if (exporting) return;
    setExporting(format);
    try {
      const blob = format === 'edl'
        ? await api.get<unknown, Blob>('/intel/export/edl', { params: { hours: INTEL_EXPORT_HOURS }, responseType: 'blob' })
        : await api.get<unknown, Blob>('/intel/export/stix', { params: { hours: INTEL_EXPORT_HOURS }, responseType: 'blob' });
      const filename = format === 'edl'
        ? `honeynet-edl-${INTEL_EXPORT_HOURS}h.txt`
        : `honeynet-stix21-${INTEL_EXPORT_HOURS}h.json`;
      triggerBlobDownload(blob instanceof Blob ? blob : new Blob([String(blob ?? '')]), filename);
      Message.success(format === 'edl' ? '封禁 IP 列表 (EDL) 已导出' : '威胁情报包 (STIX 2.1) 已导出');
    } catch (error) {
      Message.error(await blobErrorMessage(error));
    } finally {
      setExporting(null);
    }
  };

  return <div className="intel-page">
    <PageHeader
      title={active.key === 'dossiers' ? '攻击者画像' : '来源与情报'}
      description={active.description}
      extra={<Space size={8} wrap>
        <Button icon={<IconApps />} onClick={() => navigate('/alerts?tab=mitre')}>ATT&amp;CK 矩阵</Button>
        <Button icon={<IconDownload />} loading={exporting === 'edl'} disabled={exporting !== null && exporting !== 'edl'} onClick={() => void exportFeed('edl')}>导出封禁 IP 列表 (EDL)</Button>
        <Button icon={<IconDownload />} loading={exporting === 'stix'} disabled={exporting !== null && exporting !== 'stix'} onClick={() => void exportFeed('stix')}>导出威胁情报 (STIX 2.1)</Button>
      </Space>}
    />
    <nav className="intel-sections" aria-label="来源调查">
      {sections.map(({ key, name }) => {
        const next = new URLSearchParams(params);
        next.delete('ip');
        next.delete('page');
        next.delete('dossier_id');
        next.delete('dossier_page');
        if (key === 'sources') next.delete('tab');
        else next.set('tab', key);
        return <Link key={key} to={active.key === key ? { search: params.toString() } : { search: next.toString() }}
          aria-current={active.key === key ? 'page' : undefined}>{name}</Link>;
      })}
    </nav>
    {active.key === 'dossiers' ? <AttackerDossiersTab /> :
      active.key === 'database' ? <OfflineIntel key={initialIP} initialIP={initialIP} /> :
        active.key === 'iocs' ? <Indicators /> : <SourceActivity />}
  </div>;
}
