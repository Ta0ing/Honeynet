import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { Alert, Button, Empty, Pagination, Space, Spin, Table, type TableColumnProps } from '@arco-design/web-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { api } from '../api';
import { useNarrowEventList } from '../components/eventPresentation';
import { preferredNodeAddress, type NodeDisplayItem } from '../presentation';
import { useAuth } from '../store';
import './nodeAssets.css';

type Asset = 'pots' | 'decoys';
type AssetNode = NodeDisplayItem & { id: string; status: string; capabilities?: string[]; os?: string };
type AssetRow = { id: string; node_id: string; port?: number };
type AssetFilters = { actual_status?: string; unsettled?: string };
type Page<T> = { items: T[]; total: number };
const pageSize = 20;

export async function loadAssetPage(kind: Asset, nodeID: string, page: number, size: number, signal: AbortSignal, filters?: AssetFilters) {
  const result = await api.get<unknown, Page<AssetRow>>(`/${kind}`, {
    params: { ...filters, page, page_size: size, node_id: nodeID || undefined }, signal,
  });
  // An old server ignoring the filter must never show another node's assets as this node's.
  if (!Array.isArray(result?.items) || !Number.isSafeInteger(result.total) || result.total < 0 ||
    (nodeID && result.items.some((row) => row.node_id !== nodeID))) throw new Error('资产列表响应异常');
  return result;
}

export function useNodeAssets(kind: Asset, formVisible: boolean, selectedID = '', readFilters?: (params: URLSearchParams) => AssetFilters) {
  const client = useQueryClient();
  const role = useAuth((state) => state.user?.role);
  const canManage = role === 'admin' || role === 'operator';
  const [params, setParams] = useSearchParams();
  const focusID = params.get('focus_node')?.trim() || '';
  const filters = readFilters?.(params);
  const filtered = Boolean(filters?.actual_status || filters?.unsettled);
  // The existing node_id link opens a new pot form. Inspection links only read.
  const createID = kind === 'pots' && canManage && !focusID ? params.get('node_id')?.trim() || '' : '';
  const requestedPage = Number(params.get('page'));
  const page = Number.isSafeInteger(requestedPage) && requestedPage > 0 ? requestedPage : 1;
  const query = useQuery({
    queryKey: [kind, 'list', focusID, page, pageSize, filters],
    queryFn: ({ signal }) => loadAssetPage(kind, focusID, page, pageSize, signal, filters),
    refetchInterval: kind === 'pots' ? 5_000 : false,
    refetchOnMount: 'always',
  });
  const total = query.data?.total ?? 0;
  const lastPage = Math.max(1, Math.ceil(total / pageSize));
  const changePage = useCallback((next: number) => {
    const updated = new URLSearchParams(params);
    if (next === 1) updated.delete('page');
    else updated.set('page', String(next));
    setParams(updated, { replace: page > lastPage });
  }, [params, setParams, page, lastPage]);
  useEffect(() => {
    if (query.isSuccess && !query.isFetching && !createID && page > lastPage) changePage(lastPage);
  }, [query.isSuccess, query.isFetching, createID, page, lastPage, changePage]);
  const clearFocus = () => {
    const updated = new URLSearchParams(params);
    updated.delete('focus_node');
    updated.delete('node_id');
    updated.delete('page');
    setParams(updated);
  };

  const [search, setSearch] = useState('');
  const [keyword, setKeyword] = useState('');
  const [picked, setPicked] = useState<AssetNode>();
  useEffect(() => {
    if (!formVisible) { setPicked(undefined); setSearch(''); }
    if (!formVisible || !search) { setKeyword(''); return; }
    const timer = window.setTimeout(() => setKeyword(search), 250);
    return () => window.clearTimeout(timer);
  }, [formVisible, search]);
  const options = useQuery({
    queryKey: ['nodes', 'asset-options', keyword],
    queryFn: ({ signal }) => api.get<unknown, Page<AssetNode>>('/nodes', {
      params: { page_size: 200, q: keyword || undefined }, signal,
    }),
    enabled: canManage && formVisible && keyword === search,
  });
  const listed = options.data?.items || [];
  const targetID = focusID || createID || selectedID;
  const retained = picked && !listed.some((node) => node.id === picked.id) ? [picked, ...listed] : listed;
  const known = !focusID && !createID ? retained.find((node) => node.id === targetID) : undefined;
  // Resolve the requested node independently of the first page of form options.
  const lookup = useQuery({
    queryKey: ['nodes', 'asset-target', targetID],
    queryFn: async ({ signal }) => {
      const result = await api.get<unknown, Page<AssetNode>>('/nodes', {
        params: { node_id: targetID, page: 1, page_size: 1 }, signal,
      });
      return result.items.find((node) => node.id === targetID) || null;
    },
    enabled: Boolean(targetID && !known),
  });
  const target = known || (lookup.isSuccess ? lookup.data ?? undefined : undefined);
  const nodes = target && !known ? [target, ...retained.filter((node) => node.id !== target.id)] : retained;
  const searching = search !== keyword || options.isLoading;
  const choices = search ? (searching ? [] : listed) : nodes;
  const nodeSelect = {
    showSearch: true, filterOption: false, loading: searching,
    placeholder: '按节点名称或 IP 搜索',
    onSearch: (value: string) => setSearch(value.trim()),
    onChange: (id: string) => {
      const node = nodes.find((item) => item.id === id);
      setPicked(node);
      return node;
    },
    options: choices.map((node) => ({
      label: `${node.name} · ${preferredNodeAddress(node) || '地址未上报'} (${node.status})`, value: node.id,
    })),
  };
  const refresh = () => {
    void client.invalidateQueries({ queryKey: ['operations'] });
    if (kind === 'pots') void client.invalidateQueries({ queryKey: ['dashboard', 'summary'] });
    return client.invalidateQueries({ queryKey: [kind] });
  };
  const label = kind === 'pots' ? '蜜罐' : '诱饵';
  return {
    focusID, clearFocus, createID, params, setParams, canManage, nodes, nodeSelect, options, target, lookup,
    label, query, total, page, lastPage, changePage, refresh, filters, filtered,
  };
}

export function LoadError({ message, retry }: { message: string; retry: () => void }) {
  return <Alert className="node-asset-error" type="warning" content={message}
    action={<Button size="small" onClick={retry}>重试</Button>} />;
}

export function NodeAssetList({ assets, columns, width, mobileRow, emptyActions }: {
  assets: ReturnType<typeof useNodeAssets>;
  columns: TableColumnProps<any>[];
  width: number;
  mobileRow: (row: any) => ReactNode;
  emptyActions?: ReactNode;
}) {
  const narrow = useNarrowEventList();
  const { label, focusID, createID, clearFocus, query, total, page, lastPage, changePage, target, lookup, params, setParams } = assets;
  const targetID = focusID || createID;
  const address = preferredNodeAddress(target);
  const rows = query.data?.items || [];
  const loading = query.isPending || (query.isSuccess && page > lastPage);
  const targetMissing = targetID && !target && !lookup.isPending;
  const empty = assets.filtered ? `没有符合筛选条件的${label}` : focusID ? `该节点尚未部署${label}` : `暂无${label}`;
  const clearFilters = () => {
    const updated = new URLSearchParams(params);
    updated.delete('actual_status');
    updated.delete('unsettled');
    updated.delete('page');
    setParams(updated);
  };
  const emptyNode = (
    <Empty
      description={
        <Space direction="vertical" size={8} align="center">
          <span>{empty}</span>
          <Space wrap>
            {assets.filtered && <Button size="small" onClick={clearFilters}>清除筛选</Button>}
            {focusID && <Button size="small" onClick={clearFocus}>查看全部{label}</Button>}
            {!assets.filtered && emptyActions}
          </Space>
        </Space>
      }
    />
  );
  const contents = () => {
    if (query.isError) return <LoadError message={`${label}列表暂不可用。`} retry={() => query.refetch()} />;
    if (focusID && targetMissing && !rows.length) return null;
    if (loading || (focusID && !target && !rows.length)) return <div className="table-panel node-asset-list"><Spin block /></div>;
    return <div className="table-panel node-asset-list">
      {!rows.length ? emptyNode : narrow
        ? rows.map((row) => <article key={row.id}>{mobileRow(row)}</article>)
        : <Table rowKey="id" data={rows} columns={columns} pagination={false} scroll={{ x: width }} />}
      {total > pageSize && <div className="table-pagination">
        <Pagination current={page} total={total} pageSize={pageSize} simple={narrow}
          showTotal={!narrow} showJumper={!narrow} onChange={changePage} />
      </div>}
    </div>;
  };
  return <>
    {focusID && <div className="node-asset-focus">
      <span>当前节点 <strong title={focusID}>{target?.name || focusID}</strong>
        {target?.name && <code>{address || focusID}</code>}
        {query.isSuccess && target && <span> · {assets.filtered ? '符合条件' : '共'} {total} 个{label}</span>}
      </span>
      <Button onClick={clearFocus}>查看全部{assets.filtered ? '节点' : label}</Button>
    </div>}
    {targetMissing && <LoadError message={lookup.isError ? '节点信息暂不可用。' : '未找到对应节点，请核对节点 ID。'} retry={() => lookup.refetch()} />}
    {contents()}
  </>;
}
