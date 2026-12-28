import { useMemo, useState } from 'react';
import { Alert, Button, Empty, Input, Space, Table, Tag, Tooltip, Typography } from '@arco-design/web-react';
import { IconDownload, IconRefresh, IconSearch, IconSettings } from '@arco-design/web-react/icon';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api, formatTime } from '../api';
import PageHeader from '../components/PageHeader';
import { downloadCSV } from '../evolution';
import { nodeName, publicFirstNodeAddress } from '../presentation';

function payloadOf(row: any) {
  if (row?.payload && typeof row.payload === 'object') return row.payload;
  try { return JSON.parse(row?.payload || '{}'); } catch { return {}; }
}

function scanNodeName(row: any, nodes: Map<string, any>) {
  return String(row?.node_name || nodeName(nodes.get(row?.node_id), row?.node_id));
}

function scanDisplayIP(row: any, nodes: Map<string, any>) {
  return String(row?.display_dst_ip || row?.node_public_ip || row?.node_address || publicFirstNodeAddress(nodes.get(row?.node_id), row?.observed_dst_ip || row?.dst_ip) || '');
}

function scanObservedIP(row: any) {
  return String(row?.observed_dst_ip || row?.dst_ip || '');
}

const stackHintMeta: Record<string, { label: string; color: string }> = {
  linux: { label: 'Linux 栈', color: 'arcoblue' },
  windows: { label: 'Windows 栈', color: 'cyan' },
  bsd_macos: { label: 'BSD/macOS 栈', color: 'purple' },
  stateless_scanner: { label: '高速扫描器', color: 'red' },
};

function stackHintTooltip(payload: any): string {
  const traits = [
    typeof payload?.ip_ttl === 'number' && payload.ip_ttl > 0 ? `TTL ${payload.ip_ttl}` : '',
    typeof payload?.tcp_window === 'number' && payload.tcp_window > 0 ? `Win ${payload.tcp_window}` : '',
    typeof payload?.mss === 'number' && payload.mss > 0 ? `MSS ${payload.mss}` : '',
  ].filter(Boolean);
  return traits.length ? `TCP 握手特征：${traits.join(' · ')}` : '';
}

function exportScans(items: any[], nodes: Map<string, any>, page: number) {
  const rows = items.map((row) => {
    const payload = payloadOf(row);
    const hintKey = String(payload.stack_hint || '').trim().toLowerCase();
    const hintLabel = stackHintMeta[hintKey]?.label || payload.stack_hint || '';
    return [row.src_ip, scanNodeName(row, nodes), scanDisplayIP(row, nodes), scanObservedIP(row), String(payload.protocol || 'TCP').toUpperCase(), hintLabel, payload.attempts || 1, (payload.ports || []).join('|'), row.ts];
  });
  downloadCSV(
    ['扫描 IP', '被扫描节点', '优先分析 IP', '原始目标 IP', '扫描类型', '系统栈指纹', '扫描总次数', '被扫描端口', '扫描开始时间'],
    rows,
    `honeynet-scans-p${page}-${Date.now()}.csv`,
  );
}

export default function Scanners() {
  const [source, setSource] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const navigate = useNavigate();
  const query = useQuery<any>({
    queryKey: ['events', 'scans', source, page, pageSize],
    queryFn: ({ signal }) => api.get('/events', {
      params: { event_type: 'port.scan', src_ip: source.trim() || undefined, page, page_size: pageSize },
      signal,
    }),
  });
  const nodes = useQuery<any>({ queryKey: ['nodes', 'scan-names'], queryFn: () => api.get('/nodes?page_size=100') });
  const nodeMap = useMemo(() => new Map<string, any>((nodes.data?.items || []).map((node: any) => [node.id, node])), [nodes.data]);
  const items = query.data?.items || [];
  const total = Number(query.data?.total || 0);
  const columns: any[] = [
    { title: '扫描 IP', dataIndex: 'src_ip', width: 170, render: (value: string, row: any) => <div className="entity-cell"><Typography.Text code style={{ whiteSpace: 'nowrap' }}>{value}</Typography.Text><Typography.Text type="secondary">{row.geo || '未知位置'}</Typography.Text></div> },
    { title: '被扫描节点', width: 175, render: (_: any, row: any) => { const address = String(row.node_address || scanDisplayIP(row, nodeMap)); return <div className="entity-cell"><Typography.Text bold>{scanNodeName(row, nodeMap)}</Typography.Text><Typography.Text type="secondary" code copyable={Boolean(address)} style={{ whiteSpace: 'nowrap' }}>{address || '地址未上报'}</Typography.Text></div>; } },
    { title: '被扫描 IP', dataIndex: 'dst_ip', width: 240, render: (_value: string, row: any) => { const preferred = scanDisplayIP(row, nodeMap); const observed = scanObservedIP(row); return <div className="entity-cell"><Typography.Text code copyable={Boolean(preferred)} style={{ whiteSpace: 'nowrap' }}>{preferred || '节点地址'}</Typography.Text>{observed && observed !== preferred && <Typography.Text type="secondary" style={{ display: 'inline-flex', alignItems: 'center', flexWrap: 'wrap', gap: 4 }}><span>Agent 观测地址：</span><Typography.Text code style={{ whiteSpace: 'nowrap' }}>{observed}</Typography.Text></Typography.Text>}</div>; } },
    {
      title: '扫描类型',
      render: (_: any, row: any) => {
        const payload = payloadOf(row);
        const proto = String(payload.protocol || 'TCP').toUpperCase();
        const hintKey = String(payload.stack_hint || '').trim().toLowerCase();
        const hint = hintKey ? (stackHintMeta[hintKey] || { label: String(payload.stack_hint), color: 'gray' }) : null;
        const tip = hint ? stackHintTooltip(payload) : '';
        return <Space size={4} wrap>
          <Tag color="orange">{proto}</Tag>
          {hint && <Tooltip content={tip || undefined} disabled={!tip}><Tag color={hint.color}>{hint.label}</Tag></Tooltip>}
        </Space>;
      },
    },
    { title: '扫描总次数', width: 120, onHeaderCell: () => ({ style: { whiteSpace: 'nowrap' } }), render: (_: any, row: any) => payloadOf(row).attempts || 1 },
    { title: '被扫描端口', width: 260, render: (_: any, row: any) => <Space wrap>{(payloadOf(row).ports || [row.dst_port]).slice(0, 12).map((port: number) => <Tag key={port}>{port}</Tag>)}</Space> },
    { title: '不同端口', render: (_: any, row: any) => payloadOf(row).distinct_ports || (payloadOf(row).ports || []).length },
    { title: '扫描开始时间', dataIndex: 'ts', render: formatTime, width: 180 },
  ];
  return <>
    <PageHeader title="扫描记录" description="查看节点被动记录的 TCP、UDP 与 ICMP 端口探测行为，不额外开放端口。" extra={<Space><Button icon={<IconDownload />} disabled={!items.length} title={total > items.length ? '导出当前页扫描记录 CSV' : '导出扫描记录 CSV'} onClick={() => exportScans(items, nodeMap, page)}>导出</Button><Button type="primary" icon={<IconSettings />} onClick={() => navigate('/nodes')}>节点扫描设置</Button></Space>} />
    <Alert type="info" content="扫描记录由 Agent 被动采集产生。可在 Agent 节点页按节点启停，并设置端口阈值、时间窗口、冷却时间和忽略网段。" style={{ marginBottom: 16 }} />
    <div className="filter-bar"><Space wrap><Input allowClear prefix={<IconSearch />} placeholder="搜索扫描来源 IP" value={source} onChange={(v) => { setSource(v); setPage(1); }} style={{ width: 260 }} /><Button onClick={() => { setSource(''); setPage(1); }}>重置</Button></Space><Space><Typography.Text type="secondary">共 {total.toLocaleString('zh-CN')} 条扫描记录</Typography.Text><Button type="text" icon={<IconRefresh />} loading={query.isFetching} onClick={() => query.refetch()}>刷新</Button></Space></div>
    <div className="table-panel">
      <Table
        rowKey="event_id"
        loading={query.isLoading}
        data={items}
        columns={columns}
        pagination={{
          current: page,
          pageSize,
          total,
          sizeCanChange: true,
          sizeOptions: [10, 20, 50, 100],
          onChange: (nextPage, nextSize) => {
            if (nextSize !== pageSize) {
              setPageSize(nextSize);
              setPage(1);
            } else {
              setPage(nextPage);
            }
          },
        }}
        scroll={{ x: 1280 }}
        noDataElement={
          <Empty
            description={
              <Space direction="vertical" size={8} align="center">
                <span>{source ? '未找到匹配该来源 IP 的扫描记录' : '暂无扫描记录'}</span>
                {source ? (
                  <Button size="small" onClick={() => { setSource(''); setPage(1); }}>清除筛选</Button>
                ) : (
                  <Button size="small" onClick={() => navigate('/nodes')}>配置节点扫描设置</Button>
                )}
              </Space>
            }
          />
        }
      />
    </div>
  </>;
}
