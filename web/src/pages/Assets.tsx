import { useMemo, useState } from 'react';
import { Alert, Button, Empty, Input, Select, Space, Table, Tag, Typography } from '@arco-design/web-react';
import { IconApps, IconDesktop, IconPlus, IconRefresh, IconSearch } from '@arco-design/web-react/icon';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api } from '../api';
import PageHeader from '../components/PageHeader';
import { osLabel } from '../presentation';
import { useAuth } from '../store';

type AssetRow = {
  id: string;
  name: string;
  ip: string;
  os?: string;
  arch?: string;
  status: string;
  pot_count?: number;
  open_ports?: string;
  event_count?: number;
};

const assetStatusMeta: Record<string, { label: string; color: string }> = {
  online: { label: '在线', color: 'green' },
  offline: { label: '离线', color: 'gray' },
  stale: { label: '心跳过期', color: 'gray' },
  registering: { label: '待注册', color: 'arcoblue' },
  registered: { label: '已认证', color: 'cyan' },
  degraded: { label: '异常', color: 'orange' },
  quarantined: { label: '已隔离', color: 'red' },
  revoked: { label: '已吊销', color: 'red' },
};

export default function Assets() {
  const navigate = useNavigate();
  const role = useAuth((state) => state.user?.role);
  const canOperate = role === 'admin' || role === 'operator';
  const [keyword, setKeyword] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const query = useQuery<AssetRow[]>({
    queryKey: ['assets'],
    queryFn: ({ signal }) => api.get('/assets', { signal }),
  });

  const rawItems = Array.isArray(query.data) ? query.data : [];
  const filteredItems = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return rawItems.filter((item) => {
      if (statusFilter && item.status !== statusFilter) return false;
      if (!q) return true;
      return (
        String(item.name || '').toLowerCase().includes(q)
        || String(item.ip || '').toLowerCase().includes(q)
        || String(item.os || '').toLowerCase().includes(q)
        || String(item.open_ports || '').toLowerCase().includes(q)
      );
    });
  }, [rawItems, keyword, statusFilter]);

  const hasFilters = Boolean(keyword.trim() || statusFilter);
  const clearFilters = () => {
    setKeyword('');
    setStatusFilter('');
  };

  const columns: any[] = [
    {
      title: '资产名称',
      dataIndex: 'name',
      width: 210,
      render: (value: string, row: AssetRow) => (
        <div className="entity-cell">
          <Button
            type="text"
            size="small"
            style={{ padding: 0, height: 'auto', fontWeight: 600, justifyContent: 'flex-start' }}
            onClick={() => navigate(`/nodes?node_id=${encodeURIComponent(row.id)}`)}
          >
            {value || row.id}
          </Button>
          <Typography.Text type="secondary" code>{row.id.slice(0, 8)}</Typography.Text>
        </div>
      ),
    },
    {
      title: '地址',
      dataIndex: 'ip',
      width: 185,
      render: (value: string) => (
        <Typography.Text code copyable={Boolean(value)} style={{ whiteSpace: 'nowrap' }}>
          {value || '等待上报'}
        </Typography.Text>
      ),
    },
    {
      title: '操作系统',
      width: 155,
      render: (_: unknown, row: AssetRow) => `${osLabel(row.os)} / ${row.arch || '—'}`,
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 105,
      render: (value: string) => {
        const meta = assetStatusMeta[value] || { label: value || '未知', color: 'gray' };
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '蜜罐服务数',
      dataIndex: 'pot_count',
      width: 110,
      render: (value: number) => `${Number(value || 0)} 个`,
    },
    {
      title: '暴露端口',
      dataIndex: 'open_ports',
      width: 210,
      render: (value: string) => {
        const ports = String(value || '')
          .split(',')
          .map((p) => p.trim())
          .filter(Boolean);
        if (!ports.length) return <Typography.Text type="secondary">—</Typography.Text>;
        return (
          <Space size={4} wrap>
            {ports.slice(0, 8).map((port) => <Tag key={port} size="small">{port}</Tag>)}
            {ports.length > 8 && <Tag size="small">+{ports.length - 8}</Tag>}
          </Space>
        );
      },
    },
    {
      title: '累计事件',
      dataIndex: 'event_count',
      width: 115,
      render: (value: number) => (
        <Typography.Text style={{ fontVariantNumeric: 'tabular-nums' }}>
          {Number(value || 0).toLocaleString('zh-CN')}
        </Typography.Text>
      ),
    },
    {
      title: '操作',
      width: 185,
      fixed: 'right',
      render: (_: unknown, row: AssetRow) => (
        <Space size={4}>
          <Button size="mini" type="text" icon={<IconDesktop />} onClick={() => navigate(`/nodes?node_id=${encodeURIComponent(row.id)}`)}>
            查看节点
          </Button>
          {canOperate && (
            <Button size="mini" type="text" icon={<IconApps />} onClick={() => navigate(`/pots?node_id=${encodeURIComponent(row.id)}`)}>
              部署蜜罐
            </Button>
          )}
        </Space>
      ),
    },
  ];

  const emptyElement = (
    <Empty
      description={
        <Space direction="vertical" size={8} align="center">
          <span>{hasFilters ? '没有符合筛选条件的蜜罐资产' : '暂无纳管节点与蜜罐资产'}</span>
          <Space wrap>
            {hasFilters ? (
              <Button size="small" onClick={clearFilters}>清除筛选</Button>
            ) : (
              <>
                <Button size="small" type="primary" icon={<IconPlus />} onClick={() => navigate('/nodes')}>
                  前往接入节点
                </Button>
                <Button size="small" icon={<IconApps />} onClick={() => navigate('/pots')}>
                  蜜罐管理
                </Button>
              </>
            )}
          </Space>
        </Space>
      }
    />
  );

  return (
    <>
      <PageHeader
        title="蜜罐资产"
        description="按主机汇总已部署节点、蜜罐开放端口与诱饵分布，核查对外暴露面。"
        extra={
          <Space wrap>
            <Button icon={<IconRefresh />} loading={query.isFetching} onClick={() => void query.refetch()}>
              刷新
            </Button>
            <Button type="primary" icon={<IconDesktop />} onClick={() => navigate('/nodes')}>
              Agent 节点
            </Button>
          </Space>
        }
      />

      <div className="filter-bar">
        <Space wrap>
          <Input
            allowClear
            prefix={<IconSearch />}
            placeholder="搜索资产名称、IP、系统或端口"
            style={{ width: 260 }}
            value={keyword}
            onChange={setKeyword}
          />
          <Select
            aria-label="资产状态"
            allowClear
            placeholder="全部状态"
            style={{ width: 140 }}
            value={statusFilter || undefined}
            onChange={(val) => setStatusFilter(val || '')}
            options={[
              { label: '在线', value: 'online' },
              { label: '离线', value: 'offline' },
              { label: '异常', value: 'degraded' },
              { label: '已隔离', value: 'quarantined' },
              { label: '待注册', value: 'registering' },
            ]}
          />
          {hasFilters && <Button size="small" type="text" onClick={clearFilters}>清除筛选</Button>}
        </Space>
        <Typography.Text type="secondary">
          {hasFilters ? `匹配 ${filteredItems.length} / ${rawItems.length} 项` : `共 ${rawItems.length} 台节点主机`}
        </Typography.Text>
      </div>

      {query.isError && <Alert type="warning" content="蜜罐资产列表暂不可用，请稍后刷新。" style={{ marginBottom: 12 }} />}

      <div className="table-panel">
        <Table
          rowKey="id"
          loading={query.isLoading}
          data={filteredItems}
          columns={columns}
          pagination={{ pageSize: 20, showTotal: true, hideOnSinglePage: true }}
          noDataElement={emptyElement}
          scroll={{ x: 960 }}
        />
      </div>
    </>
  );
}
