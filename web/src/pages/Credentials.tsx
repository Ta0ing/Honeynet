import { useEffect, useMemo, useState } from 'react';
import {
  Alert, Button, Card, Empty, Grid, Input, Pagination, Select, Skeleton, Space, Spin, Table, Tag, Typography,
} from '@arco-design/web-react';
import {
  IconCopy, IconDownload, IconEye, IconEyeInvisible, IconLock, IconRefresh, IconSearch, IconUser,
} from '@arco-design/web-react/icon';
import { useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { api, formatTime } from '../api';
import { useNarrowEventList } from '../components/eventPresentation';
import PageHeader from '../components/PageHeader';
import { downloadCSV } from '../evolution';
import { copyText } from '../presentation';
import { useAuth } from '../store';

type TopValue = { value: string; count: number };

type CredentialRow = {
  event_id: string;
  node_id?: string;
  event_type?: string;
  ts?: string;
  src_ip?: string;
  geo?: string;
  username?: string;
  password?: string;
  auth_response?: string;
  mechanism?: string;
  service_code?: string;
  service_name?: string;
};

type CredentialResponse = {
  items: CredentialRow[];
  total: number;
  page?: number;
  page_size?: number;
  top_usernames?: TopValue[];
  top_passwords?: TopValue[];
  sensitive_visible?: boolean;
};

type ServiceOption = { code: string; name: string };

const MASK_TOKEN = '••••••••';

function isMaskedValue(value?: string) {
  return Boolean(value) && value!.trim() === MASK_TOKEN;
}

export default function Credentials() {
  const role = useAuth((state) => state.user?.role);
  const canReveal = role === 'admin' || role === 'operator';
  const narrow = useNarrowEventList();
  const [params, setParams] = useSearchParams();
  const serviceFilter = params.get('service') || '';
  const initialQuery = params.get('q') || '';
  const [draftKeyword, setDraftKeyword] = useState(initialQuery);
  const [keyword, setKeyword] = useState(initialQuery);
  const [revealSensitive, setRevealSensitive] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);

  // Debounce keyword queries by 400ms to prevent audit-log spam under include_sensitive=1.
  useEffect(() => {
    const trimmed = draftKeyword.trim();
    if (trimmed === keyword) return undefined;
    const timer = window.setTimeout(() => {
      setKeyword(trimmed);
      setPage(1);
    }, 400);
    return () => window.clearTimeout(timer);
  }, [draftKeyword, keyword]);

  const applyKeywordNow = (value: string) => {
    const trimmed = value.trim();
    setDraftKeyword(value);
    setKeyword(trimmed);
    setPage(1);
  };

  const setServiceFilter = (nextService: string) => {
    const next = new URLSearchParams(params);
    if (nextService) next.set('service', nextService);
    else next.delete('service');
    setParams(next, { replace: true });
    setPage(1);
  };

  const servicesQuery = useQuery<{ items?: ServiceOption[] }>({
    queryKey: ['pot-services', 'credentials-filter'],
    queryFn: ({ signal }) => api.get('/pot-services', { params: { page: 1, page_size: 200 }, signal }),
    staleTime: 60_000,
    retry: false,
  });

  const serviceOptions = useMemo(() => {
    const rows = Array.isArray(servicesQuery.data?.items) ? servicesQuery.data!.items! : [];
    const mapped = rows.map((row) => ({ label: row.name || row.code, value: row.code }));
    if (serviceFilter && !mapped.some((opt) => opt.value === serviceFilter)) {
      mapped.unshift({ label: serviceFilter, value: serviceFilter });
    }
    return [{ label: '全部服务', value: '' }, ...mapped];
  }, [servicesQuery.data?.items, serviceFilter]);

  const query = useQuery<CredentialResponse>({
    queryKey: ['credential-resources', keyword, serviceFilter, revealSensitive && canReveal, page, pageSize],
    queryFn: ({ signal }) => api.get('/credential-resources', {
      params: {
        q: keyword || undefined,
        service: serviceFilter || undefined,
        page,
        page_size: pageSize,
        include_sensitive: revealSensitive && canReveal ? 1 : undefined,
      },
      signal,
    }),
  });

  const items = query.data?.items || [];
  const total = query.data?.total || 0;
  const usernames: TopValue[] = query.data?.top_usernames || [];
  const passwords: TopValue[] = query.data?.top_passwords || [];
  const sensitiveVisible = query.data?.sensitive_visible;
  const isRedacted = sensitiveVisible === false;

  const exportCurrentPage = () => {
    const safeSecret = (val?: string) => {
      if (!val) return '';
      if (isRedacted || !canReveal || isMaskedValue(val)) return MASK_TOKEN;
      return val;
    };
    downloadCSV(
      ['事件 ID', '用户名', '密码', '认证响应', '被攻击服务', '服务代码', '攻击来源 IP', '归属地', '认证方式', '捕获时间'],
      items.map((row) => [
        row.event_id,
        row.username || '',
        safeSecret(row.password),
        safeSecret(row.auth_response),
        row.service_name || row.service_code || '',
        row.service_code || '',
        row.src_ip || '',
        row.geo || '',
        row.mechanism || '',
        row.ts || '',
      ]),
      `honeynet-credentials-p${page}-${Date.now()}.csv`,
    );
  };

  const renderSecretText = (value?: string, muted = false) => {
    const clean = value || '';
    if (!clean) return <Typography.Text type="secondary">—</Typography.Text>;
    const masked = isRedacted || isMaskedValue(clean);
    if (masked) {
      return (
        <Typography.Text type="secondary" code style={{ letterSpacing: 1 }}>
          {clean}
        </Typography.Text>
      );
    }
    return (
      <Typography.Text
        code
        copyable={{ tooltips: ['复制', '已复制'] }}
        ellipsis={{ showTooltip: true }}
        type={muted ? 'secondary' : undefined}
        style={{ maxWidth: 260, display: 'inline-flex', alignItems: 'center', gap: 4 }}
      >
        {clean}
      </Typography.Text>
    );
  };

  const columns: any[] = [
    {
      title: '用户名',
      dataIndex: 'username',
      width: 145,
      render: (value: string) => (
        value
          ? <Typography.Text copyable={{ tooltips: ['复制', '已复制'] }} code ellipsis={{ showTooltip: true }}>{value}</Typography.Text>
          : <Typography.Text type="secondary">—</Typography.Text>
      ),
    },
    {
      title: '密码 / 认证响应',
      width: 215,
      render: (_: unknown, row: CredentialRow) => {
        const hasPassword = Boolean(row.password);
        const hasAuthResp = Boolean(row.auth_response);
        if (!hasPassword && !hasAuthResp) return <Typography.Text type="secondary">—</Typography.Text>;
        if (hasPassword && hasAuthResp && row.auth_response !== row.password) {
          return (
            <div className="entity-cell" style={{ gap: 4 }}>
              <div>{renderSecretText(row.password)}</div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                <Tag size="small" color="gray">响应</Tag>
                {renderSecretText(row.auth_response, true)}
              </div>
            </div>
          );
        }
        return renderSecretText(row.password || row.auth_response);
      },
    },
    {
      title: '被攻击服务',
      dataIndex: 'service_name',
      width: 135,
      render: (value: string, row: CredentialRow) => (
        <Tag color="arcoblue" title={row.service_code}>{value || row.service_code || '未知服务'}</Tag>
      ),
    },
    {
      title: '攻击来源 IP',
      dataIndex: 'src_ip',
      width: 165,
      render: (value: string, row: CredentialRow) => (
        <div className="entity-cell">
          {value ? <Typography.Text code copyable>{value}</Typography.Text> : <Typography.Text type="secondary">—</Typography.Text>}
          <Typography.Text type="secondary">{row.geo || '未知位置'}</Typography.Text>
        </div>
      ),
    },
    {
      title: '认证方式',
      dataIndex: 'mechanism',
      width: 150,
      render: (value: string) => value || '未知认证方式',
    },
    {
      title: '捕获时间',
      dataIndex: 'ts',
      render: formatTime,
      width: 170,
    },
    {
      title: '操作',
      width: 88,
      fixed: narrow ? undefined : 'right',
      render: (_: unknown, row: CredentialRow) => (
        row.event_id ? (
          <Link to={`/events?event_id=${encodeURIComponent(row.event_id)}&view=raw`}>
            <Button size="mini" type="text">查看日志</Button>
          </Link>
        ) : null
      ),
    },
  ];

  const handleFilterTop = (value: string, masked: boolean) => {
    if (masked || !value) return;
    applyKeywordNow(value);
  };

  return (
    <>
      <PageHeader
        title="捕获凭据"
        description="汇总各蜜罐服务捕获的攻击者尝试用户名、明文密码、认证响应与认证方式。"
        extra={
          <Space wrap>
            {isRedacted && role === 'viewer' && <Tag color="gray">只读账号已脱敏</Tag>}
            {isRedacted && canReveal && !revealSensitive && (
              <Button size="small" type="outline" icon={<IconEye />} onClick={() => setRevealSensitive(true)}>
                点击查看原文
              </Button>
            )}
            {revealSensitive && canReveal && (
              <Button size="small" type="secondary" icon={<IconEyeInvisible />} onClick={() => setRevealSensitive(false)}>
                恢复脱敏
              </Button>
            )}
            <Button
              icon={<IconDownload />}
              disabled={!items.length}
              title={total > items.length ? '导出当前页 CSV（保留脱敏策略）' : '导出 CSV（保留脱敏策略）'}
              onClick={exportCurrentPage}
            >
              导出 CSV
            </Button>
            <Button icon={<IconRefresh />} loading={query.isFetching} onClick={() => void query.refetch()}>
              刷新
            </Button>
          </Space>
        }
      />

      {revealSensitive && canReveal && sensitiveVisible === true && (
        <Alert
          type="info"
          style={{ marginBottom: 14 }}
          content="当前处于严格合规模式下的明文查看状态，本次原文查看已记入操作审计日志。"
        />
      )}

      {query.isError && (
        <Alert
          type="warning"
          style={{ marginBottom: 14 }}
          content="捕获凭据列表暂不可用，请稍后重试。"
          action={<Button size="small" onClick={() => void query.refetch()}>重试</Button>}
        />
      )}

      <Grid.Row gutter={[16, 16]} className="dashboard-row">
        <Grid.Col xs={24} md={12}>
          <Card title={<Space><IconUser />Top 用户名</Space>} className="panel-card">
            {query.isLoading ? (
              <Skeleton animation text={{ rows: 3 }} />
            ) : (
              <div className="credential-rank">
                {usernames.length ? usernames.map((item, index) => (
                  <div key={`${index}-${item.value}`}>
                    <span className="rank">{index + 1}</span>
                      <button
                        type="button"
                        style={{
                          flex: 1, minWidth: 0, textAlign: 'left', background: 'transparent',
                          border: 0, padding: 0, cursor: 'pointer', display: 'inline-flex', alignItems: 'center',
                        }}
                        title={`按用户名「${item.value}」筛选`}
                        onClick={() => handleFilterTop(item.value, false)}
                      >
                        <Typography.Text code ellipsis={{ showTooltip: true }}>
                          {item.value}
                        </Typography.Text>
                      </button>
                      <Button
                        size="mini"
                        type="text"
                        icon={<IconCopy />}
                        aria-label={`复制用户名 ${item.value}`}
                        onClick={() => void copyText(item.value, '已复制用户名')}
                      />
                    <Tag>{Number(item.count).toLocaleString('zh-CN')} 次</Tag>
                  </div>
                )) : <Typography.Text type="secondary">暂无用户名记录</Typography.Text>}
              </div>
            )}
          </Card>
        </Grid.Col>
        <Grid.Col xs={24} md={12}>
          <Card
            title={
              <Space>
                <IconLock />
                <span>Top 密码</span>
                {isRedacted && role === 'viewer' && <Tag size="small" color="gray">只读账号已脱敏</Tag>}
              </Space>
            }
            className="panel-card"
          >
            {query.isLoading ? (
              <Skeleton animation text={{ rows: 3 }} />
            ) : (
              <div className="credential-rank">
                {passwords.length ? passwords.map((item, index) => {
                  const masked = isRedacted || isMaskedValue(item.value);
                  return (
                    <div key={`${index}-${item.value}`}>
                      <span className="rank">{index + 1}</span>
                      {masked ? (
                        <Typography.Text type="secondary" code>{item.value}</Typography.Text>
                      ) : (
                        <>
                          <button
                            type="button"
                            style={{
                              flex: 1, minWidth: 0, textAlign: 'left', background: 'transparent',
                              border: 0, padding: 0, cursor: 'pointer', display: 'inline-flex', alignItems: 'center',
                            }}
                            title="按该密码筛选"
                            onClick={() => handleFilterTop(item.value, false)}
                          >
                            <Typography.Text code ellipsis={{ showTooltip: true }}>
                              {item.value}
                            </Typography.Text>
                          </button>
                          <Button
                            size="mini"
                            type="text"
                            icon={<IconCopy />}
                            aria-label="复制密码"
                            onClick={() => void copyText(item.value, '已复制密码')}
                          />
                        </>
                      )}
                      <Tag>{Number(item.count).toLocaleString('zh-CN')} 次</Tag>
                    </div>
                  );
                }) : <Typography.Text type="secondary">暂无密码记录</Typography.Text>}
              </div>
            )}
          </Card>
        </Grid.Col>
      </Grid.Row>

      <div className="filter-bar" style={{ flexWrap: 'wrap' }}>
        <Space wrap style={{ flex: 1, minWidth: 0 }}>
          <Input
            allowClear
            prefix={<IconSearch />}
            placeholder="攻击 IP、用户名、密码、认证方式或服务"
            value={draftKeyword}
            onChange={(val) => {
              setDraftKeyword(val);
              if (!val && keyword) {
                setKeyword('');
                setPage(1);
              }
            }}
            onPressEnter={() => applyKeywordNow(draftKeyword)}
            style={{ width: '100%', maxWidth: 360, minWidth: 180 }}
          />
          <Select
            aria-label="筛选服务"
            style={{ width: 170 }}
            value={serviceFilter}
            options={serviceOptions}
            onChange={(val) => setServiceFilter(val || '')}
            showSearch
          />
          <Button type="primary" onClick={() => applyKeywordNow(draftKeyword)}>
            查询
          </Button>
          {(draftKeyword || keyword || serviceFilter) && (
            <Button onClick={() => { applyKeywordNow(''); setServiceFilter(''); }}>
              重置
            </Button>
          )}
        </Space>
        <Space wrap>
          {sensitiveVisible === true && <Tag size="small" color="green">明文可见</Tag>}
          {isRedacted && role === 'viewer' && <Tag size="small" color="gray">只读账号已脱敏</Tag>}
          {isRedacted && canReveal && !revealSensitive && (
            <Button size="mini" type="text" icon={<IconEye />} onClick={() => setRevealSensitive(true)}>
              点击查看原文
            </Button>
          )}
          <Typography.Text type="secondary">共 {total.toLocaleString('zh-CN')} 条捕获记录</Typography.Text>
        </Space>
      </div>

      <div className="table-panel">
        {narrow ? (
          <Spin block loading={query.isLoading}>
            {items.map((row) => (
              <article key={row.event_id} className="evidence-list-row">
                <div className="evidence-row-head">
                  <Tag size="small" color="arcoblue">{row.service_name || row.service_code || '未知服务'}</Tag>
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>{row.mechanism || '未知方式'}</Typography.Text>
                  <time>{formatTime(row.ts)}</time>
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>用户：</Typography.Text>
                  {row.username
                    ? <Typography.Text code copyable={{ tooltips: ['复制', '已复制'] }}>{row.username}</Typography.Text>
                    : <Typography.Text type="secondary">—</Typography.Text>}
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>凭据：</Typography.Text>
                  {renderSecretText(row.password || row.auth_response)}
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <Typography.Text code copyable={Boolean(row.src_ip)} style={{ fontSize: 12 }}>
                    {row.src_ip || '—'}{row.geo ? ` · ${row.geo}` : ''}
                  </Typography.Text>
                  {row.event_id && (
                    <Link to={`/events?event_id=${encodeURIComponent(row.event_id)}&view=raw`}>
                      <Button size="mini" type="text">查看日志</Button>
                    </Link>
                  )}
                </div>
              </article>
            ))}
            {!query.isLoading && !items.length && <Empty description="暂无符合条件的捕获凭据记录" />}
            {total > pageSize && (
              <div className="table-pagination">
                <Pagination
                  simple
                  current={page}
                  pageSize={pageSize}
                  total={total}
                  onChange={(nextPage) => setPage(nextPage)}
                />
              </div>
            )}
          </Spin>
        ) : (
          <Table
            rowKey="event_id"
            loading={query.isLoading}
            data={items}
            columns={columns}
            noDataElement={<Empty description="暂无符合条件的捕获凭据记录" />}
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
            scroll={{ x: 1080 }}
          />
        )}
      </div>
    </>
  );
}
