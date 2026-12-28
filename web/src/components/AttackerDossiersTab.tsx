import { useEffect, useState } from 'react';
import {
  Alert, Button, Descriptions, Drawer, Empty, Input, Pagination, Radio, Select, Space, Spin, Table, Tabs, Tag, Tooltip, Typography,
} from '@arco-design/web-react';
import { IconArrowRight, IconEye, IconRefresh, IconRobot, IconSearch } from '@arco-design/web-react/icon';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { api, formatTime } from '../api';
import {
  actorClassMeta, asStringList, type AttackEpisode, type AttackerDossier, confirmedReasonLabel,
  dossierStatusMeta, parseHardAnchors, parseSoftSignals, type RelatedDossierHint,
  riskScoreColor, sequenceHitMeta, stageMeta,
} from '../evolution';
import ArtifactDownloadButton from './ArtifactDownloadButton';

function RiskGauge({ score }: { score?: number }) {
  const val = Math.max(0, Math.min(100, Number(score || 0)));
  const color = riskScoreColor(val);
  const r = 17;
  const circ = 2 * Math.PI * r;
  const dash = (val / 100) * circ;
  return (
    <div className="dossier-risk-gauge" aria-label={`风险评分 ${val} 分`}>
      <svg viewBox="0 0 44 44" className="dossier-risk-svg" aria-hidden="true">
        <circle cx="22" cy="22" r={r} fill="none" stroke="var(--border)" strokeWidth="4" />
        {val > 0 && (
          <circle
            cx="22"
            cy="22"
            r={r}
            fill="none"
            stroke={color}
            strokeWidth="4"
            strokeLinecap="round"
            strokeDasharray={`${dash} ${circ - dash}`}
            transform="rotate(-90 22 22)"
          />
        )}
      </svg>
      <span style={{ color }}>{val}</span>
    </div>
  );
}

const anchorKindShort: Record<string, string> = {
  canary_breadcrumb: '追踪令牌',
  tract_sid: '会话标识',
  ssh_key_fp: 'SSH 公钥',
  rare_artifact: '独有样本',
  patient_zero: '泄露源节点',
};

const anchorKindFull: Record<string, string> = {
  canary_breadcrumb: '追踪令牌',
  tract_sid: 'WAF 会话标识',
  ssh_key_fp: 'SSH 公钥指纹',
  rare_artifact: '独有捕获样本',
  patient_zero: '泄露源节点',
};

type DossierDetailResponse =
  | { dossier: AttackerDossier; episodes?: AttackEpisode[]; related_dossiers?: RelatedDossierHint[] }
  | AttackerDossier;

const pageSize = 15;

function normalizeDossierDetail(data?: DossierDetailResponse): {
  dossier?: AttackerDossier;
  episodes: AttackEpisode[];
  related: RelatedDossierHint[];
} {
  if (!data) return { episodes: [], related: [] };
  if ('dossier' in data && data.dossier) {
    return {
      dossier: data.dossier,
      episodes: Array.isArray(data.episodes) ? data.episodes : [],
      related: Array.isArray(data.related_dossiers)
        ? data.related_dossiers
        : Array.isArray(data.dossier.related_dossiers)
          ? data.dossier.related_dossiers
          : [],
    };
  }
  const direct = data as AttackerDossier;
  return {
    dossier: direct,
    episodes: [],
    related: Array.isArray(direct.related_dossiers) ? direct.related_dossiers : [],
  };
}

function dossierAIHref(dossier: AttackerDossier, linkedEpisodeID?: string) {
  const ips = asStringList(dossier.observed_ips);
  const query = new URLSearchParams({
    tab: 'investigation',
    dossier_id: dossier.id,
  });
  if (ips[0]) query.set('ip', ips[0]);
  if (ips.length > 1) query.set('ips', ips.slice(0, 8).join(','));
  if (linkedEpisodeID) query.set('episode_id', linkedEpisodeID);
  return `/ai?${query.toString()}`;
}

export default function AttackerDossiersTab() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();

  // Default to confirmed associations view.
  const scopeParam = params.get('dossier_scope');
  const scope: 'confirmed' | 'all' = scopeParam === 'all' ? 'all' : 'confirmed';
  const [viewMode, setViewMode] = useState<'cards' | 'table'>('cards');
  const actorFilter = params.get('actor_class') || '';
  const keyword = params.get('q') || '';
  const page = Math.max(1, Number.parseInt(params.get('dossier_page') || '1', 10) || 1);
  const detailID = params.get('dossier_id') || '';
  const [draftKeyword, setDraftKeyword] = useState(keyword);

  useEffect(() => setDraftKeyword(keyword), [keyword]);

  const updateParams = (changes: Record<string, string | undefined>) => {
    const next = new URLSearchParams(params);
    next.set('tab', 'dossiers');
    for (const [k, v] of Object.entries(changes)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    setParams(next, { replace: true });
  };

  const query = useQuery<{ items: AttackerDossier[]; total: number }>({
    queryKey: ['dossiers', 'list', scope, actorFilter, keyword, page],
    queryFn: ({ signal }) => api.get('/dossiers', {
      params: {
        status: scope === 'confirmed' ? 'confirmed' : undefined,
        actor_class: actorFilter || undefined,
        q: keyword || undefined,
        page,
        page_size: pageSize,
      },
      signal,
    }),
  });

  const detailQuery = useQuery<DossierDetailResponse>({
    queryKey: ['dossiers', 'detail', detailID],
    queryFn: ({ signal }) => api.get(`/dossiers/${encodeURIComponent(detailID)}`, { signal }),
    enabled: Boolean(detailID),
    retry: false,
  });

  const items = query.data?.items || [];
  const total = query.data?.total || 0;
  const { dossier: detailDossier, episodes: detailEpisodes, related: relatedHints } = normalizeDossierDetail(detailQuery.data);
  const hardAnchors = detailDossier ? parseHardAnchors(detailDossier.identity_anchors, detailDossier.patient_zero_nodes) : [];
  const softSignals = detailDossier ? parseSoftSignals(detailDossier.client_fps) : [];

  const columns: any[] = [
    {
      title: '状态 / 关联依据',
      width: 240,
      render: (_: unknown, row: AttackerDossier) => {
        const status = dossierStatusMeta(row.status);
        const actor = actorClassMeta(row.actor_class);
        return (
          <div className="entity-cell">
            <Space size={6} wrap>
              <Tag size="small" color={status.color}>{status.label}</Tag>
              <Tag size="small" color={actor.color}>{actor.label}</Tag>
              <Typography.Text code>{row.id.slice(0, 8)}</Typography.Text>
            </Space>
            <Typography.Text type="secondary">
              {row.confirmed_reason ? confirmedReasonLabel(row.confirmed_reason) : '跨 IP 持续观察'}
            </Typography.Text>
          </div>
        );
      },
    },
    {
      title: '最高阶段 / 风险分',
      width: 165,
      render: (_: unknown, row: AttackerDossier) => {
        const st = stageMeta(row.max_stage);
        return (
          <Space size={4} wrap>
            <Tag size="small" color={st.color}>{st.label}</Tag>
            <Tag size="small" color={riskScoreColor(row.max_risk_score)}>{row.max_risk_score} 分</Tag>
          </Space>
        );
      },
    },
    {
      title: '关联 IP',
      render: (_: unknown, row: AttackerDossier) => {
        const ips = asStringList(row.observed_ips);
        if (!ips.length) return <Typography.Text type="secondary">—</Typography.Text>;
        return (
          <Space size={4} wrap>
            {ips.slice(0, 3).map((ip) => (
              <Link key={ip} to={`/events?${new URLSearchParams({ src_ip: ip, src_ip_match: 'exact', view: 'raw' })}`}>
                <Typography.Text code>{ip}</Typography.Text>
              </Link>
            ))}
            {ips.length > 3 && <Tag size="small">+{ips.length - 3} 个 IP</Tag>}
          </Space>
        );
      },
    },
    {
      title: '关键关联依据 / 攻击链',
      width: 240,
      render: (_: unknown, row: AttackerDossier) => {
        const anchors = parseHardAnchors(row.identity_anchors, row.patient_zero_nodes);
        const seqHits = asStringList(row.sequence_hits);
        const mitres = asStringList(row.mitre_techniques);
        if (!anchors.length && !seqHits.length && !mitres.length) {
          return <Typography.Text type="secondary">仅单 IP 观察</Typography.Text>;
        }
        return (
          <Space size={4} wrap>
            {seqHits.map((seq) => {
              const sm = sequenceHitMeta(seq);
              return (
                <Tooltip key={seq} content={sm.windowLabel}>
                  <Tag size="small" color={sm.color}>{sm.label}</Tag>
                </Tooltip>
              );
            })}
            {anchors.slice(0, 2).map((a, i) => (
              <Tag key={`${a.kind}-${i}`} size="small" color={a.color}>
                {anchorKindShort[a.kind] || '关联依据'}
              </Tag>
            ))}
            {mitres.slice(0, 2).map((t) => (
              <Tag
                key={t}
                size="small"
                color="arcoblue"
                style={{ cursor: 'pointer' }}
                onClick={() => navigate(`/detection-rules?mitre=${encodeURIComponent(t)}`)}
              >
                {t}
              </Tag>
            ))}
            {anchors.length + mitres.length > 4 && <Tag size="small">+{anchors.length + mitres.length - 4}</Tag>}
          </Space>
        );
      },
    },
    {
      title: '事件 / 日志',
      width: 145,
      render: (_: unknown, row: AttackerDossier) => (
        <div className="entity-cell">
          <span><strong>{row.episode_count}</strong> 起事件</span>
          <Typography.Text type="secondary">{Number(row.total_events || 0).toLocaleString('zh-CN')} 条日志</Typography.Text>
        </div>
      ),
    },
    {
      title: '最近活跃',
      dataIndex: 'last_seen_at',
      width: 170,
      render: formatTime,
    },
    {
      title: '操作',
      width: 215,
      fixed: 'right',
      render: (_: unknown, row: AttackerDossier) => (
        <Space size={4} wrap>
          <Button size="small" type="text" icon={<IconEye />} onClick={() => updateParams({ dossier_id: row.id })}>
            关联依据
          </Button>
          <Button size="small" type="text" icon={<IconRobot />} onClick={() => navigate(dossierAIHref(row))}>
            AI 调查
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <section className="table-panel dossier-panel" data-tour="intel-dossiers" aria-label="攻击者画像">
      <div className="source-tools">
        <div className="source-window" role="group" aria-label="画像范围">
          <button
            type="button"
            aria-pressed={scope === 'confirmed'}
            onClick={() => updateParams({ dossier_scope: undefined, dossier_page: undefined })}
          >
            已确认关联
          </button>
          <button
            type="button"
            aria-pressed={scope === 'all'}
            onClick={() => updateParams({ dossier_scope: 'all', dossier_page: undefined })}
          >
            全部画像
          </button>
        </div>
        <Select
          aria-label="客户端归类"
          style={{ width: 158 }}
          value={actorFilter}
          onChange={(val) => updateParams({ actor_class: val || undefined, dossier_page: undefined })}
          options={[
            { label: '全部客户端类型', value: '' },
            { label: '真人交互', value: 'interactive_human' },
            { label: '无头浏览器', value: 'headless_browser' },
            { label: '自动化爬虫 / AI', value: 'autonomous_crawler' },
            { label: '伪造 UA 工具', value: 'spoofed_tool' },
            { label: '批量扫描器', value: 'mass_scanner' },
            { label: '未判定', value: 'unknown' },
          ]}
        />
        <form
          className="intel-search"
          onSubmit={(e) => {
            e.preventDefault();
            updateParams({ q: draftKeyword.trim() || undefined, dossier_page: undefined });
          }}
        >
          <Input
            aria-label="筛选攻击者画像"
            allowClear
            placeholder="搜索 IP、关联依据或确认原因"
            value={draftKeyword}
            onChange={setDraftKeyword}
          />
          <Button type="primary" htmlType="submit" icon={<IconSearch />} loading={query.isFetching}>
            查询
          </Button>
        </form>
        <Button className="source-latest" type="text" icon={<IconRefresh />} loading={query.isFetching} onClick={() => void query.refetch()}>
          刷新
        </Button>
        <Radio.Group type="button" size="small" value={viewMode} onChange={(val) => setViewMode(val as 'cards' | 'table')}>
          <Radio value="cards">卡片视图</Radio>
          <Radio value="table">列表视图</Radio>
        </Radio.Group>
      </div>

      {query.isError ? (
        <Alert type="warning" content="攻击者画像暂不可用，请稍后重试。" />
      ) : viewMode === 'cards' ? (
        query.isLoading ? (
          <div className="intel-loading"><Spin tip="正在读取攻击者画像…" /></div>
        ) : items.length === 0 ? (
          <Empty
            description={
              <Space direction="vertical" size={8} align="center">
                <span>{scope === 'confirmed' ? '暂无已确认关联的攻击者画像' : '暂无攻击者画像'}</span>
                <Space wrap>
                  {(actorFilter || keyword) && (
                    <Button size="small" onClick={() => updateParams({ actor_class: undefined, q: undefined, dossier_page: undefined })}>
                      清除筛选
                    </Button>
                  )}
                  {scope === 'confirmed' && (
                    <Button size="small" type="outline" onClick={() => updateParams({ dossier_scope: 'all', dossier_page: undefined })}>
                      查看全部画像
                    </Button>
                  )}
                </Space>
              </Space>
            }
          />
        ) : (
          <div className="dossier-cards-wrap">
            <div className="dossier-card-grid">
              {items.map((row) => {
                const status = dossierStatusMeta(row.status);
                const actor = actorClassMeta(row.actor_class);
                const st = stageMeta(row.max_stage);
                const ips = asStringList(row.observed_ips);
                const anchors = parseHardAnchors(row.identity_anchors, row.patient_zero_nodes);
                const seqHits = asStringList(row.sequence_hits);
                const mitres = asStringList(row.mitre_techniques);
                return (
                  <article key={row.id} className={`dossier-card is-${row.status || 'tracking'}`}>
                    <div className="dossier-card-head">
                      <div className="dossier-card-badges">
                        <Tag size="small" color={status.color}>{status.label}</Tag>
                        <Tag size="small" color={actor.color}>{actor.label}</Tag>
                        <Tag size="small" color={st.color}>{st.label}</Tag>
                        <Typography.Text code>{row.id.slice(0, 8)}</Typography.Text>
                      </div>
                      <RiskGauge score={row.max_risk_score} />
                    </div>

                    <div className="dossier-card-reason">
                      {row.confirmed_reason ? confirmedReasonLabel(row.confirmed_reason) : '跨 IP 持续观察'}
                    </div>

                    <div className="dossier-card-block">
                      <span className="dossier-card-label">关联 IP（{ips.length}）</span>
                      {ips.length === 0 ? (
                        <Typography.Text type="secondary">—</Typography.Text>
                      ) : (
                        <div className="dossier-card-chips">
                          {ips.slice(0, 3).map((ip) => (
                            <Link key={ip} to={`/events?${new URLSearchParams({ src_ip: ip, src_ip_match: 'exact', view: 'raw' })}`}>
                              <Typography.Text code>{ip}</Typography.Text>
                            </Link>
                          ))}
                          {ips.length > 3 && <Tag size="small">+{ips.length - 3}</Tag>}
                        </div>
                      )}
                    </div>

                    <div className="dossier-card-block">
                      <span className="dossier-card-label">关键关联依据</span>
                      {anchors.length === 0 ? (
                        <Typography.Text type="secondary">未命中关键关联依据（仅辅助特征）</Typography.Text>
                      ) : (
                        <div className="dossier-card-chips">
                          {anchors.slice(0, 3).map((a, idx) => (
                            <Tag key={`${a.kind}-${idx}`} size="small" color={a.color}>
                              {anchorKindShort[a.kind] || '关联依据'}: {a.value.slice(0, 12)}
                            </Tag>
                          ))}
                          {anchors.length > 3 && <Tag size="small">+{anchors.length - 3}</Tag>}
                        </div>
                      )}
                    </div>

                    {(seqHits.length > 0 || mitres.length > 0) && (
                      <div className="dossier-card-block">
                        <span className="dossier-card-label">多步攻击链与 ATT&amp;CK 技术</span>
                        <div className="dossier-card-chips">
                          {seqHits.map((seq) => {
                            const sm = sequenceHitMeta(seq);
                            return (
                              <Tooltip key={seq} content={sm.windowLabel}>
                                <Tag size="small" color={sm.color}>{sm.label}</Tag>
                              </Tooltip>
                            );
                          })}
                          {mitres.slice(0, 4).map((t) => (
                            <Tag
                              key={t}
                              size="small"
                              color="arcoblue"
                              style={{ cursor: 'pointer' }}
                              onClick={() => navigate(`/detection-rules?mitre=${encodeURIComponent(t)}`)}
                            >
                              ATT&amp;CK {t}
                            </Tag>
                          ))}
                          {mitres.length > 4 && <Tag size="small">+{mitres.length - 4}</Tag>}
                        </div>
                      </div>
                    )}

                    <div className="dossier-card-foot">
                      <div className="dossier-card-stats">
                        <span><strong>{row.episode_count}</strong> 起 · <strong>{Number(row.total_events || 0).toLocaleString('zh-CN')}</strong> 条日志</span>
                        <time>{formatTime(row.last_seen_at)}</time>
                      </div>
                      <Space size={6}>
                        <Button size="small" icon={<IconEye />} onClick={() => updateParams({ dossier_id: row.id })}>
                          关联依据
                        </Button>
                        <Button size="small" type="primary" icon={<IconRobot />} onClick={() => navigate(dossierAIHref(row))}>
                          AI 调查
                        </Button>
                      </Space>
                    </div>
                  </article>
                );
              })}
            </div>
            {total > pageSize && (
              <div className="table-pagination">
                <Pagination
                  current={page}
                  pageSize={pageSize}
                  total={total}
                  onChange={(next) => updateParams({ dossier_page: next > 1 ? String(next) : undefined })}
                />
              </div>
            )}
          </div>
        )
      ) : (
        <Table
          rowKey="id"
          loading={query.isLoading}
          data={items}
          columns={columns}
          noDataElement={
            <Empty
              description={
                <Space direction="vertical" size={8} align="center">
                  <span>{scope === 'confirmed' ? '暂无已确认关联的攻击者画像' : '暂无攻击者画像'}</span>
                  <Space wrap>
                    {(actorFilter || keyword) && (
                      <Button size="small" onClick={() => updateParams({ actor_class: undefined, q: undefined, dossier_page: undefined })}>
                        清除筛选
                      </Button>
                    )}
                    {scope === 'confirmed' && (
                      <Button size="small" type="outline" onClick={() => updateParams({ dossier_scope: 'all', dossier_page: undefined })}>
                        查看全部画像
                      </Button>
                    )}
                  </Space>
                </Space>
              }
            />
          }
          scroll={{ x: 1160 }}
          pagination={total > pageSize ? {
            current: page,
            pageSize,
            total,
            onChange: (next) => updateParams({ dossier_page: next > 1 ? String(next) : undefined }),
          } : false}
        />
      )}

      <Drawer
        width={760}
        title="攻击者画像与关联依据"
        visible={Boolean(detailID)}
        footer={
          detailDossier ? (
            <Space style={{ width: '100%', justifyContent: 'space-between', flexWrap: 'wrap' }}>
              <Space>
                <Button
                  type="primary"
                  icon={<IconRobot />}
                  onClick={() => navigate(dossierAIHref(detailDossier, detailEpisodes[0]?.id))}
                >
                  AI 调查
                </Button>
              </Space>
              <Button onClick={() => updateParams({ dossier_id: undefined })}>关闭</Button>
            </Space>
          ) : null
        }
        onCancel={() => updateParams({ dossier_id: undefined })}
        unmountOnExit
      >
        {detailQuery.isPending ? (
          <div className="evidence-loading"><Spin tip="正在读取关联依据…" /></div>
        ) : detailQuery.isError || !detailDossier ? (
          <Alert type="warning" content="无法读取攻击者画像详情。" />
        ) : (
          <div className="dossier-drawer-body">
            {(() => {
              const observedIPs = asStringList(detailDossier.observed_ips);
              const seqHits = asStringList(detailDossier.sequence_hits);
              const mitres = asStringList(detailDossier.mitre_techniques);
              const scoreColor = riskScoreColor(detailDossier.max_risk_score);
              return (
                <>
                  <div className="dossier-kpi-strip" aria-label="画像关键指标">
                    <div className="dossier-kpi-item">
                      <span>最高风险评分</span>
                      <strong style={{ color: scoreColor }}>{detailDossier.max_risk_score}<small>/100</small></strong>
                      <small>{stageMeta(detailDossier.max_stage).label}</small>
                    </div>
                    <div className="dossier-kpi-item">
                      <span>关联事件 / 日志</span>
                      <strong>{detailDossier.episode_count}<small> 起</small></strong>
                      <small>{Number(detailDossier.total_events || 0).toLocaleString('zh-CN')} 条日志</small>
                    </div>
                    <div className="dossier-kpi-item">
                      <span>关联 IP</span>
                      <strong>{observedIPs.length}<small>/64</small></strong>
                      <small>{actorClassMeta(detailDossier.actor_class).label}</small>
                    </div>
                    <div className="dossier-kpi-item">
                      <span>关键关联依据 / 攻击链</span>
                      <strong>{hardAnchors.length}<small> 项</small></strong>
                      <small>攻击链 {seqHits.length} · ATT&amp;CK {mitres.length}</small>
                    </div>
                  </div>

                  <Tabs defaultActiveTab="overview" className="dossier-drawer-tabs">
                    <Tabs.TabPane key="overview" title="画像概览">
                      <div className="dossier-tab-stack">
                        <Descriptions
                          border
                          column={{ xs: 1, sm: 2 }}
                          data={[
                            { label: '画像编号', value: <Typography.Text code copyable>{detailDossier.id}</Typography.Text> },
                            { label: '关联状态', value: <Tag color={dossierStatusMeta(detailDossier.status).color}>{dossierStatusMeta(detailDossier.status).label}</Tag> },
                            { label: '客户端归类', value: <Tag color={actorClassMeta(detailDossier.actor_class).color}>{actorClassMeta(detailDossier.actor_class).label}</Tag> },
                            { label: '最高攻击阶段', value: <Tag color={stageMeta(detailDossier.max_stage).color}>{stageMeta(detailDossier.max_stage).label}</Tag> },
                            { label: '确认依据', value: confirmedReasonLabel(detailDossier.confirmed_reason), span: 2 },
                            { label: '首次 / 最近出现', value: `${formatTime(detailDossier.first_seen_at)} ~ ${formatTime(detailDossier.last_seen_at)}`, span: 2 },
                          ]}
                        />

                        <section className="dossier-cluster-section">
                          <div className="dossier-cluster-head">
                            <Typography.Title heading={6}>关联 IP（{observedIPs.length} / 上限 64）</Typography.Title>
                          </div>
                          {observedIPs.length === 0 ? (
                            <Typography.Text type="secondary">暂无记录关联 IP</Typography.Text>
                          ) : (
                            <Space size={6} wrap>
                              {observedIPs.map((ip) => (
                                <Link key={ip} to={`/events?${new URLSearchParams({ src_ip: ip, src_ip_match: 'exact', view: 'raw' })}`}>
                                  <Tag color="arcoblue">{ip}</Tag>
                                </Link>
                              ))}
                            </Space>
                          )}
                        </section>

                        {(seqHits.length > 0 || mitres.length > 0) && (
                          <section className="dossier-cluster-section">
                            <Typography.Title heading={6}>多步攻击链与 ATT&amp;CK 技术</Typography.Title>
                            {seqHits.length > 0 && (
                              <Space size={6} wrap style={{ marginBottom: 6 }}>
                                {seqHits.map((seq) => {
                                  const sm = sequenceHitMeta(seq);
                                  return (
                                    <Tooltip key={seq} content={sm.windowLabel}>
                                      <Tag color={sm.color}>{sm.label}</Tag>
                                    </Tooltip>
                                  );
                                })}
                              </Space>
                            )}
                            {mitres.length > 0 && (
                              <Space size={6} wrap>
                                {mitres.map((t) => (
                                  <Tag
                                    key={t}
                                    color="arcoblue"
                                    style={{ cursor: 'pointer' }}
                                    onClick={() => navigate(`/detection-rules?mitre=${encodeURIComponent(t)}`)}
                                  >
                                    ATT&amp;CK {t}
                                  </Tag>
                                ))}
                              </Space>
                            )}
                          </section>
                        )}
                      </div>
                    </Tabs.TabPane>

                    <Tabs.TabPane key="clustering" title={`关联依据 (${hardAnchors.length + softSignals.length})`}>
                      <div className="dossier-tab-stack">
                        <section className="dossier-cluster-section is-hard">
                          <div className="dossier-cluster-head">
                            <Typography.Title heading={6}>关键关联依据（触发跨 IP 自动关联）</Typography.Title>
                            <Tag color="red">关键关联依据</Tag>
                          </div>
                          <Typography.Paragraph type="secondary" style={{ marginBottom: 8 }}>
                            仅基于追踪令牌、WAF 会话标识、SSH 公钥指纹、独有捕获样本或泄露源节点，执行跨 IP 自动关联并标记为「已确认关联」。
                          </Typography.Paragraph>
                          {hardAnchors.length === 0 ? (
                            <Typography.Text type="secondary">当前画像尚无关键关联依据，仅按同源 IP 汇总。</Typography.Text>
                          ) : (
                            <div className="dossier-anchor-list">
                              {hardAnchors.map((anchor, idx) => (
                                <div className="dossier-anchor-row" key={`${anchor.kind}-${anchor.value}-${idx}`}>
                                  <Tag size="small" color={anchor.color}>{anchorKindFull[anchor.kind] || anchor.label}</Tag>
                                  <Typography.Text code copyable style={{ flex: 1, minWidth: 0 }}>{anchor.value}</Typography.Text>
                                  {anchor.kind === 'rare_artifact' && <ArtifactDownloadButton sha256={anchor.value} label="下载加密隔离包" />}
                                  {anchor.kind === 'patient_zero' && (
                                    <Link to={`/nodes?node_id=${encodeURIComponent(anchor.value)}`}>
                                      <Button size="mini" type="text">查看节点</Button>
                                    </Link>
                                  )}
                                </div>
                              ))}
                            </div>
                          )}
                        </section>

                        <section className="dossier-cluster-section is-soft">
                          <div className="dossier-cluster-head">
                            <Typography.Title heading={6}>辅助指纹特征（仅作线索参考，不自动合并）</Typography.Title>
                            <Tag color="arcoblue">辅助指纹特征</Tag>
                          </div>
                          <Typography.Paragraph type="secondary" style={{ marginBottom: 8 }}>
                            TLS 指纹、SSH 客户端指纹、协议栈与运营商网段等特征可能被通用工具共享，仅作人工线索提示，不会单独触发跨 IP 关联。
                          </Typography.Paragraph>
                          {softSignals.length === 0 ? (
                            <Typography.Text type="secondary">暂未提取到辅助指纹特征。</Typography.Text>
                          ) : (
                            <div className="dossier-soft-grid">
                              {softSignals.map((sig) => (
                                <div className="dossier-soft-chip" key={`${sig.kind}-${sig.value}`}>
                                  <Tag size="small">{sig.label}</Tag>
                                  <Typography.Text code copyable>{sig.value}</Typography.Text>
                                </div>
                              ))}
                            </div>
                          )}
                          {relatedHints.length > 0 && (
                            <div className="dossier-related-box">
                              <Typography.Text bold>相似特征提示画像 ({relatedHints.length})</Typography.Text>
                              {relatedHints.map((hint) => (
                                <div key={hint.dossier_id} className="dossier-related-row">
                                  <Typography.Text code>{hint.dossier_id.slice(0, 8)}</Typography.Text>
                                  <Space size={4} wrap>
                                    {(hint.reasons || []).map((r) => <Tag key={r} size="small">{r}</Tag>)}
                                  </Space>
                                  <Button size="mini" type="text" onClick={() => updateParams({ dossier_id: hint.dossier_id })}>
                                    对照查看 <IconArrowRight />
                                  </Button>
                                </div>
                              ))}
                            </div>
                          )}
                        </section>
                      </div>
                    </Tabs.TabPane>

                    <Tabs.TabPane key="episodes" title={`关联攻击事件 (${detailEpisodes.length})`}>
                      {detailEpisodes.length === 0 ? (
                        <Empty description="暂无关联攻击事件" />
                      ) : (
                        <div className="dossier-episode-list">
                          {detailEpisodes.map((ep) => {
                            const st = stageMeta(ep.stage);
                            return (
                              <div className="dossier-episode-row" key={ep.id}>
                                <Space size={6} wrap>
                                  <Typography.Text code>{ep.source_ip}</Typography.Text>
                                  <Tag size="small" color={st.color}>{st.label}</Tag>
                                  <Tag size="small" color={riskScoreColor(ep.risk_score)}>{ep.risk_score} 分</Tag>
                                </Space>
                                <Space size={8} wrap>
                                  <Typography.Text type="secondary">{ep.raw_event_count} 条日志 · {formatTime(ep.last_seen_at)}</Typography.Text>
                                  <Link to={`/alerts?tab=episodes&episode_id=${encodeURIComponent(ep.id)}`}>
                                    <Button size="mini" type="text">事件详情</Button>
                                  </Link>
                                </Space>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </Tabs.TabPane>
                  </Tabs>
                </>
              );
            })()}
          </div>
        )}
      </Drawer>
    </section>
  );
}
