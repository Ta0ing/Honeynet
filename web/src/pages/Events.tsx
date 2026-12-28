import { useEffect, useMemo, useRef, useState } from 'react';
import { Alert, Button, Checkbox, DatePicker, Empty, Input, Pagination, Select, Space, Spin, Table, Tabs, Tag, Typography } from '@arco-design/web-react';
import { IconClose, IconDownload, IconEye, IconFilter, IconRefresh, IconSearch } from '@arco-design/web-react/icon';
import { useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api, formatTime } from '../api';
import PageHeader from '../components/PageHeader';
import { EventEvidenceDrawer, useOpenEvidence } from '../components/EventEvidence';
import {
  artifactKindLabel, CanaryPivotTag, clientAssessmentOf, ClientAssessmentTag, clientFingerprintOf, detectionsOf,
  DetectionRisk, displayNodeAddress, displayNodeName, eventColor, evidenceByteLength, hasCanaryPivot, ingressModeMeta,
  observedNodeAddress, payloadOf, ProvenanceTag, interactionEvents, requestSummary, threatIntelOf, ThreatIntelTags,
  useNarrowEventList,
} from '../components/eventPresentation';
import ArtifactDownloadButton from '../components/ArtifactDownloadButton';
import '../components/canary.css';
import { domainLabel, useNetworkDomains } from '../domains';
import { actorClassMeta, clientSignalLabel } from '../evolution';
import { buildServiceNameMap, eventTypeLabel, formatHostPort, preferredNodeAddress, RISK_LEVELS, riskMeta, serviceName } from '../presentation';

const EVENT_TOTAL_REFRESH_INTERVAL_MS = 60_000;
const riskOptions = [...RISK_LEVELS.map((value) => ({ value, label: riskMeta(value).label })), { value: 'unrated', label: '未评级' }];
const ingressOptions = [
  { value: 'direct', label: '直连命中' },
  { value: 'waf_traction', label: 'WAF 牵引' },
  { value: 'darkip_migration', label: '空闲 IP 引流' },
  { value: 'edge_forward', label: '边缘转发' },
];
const actorClassOptions = [
  { value: 'interactive_human', label: '真人交互' },
  { value: 'headless_browser', label: '无头浏览器' },
  { value: 'autonomous_crawler', label: '自动化爬虫 / AI' },
  { value: 'spoofed_tool', label: '伪造 UA 工具' },
  { value: 'mass_scanner', label: '批量扫描器' },
  { value: 'unknown', label: '未判定' },
];
const artifactKindOptions = [
  { value: 'pcap_slice', label: 'PCAP 报文切片' },
  { value: 'malware_sample', label: '恶意二进制样本' },
  { value: 'webshell', label: 'WebShell 载荷' },
  { value: 'base64_stager', label: 'Base64 载荷' },
  { value: 'hex_stager', label: 'Hex 载荷' },
  { value: 'url', label: '下载 URL' },
  { value: 'command', label: '执行命令' },
  { value: 'authorized_keys', label: 'SSH 公钥持久化' },
  { value: 'cron_persistence', label: '计划任务持久化' },
];
const eventTypes = ['web.credential', 'web.request', ...interactionEvents, 'port.scan', 'ssh.credential', 'decoy.file', 'decoy.network'];

function normalizedTime(value: string) {
  const date = new Date(value.replace(' ', 'T'));
  return Number.isFinite(date.getTime()) ? date.toISOString() : '';
}

function eventFilters(params: URLSearchParams) {
  const value = (key: string) => params.get(key) || '';
  return {
    src_ip: value('src_ip'),
    src_ip_match: value('src_ip_match') === 'exact' ? 'exact' : '',
    dst_ip: value('dst_ip').trim(), pot_id: value('pot_id').trim(),
    ingress_mode: ingressOptions.find((option) => option.value === value('ingress_mode'))?.value || '',
    actor_class: actorClassOptions.find((option) => option.value === value('actor_class'))?.value || '',
    episode_id: value('episode_id').trim(),
    network_domain_id: (value('network_domain_id') || value('domain_id')).trim(),
    node_id: value('node_id'), service: value('service'), event_type: value('event_type'),
    risk_level: riskOptions.find((option) => option.value === value('risk_level'))?.value || '',
    canary_only: value('canary_only') === '1' ? '1' : '',
    has_artifacts: value('has_artifacts') === '1' ? '1' : '',
    breadcrumb_id: value('breadcrumb_id').trim(),
    from: normalizedTime(value('from')), to: normalizedTime(value('to')),
  };
}

type EventFilters = ReturnType<typeof eventFilters>;

function filterParams(filters: EventFilters) {
  return Object.fromEntries(Object.entries(filters).filter(([, value]) => value));
}

// A dashboard link may reference a retained event whose service has retired
// or a protocol outside the common shortcuts.
function withSelection(options: { value: string; label: string }[], selected: string) {
  return !selected || options.some(({ value }) => value === selected)
    ? options : [{ value: selected, label: selected }, ...options];
}

function exportEvents(items: any[], serviceNames: Map<string, string>, nodes: Map<string, any>) {
  const rows = [['时间', '攻击行为', '流量来源', '网络域', '来源IP', '来源端口', '客户端分类', '分类依据', '客户端指纹', '威胁情报标签', '被攻击节点', '节点地址', '目标端口', '蜜罐服务', '地理位置']];
  items.forEach((row) => {
    const assessment = clientAssessmentOf(row);
    const assessmentLabel = assessment
      ? `${actorClassMeta(assessment.actor_class).label}${assessment.confidence > 0 ? ` (${assessment.confidence}%)` : ''}`
      : '';
    const assessmentSignals = assessment ? assessment.signals.map(clientSignalLabel).join('；') : '';
    const fp = clientFingerprintOf(row);
    const fpLabel = fp ? `${fp.kind.toUpperCase()}:${fp.hash}` : '';
    rows.push([
      row.ts, eventTypeLabel(row.event_type), ingressModeMeta(row.ingress_mode || row.provenance?.ingress_mode).label,
      row.network_domain_name || '默认网络域', row.src_ip, row.src_port,
      assessmentLabel, assessmentSignals, fpLabel,
      (threatIntelOf(row)?.tags || []).join('；'), displayNodeName(row, nodes), displayNodeAddress(row, nodes),
      row.dst_port, row.service_name || serviceName(row.service, serviceNames), row.geo,
    ]);
  });
  const csv = rows.map((row) => row.map((value) => `"${String(value ?? '').replaceAll('"', '""')}"`).join(',')).join('\n');
  const anchor = document.createElement('a');
  anchor.href = URL.createObjectURL(new Blob([`\uFEFF${csv}`], { type: 'text/csv;charset=utf-8' }));
  anchor.download = `honeynet-events-${Date.now()}.csv`;
  anchor.click();
  URL.revokeObjectURL(anchor.href);
}

export default function Events() {
  const [params] = useSearchParams();
  const [pageSize, setPageSize] = useState(10);
  const filters = eventFilters(params);
  // Reinitialise paging and draft controls on actual filter changes only.
  // Opening or closing evidence leaves the current list and drafts intact.
  return <EventList key={JSON.stringify(filters)} filters={filters} pageSize={pageSize} setPageSize={setPageSize} />;
}

function EventList({ filters, pageSize, setPageSize }: { filters: EventFilters; pageSize: number; setPageSize: (size: number) => void }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const [draft, setDraft] = useState(filters);
  const [editTarget, setEditTarget] = useState(false);
  const [page, setPage] = useState(1);
  const [knownTotal, setKnownTotal] = useState<number | null>(null);
  const [searchRevision, setSearchRevision] = useState(0);
  const [artifactKind, setArtifactKind] = useState(() => searchParams.get('kind') || '');
  const [artifactSha256, setArtifactSha256] = useState(() => searchParams.get('sha256') || '');
  const [artifactQ, setArtifactQ] = useState(() => searchParams.get('q') || '');
  const [draftArtifactSha, setDraftArtifactSha] = useState(() => searchParams.get('sha256') || '');
  const [draftArtifactQ, setDraftArtifactQ] = useState(() => searchParams.get('q') || '');
  const lastExactTotalAt = useRef(0);
  const openDetail = useOpenEvidence();
  const narrow = useNarrowEventList();
  const viewParam = searchParams.get('view');
  const view = viewParam === 'raw' || viewParam === 'artifacts' ? viewParam : 'grouped';
  const query = useQuery<any>({
    queryKey: ['events', filters, page, pageSize, searchRevision],
    enabled: view !== 'artifacts',
    refetchOnMount: 'always',
    queryFn: ({ signal }) => api.get('/events', {
      signal,
      params: {
        ...filterParams(filters),
        pagination: 'page', page, page_size: pageSize,
        // Refresh rows on realtime invalidation but throttle exact recounts.
        include_total: knownTotal == null || (page === 1 && Date.now() - lastExactTotalAt.current >= EVENT_TOTAL_REFRESH_INTERVAL_MS),
      },
    }),
  });
  const artifactsQuery = useQuery<any>({
    queryKey: ['events', 'artifacts', filters, artifactKind, artifactSha256, artifactQ, page, pageSize, searchRevision],
    enabled: view === 'artifacts',
    queryFn: ({ signal }) => api.get('/events/artifacts', {
      signal,
      params: {
        page,
        page_size: pageSize,
        service: filters.service || undefined,
        node_id: filters.node_id || undefined,
        src_ip: filters.src_ip || undefined,
        from: filters.from || undefined,
        to: filters.to || undefined,
        kind: artifactKind || undefined,
        sha256: artifactSha256.trim() || undefined,
        q: artifactQ.trim() || undefined,
      },
    }),
  });
  const services = useQuery<any>({ queryKey: ['services', 'display-catalog'], queryFn: () => api.get('/pot-services?page_size=200&include_retired=1') });
  const nodes = useQuery<any>({ queryKey: ['nodes', 'event-display'], queryFn: () => api.get('/nodes?page_size=200') });
  const { domainMap, hasMultiDomain, options: domainOptions } = useNetworkDomains();
  const items = query.data?.items || [];
  const maxPage = Number(query.data?.max_page || 100);
  const browsableTotal = Math.min(knownTotal ?? 0, pageSize * maxPage);
  const serviceNames = useMemo(() => buildServiceNameMap(services.data?.items), [services.data]);
  const nodeMap = useMemo(() => new Map<string, any>((nodes.data?.items || []).map((node: any) => [node.id, node])), [nodes.data]);
  const groups = useMemo(() => {
    const result = new Map<string, any>();
    items.forEach((event: any) => {
      const key = `${event.service || 'unknown'}::${event.src_ip || 'unknown'}::${event.pot_id || event.node_id}`;
      const group = result.get(key) || { id: key, service: event.service || 'unknown', src_ip: event.src_ip || '未记录', geo: event.geo, node_id: event.node_id, pot_id: event.pot_id, events: [], types: new Set<string>(), last_seen: event.ts };
      group.events.push(event);
      group.types.add(event.event_type);
      if (new Date(event.ts) > new Date(group.last_seen)) group.last_seen = event.ts;
      result.set(key, group);
    });
    return [...result.values()].sort((a, b) => +new Date(b.last_seen) - +new Date(a.last_seen));
  }, [items]);
  useEffect(() => {
    if (query.data?.total_known && Number.isFinite(Number(query.data.total))) {
      setKnownTotal(Number(query.data.total));
      lastExactTotalAt.current = Date.now();
    }
  }, [query.data]);

  const serviceLabel = (row: any) => row.service_name || serviceNames.get(row.service) || row.service || '未知服务';
  const detailButton = (row: any) => row.event_id
    ? <Button type="text" icon={<IconEye />} onClick={() => openDetail(row.event_id)}>详情</Button>
    : <Typography.Text type="secondary">缺少 ID</Typography.Text>;
  const behavior = (row: any) => {
    const hit = detectionsOf(row)[0];
    return <div className="entity-cell">
      <div className="event-hit-label">
        {(hit || filters.risk_level === 'unrated') && <DetectionRisk hit={hit} />}
        <span title={row.event_type}>{hit?.name || eventTypeLabel(row.event_type)}</span>
      </div>
      <Space size={4} wrap>
        <CanaryPivotTag row={row} />
        <ClientAssessmentTag row={row} />
        <ProvenanceTag row={row} showDomain={hasMultiDomain} />
      </Space>
    </div>;
  };
  const target = (row: any) => {
    const address = displayNodeAddress(row, nodeMap);
    const observed = observedNodeAddress(row);
    return <div className="entity-cell"><Typography.Text bold>{displayNodeName(row, nodeMap)}</Typography.Text>
      <Typography.Text type="secondary" code copyable={Boolean(address)} style={{ whiteSpace: 'nowrap' }}>{address || '地址未上报'}</Typography.Text>
      {filters.dst_ip && observed && observed !== address && <small>观测目标 {observed}</small>}
    </div>;
  };
  const rawColumns: any[] = [
    { title: '时间', dataIndex: 'ts', render: formatTime, width: 180 },
    { title: '攻击行为', width: 220, render: (_: any, row: any) => behavior(row) },
    { title: '攻击来源', width: 188, render: (_: any, row: any) => <div className="entity-cell">
      <Typography.Text code style={{ whiteSpace: 'nowrap' }}>{row.src_ip ? formatHostPort(row.src_ip, row.src_port) : '未记录'}</Typography.Text>
      <Typography.Text type="secondary">{row.geo || '未知位置'}</Typography.Text><ThreatIntelTags row={row} compact />
    </div> },
    { title: '被攻击节点', width: 166, render: (_: any, row: any) => target(row) },
    { title: '服务 / 端口', dataIndex: 'service', width: 148, render: (value: string, row: any) => <div className="entity-cell">
      <span className="service-name" title={value}>{serviceLabel(row)}</span>
      <Typography.Text type="secondary">{row.dst_port || '—'}</Typography.Text>
    </div> },
    { title: '请求 / 行为', render: (_: any, row: any) => <Typography.Text ellipsis={{ showTooltip: true }}>{requestSummary(row)}</Typography.Text> },
    { title: '操作', width: 110, fixed: 'right', render: (_: any, row: any) => detailButton(row) },
  ];
  const groupColumns: any[] = [
    { title: '蜜罐服务', render: (_: any, row: any) => <div className="entity-cell">
      <Typography.Text bold title={row.service}>{serviceLabel(row.events[0])}</Typography.Text>
      <Typography.Text type="secondary">{row.pot_id ? `实例 ${row.pot_id.slice(0, 8)}` : '节点采集'}</Typography.Text>
    </div> },
    { title: '事件数', width: 90, render: (_: any, row: any) => row.events.length },
    { title: '被攻击节点', render: (_: any, row: any) => target(row.events[0]) },
    { title: '攻击来源', width: 210, render: (_: any, row: any) => <div className="entity-cell">
      <Typography.Text code style={{ whiteSpace: 'nowrap' }}>{row.src_ip}</Typography.Text>
      <Typography.Text type="secondary">{row.geo || '未知位置'}</Typography.Text>
      <ThreatIntelTags row={row.events.find(threatIntelOf)} compact />
    </div> },
    { title: '攻击行为', render: (_: any, row: any) => {
      const hits = detectionsOf({ detections: row.events.flatMap(detectionsOf) });
      const sample = row.events.find((item: any) => item.ingress_mode && item.ingress_mode !== 'direct') || row.events[0];
      const canarySample = row.events.find(hasCanaryPivot);
      return <div className="entity-cell">
        <Space wrap>{hits.length
          ? hits.slice(0, 3).map((hit, index) => <div key={`${hit.rule_key}-${index}`} className="event-hit-label"><DetectionRisk hit={hit} /><span>{hit.name}</span></div>)
          : [...row.types].slice(0, 4).map((type: any) => <Tag key={type} color={eventColor(type)} title={type}>{eventTypeLabel(type)}</Tag>)}
        </Space>
        <Space size={4} wrap>
          {canarySample && <CanaryPivotTag row={canarySample} />}
          {sample && <ProvenanceTag row={sample} showDomain={hasMultiDomain} />}
        </Space>
      </div>;
    } },
    { title: '最近事件时间', dataIndex: 'last_seen', render: formatTime, width: 190 },
  ];
  const innerColumns: any[] = [
    { title: '时间', dataIndex: 'ts', render: formatTime, width: 180 },
    { title: '请求类型', dataIndex: 'event_type', render: (value: string) => <Tag color={eventColor(value)} title={value}>{eventTypeLabel(value)}</Tag> },
    { title: '请求详情 / 行为', render: (_: any, row: any) => requestSummary(row) },
    { title: '正文长度', width: 108, render: (_: any, row: any) => `${evidenceByteLength(payloadOf(row).body || '')} 字节` },
    { title: '操作', width: 110, fixed: 'right', render: (_: any, row: any) => detailButton(row) },
  ];

  const refreshEvents = () => {
    setKnownTotal(null);
    lastExactTotalAt.current = 0;
    setSearchRevision((current) => current + 1);
  };
  const applyFilters = (reset = false) => {
    const next = reset ? eventFilters(new URLSearchParams()) : {
      ...draft, dst_ip: draft.dst_ip.trim(), pot_id: draft.pot_id.trim(),
      src_ip: draft.src_ip.trim(), src_ip_match: draft.src_ip.trim() ? draft.src_ip_match : '',
    };
    const params = new URLSearchParams(filterParams(next));
    if (!reset && (view === 'raw' || view === 'artifacts')) params.set('view', view);
    setSearchParams(params, { replace: true });
    // A changed filter remounts this list. Refreshing the old instance here
    // could send a request with the previous scope before navigation commits.
    if (JSON.stringify(next) === JSON.stringify(filters)) {
      setDraft(next);
      setEditTarget(false);
      setPage(1);
      refreshEvents();
    }
  };
  const targetCondition = (key: 'pot_id' | 'dst_ip' | 'ingress_mode' | 'episode_id' | 'network_domain_id' | 'canary_only' | 'has_artifacts' | 'breadcrumb_id', label: string, displayValue?: string) => {
    if (!filters[key]) return null;
    const remove = () => {
      const params = new URLSearchParams(searchParams);
      params.delete(key);
      if (key === 'network_domain_id') params.delete('domain_id');
      setSearchParams(params, { replace: true });
    };
    return <span className="event-target-condition">
      <span>{label} <code>{displayValue || filters[key]}</code></span>
      <Button aria-label={`清除${label}`} type="text" size="mini" shape="circle" icon={<IconClose />} onClick={remove} />
    </span>;
  };
  const changeView = (next: string) => {
    setPage(1);
    const params = new URLSearchParams(searchParams);
    if (next === 'raw' || next === 'artifacts') params.set('view', next);
    else params.delete('view');
    setSearchParams(params, { replace: true });
  };
  const updatePageSize = (value: number) => {
    setPageSize(value);
    setPage(1);
    setKnownTotal(null);
    lastExactTotalAt.current = 0;
  };
  const pageStart = items.length ? (page - 1) * pageSize + 1 : 0;
  const pageEnd = items.length ? pageStart + items.length - 1 : 0;
  const totalExceedsWindow = (knownTotal ?? 0) > pageSize * maxPage;
  const hasFilters = Object.values(filters).some(Boolean);
  const emptyText = query.isError ? '事件查询暂不可用' : hasFilters ? '没有符合筛选条件的事件' : '暂无事件';
  const emptyElement = (
    <Empty
      description={
        <Space direction="vertical" size={8} align="center">
          <span>{emptyText}</span>
          {hasFilters && <Button size="small" onClick={() => applyFilters(true)}>清除筛选</Button>}
        </Space>
      }
    />
  );
  const mobileEvent = (row: any) => <article key={row.event_id} className="evidence-list-row">
    <div className="evidence-row-head"><time>{formatTime(row.ts)}</time>{detailButton(row)}</div>
    {behavior(row)}
    <div className="evidence-row-origin">{row.src_ip || '未记录'} → {displayNodeName(row, nodeMap)} · {serviceLabel(row)}{row.dst_port ? `:${row.dst_port}` : ''}</div>
    <div className="event-request-summary">{requestSummary(row)}</div>
    <ThreatIntelTags row={row} compact />
  </article>;

  return <div className="event-browser">
    <PageHeader title="原始日志" description="按时间检索蜜罐捕获的协议请求、命令交互与捕获样本。" extra={<Space>
      <Button icon={<IconDownload />} disabled={!items.length} onClick={() => exportEvents(items, serviceNames, nodeMap)}>导出当前页</Button>
      <Button icon={<IconRefresh />} loading={query.isFetching} onClick={refreshEvents}>刷新</Button>
    </Space>} />
    <div className="filter-bar event-filters">
      <div className="event-filter-grid">
        <div className="event-source-filter">
          <Input allowClear prefix={<IconSearch />} placeholder="攻击者 IP" aria-label="攻击者 IP" value={draft.src_ip}
            onPressEnter={() => applyFilters()} onChange={(value) => setDraft({ ...draft, src_ip: value })} />
          <Checkbox checked={draft.src_ip_match === 'exact'} onChange={(checked) => setDraft({ ...draft, src_ip_match: checked ? 'exact' : '' })}>精确匹配</Checkbox>
        </div>
        <Select allowClear showSearch placeholder="被攻击节点" aria-label="被攻击节点" value={draft.node_id || undefined}
          onChange={(value) => setDraft({ ...draft, node_id: value || '' })}
          options={withSelection((nodes.data?.items || []).map((item: any) => ({ label: `${item.name} · ${preferredNodeAddress(item) || '地址未上报'}`, value: item.id })), draft.node_id)} />
        <Select allowClear showSearch placeholder="蜜罐服务" aria-label="蜜罐服务" value={draft.service || undefined}
          onChange={(value) => setDraft({ ...draft, service: value || '' })}
          options={withSelection((services.data?.items || []).map((item: any) => ({ label: item.name, value: item.code })), draft.service)} />
        <Select allowClear showSearch placeholder="攻击行为" aria-label="攻击行为" value={draft.event_type || undefined}
          onChange={(value) => setDraft({ ...draft, event_type: value || '' })}
          options={withSelection(eventTypes.map((value) => ({ value, label: eventTypeLabel(value) })), draft.event_type)} />
        <Select allowClear placeholder="最高风险等级" aria-label="最高风险等级" value={draft.risk_level || undefined}
          onChange={(value) => setDraft({ ...draft, risk_level: value || '' })} options={riskOptions} />
        <Select allowClear placeholder="客户端类型" aria-label="客户端类型" value={draft.actor_class || undefined}
          onChange={(value) => setDraft({ ...draft, actor_class: value || '' })} options={actorClassOptions} />
      </div>
      {editTarget && <div className="event-target-fields" id="event-target-fields">
        <Input allowClear placeholder="目标 IP" aria-label="目标 IP" value={draft.dst_ip}
          onPressEnter={() => applyFilters()} onChange={(value) => setDraft({ ...draft, dst_ip: value })} />
        <Input allowClear placeholder="实例 ID" aria-label="实例 ID" value={draft.pot_id}
          onPressEnter={() => applyFilters()} onChange={(value) => setDraft({ ...draft, pot_id: value })} />
        <Input allowClear placeholder="攻击事件 ID" aria-label="攻击事件 ID" value={draft.episode_id}
          onPressEnter={() => applyFilters()} onChange={(value) => setDraft({ ...draft, episode_id: value })} />
        <Select allowClear placeholder="流量来源" aria-label="流量来源" value={draft.ingress_mode || undefined}
          onChange={(value) => setDraft({ ...draft, ingress_mode: value || '' })} options={ingressOptions} />
        {hasMultiDomain && <Select allowClear placeholder="所属网络域" aria-label="所属网络域" value={draft.network_domain_id || undefined}
          onChange={(value) => setDraft({ ...draft, network_domain_id: value || '' })} options={domainOptions} />}
        <Space wrap>
          <Checkbox checked={draft.canary_only === '1'} onChange={(checked) => setDraft({ ...draft, canary_only: checked ? '1' : '' })}>仅看追踪令牌命中</Checkbox>
          <Checkbox checked={draft.has_artifacts === '1'} onChange={(checked) => setDraft({ ...draft, has_artifacts: checked ? '1' : '' })}>含捕获样本</Checkbox>
        </Space>
        <span className="event-target-hint">按事件记录精确匹配，目标 IP 与来源路径以 Agent 校验为准。</span>
      </div>}
      <div className="event-filter-actions">
        <DatePicker.RangePicker showTime format="YYYY-MM-DD HH:mm:ss"
          value={draft.from && draft.to ? [new Date(draft.from), new Date(draft.to)] : undefined}
          onChange={(value) => {
            const range = (value || []) as string[];
            setDraft({ ...draft, from: normalizedTime(range[0] || ''), to: normalizedTime(range[1] || '') });
          }} />
        <Space>
          <Button type="primary" icon={<IconSearch />} loading={query.isFetching} onClick={() => applyFilters()}>查询</Button>
          <Button onClick={() => applyFilters(true)}>重置</Button>
          <Button type="text" aria-label="更多筛选" aria-expanded={editTarget} aria-controls="event-target-fields" icon={<IconFilter />}
            onClick={() => {
              if (editTarget) setDraft({
                ...draft, dst_ip: filters.dst_ip, pot_id: filters.pot_id, episode_id: filters.episode_id,
                ingress_mode: filters.ingress_mode, network_domain_id: filters.network_domain_id,
                canary_only: filters.canary_only, has_artifacts: filters.has_artifacts,
              });
              setEditTarget(!editTarget);
            }}>更多筛选</Button>
        </Space>
        <Typography.Text type="secondary" role="status">{query.isError ? '事件查询暂不可用' : query.isLoading && knownTotal == null ? '正在查询事件…' :
          `共 ${knownTotal ?? '未知'} 条事件${view === 'grouped' ? ` · 当前页 ${groups.length} 组` : ''}`}</Typography.Text>
      </div>
    </div>
    {query.isError && <Alert type="warning" content="事件查询暂不可用，请稍后刷新。" style={{ marginBottom: 16 }} />}
    {(filters.from || filters.to || filters.dst_ip || filters.pot_id || filters.episode_id || filters.src_ip_match || filters.ingress_mode || filters.network_domain_id || filters.canary_only || filters.has_artifacts || filters.breadcrumb_id) && <div className="event-range">
      {(filters.from || filters.to) && <span>{filters.from ? formatTime(filters.from) : '不限'} — {filters.to ? formatTime(filters.to) : '不限'}</span>}
      {filters.src_ip && filters.src_ip_match === 'exact' && <span>来源仅限 {filters.src_ip}</span>}
      {targetCondition('dst_ip', '目标 IP')}
      {targetCondition('pot_id', '实例 ID')}
      {targetCondition('episode_id', '攻击事件')}
      {targetCondition('ingress_mode', '流量来源', ingressOptions.find((o) => o.value === filters.ingress_mode)?.label)}
      {targetCondition('network_domain_id', '网络域', domainLabel(filters.network_domain_id, undefined, domainMap))}
      {targetCondition('canary_only', '追踪令牌', '仅命中')}
      {targetCondition('has_artifacts', '捕获样本', '含样本')}
      {targetCondition('breadcrumb_id', '追踪令牌 ID')}
    </div>}
    <Tabs activeTab={view} onChange={changeView} className="view-tabs">
      <Tabs.TabPane key="grouped" title="聚合视图" />
      <Tabs.TabPane key="raw" title="原始明细" />
      <Tabs.TabPane key="artifacts" title="捕获样本" />
    </Tabs>
    {view === 'artifacts' ? <div className="table-panel">
      <div className="artifact-filter-bar">
        <Select
          allowClear
          placeholder="样本类型"
          aria-label="样本类型"
          style={{ width: 240 }}
          value={artifactKind || undefined}
          onChange={(val) => {
            setArtifactKind(val || '');
            setPage(1);
          }}
          options={artifactKindOptions}
        />
        <Input
          allowClear
          placeholder="按 SHA-256 精确筛选"
          aria-label="样本 SHA-256"
          style={{ width: 250 }}
          value={draftArtifactSha}
          onChange={setDraftArtifactSha}
          onPressEnter={() => {
            setArtifactSha256(draftArtifactSha.trim());
            setPage(1);
          }}
        />
        <Input
          allowClear
          prefix={<IconSearch />}
          placeholder="搜索样本名、预览或提取 URL"
          aria-label="搜索捕获样本"
          style={{ width: 260 }}
          value={draftArtifactQ}
          onChange={setDraftArtifactQ}
          onPressEnter={() => {
            setArtifactQ(draftArtifactQ.trim());
            setPage(1);
          }}
        />
        <Button
          type="primary"
          icon={<IconSearch />}
          loading={artifactsQuery.isFetching}
          onClick={() => {
            setArtifactSha256(draftArtifactSha.trim());
            setArtifactQ(draftArtifactQ.trim());
            setPage(1);
          }}
        >
          筛选样本
        </Button>
        {(artifactKind || artifactSha256 || artifactQ) && (
          <Button
            onClick={() => {
              setArtifactKind('');
              setArtifactSha256('');
              setArtifactQ('');
              setDraftArtifactSha('');
              setDraftArtifactQ('');
              setPage(1);
            }}
          >
            清空
          </Button>
        )}
      </div>
      {artifactsQuery.isError
        ? <Alert type="warning" content="捕获样本暂不可用。" style={{ margin: 12 }} />
        : <Table
          rowKey={(r: any) => r.key || `${r.sha256}-${r.name}`}
          loading={artifactsQuery.isLoading}
          data={artifactsQuery.data?.items || []}
          pagination={{
            current: page,
            pageSize,
            total: Number(artifactsQuery.data?.total || 0),
            onChange: (next) => setPage(next),
            hideOnSinglePage: true,
          }}
          noDataElement={<Empty description="暂无捕获样本" />}
          scroll={{ x: 960 }}
          columns={[
            { title: '样本名称 / 类型', width: 210, render: (_: unknown, r: any) => <div className="entity-cell"><Typography.Text bold>{r.name || '未命名样本'}</Typography.Text><Space size={4}><Tag size="small" color="arcoblue">{artifactKindLabel(r.kind)}</Tag><Typography.Text type="secondary">{r.size ?? 0} 字节</Typography.Text></Space></div> },
            { title: 'SHA-256 摘要', width: 220, render: (_: unknown, r: any) => <Typography.Text code copyable>{r.sha256 || '—'}</Typography.Text> },
            { title: '内容预览 / 提取 URL', render: (_: unknown, r: any) => <div className="entity-cell">{r.preview && <Typography.Text code ellipsis={{ showTooltip: true }}>{r.preview}</Typography.Text>}{Array.isArray(r.urls) && r.urls.length > 0 && <Typography.Text type="secondary">{r.urls.join(' · ')}</Typography.Text>}</div> },
            { title: '命中 / 来源', width: 150, render: (_: unknown, r: any) => <div><Typography.Text bold>{r.hit_count ?? 1} 次</Typography.Text><br/><Typography.Text type="secondary">{r.distinct_sources ?? 1} 个来源</Typography.Text></div> },
            { title: '最近出现', dataIndex: 'last_seen_at', width: 175, render: formatTime },
            {
              title: '操作',
              width: 190,
              fixed: 'right',
              render: (_: unknown, r: any) => (
                <Space size={4}>
                  {r.sample_event_id && <Button type="text" icon={<IconEye />} onClick={() => openDetail(r.sample_event_id)}>溯源</Button>}
                  <ArtifactDownloadButton sha256={r.sha256} name={r.name} kind={r.kind} />
                </Space>
              ),
            },
          ]}
        />}
    </div> : <div className="table-panel">
      {narrow ? <Spin block loading={query.isFetching}>
        {view === 'raw' ? items.map(mobileEvent) : groups.map((group) => <details className="event-mobile-group" key={group.id}>
          <summary>
            <strong>{group.src_ip} · {serviceLabel(group.events[0])}</strong>（{group.events.length} 条）
            <div>{displayNodeName(group.events[0], nodeMap)} · {formatTime(group.last_seen)}</div>
          </summary>
          {group.events.map(mobileEvent)}
        </details>)}
        {!query.isFetching && !items.length && emptyElement}
      </Spin> : view === 'grouped'
        ? <Table rowKey="id" loading={query.isFetching} data={groups} columns={groupColumns} pagination={false} noDataElement={emptyElement} scroll={{ x: 1120 }}
          expandedRowRender={(row) => <div className="event-group-detail">
            <div className="request-type-strip"><Tag>全部 {row.events.length}</Tag>{[...row.types].map((type: any) => <Tag key={type} color={eventColor(type)} title={type}>{eventTypeLabel(type)}</Tag>)}</div>
            <Table rowKey="event_id" data={row.events} columns={innerColumns} pagination={false} size="small" scroll={{ x: 820 }} />
          </div>} expandProps={{ expandRowByClick: true }} />
        : <Table rowKey="event_id" loading={query.isFetching} data={items} columns={rawColumns} pagination={false} noDataElement={emptyElement} scroll={{ x: 1120 }} />}
      <div className="table-pagination event-list-pagination">
        <Typography.Text type="secondary">
          {items.length ? `第 ${page} 页 · 显示第 ${pageStart}-${pageEnd} 条` : `第 ${page} 页`}
          {totalExceedsWindow ? ` · 最多浏览前 ${maxPage} 页，请缩小筛选范围` : ''}
        </Typography.Text>
        <Pagination current={page} pageSize={pageSize} total={browsableTotal} disabled={query.isFetching} showTotal={false} simple={narrow}
          showJumper={!narrow} sizeCanChange={!narrow} pageSizeChangeResetCurrent sizeOptions={[10, 20, 50, 100, 200]}
          onChange={(nextPage) => setPage(Math.min(nextPage, maxPage))} onPageSizeChange={updatePageSize} />
      </div>
    </div>}
    <EventEvidenceDrawer serviceNames={serviceNames} nodes={nodeMap} />
  </div>;
}
