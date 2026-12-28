import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import axios from 'axios';
import { Alert, Button, Drawer, Input, Message, Space, Spin, Tag, Tooltip, Typography } from '@arco-design/web-react';
import { IconClose, IconDesktop, IconLink, IconRobot, IconSafe, IconSearch } from '@arco-design/web-react/icon';
import { useMutation, useQuery } from '@tanstack/react-query';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { api, errorMessage, formatTime } from '../api';
import { eventTypeLabel, formatHostPort, serviceName } from '../presentation';
import { useAuth } from '../store';
import {
  artifactKindLabel, artifactsOf, canaryAttributionOf, CanaryPivotTag, clientAssessmentOf, clientFingerprintOf, darkipModeLabel,
  decoyActorOf, detectionsOf, DetectionRisk, displayNodeAddress, displayNodeName, ingressModeMeta, ingressModeOf,
  observedNodeAddress, interactionEvents, interactionValue, payloadOf, provenanceOf, readableEvidenceValue,
  threatIntelOf, ThreatIntelTags, verifiedByLabel,
} from './eventPresentation';
import { actorClassMeta, clientSignalLabel } from '../evolution';
import ArtifactDownloadButton from './ArtifactDownloadButton';
import './canary.css';
import { domainLabel } from '../domains';
import './eventEvidence.css';
import InteractionTrail from './InteractionTrail';

function detectionSourceLabel(value: string) {
  return value === 'builtin' ? '内置规则' : value === 'custom' ? '自定义规则' : '导入规则';
}

const interactionFields = {
  interaction_id: '交互编号', step: '步骤', turn: '交互轮次', retry_after_seconds: '响应时剩余秒数',
  stage: '交互阶段', intent: '交互意图', page: '页码', source: '来源', reason: '原因', status: '状态',
  prior_signals: '窗口内此前信号', pattern: '探测特征',
  signals: '命中信号', action: '动作', hits: '窗口内命中', threshold: '限流阈值', window_seconds: '统计窗口（秒）',
};

const fieldLabels: Record<string, string> = {
  ...interactionFields,
  method: '请求方法', path: '请求路径', host: 'Host', scheme: '协议', user_agent: 'User-Agent', headers: '请求头', body: '请求正文',
  command: '命令', query: '查询语句', username: '用户名', password: '密码', protocol: '协议', mechanism: '认证方式', template_code: '蜜罐模板',
  template_name: '模板名称', template_source: '模板来源', body_truncated: '正文是否截断', matched: '是否匹配页面', filename: '文件名', content: '内容', name: '名称',
};

const omittedPayloadKeys = new Set([
  'raw_request', 'body_base64', 'provenance', 'canary_attribution', 'artifacts', 'auth_attempt',
  'client_fp', 'client_assessment', 'actor_pid', 'actor_uid', 'actor_comm', 'actor_exe', 'actor_cmdline',
]);

function normalizedFields(row: any, serviceNames: Map<string, string>) {
  const payload = payloadOf(row);
  const interaction = interactionEvents.includes(row.event_type);
  return Object.entries(payload).filter(([key]) => !omittedPayloadKeys.has(key) &&
    !(interaction && key === 'page' && (payload.stage === 'chat' || payload.stage === 'terminal'))).map(([key, value]) => ({
    key,
    label: row.event_type === 'web.ai_defense' && key === 'action' ? '防御动作' : Object.hasOwn(fieldLabels, key) ? fieldLabels[key] : key,
    value: key === 'template_code' || key === 'service'
      ? serviceName(value, serviceNames)
      : key === 'template_source' ? '内置 Web 模板资源'
        : (interaction && interactionValue(key, value)) || readableEvidenceValue(value),
  }));
}

function eventTagLabel(value: string, serviceNames: Map<string, string>) {
  const tag = String(value || '').trim();
  const service = serviceNames.get(tag);
  if (service) return service;
  const normalized = tag.toLowerCase();
  if (normalized === 'canary-pivot') return '追踪令牌命中';
  if (normalized === 'template' || normalized.endsWith('-template')) return 'Web 模板';
  if (normalized === 'credential') return '凭据尝试';
  if (normalized === 'detected') return '已命中检测';
  if (normalized === 'server-reviewed') return 'Server 已复核';
  if (normalized === 'waf-traction') return 'WAF 牵引';
  if (normalized === 'darkip-migration') return '空闲 IP 引流';
  if (normalized.startsWith('domain:')) return '网络域隔离';
  return tag;
}

function packetOf(row: any) {
  if (row?.raw_packet) return row.raw_packet;
  const payload = payloadOf(row);
  if (payload.raw_request) return readableEvidenceValue(payload.raw_request);
  return '';
}

function Detail({ label, value, copyable = false, code = false, span }: {
  label: string;
  value: string;
  copyable?: boolean;
  code?: boolean;
  span?: 2;
}) {
  const clean = value || '—';
  const canCopy = Boolean(copyable && value);
  return (
    <div className={`evidence-meta-item${span === 2 ? ' is-span' : ''}`}>
      <Typography.Text type="secondary">{label}</Typography.Text>
      <div className="evidence-meta-val">
        {code || canCopy
          ? <Typography.Text code={code} copyable={canCopy}>{clean}</Typography.Text>
          : <Typography.Text>{clean}</Typography.Text>}
      </div>
    </div>
  );
}

function DetailRow({ label, value, copyable = false, code = false }: {
  label: string;
  value: string;
  copyable?: boolean;
  code?: boolean;
}) {
  const clean = value || '—';
  const canCopy = Boolean(copyable && value);
  return (
    <div className="detail-row">
      <Typography.Text type="secondary">{label}</Typography.Text>
      <Typography.Text code={code} copyable={canCopy}>{clean}</Typography.Text>
    </div>
  );
}

const validEventID = (id: string) => /^[a-zA-Z0-9][\w.:-]{0,127}$/.test(id);
const noNodes = new Map<string, any>();

type EvidenceContext = {
  serviceNames: Map<string, string>;
  nodes?: Map<string, any>;
};

export function useOpenEvidence() {
  const [params, setParams] = useSearchParams();
  return (eventID: string) => {
    const next = new URLSearchParams(params);
    next.delete('include_sensitive');
    next.set('event_id', eventID);
    setParams(next, { state: { openedEvidence: true, scrollY: window.scrollY } });
  };
}

export function EventEvidenceDrawer(context: EvidenceContext) {
  const [params, setParams] = useSearchParams();
  const eventID = params.get('event_id');
  const navigate = useNavigate();
  const { state } = useLocation();
  const user = useAuth((store) => store.user);
  useLayoutEffect(() => {
    if (eventID && state?.openedEvidence) window.scrollTo(0, state.scrollY);
  }, [eventID, state]);

  const close = () => {
    if (state?.openedEvidence) {
      navigate(-1);
      return;
    }
    const next = new URLSearchParams(params);
    next.delete('event_id');
    next.delete('include_sensitive');
    setParams(next, { replace: true });
  };

  return <Drawer
    className="evidence-drawer" width={720} title="原始日志详情" footer={null} visible={eventID !== null}
    maskClosable focusLock autoFocus unmountOnExit onCancel={close}
    closeIcon={<Button type="text" shape="circle" aria-label="关闭事件详情" icon={<IconClose />} />}
  >
    {eventID !== null && (validEventID(eventID)
      ? <EventEvidence key={JSON.stringify([user?.id, user?.role, eventID])} {...context} eventID={eventID} />
      : <Alert type="warning" title="无效的事件 ID" content="请核对链接或从列表重新打开事件。" />)}
  </Drawer>;
}

function EventEvidence({ eventID, serviceNames, nodes = noNodes }: EvidenceContext & { eventID: string }) {
  const user = useAuth((store) => store.user);
  const role = user?.role;
  const canOperate = role === 'admin' || role === 'operator';
  const navigate = useNavigate();
  const endpoint = `/events/${encodeURIComponent(eventID)}`;
  // Never render a list projection as the evidence. No URL parameters are
  // forwarded, including on reload or when following a shared link.
  const detail = useQuery<any>({
    queryKey: ['event-detail', eventID, user?.id, role],
    queryFn: ({ signal }) => api.get(endpoint, { signal }),
    retry: false, staleTime: 0, gcTime: 0, refetchOnWindowFocus: false, refetchOnReconnect: false,
  });
  const aiStatus = useQuery<any>({
    queryKey: ['ai', 'status'], queryFn: () => api.get('/ai/status'), enabled: canOperate && detail.isSuccess,
  });
  const analyze = useMutation({
    mutationFn: () => api.post(`${endpoint}/ai-analysis`),
    onSuccess: () => Message.success('AI 分析已完成，可在 AI 分析模块查看结果'),
    onError: (error) => Message.error(errorMessage(error)),
  });
  const [revealed, setRevealed] = useState<any>();
  const [revealing, setRevealing] = useState(false);
  const [manualLink, setManualLink] = useState('');
  const revealRequest = useRef<AbortController>();
  useEffect(() => () => revealRequest.current?.abort(), []);

  // Sensitive responses live only in this mounted event. They never enter
  // the list, React Query cache, navigation history or a copied link.
  const reveal = async () => {
    if (!canOperate || !detail.data?.evidence_redacted || revealRequest.current) return;
    const controller = new AbortController();
    revealRequest.current = controller;
    setRevealing(true);
    try {
      const data = await api.get<unknown, any>(endpoint, { params: { include_sensitive: true }, signal: controller.signal });
      if (controller.signal.aborted) return;
      if (data?.event_id !== eventID || !data.sensitive_reveal_audited || !data.sensitive_visible || data.evidence_redacted) {
        Message.error('无法核对事件或审计状态，未展示敏感原文。');
        return;
      }
      setRevealed(data);
    } catch (error) {
      if (!controller.signal.aborted) Message.error(errorMessage(error));
    } finally {
      revealRequest.current = undefined;
      if (!controller.signal.aborted) setRevealing(false);
    }
  };
  const copyLink = async () => {
    const url = new URL('/events', window.location.origin);
    url.searchParams.set('event_id', eventID);
    try {
      await navigator.clipboard.writeText(url.href);
      Message.success('已复制事件链接');
    } catch {
      setManualLink(url.href);
    }
  };
  if (detail.isPending) return <div className="evidence-loading" role="status"><Spin /> 正在读取事件…</div>;
  if (detail.isError || detail.data?.event_id !== eventID) {
    const status = axios.isAxiosError(detail.error) ? detail.error.response?.status : undefined;
    const title = !detail.isError ? '事件 ID 不一致，未展示证据' : status === 404 ? '未找到原始事件'
      : status === 403 ? '当前账号无权查看此事件' : '事件查询暂不可用';
    return <div className="evidence-error">
      <Alert type="warning" title={title} content={status === 404 ? '事件可能已过保存期限，请核对事件 ID。' : undefined} />
      <DetailRow label="事件 ID" value={eventID} copyable code />
      {status !== 403 && <Button loading={detail.isFetching} onClick={() => void detail.refetch()}>重试</Button>}
    </div>;
  }

  const event = revealed || detail.data;
  const ts = Date.parse(event.ts);
  const canInvestigate = event.src_ip?.trim() && Number.isFinite(ts) && !String(event.ts).startsWith('0001-');
  const investigate = () => {
    const radius = 15 * 60_000;
    const params = new URLSearchParams({
      src_ip: event.src_ip, src_ip_match: 'exact', view: 'raw',
      from: new Date(ts - radius).toISOString(), to: new Date(ts + radius).toISOString(),
    });
    navigate(`/events?${params}`);
    window.scrollTo(0, 0);
  };
  const displayAddress = displayNodeAddress(event, nodes);
  const observedAddress = observedNodeAddress(event);
  const provenance = provenanceOf(event);
  const ingressMode = ingressModeOf(event);
  const ingressMeta = ingressModeMeta(ingressMode);
  const domainID = event.network_domain_id || provenance?.domain_id;
  const domainName = event.network_domain_name || (domainID ? domainLabel(domainID) : '');
  const hits = detectionsOf(event);
  const canary = canaryAttributionOf(event);
  const artifacts = artifactsOf(event);
  const clientAssessment = clientAssessmentOf(event);
  const clientFP = clientFingerprintOf(event);
  const decoyActor = decoyActorOf(event);
  const packet = packetOf(event);
  const fields = normalizedFields(event, serviceNames);
  const body = payloadOf(event).body_base64;
  // Legacy custom events may share a reserved name. Only suppress the
  // original-data control for a strictly structured, packet-free record.
  const summaryOnly = interactionEvents.includes(event.event_type) && !packet && !body &&
    fields.length > 0 && fields.every(({ key }) => Object.hasOwn(interactionFields, key));
  const tags = Array.isArray(event.tags) ? [...new Set<string>(event.tags)] : [];
  return <div className="event-detail">
    <div className="evidence-heading">
      <Space size={8} wrap>
        <Typography.Title heading={5}>{eventTypeLabel(event.event_type)}</Typography.Title>
        <CanaryPivotTag row={event} />
      </Space>
      <Button type="text" icon={<IconLink />} onClick={copyLink}>复制事件链接</Button>
    </div>
    {manualLink && <Input readOnly aria-label="手动复制事件链接" value={manualLink} onFocus={(e) => e.target.select()} />}
    {interactionEvents.includes(event.event_type) && /^[a-f0-9]{32}$/.test(payloadOf(event).interaction_id) &&
      <InteractionTrail eventID={eventID} ingressMode={ingressMode} domainName={domainName} />}
    {event.event_type === 'web.ai_defense' && !payloadOf(event).interaction_id &&
      <Typography.Paragraph type="secondary">同一来源可能由多人共用。探测信号无法确认访问者是否使用 AI。</Typography.Paragraph>}
    <div className="evidence-meta-grid">
      <Detail label="事件时间" value={formatTime(event.ts)} />
      <Detail label="来源" value={event.src_ip ? formatHostPort(event.src_ip, event.src_port) : '未记录'} copyable={Boolean(event.src_ip)} code={Boolean(event.src_ip)} />
      <div className="evidence-meta-item">
        <Typography.Text type="secondary">被攻击节点</Typography.Text>
        <div className="evidence-meta-val">
          <Space size={6} wrap>
            <Typography.Text>{displayNodeName(event, nodes)}</Typography.Text>
            <Typography.Text code={Boolean(displayAddress)} copyable={Boolean(displayAddress)}>
              {formatHostPort(displayAddress, event.dst_port)}
            </Typography.Text>
          </Space>
        </div>
      </div>
      {observedAddress && observedAddress !== displayAddress && <Detail label="Agent 观测地址" value={formatHostPort(observedAddress, event.dst_port)} copyable code />}
      <Detail label="蜜罐服务" value={event.service_name || serviceNames.get(event.service) || event.service || '未知服务'} />
      <Detail label="流量来源" value={ingressMeta.label} />
      {domainName && <Detail label="网络域" value={domainName} />}
      {ingressMode === 'waf_traction' && provenance && <>
        {provenance.waf_id && <Detail label="WAF 实例" value={provenance.waf_id} copyable code />}
        {provenance.traction_rule_id && <Detail label="牵引规则" value={provenance.traction_rule_id} copyable code />}
        {(provenance.original_host || provenance.original_uri) && <Detail label="原始目标" value={`${provenance.original_host || ''}${provenance.original_uri || ''}`} copyable code span={2} />}
        {provenance.verified_by && <Detail label="归因校验" value={verifiedByLabel(provenance.verified_by)} />}
      </>}
      {ingressMode === 'darkip_migration' && provenance && <>
        {provenance.darkip_mode && <Detail label="引流方式" value={darkipModeLabel(provenance.darkip_mode)} />}
        {provenance.migrated_ip && <Detail label="引流地址" value={provenance.migrated_ip} copyable code />}
      </>}
      {ingressMode === 'edge_forward' && provenance && <>
        {provenance.edge_node_id && <Detail label="边缘转发节点" value={provenance.edge_node_id} copyable code />}
        {provenance.edge_route_id && <Detail label="边缘路由 ID" value={provenance.edge_route_id} copyable code />}
        {provenance.orig_dst_port !== undefined && <Detail label="原始命中端口" value={String(provenance.orig_dst_port)} />}
      </>}
      <Detail label="事件 ID" value={eventID} copyable code />
      {event.pot_id && <Detail label="实例 ID" value={event.pot_id} copyable code />}
      {event.decoy_id && <Detail label="关联诱饵" value={event.decoy_id} copyable code />}
      {clientFP && <div className="evidence-meta-item is-span">
        <Typography.Text type="secondary">客户端指纹</Typography.Text>
        <Space size={6} wrap>
          <Tag size="small" color="arcoblue">{clientFP.kind.toUpperCase()}</Tag>
          <Tooltip content={clientFP.raw ? `特征串：${clientFP.raw}` : undefined} disabled={!clientFP.raw}>
            <Typography.Text code copyable>{clientFP.hash}</Typography.Text>
          </Tooltip>
        </Space>
      </div>}
      {clientAssessment && <div className="evidence-meta-item is-span">
        <Typography.Text type="secondary">客户端分类</Typography.Text>
        <Space size={6} wrap>
          <Tag size="small" color={actorClassMeta(clientAssessment.actor_class).color}>
            {actorClassMeta(clientAssessment.actor_class).label}
          </Tag>
          <Tag size="small">置信度 {clientAssessment.confidence}%</Tag>
          {clientAssessment.favicon_mmh3 !== undefined && (
            <Tag size="small" color="gray">站点图标指纹: {clientAssessment.favicon_mmh3}</Tag>
          )}
          {clientAssessment.signals.map((sig) => (
            <Tag key={sig} size="small" color="arcoblue">{clientSignalLabel(sig)}</Tag>
          ))}
        </Space>
      </div>}
      {decoyActor && <div className="evidence-meta-item is-span">
        <Typography.Text type="secondary">触达进程</Typography.Text>
        <Space size={6} wrap>
          {(decoyActor.comm || decoyActor.exe) && <Tag size="small" color="orange">{decoyActor.comm || decoyActor.exe}</Tag>}
          {decoyActor.pid !== undefined && <Tag size="small">PID {decoyActor.pid}{decoyActor.uid !== undefined ? ` · UID ${decoyActor.uid}` : ''}</Tag>}
          {decoyActor.cmdline && decoyActor.cmdline !== decoyActor.comm && (
            <Typography.Text code copyable>{decoyActor.cmdline}</Typography.Text>
          )}
        </Space>
      </div>}
    </div>
    {(canInvestigate || event.node_id || (canOperate && aiStatus.data?.enabled)) && <div className="evidence-investigate">
      {canInvestigate && <Button icon={<IconSearch />} onClick={investigate}>同一来源 · 前后 15 分钟</Button>}
      {event.node_id && <Button icon={<IconDesktop />} onClick={() => navigate(`/nodes?node_id=${encodeURIComponent(event.node_id)}`)}>查看节点</Button>}
      {canOperate && aiStatus.data?.enabled && <Button icon={<IconRobot />} loading={analyze.isPending} onClick={() => analyze.mutate()}>AI 自动分析</Button>}
    </div>}
    {canary && <section className="canary-attribution-box">
      <Space style={{ justifyContent: 'space-between', width: '100%', marginBottom: 4 }}>
        <Typography.Title heading={6} style={{ margin: 0 }}>诱饵泄露溯源</Typography.Title>
        <Button size="mini" type="text" onClick={() => navigate('/decoys?tab=canary')}>查看溯源图</Button>
      </Space>
      <DetailRow label="泄露源节点" value={`${canary.source_node_name || canary.source_node_id || '未知节点'}${canary.source_ip ? ` (${canary.source_ip})` : ''}`} />
      <DetailRow label="诱饵文件" value={`${canary.decoy_name || canary.decoy_id || '—'}${canary.deployed_path ? ` · ${canary.deployed_path}` : ''}`} />
      <DetailRow label="匹配凭据字段" value={`${canary.matched_field || '—'}${canary.token_kind ? ` · ${canary.token_kind}` : ''}`} />
      <DetailRow label="诱饵读取时间" value={canary.decoy_last_hit_at ? formatTime(canary.decoy_last_hit_at) : '—'} />
      {canary.breadcrumb_id && <DetailRow label="追踪令牌 ID" value={canary.breadcrumb_id} copyable code />}
    </section>}
    {threatIntelOf(event) && <section className="detection-section">
      <Typography.Title heading={6}>离线威胁情报</Typography.Title>
      <ThreatIntelTags row={event} />
      <Typography.Paragraph type="secondary" style={{ marginTop: 8 }}>标签由当前本地情报库提供，历史事件的标签可能随情报库更新。</Typography.Paragraph>
    </section>}
    {hits.length > 0 && <section className="detection-section">
      <Typography.Title heading={6}>检测结论</Typography.Title>
      {hits.map((hit, index) => <div className="detection-hit" key={`${hit.rule_key}-${index}`}>
        <div><DetectionRisk hit={hit} /><Typography.Text bold>{hit.name}</Typography.Text></div>
        {hit.description && <Typography.Paragraph>{hit.description}</Typography.Paragraph>}
        <Space wrap>
          <Tag>{detectionSourceLabel(hit.source)}</Tag>
          <Tag color={hit.confirmed ? 'green' : hit.stage === 'agent' ? 'gold' : 'arcoblue'}>{hit.confirmed ? 'Agent + Server 双重确认' : hit.stage === 'agent' ? 'Agent 命中，Server 未确认' : 'Server 二次确认'}</Tag>
          {hit.external_id && <Tag>{hit.external_id}</Tag>}
          {Array.isArray(hit.mitre_techniques) && hit.mitre_techniques.map((tech: string) => <Tag key={tech} color="arcoblue">ATT&amp;CK {tech}</Tag>)}
          {Array.isArray(hit.engage_activities) && hit.engage_activities.map((act: string) => <Tag key={act} color="purple">Engage {act}</Tag>)}
        </Space>
      </div>)}
    </section>}
    <div className="evidence-privacy">
      {summaryOnly ? <span>此交互事件仅记录行为摘要，未保存输入原文。</span> : event.evidence_redacted ? <>
        <span>凭据已脱敏，请求包和正文仅显示摘要。{canOperate && '查看原文会写入审计日志。'}</span>
        {canOperate && <Button size="small" icon={<IconSafe />} loading={revealing} onClick={reveal}>查看敏感原文</Button>}
      </> : event.sensitive_reveal_audited ? <>
        <span>正在查看敏感原文，本次查看已记录 READ 审计。</span>
        <Button size="small" onClick={() => setRevealed(undefined)}>隐藏原文</Button>
      </> : <span>{event.sensitive_visible ? '服务端未启用脱敏，默认显示原文，不记录单次查看审计。' : '服务端未返回脱敏状态。'}</span>}
    </div>
    {packet ? <>
      <Typography.Title heading={6}>{event.sensitive_visible ? '原始请求包' : '请求包安全摘要'}</Typography.Title>
      <pre className="request-packet">{packet}</pre>
    </> : !summaryOnly && <div className="packet-empty">此事件未保存原始请求包。</div>}
    {fields.length > 0 && <>
      <Typography.Title heading={6}>归一化字段</Typography.Title>
      <div className="normalized-fields">{fields.map((field) => <div key={field.key}><span>{field.label}</span><pre>{field.value}</pre></div>)}</div>
    </>}
    {body && <>
      <Typography.Title heading={6}>{event.sensitive_visible ? '二进制正文（Base64）' : '二进制正文安全摘要'}</Typography.Title>
      <pre className="request-packet">{readableEvidenceValue(body)}</pre>
    </>}
    {artifacts.length > 0 && <section className="detection-section">
      <Typography.Title heading={6}>捕获样本摘要（{artifacts.length}）</Typography.Title>
      {artifacts.map((art, index) => <div className="artifact-card" key={`${art.sha256 || art.name || index}-${index}`}>
        <div className="artifact-card-head">
          <Space size={6} wrap>
            <Tag size="small" color="arcoblue">{artifactKindLabel(art.kind)}</Tag>
            <Typography.Text bold>{art.name || `样本 #${index + 1}`}</Typography.Text>
            {art.content_type && <Tag size="small">{art.content_type}</Tag>}
          </Space>
          <Space size={8}>
            <Typography.Text type="secondary">{typeof art.size === 'number' ? `${art.size} 字节` : '—'}</Typography.Text>
            <ArtifactDownloadButton sha256={art.sha256} name={art.name} kind={art.kind} />
          </Space>
        </div>
        {art.sha256 && <div className="detail-row" style={{ minHeight: 32, padding: '4px 0' }}>
          <Typography.Text type="secondary">SHA-256</Typography.Text>
          <Typography.Text code copyable>{art.sha256}</Typography.Text>
        </div>}
        {Array.isArray(art.urls) && art.urls.length > 0 && <div>
          <Typography.Text type="secondary" style={{ display: 'block', marginBottom: 4, fontSize: 12 }}>提取 URL（静态文本展示，绝不自动外联）：</Typography.Text>
          <div className="artifact-urls">{art.urls.map((u) => <code key={u}>{u}</code>)}</div>
        </div>}
        {art.preview && <pre className="artifact-preview">{art.preview}</pre>}
      </div>)}
    </section>}
    {!!tags.length && <>
      <Typography.Title heading={6}>标签</Typography.Title>
      <Space wrap>{tags.map((tag: string) => <Tag key={tag}>{eventTagLabel(tag, serviceNames)}</Tag>)}</Space>
    </>}
  </div>;
}
