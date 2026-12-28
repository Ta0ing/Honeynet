import { useEffect, useMemo, useState } from 'react';
import {
  Alert, Button, Drawer, Empty, Form, Message, Select, Space, Switch, Tabs, Tag, Typography,
} from '@arco-design/web-react';
import { IconCheckCircle, IconExclamationCircle, IconRefresh, IconSafe } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, errorCode, errorMessage, formatTime } from '../api';
import { extractInterfaceIPs } from '../domains';
import { preferredNodeAddress } from '../presentation';

const coherenceStatusMeta: Record<string, { label: string; color: string }> = {
  coherent: { label: '特征一致', color: 'green' },
  warning: { label: '存在告警', color: 'orange' },
  contradictory: { label: '指纹矛盾', color: 'red' },
};

const osFamilyLabel: Record<string, string> = {
  windows: 'Windows',
  linux: 'Linux',
  appliance: '边界设备',
  ics: '工控/OT',
  industrial: '工控/OT',
};

export default function PersonaProfilesDrawer({
  visible,
  onClose,
  canManage,
  onApplied,
  initialNodeID,
}: {
  visible: boolean;
  onClose: () => void;
  canManage: boolean;
  onApplied: () => void;
  initialNodeID?: string;
}) {
  const client = useQueryClient();
  const [tab, setTab] = useState<'catalog' | 'coherence'>('catalog');
  const [selectedPersonaID, setSelectedPersonaID] = useState<string>('');
  const [targetNodeID, setTargetNodeID] = useState<string>(initialNodeID || '');
  const [targetBindIP, setTargetBindIP] = useState<string>('0.0.0.0');
  const [applyResult, setApplyResult] = useState<any>(null);
  const [form] = Form.useForm();
  const watchNodeID = Form.useWatch('node_id', form);
  const watchDeployDecoys = Form.useWatch('deploy_decoys', form);

  useEffect(() => {
    if (visible && tab === 'catalog' && targetNodeID) {
      form.setFieldValue('node_id', targetNodeID);
      if (targetBindIP) form.setFieldValue('bind_ip', targetBindIP);
    }
  }, [visible, tab, targetNodeID, targetBindIP, form]);

  const personas = useQuery<any>({
    queryKey: ['personas', 'catalog'],
    queryFn: ({ signal }) => api.get('/personas', { signal }),
    enabled: visible,
  });

  const coherence = useQuery<any>({
    queryKey: ['personas', 'coherence'],
    queryFn: ({ signal }) => api.get('/personas/coherence', { signal }),
    enabled: visible,
  });

  const nodes = useQuery<any>({
    queryKey: ['nodes', 'persona-targets'],
    queryFn: ({ signal }) => api.get('/nodes', { params: { page_size: 200 }, signal }),
    enabled: visible && canManage,
  });

  const pots = useQuery<any>({
    queryKey: ['pots', 'persona-canary-targets'],
    queryFn: ({ signal }) => api.get('/pots', { params: { page_size: 200 }, signal }),
    enabled: visible && canManage,
  });

  const personaItems: any[] = personas.data?.items || [];
  const activePersona = personaItems.find((p) => p.id === (selectedPersonaID || personaItems[0]?.id));
  const nodeItems: any[] = (nodes.data?.items || []).filter((n: any) => n.status !== 'revoked' && n.status !== 'quarantined');
  const selectedNode = nodeItems.find((n) => n.id === watchNodeID);

  const bindIPOptions = useMemo(() => {
    const nicIPs = extractInterfaceIPs(selectedNode?.interfaces);
    const priv = Array.isArray(selectedNode?.private_ips) ? selectedNode.private_ips : [];
    const primary = preferredNodeAddress(selectedNode);
    const all = Array.from(new Set([primary, ...nicIPs, ...priv].filter(Boolean)));
    return [
      { label: '全部 IPv4 · 0.0.0.0', value: '0.0.0.0' },
      ...all.map((ip) => ({ label: `网卡 / 节点地址 · ${ip}`, value: ip })),
    ];
  }, [selectedNode]);

  const applyPersona = useMutation({
    mutationFn: async (dryRun: boolean) => {
      const v = await form.validate();
      const personaID = selectedPersonaID || personaItems[0]?.id;
      if (!personaID) throw new Error('请选择主机指纹配置');
      const rawBind = String(v.bind_ip || '').trim();
      const bindIP = !rawBind || rawBind === '0.0.0.0' || rawBind === '::' ? undefined : rawBind;
      return api.post<unknown, any>('/personas/apply', {
        node_id: v.node_id,
        persona_id: personaID,
        bind_ip: bindIP,
        replace_existing: v.replace_existing === true,
        auto_start: v.auto_start !== false,
        deploy_decoys: v.deploy_decoys === true,
        canary_target_pot_id: v.deploy_decoys && v.canary_target_pot_id ? v.canary_target_pot_id : undefined,
        dry_run: dryRun,
      });
    },
    onSuccess: (res, dryRun) => {
      setApplyResult(res);
      if (dryRun) {
        Message.info(`模拟校验完成：预计一致性评分 ${res?.coherence_score ?? '—'}`);
      } else {
        Message.success('主机指纹配置已下发至节点');
        void client.invalidateQueries({ queryKey: ['personas'] });
        onApplied();
      }
    },
    onError: (err) => {
      const code = errorCode(err);
      if (code === 'PORT_CONFLICT') {
        Message.error('目标节点存在端口冲突，请调整已有实例或启用替换现有实例');
      } else if (code === 'SERVICE_UNSUPPORTED' || code === 'NODE_CAPABILITIES_UNKNOWN') {
        Message.error('目标节点缺少该指纹配置所需的蜜罐服务，请核对 Agent 版本');
      } else {
        Message.error(errorMessage(err));
      }
    },
  });

  const coherenceSummary = coherence.data?.summary;
  const coherenceItems: any[] = coherence.data?.items || [];

  return <Drawer
    className="persona-drawer"
    width={760}
    title="主机指纹配置"
    visible={visible}
    footer={null}
    onCancel={onClose}
    unmountOnExit
  >
    <Tabs activeTab={tab} onChange={(k) => setTab(k as 'catalog' | 'coherence')} className="view-tabs">
      <Tabs.TabPane key="catalog" title={`内置指纹配置（${personaItems.length}）`} />
      <Tabs.TabPane key="coherence" title={`指纹一致性检查${coherenceSummary?.contradictory_nodes ? ` (${coherenceSummary.contradictory_nodes} 项冲突)` : ''}`} />
    </Tabs>

    {tab === 'catalog' && <div className="persona-stack">
      {personas.isError && <Alert type="warning" content="主机指纹配置目录暂不可用。" />}
      <div className="persona-grid">
        {personaItems.map((persona) => {
          const isSelected = (selectedPersonaID || personaItems[0]?.id) === persona.id;
          return <button
            key={persona.id}
            type="button"
            className={`persona-card${isSelected ? ' is-selected' : ''}`}
            onClick={() => { setSelectedPersonaID(persona.id); setApplyResult(null); }}
          >
            <div className="persona-card-head">
              <strong>{persona.name}</strong>
              <Tag size="small" color={persona.os_family === 'windows' ? 'arcoblue' : (persona.os_family === 'ics' || persona.os_family === 'industrial') ? 'orange' : 'purple'}>
                {osFamilyLabel[persona.os_family] || persona.os_family}
              </Tag>
            </div>
            <p>{persona.description}</p>
            <div className="persona-card-meta">
              {persona.tls_profile && <Tag size="small">TLS: {persona.tls_profile}</Tag>}
              <Tag size="small">{persona.recommended_pots?.length || 0} 个蜜罐服务</Tag>
              {persona.recommended_decoys?.length > 0 && <Tag size="small" color="gold">{persona.recommended_decoys.length} 个联动诱饵</Tag>}
            </div>
          </button>;
        })}
      </div>

      {activePersona && <div className="persona-detail-box">
        <div className="persona-detail-head">
          <div>
            <Typography.Title heading={6} style={{ margin: 0 }}>{activePersona.name}</Typography.Title>
            {activePersona.ssh_banner && <Typography.Text type="secondary" code>{activePersona.ssh_banner}</Typography.Text>}
          </div>
          {activePersona.tls_profile && <Tag color="arcoblue">TLS 特征：{activePersona.tls_profile}</Tag>}
        </div>
        <div className="persona-pots-preview">
          {(activePersona.recommended_pots || []).map((pot: any, idx: number) => <div key={`${pot.service_code}-${idx}`} className="persona-pot-chip">
            <strong>{pot.name}</strong>
            <span>{pot.service_code.toUpperCase()} · :{pot.port}</span>
            {pot.config?.stateful_sandbox && <Tag size="small" color="green">会话沙箱</Tag>}
          </div>)}
        </div>

        {canManage && <Form
          form={form}
          layout="vertical"
          initialValues={{
            node_id: initialNodeID || undefined,
            bind_ip: '0.0.0.0',
            replace_existing: false,
            auto_start: true,
            deploy_decoys: true,
          }}
          style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border-soft)' }}
        >
          <div className="pot-pair">
            <Form.Item label="目标部署节点" field="node_id" rules={[{ required: true, message: '请选择目标节点' }]}>
              <Select
                showSearch
                placeholder="选择承载该指纹配置的节点"
                onChange={(v) => setTargetNodeID(v || '')}
                options={nodeItems.map((n) => ({ label: `${n.name} (${preferredNodeAddress(n) || n.id})`, value: n.id }))}
              />
            </Form.Item>
            <Form.Item label="绑定 IP 地址" field="bind_ip" rules={[{ required: true }]}>
              <Select allowCreate showSearch options={bindIPOptions} />
            </Form.Item>
          </div>
          <Space wrap size={16} style={{ marginBottom: 12 }}>
            <Form.Item label="自动启动实例" field="auto_start" triggerPropName="checked" style={{ marginBottom: 0 }}>
              <Switch size="small" />
            </Form.Item>
            <Form.Item label="部署推荐诱饵" field="deploy_decoys" triggerPropName="checked" style={{ marginBottom: 0 }}>
              <Switch size="small" />
            </Form.Item>
            <Form.Item label="覆盖冲突端口实例" field="replace_existing" triggerPropName="checked" style={{ marginBottom: 0 }}>
              <Switch size="small" />
            </Form.Item>
          </Space>
          {watchDeployDecoys && <Form.Item label="追踪令牌指向目标蜜罐（可选）" field="canary_target_pot_id">
            <Select allowClear showSearch placeholder="默认自动关联本次创建的蜜罐" options={(pots.data?.items || []).map((p: any) => ({ label: `${p.name} (${p.service_code}:${p.port})`, value: p.id }))} />
          </Form.Item>}
          <Space wrap>
            <Button type="primary" icon={<IconSafe />} loading={applyPersona.isPending} onClick={() => applyPersona.mutate(false)}>
              应用至节点
            </Button>
            <Button loading={applyPersona.isPending} onClick={() => applyPersona.mutate(true)}>
              模拟校验
            </Button>
          </Space>
        </Form>}

        {applyResult && <Alert
          style={{ marginTop: 14 }}
          type={applyResult.warnings?.length ? 'warning' : 'success'}
          title={applyResult.dry_run ? `模拟校验通过 · 一致性评分 ${applyResult.coherence_score ?? 100}` : `已应用配置 · 一致性评分 ${applyResult.coherence_score ?? 100}`}
          content={<div style={{ display: 'grid', gap: 4 }}>
            <span>预计/已创建蜜罐 {applyResult.applied_pots?.length ?? 0} 个 · 诱饵 {applyResult.applied_decoys?.length ?? 0} 个 · 追踪令牌 {applyResult.created_breadcrumbs?.length ?? 0} 条</span>
            {Array.isArray(applyResult.warnings) && applyResult.warnings.map((w: string, i: number) => <span key={i}>{w}</span>)}
          </div>}
        />}
      </div>}
    </div>}

    {tab === 'coherence' && <div className="persona-stack">
      <div className="persona-coherence-head">
        <Space wrap>
          <Tag>已评估节点 {coherenceSummary?.evaluated_nodes ?? 0}</Tag>
          <Tag color="green">一致 {coherenceSummary?.coherent_nodes ?? 0}</Tag>
          <Tag color="orange">告警 {coherenceSummary?.warning_nodes ?? 0}</Tag>
          <Tag color="red">矛盾 {coherenceSummary?.contradictory_nodes ?? 0}</Tag>
          {typeof coherenceSummary?.average_score === 'number' && <Tag color="arcoblue">平均评分 {coherenceSummary.average_score}</Tag>}
        </Space>
        <Button size="small" icon={<IconRefresh />} loading={coherence.isFetching} onClick={() => void coherence.refetch()}>重新检查</Button>
      </div>
      {coherence.isError && <Alert type="warning" content="指纹一致性检查结果暂不可用。" />}
      {coherenceItems.length === 0 && !coherence.isLoading
        ? <Empty description="暂无节点指纹一致性检查记录" />
        : coherenceItems.map((item) => {
          const meta = coherenceStatusMeta[item.status] || { label: item.status || '未知', color: 'gray' };
          return <div key={`${item.node_id}:${item.bind_ip || '*'}`} className={`persona-coherence-card status-${item.status}`}>
            <div className="persona-coherence-title">
              <Space size={8} wrap>
                {item.status === 'coherent' ? <IconCheckCircle style={{ color: '#00b42a' }} /> : <IconExclamationCircle style={{ color: '#f53f3f' }} />}
                <Typography.Text bold>{item.node_name || item.node_id}</Typography.Text>
                <Tag size="small">{item.bind_ip || '0.0.0.0 (通配)'}</Tag>
                <Tag size="small">{item.node_os || 'unknown'}</Tag>
                <Tag size="small" color={meta.color}>{meta.label} · {item.score ?? '—'} 分</Tag>
              </Space>
              {canManage && item.status !== 'coherent' && <Button size="mini" type="outline" onClick={() => {
                setTargetNodeID(item.node_id);
                setTargetBindIP(item.bind_ip || '0.0.0.0');
                setTab('catalog');
              }}>一键对齐配置</Button>}
            </div>
            {Array.isArray(item.findings) && item.findings.length > 0 && <div className="persona-findings">
              {item.findings.map((f: any, idx: number) => <div key={`${f.code}-${idx}`} className="persona-finding">
                <div>
                  <Tag size="small" color={f.severity === 'high' ? 'red' : 'orange'}>{f.code}</Tag>
                  <Typography.Text>{f.message}</Typography.Text>
                </div>
                {f.remediation && <Typography.Text type="secondary">建议：{f.remediation}</Typography.Text>}
              </div>)}
            </div>}
          </div>;
        })}
      {coherence.data?.observed_at && <Typography.Text type="secondary">检查时间：{formatTime(coherence.data.observed_at)}</Typography.Text>}
    </div>}
  </Drawer>;
}
