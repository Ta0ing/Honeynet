import { useEffect, useMemo, useState } from 'react';
import {
  Alert, Button, Drawer, Empty, Form, Input, Message, Select, Space, Spin, Switch, Tag, Typography,
} from '@arco-design/web-react';
import { IconCheckCircle, IconLaunch, IconPlayArrow, IconRefresh } from '@arco-design/web-react/icon';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api, errorMessage } from '../api';
import { DEFAULT_DOMAIN_ID, useNetworkDomains } from '../domains';
import type { ScenarioBlueprint } from '../evolution';
import { preferredNodeAddress } from '../presentation';

type DeployResult = {
  scenario_id: string;
  scenario_group: string;
  pots: Array<{ id?: string; name?: string; service_code?: string; port?: number }>;
  canary_id?: string;
};

export default function ScenarioBlueprintsDrawer({
  visible,
  onClose,
  canManage,
  initialNodeID,
  onDeployed,
}: {
  visible: boolean;
  onClose: () => void;
  canManage: boolean;
  initialNodeID?: string;
  onDeployed: () => void;
}) {
  const navigate = useNavigate();
  const client = useQueryClient();
  const { options: domainOptions, hasMultiDomain } = useNetworkDomains(visible);
  const [selectedID, setSelectedID] = useState('');
  const [deployResult, setDeployResult] = useState<DeployResult | null>(null);
  const [form] = Form.useForm();
  const watchNodeID = Form.useWatch('node_id', form);

  const scenarios = useQuery<{ items: ScenarioBlueprint[] }>({
    queryKey: ['scenarios', 'catalog'],
    queryFn: ({ signal }) => api.get('/scenarios', { signal }),
    staleTime: 60_000,
  });

  const nodes = useQuery<any>({
    queryKey: ['nodes', 'scenario-targets'],
    queryFn: ({ signal }) => api.get('/nodes', { params: { page_size: 200 }, signal }),
    enabled: visible,
  });

  const items = scenarios.data?.items || [];
  const activeScenario = useMemo(
    () => items.find((item) => item.id === selectedID) || items[0],
    [items, selectedID],
  );

  const nodeItems: any[] = useMemo(
    () => (nodes.data?.items || []).filter((n: any) => n.status !== 'revoked' && n.status !== 'quarantined'),
    [nodes.data],
  );
  const selectedNode = useMemo(
    () => nodeItems.find((n) => n.id === watchNodeID),
    [nodeItems, watchNodeID],
  );

  const unsupportedComponents = useMemo(() => {
    if (!activeScenario || !selectedNode || !Array.isArray(selectedNode.capabilities)) return [];
    const caps = new Set<string>(selectedNode.capabilities);
    return (activeScenario.components || []).filter((c) => !caps.has(`pot.${c.service_code}`));
  }, [activeScenario, selectedNode]);

  useEffect(() => {
    if (!visible) return;
    const defaultNode = (initialNodeID && nodeItems.find((n) => n.id === initialNodeID))
      || nodeItems.find((n) => n.status === 'online')
      || nodeItems[0];
    if (defaultNode && !form.getFieldValue('node_id')) {
      form.setFieldsValue({
        node_id: defaultNode.id,
        network_domain_id: defaultNode.primary_domain_id || DEFAULT_DOMAIN_ID,
      });
    }
  }, [visible, initialNodeID, nodeItems, form]);

  useEffect(() => {
    if (!activeScenario) return;
    form.setFieldValue('auto_wire_canaries', Boolean(activeScenario.supports_canary_wiring));
  }, [activeScenario, form]);

  const deploy = useMutation({
    mutationFn: async () => {
      if (!activeScenario) throw new Error('请选择场景模板');
      const v = await form.validate();
      const body: Record<string, unknown> = {
        node_id: v.node_id,
        start: v.start !== false,
      };
      if (v.prefix?.trim()) body.prefix = v.prefix.trim();
      if (v.network_domain_id) body.network_domain_id = v.network_domain_id;
      if (activeScenario.supports_canary_wiring) {
        body.auto_wire_canaries = v.auto_wire_canaries !== false;
      }
      return api.post<unknown, DeployResult>(`/scenarios/${encodeURIComponent(activeScenario.id)}/deploy`, body);
    },
    onSuccess: (res) => {
      setDeployResult(res);
      Message.success(`场景模板已下发：${res.pots?.length || 0} 个蜜罐实例`);
      void client.invalidateQueries({ queryKey: ['pots'] });
      void client.invalidateQueries({ queryKey: ['nodes'] });
      void client.invalidateQueries({ queryKey: ['dashboard'] });
      void client.invalidateQueries({ queryKey: ['canary'] });
      void client.invalidateQueries({ queryKey: ['decoys'] });
      onDeployed();
    },
    onError: (err) => Message.error(errorMessage(err)),
  });

  return (
    <Drawer
      className="scenario-drawer"
      width={780}
      style={{ maxWidth: '100vw' }}
      title={`场景模板 (${items.length})`}
      visible={visible}
      footer={null}
      onCancel={onClose}
      unmountOnExit
    >
      <div className="persona-stack">
        <div className="scenario-drawer-intro">
          <Typography.Text type="secondary">
            按业务场景一键创建多服务蜜罐分组，支持网络域隔离、自定义名称前缀及自动植入追踪令牌。
          </Typography.Text>
          <Button size="small" icon={<IconRefresh />} loading={scenarios.isFetching} onClick={() => void scenarios.refetch()}>
            刷新模板
          </Button>
        </div>

        {scenarios.isError ? (
          <Alert type="warning" content="场景模板目录暂不可用，请稍后重试。" />
        ) : scenarios.isLoading ? (
          <div style={{ padding: 36, textAlign: 'center' }}><Spin tip="正在加载场景模板…" /></div>
        ) : items.length === 0 ? (
          <Empty
            description={
              <Space direction="vertical" size={8} align="center">
                <span>暂无可用场景模板</span>
                <Button size="small" icon={<IconRefresh />} onClick={() => void scenarios.refetch()}>重新加载</Button>
              </Space>
            }
          />
        ) : (
          <div className="persona-grid">
            {items.map((scenario) => {
              const isSelected = activeScenario?.id === scenario.id;
              return (
                <button
                  key={scenario.id}
                  type="button"
                  className={`persona-card${isSelected ? ' is-selected' : ''}`}
                  onClick={() => { setSelectedID(scenario.id); setDeployResult(null); }}
                >
                  <div className="persona-card-head">
                    <strong>{scenario.name}</strong>
                    <Space size={4}>
                      <Tag size="small" color="arcoblue">{scenario.category}</Tag>
                      {scenario.supports_canary_wiring && <Tag size="small" color="gold">含追踪令牌</Tag>}
                    </Space>
                  </div>
                  <p>{scenario.description}</p>
                  <div className="scenario-comp-list">
                    {(scenario.components || []).map((comp, idx) => (
                      <span className="scenario-comp-pill" key={`${comp.service_code}-${comp.default_port}-${idx}`}>
                        <b>{comp.role_label}</b>
                        <code>{comp.service_code}</code>
                        <small>{String(comp.protocol || 'tcp').toUpperCase()}/{comp.default_port}</small>
                      </span>
                    ))}
                  </div>
                </button>
              );
            })}
          </div>
        )}

        {activeScenario && (
          <div className="persona-detail-box">
            <div className="persona-detail-head">
              <div>
                <Typography.Title heading={6} style={{ margin: 0 }}>{activeScenario.name}</Typography.Title>
                <Typography.Text type="secondary">
                  包含 {activeScenario.components?.length || 0} 个联动蜜罐组件 · 分类：{activeScenario.category}
                </Typography.Text>
              </div>
              {activeScenario.supports_canary_wiring && <Tag color="gold">支持自动植入追踪令牌</Tag>}
            </div>

            {deployResult && (
              <Alert
                type="success"
                style={{ marginBottom: 14 }}
                icon={<IconCheckCircle />}
                title={`场景部署完成 · 业务分组「${deployResult.scenario_group}」`}
                content={
                  <div className="scenario-deploy-receipt">
                    <Space wrap size={6}>
                      {(deployResult.pots || []).map((p, idx) => (
                        <Tag key={`${p.id || p.service_code}-${idx}`} size="small" color="green">
                          {p.name || p.service_code} ({p.service_code}:{p.port})
                        </Tag>
                      ))}
                      {deployResult.canary_id && (
                        <Tag size="small" color="gold">已植入追踪令牌：{deployResult.canary_id}</Tag>
                      )}
                    </Space>
                    {deployResult.canary_id && (
                      <Button size="mini" type="text" icon={<IconLaunch />} onClick={() => { onClose(); navigate('/decoys?tab=canary'); }}>
                        查看追踪令牌溯源
                      </Button>
                    )}
                  </div>
                }
              />
            )}

            <Form
              form={form}
              layout="vertical"
              initialValues={{
                start: true,
                auto_wire_canaries: Boolean(activeScenario.supports_canary_wiring),
                network_domain_id: DEFAULT_DOMAIN_ID,
              }}
              onValuesChange={(changed) => {
                if (Object.prototype.hasOwnProperty.call(changed, 'node_id')) {
                  const chosen = nodeItems.find((n) => n.id === changed.node_id);
                  if (chosen?.primary_domain_id) {
                    form.setFieldValue('network_domain_id', chosen.primary_domain_id);
                  }
                }
              }}
            >
              <div className="pot-pair">
                <Form.Item label="部署目标节点" field="node_id" rules={[{ required: true, message: '请选择目标节点' }]}>
                  <Select
                    showSearch
                    placeholder="选择节点"
                    loading={nodes.isLoading}
                    options={nodeItems.map((n) => ({
                      label: `${n.name} (${preferredNodeAddress(n) || n.id}) · ${n.status === 'online' ? '在线' : '离线'}`,
                      value: n.id,
                      disabled: n.status !== 'online',
                    }))}
                  />
                </Form.Item>
                <Form.Item label="实例名称前缀（可选）" field="prefix">
                  <Input placeholder="例如：dmz- 或 prod-lure-" maxLength={40} />
                </Form.Item>
              </div>

              <div className="pot-pair">
                <Form.Item label="所属网络域" field="network_domain_id">
                  <Select
                    allowClear
                    placeholder={hasMultiDomain ? '选择网络域' : '默认网络域'}
                    options={domainOptions}
                  />
                </Form.Item>
                <div className="scenario-switches">
                  <Form.Item
                    label="自动植入追踪令牌"
                    field="auto_wire_canaries"
                    triggerPropName="checked"
                    extra={activeScenario.supports_canary_wiring ? '为场景内蜜罐自动生成关联追踪令牌' : '当前模板暂不支持自动植入追踪令牌'}
                  >
                    <Switch disabled={!activeScenario.supports_canary_wiring || !canManage} />
                  </Form.Item>
                  <Form.Item label="创建后立即启动" field="start" triggerPropName="checked">
                    <Switch disabled={!canManage} />
                  </Form.Item>
                </div>
              </div>

              {unsupportedComponents.length > 0 && (
                <Alert
                  type="warning"
                  style={{ marginBottom: 12 }}
                  content={`所选节点未上报以下组件能力：${unsupportedComponents.map((c) => c.service_code).join(', ')}。请确认节点 Agent 版本或升级后再部署。`}
                />
              )}

              <Space style={{ justifyContent: 'flex-end', width: '100%' }}>
                <Button onClick={onClose}>关闭</Button>
                {canManage && (
                  <Button
                    type="primary"
                    icon={<IconPlayArrow />}
                    loading={deploy.isPending}
                    onClick={() => deploy.mutate()}
                  >
                    一键部署场景模板
                  </Button>
                )}
              </Space>
            </Form>
          </div>
        )}
      </div>
    </Drawer>
  );
}
