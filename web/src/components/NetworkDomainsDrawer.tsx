import { useRef, useState } from 'react';
import { Alert, Button, Drawer, Empty, Input, InputNumber, Message, Popconfirm, Radio, Select, Space, Tag, Typography } from '@arco-design/web-react';
import { IconDelete, IconEdit, IconPlus, IconRefresh, IconUpload } from '@arco-design/web-react/icon';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { api, errorCode, errorMessage } from '../api';
import {
  DEFAULT_DOMAIN_ID, domainKindLabel, domainKindLabels, parseAddressTokens, useNetworkDomains,
  type NetworkDomain,
} from '../domains';
import { useAuth } from '../store';
import './network-domains.css';

type Draft = {
  id?: string;
  revision?: number;
  name: string;
  slug: string;
  kind: string;
  vlan?: number;
  vrf: string;
  cidrs: string;
  protected_addrs: string;
  agent_public_url: string;
  proxy_url: string;
  nat_egress_ips: string;
};

const emptyDraft: Draft = {
  name: '',
  slug: '',
  kind: 'flat',
  vlan: undefined,
  vrf: '',
  cidrs: '',
  protected_addrs: '',
  agent_public_url: '',
  proxy_url: '',
  nat_egress_ips: '',
};

type ImportState = {
  domain: NetworkDomain;
  mode: 'merge' | 'replace';
  addresses: string;
  receipt?: { added: number; total: number; revision: number };
};

function parseImportedAssets(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed);
    const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.addresses) ? parsed.addresses : [];
    return parseAddressTokens(list.map((item: unknown) => String(item || '')).join('\n'));
  }
  const tokens: string[] = [];
  for (const line of trimmed.split(/\r?\n/)) {
    const clean = line.replace(/^\uFEFF/, '').trim();
    if (!clean || clean.startsWith('#')) continue;
    const firstCol = clean.split(',')[0]?.replace(/^["']|["']$/g, '').trim();
    if (!firstCol || /^(ip|address|addr)$/i.test(firstCol)) continue;
    tokens.push(firstCol);
  }
  return Array.from(new Set(tokens));
}

function DomainEditor({ draft, onChange, onCancel, onSuccess }: {
  draft: Draft;
  onChange: (next: Draft) => void;
  onCancel: () => void;
  onSuccess: () => void;
}) {
  const client = useQueryClient();
  const save = useMutation({
    mutationFn: async () => {
      if (!draft.name.trim()) throw new Error('请填写网络域名称');
      const payload = {
        name: draft.name.trim(),
        slug: draft.slug.trim() || undefined,
        kind: draft.kind,
        vlan: draft.vlan || null,
        vrf: draft.vrf.trim() || '',
        cidrs: parseAddressTokens(draft.cidrs),
        protected_addrs: parseAddressTokens(draft.protected_addrs),
        relay_meta: {
          agent_public_url: draft.agent_public_url.trim() || undefined,
          proxy_url: draft.proxy_url.trim() || undefined,
          nat_egress_ips: parseAddressTokens(draft.nat_egress_ips),
        },
        revision: draft.revision,
      };
      if (draft.id) return api.put(`/network-domains/${encodeURIComponent(draft.id)}`, payload);
      return api.post('/network-domains', payload);
    },
    onSuccess: () => {
      Message.success(draft.id ? '网络域配置已保存' : '网络域已创建');
      void client.invalidateQueries({ queryKey: ['network-domains'] });
      void client.invalidateQueries({ queryKey: ['nodes'] });
      void client.invalidateQueries({ queryKey: ['steering'] });
      onSuccess();
    },
    onError: (error) => {
      if (errorCode(error) === 'DOMAIN_CONFLICT' || errorCode(error) === 'CONFLICT' || (errorMessage(error) || '').includes('revision')) {
        Message.error('网络域已被其他管理员修改，请刷新后重试');
      } else {
        Message.error(errorMessage(error));
      }
    },
  });

  return <form className="nd-form" onSubmit={(e) => { e.preventDefault(); if (!save.isPending) save.mutate(); }}>
    <Typography.Text bold>{draft.id ? '编辑网络域' : '新建网络域'}</Typography.Text>
    <div className="nd-pair">
      <label>名称
        <Input value={draft.name} placeholder="例如：DMZ 业务区" maxLength={64} onChange={(name) => onChange({ ...draft, name })} />
      </label>
      <label>标识（Slug）
        <Input value={draft.slug} placeholder="例如：dmz-vlan10" disabled={draft.id === DEFAULT_DOMAIN_ID} onChange={(slug) => onChange({ ...draft, slug })} />
      </label>
    </div>
    <div className="nd-pair">
      <label>区域类型
        <Select value={draft.kind} onChange={(kind) => onChange({ ...draft, kind })}
          options={Object.entries(domainKindLabels).map(([value, label]) => ({ value, label }))} />
      </label>
      <label>VLAN（可选）
        <InputNumber min={1} max={4094} value={draft.vlan} placeholder="1–4094" onChange={(vlan) => onChange({ ...draft, vlan })} />
      </label>
    </div>
    <label>VRF / 路由域（可选）
      <Input value={draft.vrf} placeholder="例如：vrf-dmz" maxLength={64} onChange={(vrf) => onChange({ ...draft, vrf })} />
    </label>
    <label>网段 CIDR（每行或逗号分隔）
      <Input.TextArea autoSize={{ minRows: 2, maxRows: 4 }} value={draft.cidrs} placeholder={'192.0.2.0/24\n2001:db8:1::/64'} onChange={(cidrs) => onChange({ ...draft, cidrs })} />
    </label>
    <label>受保护关键地址（永不作为 WAF 牵引或空闲 IP 引流目标）
      <Input.TextArea autoSize={{ minRows: 3, maxRows: 6 }} value={draft.protected_addrs} placeholder={'192.0.2.1\n192.0.2.2/31'} onChange={(protected_addrs) => onChange({ ...draft, protected_addrs })} />
    </label>
    <div className="nd-pair">
      <label>专属网关 / 中继地址（可选）
        <Input value={draft.agent_public_url} placeholder="https://relay.example.invalid:8443" onChange={(agent_public_url) => onChange({ ...draft, agent_public_url })} />
      </label>
      <label>出口代理 URL（可选）
        <Input value={draft.proxy_url} placeholder="http://proxy.example.invalid:3128" onChange={(proxy_url) => onChange({ ...draft, proxy_url })} />
      </label>
    </div>
    <label>NAT 出口 IP（可选）
      <Input value={draft.nat_egress_ips} placeholder="198.51.100.10" onChange={(nat_egress_ips) => onChange({ ...draft, nat_egress_ips })} />
    </label>
    {save.isError && <Alert type="error" content={errorMessage(save.error)} />}
    <div className="nd-form-actions">
      <Button disabled={save.isPending} onClick={onCancel}>取消</Button>
      <Button type="primary" htmlType="submit" loading={save.isPending}>保存</Button>
    </div>
  </form>;
}

function AssetImporter({ state, onChange, onClose }: {
  state: ImportState;
  onChange: (next: ImportState) => void;
  onClose: () => void;
}) {
  const fileRef = useRef<HTMLInputElement>(null);
  const client = useQueryClient();
  const submit = useMutation({
    mutationFn: async () => {
      const addresses = parseImportedAssets(state.addresses);
      if (!addresses.length || addresses.length > 4096) {
        throw new Error('请填写 1 至 4096 个有效活跃资产 IP 或 CIDR');
      }
      return api.post<unknown, { id: string; revision: number; added: number; total: number }>(
        `/network-domains/${encodeURIComponent(state.domain.id)}/known-assets:import`,
        { addresses, mode: state.mode, revision: state.domain.revision },
      );
    },
    onSuccess: (receipt) => {
      Message.success(`已更新活跃资产台账（新增 ${receipt.added}，共 ${receipt.total} 项）`);
      onChange({ ...state, receipt, domain: { ...state.domain, revision: receipt.revision } });
      void client.invalidateQueries({ queryKey: ['network-domains'] });
      void client.invalidateQueries({ queryKey: ['steering'] });
    },
    onError: (error) => Message.error(errorMessage(error)),
  });

  const handleFile = async (file: File) => {
    try {
      if (file.size > 512 * 1024) throw new Error('文件大小请控制在 512 KiB 以内');
      const text = await file.text();
      const parsed = parseImportedAssets(text);
      if (!parsed.length) throw new Error('未在文件中识别到有效 IP 或 CIDR');
      onChange({ ...state, addresses: parsed.join('\n'), receipt: undefined });
      Message.success(`已读取 ${parsed.length} 项待导入`);
    } catch (error) {
      Message.error(error instanceof Error ? error.message : '文件解析失败');
    }
  };

  return <div className="nd-import">
    <Typography.Text bold>导入已知活跃资产 · {state.domain.name}</Typography.Text>
    <Typography.Text type="secondary">
      用于空闲 IP 候选计算时自动排除在网资产，纯离线台账比对，不主动扫描网段。上限 4096 项。
    </Typography.Text>
    <Radio.Group type="button" value={state.mode} onChange={(mode) => onChange({ ...state, mode })}>
      <Radio value="merge">增量合并</Radio>
      <Radio value="replace">全量替换</Radio>
    </Radio.Group>
    <label>IP / CIDR 列表（支持每行一个、CSV 首列或 JSON 数组）
      <Input.TextArea rows={7} value={state.addresses} placeholder={'192.0.2.10\n192.0.2.20'}
        onChange={(addresses) => onChange({ ...state, addresses, receipt: undefined })} />
    </label>
    <input hidden ref={fileRef} type="file" accept=".txt,.csv,.json" aria-label="导入已知活跃资产文件" onChange={(e) => {
      const f = e.target.files?.[0];
      e.target.value = '';
      if (f) void handleFile(f);
    }} />
    <div className="nd-tools">
      <Button size="small" icon={<IconUpload />} onClick={() => fileRef.current?.click()}>选择 TXT / CSV / JSON</Button>
      <Space>
        <Button onClick={onClose}>返回</Button>
        <Button type="primary" loading={submit.isPending} onClick={() => submit.mutate()}>确认导入</Button>
      </Space>
    </div>
    {state.receipt && <Alert type="success" content={`导入完成 · 新增 ${state.receipt.added} 项，当前台账共 ${state.receipt.total} 项（v${state.receipt.revision}）`} />}
    {submit.isError && <Alert type="error" content={errorMessage(submit.error)} />}
  </div>;
}

export function NetworkDomainsPanel() {
  const role = useAuth((s) => s.user?.role);
  const isAdmin = role === 'admin';
  const canOperate = isAdmin || role === 'operator';
  const client = useQueryClient();
  const { query, domains } = useNetworkDomains();
  const [draft, setDraft] = useState<Draft | null>(null);
  const [importer, setImporter] = useState<ImportState | null>(null);
  const [loadingDetail, setLoadingDetail] = useState('');

  const openEdit = async (item: NetworkDomain) => {
    setLoadingDetail(item.id);
    try {
      const detail = await api.get<unknown, NetworkDomain>(`/network-domains/${encodeURIComponent(item.id)}`);
      setDraft({
        id: detail.id,
        revision: detail.revision,
        name: detail.name,
        slug: detail.slug || '',
        kind: detail.kind || 'flat',
        vlan: detail.vlan ?? undefined,
        vrf: detail.vrf || '',
        cidrs: (detail.cidrs || []).join('\n'),
        protected_addrs: (detail.protected_addrs || []).join('\n'),
        agent_public_url: detail.relay_meta?.agent_public_url || '',
        proxy_url: detail.relay_meta?.proxy_url || '',
        nat_egress_ips: (detail.relay_meta?.nat_egress_ips || []).join(', '),
      });
    } catch (error) {
      Message.error(errorMessage(error));
    } finally {
      setLoadingDetail('');
    }
  };

  const remove = useMutation({
    mutationFn: (item: NetworkDomain) => api.delete(`/network-domains/${encodeURIComponent(item.id)}`, { params: { revision: item.revision } }),
    onSuccess: () => {
      Message.success('网络域已删除');
      void client.invalidateQueries({ queryKey: ['network-domains'] });
      void client.invalidateQueries({ queryKey: ['nodes'] });
      void client.invalidateQueries({ queryKey: ['steering'] });
    },
    onError: (error) => {
      if (errorCode(error) === 'DOMAIN_IN_USE') {
        Message.error('该网络域仍关联节点或牵引策略，无法删除');
      } else {
        Message.error(errorMessage(error));
      }
    },
  });

  if (draft && isAdmin) {
    return <div className="network-domains">
      <DomainEditor draft={draft} onChange={setDraft} onCancel={() => setDraft(null)} onSuccess={() => setDraft(null)} />
    </div>;
  }
  if (importer && canOperate) {
    return <div className="network-domains">
      <AssetImporter state={importer} onChange={setImporter} onClose={() => setImporter(null)} />
    </div>;
  }

  return <div className="network-domains">
    <div className="nd-tools">
      <Typography.Text type="secondary">按隔离网段组织节点、受保护资产及路由代理参数。单网段部署默认使用默认网络域。</Typography.Text>
      <Space>
        <Button size="small" icon={<IconRefresh />} loading={query.isFetching} onClick={() => void query.refetch()}>刷新</Button>
        {isAdmin && <Button type="primary" size="small" icon={<IconPlus />} onClick={() => setDraft({ ...emptyDraft })}>新建网络域</Button>}
      </Space>
    </div>
    {query.isError ? <Alert type="warning" content="网络域列表暂不可用，请稍后刷新。" /> :
      !domains.length && !query.isLoading ? <Empty description="暂无网络域配置" /> :
      <ul className="nd-list">{domains.map((item) => {
        const protectedCount = item.protected_count ?? item.protected_addrs?.length ?? 0;
        const activeCount = item.known_active_count ?? item.known_active_addrs?.length ?? 0;
        return <li className="nd-item" key={item.id}>
          <div className="nd-item-head">
            <div className="nd-item-title">
              <Typography.Text bold>{item.name}</Typography.Text>
              <Tag size="small">{domainKindLabel(item.kind)}</Tag>
              {item.vlan && <Tag size="small" color="arcoblue">VLAN {item.vlan}</Tag>}
              {item.vrf && <Tag size="small">{item.vrf}</Tag>}
            </div>
            <Typography.Text type="secondary" code>{item.slug}</Typography.Text>
          </div>
          <div className="nd-meta">
            <span>网段 {item.cidrs?.length ? item.cidrs.join(', ') : '未限定'}</span>
            <span>节点 {item.node_count ?? 0}</span>
            <span>受保护地址 {protectedCount}</span>
            <span>活跃资产台账 {activeCount}</span>
            {item.relay_meta?.proxy_url && <span>代理 {item.relay_meta.proxy_url}</span>}
          </div>
          {canOperate && <div className="nd-actions">
            <Button size="mini" type="text" icon={<IconUpload />} onClick={() => setImporter({ domain: item, mode: 'merge', addresses: '' })}>导入活跃资产</Button>
            {isAdmin && <Button size="mini" type="text" icon={<IconEdit />} loading={loadingDetail === item.id} onClick={() => void openEdit(item)}>编辑</Button>}
            {isAdmin && item.id !== DEFAULT_DOMAIN_ID && <Popconfirm title="确认删除此网络域？" onOk={() => remove.mutate(item)}>
              <Button size="mini" type="text" status="danger" icon={<IconDelete />} loading={remove.isPending && remove.variables?.id === item.id}>删除</Button>
            </Popconfirm>}
          </div>}
        </li>;
      })}</ul>}
  </div>;
}

export default function NetworkDomainsDrawer({ buttonText = '网络域与保护地址', buttonType = 'secondary' }: {
  buttonText?: string;
  buttonType?: 'secondary' | 'text' | 'outline';
}) {
  const [open, setOpen] = useState(false);
  return <>
    <Button type={buttonType} onClick={() => setOpen(true)}>{buttonText}</Button>
    <Drawer title="网络域与保护地址" width={580} visible={open} footer={null} onCancel={() => setOpen(false)} unmountOnExit>
      {open && <NetworkDomainsPanel />}
    </Drawer>
  </>;
}
