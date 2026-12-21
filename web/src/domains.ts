import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from './api';

export const DEFAULT_DOMAIN_ID = '00000000-0000-4000-8300-000000000001';

export type RelayMeta = {
  agent_public_url?: string;
  proxy_url?: string;
  nat_egress_ips?: string[];
};

export type NetworkDomain = {
  id: string;
  slug: string;
  name: string;
  kind?: string;
  vlan?: number | null;
  vrf?: string;
  cidrs?: string[];
  protected_addrs?: string[];
  known_active_addrs?: string[];
  protected_count?: number;
  known_active_count?: number;
  relay_meta?: RelayMeta;
  node_count?: number;
  revision: number;
  created_at?: string;
  updated_at?: string;
};

export type NetworkInterface = {
  name: string;
  mac?: string;
  mtu?: number;
  up?: boolean;
  flags?: string[];
  ipv4_cidrs?: string[];
  ipv6_cidrs?: string[];
  default_route?: boolean;
  kind?: string;
};

export type NodeDomainBinding = {
  id?: string;
  domain_id: string;
  domain_name?: string;
  interface_name?: string;
  bind_ips?: string[];
};

type DomainPage = {
  items: NetworkDomain[];
  total: number;
};

export const domainKindLabels: Record<string, string> = {
  flat: '扁平网段',
  vlan: 'VLAN 隔离域',
  vrf: 'VRF 路由域',
  vpc: '云专网 VPC',
  dmz: 'DMZ 业务区',
  ot: '工控 / OT',
};

export function domainKindLabel(kind?: string) {
  return domainKindLabels[String(kind || '').trim()] || kind || '通用网段';
}

export function parseAddressTokens(raw?: string) {
  return Array.from(new Set(
    String(raw || '')
      .split(/[\s,，;；]+/)
      .map((item) => item.trim())
      .filter(Boolean),
  ));
}

export function extractInterfaceIPs(interfaces?: NetworkInterface[]) {
  const ips: string[] = [];
  for (const nic of interfaces || []) {
    for (const cidr of [...(nic.ipv4_cidrs || []), ...(nic.ipv6_cidrs || [])]) {
      const ip = String(cidr || '').split('/')[0]?.trim();
      if (ip && !ips.includes(ip)) ips.push(ip);
    }
  }
  return ips;
}

export function useNetworkDomains(enabled = true) {
  const query = useQuery<DomainPage>({
    queryKey: ['network-domains', 'catalog'],
    queryFn: ({ signal }) => api.get('/network-domains', { params: { page: 1, page_size: 200 }, signal }),
    enabled,
    retry: false,
    staleTime: 30_000,
  });
  const domains = useMemo(() => (Array.isArray(query.data?.items) ? query.data.items : []), [query.data]);
  const domainMap = useMemo(() => new Map(domains.map((item) => [item.id, item])), [domains]);
  const hasMultiDomain = domains.length > 1;
  const options = useMemo(
    () => domains.map((item) => ({
      label: item.vlan ? `${item.name} · VLAN ${item.vlan}` : item.name,
      value: item.id,
    })),
    [domains],
  );
  return { query, domains, domainMap, hasMultiDomain, options };
}

export function domainLabel(id?: string, name?: string, domainMap?: Map<string, NetworkDomain>) {
  if (name?.trim()) return name.trim();
  if (id && domainMap?.has(id)) return domainMap.get(id)!.name;
  if (id === DEFAULT_DOMAIN_ID || !id) return '默认网络域';
  return id.slice(0, 8);
}
