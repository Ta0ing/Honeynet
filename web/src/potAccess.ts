import { preferredNodeAddress } from './presentation';

export const BUILTIN_NODE_ID = '00000000-0000-4000-8000-000000000001';

const localWebPortStart = 20000;
const localWebPortEnd = 20099;

// These codes are backed directly by honeypot-templates-server. All static
// Web profiles in that pack declare HTTPS in its authoritative config.json.
export const webTemplateServices = new Set<string>([
  'ac-sangfor', 'baota', 'canal', 'cisco-vpn', 'cloudreve', 'confluence', 'coremail', 'cpanel',
  'edr-sangfor', 'electric', 'esxi', 'exchange', 'filebrowser', 'fw-360', 'fw-haofeng', 'fw-nsfocus',
  'fw-topsec', 'fw-zkww', 'gitlab', 'gophish', 'huorong-zd', 'iis', 'intel-am', 'iot-hikcam',
  'isport', 'jenkins', 'jira', 'joomla', 'jspspy', 'jumpserver', 'kelai-qll', 'kibana', 'mailu',
  'nagios', 'nas-qnap', 'nginx', 'oa', 'oa-gov', 'oa-tongda', 'oa-yy', 'phpadmin', 'portainer',
  'poste', 'printer-dell', 'qzsec', 'router-aruba', 'router-h3c', 'router-ikuai', 'router-openwrt',
  'router-ruijie', 'router-tplink', 'routos', 'ruoyi', 'sangfor-fcg', 'sangfor-vpn', 'synology-nas',
  'tdp', 'thinkphp', 'tomcat', 'uniaccess-lr', 'weblogic', 'webmin', 'websphere', 'wordpress',
  'zabbix', 'zhongke-kongzhi', 'zimbra',
]);

const cloudNativeWebServices = new Set<string>([
  'k8s-apiserver', 'docker-registry', 'spring-actuator', 'nacos', 'xxl-job', 'minio-console',
]);

const enterpriseWebServices = new Set<string>([
  'ollama', 'vllm-gateway', 'dify', 'langflow',
  'harbor', 'etcd', 'consul', 'vault', 'grafana', 'prometheus',
  'rabbitmq', 'activemq', 'sonarqube', 'nexus', 'keycloak', 'fortigate-sslvpn',
]);

const browserServices = new Set<string>([
  ...webTemplateServices, ...cloudNativeWebServices, ...enterpriseWebServices,
  'http', 'https', 'web-template',
]);
const secureBrowserServices = new Set<string>([
  ...webTemplateServices, 'https', 'k8s-apiserver', 'fortigate-sslvpn',
]);
const loopbackBinds = new Set(['127.0.0.1', '::1', 'localhost']);
const wildcardBinds = new Set(['', '0.0.0.0', '::', '*']);

export function isBrowserService(code: string) {
  return browserServices.has(code);
}

export function browserScheme(code: string) {
  return secureBrowserServices.has(code) ? 'https' : 'http';
}

export function isLoopbackBind(bind?: unknown) {
  return loopbackBinds.has(String(bind || '').trim());
}

export function isLocalConsole(hostname = window.location.hostname) {
  return ['localhost', '127.0.0.1', '::1', '[::1]'].includes(hostname);
}

export function availableBuiltinPort(serviceCode: string, defaultPort: number, rows: any[]) {
  if (!isBrowserService(serviceCode)) return defaultPort;
  const occupied = new Set(
    rows
      .filter((row) => row.node_id === BUILTIN_NODE_ID)
      .map((row) => Number(row.port)),
  );
  for (let candidate = localWebPortStart; candidate <= localWebPortEnd; candidate += 1) {
    if (!occupied.has(candidate)) return candidate;
  }
  return defaultPort;
}

function usableHost(value?: string) {
  const host = (value || '').trim();
  if (!host) return '';
  if (host.includes(':') && !host.startsWith('[')) return `[${host}]`;
  return host;
}

// Pots listen natively on their configured port on every node (no container
// port mapping), so the access URL always uses row.port. Loopback-bound pots
// are only reachable from a Console opened on the same host.
export function potAccessURL(row: any) {
  if (!row || !isBrowserService(row.service_code)) return '';
  const port = Number(row.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return '';
  const scheme = browserScheme(row.service_code);
  const builtin = row.node_id === BUILTIN_NODE_ID;
  const bind = String(row.config?.bind || '').trim();
  if (isLoopbackBind(bind)) {
    if (!builtin || !isLocalConsole()) return '';
    return `${scheme}://${bind === '::1' ? '[::1]' : '127.0.0.1'}:${port}/`;
  }
  const host = builtin
    ? usableHost(window.location.hostname || preferredNodeAddress(row.node) || '127.0.0.1')
    : usableHost(preferredNodeAddress(row.node) || (!wildcardBinds.has(bind) ? bind : ''));
  if (!host) return '';
  return `${scheme}://${host}:${port}/`;
}
