import { getApiUrl, getSecret } from './settings';

// Types
export interface Version {
  version: string;
  premium: boolean;
  meta: boolean;
  instance_id: string;
}

export interface RestartResponse {
  status: string;
  instance_id: string;
}

export interface InboundEndpoint {
  name: string;
  type: string;
  port: number;
  active: boolean;
}

export interface DnsListenInfo {
  udp?: string;
  tcp?: string;
  doh?: string;
  dot?: string;
  doh3?: string;
}

export interface ClashConfig {
  port?: number;
  'socks-port'?: number;
  'redir-port'?: number;
  'tproxy-port'?: number;
  'mixed-port'?: number;
  'bind-address'?: string;
  mode?: string;
  'log-level'?: string;
  ipv6?: boolean;
  'allow-lan'?: boolean;
  quic?: boolean;
  listeners?: InboundEndpoint[];
  'lan-ips'?: string[];
  'dns-listen'?: DnsListenInfo;
}

/** Fields that can be patched via PATCH /configs */
export type PatchableConfig = Omit<ClashConfig, 'listeners' | 'lan-ips' | 'dns-listen'>;

export interface EcmpProxySummary {
  enabled: boolean;
  mode: 'live' | 'observe';
  state: 'active' | 'warming' | 'cooling' | 'paused' | 'observe' | 'disabled';
  method: 'bands' | 'percentile';
  available: number;
  cooling: number;
  in_use: number;
  issued: number;
  fallback: number;
  boundary_ms: number;
  gain_ms?: number | null;
}

export interface EcmpSampleReport {
  attempted: number;
  connected: number;
  retransmit: number;
  timeout: number;
  bind_error: number;
  failed: number;
  valid: number;
  low: number;
  mean_ms: number;
  median_ms: number;
  p95_ms: number;
  jitter_ms: number;
}

export interface EcmpPortEntry {
  port: number;
  rtt_ms: number;
  status: 'ready' | 'cooling' | 'in_use' | 'probing' | 'busy';
  measured_at: number;
  cooldown_remaining_secs: number;
}

export interface EcmpTargetStats {
  business: EcmpSampleReport;
  ordinary: EcmpSampleReport;
  recent_tfo_fallback: boolean;
  recheck: EcmpSampleReport;
  explore: EcmpSampleReport;
}

export interface EcmpTarget {
  id: string;
  name: string;
  provider: string;
  server: string;
  port: number;
  transport?: 'tcp' | 'quic';
  resolved_addr?: string | null;
  local_ip?: string | null;
  iface?: string | null;
  mode: 'live' | 'observe';
  strategy: 'auto' | 'percentile';
  ip_version: 'auto' | 'ipv4' | 'ipv6';
  disable_ipv6_autoflowlabel: boolean;
  enabled: boolean;
  selected: boolean;
  state: 'active' | 'warming' | 'cooling' | 'paused' | 'observe' | 'disabled';
  pause_reason?: string | null;
  method: 'bands' | 'percentile';
  boundary_ms: number;
  stock_target: number;
  stock: number;
  available: number;
  cooling: number;
  in_use: number;
  candidates: number;
  pending_probes: number;
  batch_count: number;
  preferred_attempted: number;
  issued: number;
  preferred_failed: number;
  fallback_empty: number;
  fallback_inactive: number;
  fallback_bind_error: number;
  fallback_connect_error: number;
  checked: number;
  kept: number;
  gain_ms?: number | null;
  estimated_gain_ms?: number | null;
  p95_gain_ms?: number | null;
  last_measured_at: number;
  next_probe_at: number;
  port_range: string;
  stats: EcmpTargetStats;
  top_ports: EcmpPortEntry[];
}

export interface EcmpSummary {
  total_targets: number;
  selected_targets: number;
  active_targets: number;
  warming_targets: number;
  cooling_targets: number;
  paused_targets: number;
  observe_targets: number;
  disabled_targets: number;
  total_available: number;
  total_cooling: number;
  total_in_use: number;
  total_issued: number;
  total_fallback: number;
  total_preferred_failed: number;
  hit_rate?: number | null;
  avg_gain_ms?: number | null;
  avg_p95_gain_ms?: number | null;
  global_inflight: number;
  global_rate_limit: number;
  global_concurrency_limit: number;
  selected_rate_limit: number;
  selected_concurrency_limit: number;
  recent_probe_rate_10s: number;
}

export interface EcmpStatusResponse {
  enabled: boolean;
  summary: EcmpSummary;
  targets: EcmpTarget[];
}

export interface Proxy {
  id: string;
  'provider-name': string;
  name: string;
  type: string;
  udp: boolean;
  history: Array<{ time: string; delay: number }>;
  all?: string[];
  allIds?: string[];
  now?: string;
  nowId?: string;
  alive?: boolean;
  extra?: Record<string, unknown>;
  ecmp?: EcmpProxySummary;
}

export interface Rule {
  type: string;
  payload: string;
  proxy: string;
  size?: number;
}

export interface Connection {
  id: string;
  metadata: {
    network: string;
    type: string;
    host: string;
    sourceIP: string;
    sourcePort?: number | string;
    destinationPort?: number | string;
    destinationIP?: string;
    inboundIP?: string;
    inboundPort?: string;
    inboundName?: string;
    inboundUser?: string;
    process?: string;
    processPath?: string;
    remoteDestination?: string;
    sniffHost?: string;
    sniffedDomain?: string;
    mappedDomain?: string;
    country?: string;
    asn?: string;
  };
  upload: number;
  download: number;
  start: string;
  closedAt?: string;
  chains: string[];
  rule: string;
  rulePayload: string;
}

export interface TrafficData {
  up: number;
  down: number;
  uploadTotal?: number;
  downloadTotal?: number;
  connCount?: number;
}

export interface LogEntry {
  type: string;
  payload: string;
}

export interface MemoryData {
  inuse: number;
  oslimit: number;
}

export interface DNSQueryResult {
  Answer?: Array<{
    TTL: number;
    MXPreference: number;
    data: string;
    name: string;
    type: number;
  }>;
  Question: Array<{ name: string; type: number }>;
  Status: number;
  TC: boolean;
  RD: boolean;
  RA: boolean;
  AD: boolean;
  CD: boolean;
}

export interface ProxyProvider {
  name: string;
  type: string;
  vehicleType: string;
  updatedAt?: string;
  subscriptionInfo?: Record<string, unknown>;
  proxies: Proxy[];
}

export interface ConnectionsData {
  connections: Connection[];
  downloadTotal: number;
  uploadTotal: number;
  memory?: number;
}

// HTTP client
export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const baseUrl = getApiUrl();
  const secret = getSecret();
  const url = `${baseUrl}${path}`;

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options?.headers as Record<string, string>),
  };

  if (secret) {
    headers['Authorization'] = `Bearer ${secret}`;
  }

  const response = await fetch(url, { ...options, headers });

  if (!response.ok) {
    // Try to extract a message from the response body (plain text or JSON)
    let message = `${response.status} ${response.statusText}`;
    try {
      const ct = response.headers.get('content-type') ?? '';
      if (ct.includes('application/json')) {
        const body = await response.json() as { message?: string };
        if (body.message) message = body.message;
      } else {
        const text = await response.text();
        if (text.trim()) message = text.trim();
      }
    } catch { /* ignore */ }

    if (response.status === 401) {
      const isSettingsPage =
        typeof window !== 'undefined' &&
        (window.location.hash.startsWith('#/settings') ||
          window.location.pathname.endsWith('/settings'));
      if (!isSettingsPage && typeof window !== 'undefined') {
        window.location.hash = '#/settings';
      }
    }

    throw new ApiError(response.status, message);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const contentType = response.headers.get('content-type') ?? '';
  const raw = await response.text();
  if (!raw.trim() || !contentType.includes('application/json')) {
    return undefined as T;
  }
  try {
    return JSON.parse(raw) as T;
  } catch {
    throw new ApiError(response.status, `Invalid JSON response from ${path}`);
  }
}

// Version
export const getVersion = (options?: { signal?: AbortSignal }) =>
  request<Version>('/version', { signal: options?.signal, cache: 'no-store' });

// Config
export const getConfigs = () => request<ClashConfig>('/configs');
export const patchConfigs = (patch: PatchableConfig) =>
  request<void>('/configs', { method: 'PATCH', body: JSON.stringify(patch) });

// Proxies
export const getProxies = () => request<{ proxies: Record<string, Proxy> }>('/proxies');
export const selectProxy = (groupName: string, proxyName: string) =>
  request<void>(`/proxies/${encodeURIComponent(groupName)}`, {
    method: 'PUT',
    body: JSON.stringify({ name: proxyName }),
  });
export const getProxyDelay = (name: string, url: string, timeout: number) =>
  request<{ delay: number }>(
    `/proxies/${encodeURIComponent(name)}/delay?url=${encodeURIComponent(url)}&timeout=${timeout}`
  );

export const batchHealthcheck = (names: string[], url: string, timeout: number) =>
  request<Record<string, number | null>>('/proxies/batch/healthcheck', {
    method: 'POST',
    body: JSON.stringify({ names, url, timeout }),
  });

// Groups
export const getGroupDelay = (name: string, url: string, timeout: number) =>
  request<Record<string, number>>(
    `/group/${encodeURIComponent(name)}/delay?url=${encodeURIComponent(url)}&timeout=${timeout}`
  );

// Providers
export const getProxyProviders = () =>
  request<{ providers: Record<string, ProxyProvider> }>('/providers/proxies');
export const updateProxyProvider = (name: string) =>
  request<void>(`/providers/proxies/${encodeURIComponent(name)}`, { method: 'PUT' });
export const healthcheckProvider = (name: string) =>
  request<void>(`/providers/proxies/${encodeURIComponent(name)}/healthcheck`);
export const getProviderProxyDelay = (providerName: string, proxyName: string, fallback: string, timeout: number) =>
  request<{ delay: number }>(
    `/providers/proxies/${encodeURIComponent(providerName)}/${encodeURIComponent(proxyName)}/healthcheck?fallback=${encodeURIComponent(fallback)}&timeout=${timeout}`
  );

// Rule Providers
export interface RuleProvider {
  name: string;
  type: string;
  vehicleType: string;
  updatedAt?: string;
  behavior?: string;
  format?: string;
  ruleCount?: number;
}

export const getRuleProviders = () =>
  request<{ providers: Record<string, RuleProvider> }>('/providers/rules');
export const updateRuleProvider = (name: string) =>
  request<void>(`/providers/rules/${encodeURIComponent(name)}`, { method: 'PUT' });
export const getRuleProviderRules = (name: string) =>
  request<{ rules: string[] }>(`/providers/rules/${encodeURIComponent(name)}/rules`);
export const matchRuleProvider = (name: string, target: string) =>
  request<{ match: boolean; rule?: string }>(`/providers/rules/${encodeURIComponent(name)}/match?target=${encodeURIComponent(target)}`);

// Rules
export const getRules = () => request<{ rules: Rule[] }>('/rules');

// Connections
export const getConnections = () => request<ConnectionsData>('/connections');
export const getClosedConnections = (options?: { minutes?: number; signal?: AbortSignal }) => {
  const query = options?.minutes != null ? `?minutes=${encodeURIComponent(options.minutes)}` : '';
  return request<Connection[]>(`/connections/closed${query}`, {
    signal: options?.signal,
    cache: 'no-store',
  });
};
export const closeAllConnections = () => request<void>('/connections', { method: 'DELETE' });
export const closeConnection = (id: string) =>
  request<void>(`/connections/${encodeURIComponent(id)}`, { method: 'DELETE' });

// DNS
export const queryDNS = (name: string, type: string) =>
  request<DNSQueryResult>(`/dns/query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`);

export interface DnsUpstreamInfo {
  tag: string;
  type: string;
}

export interface DnsCacheItem {
  domain: string;
  qtype: string;
  ip?: string;
  ttl?: number;
  is_stale?: boolean;
}

export interface DnsCacheUpstreamStat {
  name: string;
  count: number;
  type?: string;
  items?: DnsCacheItem[];
}

export interface DnsCacheQueryResult {
  upstream: DnsCacheUpstreamStat;
}

export const getDnsUpstreams = () =>
  request<{ upstreams: DnsUpstreamInfo[] }>('/dns/upstreams');

export const getDnsCache = (upstream: string, pattern: string = '*') =>
  request<DnsCacheQueryResult>(
    `/dns/cache?upstream=${encodeURIComponent(upstream)}&match=${encodeURIComponent(pattern)}`
  );

export const deleteDnsCache = (upstream: string, pattern: string = '*') =>
  request<{ deleted: number; upstream: string; message: string }>(
    `/dns/cache?upstream=${encodeURIComponent(upstream)}&match=${encodeURIComponent(pattern)}`,
    { method: 'DELETE' }
  );

// eBPF Direct Offload Observability
export interface EbpfOffloadCounts {
  domain_owners: number;
  direct_ip_owners: number;
  max_domain_owners: number;
  max_direct_ip_owners: number;
  tracked_v4: number;
  tracked_v6: number;
  max_v4_ips: number;
  max_v6_ips: number;
  desired: number;
  applied: number;
  dirty: number;
  dns_dropped?: number;
}

export interface EbpfStatusResponse {
  enabled: boolean;
  auto_direct_offload: boolean;
  ready: boolean;
  active_mode?: string;
  counts?: EbpfOffloadCounts;
}

export interface EbpfDomainIpStatus {
  ip: string;
  family: 'v4' | 'v6';
  direct_count: number;
  proxy_count: number;
  desired: boolean;
  applied: boolean;
  dirty: boolean;
  status: string;
}

export interface EbpfDomainOwnerDetail {
  action: 'direct' | 'proxy';
  outbound?: string;
  rule_offloadable: boolean;
  last_seen: number;
  ips: EbpfDomainIpStatus[];
}

export interface EbpfDomainQueryResponse {
  query: string;
  normalized: string;
  found: boolean;
  active_mode: string;
  owner?: EbpfDomainOwnerDetail;
}

export interface EbpfDirectIpOwnerDetail {
  action: 'direct' | 'proxy';
  outbound?: string;
  rule_offloadable: boolean;
  last_seen: number;
}

export interface EbpfIpQueryResponse {
  ip: string;
  family: 'v4' | 'v6';
  active_mode: string;
  static_match: string;
  effective_status: string;
  desired: boolean;
  applied: boolean;
  dirty: boolean;
  counts: {
    direct: number;
    proxy: number;
  };
  domain_owner_count: number;
  direct_ip_owner?: EbpfDirectIpOwnerDetail;
}

export const getEbpfStatus = () => request<EbpfStatusResponse>('/ebpf/status');

export const queryEbpfDomain = (name: string) =>
  request<EbpfDomainQueryResponse>(`/ebpf/offload/domain?name=${encodeURIComponent(name)}`);

export const queryEbpfIp = (ip: string) =>
  request<EbpfIpQueryResponse>(`/ebpf/offload/ip?ip=${encodeURIComponent(ip)}`);

// ECMP
export const getEcmpStatus = () => request<EcmpStatusResponse>('/ecmp');

export const setEcmpTargetEnabled = (id: string, enabled: boolean) =>
  request<{ id: string; name: string; enabled: boolean }>(`/ecmp/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify({ enabled }),
  });

export const triggerEcmpRetest = (id: string) =>
  request<{ status: string; id: string; name: string }>(`/ecmp/${encodeURIComponent(id)}/retest`, {
    method: 'POST',
  });

// Memory
export const getMemory = () => request<MemoryData>('/memory');

// Restart
export const restart = (options?: { signal?: AbortSignal }) =>
  request<RestartResponse>('/restart', { method: 'POST', signal: options?.signal });

// WebSocket URL helper
export function getWsUrl(path: string): string {
  const baseUrl = getApiUrl();
  const secret = getSecret();
  const wsBase = baseUrl.replace(/^http/, 'ws');
  const url = new URL(`${wsBase}${path}`);
  if (secret) {
    url.searchParams.set('token', secret);
  }
  return url.toString();
}
