import type {
  AddSnellVersionRequest,
  AdminTrafficResponse,
  AuthMeResponse,
  CalibrateTrafficRequest,
  ChangePasswordRequest,
  CreateUserRequest,
  DailyTrafficEntry,
  DailyTrafficQuery,
  DNSRuleGroup,
  DNSInspection,
  DNSRuleGroupRequest,
  HuaweiCloudTestResponse,
  HuaweiCloudZone,
  InstallCmdResponse,
  KernelCatalog,
  KernelUpdateBatchResult,
  KernelUpdateRequest,
  LBGroupDTO,
  LBGroupUpsertRequest,
  LBSwitchLog,
  LoginRequest,
  LoginResponse,
  Overview,
  NodeDTO,
  NodeSyncResponse,
  NodeUpsertRequest,
  ResetKeysRequest,
  ServiceCtlAction,
  ServiceCtlResponse,
  SnellVersionEntry,
  SubMode,
  SubTarget,
  SubTemplate,
  SubTemplateRequest,
  SystemSettings,
  TemplateClientType,
  TrafficUsageLogQuery,
  TrafficUsageLogsResponse,
  TrafficUsageSummary,
  UpdateSettingsRequest,
  UpdateUserRequest,
  UserDTO,
  UserTrafficBreakdownResponse,
  WebhookChannel,
  WebhookChannelRequest,
} from '../types/api';

import { buildPublicWsUrl, getPublicStatus } from './public';
export { buildPublicWsUrl };

// Discard sessions stored by pre-cookie builds, even on the public page.
try { localStorage.removeItem('snell_admin_jwt'); } catch { /* Storage disabled. */ }

export class ApiError extends Error {
  status: number;
  data?: unknown;

  constructor(status: number, message: string, data?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

type UnauthorizedHandler = () => void;
let unauthorizedHandler: UnauthorizedHandler | null = null;

export function setUnauthorizedHandler(handler: UnauthorizedHandler | null) {
  unauthorizedHandler = handler;
}

async function parseResponseBody(res: Response): Promise<unknown> {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  auth?: boolean;
  allowKernelBatch400?: boolean;
  signal?: AbortSignal;
}

// Only redacted list responses may be reused between admin routes. Never
// cache credentials, installation commands, subscription content or errors.
const summaries = new Map<string, {value: unknown[]; until: number}>();
const inFlightSummaries = new Map<string, Promise<unknown[]>>();
let generation = 0;
export function invalidateSummaries() {
  generation++;
  summaries.clear();
  inFlightSummaries.clear();
}
async function summaryList<T>(path: string, signal?: AbortSignal): Promise<T[]> {
  signal?.throwIfAborted();
  const hit = summaries.get(path);
  if (hit && performance.now() < hit.until) return (hit.value as T[]).slice();
  const epoch = generation;
  let task = inFlightSummaries.get(path);
  if (!task) {
    task = request<T[]>(path).then((value) => {
      if (generation === epoch) {
        summaries.set(path, {value, until: performance.now() + 2000});
      }
      return value;
    }).finally(() => {
      if (inFlightSummaries.get(path) === task) {
        inFlightSummaries.delete(path);
      }
    });
    inFlightSummaries.set(path, task);
  }
  const value = await (signal
    ? new Promise<unknown[]>((resolve, reject) => {
        const onAbort = () => reject(signal.reason ?? new DOMException('Aborted', 'AbortError'));
        if (signal.aborted) { onAbort(); return; }
        signal.addEventListener('abort', onAbort, { once: true });
        task!.then(
          (v) => { signal.removeEventListener('abort', onAbort); resolve(v); },
          (e) => { signal.removeEventListener('abort', onAbort); reject(e); }
        );
      })
    : task);
  return (value as T[]).slice();
}

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;

async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const { method = 'GET', body, auth = true, allowKernelBatch400 = false, signal } = opts;
  const headers: Record<string, string> = {};

  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (auth || path.startsWith('/api/v1/auth/')) headers['X-ShadowOrbit-Request'] = '1';

  const timeoutCtrl = new AbortController();
  const timeoutId = window.setTimeout(() => timeoutCtrl.abort('timeout'), DEFAULT_REQUEST_TIMEOUT_MS);
  const onOuterAbort = () => timeoutCtrl.abort(signal?.reason);
  if (signal) {
    if (signal.aborted) {
      window.clearTimeout(timeoutId);
      throw signal.reason ?? new DOMException('Aborted', 'AbortError');
    }
    signal.addEventListener('abort', onOuterAbort, { once: true });
  }

  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: timeoutCtrl.signal,
    });
  } finally {
    window.clearTimeout(timeoutId);
    signal?.removeEventListener('abort', onOuterAbort);
  }

  const data = await parseResponseBody(res);

  if (res.status === 401 && auth && data && typeof data === 'object' &&
    (data as {code?: string}).code === 'invalid_session' && !signal?.aborted) {
    unauthorizedHandler?.();
  }

  if (res.ok && method !== 'GET') invalidateSummaries();
  if (!res.ok) {
    if (
      allowKernelBatch400 &&
      res.status === 400 &&
      data &&
      typeof data === 'object' &&
      Array.isArray((data as { results?: unknown }).results)
    ) {
      return data as T;
    }

    const msg =
      data && typeof data === 'object' && typeof (data as { error?: unknown }).error === 'string'
        ? (data as { error: string }).error
        : typeof data === 'string' && data
          ? data
          : res.statusText || `HTTP ${res.status}`;
    throw new ApiError(res.status, msg, data);
  }

  return data as T;
}

export function buildAdminSubUrl(
  adminSubToken: string,
  mode: SubMode = 'full',
  tplId?: number | null
): string {
  const params = new URLSearchParams();
  params.set('mode', mode);
  if (tplId && tplId > 0) {
    params.set('tpl', String(tplId));
  }
  return `${window.location.origin}/s/admin/${encodeURIComponent(adminSubToken)}/ShadowOrbit.conf?${params.toString()}`;
}

export function buildUserSubUrl(
  subToken: string,
  target: SubTarget = 'mihomo',
  mode: SubMode = 'full',
  tplId?: number | null
): string {
  const params = new URLSearchParams();
  params.set('target', target);
  if (target !== 'shadowrocket') {
    params.set('mode', mode);
    if (tplId && tplId > 0) {
      params.set('tpl', String(tplId));
    }
  }
  const filename =
    target === 'surge'
      ? 'ShadowOrbit.conf'
      : target === 'mihomo'
        ? 'ShadowOrbit.yaml'
        : 'ShadowOrbit.txt';
  return `${window.location.origin}/s/u/${encodeURIComponent(subToken)}/${filename}?${params.toString()}`;
}

export const api = {
  // Public
  getPublicStatus,

  // Auth
  login: (payload: LoginRequest) =>
    request<LoginResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: payload,
      auth: false,
    }),
  logout: () => request<void>('/api/v1/auth/logout', { method: 'POST' }),
  getMe: (signal?: AbortSignal) => request<AuthMeResponse>('/api/v1/auth/me', { signal, auth: false }),
  changePassword: (payload: ChangePasswordRequest) =>
    request<{ status: string }>('/api/v1/auth/password', {
      method: 'PUT',
      body: payload,
    }),

  getOverview: (signal?: AbortSignal) => request<Overview>('/api/v1/admin/overview', {signal}),

  // Nodes
  listNodes: (signal?: AbortSignal) => summaryList<NodeDTO>('/api/v1/admin/nodes', signal),
  setMaintenance: (id: number, body: {clear: true} | {until: string; reason: string; mute_alerts: boolean}) =>
    request<{active:boolean}>(`/api/v1/admin/nodes/${id}/maintenance`, { method: 'PUT', body }),
  getNode: (id: number, signal?: AbortSignal) => request<NodeDTO>(`/api/v1/admin/nodes/${id}`, {signal}),
  createNode: (payload: NodeUpsertRequest & {grant_mode: 'all' | 'selected' | 'none'; grant_user_ids?: number[]}) =>
    request<NodeDTO>('/api/v1/admin/nodes', { method: 'POST', body: payload }),
  updateNode: (id: number, payload: NodeUpsertRequest) =>
    request<NodeDTO>(`/api/v1/admin/nodes/${id}`, { method: 'PUT', body: payload }),
  deleteNode: (id: number) =>
    request<{ status: string }>(`/api/v1/admin/nodes/${id}`, { method: 'DELETE' }),
  reorderNodes: (ids: number[]) =>
    request<{ status: string; ids: number[] }>('/api/v1/admin/nodes/reorder', {
      method: 'PUT',
      body: { ids },
    }),
  resetNodeTraffic: (id: number) =>
    request<NodeDTO>(`/api/v1/admin/nodes/${id}/reset-traffic`, { method: 'POST' }),
  calibrateNodeTraffic: (id: number, payload: CalibrateTrafficRequest) =>
    request<NodeDTO>(`/api/v1/admin/nodes/${id}/calibrate-traffic`, {
      method: 'POST',
      body: payload,
    }),
  serviceCtlNode: (id: number, action: ServiceCtlAction) =>
    request<ServiceCtlResponse>(`/api/v1/admin/nodes/${id}/service-ctl`, {
      method: 'POST',
      body: { action },
    }),
  syncNode: (id: number) =>
    request<NodeSyncResponse>(`/api/v1/admin/nodes/${id}/sync`, { method: 'POST' }),
  syncNodeDDNS: (id: number) =>
    request<NodeDTO>(`/api/v1/admin/nodes/${id}/ddns/sync`, { method: 'POST' }),
  getNodeInstallCmd: (id: number, installDir?: string) => {
    const qs = installDir && installDir.trim() ? `?install_dir=${encodeURIComponent(installDir.trim())}` : '';
    return request<InstallCmdResponse>(`/api/v1/admin/nodes/${id}/install-cmd${qs}`);
  },

  // DNS Rule Groups
  inspectDNS: (id: number, body: {domain: string; type: string; evict: boolean}, signal: AbortSignal) =>
    request<DNSInspection>(`/api/v1/admin/nodes/${id}/dns/inspect`, {method: 'POST', body, signal}),
  listDnsRules: (signal?: AbortSignal) => summaryList<DNSRuleGroup>('/api/v1/admin/dns-rules', signal),
  createDnsRule: (payload: DNSRuleGroupRequest) =>
    request<DNSRuleGroup>('/api/v1/admin/dns-rules', { method: 'POST', body: payload }),
  updateDnsRule: (id: number, payload: DNSRuleGroupRequest) =>
    request<DNSRuleGroup>(`/api/v1/admin/dns-rules/${id}`, { method: 'PUT', body: payload }),
  deleteDnsRule: (id: number) =>
    request<{ status: string }>(`/api/v1/admin/dns-rules/${id}`, { method: 'DELETE' }),

  // Users
  getUser: (id: number, signal?: AbortSignal) => request<UserDTO>(`/api/v1/admin/users/${id}`, {signal}),
  listUsers: (signal?: AbortSignal) => summaryList<UserDTO>('/api/v1/admin/users', signal),
  createUser: (payload: CreateUserRequest) =>
    request<UserDTO>('/api/v1/admin/users', { method: 'POST', body: payload }),
  updateUser: (id: number, payload: UpdateUserRequest) =>
    request<UserDTO>(`/api/v1/admin/users/${id}`, { method: 'PUT', body: payload }),
  deleteUser: (id: number) =>
    request<{ status: string }>(`/api/v1/admin/users/${id}`, { method: 'DELETE' }),
  resetUserKeys: (id: number, payload: ResetKeysRequest) =>
    request<UserDTO>(`/api/v1/admin/users/${id}/reset-keys`, {
      method: 'POST',
      body: payload,
    }),
  resetUserTraffic: (id: number) =>
    request<UserDTO>(`/api/v1/admin/users/${id}/reset-traffic`, { method: 'POST' }),
  getUserTrafficBreakdown: (id: number) =>
    request<UserTrafficBreakdownResponse>(`/api/v1/admin/users/${id}/traffic-breakdown`),
  getAdminTraffic: (signal?: AbortSignal) => request<AdminTrafficResponse>('/api/v1/admin/admin-traffic', {signal}),
  resetAdminTraffic: () => request<{ status: string }>('/api/v1/admin/admin-traffic/reset', { method: 'POST' }),
  getUserNodes: (id: number) =>
    request<{ node_ids: number[] }>(`/api/v1/admin/users/${id}/nodes`),
  setUserNodes: (id: number, nodeIds: number[]) =>
    request<{ node_ids: number[] }>(`/api/v1/admin/users/${id}/nodes`, {
      method: 'PUT',
      body: { node_ids: nodeIds },
    }),

  // Templates
  listTemplateChoices: (signal?: AbortSignal) =>
    summaryList<SubTemplate>('/api/v1/admin/templates?summary=true', signal),
  listTemplates: (clientType?: TemplateClientType) => {
    const qs = clientType ? `?client_type=${encodeURIComponent(clientType)}` : '';
    return request<SubTemplate[]>(`/api/v1/admin/templates${qs}`);
  },
  createTemplate: (payload: SubTemplateRequest) =>
    request<SubTemplate>('/api/v1/admin/templates', { method: 'POST', body: payload }),
  updateTemplate: (id: number, payload: SubTemplateRequest) =>
    request<SubTemplate>(`/api/v1/admin/templates/${id}`, { method: 'PUT', body: payload }),
  deleteTemplate: (id: number) =>
    request<{ status: string }>(`/api/v1/admin/templates/${id}`, { method: 'DELETE' }),

  // Kernels
  getKernels: () => request<KernelCatalog>('/api/v1/admin/kernels'),
  syncKernels: () => request<KernelCatalog>('/api/v1/admin/kernels/sync', { method: 'POST' }),
  addSnellVersion: (payload: AddSnellVersionRequest) =>
    request<SnellVersionEntry>('/api/v1/admin/kernels/snell-versions', {
      method: 'POST',
      body: payload,
    }),
  deleteSnellVersion: (version: string) =>
    request<{ status: string; version: string }>(
      `/api/v1/admin/kernels/snell-versions/${encodeURIComponent(version)}`,
      { method: 'DELETE' }
    ),
  kernelRollout: (signal?: AbortSignal) =>
    request<{rollout: KernelUpdateBatchResult | null}>('/api/v1/admin/kernels/rollout', {signal}),
  updateKernels: (payload: KernelUpdateRequest) =>
    request<KernelUpdateBatchResult>('/api/v1/admin/kernels/update', {
      method: 'POST',
      body: payload,
      allowKernelBatch400: true,
    }),

  // Webhooks
  getWebhook: (id: number, signal?: AbortSignal) => request<WebhookChannel>(`/api/v1/admin/webhooks/${id}`, {signal}),
  listWebhooks: () => request<WebhookChannel[]>('/api/v1/admin/webhooks'),
  createWebhook: (payload: WebhookChannelRequest) =>
    request<WebhookChannel>('/api/v1/admin/webhooks', { method: 'POST', body: payload }),
  updateWebhook: (id: number, payload: WebhookChannelRequest) =>
    request<WebhookChannel>(`/api/v1/admin/webhooks/${id}`, { method: 'PUT', body: payload }),
  deleteWebhook: (id: number) =>
    request<{ status: string }>(`/api/v1/admin/webhooks/${id}`, { method: 'DELETE' }),
  testWebhook: (id: number) =>
    request<{ status: string }>(`/api/v1/admin/webhooks/${id}/test`, { method: 'POST' }),

  // Traffic Logs
  getDailyTraffic: (query: DailyTrafficQuery) => {
    const params = new URLSearchParams();
    if (query.target_type) params.set('target_type', query.target_type);
    if (query.target_id && query.target_id > 0) params.set('target_id', String(query.target_id));
    if (query.from_date) params.set('from_date', query.from_date);
    if (query.to_date) params.set('to_date', query.to_date);
    const qs = params.toString();
    return request<DailyTrafficEntry[]>(`/api/v1/admin/traffic/daily${qs ? `?${qs}` : ''}`);
  },
  getTrafficLogs: (query: TrafficUsageLogQuery, signal?: AbortSignal) => {
    const params = new URLSearchParams();
    if (query.node_id && query.node_id > 0) params.set('node_id', String(query.node_id));
    if (query.user_id !== undefined && query.user_id >= 0) params.set('user_id', String(query.user_id));
    if (query.from) params.set('from', query.from);
    if (query.to) params.set('to', query.to);
    if (query.before) params.set('before', query.before);
    if (query.include_summary) params.set('include_summary', 'true');
    if (query.limit && query.limit > 0) params.set('limit', String(query.limit));
    if (query.merge !== undefined) params.set('merge', String(query.merge));
    if (query.merge_gap_minutes && query.merge_gap_minutes > 0) {
      params.set('merge_gap_minutes', String(query.merge_gap_minutes));
    }
    if (query.min_bytes && query.min_bytes > 0) {
      params.set('min_bytes', String(query.min_bytes));
    }
    const qs = params.toString();
    return request<TrafficUsageLogsResponse>(`/api/v1/admin/traffic/logs${qs ? `?${qs}` : ''}`, { signal });
  },
  getTrafficSummary: (query: Pick<TrafficUsageLogQuery, 'node_id' | 'user_id' | 'from' | 'to'>, signal?: AbortSignal) => {
    const params = new URLSearchParams();
    if (query.node_id && query.node_id > 0) params.set('node_id', String(query.node_id));
    if (query.user_id !== undefined && query.user_id >= 0) params.set('user_id', String(query.user_id));
    if (query.from) params.set('from', query.from);
    if (query.to) params.set('to', query.to);
    const qs = params.toString();
    return request<TrafficUsageSummary>(`/api/v1/admin/traffic/summary${qs ? `?${qs}` : ''}`, { signal });
  },

  // System Settings
  getAdminSubscription: (signal?: AbortSignal) =>
    request<{admin_sub_token: string}>('/api/v1/admin/settings/subscription', {signal}),
  getSettings: () => request<SystemSettings>('/api/v1/admin/settings'),
  updateSettings: (payload: UpdateSettingsRequest) =>
    request<SystemSettings>('/api/v1/admin/settings', { method: 'PUT', body: payload }),

  // Huawei Cloud DNS & LB Groups
  testHuaweiCloudDNS: (payload?: { endpoint?: string; ak?: string; sk?: string }) =>
    request<HuaweiCloudTestResponse>('/api/v1/admin/dns-provider/huaweicloud/test', {
      method: 'POST',
      body: payload ?? {},
    }),
  listHuaweiCloudZones: () => request<HuaweiCloudZone[]>('/api/v1/admin/dns-provider/huaweicloud/zones'),
  listLBGroups: (signal?: AbortSignal) => summaryList<LBGroupDTO>('/api/v1/admin/lb-groups', signal),
  getLBGroup: (id: number, signal?: AbortSignal) => request<LBGroupDTO>(`/api/v1/admin/lb-groups/${id}`, {signal}),
  createLBGroup: (payload: LBGroupUpsertRequest) =>
    request<LBGroupDTO>('/api/v1/admin/lb-groups', { method: 'POST', body: payload }),
  updateLBGroup: (id: number, payload: LBGroupUpsertRequest) =>
    request<LBGroupDTO>(`/api/v1/admin/lb-groups/${id}`, { method: 'PUT', body: payload }),
  deleteLBGroup: (id: number) =>
    request<{ status: string }>(`/api/v1/admin/lb-groups/${id}`, { method: 'DELETE' }),
  syncLBGroup: (id: number) =>
    request<LBGroupDTO>(`/api/v1/admin/lb-groups/${id}/sync`, { method: 'POST' }),
  pinLBGroup: (id: number, nodeId: number | null) =>
    request<LBGroupDTO>(`/api/v1/admin/lb-groups/${id}/pin`, {
      method: 'POST',
      body: { node_id: nodeId },
    }),
  listLBGroupLogs: (id: number, limit = 50) =>
    request<LBSwitchLog[]>(`/api/v1/admin/lb-groups/${id}/logs?limit=${limit}`),
};
