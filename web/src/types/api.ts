export type NodeStatus = 'online' | 'offline' | 'traffic_paused';
export type SnellVersion = 'v4' | 'v5';
export type SnellObfs = 'off' | 'http' | 'tls';
export type DNSIPPreference = 'prefer-ipv4' | 'prefer-ipv6' | 'ipv4-only' | 'auto';
export type UnlockMode = 'dns' | 'socks5';

export interface Socks5UnlockConfig {
  server: string;
  port: number;
  username?: string;
  password?: string;
}
export type SSCipher = '2022-blake3-aes-128-gcm' | '2022-blake3-aes-256-gcm';
export type TrafficCountMode = 'both' | 'tx_only' | 'rx_only' | 'max_dir';
export type ThresholdAction = 'stop_all' | 'stop_ss_only';
export type ServiceCtlAction = 'restart_snell' | 'restart_singbox' | 'restart_all';
export type SubTarget = 'mihomo' | 'surge' | 'shadowrocket';
export type SubMode = 'full' | 'proxy';
export type TemplateClientType = 'surge_admin' | 'mihomo_user' | 'surge_user';
export type KernelName = 'sing-box' | 'snell-server' | 'shadow-tls';
export type WebhookProvider = 'feishu' | 'dingtalk' | 'wecom' | 'serverchan' | 'custom';
export type LBStrategy = 'remaining_balance' | 'failover' | 'weighted_multi';
export type DDNSRecordType = 'a' | 'aaaa' | 'dual';

export const CANONICAL_WEBHOOK_EVENTS = [
  'node_offline',
  'node_online',
  'process_crashed',
  'kernel_update',
  'config_error',
  'traffic_warning',
  'meter_error',
  'traffic_paused',
  'traffic_recovered',
  'user_quota_exhausted',
  'user_expired',
  'high_resource_usage',
  'dns_lb_switched',
  'dns_lb_failover',
  'dns_lb_exhausted',
  'node_ddns_updated',
  'node_ddns_failed',
] as const;

export interface PublicNodeView {
  metrics_ready: boolean;
  limit_type: 'limit' | 'threshold' | 'unlimited';
  core_a_enabled: boolean;
  core_b_enabled: boolean;
  maintenance_until: string;
  maintenance_reason: string;
  id: number;
  name: string;
  region_tag: string;
  sort_order: number;
  status: NodeStatus;
  paused_reason: string;
  billing_reset_day: number;
  cpu_percent: number;
  mem_used_bytes: number;
  mem_total_bytes: number;
  uptime_seconds: number;
  rx_bps: number;
  tx_bps: number;
  total_rx_bytes: number;
  total_tx_bytes: number;
  traffic_used_bytes: number;
  traffic_limit_bytes: number;
  traffic_percent: number;
  percentage_only: boolean;
  core_a_healthy: boolean;
  core_b_healthy: boolean;
}

export interface PublicStatusSnapshot {
  epoch: string;
  revision: number;
  site_title: string;
  announcement: string;
  percentage_only: boolean;
  nodes: PublicNodeView[];
}

export interface LoginRequest {
  password: string;
}

export interface LoginResponse {
  authenticated: boolean;
}

export interface AuthMeResponse {
  authenticated: boolean;
}

export interface ChangePasswordRequest {
  old_password: string;
  new_password: string;
}

export interface SnellConfig {
  enabled: boolean;
  version: SnellVersion | '';
  public_port: number;
  inner_port: number;
  psk: string;
  obfs: SnellObfs | '';
  tfo: boolean;
  dns_ip_preference: DNSIPPreference | '';
  stls_password: string;
  stls_sni: string;
}

export interface SSConfig {
  enabled: boolean;
  tcp_port: number;
  udp_port: number;
  cipher: SSCipher | '';
  ipsk: string;
  stls_sni: string;
  tfo: boolean;
  users?: null;
}

export interface AgentVersions {
  agent?: string;
  sing_box: string;
  snell_server: string;
  shadow_tls: string;
}

export interface DNSStatusFields {
  dns_progress?: {
    trigger: string;
    last_check_trigger?: string;
    state: 'queued' | 'running' | 'retrying' | 'idle';
    next_retry?: string;
  };
  previous_dns?: {domain: string; zone: string; kind: string; addresses: string; changed_at: string}[];
}

export interface NodeDTO extends DNSStatusFields {
  metrics_ready: boolean;
  resource_events?: {metric: string; active: boolean; fired_at: string; recovered_at?: string}[];
  maintenance?: { until: string; reason: string; mute_alerts: boolean };
  id: number;
  name: string;
  region_tag: string;
  node_token?: string;
  public_ip: string;
  public_ipv6: string;
  custom_entry_host: string;
  custom_entry_port: number;
  ddns_enabled: boolean;
  ddns_zone_id: string;
  ddns_zone_name: string;
  ddns_domain: string;
  ddns_record_type: DDNSRecordType;
  ddns_ttl: number;
  ddns_last_synced_ipv4: string;
  ddns_last_synced_ipv6: string;
  ddns_last_sync_at: string | null;
  ddns_last_sync_error: string;
  sort_order: number;
  enabled: boolean;
  status: NodeStatus;
  paused_reason: string;
  snell_config: SnellConfig;
  ss_config: SSConfig;
  dns_unlock_enabled: boolean;
  dns_unlock_mode: UnlockMode;
  dns_unlock_server: string;
  socks5_unlock_config: Socks5UnlockConfig;
  dns_rule_group_id: number | null;
  dns_extra_rules: string[];
  traffic_limit_bytes: number;
  traffic_threshold_bytes: number;
  traffic_count_mode: TrafficCountMode;
  threshold_action: ThresholdAction;
  billing_reset_day: number;
  cycle_rx_bytes: number;
  cycle_tx_bytes: number;
  total_rx_bytes: number;
  total_tx_bytes: number;
  last_reset_at: string | null;
  is_traffic_paused: boolean;
  config_revision: number;
  reported_config_revision: number;
  sent_config_revision: number;
  failed_config_revision: number;
  confirmed_meter: boolean;
  verified_updates?: boolean;
  pending_batches: number;
  meter_delayed: boolean;
  meter_interrupted_at?: number;
  reported_versions: AgentVersions;
  agent_os: string;
  agent_arch: string;
  cpu_cores: number;
  last_seen_at: string | null;
  cpu_percent: number;
  mem_used_bytes: number;
  mem_total_bytes: number;
  disk_used_percent: number;
  uptime_seconds: number;
  rx_bps: number;
  tx_bps: number;
  core_a_healthy: boolean;
  core_b_healthy: boolean;
  lb_group_id?: number | null;
  lb_group_name?: string;
  lb_group_enabled?: boolean;
  lb_group_domain?: string;
  synced_lb_group_id?: number | null;
  synced_lb_group_name?: string;
  synced_node_ids?: number[];
  created_at: string;
  updated_at: string;
}

export interface Overview {
  nodes: Array<Pick<NodeDTO, 'id' | 'name' | 'enabled' | 'region_tag' | 'agent_arch' | 'status' |
    'maintenance' | 'metrics_ready' | 'core_a_healthy' | 'core_b_healthy' | 'rx_bps' | 'tx_bps' |
    'cycle_rx_bytes' | 'cycle_tx_bytes' | 'config_revision' | 'reported_config_revision'> & {
      snell_enabled: boolean;
      ss_enabled: boolean;
    }>;
  users?: {total: number; usable: number; used_bytes: number};
  webhooks?: {total: number; enabled: number};
  database: Record<string, number>;
  pending_batches?: number;
  scheduler?: {
    sweeps: number; last_us: number; age_ms: number; lag_ms: number; failed: boolean;
    dns_pending: number; dns_merged: number; dns_overflow: number;
    config_sent: number; config_merged: number;
  };
}

export interface NodeUpsertRequest {
  name: string;
  region_tag: string;
  public_ip?: string;
  public_ipv6?: string;
  custom_entry_host: string;
  custom_entry_port: number;
  ddns_enabled: boolean;
  ddns_zone_id: string;
  ddns_zone_name: string;
  ddns_domain: string;
  ddns_record_type: DDNSRecordType;
  ddns_ttl: number;
  sort_order: number;
  enabled: boolean;
  snell_config: SnellConfig;
  ss_config: SSConfig;
  dns_unlock_enabled: boolean;
  dns_unlock_mode: UnlockMode;
  dns_unlock_server: string;
  socks5_unlock_config: Socks5UnlockConfig;
  dns_rule_group_id: number | null;
  dns_extra_rules: string[];
  traffic_limit_bytes: number;
  traffic_threshold_bytes: number;
  traffic_count_mode: TrafficCountMode;
  threshold_action: ThresholdAction;
  billing_reset_day: number;
}

export interface InstallCmdResponse {
  node_id: number;
  panel_url: string;
  node_token: string;
  docker_image?: string;
  install_dir?: string;
  one_click_cmd?: string;
  docker_run: string;
  docker_compose: string;
}

export interface NodeSyncResponse {
  status: string;
  synced: boolean;
  config_revision: number;
}

export interface ServiceCtlResponse {
  status: string;
  action: ServiceCtlAction;
}

export interface CalibrateTrafficRequest {
  cycle_rx_bytes: number;
  cycle_tx_bytes: number;
}

export interface DNSInspection {
  revision: number; capacity: number; entries: number;
  queries: number; hits: number; misses: number; timeouts: number; errors: number;
  matched: boolean; route: '' | 'normal' | 'special' | 'empty' | 'socks5';
  cached: boolean; expires_in: number; evicted: boolean;
}

export interface DNSRuleGroup {
  id: number;
  name: string;
  description: string;
  rules: string[];
  created_at: string;
  updated_at: string;
}

export interface DNSRuleGroupRequest {
  name: string;
  description: string;
  rules: string[];
}

export interface UserDTO {
  usable?: boolean;
  reasons?: Array<'quota' | 'expired' | 'disabled' | 'no_entry'>;
  next_reset?: string;
  route_count?: number;
  id: number;
  username: string;
  enabled: boolean;
  sub_token: string;
  ss_upsk_16: string;
  ss_upsk_32: string;
  stls_password: string;
  traffic_quota_bytes: number;
  billing_reset_day: number;
  used_up_bytes: number;
  used_down_bytes: number;
  expire_at: string | null;
  node_ids: number[];
}

export interface CreateUserRequest {
  username: string;
  enabled?: boolean;
  traffic_quota_bytes?: number;
  billing_reset_day?: number;
  expire_at?: string | null;
  node_ids?: number[];
}

export interface UpdateUserRequest {
  username?: string;
  enabled?: boolean;
  traffic_quota_bytes?: number;
  billing_reset_day?: number;
  expire_at?: string | null;
  node_ids?: number[];
}

export interface ResetKeysRequest {
  reset_sub_token: boolean;
  reset_upsk?: boolean;
  reset_stls_password?: boolean;
}

export interface UserNodeTrafficEntry {
  node_id: number;
  node_name: string;
  region_tag: string;
  up_bytes: number;
  down_bytes: number;
  total_bytes: number;
}

export interface UserTrafficBreakdownResponse {
  user_id: number;
  username: string;
  total_up_bytes: number;
  total_down_bytes: number;
  total_bytes: number;
  items: UserNodeTrafficEntry[];
}

export interface AdminNodeTrafficEntry {
  node_id: number;
  node_name: string;
  region_tag: string;
  total_bytes: number;
}

export interface AdminTrafficResponse {
  username: string;
  total_bytes: number;
  items: AdminNodeTrafficEntry[];
}

export interface SubTemplate {
  id: number;
  name: string;
  client_type: TemplateClientType;
  content: string;
  is_default: boolean;
  created_at: string;
  updated_at: string;
}

export interface SubTemplateRequest {
  name: string;
  client_type: TemplateClientType;
  content: string;
  is_default: boolean;
}

export interface KernelAsset {
  arch: string;
  name: string;
  download_url: string;
  sha256?: string;
  digest_source?: 'project' | 'upstream' | 'missing';
  size: number;
}

export interface KernelReleaseEntry {
  version: string;
  tag_name: string;
  published_at: string;
  assets: Record<string, KernelAsset>;
}

export interface SnellVersionEntry {
  version: string;
  major: string;
  built_in: boolean;
  sha256?: Record<string, string>;
  urls: Record<string, string>;
}

export interface KernelCatalog {
  synced_at?: string;
  'sing-box': KernelReleaseEntry[];
  'shadow-tls': KernelReleaseEntry[];
  'snell-server': SnellVersionEntry[];
}

export interface AddSnellVersionRequest {
  version: string;
  urls: Record<string, string>;
}

export interface KernelUpdateRequest {
  node_ids: number[];
  kernel: KernelName;
  version: string;
  download_url?: string;
  sha256?: string;
}

export interface KernelUpdateNodeResult {
  node_id: number;
  status: 'waiting' | 'dispatched' | 'verified' | 'inactive' | 'offline' | 'failed' | 'halted';
  error?: string;
}

export interface KernelUpdateBatchResult {
  id: string;
  active: boolean;
  kernel: KernelName;
  version: string;
  dispatched: number[];
  failed: KernelUpdateNodeResult[];
  results: KernelUpdateNodeResult[];
}

export interface WebhookChannel {
  dropped_total?: number;
  delivery?: {
    state: 'sending' | 'delivered' | 'retrying' | 'failed';
    event: string;
    attempt: number;
    updated: string;
    next_retry?: string;
    error?: string;
  };
  id: number;
  name: string;
  provider: WebhookProvider;
  url: string;
  secret: string;
  subscribed_events: string[];
  enabled: boolean;
  created_at: string;
  updated_at: string;
  custom_template?: string;
}

export interface WebhookChannelRequest {
  name: string;
  provider: WebhookProvider;
  url: string;
  secret: string;
  subscribed_events: string[];
  enabled: boolean;
  custom_template?: string;
}

export interface DailyTrafficEntry {
  id: number;
  target_type: 'node' | 'user';
  target_id: number;
  node_id?: number;
  user_id?: number;
  date: string;
  log_date: string;
  rx_bytes: number;
  tx_bytes: number;
}

export interface DailyTrafficQuery {
  target_type?: 'node' | 'user' | '';
  target_id?: number;
  from_date?: string;
  to_date?: string;
}

export interface TrafficUsageLog {
  id: number;
  node_id: number;
  node_name: string;
  region_tag: string;
  user_id: number;
  username: string;
  log_minute: string;
  start_time?: string;
  end_time?: string;
  rx_bytes: number;
  tx_bytes: number;
  updated_at: string;
}

export interface TrafficUsageLogsResponse {
  earliest: string;
  latest: string;
  matched: number;
  billing_zone: string;
  summary?: TrafficUsageSummary;
  items: TrafficUsageLog[];
  max_entries: number;
  total_stored: number;
  has_more?: boolean;
  next_before?: string;
}

export interface TrafficUsageLogQuery {
  include_summary?: boolean;
  node_id?: number;
  user_id?: number;
  from?: string;
  to?: string;
  before?: string;
  limit?: number;
  merge?: boolean;
  merge_gap_minutes?: number;
  min_bytes?: number;
}

export interface TrafficUsageChartBucket {
  admin_bytes: number;
  bucket: string;
  rx_bytes: number;
  tx_bytes: number;
  total_bytes: number;
}

export interface TrafficUsageBreakdownItem {
  id: number;
  name: string;
  region_tag?: string;
  rx_bytes: number;
  tx_bytes: number;
  total_bytes: number;
}

export interface TrafficUsageSummary {
  admin_bytes: number;
  granularity: 'hour' | 'day';
  total_rx_bytes: number;
  total_tx_bytes: number;
  total_bytes: number;
  buckets: TrafficUsageChartBucket[];
  top_nodes: TrafficUsageBreakdownItem[];
  top_users: TrafficUsageBreakdownItem[];
}

export interface SystemSettings {
  site_title: string;
  announcement: string;
  percentage_only: boolean;
  admin_sub_token?: string;
  admin_sub_token_masked: string;
  alert_cooldown_minutes: number;
  warning_threshold_percent: number;
  cpu_alert_percent: number;
  memory_alert_percent: number;
  cpu_alert_seconds: number;
  memory_alert_seconds: number;
  offline_timeout_seconds: number;
  default_upstream_dns: string;
  default_local_dns_port: number;
  agent_docker_image: string;
  github_proxy: string;
  traffic_log_max_entries: number;
  alert_user_expired: boolean;
  alert_user_quota_exhausted: boolean;
  huaweicloud_dns_endpoint: string;
  huaweicloud_dns_ak_masked: string;
  huaweicloud_dns_sk_configured: boolean;
  huaweicloud_dns_sk_masked: string;
}

export interface UpdateSettingsRequest extends Partial<SystemSettings> {
  huaweicloud_dns_ak?: string;
  huaweicloud_dns_sk?: string;
  clear_huaweicloud_dns_sk?: boolean;
}

export interface HuaweiCloudZone {
  id: string;
  name: string;
  status: string;
  ttl: number;
  record_num: number;
}

export interface HuaweiCloudTestResponse {
  ok: boolean;
  zones_count: number;
  zones: HuaweiCloudZone[];
}

export interface LBActiveRecord {
  node_id: number;
  node_name: string;
  ip: string;
  weight?: number;
  recordset_id?: string;
}

export interface LBGroupMemberView {
  node_id: number;
  priority: number;
  node_name: string;
  region_tag: string;
  enabled: boolean;
  online: boolean;
  status: NodeStatus;
  public_ip: string;
  core_a_healthy: boolean;
  core_b_healthy: boolean;
  is_traffic_paused: boolean;
  counted_bytes: number;
  budget_bytes: number;
  remaining_bytes: number;
  traffic_limit_bytes: number;
  traffic_threshold_bytes: number;
  traffic_count_mode: TrafficCountMode;
}

export interface LBGroupDTO extends DNSStatusFields {
  id: number;
  name: string;
  region_tag: string;
  enabled: boolean;
  sort_order: number;
  dns_zone_id: string;
  dns_zone_name: string;
  dns_domain: string;
  dns_ttl: number;
  strategy: LBStrategy;
  switch_diff_bytes: number;
  switch_cooldown_minutes: number;
  failover_threshold_percent: number;
  snell_config: SnellConfig;
  ss_config: SSConfig;
  dns_unlock_enabled: boolean;
  dns_unlock_mode: UnlockMode;
  dns_unlock_server: string;
  socks5_unlock_config: Socks5UnlockConfig;
  dns_rule_group_id: number | null;
  dns_extra_rules: string[];
  pinned_node_id: number | null;
  active_node_id: number | null;
  active_node_name: string;
  active_records: LBActiveRecord[];
  last_switch_at: string | null;
  last_sync_at: string | null;
  last_sync_error: string;
  is_exhausted: boolean;
  member_node_ids: number[];
  members: LBGroupMemberView[];
  created_at: string;
  updated_at: string;
}

export interface LBGroupUpsertRequest {
  name: string;
  region_tag: string;
  enabled: boolean;
  sort_order: number;
  dns_zone_id: string;
  dns_zone_name: string;
  dns_domain: string;
  dns_ttl: number;
  strategy: LBStrategy;
  switch_diff_bytes: number;
  switch_cooldown_minutes: number;
  failover_threshold_percent: number;
  snell_config: SnellConfig;
  ss_config: SSConfig;
  dns_unlock_enabled: boolean;
  dns_unlock_mode: UnlockMode;
  dns_unlock_server: string;
  socks5_unlock_config: Socks5UnlockConfig;
  dns_rule_group_id: number | null;
  dns_extra_rules: string[];
  member_node_ids: number[];
}

export interface LBSwitchLog {
  id: number;
  group_id: number;
  event_type: string;
  from_node_id: number | null;
  to_node_id: number | null;
  from_ips: string;
  to_ips: string;
  reason: string;
  created_at: string;
}
