export type TransitMode = "auto" | "clash" | "direct" | "custom";
export type DirectDNSMode = "auto" | "doh" | "system";
export type EngineCore = "traffic-box" | "sing-box";

export interface ResidentialProxy {
  id: string;
  name: string;
  protocol: string;
  server: string;
  port: number;
  username: string;
  password: string;
  transit_mode?: TransitMode;
  transit_uri?: string;
  auto_transit_node_id?: string;
  auto_transit_node_name?: string;
  auto_transit_latency_ms?: number;
  auto_transit_checked_at?: string;
  local_port: number;
  last_exit_ip?: string;
  last_country?: string;
  last_colo?: string;
  last_latency_ms?: number;
  last_error?: string;
  last_checked_at?: string;
  last_asn?: string;
  last_isp?: string;
  last_ip_type?: "isp" | "cellular" | "business" | "hosting" | "unknown" | string;
  last_purity_grade?: "clean" | "normal" | "risk" | string;
  last_dns_country?: string;
  last_dns_consistent?: boolean;
  last_purity_summary?: string;
  last_audited_at?: string;
}

export type SeriesFailMode = "strict" | "fallback_proxy";

export interface RouteSimulateResponse {
  ok: boolean;
  target_input: string;
  parsed_host: string;
  parsed_port: number;
  app_label: string;
  category: "direct" | "residential" | "proxy" | "reject" | "vpn" | string;
  matched_stage: string;
  matched_rule: string;
  dns_path: string;
  transit_hop?: string;
  exit_hop: string;
  fail_policy?: string;
  resolved_ips?: string[];
  chain: string[];
}

export interface SeriesApp {
  app_name: string;
  app_path: string;
}

export interface Series {
  id: string;
  name: string;
  proxy_id: string;
  backup_proxy_id?: string;
  fail_mode?: SeriesFailMode | string;
  enabled: boolean;
  apps: SeriesApp[];
  domains: string[];
}

export type ClashMode = "rule" | "global" | "direct";
export type ClashRuleType = "DOMAIN-SUFFIX" | "DOMAIN" | "DOMAIN-KEYWORD" | "IP-CIDR" | "DST-PORT" | "PROCESS-NAME";
export type ClashRuleAction = "direct" | "proxy" | "reject";
export type ClashRulePosition = "prepend" | "append";

export interface ClashCustomRule {
  id: string;
  type: ClashRuleType;
  value: string;
  action: ClashRuleAction;
  position?: ClashRulePosition;
  note?: string;
  enabled: boolean;
}

export interface ClashRuleItem {
  type: string;
  payload: string;
  target: "DIRECT" | "PROXY" | "REJECT" | string;
  source: "prepend" | "subscription" | "append" | "builtin";
  custom_id?: string;
}

export interface ClashRulesResponse {
  ok: boolean;
  custom_rules: ClashCustomRule[];
  cn_domains?: string[];
  cn_domains_customized?: boolean;
  rules: ClashRuleItem[];
  sub_rule_count: number;
  total_count: number;
}

export interface ClashNode {
  id: string;
  sub_id: string;
  name: string;
  protocol: string;
  server: string;
  port: number;
  latency_ms?: number;
  last_checked_at?: string;
}

export interface ClashSubscription {
  id: string;
  name: string;
  url: string;
  updated_at: string;
  upload_bytes?: number;
  download_bytes?: number;
  total_bytes?: number;
  remaining_text?: string;
  expire_text?: string;
  node_count: number;
  selected_node_id?: string;
  auto_node_id?: string;
  auto_node_name?: string;
  auto_latency_ms?: number;
  auto_checked_at?: string;
}

export interface ClashConfig {
  enabled: boolean;
  mode: ClashMode;
  listen_port: number;
  set_system_proxy: boolean;
  active_sub_id?: string;
  selected_node_id: string;
  auto_node_id?: string;
  auto_node_name?: string;
  auto_latency_ms?: number;
  auto_checked_at?: string;
  subscriptions: ClashSubscription[];
  nodes: ClashNode[];
  custom_rules: ClashCustomRule[];
  cn_domains?: string[];
  cn_domains_customized?: boolean;
}

export interface InstalledApp {
  name: string;
  path: string;
}

export interface TransitCandidate {
  name: string;
  uri: string;
  direct: boolean;
}

export interface SpeedPoint {
  time: string;
  up_bps: number;
  down_bps: number;
  res_up_bps: number;
  res_down_bps: number;
  proxy_up_bps: number;
  proxy_down_bps: number;
  direct_up_bps: number;
  direct_down_bps: number;
}

export interface SeriesUsageView {
  upload_bytes: number;
  download_bytes: number;
  up_bps: number;
  down_bps: number;
  active_count: number;
}

export interface ActiveConnectionItem {
  id: string;
  category: "residential" | "proxy" | "direct" | string;
  match_type: "domain" | "app" | "tun" | "proxy" | "direct" | string;
  network: "tcp" | "udp" | string;
  inbound: string;
  source_app: string;
  source_icon?: string;
  process_path?: string;
  pid?: number;
  source_addr: string;
  host?: string;
  dest_ip?: string;
  dest_port: string;
  target: string;
  series_id?: string;
  series_name: string;
  rule_raw: string;
  exit_name: string;
  route_chain: string[];
  upload_bytes: number;
  download_bytes: number;
  up_bps: number;
  down_bps: number;
  start_at: string;
  duration_sec: number;
}

export interface MonitorResponse {
  up_bps: number;
  down_bps: number;
  res_up_bps: number;
  res_down_bps: number;
  proxy_up_bps: number;
  proxy_down_bps: number;
  direct_up_bps: number;
  direct_down_bps: number;
  total_up_bytes: number;
  total_down_bytes: number;
  res_up_bytes: number;
  res_down_bytes: number;
  proxy_up_bytes: number;
  proxy_down_bytes: number;
  direct_up_bytes: number;
  direct_down_bytes: number;
  memory_bytes: number;
  active_total: number;
  active_residential: number;
  active_proxy: number;
  active_direct: number;
  series_usage: Record<string, SeriesUsageView>;
  history: SpeedPoint[];
  connections: ActiveConnectionItem[];
}

export interface RecentEvent {
  seq?: number;
  category?: "residential" | "proxy" | "direct" | string;
  time: string;
  match_type: "domain" | "app" | "tun" | "proxy" | "direct" | string;
  series_id?: string;
  series_name: string;
  source_app?: string;
  source_icon?: string;
  target: string;
  proxy_name: string;
  pid: number;
}

export type UpdatePhase =
  | "idle"
  | "checking"
  | "downloading"
  | "verifying"
  | "installing"
  | "restarting"
  | "done"
  | "error"
  | string;

export type GHLoginPhase =
  | "idle"
  | "starting"
  | "waiting_browser"
  | "succeeded"
  | "error"
  | string;

export interface ReleaseVersionInfo {
  version: string;
  tag_name: string;
  relation: "newer" | "current" | "older" | string;
  is_latest: boolean;
  published_at?: string;
  release_url?: string;
  release_notes?: string;
  asset_name?: string;
  asset_size?: number;
}

export interface UpdateStatus {
  current_version: string;
  latest_version?: string;
  target_version?: string;
  has_update: boolean;
  behind_count?: number;
  releases?: ReleaseVersionInfo[];
  release_notes?: string;
  published_at?: string;
  release_url?: string;
  asset_name?: string;
  asset_size?: number;
  repo: string;
  auth_source: "custom_token" | "gh_cli" | "none" | string;
  has_custom_token: boolean;
  gh_installed?: boolean;
  gh_login_phase?: GHLoginPhase;
  gh_user_code?: string;
  gh_verification_url?: string;
  gh_login_error?: string;
  phase: UpdatePhase;
  state_seq?: number;
  pipeline_run_id?: number;
  progress_pct: number;
  downloaded_bytes: number;
  total_bytes: number;
  message?: string;
  last_checked_at?: string;
  last_checked_unix?: number;
  error?: string;
}

export interface VPNTunnelInfo {
  interface: string;
  owner_name?: string;
  owner_path?: string;
  routes: string[];
  dns_servers?: string[];
  dns_domains?: string[];
}

export interface HealthWarning {
  id: string;
  level: "error" | "warning" | string;
  scope: "engine" | "system_proxy" | "residential" | "clash" | "tun" | string;
  proxy_id?: string;
  message: string;
  action?:
    | "authorize"
    | "enable_sysproxy"
    | "switch_auto_transit"
    | "optimize_transit"
    | "switch_auto_clash"
    | "optimize_clash"
    | "test_proxy"
    | "open_clash"
    | "retry_tun"
    | "reload"
    | string;
}

export interface StatusResponse {
  version: string;
  platform?: "darwin" | "windows" | string;
  privileged: boolean;
  auto_start?: boolean;
  singbox_running: boolean;
  engine_core?: EngineCore;
  engine_version?: string;
  traffic_box_version?: string;
  sing_box_version?: string;
  engine_memory_bytes?: number;
  engine_memory_text?: string;
  traffic_box_available?: boolean;
  sing_box_available?: boolean;
  pf_active: boolean;
  tun_active: boolean;
  system_proxy_managed: boolean;
  system_proxy_port?: number;
  local_clash_available: boolean;
  clash_active_node?: string;
  clash_quarantined_count?: number;
  clash_local_used_bytes?: number;
  clash_local_used_text?: string;
  clash_sub_rule_count?: number;
  clash_total_rule_count?: number;
  effective_direct_dns?: string;
  last_error: string;
  health_warnings?: HealthWarning[];
  config: {
    enabled: boolean;
    auto_start?: boolean;
    tun_enabled: boolean;
    listen_addr: string;
    dispatcher_port: number;
    next_local_port: number;
    engine_core?: EngineCore;
    direct_dns_mode?: DirectDNSMode;
    residential_transit_mode?: TransitMode;
    residential_transit_uri?: string;
    auto_transit_interval_min?: number;
    bypass_entries?: string[];
    bypass_customized?: boolean;
    bypass_apps?: SeriesApp[];
    proxies: ResidentialProxy[];
    series: Series[];
    clash: ClashConfig;
    update?: {
      repo?: string;
      github_token?: string;
    };
  };
  environment: {
    physical_interface: string;
    physical_ipv4?: string;
    physical_dns?: string[];
    direct_doh_unreachable?: boolean;
    local_subnets: string[];
    vpn_tunnels?: VPNTunnelInfo[];
    system_proxy: {
      enabled: boolean;
      http_host?: string;
      http_port?: number;
      socks_host?: string;
      socks_port?: number;
    };
    clash_mixed_port?: number;
    other_proxy_tun?: string;
    shell_proxy_warning?: string;
  };
  stats: {
    pinned_hits: number;
    passthrough_hits: number;
    proxy_hits?: number;
    direct_hits?: number;
    rule_hits: Record<string, number>;
    recent_events: RecentEvent[];
    general_events?: RecentEvent[];
  };
}
