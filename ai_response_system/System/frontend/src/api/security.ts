import { ref } from "vue";

export type Severity = "critical" | "high" | "medium" | "low";
export type AlertStatus = "new" | "in_review" | "confirmed" | "resolved" | "false_positive";
export type ActionStatus = "pending" | "approved" | "executing" | "success" | "failed" | "cancelled";

export interface LogEvent {
  event_id: string;
  event_type: string;
  hostname: string;
  user: string;
  process_name: string;
  command: string;
  file_path: string;
  source_ip: string | null;
  extra_data: Record<string, any>;
  forensic_source?: string;
  event_timestamp: string;
  created_at: string;
}

export interface Alert {
  alert_id: string;
  threat_type: string;
  severity: Severity;
  status: AlertStatus;
  confidence: number;
  description: string;
  recommendation: string;
  matched_labels: string[];
  matched_rules: string[];
  llm_threat_analysis: string;
  llm_response_plan: string;
  llm_used: boolean;
  ai_analysis: {
    threat_assessment: string;
    llm_threat_analysis: string;
    llm_response_plan: string;
    llm_used: boolean;
  };
  created_at: string;
  log_event: LogEvent;
}

export interface Action {
  id: string;
  alert_id: string;
  action_type: string;
  target: string;
  status: ActionStatus;
  requested_at: string;
  executed_at?: string;
  executor?: string;
  result?: string;
}

export interface AuditLog {
  id: string;
  timestamp: string;
  log_type: string;
  operator: string;
  detail: string;
}

export interface CollectorStatus {
  is_running: boolean;
  platform: string;
  port: number;
  events_received: number;
  uptime_seconds: number;
  platforms?: {
    windows?: {
      is_running: boolean;
      port: number;
      events_received: number;
      uptime_seconds: number;
    };
    linux?: {
      is_running: boolean;
      port: number;
      events_received: number;
      uptime_seconds: number;
    };
  };
}

export interface PipelineStatus {
  stage: string;
  collector_running: boolean;
  total_events: number;
  total_alerts: number;
  llm_analyzed: number;
  llm_pending: number;
}

export interface Statistics {
  event_stats: Array<{ event_type: string; count: number }>;
  alert_stats: Array<{ threat_type: string; severity: Severity; count: number }>;
  recent_events: number;
  active_alerts: number;
}

export interface Rule {
  rule_id: string;
  name: string;
  description: string;
  threat_type: string;
  severity: Severity;
  status: "active" | "inactive" | "testing";
  version?: number;
  conditions: {
    match: {
      process_name?: string[];
      command_contains?: string[];
      event_type?: string[];
      file_path_contains?: string[];
      original_event?: string[];
      ppname?: string[];
      registry_key_contains?: string[];
    };
    labels: string[];
  };
  created_at: string;
}

interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: string;
}

const API_BASE = "/api";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const url = path.startsWith("http") ? path : `${API_BASE}${path}`;
  const res = await fetch(url, {
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {})
    },
    ...init
  });
  const json = await res.json();
  if (!res.ok || json.success === false) {
    throw new Error(json.error || `Request failed: ${res.status}`);
  }
  return json;
}

function normalizeSeverity(value?: string): Severity {
  const map: Record<string, Severity> = {
    critical: "critical",
    high: "high",
    medium: "medium",
    low: "low",
  };
  return map[value || ""] || "medium";
}

function normalizeAlertStatus(value?: string): AlertStatus {
  const map: Record<string, AlertStatus> = {
    new: "new",
    in_review: "in_review",
    confirmed: "confirmed",
    resolved: "resolved",
    false_positive: "false_positive"
  };
  return map[value || ""] || "new";
}

export async function fetchEvents(params?: {
  page?: number;
  page_size?: number;
  event_type?: string;
  hostname?: string;
  start_time?: string;
  end_time?: string;
  search?: string;
}): Promise<{ events: LogEvent[]; total: number; page: number; page_size: number }> {
  const qs = new URLSearchParams(params as any).toString();
  const res = await request<ApiResponse<any>>(`/events/${qs ? `?${qs}` : ""}`);
  return {
    events: res.data?.events || [],
    total: res.data?.total || 0,
    page: res.data?.page || 1,
    page_size: res.data?.page_size || 20
  };
}

export async function fetchAlerts(params?: {
  page?: number;
  page_size?: number;
  status?: AlertStatus;
  severity?: Severity;
  threat_type?: string;
}): Promise<{ alerts: Alert[]; total: number }> {
  const qs = new URLSearchParams(params as any).toString();
  const res = await request<ApiResponse<any>>(`/alerts/${qs ? `?${qs}` : ""}`);
  const alerts = res.data?.alerts || [];
  return {
    alerts: alerts.map((item: any) => ({
      alert_id: item.alert_id,
      threat_type: item.threat_type,
      severity: normalizeSeverity(item.severity),
      status: normalizeAlertStatus(item.status),
      confidence: item.confidence,
      description: item.description,
      recommendation: item.recommendation,
      matched_labels: item.matched_labels || [],
      matched_rules: item.matched_rules || [],
      llm_threat_analysis: item.ai_analysis?.llm_threat_analysis || item.llm_threat_analysis || "",
      llm_response_plan: item.ai_analysis?.llm_response_plan || item.llm_response_plan || "",
      llm_used: item.ai_analysis?.llm_used || item.llm_used || false,
      ai_analysis: item.ai_analysis || {},
      created_at: item.created_at,
      log_event: item.log_event || {}
    })),
    total: res.data?.total || alerts.length
  };
}

export async function updateAlert(alertId: string, payload: { status: AlertStatus }): Promise<any> {
  return request(`/alerts/${alertId}/`, {
    method: "PUT",
    body: JSON.stringify(payload)
  });
}

export async function fetchCollectorStatus(): Promise<any> {
  const res = await request<ApiResponse<any>>("/collector/status/");
  return res.data || { is_running: false, platform: "", port: 9999, events_received: 0, uptime_seconds: 0 };
}

export async function startCollector(payload?: {
  platforms?: string[];
  configs?: {
    windows?: { host: string; port: number };
    linux?: { host: string; port: number };
  };
  duration?: number;
}): Promise<any> {
  return request("/collector/start/", {
    method: "POST",
    body: JSON.stringify(payload || { platforms: ["windows"], configs: { windows: { host: "0.0.0.0", port: 9999 } } })
  });
}

export async function stopCollector(payload?: { platforms?: string[] }): Promise<any> {
  return request("/collector/stop/", {
    method: "POST",
    body: JSON.stringify(payload || {})
  });
}

export async function fetchPipelineStatus(): Promise<PipelineStatus> {
  const res = await request<ApiResponse<PipelineStatus>>("/pipeline/status/");
  return res.data || {
    stage: "",
    collector_running: false,
    total_events: 0,
    total_alerts: 0,
    llm_analyzed: 0,
    llm_pending: 0
  };
}

export async function startPipeline(payload?: { port?: number; duration?: number }): Promise<any> {
  return request("/pipeline/start/", {
    method: "POST",
    body: JSON.stringify(payload || { port: 9999 })
  });
}

export async function fetchPipelineResults(params?: { limit?: number; with_llm?: boolean }): Promise<Alert[]> {
  const qs = new URLSearchParams(params as any).toString();
  const res = await request<ApiResponse<{ alerts: Alert[] }>>(`/pipeline/results/${qs ? `?${qs}` : ""}`);
  return res.data?.alerts || [];
}

export async function reanalyzeAlerts(payload?: { limit?: number }): Promise<any> {
  return request("/pipeline/reanalyze/", {
    method: "POST",
    body: JSON.stringify(payload || { limit: 20 })
  });
}

export async function fetchStatistics(): Promise<Statistics> {
  const res = await request<ApiResponse<Statistics>>("/statistics/");
  return res.data || {
    event_stats: [],
    alert_stats: [],
    recent_events: 0,
    active_alerts: 0
  };
}

export async function fetchAuditLogs(params?: {
  page?: number;
  page_size?: number;
  log_type?: string;
  operator?: string;
}): Promise<{ logs: AuditLog[]; total: number }> {
  const qs = new URLSearchParams(params as any).toString();
  const res = await request<ApiResponse<{ logs: AuditLog[]; total: number }>>(`/audit/${qs ? `?${qs}` : ""}`);
  return {
    logs: res.data?.logs || [],
    total: res.data?.total || 0
  };
}

export async function fetchActions(params?: { status?: ActionStatus }): Promise<Action[]> {
  const qs = new URLSearchParams(params as any).toString();
  const res = await request<ApiResponse<{ actions: Action[] }>>(`/actions/${qs ? `?${qs}` : ""}`);
  return res.data?.actions || [];
}

export async function createAction(payload: {
  alert_id: string;
  action_type: string;
  target: string;
  requires_approval?: boolean;
}): Promise<any> {
  return request("/actions/create/", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

// 1. 拉取告警的溯源图与日志合并详情
export async function fetchAlertDetails(alert_id: string) {
  // 注意：这里请替换为你后端实际返回那坨合并 JSON 的真实接口路径
  // 比如可能是 `/alerts/${alert_id}/graph/` 或 `/alerts/${alert_id}/details/`
  return request<ApiResponse<any>>(`/alerts/${alert_id}/graph/`);
}

export async function batchUpdateAlerts(alert_ids: string[], data: { status: AlertStatus }) {
  // 复用现有的 updateAlert 接口
  const promises = alert_ids.map(id => updateAlert(id, data));
  return Promise.all(promises);
}

export async function fetchCustomRules(params?: { status?: string }): Promise<Rule[]> {
  const qs = new URLSearchParams(params as any).toString();

  // 1. 修改泛型：告诉 TS，data 直接就是一个 Rule 数组
  const res = await request<ApiResponse<Rule[]>>(`/rules/custom/${qs ? `?${qs}` : ""}`);

  // 2. 直接返回 res.data（因为 res.data 本身就是那个装满规则的数组）
  // 考虑到接口的扩展性，如果后端有可能返回 null，可以用 || [] 兜底
  return (res.data as any) || [];
}

export async function fetchBuiltInRules() {
  return request<ApiResponse<any>>('/rules/'); // 根据你 axios 的封装写
}

export async function createCustomRule(payload: {
  name: string;
  description?: string;
  threat_type?: string;
  severity?: Severity;
  conditions: {
    match: Record<string, string[]>;
    labels: string[];
  };
}): Promise<any> {
  return request("/rules/custom/", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function updateCustomRule(ruleId: string, payload: Partial<Rule>): Promise<any> {
  return request(`/rules/custom/${ruleId}/`, {
    method: "PUT",
    body: JSON.stringify(payload)
  });
}

export async function deleteCustomRule(ruleId: string): Promise<any> {
  return request(`/rules/custom/${ruleId}/`, {
    method: "DELETE"
  });
}

export async function fetchLLMHealth(): Promise<{ healthy: boolean; model: string; latency_ms: number }> {
  const res = await request<ApiResponse<any>>("/llm/health/");
  return res.data || { healthy: false, model: "", latency_ms: 0 };
}

export async function reloadRules(): Promise<any> {
  return request("/rules/reload/", {
    method: "POST"
  });
}

export async function fetchAlertGraph(alertId: string): Promise<any> {
  const res = await request<ApiResponse<any>>(`/alerts/${alertId}/graph/`);
  return res.data || { nodes: [], edges: [] };
}

export async function fetchThreatLogs(alertId: string): Promise<any[]> {
  const res = await request<ApiResponse<any[]>>(`/threat-logs/?alert_id=${alertId}`);
  return res.data || [];
}

export async function checkLLMHealth(): Promise<any> {
  const res = await request<ApiResponse<any>>("/llm/health/");
  return res.data;
}

export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

export async function llmChat(params: {
  question: string;
  history?: ChatMessage[];
  alert_context?: { alert_id?: string; threat_type?: string; severity?: string } | null;
}): Promise<string> {
  const res = await request<ApiResponse<{ reply: string }>>("/llm/chat/", {
    method: "POST",
    body: JSON.stringify(params)
  });
  return res.data?.reply || "";
}

export interface LLMExplainParams {
  scenario?: string;
  alert_id?: string;
  matched_labels?: string[];
  severity?: string;
}

export async function llmExplain(params: LLMExplainParams): Promise<string> {
  const res = await request<ApiResponse<{ analysis: string }>>("/llm/explain/", {
    method: "POST",
    body: JSON.stringify(params)
  });
  return res.data?.analysis || "";
}

export async function llmResponsePlan(params: LLMExplainParams): Promise<string> {
  const res = await request<ApiResponse<{ plan: string }>>("/llm/response-plan/", {
    method: "POST",
    body: JSON.stringify(params)
  });
  return res.data?.plan || "";
}

export async function llmResponsePlanWithScript(params: {
  scenario?: string;
  severity?: string;
  matched_labels?: string[];
  normalized_events?: any[];
}): Promise<string> {
  const res = await request<ApiResponse<{ content: string }>>("/llm/response-plan-with-script/", {
    method: "POST",
    body: JSON.stringify(params)
  });
  return res.data?.content || "";
}

export async function llmExecutiveSummary(params: LLMExplainParams): Promise<string> {
  const res = await request<ApiResponse<{ summary: string }>>("/llm/executive-summary/", {
    method: "POST",
    body: JSON.stringify(params)
  });
  return res.data?.summary || "";
}

export async function llmMitreMap(params: LLMExplainParams): Promise<any> {
  const res = await request<ApiResponse<any>>("/llm/mitre-map/", {
    method: "POST",
    body: JSON.stringify(params)
  });
  return res.data;
}

export async function triggerReanalyze(alertIds: string[]): Promise<any> {
  const res = await request<ApiResponse<any>>("/pipeline/reanalyze/", {
    method: "POST",
    body: JSON.stringify({ alert_ids: alertIds })
  });
  return res.data;
}

export { normalizeSeverity, normalizeAlertStatus };
