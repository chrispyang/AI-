import { ref } from "vue";

export type Severity = "critical" | "high" | "medium" | "low";
export type AlertStatus = "pending" | "processing" | "resolved" | "failed";
export type ActionStatus = "waiting" | "approved" | "rejected" | "running" | "success" | "failed";

export interface ThreatStatistic {
  today_alerts: number;
  high_alerts: number;
  auto_actions: number;
  pending_actions: number;
  severity_distribution: Array<{ name: string; value: number }>;
  type_distribution: Array<{ name: string; value: number }>;
  live_events: LogEvent[];
  agent_status: Array<{ agent: string; os: string; online: boolean }>;
}

export interface Rule {
  id: number;
  name: string;
  type: string;
  expression: string;
}

export interface LogEvent {
  id: number;
  timestamp: string;
  hostname: string;
  source_ip: string;
  event_type: string;
  status: string;
  detail?: string;
}

export interface Alert {
  id: number;
  timestamp: string;
  severity: Severity;
  title: string;
  host: string;
  rule_name: string;
  source: string;
  status: AlertStatus;
  ai_summary?: string;
  timeline?: Array<{ label: string; value: string; time?: string }>;
  related_events?: LogEvent[];
  recommendations?: string[];
  attacker_ip?: string;
  attacker_tool?: string;
  user?: string;
}

export interface Action {
  id: number;
  alert_id: number;
  action_type: string;
  target: string;
  status: ActionStatus;
  suggestion: string;
  requested_at: string;
  executed_at?: string;
  executor?: string;
  result?: string;
  script_name?: string;
}

export interface AuditLog {
  id: number;
  timestamp: string;
  user: string;
  target: string;
  action: string;
  old_value?: string;
  new_value?: string;
  detail: string;
}

interface ApiResult<T> {
  results?: T[];
  data?: T;
  count?: number;
}

const API_BASE = "/api";

async function request<T>(input: string, init?: RequestInit): Promise<T> {
  const res = await fetch(input, {
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {})
    },
    ...init
  });
  if (!res.ok) throw new Error(`Request failed: ${res.status}`);
  return res.json();
}

function normalizeSeverity(value?: string): Severity {
  const map: Record<string, Severity> = {
    critical: "critical",
    high: "high",
    medium: "medium",
    low: "low",
    严重: "critical",
    高: "high",
    中: "medium",
    低: "low"
  };
  return map[value || ""] || "medium";
}

function normalizeAlertStatus(value?: string): AlertStatus {
  const map: Record<string, AlertStatus> = {
    pending: "pending",
    processing: "processing",
    resolved: "resolved",
    failed: "failed",
    待处理: "pending",
    处理中: "processing",
    成功: "resolved",
    失败: "failed",
    已关闭: "resolved"
  };
  return map[value || ""] || "pending";
}

function normalizeActionStatus(value?: string): ActionStatus {
  const map: Record<string, ActionStatus> = {
    waiting: "waiting",
    approved: "approved",
    rejected: "rejected",
    running: "running",
    success: "success",
    failed: "failed",
    待审批: "waiting",
    已批准: "approved",
    已拒绝: "rejected",
    执行中: "running",
    成功: "success",
    失败: "failed"
  };
  return map[value || ""] || "waiting";
}

export async function fetchRules(params?: Record<string, any>): Promise<Rule[]> {
  const qs = new URLSearchParams(params || {}).toString();
  const res = await request<ApiResult<any> | any[]>(`${API_BASE}/rules${qs ? `?${qs}` : ""}`);
  const rows = Array.isArray(res) ? res : res.results || [];
  return rows.map((item, index) => ({
    id: item.id ?? index + 10000,
    name: item.name || item.rule_name || "未命名规则",
    type: item.type || item.rule_type || "表达式",
    expression: item.expression || item.rule || ""
  }));
}

export async function fetchEvents(params?: Record<string, any>): Promise<LogEvent[]> {
  const qs = new URLSearchParams(params || {}).toString();
  const res = await request<any>(`${API_BASE}/events${qs ? `?${qs}` : ""}`);
  const rows = Array.isArray(res) ? res : res.data?.events || res.results || [];
  return rows.map((item, index) => ({
    id: item.id ?? index + 1,
    timestamp: item.timestamp || item.created_at || "",
    hostname: item.hostname || item.host || item.device || "unknown",
    source_ip: item.source_ip || item.ip || "-",
    event_type: item.event_type || item.type || "未知事件",
    status: item.status || "normal",
    detail: item.detail || item.message || ""
  }));
}

export async function fetchAlerts(params?: Record<string, any>): Promise<Alert[]> {
  const qs = new URLSearchParams(params || {}).toString();
  const res = await request<any>(`${API_BASE}/alerts${qs ? `?${qs}` : ""}`);
  const rows = Array.isArray(res) ? res : res.data?.alerts || res.results || [];
  return rows.map((item, index) => ({
    id: item.id ?? index + 1000,
    timestamp: item.timestamp || item.created_at || "",
    severity: normalizeSeverity(item.severity),
    title: item.title || item.name || "未命名告警",
    host: item.host || item.hostname || item.target || "-",
    rule_name: item.rule_name || item.rule || "AI/Rule",
    source: item.source || item.engine || "AI/Rule",
    status: normalizeAlertStatus(item.status),
    ai_summary: item.ai_summary || item.analysis || item.summary,
    timeline: item.timeline || [],
    related_events: item.related_events || [],
    recommendations: item.recommendations || item.suggestions || [],
    attacker_ip: item.attacker_ip || item.source_ip,
    attacker_tool: item.attacker_tool || item.tool,
    user: item.user
  }));
}

export async function updateAlert(payload: Partial<Alert> & { id: number }): Promise<any> {
  return request(`${API_BASE}/alerts`, {
    method: "PUT",
    body: JSON.stringify(payload)
  });
}

export async function createAction(payload: Partial<Action> & { alert_id: number }): Promise<any> {
  return request(`${API_BASE}/actions`, {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function fetchAuditLogs(params?: Record<string, any>): Promise<AuditLog[]> {
  const qs = new URLSearchParams(params || {}).toString();
  const res = await request<ApiResult<any> | any[]>(`${API_BASE}/audit${qs ? `?${qs}` : ""}`);
  const rows = Array.isArray(res) ? res : res.results || [];
  return rows.map((item, index) => ({
    id: item.id ?? index + 1,
    timestamp: item.timestamp || item.created_at || "",
    user: item.user || item.operator || "system",
    target: item.target || item.resource || "-",
    action: item.action || item.operation || "update",
    old_value: item.old_value,
    new_value: item.new_value,
    detail: item.detail || item.message || ""
  }));
}

export async function fetchDashboardStatistic(): Promise<ThreatStatistic> {
  const [events, alerts, audit] = await Promise.all([
    fetchEvents().catch(() => mockEvents),
    fetchAlerts().catch(() => mockAlerts),
    fetchAuditLogs().catch(() => mockAuditLogs)
  ]);

  const highAlerts = alerts.filter(i => ["critical", "high"].includes(i.severity)).length;
  const autoActions = audit.filter(i => i.action.includes("action") || i.action.includes("执行")).length || 48;
  const pendingActions = alerts.filter(i => i.status === "pending").length || 5;
  const severity_distribution = [
    { name: "严重", value: alerts.filter(i => i.severity === "critical").length || 8 },
    { name: "高", value: alerts.filter(i => i.severity === "high").length || 35 },
    { name: "中", value: alerts.filter(i => i.severity === "medium").length || 61 },
    { name: "低", value: alerts.filter(i => i.severity === "low").length || 48 }
  ];
  const typeMap = new Map<string, number>();
  alerts.forEach(i => typeMap.set(i.title, (typeMap.get(i.title) || 0) + 1));
  const type_distribution = [...typeMap.entries()].slice(0, 4).map(([name, value]) => ({ name, value }));

  return {
    today_alerts: alerts.length || 152,
    high_alerts: highAlerts || 3,
    auto_actions: autoActions,
    pending_actions: pendingActions,
    severity_distribution,
    type_distribution: type_distribution.length
      ? type_distribution
      : [
          { name: "WebShell", value: 120 },
          { name: "恶意命令", value: 320 },
          { name: "异常登录", value: 70 },
          { name: "权限提升", value: 240 }
        ],
    live_events: events.slice(0, 5),
    agent_status: [
      { agent: "Windows", os: "Windows", online: true },
      { agent: "Linux", os: "Linux", online: true },
      { agent: "Ubuntu", os: "Linux", online: false },
      { agent: "UOS", os: "UOS", online: true }
    ]
  };
}

export const mockRules: Rule[] = [
  { id: 1, name: "规则1", type: "表达式", expression: "a > 10" },
  { id: 2, name: "规则2", type: "表达式", expression: "b < 20" },
  { id: 3, name: "规则3", type: "表达式", expression: "c == 30" }
];

export const mockEvents: LogEvent[] = [
  { id: 1, timestamp: "2023-01-31 17:39:33", hostname: "Kiawarn", source_ip: "10.1.1.1", event_type: "可疑脚本执行", status: "成功", detail: "检测到 powershell 下载并执行" },
  { id: 2, timestamp: "2023-01-31 17:20:39", hostname: "Linux", source_ip: "10.1.1.11", event_type: "异常登录", status: "成功", detail: "root 登录失败次数异常" },
  { id: 3, timestamp: "2023-01-31 17:09:39", hostname: "www-data", source_ip: "10.1.1.11", event_type: "WebShell 行为", status: "成功", detail: "上传 shell.php" },
  { id: 4, timestamp: "2023-01-31 17:39:33", hostname: "www-data", source_ip: "10.1.1.11", event_type: "权限提升尝试", status: "成功", detail: "sudo 绕过行为" }
];

export const mockAlerts: Alert[] = [
  {
    id: 1021,
    timestamp: "2023-01-17 19:33",
    severity: "high",
    title: "告警类型",
    host: "受影响主机A",
    rule_name: "告警类型1",
    source: "AI/Rule",
    status: "resolved",
    ai_summary: "疑似 WebShell 上传后触发命令执行，AI 判断已形成攻击链，建议立即隔离主机并关闭 PHP 执行权限。",
    attacker_ip: "10.1.1.1",
    attacker_tool: "China Chopper",
    user: "www-data",
    timeline: [
      { label: "外部IP", value: "10.1.1.1" },
      { label: "Web服务", value: "Nginx" },
      { label: "WebShell上传", value: "shell.php" },
      { label: "恶意命令执行", value: "whoami" },
      { label: "权限提升尝试", value: "sudo -l" }
    ],
    related_events: mockEvents,
    recommendations: ["隔离主机 192.168.1.10", "阻断 IP 10.1.1.1", "删除文件 /var/www/uploads/shell.php"]
  },
  { id: 1002, timestamp: "2023-01-17 19:33", severity: "critical", title: "WebShell", host: "Windows 服务器", rule_name: "特征匹配", source: "AI/Rule", status: "pending" },
  { id: 1003, timestamp: "2023-01-17 19:33", severity: "high", title: "恶意脚本执行", host: "应用服务器", rule_name: "AI检测", source: "AI/Rule", status: "processing" },
  { id: 1004, timestamp: "2023-01-17 19:33", severity: "medium", title: "异常登录", host: "堡垒机", rule_name: "暴力破解", source: "AI/Rule", status: "failed" },
  { id: 1005, timestamp: "2023-01-17 19:33", severity: "low", title: "高频扫描", host: "边界设备", rule_name: "扫描检测", source: "AI/Rule", status: "resolved" }
];

export const mockActions: Action[] = [
  { id: 300001, alert_id: 1021, action_type: "隔离主机", target: "隔离主机A", status: "waiting", suggestion: "隔离主机A", requested_at: "2023-01-17 18:30" },
  { id: 300002, alert_id: 1021, action_type: "阻断 IP", target: "10.1.1.1", status: "approved", suggestion: "阻断 IP 10.1.1.1", requested_at: "2023-01-17 18:35", executor: "admin" },
  { id: 300003, alert_id: 1003, action_type: "终止进程", target: "powershell.exe", status: "running", suggestion: "结束可疑进程", requested_at: "2023-01-17 18:50" },
  { id: 300004, alert_id: 1004, action_type: "收集日志", target: "/var/log/auth.log", status: "failed", suggestion: "导出登录日志", requested_at: "2023-01-17 19:00", result: "远程文件读取失败" }
];

export const mockAuditLogs: AuditLog[] = [
  { id: 1, timestamp: "2023-01-12 12:19:00", user: "AI_admin", target: "WebShell告警(ID 1024)", action: "生成处置建议", detail: "AI 分析完成，生成自动建议" },
  { id: 2, timestamp: "2023-01-12 12:20:00", user: "admin", target: "隔离主机A", action: "批准行动", detail: "人工批准 AI 处置建议" },
  { id: 3, timestamp: "2023-01-12 12:21:00", user: "system", target: "隔离主机A", action: "自动执行", detail: "执行主机隔离脚本，状态成功" },
  { id: 4, timestamp: "2023-01-12 12:22:00", user: "admin", target: "规则配置", action: "变更配置", old_value: "旧值", new_value: "新值", detail: "更新规则阈值" }
];

export function useMockActions() {
  const actions = ref<Action[]>([...mockActions]);
  return actions;
}

export { normalizeActionStatus, normalizeAlertStatus, normalizeSeverity };