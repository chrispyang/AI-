<template>
  <div class="page-wrap">
    <div class="page-header">
      <div>
        <div class="page-title">安全态势总览</div>
        <div class="page-desc">基于 AI 安全应急响应系统的实时监控</div>
      </div>
      <el-space>
        <el-button type="primary" @click="loadData">刷新数据</el-button>
      </el-space>
    </div>

    <div class="metrics-grid">
      <MetricCard label="今日告警总数" :value="stat.recent_events" :trend="5" variant="primary" />
      <MetricCard label="活跃告警数" :value="stat.active_alerts" :trend="-1" variant="danger" />
      <MetricCard label="LLM 已分析" :value="pipeline.llm_analyzed" :trend="10" variant="success" />
      <MetricCard label="LLM 待分析" :value="pipeline.llm_pending" :trend="2" variant="warning" />
    </div>

    <div class="content-grid top-grid">
      <SecurityCard title="事件类型分布">
        <div ref="eventChartRef" class="chart" />
      </SecurityCard>
      <SecurityCard title="告警类型分布">
        <div ref="alertChartRef" class="chart" />
      </SecurityCard>
      <SecurityCard title="系统状态">
        <div class="system-status">
          <div class="status-item">
            <span class="status-label">采集器</span>
            <el-tag :type="collector.is_running ? 'success' : 'info'">
              {{ collector.is_running ? '运行中' : '已停止' }}
            </el-tag>
          </div>
          <div class="status-item">
            <span class="status-label">平台</span>
            <span>{{ collector.platform || '-' }}</span>
          </div>
          <div class="status-item">
            <span class="status-label">端口</span>
            <span>{{ collector.port }}</span>
          </div>
          <div class="status-item">
            <span class="status-label">接收事件</span>
            <span>{{ collector.events_received }}</span>
          </div>
          <div class="status-item">
            <span class="status-label">LLM 健康</span>
            <el-tag :type="llmHealth.healthy ? 'success' : 'danger'">
              {{ llmHealth.healthy ? '正常' : '异常' }}
            </el-tag>
          </div>
          <div class="status-item">
            <span class="status-label">模型</span>
            <span>{{ llmHealth.model || '-' }}</span>
          </div>
          <div class="status-item">
            <span class="status-label">延迟</span>
            <span>{{ llmHealth.latency_ms }}ms</span>
          </div>
        </div>
        <div class="control-buttons">
          <el-button v-if="!collector.is_running" type="success" size="small" @click="handleStartCollector">启动采集</el-button>
          <el-button v-else type="warning" size="small" @click="handleStopCollector">停止采集</el-button>
          <el-button size="small" @click="loadData">刷新</el-button>
        </div>
      </SecurityCard>
    </div>

    <div class="content-grid bottom-grid">
      <SecurityCard title="实时事件流">
        <el-table :data="recentEvents" stripe>
          <el-table-column prop="event_timestamp" label="时间" min-width="170">
            <template #default="scope">
              {{ formatTime(scope.row.event_timestamp) }}
            </template>
          </el-table-column>
          <el-table-column prop="event_type" label="事件类型" min-width="140" />
          <el-table-column prop="hostname" label="主机" min-width="120" />
          <el-table-column prop="user" label="用户" width="100" show-overflow-tooltip>
            <template #default="scope">
              {{ formatUser(scope.row.user) }}
            </template>
          </el-table-column>
          <el-table-column prop="process_name" label="进程" min-width="140" show-overflow-tooltip />
        </el-table>
      </SecurityCard>

      <SecurityCard title="快捷操作">
        <div class="quick-actions">
          <el-button type="primary" plain @click="handleAction('isolate_file')">隔离文件</el-button>
          <el-button type="danger" plain @click="handleAction('block_ip')">阻断IP</el-button>
          <el-button type="warning" plain @click="handleAction('kill_process')">终止进程</el-button>
        </div>
        <div class="agent-panel">
          <div class="agent-panel__title">告警统计</div>
          <div class="alert-severity-grid">
            <div v-for="item in alertStats" :key="item.threat_type" class="alert-severity-item">
              <div class="alert-severity-name">{{ item.threat_type }}</div>
              <div class="alert-severity-count">
                <span :class="'severity-' + item.severity">{{ item.count }}</span>
              </div>
            </div>
          </div>
        </div>
      </SecurityCard>
    </div>
  </div>
</template>

<script setup lang="ts">
import * as echarts from "echarts";
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import {
  fetchStatistics,
  fetchCollectorStatus,
  startCollector,
  stopCollector,
  fetchLLMHealth,
  fetchEvents,
  type CollectorStatus,
  type PipelineStatus
} from "@/api/security";
import MetricCard from "../components/MetricCard.vue";
import SecurityCard from "../components/SecurityCard.vue";

const eventChartRef = ref<HTMLElement>();
const alertChartRef = ref<HTMLElement>();
const stat = ref({ event_stats: [], alert_stats: [], recent_events: 0, active_alerts: 0 });
const collector = ref<CollectorStatus>({ is_running: false, platform: "", port: 9999, events_received: 0, uptime_seconds: 0 });
const pipeline = ref<PipelineStatus>({ stage: "", collector_running: false, total_events: 0, total_alerts: 0, llm_analyzed: 0, llm_pending: 0 });
const llmHealth = ref({ healthy: false, model: "", latency_ms: 0 });
const recentEvents = ref<any[]>([]);

let eventChart: echarts.ECharts | undefined;
let alertChart: echarts.ECharts | undefined;

const alertStats = computed(() => stat.value.alert_stats || []);

// 微软标准 Well-Known SIDs 映射表
// 参考: https://learn.microsoft.com/zh-cn/windows-server/identity/ad-ds/manage/understand-security-identifiers
const wellKnownSIDs: Record<string, string> = {
  "S-1-0-0": "Nobody",
  "S-1-1-0": "Everyone",
  "S-1-2-0": "Local",
  "S-1-2-1": "Console Logon",
  "S-1-3-0": "Creator Owner",
  "S-1-3-1": "Creator Group",
  "S-1-3-4": "Owner Rights",
  "S-1-5-1": "Dialup",
  "S-1-5-2": "Network",
  "S-1-5-3": "Batch",
  "S-1-5-4": "Interactive",
  "S-1-5-6": "Service",
  "S-1-5-7": "Anonymous Logon", // 匿名登录，安全分析中常见
  "S-1-5-9": "Enterprise Domain Controllers",
  "S-1-5-10": "Principal Self",
  "S-1-5-11": "Authenticated Users",
  "S-1-5-12": "Restricted Code",
  "S-1-5-13": "Terminal Server Users",
  "S-1-5-14": "Remote Interactive Logon",
  "S-1-5-18": "SYSTEM",          // 操作系统(Local System)，日志中最常出现的！
  "S-1-5-19": "LOCAL SERVICE",   // 本地服务
  "S-1-5-20": "NETWORK SERVICE", // 网络服务
  "S-1-5-32-544": "Administrators", // 本地管理员组
  "S-1-5-32-545": "Users",          // 本地用户组
  "S-1-5-32-546": "Guests",         // 来宾组
  "S-1-5-64-10": "NTLM Authentication",
  "S-1-5-64-14": "SChannel Authentication",
  "S-1-5-64-21": "Digest Authentication"
};

/**
 * 格式化用户字段
 * @param user 原始 user 字符串 (可能是 SID, 也可能是 root 等 Linux 用户)
 */
function formatUser(user: string): string {
  if (!user) return "-";
  
  // 1. 转为全大写匹配，防止大小写问题导致遗漏
  const upperUser = user.toUpperCase();
  
  // 2. 如果在映射表中找到了，直接返回人类可读名称
  if (wellKnownSIDs[upperUser]) {
    return wellKnownSIDs[upperUser];
  }

  // 3. 兜底逻辑：返回原始值
  // 覆盖场景：Linux 用户 (root, ubuntu)、普通域用户 (S-1-5-21-XXX-XXX-XXX-1001)
  return user;
}

async function loadData() {
  try {
    const [statData, collectorData, llmData, eventsData] = await Promise.all([
      fetchStatistics().catch(() => stat.value),
      fetchCollectorStatus().catch(() => collector.value),
      fetchLLMHealth().catch(() => llmHealth.value),
      fetchEvents({ page_size: 10 }).catch(() => ({ events: [] }))
    ]);
    stat.value = statData;
    collector.value = collectorData;
    llmHealth.value = llmData;
    recentEvents.value = eventsData.events || [];
    pipeline.value = {
      stage: collector.value.is_running ? "running" : "stopped",
      collector_running: collector.value.is_running,
      total_events: collector.value.events_received,
      total_alerts: stat.value.active_alerts,
      llm_analyzed: stat.value.active_alerts,
      llm_pending: 0
    };
    await nextTick();
    renderCharts();
  } catch {
    ElMessage.error("获取数据失败");
  }
}

function renderCharts() {
  if (eventChartRef.value) {
    eventChart?.dispose();
    eventChart = echarts.init(eventChartRef.value);
    eventChart.setOption({
      tooltip: { trigger: "axis" },
      xAxis: { type: "category", data: stat.value.event_stats.map(i => i.event_type), axisLabel: { rotate: 30 } },
      yAxis: { type: "value" },
      series: [{ type: "bar", barWidth: 28, data: stat.value.event_stats.map(i => i.count), itemStyle: { borderRadius: [6, 6, 0, 0] } }],
      grid: { left: 40, right: 10, top: 20, bottom: 60 }
    });
  }
  if (alertChartRef.value) {
    alertChart?.dispose();
    alertChart = echarts.init(alertChartRef.value);
    const alertData = stat.value.alert_stats.map(i => ({ name: i.threat_type, value: i.count }));
    alertChart.setOption({
      tooltip: { trigger: "item" },
      legend: { orient: "vertical", right: 0, top: "center" },
      series: [{ type: "pie", radius: ["40%", "70%"], center: ["35%", "50%"], data: alertData }]
    });
  }
}

function formatTime(timeStr: string): string {
  if (!timeStr) return "-";
  const date = new Date(timeStr);
  return date.toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" });
}

async function handleStartCollector() {
  try {
    await startCollector();
    ElMessage.success("采集器已启动");
    await loadData();
  } catch {
    ElMessage.error("启动采集器失败");
  }
}

async function handleStopCollector() {
  try {
    await stopCollector();
    ElMessage.warning("采集器已停止");
    await loadData();
  } catch {
    ElMessage.error("停止采集器失败");
  }
}

function handleAction(actionType: string) {
  ElMessage.info(`执行动作: ${actionType}`);
}

function resize() {
  eventChart?.resize();
  alertChart?.resize();
}

onMounted(async () => {
  await loadData();
  window.addEventListener("resize", resize);
});

onBeforeUnmount(() => {
  window.removeEventListener("resize", resize);
  eventChart?.dispose();
  alertChart?.dispose();
});
</script>

<style scoped>
.page-wrap { display: flex; flex-direction: column; gap: 16px; }
.page-header { display: flex; justify-content: space-between; align-items: center; }
.page-title { font-size: 24px; font-weight: 700; color: #111827; }
.page-desc { margin-top: 4px; color: #6b7280; font-size: 13px; }
.metrics-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; }
.content-grid { display: grid; gap: 16px; }
.top-grid { grid-template-columns: 1fr 1fr 1fr; }
.bottom-grid { grid-template-columns: 1.5fr 1fr; }
.chart { height: 280px; }
.system-status { display: flex; flex-direction: column; gap: 10px; }
.status-item { display: flex; justify-content: space-between; align-items: center; font-size: 13px; }
.status-label { color: #6b7280; }
.control-buttons { display: flex; gap: 10px; margin-top: 12px; }
.quick-actions { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 16px; }
.agent-panel { margin-top: 12px; }
.agent-panel__title { font-size: 14px; font-weight: 600; color: #111827; margin-bottom: 10px; }
.alert-severity-grid { display: flex; flex-direction: column; gap: 8px; }
.alert-severity-item { display: flex; justify-content: space-between; align-items: center; padding: 6px 0; border-bottom: 1px dashed var(--el-border-color-lighter); }
.alert-severity-name { font-size: 13px; color: #4b5563; }
.alert-severity-count { font-weight: 600; }
.severity-critical { color: var(--el-color-danger); }
.severity-high { color: var(--el-color-warning); }
.severity-medium { color: var(--el-color-primary); }
.severity-low { color: var(--el-color-success); }
@media (max-width: 1200px) {
  .metrics-grid { grid-template-columns: repeat(2, 1fr); }
  .top-grid { grid-template-columns: 1fr; }
  .bottom-grid { grid-template-columns: 1fr; }
}
</style>
