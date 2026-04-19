<template>
  <div class="page-wrap">
    <div class="page-header">
      <div>
        <div class="page-title">采集器控制中心</div>
        <div class="page-desc">Windows / Linux 采集器管理</div>
      </div>
      <el-space>
        <el-button type="primary" @click="loadData">刷新状态</el-button>
      </el-space>
    </div>

    <div class="collector-grid">
      <SecurityCard title="Windows 采集器">
        <div class="collector-status">
          <div class="status-row">
            <span class="label">状态</span>
            <el-tag :type="windowsCollector.is_running ? 'success' : 'info'" size="large">
              {{ windowsCollector.is_running ? '运行中' : '已停止' }}
            </el-tag>
          </div>
          <div class="status-row">
            <span class="label">端口</span>
            <span class="value">{{ windowsCollector.port || 9999 }}</span>
          </div>
          <div class="status-row">
            <span class="label">已接收</span>
            <span class="value">{{ windowsCollector.events_received.toLocaleString() }} 条</span>
          </div>
          <div class="status-row">
            <span class="label">运行时间</span>
            <span class="value">{{ windowsDisplayUptime }}</span>
          </div>
        </div>
        <div class="collector-actions">
          <el-button
            v-if="windowsCollector.is_running"
            type="danger"
            @click="handleStop('windows')"
          >停止采集</el-button>
          <el-button
            v-else
            type="success"
            @click="handleStart('windows')"
          >启动采集</el-button>
        </div>
      </SecurityCard>

      <SecurityCard title="Linux 采集器">
        <div class="collector-status">
          <div class="status-row">
            <span class="label">状态</span>
            <el-tag :type="linuxCollector.is_running ? 'success' : 'info'" size="large">
              {{ linuxCollector.is_running ? '运行中' : '已停止' }}
            </el-tag>
          </div>
          <div class="status-row">
            <span class="label">端口</span>
            <span class="value">{{ linuxCollector.port || 9998 }}</span>
          </div>
          <div class="status-row">
            <span class="label">已接收</span>
            <span class="value">{{ linuxCollector.events_received.toLocaleString() }} 条</span>
          </div>
          <div class="status-row">
            <span class="label">运行时间</span>
            <span class="value">{{ linuxDisplayUptime }}</span>
          </div>
        </div>
        <div class="collector-actions">
          <el-button
            v-if="linuxCollector.is_running"
            type="danger"
            @click="handleStop('linux')"
          >停止采集</el-button>
          <el-button
            v-else
            type="success"
            @click="handleStart('linux')"
          >启动采集</el-button>
        </div>
      </SecurityCard>
    </div>

    <SecurityCard title="采集配置">
      <div class="config-form">
        <el-form :inline="true" :model="configForm">
          <el-form-item label="监听地址">
            <el-input
              v-model="configForm.host"
              placeholder="0.0.0.0"
              style="width: 160px"
              @input="onConfigInput"
            />
          </el-form-item>
          <el-form-item label="端口">
            <el-input-number
              v-model="configForm.port"
              :min="1"
              :max="65535"
              style="width: 120px"
              @change="onConfigInput"
            />
          </el-form-item>
          <el-form-item label="采集时长">
            <el-input-number
              v-model="configForm.duration"
              :min="0"
              :max="86400"
              style="width: 120px"
              @change="onConfigInput"
            />
            <span class="config-hint">秒 (0=不限)</span>
          </el-form-item>
          <el-form-item>
            <el-button type="primary" @click="applyConfig">应用配置</el-button>
          </el-form-item>
        </el-form>
      </div>
    </SecurityCard>

    <SecurityCard title="实时事件流（最近 20 条）">
      <el-table :data="recentEvents" stripe max-height="400">
        <el-table-column prop="event_timestamp" label="时间" width="180">
          <template #default="scope">
            {{ formatTime(scope.row.event_timestamp) }}
          </template>
        </el-table-column>
        <el-table-column prop="hostname" label="主机" width="140" />
        <el-table-column prop="event_type" label="类型" width="160" />
        <el-table-column prop="user" label="用户" width="120" show-overflow-tooltip>
          <template #default="scope">
            {{ formatUser(scope.row.user) }}
          </template>
        </el-table-column>
        <el-table-column prop="process_name" label="进程" min-width="180" show-overflow-tooltip />
        <el-table-column prop="command" label="命令摘要" min-width="200" show-overflow-tooltip />
      </el-table>
    </SecurityCard>
  </div>
</template>

<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, reactive, computed } from "vue";
import { ElMessage } from "element-plus";
import {
  fetchCollectorStatus,
  startCollector,
  stopCollector,
  fetchEvents,
  type CollectorStatus
} from "@/api/security";
import SecurityCard from "../components/SecurityCard.vue";

interface PlatformCollector extends CollectorStatus {
  platform: string;
}

const windowsCollector = ref<PlatformCollector>({
  is_running: false,
  platform: "windows",
  port: 9999,
  events_received: 0,
  uptime_seconds: 0
});

const linuxCollector = ref<PlatformCollector>({
  is_running: false,
  platform: "linux",
  port: 9998,
  events_received: 0,
  uptime_seconds: 0
});

const recentEvents = ref<any[]>([]);

const configForm = reactive({
  host: "0.0.0.0",
  port: 9999,
  duration: 3600
});

let pollingTimer: number | null = null;
let uptimeTimer: number | null = null;
const shouldSyncConfigFromStatus = ref(true);

// 本地秒级计数器，每秒 +1，保证严格 1s 一跳
const windowsSeconds = ref(0);
const linuxSeconds = ref(0);

const windowsDisplayUptime = computed(() =>
  windowsCollector.value.is_running ? formatUptime(windowsSeconds.value) : '-'
);
const linuxDisplayUptime = computed(() =>
  linuxCollector.value.is_running ? formatUptime(linuxSeconds.value) : '-'
);

function formatTime(timeStr: string): string {
  if (!timeStr) return "-";
  const date = new Date(timeStr);
  return date.toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" });
}

function formatUptime(seconds: number): string {
  if (seconds <= 0) return "00:00:00";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

async function loadData() {
  try {
    const [statusData, eventsData] = await Promise.all([
      fetchCollectorStatus().catch(() => ({})),
      fetchEvents({ page_size: 20 }).catch(() => ({ events: [] }))
    ]);

    if (shouldSyncConfigFromStatus.value) {
      if (statusData.listen_host) {
        configForm.host = statusData.listen_host;
      }
      if (typeof statusData.port === "number" && statusData.port > 0) {
        configForm.port = statusData.port;
      }
      if (typeof statusData.collection_duration === "number" && statusData.collection_duration >= 0) {
        configForm.duration = statusData.collection_duration;
      }
    }

    if (statusData.platforms) {
      const win = statusData.platforms.windows || {};
      const lnx = statusData.platforms.linux || {};
      windowsCollector.value = { ...windowsCollector.value, ...win, platform: "windows" };
      linuxCollector.value = { ...linuxCollector.value, ...lnx, platform: "linux" };
      // 服务端校准：偏差超过 2 秒时修正，否则不打断计数器节奏
      if (win.is_running) {
        const serverVal = win.uptime_seconds || 0;
        if (Math.abs(windowsSeconds.value - serverVal) > 2) windowsSeconds.value = serverVal;
      }
      if (lnx.is_running) {
        const serverVal = lnx.uptime_seconds || 0;
        if (Math.abs(linuxSeconds.value - serverVal) > 2) linuxSeconds.value = serverVal;
      }
    } else {
      windowsCollector.value = {
        ...windowsCollector.value,
        is_running: statusData.is_running || false,
        port: statusData.port || 9999,
        events_received: statusData.events_received || 0,
        uptime_seconds: statusData.uptime_seconds || 0
      };
    }

    recentEvents.value = eventsData.events || [];
  } catch {
    ElMessage.error("获取采集器状态失败");
  }
}

async function handleStart(platform: "windows" | "linux") {
  try {
    const port = platform === "windows" ? configForm.port : 9998;
    await startCollector({
      platforms: [platform],
      configs: {
        [platform]: {
          host: configForm.host,
          port
        }
      },
      duration: configForm.duration
    });
    // 乐观更新：立即切换到运行状态，不等轮询
    if (platform === "windows") {
      windowsCollector.value = { ...windowsCollector.value, is_running: true };
      windowsSeconds.value = 0;
    } else {
      linuxCollector.value = { ...linuxCollector.value, is_running: true };
      linuxSeconds.value = 0;
    }
    ElMessage.success(`${platform === "windows" ? "Windows" : "Linux"} 采集器已启动`);
    await loadData();
    startPolling();
  } catch {
    ElMessage.error("启动采集器失败");
  }
}

async function handleStop(platform: "windows" | "linux") {
  try {
    await stopCollector({ platforms: [platform] });
    // 乐观更新：立即切换到停止状态
    if (platform === "windows") {
      windowsCollector.value = { ...windowsCollector.value, is_running: false };
    } else {
      linuxCollector.value = { ...linuxCollector.value, is_running: false };
    }
    ElMessage.warning(`${platform === "windows" ? "Windows" : "Linux"} 采集器已停止`);
    await loadData();
    stopPolling();
  } catch {
    ElMessage.error("停止采集器失败");
  }
}

// 微软标准 Well-Known SIDs 映射表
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

function applyConfig() {
  // 仅保存配置到本地表单，不启动采集
  shouldSyncConfigFromStatus.value = false;
  ElMessage.success("采集配置已保存，点击\"启动采集\"后生效");
}

function onConfigInput() {
  // 用户手动输入期间，暂停轮询状态对表单的回填，避免输入被覆盖。
  shouldSyncConfigFromStatus.value = false;
}

async function applyConfigToBackend() {
  try {
    const runningPlatforms: Array<"windows" | "linux"> = [];
    if (windowsCollector.value.is_running) runningPlatforms.push("windows");
    if (linuxCollector.value.is_running) runningPlatforms.push("linux");

    const targetPlatforms: Array<"windows" | "linux"> =
      runningPlatforms.length > 0 ? runningPlatforms : ["windows"];

    if (runningPlatforms.length > 0) {
      await stopCollector({ platforms: runningPlatforms });
    }

    const configs: {
      windows?: { host: string; port: number };
      linux?: { host: string; port: number };
    } = {};

    if (targetPlatforms.includes("windows")) {
      configs.windows = {
        host: configForm.host,
        port: configForm.port
      };
    }

    if (targetPlatforms.includes("linux")) {
      configs.linux = {
        host: configForm.host,
        port: 9998
      };
    }

    await startCollector({
      platforms: targetPlatforms,
      configs,
      duration: configForm.duration
    });

    shouldSyncConfigFromStatus.value = true;
    ElMessage.success("配置已应用并同步到后端");
    await loadData();
    startPolling();
  } catch {
    ElMessage.error("应用配置失败");
  }
}

function startPolling() {
  if (pollingTimer) return;
  pollingTimer = window.setInterval(loadData, 3000);
}

function stopPolling() {
  if (pollingTimer) {
    clearInterval(pollingTimer);
    pollingTimer = null;
  }
}

function startUptimeTimer() {
  if (uptimeTimer) return;
  uptimeTimer = window.setInterval(() => {
    if (windowsCollector.value.is_running) {
      windowsSeconds.value++;
      // 到达配置时长时立即拉取一次状态，不等下一个 3s 轮询周期
      if (configForm.duration > 0 && windowsSeconds.value >= configForm.duration) {
        loadData();
      }
    }
    if (linuxCollector.value.is_running) {
      linuxSeconds.value++;
      if (configForm.duration > 0 && linuxSeconds.value >= configForm.duration) {
        loadData();
      }
    }
  }, 1000);
}

function stopUptimeTimer() {
  if (uptimeTimer) {
    clearInterval(uptimeTimer);
    uptimeTimer = null;
  }
}

onMounted(() => {
  loadData();
  startPolling();
  startUptimeTimer();
});

onBeforeUnmount(() => {
  stopPolling();
  stopUptimeTimer();
});
</script>

<style scoped>
.page-wrap { display: flex; flex-direction: column; gap: 16px; }
.page-header { display: flex; justify-content: space-between; align-items: center; }
.page-title { font-size: 24px; font-weight: 700; color: #111827; }
.page-desc { margin-top: 4px; color: #6b7280; font-size: 13px; }
.collector-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.collector-status { display: flex; flex-direction: column; gap: 12px; margin-bottom: 16px; }
.status-row { display: flex; justify-content: space-between; align-items: center; font-size: 14px; }
.status-row .label { color: #6b7280; }
.status-row .value { font-weight: 600; color: #111827; }
.collector-actions { display: flex; gap: 10px; }
.config-form { display: flex; flex-wrap: wrap; gap: 16px; align-items: center; }
.config-hint { margin-left: 8px; color: #9ca3af; font-size: 12px; }
@media (max-width: 1200px) { .collector-grid { grid-template-columns: 1fr; } }
</style>
