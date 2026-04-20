<template>
  <SecurityCard title="AI 安全助手">
    <template #extra>
      <el-tag :type="llmStatus.available ? 'success' : 'danger'" size="small">
        {{ llmStatus.available ? '在线' : '离线' }}
      </el-tag>
      <span v-if="llmStatus.model" class="ml-2">模型: {{ llmStatus.model }}</span>
      <span v-if="llmStatus.latencyMs" class="ml-2">延迟: {{ llmStatus.latencyMs }}ms</span>
    </template>

    <div class="llm-layout">
      <aside class="llm-sidebar">
        <QuickActions
          :recent-alerts="recentAlerts"
          :selected-alert-id="selectedAlert?.alert_id"
          :llm-status="llmStatus"
          :checking="checkingHealth"
          @select-alert="handleSelectAlert"
          @quick-action="handleQuickAction"
          @check-health="() => checkHealth(true)"
        />
      </aside>

      <main class="llm-main">
        <div class="chat-container" ref="chatContainerRef">
          <div v-if="messages.length === 0" class="welcome-tip">
            <el-empty description="请选择告警或输入问题开始分析" :image-size="80" />
          </div>
          <ChatMessage
            v-for="(msg, index) in messages"
            :key="index"
            :content="msg.content"
            :is-user="msg.role === 'user'"
            :time="msg.time"
          />
          <div v-if="loading" class="loading-tip">
            <el-icon class="is-loading"><Loading /></el-icon>
            <span>AI 思考中...</span>
          </div>
        </div>

        <div class="input-area">
          <el-input
            v-model="inputQuestion"
            type="textarea"
            :rows="2"
            placeholder="输入问题..."
            :disabled="loading"
            @keydown.enter.ctrl="sendMessage"
          />
          <el-button
            type="primary"
            :loading="loading"
            :disabled="!inputQuestion.trim()"
            @click="sendMessage"
          >
            发送
          </el-button>
        </div>
      </main>
    </div>
  </SecurityCard>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted, nextTick } from "vue";
import { ElMessage } from "element-plus";
import { Loading } from "@element-plus/icons-vue";
import {
  fetchAlerts,
  checkLLMHealth,
  llmExplain,
  llmResponsePlan,
  llmResponsePlanWithScript,
  llmExecutiveSummary,
  llmMitreMap,
  llmChat,
  type LLMExplainParams,
  type ChatMessage as ApiChatMessage
} from "@/api/security";
import QuickActions from "./QuickActions.vue";
import ChatMessage from "./ChatMessage.vue";
import SecurityCard from "../components/SecurityCard.vue";

interface Alert {
  alert_id: string;
  threat_type: string;
  severity: string;
  matched_labels?: string[];
}

interface Message {
  role: "user" | "assistant";
  content: string;
  time: string;
}

const recentAlerts = ref<Alert[]>([]);
const selectedAlert = ref<Alert | null>(null);
const messages = ref<Message[]>([]);
const inputQuestion = ref("");
const loading = ref(false);
const chatContainerRef = ref<HTMLElement>();
const checkingHealth = ref(false);

const llmStatus = ref<{
  available: boolean;
  model: string;
  latencyMs: number;
}>({
  available: true,
  model: "baronllm",
  latencyMs: 0
});

let healthPollTimer: ReturnType<typeof setInterval> | null = null;

async function loadRecentAlerts() {
  try {
    const result = await fetchAlerts({ page_size: 10 });
    recentAlerts.value = result.alerts;
  } catch (err) {
    console.error("加载告警失败", err);
  }
}

async function checkHealth(showMsg = false) {
  checkingHealth.value = true;
  try {
    const status = await checkLLMHealth();
    llmStatus.value = {
      available: status.available ?? true,
      model: status.model || "baronllm",
      latencyMs: status.latency_ms ?? 0
    };
    if (showMsg) {
      ElMessage.success("LLM 连接正常");
    }
  } catch {
    llmStatus.value.available = false;
    if (showMsg) {
      ElMessage.error("LLM 连接失败");
    }
  } finally {
    checkingHealth.value = false;
  }
}

function startHealthPolling() {
  stopHealthPolling();
  checkHealth(false);
  healthPollTimer = setInterval(() => {
    checkHealth(false);
  }, 30000);
}

function stopHealthPolling() {
  if (healthPollTimer) {
    clearInterval(healthPollTimer);
    healthPollTimer = null;
  }
}

function handleSelectAlert(alert: Alert) {
  selectedAlert.value = alert;
  inputQuestion.value = `请分析告警 ${alert.alert_id} 的威胁：${alert.threat_type}`;
}

async function handleQuickAction(action: string) {
  if (!selectedAlert.value) {
    ElMessage.warning("请先选择一个告警");
    return;
  }

  const params: LLMExplainParams = {
    alert_id: selectedAlert.value.alert_id,
    scenario: selectedAlert.value.threat_type,
    matched_labels: selectedAlert.value.matched_labels,
    severity: selectedAlert.value.severity
  };

  const actionLabels: Record<string, string> = {
    threat_explain: "威胁解读",
    response_plan: "应急方案（含处置脚本）",
    executive_summary: "高管摘要",
    mitre_map: "ATT&CK映射"
  };

  messages.value.push({
    role: "user",
    content: `请为告警【${selectedAlert.value.threat_type}】生成${actionLabels[action] || action}`,
    time: new Date().toISOString()
  });

  loading.value = true;
  scrollToBottom();

  try {
    let content = "";
    switch (action) {
      case "threat_explain":
        content = await llmExplain(params);
        break;
      case "response_plan":
        // 调用一体化接口：案例处置意见 + 自动化处置脚本
        content = await llmResponsePlanWithScript({
          scenario: selectedAlert.value.threat_type,
          severity: selectedAlert.value.severity,
          matched_labels: selectedAlert.value.matched_labels || []
        });
        break;
      case "executive_summary":
        content = await llmExecutiveSummary(params);
        break;
      case "mitre_map":
        const mitre = await llmMitreMap(params);
        content = JSON.stringify(mitre, null, 2);
        break;
    }
    messages.value.push({
      role: "assistant",
      content: content || "未获取到有效响应",
      time: new Date().toISOString()
    });
  } catch (err) {
    ElMessage.error("请求失败，请重试");
    messages.value.push({
      role: "assistant",
      content: "抱歉，处理您的请求时发生错误。",
      time: new Date().toISOString()
    });
  } finally {
    loading.value = false;
    scrollToBottom();
  }
}

async function sendMessage() {
  if (!inputQuestion.value.trim() || loading.value) return;

  const question = inputQuestion.value.trim();
  inputQuestion.value = "";

  messages.value.push({
    role: "user",
    content: question,
    time: new Date().toISOString()
  });

  loading.value = true;
  scrollToBottom();

  try {
    // 把最近 10 条历史传给后端，实现多轮对话
    const history: ApiChatMessage[] = messages.value
      .slice(-11, -1)
      .map(m => ({ role: m.role, content: m.content }));

    const alertCtx = selectedAlert.value
      ? {
          alert_id: selectedAlert.value.alert_id,
          threat_type: selectedAlert.value.threat_type,
          severity: selectedAlert.value.severity
        }
      : null;

    const reply = await llmChat({ question, history, alert_context: alertCtx });
    messages.value.push({
      role: "assistant",
      content: reply || "未获取到有效响应",
      time: new Date().toISOString()
    });
  } catch {
    ElMessage.error("请求失败，请重试");
    messages.value.push({
      role: "assistant",
      content: "抱歉，处理您的请求时发生错误。",
      time: new Date().toISOString()
    });
  } finally {
    loading.value = false;
    scrollToBottom();
  }
}

function scrollToBottom() {
  nextTick(() => {
    if (chatContainerRef.value) {
      chatContainerRef.value.scrollTop = chatContainerRef.value.scrollHeight;
    }
  });
}

onMounted(() => {
  loadRecentAlerts();
  startHealthPolling();
});

onUnmounted(() => {
  stopHealthPolling();
});
</script>

<style scoped>
.ml-2 {
  margin-left: 8px;
}
.llm-layout {
  display: flex;
  flex: 1;
  overflow: hidden;
  margin: -16px -18px -18px -18px;
  height: calc(100vh - 190px);
  border-radius: 0 0 16px 16px;
}
.llm-sidebar {
  width: 280px;
  border-right: 1px solid #e5e7eb;
  overflow: hidden;
  display: flex;
  flex-direction: column;
}
.llm-main {
  flex: 1;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.chat-container {
  flex: 1;
  overflow-y: auto;
  padding: 20px;
}
.welcome-tip {
  display: flex;
  justify-content: center;
  align-items: center;
  height: 100%;
}
.loading-tip {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 20px;
  color: #6b7280;
}
.input-area {
  display: flex;
  gap: 12px;
  padding: 16px 20px;
  border-top: 1px solid #e5e7eb;
  background: #f9fafb;
  margin-top: auto;
}
.input-area .el-textarea {
  flex: 1;
}
</style>
