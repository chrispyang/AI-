<template>
  <div class="quick-actions">
    <div class="action-section alerts-section">
      <div class="section-title">最近告警</div>
      <div class="alert-list" v-if="recentAlerts.length > 0">
        <div 
          v-for="alert in recentAlerts" 
          :key="alert.alert_id" 
          class="alert-item"
          :class="{ active: selectedAlertId === alert.alert_id }"
          @click="selectAlert(alert)"
        >
          <span class="alert-title">{{ truncate(alert.threat_type, 18) }}</span>
          <SeverityTag :value="alert.severity" />
        </div>
      </div>
      <el-empty v-else description="暂无告警" :image-size="60" />
    </div>

    <div class="action-section">
      <div class="section-title">快捷指令</div>
      <div class="quick-btns">
        <el-button 
          v-for="action in quickActions" 
          :key="action.key"
          size="small" 
          :type="action.type"
          :disabled="!selectedAlertId && !customQuestion"
          @click="emit('quickAction', action.key)"
        >
          {{ action.label }}
        </el-button>
      </div>
    </div>

    <div class="action-section llm-status">
      <div class="section-title">LLM 状态</div>
      <div class="status-info">
        <div class="status-row">
          <span class="label">模型:</span>
          <span class="value">{{ llmStatus.model || '-' }}</span>
        </div>
        <div class="status-row">
          <span class="label">延迟:</span>
          <span class="value">{{ llmStatus.latencyMs ? `${llmStatus.latencyMs}ms` : '-' }}</span>
        </div>
        <div class="status-row">
          <span class="label">状态:</span>
          <el-tag :type="llmStatus.available ? 'success' : 'danger'" size="small">
            {{ llmStatus.available ? '在线' : '离线' }}
          </el-tag>
        </div>
      </div>
      <el-button size="small" @click="emit('checkHealth')" :loading="checking">
        检测连通性
      </el-button>
    </div>
  </div>
</template>

<script setup lang="ts">
import SeverityTag from "../components/SeverityTag.vue";

interface Alert {
  alert_id: string;
  threat_type: string;
  severity: string;
}

interface Props {
  recentAlerts?: Alert[];
  selectedAlertId?: string;
  customQuestion?: string;
  llmStatus?: {
    available?: boolean;
    model?: string;
    latencyMs?: number;
  };
  checking?: boolean;
}

withDefaults(defineProps<Props>(), {
  recentAlerts: () => [],
  selectedAlertId: "",
  customQuestion: "",
  llmStatus: () => ({ available: true, model: "baronllm", latencyMs: 0 }),
  checking: false
});

const emit = defineEmits<{
  selectAlert: [alert: Alert];
  quickAction: [action: string];
  checkHealth: [];
}>();

const quickActions = [
  { key: "threat_explain", label: "威胁解读", type: "primary" },
  { key: "response_plan", label: "应急方案", type: "danger" },
  { key: "executive_summary", label: "高管摘要", type: "warning" },
  { key: "mitre_map", label: "ATT&CK映射", type: "info" }
] as const;

function truncate(str: string, len: number): string {
  return str.length > len ? str.slice(0, len) + ".." : str;
}

function selectAlert(alert: Alert) {
  emit("selectAlert", alert);
}
</script>

<style scoped>
.quick-actions {
  display: flex;
  flex-direction: column;
  height: 100%;
  padding: 16px;
  background: #fafafa;
  /* border-radius: 0 0 0 16px; */
  overflow: hidden;
}
.alerts-section {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.alert-list {
  flex: 1;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 8px;
  /* 为了给自定义滚动条留出一点呼吸空间，可以加一点右侧内边距 */
  padding-right: 6px; 
  margin-right: -6px;
}

/* 🌟 追加自定义滚动条样式 */
.alert-list::-webkit-scrollbar {
  width: 6px;
}
.alert-list::-webkit-scrollbar-thumb {
  background: var(--el-border-color-darker);
  border-radius: 4px;
}
.alert-list::-webkit-scrollbar-track {
  background: transparent;
}
.action-section {
  background: white;
  border-radius: 8px;
  padding: 12px;
  border: 1px solid #e5e7eb;
  flex-shrink: 0;
}
.action-section.llm-status {
  margin-top: 12px;
}
.quick-actions > .action-section:nth-child(2) {
  margin-top: 12px;
}
.section-title {
  font-size: 13px;
  font-weight: 600;
  color: #374151;
  margin-bottom: 12px;
}
.alert-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 8px 10px;
  border-radius: 6px;
  cursor: pointer;
  transition: all 0.2s;
  background: #f9fafb;
}
.alert-item:hover {
  background: #f3f4f6;
}
.alert-item.active {
  background: #eff6ff;
  border-color: #3b82f6;
}
.alert-title {
  font-size: 12px;
  color: #4b5563;
}
.quick-btns {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 8px;
}
.quick-btns .el-button {
  width: 100%;
  height: 32px;
  margin-left: 0 !important;
}
.quick-btns .el-button + .el-button {
  margin-left: 0 !important;
}
.llm-status .status-info {
  margin-bottom: 12px;
}
.status-row {
  display: flex;
  justify-content: space-between;
  font-size: 12px;
  padding: 4px 0;
}
.status-row .label {
  color: #6b7280;
}
.status-row .value {
  color: #111827;
  font-weight: 500;
}
</style>
