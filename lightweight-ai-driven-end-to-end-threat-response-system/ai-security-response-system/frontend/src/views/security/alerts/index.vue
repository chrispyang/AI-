<template>
  <div class="page-wrap">
    <div class="page-header">
      <div>
        <div class="page-title">告警列表</div>
        <div class="page-desc">左侧表格 + 右侧分析详情，先做浅色版本。</div>
      </div>
    </div>

    <div class="alert-layout">
      <SecurityCard title="告警列表">
        <template #extra>
          <div class="toolbar">
            <el-select v-model="filters.time" placeholder="时间范围" clearable>
              <el-option label="近24小时" value="24h" />
              <el-option label="近7天" value="7d" />
            </el-select>
            <el-select v-model="filters.severity" placeholder="严重度" clearable>
              <el-option label="严重" value="critical" />
              <el-option label="高危" value="high" />
              <el-option label="中危" value="medium" />
              <el-option label="低危" value="low" />
            </el-select>
            <el-select v-model="filters.status" placeholder="状态" clearable>
              <el-option label="待处理" value="pending" />
              <el-option label="处理中" value="processing" />
              <el-option label="成功" value="resolved" />
              <el-option label="失败" value="failed" />
            </el-select>
            <el-input v-model="filters.keyword" placeholder="搜索告警" clearable style="width: 220px" />
          </div>
        </template>

        <el-table :data="filteredAlerts" highlight-current-row @current-change="onCurrentChange">
          <el-table-column prop="id" label="告警ID" width="100" />
          <el-table-column prop="timestamp" label="时间" min-width="150" />
          <el-table-column label="等级" width="90">
            <template #default="scope">
              <SeverityTag :value="scope.row.severity" />
            </template>
          </el-table-column>
          <el-table-column prop="host" label="受影响主机" min-width="120" />
          <el-table-column prop="title" label="告警类型" min-width="140" />
          <el-table-column prop="source" label="来源" width="100" />
          <el-table-column label="状态" width="90">
            <template #default="scope">
              <StatusTag :value="scope.row.status" />
            </template>
          </el-table-column>
          <el-table-column label="操作" width="180" fixed="right">
            <template #default="scope">
              <el-space>
                <el-button size="small" type="primary" link @click="approve(scope.row)">通过</el-button>
                <el-button size="small" type="danger" link @click="reject(scope.row)">驳回</el-button>
                <el-button size="small" link @click="currentAlert = scope.row">详情</el-button>
              </el-space>
            </template>
          </el-table-column>
        </el-table>
      </SecurityCard>

      <SecurityCard title="AI分析详情">
        <div v-if="currentAlert" class="detail-panel">
          <div class="detail-item"><span>主体信息</span></div>
          <div class="kv"><span>ID</span><b>{{ currentAlert.id }}</b></div>
          <div class="kv"><span>时间</span><b>{{ currentAlert.timestamp }}</b></div>
          <div class="kv"><span>主机</span><b>{{ currentAlert.host }}</b></div>
          <div class="section">
            <div class="section-title">AI 分析</div>
            <p>{{ currentAlert.ai_summary || '暂无 AI 分析结果，后续可直接接入 ai_agent 返回的 summary。' }}</p>
          </div>
          <div class="section">
            <div class="section-title">威胁画像</div>
            <div class="kv"><span>攻击 IP</span><b>{{ currentAlert.attacker_ip || '-' }}</b></div>
            <div class="kv"><span>工具</span><b>{{ currentAlert.attacker_tool || '-' }}</b></div>
            <div class="kv"><span>用户</span><b>{{ currentAlert.user || '-' }}</b></div>
          </div>
          <div class="section">
            <div class="section-title">攻击链</div>
            <div class="timeline">
              <div v-for="(item, index) in currentAlert.timeline || []" :key="index" class="timeline-item">
                <div class="timeline-dot" />
                <div>
                  <div class="timeline-label">{{ item.label }}</div>
                  <div class="timeline-value">{{ item.value }}</div>
                </div>
              </div>
            </div>
          </div>
          <div class="section">
            <div class="section-title">关联日志</div>
            <el-table :data="currentAlert.related_events || []" size="small" max-height="180">
              <el-table-column prop="timestamp" label="时间" min-width="140" />
              <el-table-column prop="event_type" label="类型" min-width="120" />
              <el-table-column prop="hostname" label="来源" min-width="100" />
            </el-table>
          </div>
          <div class="section">
            <div class="section-title">响应建议</div>
            <ul class="recommend-list">
              <li v-for="(item, index) in currentAlert.recommendations || []" :key="index">{{ item }}</li>
            </ul>
            <el-space>
              <el-button type="primary" @click="createActionFromAlert">创建处置行动</el-button>
              <el-button @click="approve(currentAlert)">标记成功</el-button>
              <el-button type="danger" plain @click="reject(currentAlert)">标记失败</el-button>
            </el-space>
          </div>
        </div>
      </SecurityCard>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { createAction, fetchAlerts, mockAlerts, updateAlert, type Alert } from "@/api/security";
import SecurityCard from "../components/SecurityCard.vue";
import SeverityTag from "../components/SeverityTag.vue";
import StatusTag from "../components/StatusTag.vue";

const alerts = ref<Alert[]>([]);
const currentAlert = ref<Alert | null>(null);
const filters = ref({ time: "", severity: "", status: "", keyword: "" });

const filteredAlerts = computed(() =>
  alerts.value.filter(item => {
    const matchedSeverity = !filters.value.severity || item.severity === filters.value.severity;
    const matchedStatus = !filters.value.status || item.status === filters.value.status;
    const kw = filters.value.keyword.trim().toLowerCase();
    const matchedKeyword = !kw || [item.title, item.host, item.rule_name, String(item.id)].join(" ").toLowerCase().includes(kw);
    return matchedSeverity && matchedStatus && matchedKeyword;
  })
);

function onCurrentChange(row: Alert) {
  currentAlert.value = row;
}

async function loadData() {
  alerts.value = await fetchAlerts().catch(() => mockAlerts);
  currentAlert.value = alerts.value[0] || null;
}

async function approve(row: Alert) {
  row.status = "resolved";
  await updateAlert({ id: row.id, status: row.status }).catch(() => null);
  ElMessage.success(`告警 ${row.id} 已标记为成功`);
}

async function reject(row: Alert) {
  row.status = "failed";
  await updateAlert({ id: row.id, status: row.status }).catch(() => null);
  ElMessage.warning(`告警 ${row.id} 已标记为失败`);
}

async function createActionFromAlert() {
  if (!currentAlert.value) return;
  await createAction({ alert_id: currentAlert.value.id, action_type: "隔离主机", target: currentAlert.value.host, suggestion: currentAlert.value.recommendations?.[0] || "隔离主机" }).catch(() => null);
  ElMessage.success("已创建行动，请到行动管理页审批");
}

onMounted(loadData);
</script>

<style scoped>
.page-wrap { display: flex; flex-direction: column; gap: 16px; }
.page-title { font-size: 24px; font-weight: 700; color: #111827; }
.page-desc { margin-top: 4px; color: #6b7280; font-size: 13px; }
.alert-layout { display: grid; grid-template-columns: 1.9fr 1fr; gap: 16px; align-items: start; }
.toolbar { display: flex; gap: 10px; }
.detail-panel { display: flex; flex-direction: column; gap: 12px; }
.kv { display: flex; justify-content: space-between; font-size: 13px; color: #4b5563; }
.kv b { color: #111827; font-weight: 600; }
.section { padding: 12px; border: 1px solid var(--el-border-color-light); border-radius: 12px; background: #fafafa; }
.section-title { margin-bottom: 8px; font-size: 14px; font-weight: 600; color: #111827; }
.timeline { display: flex; flex-direction: column; gap: 10px; }
.timeline-item { display: flex; align-items: flex-start; gap: 10px; }
.timeline-dot { width: 10px; height: 10px; margin-top: 4px; border-radius: 999px; background: var(--el-color-primary); }
.timeline-label { font-size: 13px; font-weight: 600; color: #111827; }
.timeline-value { font-size: 12px; color: #6b7280; }
.recommend-list { padding-left: 18px; color: #374151; }
@media (max-width: 1200px) { .alert-layout { grid-template-columns: 1fr; } }
</style>
