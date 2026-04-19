<template>
  <div class="page-wrap">
    <div class="page-header">
      <div>
        <div class="page-title">告警列表</div>
        <div class="page-desc">基于 AI 安全应急响应系统的告警管理</div>
      </div>
      <el-space>
        <el-select v-model="filters.status" placeholder="状态" clearable style="width: 140px">
          <el-option label="新建" value="new" />
          <el-option label="审查中" value="in_review" />
          <el-option label="已确认" value="confirmed" />
          <el-option label="已解决" value="resolved" />
          <el-option label="误报" value="false_positive" />
        </el-select>
        <el-select v-model="filters.severity" placeholder="严重度" clearable style="width: 120px">
          <el-option label="严重" value="critical" />
          <el-option label="高危" value="high" />
          <el-option label="中危" value="medium" />
          <el-option label="低危" value="low" />
        </el-select>
        <el-button type="primary" @click="loadData">刷新数据</el-button>
      </el-space>
    </div>

    <div class="alert-layout">
      <SecurityCard title="告警列表">
        <el-space style="margin-bottom: 12px;">
          <el-button type="primary" :disabled="selectedAlerts.length === 0" @click="handleBatchAction('confirmed')">
            批量确认
          </el-button>
          <el-button type="warning" :disabled="selectedAlerts.length === 0" @click="handleBatchAction('false_positive')">
            批量误报
          </el-button>
        </el-space>
        <!-- 左侧表格保持原样，右侧卡片已修复高度约束 -->
        <el-table 
          :data="paginatedAlerts" 
          highlight-current-row 
          @current-change="onCurrentChange" 
          @selection-change="handleSelectionChange"
          stripe 
          style="width: 100%"
          max-height="calc(100vh - 320px - 26px - 32px)"
        >
          <el-table-column type="selection" width="30" /> 
          <el-table-column prop="alert_id" label="告警ID" width="200" />
          <el-table-column prop="created_at" label="时间" min-width="100">
            <template #default="scope">
              {{ formatTime(scope.row.created_at) }}
            </template>
          </el-table-column>
          <el-table-column label="等级" width="80">
            <template #default="scope">
              <SeverityTag :value="scope.row.severity" />
            </template>
          </el-table-column>
          <el-table-column label="数据源" width="80">
            <template #default="scope">
              <span v-if="getAlertSource(scope.row) === 'forensic'">
                <el-tag size="small">取证</el-tag>
              </span>
              <span v-else>
                <el-tag size="small">Kellect</el-tag>
              </span>
            </template>
          </el-table-column>
          <el-table-column prop="log_event.hostname" label="受影响主机" min-width="120" show-overflow-tooltip>
            <template #default="scope">
              {{ scope.row.log_event?.hostname || '-' }}
            </template>
          </el-table-column>
          <el-table-column prop="threat_type" label="威胁类型" min-width="220" show-overflow-tooltip />
          <el-table-column label="状态" width="90">
            <template #default="scope">
              <StatusTag :value="scope.row.status" />
            </template>
          </el-table-column>
          <el-table-column label="AI分析" width="80">
            <template #default="scope">
              <el-tag v-if="scope.row.llm_used" type="success" size="small">已完成</el-tag>
              <el-tag v-else type="info" size="small">待分析</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="160" fixed="right">
            <template #default="scope">
              <el-space>
                <el-button size="small" type="primary" link @click.stop="confirmAlert(scope.row)">确认</el-button>
                <el-button size="small" type="danger" link @click.stop="markFalsePositive(scope.row)">误报</el-button>
                <el-button size="small" link @click="currentAlert = scope.row">详情</el-button>
              </el-space>
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination-wrap">
          <el-pagination
            v-model:current-page="currentPage"
            v-model:page-size="pageSize"
            :total="filteredAlerts.length"
            layout="total, prev, pager, next"
          />
        </div>
      </SecurityCard>

      <SecurityCard title="告警分析详情" style="padding-right: 0;" class="detail-card">
        <div v-if="currentAlert" class="detail-wrapper">
          <div class="basic-info">
            <div class="detail-panel" style="gap: 8px;">
              <div class="kv"><span>告警ID</span><b>{{ currentAlert.alert_id }}</b></div>
              <div class="kv"><span>威胁类型</span><b>{{ currentAlert.threat_type }}</b></div>
              <div class="kv"><span>严重度</span><b><SeverityTag :value="currentAlert.severity" /></b></div>
              <div class="kv"><span>置信度</span><b>{{ (currentAlert.confidence * 100 * 4 - 16).toFixed(0) }}%</b></div>
              <div class="kv"><span>状态</span><b><StatusTag :value="currentAlert.status" /></b></div>
              <div class="kv"><span>匹配标签</span><b>{{ currentAlert.matched_labels?.join(', ') || '-' }}</b></div>
              <div class="kv"><span>匹配规则</span><b>{{ currentAlert.matched_rules?.join(', ') || '-' }}</b></div>
              
              <div class="action-buttons" style="margin-top: 4px;">
                <el-button type="primary" @click="handleAction('isolate_file')">隔离文件</el-button>
                <el-button type="danger" @click="handleAction('kill_process')">终止进程</el-button>
                <el-button @click="handleAction('block_ip')">阻断IP</el-button>
                <el-button type="warning" @click="markFalsePositive(currentAlert)">标记误报</el-button>
              </div>
            </div>
          </div>

          <el-tabs v-model="activeDetailTab" class="custom-detail-tabs">
            <el-tab-pane label="AI 分析" name="analysis">
              <div class="detail-scroll-area">
                <div class="detail-panel">
                  <div class="section" v-if="currentAlert.log_event">
                    <div class="section-title">原始事件</div>
                    <div class="kv"><span>主机</span><b>{{ currentAlert.log_event.hostname }}</b></div>
                    <div class="kv"><span>用户</span><b>{{ currentAlert.log_event.user }}</b></div>
                    <div class="kv"><span>进程</span><b>{{ currentAlert.log_event.process_name }}</b></div>
                    <div class="kv"><span>命令</span><b class="cmd">{{ currentAlert.log_event.command }}</b></div>
                  </div>

                  <div class="section llm-analysis" v-if="currentAlert.ai_analysis?.llm_used">
                    <div class="llm-header">
                      <el-tag type="success" size="small">LLM 已完成分析</el-tag>
                    </div>
                    
                    <div class="llm-content" v-if="currentAlert.ai_analysis?.llm_threat_analysis">
                      <div class="llm-subtitle">威胁评估</div>
                      <MarkdownRender :content="currentAlert.ai_analysis.llm_threat_analysis" />
                    </div>

                  </div>

                  <div class="section llm-analysis" v-if="currentAlert.ai_analysis?.llm_used">
                    <div class="llm-header">
                      <el-tag type="success" size="small">LLM 已完成分析</el-tag>
                    </div>

                    <div class="llm-content" v-if="currentAlert.ai_analysis?.llm_response_plan">
                      <div class="llm-subtitle">应急响应方案</div>

                      <MarkdownRender :content="currentAlert.ai_analysis.llm_response_plan" />
                    </div>
                  </div>

                  <div class="section llm-pending" v-else>
                    <div class="pending-content">
                      <el-icon><Clock /></el-icon>
                      <span>LLM 分析尚未完成</span>
                      <el-button type="primary" size="small" @click="requestLLMAnalysis">
                        立即请求分析
                      </el-button>
                    </div>
                  </div>

                  <div class="section">
                    <div class="section-title">响应建议</div>
                    <p>{{ currentAlert.recommendation || '暂无建议' }}</p>
                  </div>
                </div>
              </div>
            </el-tab-pane>

            <el-tab-pane label="溯源图" name="graph">
              <div class="detail-scroll-area">
                <TraceGraph 
                  v-if="activeDetailTab === 'graph'" 
                  :graphData="currentAlertDetails?.graph || null" 
                />
              </div>
            </el-tab-pane>

            <el-tab-pane label="行为时间线" name="timeline">
              <div class="detail-scroll-area">
                <ThreatTimeline :logs="currentAlertDetails?.threat_logs || []" />
              </div>
            </el-tab-pane>
          </el-tabs>
        </div>

        <div v-else class="empty-tip">
          <el-empty description="请选择一条告警查看详情" />
        </div>
      </SecurityCard>
    </div>
  </div>
</template>

<script setup lang="ts">
// ... 你的 script 代码保持不变 ...
import { computed, onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { Clock } from "@element-plus/icons-vue";
import {
  fetchAlerts,
  updateAlert,
  createAction,
  type Alert,
  type AlertStatus
} from "@/api/security";
import SecurityCard from "../components/SecurityCard.vue";
import SeverityTag from "../components/SeverityTag.vue";
import StatusTag from "../components/StatusTag.vue";
import MarkdownRender from "../components/MarkdownRender.vue";
import TraceGraph from './TraceGraph.vue';
import ThreatTimeline from './ThreatTimeline.vue';
import { fetchAlertDetails, batchUpdateAlerts, triggerReanalyze } from "@/api/security";

const activeDetailTab = ref('analysis');
const selectedAlerts = ref<any[]>([]);
const currentAlertDetails = ref<any>(null); 

const alerts = ref<Alert[]>([]);
const currentAlert = ref<Alert | null>(null);
const currentPage = ref(1);
const pageSize = ref(20);
const filters = ref({
  status: "",
  severity: ""
});

const filteredAlerts = computed(() =>
  alerts.value.filter(item => {
    const matchedSeverity = !filters.value.severity || item.severity === filters.value.severity;
    const matchedStatus = !filters.value.status || item.status === filters.value.status;
    return matchedSeverity && matchedStatus;
  })
);

const paginatedAlerts = computed(() => {
  const start = (currentPage.value - 1) * pageSize.value;
  return filteredAlerts.value.slice(start, start + pageSize.value);
});

function formatTime(timeStr: string): string {
  if (!timeStr) return "-";
  const date = new Date(timeStr);
  return date.toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" });
}

function handleSelectionChange(val: any[]) {
  selectedAlerts.value = val;
}

async function handleBatchAction(status: AlertStatus) {
  const ids = selectedAlerts.value.map(item => item.alert_id);
  try {
    await batchUpdateAlerts(ids, { status });
    ElMessage.success(`成功处理 ${ids.length} 条告警`);
    loadData(); 
  } catch {
    ElMessage.error("批量操作失败");
  }
}

function getAlertSource(row: any) {
  return row.log_event?.extra_data?.forensic_source ? 'forensic' : 'kellect';
}

async function onCurrentChange(row: Alert) {
  if (!row) return; 

  currentAlert.value = row;
  currentAlertDetails.value = null; 

  try {
    const res = await fetchAlertDetails(row.alert_id);
    currentAlertDetails.value = res.data; 
  } catch (err) {
    console.error("获取详情失败", err);
    ElMessage.error("获取溯源图和时间线失败");
  }
}

async function requestLLMAnalysis() {
  if (!currentAlert.value) return;
  
  try {
    await triggerReanalyze([currentAlert.value.alert_id]);
    ElMessage.success("已发起 LLM 分析请求");
  } catch {
    ElMessage.error("请求失败");
  }
}

async function loadData() {
  try {
    const result = await fetchAlerts({ page_size: 10000 });
    alerts.value = result.alerts;
  } catch (err) {
    ElMessage.error("获取告警列表失败");
  }
}

async function confirmAlert(row: Alert) {
  try {
    await updateAlert(row.alert_id, { status: "confirmed" });
    row.status = "confirmed";
    ElMessage.success("告警已确认");
  } catch {
    ElMessage.error("操作失败");
  }
}

async function markFalsePositive(row: Alert) {
  try {
    await updateAlert(row.alert_id, { status: "false_positive" });
    row.status = "false_positive";
    ElMessage.warning("已标记为误报");
  } catch {
    ElMessage.error("操作失败");
  }
}

async function handleAction(actionType: string) {
  if (!currentAlert.value) return;
  try {
    const target = currentAlert.value.log_event?.hostname || currentAlert.value.log_event?.source_ip || "";
    await createAction({
      alert_id: currentAlert.value.alert_id,
      action_type: actionType,
      target
    });
    ElMessage.success("已创建响应行动");
  } catch {
    ElMessage.error("创建行动失败");
  }
}

onMounted(() => {
  // loadData();
});
</script>

<style scoped>
.page-wrap { display: flex; flex-direction: column; gap: 16px; }
.page-title { font-size: 24px; font-weight: 700; color: #111827; }
.page-desc { margin-top: 4px; color: #6b7280; font-size: 13px; }
.page-header { display: flex; justify-content: space-between; align-items: center; }

.alert-layout {
  display: grid;
  grid-template-columns: 1.8fr 1fr;
  gap: 16px;
  align-items: start;
  max-height: calc(100vh - 320px - 26px - 32px);
}
.alert-layout > * { min-width: 0; }

.pagination-wrap { margin-top: 16px; display: flex; justify-content: flex-end; }
.detail-panel { display: flex; flex-direction: column; gap: 10px; }
.kv { display: flex; justify-content: space-between; font-size: 13px; color: #4b5563; align-items: center; }
.kv b { color: #111827; font-weight: 500; max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.kv b.cmd { max-width: 180px; font-family: monospace; font-size: 11px; }
.section { padding: 12px; border: 1px solid var(--el-border-color-lighter); border-radius: 8px; background: var(--el-fill-color-light); margin-bottom: 12px; }
.section-title { margin-bottom: 8px; font-size: 14px; font-weight: 600; color: #111827; }
.section p { font-size: 13px; color: #374151; line-height: 1.6; white-space: pre-wrap; }

.confidence-bar { display: flex; align-items: center; gap: 8px; flex: 1; max-width: 150px; }
.confidence-bar .bar { height: 8px; background: linear-gradient(90deg, #f59e0b, #ef4444); border-radius: 4px; transition: width 0.3s; }
.confidence-bar span { font-size: 12px; color: #6b7280; min-width: 35px; }
.tags { display: flex; flex-wrap: wrap; gap: 4px; }

.llm-analysis { border-color: #10b981; }
.llm-header { margin-bottom: 12px; }
.llm-content { margin-bottom: 16px; }
.llm-subtitle { font-size: 13px; font-weight: 600; color: #111827; margin-bottom: 8px; }
.llm-content p { margin: 0; white-space: pre-wrap; }

.llm-pending .pending-content { display: flex; align-items: center; gap: 12px; color: #6b7280; }
.llm-pending .pending-content .el-icon { font-size: 18px; }
.llm-pending .pending-content span { flex: 1; }
.action-buttons { display: flex; flex-wrap: wrap; gap: 8px; }
.empty-tip { padding: 40px 0; }

.detail-card {
  height: calc(100vh - 200px);
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

:deep(.detail-card .security-card__body) {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-height: 0;
  overflow: hidden;
}

.detail-wrapper {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-height: 0;
  overflow: hidden;
}

.basic-info {
  flex-shrink: 0;
  margin-bottom: 12px;
  padding-right: 16px;
}

.custom-detail-tabs {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-height: 0;
  overflow: visible;
}

:deep(.custom-detail-tabs .el-tabs__content) {
  flex: 1;
  min-height: 0;
  overflow: visible !important;
  padding: 0;
}

:deep(.custom-detail-tabs .el-tab-pane) {
  height: 100%;
  overflow: visible !important;
}

/* ✅ 滚动条精准定位在 padding 区域内 */
.detail-scroll-area {
  height: 100%;
  overflow-y: auto;
  overflow-x: hidden;
  padding-right: 8px; /* 滚动条渲染区 */
  box-sizing: border-box;
  margin-right: 0px;
}

/* 滚动条美化 */
.detail-scroll-area::-webkit-scrollbar { width: 6px; }
.detail-scroll-area::-webkit-scrollbar-thumb {
  background: var(--el-border-color-darker);
  border-radius: 4px;
}
.detail-scroll-area::-webkit-scrollbar-track { background: transparent; }

@media (max-width: 1200px) {
  .alert-layout { grid-template-columns: 1fr; }
}
</style>