<template>
  <div class="page-wrap">
    <div class="page-header">
      <div>
        <div class="page-title">操作记录</div>
        <div class="page-desc">系统操作审计与日志查询</div>
      </div>
      <el-space>
        <el-select v-model="filters.log_type" placeholder="日志类型" clearable style="width: 140px">
          <el-option label="告警操作" value="alert" />
          <el-option label="行动执行" value="action" />
          <el-option label="规则管理" value="rule" />
          <el-option label="系统配置" value="system" />
        </el-select>
        <el-button type="primary" @click="loadData">刷新数据</el-button>
        <el-button type="default" plain>导出报告</el-button>
      </el-space>
    </div>

    <div class="audit-layout">
      <SecurityCard title="操作记录列表">
        <el-table :data="paginatedLogs" stripe highlight-current-row @current-change="onCurrentChange" style="width: 100%" max-height="calc(100vh - 320px - 26px)">
          <el-table-column prop="id" label="ID" width="80" />
          <el-table-column prop="timestamp" label="时间" min-width="150">
            <template #default="scope">
              {{ formatTime(scope.row.timestamp) }}
            </template>
          </el-table-column>
          <el-table-column prop="log_type" label="类型" width="180">
            <template #default="scope">
              <el-tag size="small">{{ scope.row.log_type }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="operator" label="操作人" width="120" />
          <el-table-column prop="detail" label="操作详情" min-width="250" show-overflow-tooltip />
        </el-table>
        <div class="pagination-wrap">
          <el-pagination
            v-model:current-page="currentPage"
            v-model:page-size="pageSize"
            :total="filteredLogs.length"
            layout="total, prev, pager, next"
          />
        </div>
      </SecurityCard>

      <SecurityCard title="日志详情">
        <div v-if="currentLog" class="detail-panel">
          <div class="detail-kv"><span>日志ID</span><b>{{ currentLog.id }}</b></div>
          <div class="detail-kv"><span>时间</span><b>{{ formatTime(currentLog.timestamp) }}</b></div>
          <div class="detail-kv"><span>类型</span><b>{{ currentLog.log_type }}</b></div>
          <div class="detail-kv"><span>操作人</span><b>{{ currentLog.operator }}</b></div>
          <div class="detail-section">
            <div class="section-title">操作详情</div>
            <p>{{ currentLog.detail }}</p>
          </div>
        </div>
        <div v-else class="empty-tip">
          <el-empty description="请选择一条日志查看详情" />
        </div>
      </SecurityCard>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { fetchAuditLogs, type AuditLog } from "@/api/security";
import SecurityCard from "../components/SecurityCard.vue";

const auditLogs = ref<AuditLog[]>([]);
const currentLog = ref<AuditLog | null>(null);
const currentPage = ref(1);
const pageSize = ref(20);
const filters = ref({ log_type: "" });

const filteredLogs = computed(() => {
  if (!filters.value.log_type) return auditLogs.value;
  return auditLogs.value.filter(item => item.log_type === filters.value.log_type);
});

const paginatedLogs = computed(() => {
  const start = (currentPage.value - 1) * pageSize.value;
  return filteredLogs.value.slice(start, start + pageSize.value);
});

function formatTime(timestamp: string): string {
  if (!timestamp) return "-";
  const date = new Date(timestamp);
  return date.toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" });
}

function onCurrentChange(row: AuditLog) {
  currentLog.value = row;
}

async function loadData() {
  try {
    const result = await fetchAuditLogs();
    auditLogs.value = result.logs;
    if (auditLogs.value.length > 0 && !currentLog.value) {
      currentLog.value = auditLogs.value[0];
    }
  } catch {
    ElMessage.error("获取审计日志失败");
  }
}

onMounted(loadData);
</script>

<style scoped>
.page-wrap { display: flex; flex-direction: column; gap: 16px; }
.page-header { display: flex; justify-content: space-between; align-items: center; }
.page-title { font-size: 24px; font-weight: 700; color: #111827; }
.page-desc { margin-top: 4px; color: #6b7280; font-size: 13px; }
.audit-layout { display: grid; grid-template-columns: 1.8fr 1fr; gap: 16px; align-items: start; }
.audit-layout > * { min-width: 0; }
.pagination-wrap { margin-top: 16px; display: flex; justify-content: flex-end; }
.detail-panel { display: flex; flex-direction: column; gap: 10px; }
.detail-kv { display: flex; justify-content: space-between; font-size: 13px; color: #4b5563; padding: 8px 0; border-bottom: 1px solid var(--el-border-color-lighter); }
.detail-kv b { color: #111827; font-weight: 500; }
.detail-section { padding: 12px; border: 1px solid var(--el-border-color-lighter); border-radius: 8px; background: var(--el-fill-color-light); }
.section-title { margin-bottom: 8px; font-size: 14px; font-weight: 600; color: #111827; }
.detail-section p { font-size: 13px; color: #374151; line-height: 1.6; white-space: pre-wrap; margin: 0; }
.empty-tip { padding: 40px 0; }
@media (max-width: 1200px) { .audit-layout { grid-template-columns: 1fr; } }
</style>
