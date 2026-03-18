<template>
  <div class="page-wrap">
    <div class="page-header">
      <div>
        <div class="page-title">审计日志</div>
        <div class="page-desc">左侧时间线，右侧事件详情。</div>
      </div>
      <el-button type="primary" plain>导出报告</el-button>
    </div>

    <div class="audit-layout">
      <!-- <SecurityCard title="审计时间线">
        <div class="timeline-list">
          <div v-for="item in auditLogs" :key="item.id" class="timeline-card" :class="{ active: currentAudit?.id === item.id }" @click="currentAudit = item">
            <div class="timeline-time">{{ formatTime(item.timestamp) }}</div>
            <div class="timeline-content">
              <div class="timeline-action">{{ item.target }}</div>
              <div class="timeline-detail">{{ item.detail }}</div>
            </div>
          </div>
        </div>
      </SecurityCard>

      <SecurityCard title="事件详情">
        <div v-if="currentAudit" class="detail-panel">
          <el-input placeholder="Filter" style="margin-bottom: 12px" />
          <div class="detail-kv"><span>AuditLog</span><b>{{ currentAudit.timestamp }}</b></div>
          <div class="detail-kv"><span>用户</span><b>{{ currentAudit.user }}</b></div>
          <div class="detail-kv"><span>对象</span><b>{{ currentAudit.target }}</b></div>
          <div class="detail-kv"><span>动作</span><b>{{ currentAudit.action }}</b></div>
          <div class="detail-kv"><span>Old Value</span><b>{{ currentAudit.old_value || '-' }}</b></div>
          <div class="detail-kv"><span>New Value</span><b>{{ currentAudit.new_value || '-' }}</b></div>
        </div>
      </SecurityCard> -->

      <security-card title="审计日志列表">
        <el-table :data="auditLogs" style="width: 100%">
          <el-table-column prop="timestamp" label="时间" width="180" />
          <el-table-column prop="user" label="用户" width="120" />
          <el-table-column prop="target" label="对象" width="120" />
          <el-table-column prop="action" label="动作" width="120" />
          <el-table-column prop="old_value" label="旧值" width="120" />
          <el-table-column prop="new_value" label="新值" width="120" />
        </el-table>
      </security-card>

      <security-card title="日志详细信息">
        <div class="detail-panel"></div>
      </security-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from "vue";
import { fetchAuditLogs, mockAuditLogs, type AuditLog } from "@/api/security";
import SecurityCard from "../components/SecurityCard.vue";

const auditLogs = ref<AuditLog[]>([]);
const currentAudit = ref<AuditLog | null>(null);

function formatTime(timestamp: string) {
  return timestamp.split(" ")[1] || timestamp;
}

async function loadData() {
  auditLogs.value = await fetchAuditLogs().catch(() => mockAuditLogs);
  currentAudit.value = auditLogs.value[0] || null;
}

onMounted(loadData);
</script>

<style scoped>
.page-wrap { display: flex; flex-direction: column; gap: 16px; }
.page-header { display: flex; justify-content: space-between; align-items: center; }
.page-title { font-size: 24px; font-weight: 700; color: #111827; }
.page-desc { margin-top: 4px; color: #6b7280; font-size: 13px; }
.audit-layout { display: grid; grid-template-columns: 1.6fr 1fr; gap: 16px; }
.timeline-list { display: flex; flex-direction: column; gap: 12px; }
.timeline-card { display: grid; grid-template-columns: 90px 1fr; gap: 12px; padding: 14px; border-radius: 12px; background: #f8fafc; cursor: pointer; transition: 0.2s; }
.timeline-card.active { background: #eff6ff; border: 1px solid #bfdbfe; }
.timeline-time { font-weight: 700; color: #334155; }
.timeline-action { font-size: 15px; font-weight: 600; color: #111827; }
.timeline-detail { margin-top: 4px; font-size: 13px; color: #6b7280; }
.detail-panel { display: flex; flex-direction: column; gap: 12px; }
.detail-kv { display: flex; justify-content: space-between; padding: 10px 0; border-bottom: 1px dashed var(--el-border-color); color: #4b5563; }
.detail-kv b { color: #111827; }
@media (max-width: 1200px) { .audit-layout { grid-template-columns: 1fr; } }
</style>
