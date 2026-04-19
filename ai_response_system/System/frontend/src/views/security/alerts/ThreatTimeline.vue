<template>
  <div class="threat-timeline-wrapper">
    <el-timeline v-if="logs && logs.length > 0">
      <el-timeline-item
        v-for="log in logs"
        :key="log.log_id"
        :timestamp="formatTime(log.event_timestamp)"
        placement="top"
        :type="getTimelineType(log.event_type)"
        size="large"
      >
        <el-card shadow="hover" class="timeline-card">
          <div class="log-header">
            <span class="event-type">{{ log.event_type }}</span>
            <!-- <el-tag size="small" type="info">{{ log.normalized_data?.platform || 'unknown' }}</el-tag> -->
          </div>
          
          <div class="log-details">
            <div v-if="log.username" class="detail-row">
              <span class="label">用户:</span> <span class="val">{{ log.username }}</span>
            </div>
            <div v-if="log.file_path" class="detail-row">
              <span class="label">文件:</span> <span class="val path">{{ log.file_path }}</span>
            </div>
            <div v-if="log.command_line" class="detail-row">
              <span class="label">命令:</span> <span class="val cmd">{{ log.command_line }}</span>
            </div>
          </div>

          <div class="log-footer" v-if="log.contributed_labels?.length">
            <span>命中标签:</span>
            <el-space wrap>
              <el-tag v-for="label in log.contributed_labels" :key="label" size="small" type="danger" effect="dark">
                {{ label }}
              </el-tag>
            </el-space>
          </div>
        </el-card>
      </el-timeline-item>
    </el-timeline>
    <el-empty v-else description="暂无关联日志" />
  </div>
</template>

<script setup lang="ts">
defineProps<{ logs: any[] }>();

function formatTime(timeStr: string) {
  if (!timeStr) return '-';
  return new Date(timeStr).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' });
}

function getTimelineType(eventType: string) {
  if (eventType.includes('exec') || eventType.includes('command')) return 'danger';
  if (eventType.includes('network')) return 'warning';
  if (eventType.includes('file')) return 'primary';
  return 'info';
}
</script>

<style scoped>
.threat-timeline-wrapper { padding: 16px 8px; }
.timeline-card { padding: 12px; }
.log-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; border-bottom: 1px solid var(--el-border-color-lighter); padding-bottom: 8px; }
.event-type { font-weight: 600; color: #111827; }
.detail-row { display: flex; font-size: 13px; margin-bottom: 6px; }
.detail-row .label { width: 50px; color: #6b7280; flex-shrink: 0; }
.detail-row .val { color: #111827; word-break: break-all; }
.detail-row .val.cmd { font-family: monospace; background: #f3f4f6; padding: 2px 6px; border-radius: 4px; }
.detail-row .val.path { color: #2563eb; }
.log-footer { margin-top: 12px; font-size: 12px; color: #6b7280; display: flex; align-items: center; gap: 8px; }
</style>