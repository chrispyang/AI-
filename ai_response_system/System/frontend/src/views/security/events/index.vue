<template>
  <div class="page-wrap">
    <div class="page-header">
      <div>
        <div class="page-title">日志事件浏览器</div>
        <div class="page-desc">全部 LogEvent 事件日志查询与浏览</div>
      </div>
      <el-space>
        <span class="total-count">总计: {{ total.toLocaleString() }} 条</span>
        <el-button type="primary" @click="exportCSV">导出CSV</el-button>
      </el-space>
    </div>

    <SecurityCard>
      <div class="filter-bar">
        <el-select v-model="filters.event_type" placeholder="事件类型" clearable style="width: 180px">
          <el-option label="process_create" value="process_create" />
          <el-option label="file_write" value="file_write" />
          <el-option label="file_read" value="file_read" />
          <el-option label="registry_write" value="registry_write" />
          <el-option label="network_connect" value="network_connect" />
          <el-option label="module_load" value="module_load" />
        </el-select>
        <el-select v-model="filters.hostname" placeholder="主机名" clearable filterable style="width: 160px">
          <el-option v-for="h in hostnames" :key="h" :label="h" :value="h" />
        </el-select>
        <el-date-picker
          v-model="dateRange"
          type="daterange"
          range-separator="至"
          start-placeholder="起始日期"
          end-placeholder="结束日期"
          value-format="YYYY-MM-DD"
          style="width: 260px"
        />
        <el-input
          v-model="filters.search"
          placeholder="搜索关键词..."
          clearable
          style="width: 200px"
        >
          <template #prefix>
            <el-icon><Search /></el-icon>
          </template>
        </el-input>
      </div>
      <div class="source-filter">
        <span class="source-label">数据来源:</span>
        <el-radio-group v-model="filters.source">
          <el-radio value="">全部</el-radio>
          <el-radio value="kellect">Kellect 实时</el-radio>
          <el-radio value="forensic">取证数据</el-radio>
        </el-radio-group>
        <el-button type="primary" @click="handleSearch">查询</el-button>
      </div>
    </SecurityCard>

    <div class="content-layout">
      <SecurityCard>
        <el-table 
          :data="paginatedEvents" 
          stripe 
          highlight-current-row 
          @current-change="onRowClick" 
          max-height="calc(100vh - 210px)"
          style="width: 100%"
        >
          <el-table-column prop="event_timestamp" label="时间" width="180">
            <template #default="scope">
              {{ formatTime(scope.row.event_timestamp) }}
            </template>
          </el-table-column>
          <el-table-column prop="hostname" label="主机" width="140" />
          <el-table-column prop="event_type" label="事件类型" width="160" />
          <el-table-column prop="process_name" label="进程" width="140" show-overflow-tooltip />
          <el-table-column label="关键信息" min-width="200">
            <template #default="scope">
              <span class="key-info">{{ getKeyInfo(scope.row) }}</span>
            </template>
          </el-table-column>
          <el-table-column label="详情" width="60" fixed="right">
            <template #default="scope">
              <el-button type="primary" link @click="onRowClick(scope.row)">
                <el-icon><ArrowRight /></el-icon>
              </el-button>
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination-wrap">
          <el-pagination
            v-model:current-page="currentPage"
            v-model:page-size="pageSize"
            :total="total"
            :page-sizes="[20, 50, 100, 200]"
            layout="total, sizes, prev, pager, next, jumper"
            @size-change="handleSizeChange"
            @current-change="handlePageChange"
          />
        </div>
      </SecurityCard>

      <SecurityCard title="事件详情" class="strict-align-card">
        <div class="detail-scroll-area">
          <div v-if="currentEvent" class="event-detail">
            <div class="detail-item">
              <span class="label">Event ID</span>
              <span class="value">{{ currentEvent.event_id }}</span>
            </div>
            <div class="detail-item">
              <span class="label">事件类型</span>
              <span class="value">{{ currentEvent.event_type }}</span>
            </div>
            <div class="detail-item">
              <span class="label">主机</span>
              <span class="value">{{ currentEvent.hostname }}</span>
            </div>
            <div class="detail-item">
              <span class="label">用户</span>
              <span class="value">{{ currentEvent.user || '-' }}</span>
            </div>
            <div class="detail-item">
              <span class="label">进程</span>
              <span class="value">{{ currentEvent.process_name }}</span>
            </div>
            <div class="detail-item">
              <span class="label">命令行</span>
              <span class="value command">{{ currentEvent.command || '-' }}</span>
            </div>
            <div class="detail-item">
              <span class="label">文件路径</span>
              <span class="value">{{ currentEvent.file_path || '-' }}</span>
            </div>
            <div class="detail-item">
              <span class="label">源 IP</span>
              <span class="value">{{ currentEvent.source_ip || '-' }}</span>
            </div>
            <div class="detail-section" v-if="currentEvent.extra_data && Object.keys(currentEvent.extra_data).length > 0">
              <div class="section-title">Extra Data</div>
              <div v-for="(val, key) in currentEvent.extra_data" :key="key" class="detail-item">
                <span class="label">{{ key }}</span>
                <span class="value" :class="{ 'command': key === 'content_preview' }">
                  {{ formatValue(val) }}
                </span>
              </div>
            </div>
          </div>
          <div v-else class="empty-tip">
            <el-empty description="请选择一条日志查看详情" />
          </div>
        </div>
      </SecurityCard>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, reactive } from "vue";
import { ElMessage } from "element-plus";
import { Search, ArrowRight } from "@element-plus/icons-vue";
import { fetchEvents, type LogEvent } from "@/api/security";
import SecurityCard from "../components/SecurityCard.vue";

const events = ref<LogEvent[]>([]);
const total = ref(0);
const currentPage = ref(1);
const pageSize = ref(20);
// 已移除 drawerVisible
const currentEvent = ref<LogEvent | null>(null);
const dateRange = ref<[string, string] | null>(null);
const hostnames = ref<string[]>([]);

const filters = reactive({
  event_type: "",
  hostname: "",
  search: "",
  source: ""
});

const paginatedEvents = computed(() => events.value);

function formatTime(timeStr: string): string {
  if (!timeStr) return "-";
  const date = new Date(timeStr);
  return date.toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" });
}

function getKeyInfo(event: LogEvent): string {
  if (event.command) return event.command.slice(0, 60);
  if (event.file_path) return event.file_path.slice(0, 60);
  if (event.source_ip) return `-> ${event.source_ip}`;
  return "-";
}

function formatValue(val: any): string {
  if (typeof val === "object") return JSON.stringify(val);
  return String(val);
}

// 行点击现在只需更新当前选中的数据
function onRowClick(row: LogEvent) {
  currentEvent.value = row;
}

async function loadData() {
  try {
    const params: any = {
      page: currentPage.value,
      page_size: pageSize.value
    };
    if (filters.event_type) params.event_type = filters.event_type;
    if (filters.hostname) params.hostname = filters.hostname;
    if (filters.search) params.search = filters.search;
    if (dateRange.value && dateRange.value[0]) {
      params.start_time = dateRange.value[0];
      params.end_time = dateRange.value[1];
    }

    const result = await fetchEvents(params);
    events.value = result.events;
    total.value = result.total;

    const hostnameSet = new Set<string>();
    events.value.forEach(e => {
      if (e.hostname) hostnameSet.add(e.hostname);
    });
    hostnames.value = Array.from(hostnameSet);
  } catch {
    ElMessage.error("获取事件列表失败");
  }
}

function handleSearch() {
  currentPage.value = 1;
  loadData();
}

function handlePageChange(page: number) {
  currentPage.value = page;
  loadData();
}

function handleSizeChange(size: number) {
  pageSize.value = size;
  currentPage.value = 1;
  loadData();
}

function exportCSV() {
  ElMessage.info("导出功能开发中");
}

onMounted(() => {
  // loadData();
});
</script>
<style scoped>
/* 1. 锁死总高度，防全局滚动 */
.page-wrap { 
  display: flex; 
  flex-direction: column; 
  gap: 16px; 
  box-sizing: border-box; 
}
.page-header { display: flex; justify-content: space-between; align-items: center; flex-shrink: 0; }
.page-title { font-size: 24px; font-weight: 700; color: #111827; }
.page-desc { margin-top: 4px; color: #6b7280; font-size: 13px; }
.total-count { font-size: 14px; color: #6b7280; font-weight: 500; }
.filter-bar { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 12px; }
.source-filter { display: flex; align-items: center; gap: 12px; }
.source-label { font-size: 14px; color: #6b7280; }
.pagination-wrap { margin-top: 16px; display: flex; justify-content: flex-end; flex-shrink: 0; }

/* 2. 核心并排网格布局，确保弹性自适应宽度并不撑破屏幕 */
.content-layout {
  display: grid;
  grid-template-columns: minmax(0, 1.8fr) minmax(0, 1fr);
  gap: 16px;
  flex: 1;
  min-height: 0;
}
.content-layout > * { min-width: 0; }

/* 1. 穿透 SecurityCard 根节点，强制拉伸高度并设为 Flex */
:deep(.strict-align-card) {
  display: flex;
  flex-direction: column;
  height: 100%; 
}

/* 2. 穿透到你的自定义 body，让它占满剩余空间并继续传递 Flex */
:deep(.strict-align-card .security-card__body) {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-height: 0; /* 关键：打断内容强行撑开 */
}
/* 3. 详情区域独立滚动设置 */
.detail-scroll-area {
  /* 估算值：减去了 Navbar、页眉、搜索过滤栏、卡片头、内边距等高度。
     右侧少了一个 pagination，所以减去的高度大约比左侧表格少 50px */
  max-height: calc(100vh - 210px);
  overflow-y: auto;
  overflow-x: hidden;
  
  /* 将滚动条推到卡片的最右侧（抵消 SecurityCard 默认 padding，视你项目实际 padding 调整 -20px 的值） */
  margin-right: -10px;
  padding-right: 8px;

  flex: 1;
  /* height: 100%;  */
  display: flex;
  flex-direction: column;
}

/* 滚动条美化 */
.detail-scroll-area::-webkit-scrollbar { width: 6px; }
.detail-scroll-area::-webkit-scrollbar-thumb { background: var(--el-border-color-darker); border-radius: 4px; }
.detail-scroll-area::-webkit-scrollbar-track { background: transparent; margin-right: 2px; }

/* 详情内部元素样式 */
.key-info { font-size: 12px; color: #4b5563; font-family: monospace; }
.event-detail { display: flex; flex-direction: column; gap: 12px; }
.detail-item { display: flex; flex-direction: column; gap: 4px; }
.detail-item .label { font-size: 12px; color: #6b7280; }
.detail-item .value { font-size: 14px; color: #111827; word-break: break-all; }
.detail-item .value.command { font-family: monospace; font-size: 12px; background: #f3f4f6; padding: 6px; border-radius: 4px; }
.detail-section { margin-top: 12px; padding-top: 12px; border-top: 1px dashed var(--el-border-color); }
.section-title { font-size: 14px; font-weight: 600; color: #111827; margin-bottom: 8px; }
.event-detail { 
  display: flex; 
  flex-direction: column; 
  gap: 12px; 
}
.empty-tip { 
  flex: 1; 
  display: flex; 
  justify-content: center; 
  align-items: center; 
}

@media (max-width: 1200px) {  
  .content-layout { grid-template-columns: minmax(0, 1fr); }
}
</style>