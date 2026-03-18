<template>
  <div class="page-wrap">
    <div class="page-header">
      <div>
        <div class="page-title">安全态势总览</div>
        <div class="page-desc">先按浅色模式实现功能，布局结构对齐你给的暗色稿。</div>
      </div>
      <el-space>
        <el-button>查看高危告警</el-button>
        <el-button type="primary" @click="loadData">刷新数据</el-button>
      </el-space>
    </div>

    <div class="metrics-grid">
      <MetricCard label="今日告警总数" :value="stat.today_alerts" :trend="5" variant="primary" />
      <MetricCard label="高危告警数" :value="stat.high_alerts" :trend="-1" variant="danger" />
      <MetricCard label="已自动响应数" :value="stat.auto_actions" :trend="10" variant="success" />
      <MetricCard label="待审批行动" :value="stat.pending_actions" :trend="2" variant="warning" />
    </div>

    <div class="content-grid top-grid">
      <SecurityCard title="严重度分布">
        <div ref="severityRef" class="chart" />
      </SecurityCard>
      <SecurityCard title="告警类型分布">
        <div ref="typeRef" class="chart" />
      </SecurityCard>
      <SecurityCard title="快速操作">
        <div class="quick-actions">
          <el-button type="primary" plain>一键隔离主机</el-button>
          <el-button type="warning" plain>阻断外部 IP</el-button>
          <el-button plain>查看高危告警</el-button>
        </div>
      </SecurityCard>
    </div>

    <div class="content-grid bottom-grid">
      <SecurityCard title="实时告警流">
        <el-table :data="stat.live_events" stripe>
          <el-table-column prop="timestamp" label="时间" min-width="170" />
          <el-table-column label="等级" width="90">
            <template #default="scope">
              <el-tag size="small">{{ scope.row.event_type }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="hostname" label="主机" min-width="120" />
          <el-table-column prop="event_type" label="事件类型" min-width="140" />
          <el-table-column prop="status" label="状态" width="90">
            <template #default="scope">
              <el-tag type="success" size="small">{{ scope.row.status }}</el-tag>
            </template>
          </el-table-column>
        </el-table>
      </SecurityCard>

      <SecurityCard title="快捷操作 / 采集状态">
        <div class="stack-block">
          <el-space wrap>
            <el-button size="small">一键隔离主机</el-button>
            <el-button size="small">阻断外部 IP</el-button>
            <el-button size="small">查看命令审计</el-button>
          </el-space>
        </div>
        <div class="agent-panel">
          <div class="agent-panel__title">数据采集状态</div>
          <div class="agent-grid">
            <div v-for="item in stat.agent_status" :key="item.agent" class="agent-item">
              <div>
                <div class="agent-name">{{ item.agent }}</div>
                <div class="agent-os">{{ item.os }}</div>
              </div>
              <el-tag :type="item.online ? 'success' : 'danger'" size="small">{{ item.online ? '在线' : '离线' }}</el-tag>
            </div>
          </div>
        </div>
      </SecurityCard>
    </div>
  </div>
</template>

<script setup lang="ts">
import * as echarts from "echarts";
import { nextTick, onBeforeUnmount, onMounted, ref } from "vue";
import { fetchDashboardStatistic } from "@/api/security";
import MetricCard from "../components/MetricCard.vue";
import SecurityCard from "../components/SecurityCard.vue";

const severityRef = ref<HTMLElement>();
const typeRef = ref<HTMLElement>();
const stat = ref<any>({
  today_alerts: 0,
  high_alerts: 0,
  auto_actions: 0,
  pending_actions: 0,
  severity_distribution: [],
  type_distribution: [],
  live_events: [],
  agent_status: []
});

let severityChart: echarts.ECharts | undefined;
let typeChart: echarts.ECharts | undefined;

async function loadData() {
  stat.value = await fetchDashboardStatistic();
  await nextTick();
  renderCharts();
}

function renderCharts() {
  if (severityRef.value) {
    severityChart?.dispose();
    severityChart = echarts.init(severityRef.value);
    severityChart.setOption({
      tooltip: { trigger: "item" },
      legend: { orient: "vertical", right: 0, top: "center" },
      series: [{ type: "pie", radius: ["45%", "70%"], center: ["32%", "50%"], data: stat.value.severity_distribution }]
    });
  }
  if (typeRef.value) {
    typeChart?.dispose();
    typeChart = echarts.init(typeRef.value);
    typeChart.setOption({
      tooltip: { trigger: "axis" },
      xAxis: { type: "category", data: stat.value.type_distribution.map(i => i.name) },
      yAxis: { type: "value" },
      series: [{ type: "bar", barWidth: 28, data: stat.value.type_distribution.map(i => i.value), itemStyle: { borderRadius: [6, 6, 0, 0] } }],
      grid: { left: 30, right: 10, top: 20, bottom: 30 }
    });
  }
}

function resize() {
  severityChart?.resize();
  typeChart?.resize();
}

onMounted(async () => {
  await loadData();
  window.addEventListener("resize", resize);
});

onBeforeUnmount(() => {
  window.removeEventListener("resize", resize);
  severityChart?.dispose();
  typeChart?.dispose();
});
</script>

<style scoped>
.page-wrap { display: flex; flex-direction: column; gap: 16px; }
.page-header { display: flex; justify-content: space-between; align-items: center; }
.page-title { font-size: 24px; font-weight: 700; color: #111827; }
.page-desc { margin-top: 4px; color: #6b7280; font-size: 13px; }
.metrics-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; }
.content-grid { display: grid; gap: 16px; }
.top-grid { grid-template-columns: 1.1fr 1.1fr 0.9fr; }
.bottom-grid { grid-template-columns: 1.8fr 1fr; }
.chart { height: 280px; }
.quick-actions { display: flex; height: 280px; flex-direction: column; justify-content: center; gap: 16px; }
.stack-block { margin-bottom: 18px; }
.agent-panel__title { margin-bottom: 12px; font-size: 14px; font-weight: 600; }
.agent-grid { display: grid; gap: 12px; }
.agent-item { display: flex; align-items: center; justify-content: space-between; padding: 12px 14px; border-radius: 12px; background: #f8fafc; }
.agent-name { font-weight: 600; color: #111827; }
.agent-os { font-size: 12px; color: #6b7280; }
@media (max-width: 1200px) {
  .metrics-grid, .top-grid, .bottom-grid { grid-template-columns: 1fr 1fr; }
}
@media (max-width: 768px) {
  .page-header { align-items: flex-start; flex-direction: column; gap: 12px; }
  .metrics-grid, .top-grid, .bottom-grid { grid-template-columns: 1fr; }
}
</style>
