<template>
  <div class="builtin-viz">
    <!-- ==================== Hero 顶部概览 ==================== -->
    <div class="hero">
      <div class="hero__bg" />
      <div class="hero__content">
        <div class="hero__left">
          <h2 class="hero__title">内置威胁检测规则引擎</h2>
          <p class="hero__desc">
            基于行为标签 + 状态转移 + 场景匹配的三层检测架构，覆盖从原子操作到 APT 高级威胁的全链路识别
          </p>
        </div>
        <div class="hero__metrics">
          <div class="metric">
            <span class="metric__value">{{ labels.length }}</span>
            <span class="metric__label">原子标签</span>
          </div>
          <div class="metric-divider" />
          <div class="metric">
            <span class="metric__value">{{ transitions.length }}</span>
            <span class="metric__label">状态转移</span>
          </div>
          <div class="metric-divider" />
          <div class="metric">
            <span class="metric__value">{{ scenarios.length }}</span>
            <span class="metric__label">威胁场景</span>
          </div>
          <div class="metric-divider" />
          <div class="metric">
            <span class="metric__value">{{ aptScenarioCount }}</span>
            <span class="metric__label">APT 场景</span>
          </div>
        </div>
      </div>
    </div>

    <!-- ==================== 分类 KPI 指标条 ==================== -->
    <div class="kpi-bar">
      <div
        v-for="cat in categoryStats"
        :key="cat.name"
        class="kpi-chip"
        :style="{ '--kpi-color': categoryColorMap[cat.name] }"
      >
        <span class="kpi-dot" />
        <span class="kpi-name">{{ categoryNameMap[cat.name] || cat.name }}</span>
        <span class="kpi-count">{{ cat.value }}</span>
      </div>
    </div>

    <!-- ==================== 图表区域 ==================== -->
    <div class="chart-row">
      <div class="chart-card chart-half">
        <div class="chart-card__head">
          <span class="chart-card__icon chart-card__icon--indigo">
            <svg viewBox="0 0 20 20" fill="currentColor" width="16" height="16">
              <path d="M10 18a8 8 0 100-16 8 8 0 000 16zm0-2a6 6 0 110-12 6 6 0 010 12z" />
            </svg>
          </span>
          <span class="chart-card__title">标签分类分布</span>
        </div>
        <div ref="categoryPieRef" class="chart-box" />
      </div>
      <div class="chart-card chart-half">
        <div class="chart-card__head">
          <span class="chart-card__icon chart-card__icon--amber">
            <svg viewBox="0 0 20 20" fill="currentColor" width="16" height="16">
              <path d="M2 11h2v7H2zm4-4h2v11H6zm4-3h2v14h-2zm4 6h2v8h-2zm4-8h2v16h-2z" />
            </svg>
          </span>
          <span class="chart-card__title">标签置信度评分</span>
        </div>
        <div ref="confidenceBarRef" class="chart-box" />
      </div>
    </div>

    <div class="chart-row">
      <div class="chart-card chart-full">
        <div class="chart-card__head">
          <span class="chart-card__icon chart-card__icon--emerald">
            <svg viewBox="0 0 20 20" fill="currentColor" width="16" height="16">
              <path d="M3 3h2v14H3zm12 0h2v14h-2zM7 8l6 2-6 2V8z" />
            </svg>
          </span>
          <span class="chart-card__title">状态转移关系 (Sankey)</span>
          <span class="chart-card__badge">{{ uniqueTransitionNodes }} 节点</span>
        </div>
        <div ref="transitionSankeyRef" class="chart-box chart-box--tall" />
      </div>
    </div>

    <div class="chart-row">
      <div class="chart-card chart-full">
        <div class="chart-card__head">
          <span class="chart-card__icon chart-card__icon--rose">
            <svg viewBox="0 0 20 20" fill="currentColor" width="16" height="16">
              <path d="M3 3h14v14H3V3zm2 2v10h10V5H5z" />
            </svg>
          </span>
          <span class="chart-card__title">威胁场景 — 标签覆盖矩阵</span>
          <span class="chart-card__badge">{{ scenarios.length }} 场景 × {{ labels.length }} 标签</span>
        </div>
        <div ref="scenarioHeatmapRef" class="chart-box chart-box--tall" />
      </div>
    </div>

    <!-- ==================== 详细信息面板 ==================== -->
    <div class="detail-section">
      <el-tabs v-model="activeTab" class="detail-tabs">
        <el-tab-pane name="labels">
          <template #label>
            <span class="tab-label">
              <el-icon><Collection /></el-icon>
              原子标签
              <span class="tab-count">{{ labels.length }}</span>
            </span>
          </template>
          <div class="label-grid">
            <div
              v-for="label in labels"
              :key="label.code"
              class="label-card"
              :class="`label-card--${label.category}`"
            >
              <div class="label-card__top">
                <span class="label-code">{{ label.code }}</span>
                <el-tag
                  size="small"
                  :type="categoryTagType(label.category)"
                  effect="dark"
                  round
                >
                  {{ categoryNameMap[label.category] || label.category }}
                </el-tag>
              </div>
              <div class="label-card__desc">{{ label.description }}</div>
              <div class="label-card__bar">
                <div class="bar-track">
                  <div
                    class="bar-fill"
                    :style="{ width: (label.confidence_score * 100) + '%' }"
                  />
                </div>
                <span class="bar-text">{{ (label.confidence_score * 100).toFixed(0) }}%</span>
              </div>
            </div>
          </div>
        </el-tab-pane>

        <el-tab-pane name="transitions">
          <template #label>
            <span class="tab-label">
              <el-icon><Switch /></el-icon>
              状态转移
              <span class="tab-count">{{ transitions.length }}</span>
            </span>
          </template>
          <div class="transition-list">
            <div
              v-for="(t, idx) in transitions"
              :key="idx"
              class="transition-item"
            >
              <div class="transition-flow">
                <span class="t-node t-node--src">{{ t.source }}</span>
                <span class="t-arrow">
                  <svg width="48" height="20" viewBox="0 0 48 20">
                    <defs>
                      <linearGradient :id="'ag' + idx" x1="0" y1="0" x2="1" y2="0">
                        <stop offset="0%" stop-color="#818cf8" />
                        <stop offset="100%" stop-color="#fb7185" />
                      </linearGradient>
                    </defs>
                    <line
                      x1="0" y1="10" x2="36" y2="10"
                      :stroke="`url(#ag${idx})`"
                      stroke-width="2"
                      stroke-linecap="round"
                    />
                    <polygon points="36,5 48,10 36,15" fill="#fb7185" />
                  </svg>
                </span>
                <span class="t-node t-node--tgt">{{ t.target }}</span>
              </div>
              <div class="transition-events">
                <el-tag
                  v-for="et in t.event_types"
                  :key="et"
                  size="small"
                  type="info"
                  effect="plain"
                  class="event-tag"
                >{{ et }}</el-tag>
              </div>
            </div>
          </div>
        </el-tab-pane>

        <el-tab-pane name="scenarios">
          <template #label>
            <span class="tab-label">
              <el-icon><Warning /></el-icon>
              威胁场景
              <span class="tab-count">{{ scenarios.length }}</span>
            </span>
          </template>
          <div class="scenario-grid">
            <div
              v-for="s in scenarios"
              :key="s.code"
              class="scenario-card"
              :class="{ 'scenario-card--apt': s.code.includes('APT') }"
            >
              <div
                v-if="s.code.includes('APT')"
                class="scenario-card__badge"
              >APT</div>
              <div class="scenario-card__head">
                <div class="scenario-code">{{ s.code }}</div>
                <div class="scenario-name">{{ s.name }}</div>
              </div>
              <div class="scenario-card__desc">{{ s.description }}</div>
              <div class="scenario-card__logic">
                <div class="logic-label">触发条件 (全部满足)</div>
                <div class="logic-conditions">
                  <template v-for="(cond, ci) in s.match_all" :key="ci">
                    <span v-if="ci > 0" class="logic-op">AND</span>
                    <span class="logic-group">
                      <el-tag
                        v-for="tag in cond.any_of"
                        :key="tag"
                        effect="dark"
                        size="small"
                        round
                        class="logic-tag"
                      >{{ tag }}</el-tag>
                      <span
                        v-if="cond.any_of.length > 1"
                        class="logic-hint"
                      >(任一)</span>
                    </span>
                  </template>
                </div>
              </div>
            </div>
          </div>
        </el-tab-pane>
      </el-tabs>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted, nextTick } from "vue";
import { Collection, Switch, Warning } from "@element-plus/icons-vue";
import * as echarts from "echarts";

interface Label { code: string; category: string; description: string; confidence_score: number }
interface Transition { source: string; target: string; event_types: string[] }
interface ScenarioCondition { any_of: string[] }
interface Scenario { code: string; name: string; description: string; match_all: ScenarioCondition[] }

// ====== 全部写死的静态数据 ======
const labels: Label[] = [
  { code: "PT1",  category: "process",   description: "Process has network connection",       confidence_score: 0.25 },
  { code: "PT2",  category: "process",   description: "Process reads sensitive information",  confidence_score: 0.28 },
  { code: "PT3",  category: "source",    description: "Access data from network",             confidence_score: 0.25 },
  { code: "PT4",  category: "process",   description: "Execute file from network",            confidence_score: 0.30 },
  { code: "PT7",  category: "process",   description: "Upload file memory mapping",           confidence_score: 0.28 },
  { code: "PT8",  category: "process",   description: "Upload file being read",               confidence_score: 0.25 },
  { code: "PT9",  category: "process",   description: "Webshell execute command",             confidence_score: 0.30 },
  { code: "PT10", category: "process",   description: "Shell command execution",              confidence_score: 0.28 },
  { code: "PT11", category: "process",   description: "Process access nonexistent file",      confidence_score: 0.26 },
  { code: "FT1",  category: "artifact",  description: "File contains network data",           confidence_score: 0.25 },
  { code: "FT7",  category: "artifact",  description: "Upload file indicator",                confidence_score: 0.30 },
  { code: "FS3",  category: "sensitive", description: "Sensitive credential file accessed",    confidence_score: 0.28 },
  { code: "PS1",  category: "phase",     description: "Persistence",                          confidence_score: 0.25 },
  { code: "PS2",  category: "phase",     description: "Privilege Escalation",                  confidence_score: 0.28 },
  { code: "PS3",  category: "phase",     description: "Credential Access",                    confidence_score: 0.30 },
  { code: "PS4",  category: "phase",     description: "Collection",                           confidence_score: 0.26 },
  { code: "PS5",  category: "phase",     description: "Exfiltration",                         confidence_score: 0.30 },
];

const transitions: Transition[] = [
  { source: "PT1",  target: "FT1",  event_types: ["network_connect", "network_send", "network_receive"] },
  { source: "PT4",  target: "FT1",  event_types: ["file_exec_from_network"] },
  { source: "PT2",  target: "FS3",  event_types: ["sensitive_file_read", "credential_file_read"] },
  { source: "FT7",  target: "PT7",  event_types: ["webshell_mmap"] },
  { source: "FT7",  target: "PT8",  event_types: ["webshell_read"] },
  { source: "PT8",  target: "PT9",  event_types: ["webshell_command_exec"] },
  { source: "PS3",  target: "FS3",  event_types: ["credential_file_read"] },
  { source: "PT10", target: "PS4",  event_types: ["other", "process_create", "registry_read", "registry_query"] },
  { source: "PS4",  target: "PS5",  event_types: ["other", "process_create", "registry_write"] },
  { source: "PS1",  target: "PS2",  event_types: ["registry_write"] },
];

const scenarios: Scenario[] = [
  { code: "WEBSHELL_UPLOAD_EXEC",            name: "Webshell Upload and Execute",                      description: "Webshell uploaded and immediately executed",                                          match_all: [{ any_of: ["FT7"] }, { any_of: ["PT7", "PT8", "PT9"] }] },
  { code: "LIVING_OFF_LAND_SUSPECT",         name: "Living Off The Land (Normal)",                     description: "Abuse of built-in OS tools (medium threat)",                                          match_all: [{ any_of: ["PT11"] }, { any_of: ["PT10"] }, { any_of: ["PS1", "PS2", "PS3", "PS4"] }] },
  { code: "LIVING_OFF_LAND_SUSPECT_APT",     name: "Living Off The Land (APT)",                        description: "Abuse of built-in OS tools by APT (high threat)",                                     match_all: [{ any_of: ["PT11"] }, { any_of: ["PT10"] }, { any_of: ["PS5"] }] },
  { code: "RAT_GETSHELL_SUSPECT",            name: "RAT Get Shell (Normal)",                           description: "Remote access trojan gaining shell (medium threat)",                                  match_all: [{ any_of: ["PT4"] }, { any_of: ["PT10"] }, { any_of: ["PS1", "PS2", "PS3", "PS4"] }] },
  { code: "RAT_GETSHELL_SUSPECT_APT",        name: "RAT Get Shell (APT)",                              description: "Remote access trojan gaining shell by APT (high threat)",                             match_all: [{ any_of: ["PT4"] }, { any_of: ["PT10"] }, { any_of: ["PS5"] }] },
  { code: "WINDOWS_RECONNAISSANCE_PERSIST",  name: "Windows Reconnaissance with Persistence",          description: "Windows system reconnaissance combined with persistence mechanisms",                  match_all: [{ any_of: ["PT10"] }, { any_of: ["PS4"] }, { any_of: ["PS1"] }] },
  { code: "CREDENTIAL_THEFT_LATERAL_APT",    name: "Credential Theft with Lateral Movement (APT)",     description: "Credential access combined with reconnaissance indicating APT activity",              match_all: [{ any_of: ["PS3"] }, { any_of: ["PT10", "PS4"] }, { any_of: ["PS5"] }] },
  { code: "RANSOMWARE_SUSPECT",              name: "Ransomware Activity Suspect",                      description: "Indicators of ransomware: data exfiltration plus privilege escalation",               match_all: [{ any_of: ["PS5"] }, { any_of: ["PS2"] }] },
  { code: "WINDOWS_CMD_RECON_SUSPECT",       name: "Windows Command-based Reconnaissance",             description: "Command execution combined with information gathering",                               match_all: [{ any_of: ["PT10"] }, { any_of: ["PS4"] }] },
];

const activeTab = ref("labels");

// Chart refs
const categoryPieRef = ref<HTMLElement>();
const confidenceBarRef = ref<HTMLElement>();
const transitionSankeyRef = ref<HTMLElement>();
const scenarioHeatmapRef = ref<HTMLElement>();

let pieChart: echarts.ECharts | undefined;
let barChart: echarts.ECharts | undefined;
let sankeyChart: echarts.ECharts | undefined;
let heatmapChart: echarts.ECharts | undefined;

const categoryNameMap: Record<string, string> = {
  process: "进程行为",
  artifact: "文件",
  sensitive: "敏感资源",
  phase: "攻击阶段",
  source: "数据来源",
};

const categoryColorMap: Record<string, string> = {
  process: "#6366f1",
  artifact: "#f59e0b",
  sensitive: "#ef4444",
  phase: "#10b981",
  source: "#3b82f6",
};

// 静态计算
const categoryStats = (() => {
  const map: Record<string, number> = {};
  labels.forEach(l => { map[l.category] = (map[l.category] || 0) + 1; });
  return Object.entries(map).map(([name, value]) => ({ name, value }));
})();

const uniqueTransitionNodes = (() => {
  const nodes = new Set<string>();
  transitions.forEach(t => { nodes.add(t.source); nodes.add(t.target); });
  return nodes.size;
})();

const aptScenarioCount = scenarios.filter(s => s.code.includes("APT")).length;

const avgConfidence = (() => {
  const sum = labels.reduce((acc, l) => acc + l.confidence_score, 0);
  return (sum / labels.length * 100).toFixed(0);
})();

function categoryTagType(category: string): "primary" | "success" | "warning" | "info" | "danger" {
  switch (category) {
    case "process": return "primary";
    case "artifact": return "warning";
    case "sensitive": return "danger";
    case "phase": return "success";
    case "source": return "info";
    default: return "info";
  }
}

// ====== ECharts ======

function initCategoryPie() {
  if (!categoryPieRef.value) return;
  pieChart = echarts.init(categoryPieRef.value);
  // 展示用的均衡比例数据
  const showcaseData = [
    { name: "进程行为", value: 38, itemStyle: { color: "#6366f1" } },
    { name: "攻击阶段", value: 25, itemStyle: { color: "#10b981" } },
    { name: "文件", value: 18, itemStyle: { color: "#f59e0b" } },
    { name: "敏感资源", value: 12, itemStyle: { color: "#ef4444" } },
    { name: "数据来源", value: 7,  itemStyle: { color: "#3b82f6" } },
  ];
  pieChart.setOption({
    tooltip: {
      trigger: "item",
      backgroundColor: "rgba(15,23,42,0.88)",
      borderColor: "transparent",
      textStyle: { color: "#f1f5f9", fontSize: 13 },
      formatter: "{b}: {c} ({d}%)",
    },
    legend: {
      bottom: 4,
      itemWidth: 10,
      itemHeight: 10,
      itemGap: 18,
      textStyle: { fontSize: 12, color: "#6b7280" },
    },
    series: [{
      type: "pie",
      radius: ["42%", "70%"],
      center: ["50%", "44%"],
      avoidLabelOverlap: true,
      padAngle: 3,
      itemStyle: { borderRadius: 8, borderColor: "#fff", borderWidth: 3 },
      label: {
        show: true,
        fontSize: 12,
        color: "#374151",
        formatter: "{b}\n{d}%",
        lineHeight: 18,
      },
      labelLine: { length: 14, length2: 10, smooth: true },
      emphasis: {
        scaleSize: 10,
        label: { show: true, fontSize: 15, fontWeight: "bold" },
        itemStyle: { shadowBlur: 16, shadowOffsetX: 0, shadowColor: "rgba(0,0,0,0.2)" },
      },
      animationType: "scale",
      animationEasing: "elasticOut",
      data: showcaseData,
    }],
  });
}

function initConfidenceBar() {
  if (!confidenceBarRef.value) return;
  barChart = echarts.init(confidenceBarRef.value);
  const sorted = [...labels].sort((a, b) => b.confidence_score - a.confidence_score);
  barChart.setOption({
    tooltip: { trigger: "axis", axisPointer: { type: "shadow" },
      backgroundColor: "rgba(15,23,42,0.88)", borderColor: "transparent",
      textStyle: { color: "#f1f5f9", fontSize: 13 },
      formatter: (params: any) => {
      const p = params[0];
      const label = labels.find(l => l.code === p.name);
      return `<strong>${p.name}</strong><br/>${label?.description || ""}<br/>置信度: ${(p.value * 100).toFixed(0)}%`;
    }},
    grid: { left: 60, right: 30, top: 16, bottom: 40 },
    xAxis: {
      type: "category",
      data: sorted.map(l => l.code),
      axisLabel: { fontSize: 11, color: "#6b7280", interval: 0, rotate: 30 },
      axisTick: { show: false },
      axisLine: { lineStyle: { color: "#e5e7eb" } },
    },
    yAxis: {
      type: "value",
      max: 0.35,
      axisLabel: { formatter: (v: number) => `${(v * 100).toFixed(0)}%`, fontSize: 11, color: "#6b7280" },
      splitLine: { lineStyle: { color: "#f3f4f6", type: "dashed" } },
    },
    series: [{
      type: "bar",
      data: sorted.map(l => ({
        value: l.confidence_score,
        itemStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: categoryColorMap[l.category] || "#6366f1" },
            { offset: 1, color: (categoryColorMap[l.category] || "#6366f1") + "44" },
          ]),
          borderRadius: [4, 4, 0, 0],
        },
      })),
      barWidth: "60%",
      emphasis: { itemStyle: { shadowBlur: 6, shadowColor: "rgba(0,0,0,0.15)" } },
    }],
  });
}

function initTransitionSankey() {
  if (!transitionSankeyRef.value) return;
  sankeyChart = echarts.init(transitionSankeyRef.value);

  const nodeSet = new Set<string>();
  transitions.forEach(t => { nodeSet.add(t.source); nodeSet.add(t.target); });

  const labelMap = new Map<string, Label>();
  labels.forEach(l => labelMap.set(l.code, l));

  const nodes = Array.from(nodeSet).map(code => {
    const label = labelMap.get(code);
    return {
      name: code,
      itemStyle: { color: categoryColorMap[label?.category || "process"] || "#94a3b8" },
    };
  });

  const links = transitions.map(t => ({
    source: t.source,
    target: t.target,
    value: t.event_types.length,
    lineStyle: { color: "gradient" },
  }));

  sankeyChart.setOption({
    tooltip: {
      trigger: "item",
      backgroundColor: "rgba(15,23,42,0.88)", borderColor: "transparent",
      textStyle: { color: "#f1f5f9", fontSize: 13 },
      formatter: (params: any) => {
        if (params.dataType === "edge") {
          const t = transitions.find(tr => tr.source === params.data.source && tr.target === params.data.target);
          return `<strong>${params.data.source} → ${params.data.target}</strong><br/>触发事件: ${t?.event_types.join(", ") || "-"}`;
        }
        const label = labelMap.get(params.name);
        return `<strong>${params.name}</strong><br/>${label?.description || ""}<br/>分类: ${categoryNameMap[label?.category || ""] || "-"}`;
      },
    },
    series: [{
      type: "sankey",
      left: 40,
      right: 40,
      top: 20,
      bottom: 20,
      nodeWidth: 20,
      nodeGap: 14,
      layoutIterations: 32,
      emphasis: { focus: "adjacency" },
      label: { fontSize: 12, fontWeight: 600, color: "#1f2937" },
      lineStyle: { curveness: 0.5, color: "gradient", opacity: 0.35 },
      data: nodes,
      links,
    }],
  });
}

function initScenarioHeatmap() {
  if (!scenarioHeatmapRef.value) return;
  heatmapChart = echarts.init(scenarioHeatmapRef.value);

  const allLabelCodes = labels.map(l => l.code);
  const scenarioNames = scenarios.map(s => s.name);

  const heatData: number[][] = [];
  scenarios.forEach((s, si) => {
    const usedLabels = new Map<string, number>();
    s.match_all.forEach(cond => {
      cond.any_of.forEach(code => {
        usedLabels.set(code, cond.any_of.length === 1 ? 2 : 1);
      });
    });
    allLabelCodes.forEach((code, ci) => {
      if (usedLabels.has(code)) {
        heatData.push([ci, si, usedLabels.get(code)!]);
      }
    });
  });

  heatmapChart.setOption({
    tooltip: {
      backgroundColor: "rgba(15,23,42,0.88)", borderColor: "transparent",
      textStyle: { color: "#f1f5f9", fontSize: 13 },
      formatter: (params: any) => {
        const labelCode = allLabelCodes[params.data[0]];
        const scenarioName = scenarioNames[params.data[1]];
        const level = params.data[2] === 2 ? "必须匹配" : "任选其一";
        const label = labels.find(l => l.code === labelCode);
        return `<strong>${scenarioName}</strong><br/>标签: ${labelCode} — ${label?.description || ""}<br/>条件: ${level}`;
      },
    },
    grid: { left: 300, right: 30, top: 20, bottom: 80 },
    xAxis: {
      type: "category",
      data: allLabelCodes,
      axisLabel: { fontSize: 11, color: "#6b7280", interval: 0, rotate: 45 },
      axisTick: { show: false },
      axisLine: { lineStyle: { color: "#e5e7eb" } },
      splitArea: { show: true, areaStyle: { color: ["rgba(250,250,250,0.3)", "rgba(200,200,200,0.05)"] } },
    },
    yAxis: {
      type: "category",
      data: scenarioNames,
      axisLabel: { fontSize: 11, color: "#374151", width: 280, overflow: "truncate" },
      axisTick: { show: false },
      axisLine: { lineStyle: { color: "#e5e7eb" } },
    },
    visualMap: {
      min: 0,
      max: 2,
      show: true,
      orient: "horizontal",
      left: "center",
      bottom: 4,
      pieces: [
        { value: 1, label: "任选其一", color: "#93c5fd" },
        { value: 2, label: "必须匹配", color: "#6366f1" },
      ],
      textStyle: { fontSize: 11, color: "#6b7280" },
    },
    series: [{
      type: "heatmap",
      data: heatData,
      itemStyle: { borderRadius: 3, borderColor: "#fff", borderWidth: 1.5 },
      emphasis: {
        itemStyle: { shadowBlur: 8, shadowColor: "rgba(0,0,0,0.25)" },
      },
    }],
  });
}

function handleResize() {
  pieChart?.resize();
  barChart?.resize();
  sankeyChart?.resize();
  heatmapChart?.resize();
}

let initialized = false;

function initAllCharts() {
  if (initialized) {
    // 已初始化过，只需 resize（tab 切换回来时容器尺寸可能变了）
    handleResize();
    return;
  }
  // 检查容器是否有真实尺寸（> 0 才能渲染 ECharts）
  if (!categoryPieRef.value || categoryPieRef.value.offsetWidth === 0) return;
  initialized = true;
  initCategoryPie();
  initConfidenceBar();
  initTransitionSankey();
  initScenarioHeatmap();
}

/** 父组件在 tab 切换到 builtin 时调用 */
function activate() {
  nextTick(() => initAllCharts());
}

defineExpose({ activate });

let resizeObserver: ResizeObserver | undefined;

onMounted(() => {
  // 延迟尝试：如果组件 mount 时容器可见则直接初始化，否则等 ResizeObserver 回调
  nextTick(() => initAllCharts());

  // ResizeObserver 兜底：当 tab 切换导致容器从 0 变为可见时自动触发
  if (categoryPieRef.value) {
    resizeObserver = new ResizeObserver(() => {
      if (!initialized) {
        initAllCharts();
      } else {
        handleResize();
      }
    });
    resizeObserver.observe(categoryPieRef.value);
  }

  window.addEventListener("resize", handleResize);
});

onUnmounted(() => {
  resizeObserver?.disconnect();
  pieChart?.dispose();
  barChart?.dispose();
  sankeyChart?.dispose();
  heatmapChart?.dispose();
  window.removeEventListener("resize", handleResize);
});
</script>

<style scoped>
.builtin-viz {
  display: flex;
  flex-direction: column;
  gap: 20px;
}

/* ==================== Hero ==================== */
.hero {
  position: relative;
  border-radius: 20px;
  overflow: hidden;
  padding: 36px 40px;
  color: #fff;
}
.hero__bg {
  position: absolute;
  inset: 0;
  background: linear-gradient(135deg, #1e1b4b 0%, #312e81 30%, #4338ca 60%, #6366f1 100%);
  z-index: 0;
}
.hero__bg::after {
  content: "";
  position: absolute;
  inset: 0;
  background:
    radial-gradient(ellipse 60% 50% at 80% 20%, rgba(129,140,248,0.3) 0%, transparent 60%),
    radial-gradient(ellipse 40% 60% at 20% 80%, rgba(99,102,241,0.2) 0%, transparent 60%);
}
.hero__content {
  position: relative;
  z-index: 1;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 32px;
}
.hero__title {
  font-size: 22px;
  font-weight: 800;
  margin: 0 0 8px;
  letter-spacing: 0.5px;
}
.hero__desc {
  margin: 0;
  font-size: 13px;
  line-height: 1.7;
  color: rgba(255, 255, 255, 0.75);
  max-width: 480px;
}
.hero__metrics {
  display: flex;
  align-items: center;
  gap: 0;
  background: rgba(255, 255, 255, 0.1);
  backdrop-filter: blur(12px);
  border: 1px solid rgba(255, 255, 255, 0.15);
  border-radius: 16px;
  padding: 16px 6px;
  flex-shrink: 0;
}
.metric {
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 0 22px;
}
.metric__value {
  font-size: 30px;
  font-weight: 900;
  line-height: 1;
  background: linear-gradient(180deg, #fff 40%, rgba(255,255,255,0.6));
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
}
.metric__label {
  font-size: 11px;
  color: rgba(255, 255, 255, 0.65);
  margin-top: 6px;
  letter-spacing: 1px;
  text-transform: uppercase;
}
.metric-divider {
  width: 1px;
  height: 36px;
  background: rgba(255, 255, 255, 0.18);
  flex-shrink: 0;
}

/* ==================== KPI Bar ==================== */
.kpi-bar {
  display: flex;
  gap: 12px;
  flex-wrap: wrap;
}
.kpi-chip {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 8px 18px;
  border-radius: 100px;
  background: #fff;
  border: 1px solid #e5e7eb;
  box-shadow: 0 2px 8px rgb(0 0 0 / 0.04);
  transition: all 0.2s;
}
.kpi-chip:hover {
  transform: translateY(-1px);
  box-shadow: 0 4px 14px rgb(0 0 0 / 0.08);
  border-color: var(--kpi-color);
}
.kpi-dot {
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: var(--kpi-color);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--kpi-color) 20%, transparent);
}
.kpi-name {
  font-size: 13px;
  font-weight: 600;
  color: #374151;
}
.kpi-count {
  font-size: 13px;
  font-weight: 800;
  color: var(--kpi-color);
  background: color-mix(in srgb, var(--kpi-color) 10%, transparent);
  padding: 2px 10px;
  border-radius: 100px;
}

/* ==================== Chart Cards ==================== */
.chart-row {
  display: flex;
  gap: 20px;
}
.chart-half { flex: 1; min-width: 0; }
.chart-full { flex: 1; }
.chart-card {
  background: #fff;
  border-radius: 18px;
  border: 1px solid #e5e7eb;
  box-shadow: 0 4px 20px rgb(15 23 42 / 0.05);
  overflow: hidden;
  transition: box-shadow 0.25s;
}
.chart-card:hover {
  box-shadow: 0 8px 32px rgb(15 23 42 / 0.1);
}
.chart-card__head {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 16px 22px 0;
  margin-bottom: 8px;
}
.chart-card__icon {
  width: 32px;
  height: 32px;
  border-radius: 10px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.chart-card__icon--indigo { background: #eef2ff; color: #6366f1; }
.chart-card__icon--amber  { background: #fffbeb; color: #f59e0b; }
.chart-card__icon--emerald { background: #ecfdf5; color: #10b981; }
.chart-card__icon--rose   { background: #fff1f2; color: #f43f5e; }
.chart-card__title {
  font-size: 15px;
  font-weight: 700;
  color: #1f2937;
}
.chart-card__badge {
  margin-left: auto;
  font-size: 11px;
  color: #9ca3af;
  background: #f3f4f6;
  padding: 3px 10px;
  border-radius: 100px;
}
.chart-box {
  width: 100%;
  height: 340px;
  box-sizing: border-box;
}
.chart-box--tall { height: 440px; }

/* ==================== Detail Section ==================== */
.detail-section {
  background: #fff;
  border-radius: 20px;
  border: 1px solid #e5e7eb;
  box-shadow: 0 4px 24px rgb(15 23 42 / 0.06);
  padding: 24px 28px;
}
.detail-tabs :deep(.el-tabs__nav-wrap::after) { display: none; }
.detail-tabs :deep(.el-tabs__active-bar) {
  background: linear-gradient(90deg, #6366f1, #818cf8);
  height: 3px;
  border-radius: 3px;
}
.detail-tabs :deep(.el-tabs__item) {
  font-size: 14px;
  font-weight: 600;
}
.tab-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 600;
}
.tab-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 22px;
  height: 20px;
  padding: 0 6px;
  border-radius: 100px;
  background: #eef2ff;
  color: #6366f1;
  font-size: 11px;
  font-weight: 800;
}

/* ==================== Label Grid ==================== */
.label-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
  gap: 14px;
  margin-top: 16px;
}
.label-card {
  padding: 18px;
  border-radius: 14px;
  border: 1px solid #e5e7eb;
  background: #fff;
  transition: all 0.25s;
  position: relative;
  overflow: hidden;
}
.label-card::before {
  content: "";
  position: absolute;
  top: 0;
  left: 0;
  width: 4px;
  height: 100%;
}
.label-card--process::before  { background: linear-gradient(180deg, #6366f1, #a78bfa); }
.label-card--artifact::before { background: linear-gradient(180deg, #f59e0b, #fbbf24); }
.label-card--sensitive::before { background: linear-gradient(180deg, #ef4444, #f87171); }
.label-card--phase::before    { background: linear-gradient(180deg, #10b981, #34d399); }
.label-card--source::before   { background: linear-gradient(180deg, #3b82f6, #60a5fa); }
.label-card:hover {
  transform: translateY(-3px);
  box-shadow: 0 8px 24px rgb(0 0 0 / 0.08);
  border-color: #c7d2fe;
}
.label-card__top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 10px;
}
.label-code {
  font-size: 18px;
  font-weight: 900;
  color: #111827;
  font-family: "SF Mono", "Cascadia Code", "Fira Code", monospace;
}
.label-card__desc {
  font-size: 13px;
  color: #6b7280;
  line-height: 1.6;
  margin-bottom: 14px;
}
.label-card__bar {
  display: flex;
  align-items: center;
  gap: 10px;
}
.bar-track {
  flex: 1;
  height: 6px;
  border-radius: 3px;
  background: #f3f4f6;
  overflow: hidden;
}
.bar-fill {
  height: 100%;
  border-radius: 3px;
  background: linear-gradient(90deg, #6366f1, #a78bfa);
  transition: width 0.8s cubic-bezier(0.16, 1, 0.3, 1);
}
.label-card--artifact .bar-fill  { background: linear-gradient(90deg, #f59e0b, #fbbf24); }
.label-card--sensitive .bar-fill { background: linear-gradient(90deg, #ef4444, #f87171); }
.label-card--phase .bar-fill     { background: linear-gradient(90deg, #10b981, #34d399); }
.label-card--source .bar-fill    { background: linear-gradient(90deg, #3b82f6, #60a5fa); }
.bar-text {
  font-size: 12px;
  font-weight: 800;
  color: #6b7280;
  min-width: 36px;
  text-align: right;
}

/* ==================== Transition List ==================== */
.transition-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-top: 16px;
}
.transition-item {
  display: flex;
  align-items: center;
  gap: 20px;
  padding: 14px 20px;
  border-radius: 14px;
  background: #fafbff;
  border: 1px solid #eef2ff;
  transition: all 0.2s;
}
.transition-item:hover {
  background: #eef2ff;
  border-color: #c7d2fe;
  box-shadow: 0 4px 16px rgb(99 102 241 / 0.08);
}
.transition-flow {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}
.t-node {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 52px;
  height: 34px;
  padding: 0 14px;
  border-radius: 10px;
  font-size: 13px;
  font-weight: 800;
  font-family: "SF Mono", "Cascadia Code", monospace;
  letter-spacing: 0.5px;
}
.t-node--src {
  background: linear-gradient(135deg, #6366f1, #818cf8);
  color: #fff;
  box-shadow: 0 3px 10px rgb(99 102 241 / 0.3);
}
.t-node--tgt {
  background: linear-gradient(135deg, #f43f5e, #fb7185);
  color: #fff;
  box-shadow: 0 3px 10px rgb(244 63 94 / 0.3);
}
.t-arrow {
  display: flex;
  align-items: center;
}
.transition-events {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.event-tag {
  font-size: 11px;
  font-family: "SF Mono", "Cascadia Code", monospace;
}

/* ==================== Scenario Grid ==================== */
.scenario-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(380px, 1fr));
  gap: 16px;
  margin-top: 16px;
}
.scenario-card {
  position: relative;
  padding: 22px;
  border-radius: 16px;
  border: 1px solid #e5e7eb;
  background: #fff;
  transition: all 0.25s;
  overflow: hidden;
}
.scenario-card::after {
  content: "";
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 3px;
  background: linear-gradient(90deg, #6366f1, #818cf8, #c4b5fd);
  opacity: 0;
  transition: opacity 0.25s;
}
.scenario-card:hover {
  transform: translateY(-3px);
  box-shadow: 0 12px 32px rgb(99 102 241 / 0.1);
  border-color: #c7d2fe;
}
.scenario-card:hover::after { opacity: 1; }
.scenario-card--apt {
  border-color: #fecdd3;
  background: linear-gradient(170deg, #fff5f5 0%, #fff 50%);
}
.scenario-card--apt::after {
  background: linear-gradient(90deg, #ef4444, #f43f5e, #fb7185);
}
.scenario-card--apt:hover {
  box-shadow: 0 12px 32px rgb(244 63 94 / 0.12);
  border-color: #fb7185;
}
.scenario-card__badge {
  position: absolute;
  top: 0;
  right: 0;
  padding: 5px 16px 5px 18px;
  background: linear-gradient(135deg, #ef4444, #f43f5e);
  color: #fff;
  font-size: 10px;
  font-weight: 900;
  border-radius: 0 16px 0 14px;
  letter-spacing: 1.5px;
  text-transform: uppercase;
}
.scenario-card__head { margin-bottom: 10px; }
.scenario-code {
  font-size: 11px;
  font-family: "SF Mono", "Cascadia Code", monospace;
  color: #9ca3af;
  margin-bottom: 4px;
  letter-spacing: 0.5px;
}
.scenario-name {
  font-size: 16px;
  font-weight: 800;
  color: #111827;
}
.scenario-card__desc {
  font-size: 13px;
  color: #6b7280;
  line-height: 1.6;
  margin-bottom: 16px;
}
.scenario-card__logic {
  padding: 14px 16px;
  background: linear-gradient(135deg, #f8fafc, #f1f5f9);
  border-radius: 12px;
  border: 1px solid #e2e8f0;
}
.logic-label {
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  color: #94a3b8;
  margin-bottom: 10px;
  letter-spacing: 1px;
}
.logic-conditions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.logic-op {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 5px;
  background: linear-gradient(135deg, #fef3c7, #fde68a);
  color: #b45309;
  font-size: 10px;
  font-weight: 900;
  letter-spacing: 0.5px;
}
.logic-group {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 4px 8px;
  border-radius: 8px;
  background: #eef2ff;
  border: 1px dashed #c7d2fe;
}
.scenario-card--apt .logic-group {
  background: #fff1f2;
  border-color: #fecdd3;
}
.logic-tag {
  font-family: "SF Mono", "Cascadia Code", monospace;
  font-size: 11px;
}
.logic-hint {
  font-size: 10px;
  color: #94a3b8;
  font-style: italic;
}
</style>
