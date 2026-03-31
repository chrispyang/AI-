<template>
  <div class="screen-wrapper">
    <video class="video-bg" autoplay muted loop playsinline>
      <source src="@/assets/background.mp4" type="video/mp4" />
    </video>
    <div class="video-overlay"></div>
    <div class="screen-container">
      <div class="bg-glow"></div>

      <header class="main-header">
        <div class="header-side left-side">
          <button class="back-btn" @click="handleBack">
            <span>← 返回</span>
          </button> 
        </div>
        <h1 class="header-title">基于 AI 驱动的自动化网络安全应急响应系统</h1>
        <div class="header-side right-side">
          <span class="status-item">AI 引擎: <i class="text-blue">运行中</i></span>
          <span class="status-item">Agent 联通率: <i class="text-blue">98%</i></span>
          <span class="status-item">安全评级: <i class="text-green">良好</i></span>
        </div>
      </header>

      <main class="main-content">
        <section class="panel-column">
          <div class="panel-box">
            <h2 class="panel-title">全网实时告警趋势</h2>
            <div ref="alarmTrendRef" class="chart-container"></div>
          </div>
          <div class="panel-box">
            <h2 class="panel-title">受保护终端分布</h2>
            <div ref="terminalDistRef" class="chart-container"></div>
          </div>
          <div class="panel-box list-panel">
            <h2 class="panel-title">最新高危告警流水</h2>
            <div class="list-header">
              <span>时间</span><span>影响 IP</span><span>威胁类型</span><span>AI Score</span>
            </div>
            <div class="scroll-wrap">
              <ul class="scroll-list" :class="{ 'animating': isScrolling }">
                <li v-for="(item, index) in alarmList" :key="index" class="list-item critical">
                  <span class="time">{{ item.time }}</span>
                  <span class="ip">{{ item.ip }}</span>
                  <span class="type">{{ item.type }}</span>
                  <span class="score">AI {{ item.score }}</span>
                </li>
              </ul>
            </div>
          </div>
        </section>

        <section class="panel-column center-column">
          <div class="panel-box center-top">
            <h2 class="panel-title">3D 攻击拓扑图 (AI 实时分析)</h2>
            <div ref="globeChartRef" class="chart-container globe-container"></div>
          </div>
          
          <div class="panel-box center-bottom">
            <h2 class="panel-title">AI 智能决策与响应时序图</h2>
            <div class="timeline-container">
              <div class="step" v-for="(step, idx) in aiSteps" :key="idx">
                <div class="icon-circle">{{ idx + 1 }}</div>
                <div class="step-text">
                  <h4>{{ step.name }}</h4>
                  <p>{{ step.desc }}</p>
                </div>
                <div class="arrow" v-if="idx < aiSteps.length - 1"></div>
              </div>
            </div>
          </div>
        </section>

        <section class="panel-column">
          <div class="panel-box">
            <h2 class="panel-title">AI 自动化处置统计</h2>
            <div ref="autoStatsRef" class="chart-container"></div>
          </div>
          <div class="panel-box">
            <h2 class="panel-title">人机协同待办</h2>
            <div class="task-list">
              <div class="task-card">
                <div class="task-header"><span class="warning-icon">⚠</span> 主机网络隔离</div>
                <div class="task-body">
                  核心数据库服务器 (10.0.0.5)<br>
                  <span class="ai-suggest">AI 建议: 立即执行</span>
                </div>
                <div class="task-actions">
                  <button class="btn confirm">确认</button>
                  <button class="btn reject">拒绝</button>
                </div>
              </div>
              <div class="task-card">
                <div class="task-header"><span class="warning-icon">⚠</span> 核心进程终止</div>
                <div class="task-body">
                  Web 服务器 (10.0.0.12) 异常 Shell<br>
                  <span class="ai-suggest">AI 建议: 立即执行</span>
                </div>
                <div class="task-actions">
                  <button class="btn confirm">确认</button>
                  <button class="btn reject">拒绝</button>
                </div>
              </div>
            </div>
          </div>
          <div class="panel-box grid-panel">
            <h2 class="panel-title">知识库积累与模型状态</h2>
            <div class="data-grid">
              <div class="data-cell">
                <div class="label">今日新增案例</div>
                <div class="value">12</div>
              </div>
              <div class="data-cell">
                <div class="label">总案例数</div>
                <div class="value">894</div>
              </div>
              <div class="data-cell">
                <div class="label">当前大模型</div>
                <div class="value text-blue">本地 Llama-3</div>
              </div>
              <div class="data-cell">
                <div class="label">提示词版本</div>
                <div class="value text-blue">v2.1</div>
              </div>
            </div>
          </div>
        </section>
      </main>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted, onUnmounted } from 'vue';
import { useRouter } from 'vue-router';
import * as echarts from 'echarts';
import 'echarts-gl'; // 新增：必须引入 ECharts-GL
import earthNightImg from '@/assets/night.jpg';

const router = useRouter();

const handleBack = () => {
  router.back();
};

// --- 模拟数据 ---
const alarmList = ref(Array(6).fill({
  time: '10:34:55', ip: '192.168.1.50', type: 'WebShell上传', score: '95'
}));
const isScrolling = ref(true); 

const aiSteps = ref([
  { name: '检测 (T=0s)', desc: '接收日志, AI识别异常指令' },
  { name: '分析 (T=2s)', desc: '语义解析完成, 生成攻击链' },
  { name: '决策 (T=5s)', desc: '策略生成: 隔离主机, 阻断 IP' },
  { name: '执行 (T=10s)', desc: '自动化脚本执行完成' },
  { name: '反馈 (T=15s)', desc: 'Agent 确认, 恢复安全评级' },
]);

// --- ECharts 初始化逻辑 ---
const alarmTrendRef = ref(null);
const terminalDistRef = ref(null);
const autoStatsRef = ref(null);
const globeChartRef = ref(null); // 新增：地球容器引用
let charts = [];

const initCharts = () => {
  const colors = { blue: '#00CFFF', green: '#00FF7F', yellow: '#FFD700', red: '#FF4500', line: '#003366' };

  // 1. 告警趋势 (折线图)
  const alarmTrendChart = echarts.init(alarmTrendRef.value);
  alarmTrendChart.setOption({
    grid: { top: 30, right: 10, bottom: 25, left: 40 },
    tooltip: { trigger: 'axis', backgroundColor: 'rgba(0,5,16,0.8)', borderColor: colors.blue, textStyle: { color: '#fff' } },
    xAxis: { type: 'category', data: ['0时', '4时', '8时', '12时', '16时', '20时', '24时'], axisLine: { lineStyle: { color: colors.line } }, axisLabel: { color: '#999' } },
    yAxis: { type: 'value', splitLine: { lineStyle: { color: colors.line, type: 'dashed' } }, axisLabel: { color: '#999' } },
    series: [
      { name: '高危', type: 'line', smooth: true, color: colors.red, areaStyle: { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: 'rgba(255,69,0,0.3)' }, { offset: 1, color: 'rgba(255,69,0,0)' }]) }, data: [20, 45, 120, 80, 150, 60, 30] },
      { name: '中危', type: 'line', smooth: true, color: colors.yellow, data: [40, 80, 60, 140, 90, 110, 50] },
      { name: '低危', type: 'line', smooth: true, color: colors.blue, data: [100, 150, 120, 200, 180, 130, 90] }
    ]
  });

  // 2. 终端分布 (环形图)
  const terminalDistChart = echarts.init(terminalDistRef.value);
  terminalDistChart.setOption({
    tooltip: { trigger: 'item' },
    legend: { top: 'center', right: '10%', orient: 'vertical', textStyle: { color: '#fff' }, icon: 'circle' },
    series: [{
      name: '终端分布', type: 'pie', radius: ['50%', '80%'], center: ['35%', '50%'],
      avoidLabelOverlap: false, itemStyle: { borderRadius: 5, borderColor: '#000510', borderWidth: 2 },
      label: { show: false },
      data: [
        { value: 50, name: 'Windows', itemStyle: { color: colors.blue } },
        { value: 25, name: 'Linux', itemStyle: { color: colors.green } },
        { value: 25, name: '国产系统', itemStyle: { color: colors.yellow } }
      ]
    }]
  });

  // 3. 自动化处置统计 (柱状图)
  const autoStatsChart = echarts.init(autoStatsRef.value);
  autoStatsChart.setOption({
    grid: { top: 30, right: 10, bottom: 25, left: 40 },
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    xAxis: { type: 'category', data: ['进程终止', '文件隔离', '网络阻断', '账户禁用'], axisLine: { lineStyle: { color: colors.line } }, axisLabel: { color: '#999' } },
    yAxis: { type: 'value', splitLine: { lineStyle: { color: colors.line, type: 'dashed' } }, axisLabel: { color: '#999' } },
    series: [{
      data: [120, 90, 60, 30], type: 'bar', barWidth: '30%',
      itemStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: colors.blue }, { offset: 1, color: 'rgba(0,207,255,0.1)' }]),
        borderRadius: [4, 4, 0, 0]
      }
    }]
  });

  // 4. 新增：3D 地球攻击拓扑图
  const globeChart = echarts.init(globeChartRef.value);
  globeChart.setOption({
    backgroundColor: 'transparent',
    tooltip: { show: true, trigger: 'item', formatter: (params) => params.name },
    globe: {
      // 官方夜景贴图，你也可以替换成下载好的本地图 '/assets/night.jpg'
      baseTexture: earthNightImg,
      viewControl: {
        autoRotate: true,
        autoRotateSpeed: 3,
        targetCoord: [116.46, 39.92], // 对准北京
        distance: 150
      },
      light: {
        main: { intensity: 1, shadow: false },
        ambient: { intensity: 1.5 }
      }
    },
    series: [
      // === 1. 所有节点 (散点图 & 显示中文标签) ===
      {
        type: 'scatter3D',
        coordinateSystem: 'globe',
        symbolSize: (value, params) => {
          // 根据节点类型动态设置大小：目标最大，主控次之，跳板和僵尸网络较小
          return params.data.isTarget ? 15 : (params.data.isC2 ? 12 : 8);
        },
        itemStyle: {
          shadowBlur: 15,
          // 根据类型赋予不同发光颜色
          color: (params) => params.data.isTarget ? colors.blue : (params.data.isC2 ? '#FF00FF' : colors.red)
        },
        // 👇 这里就是让中文 name 显示出来的关键配置
        label: {
          show: true,
          position: 'top', // 标签显示在节点右侧
          formatter: '{b}',  // {b} 代表数据中的 name 字段
          distance: 15,
          textStyle: {
            color: '#fff',
            fontSize: 12,
            backgroundColor: 'rgba(0, 0, 0, 0.6)', // 黑色半透明背景，防止看不清文字
            padding: [4, 8],
            borderRadius: 4,
            borderWidth: 1,
            borderColor: 'rgba(255,255,255,0.2)'
          }
        },
        data: [
          // 目标节点
          { name: '核心服务器\n(10.0.0.10)', value: [116.46, 39.92, 0] },
          // 攻击者（主控 C2）
          { name: '攻击节点\n(东欧)', value: [30.5, 50.5, 0] },
          // 跳板机
          { name: '跳板节点\n(法兰克福)', value: [8.68, 50.11, 0] },
          // 僵尸网络节点 (形成网状)
          { name: '跳板节点\n(东京)', value: [139.69, 35.68, 0] },
          { name: '跳板节点\n(纽约)', value: [-74.00, 40.71, 0] }
        ]
      },

      // === 2. 攻击飞线 (多跳与网状结构) ===
      {
        type: 'lines3D',
        coordinateSystem: 'globe',
        effect: {
          show: true,
          period: 2.5,        // 动画周期
          trailWidth: 4,      // 拖尾宽度
          trailLength: 0.3,   // 拖尾长度
          trailOpacity: 1
        },
        lineStyle: {
          width: 1.5,
          color: colors.red,
          opacity: 0.4        // 提高底线透明度，让网状结构更清晰
        },
        blendMode: 'lighter',
        data: [
          // 【多跳攻击路径】
          // 路径 1: 主控 C2 -> 跳板节点
          {
            coords: [ [30.5, 50.5, 0], [8.68, 50.11, 0] ],
            lineStyle: { color: '#FF00FF' } // 特殊颜色区分指令下发
          },
          // 路径 2: 跳板节点 -> 核心服务器 (完成多跳)
          {
            coords: [ [8.68, 50.11, 0], [116.46, 39.92, 0] ]
          },

          // 【网状 DDoS 攻击路径】
          // 路径 3: 纽约僵尸网络 -> 核心服务器
          {
            coords: [ [-74.00, 40.71, 0], [116.46, 39.92, 0] ]
          },
          // 路径 4: 东京僵尸网络 -> 核心服务器
          {
            coords: [ [139.69, 35.68, 0], [116.46, 39.92, 0] ]
          },
          
          // 【C2 操控网状路径】
          // 路径 5: 主控 C2 -> 纽约僵尸网络 (跨越大西洋的控制线)
          {
            coords: [ [30.5, 50.5, 0], [-74.00, 40.71, 0] ],
            lineStyle: { color: '#FF00FF', opacity: 0.1, type: 'dashed' }, // 控制线可以暗一点
            effect: { trailColor: '#FF00FF' }
          }
        ]
      }
    ]
  });

  // 将新图表推入数组，统一管理自适应和销毁
  charts.push(alarmTrendChart, terminalDistChart, autoStatsChart, globeChart);
};

onMounted(() => {
  initCharts();
  window.addEventListener('resize', handleResize);
});

onUnmounted(() => {
  window.removeEventListener('resize', handleResize);
  charts.forEach(chart => chart.dispose());
});

const handleResize = () => {
  charts.forEach(chart => chart.resize());
};
</script>

<style scoped>
/* --- 全局与重置 --- */
* { box-sizing: border-box; margin: 0; padding: 0; }
ul { list-style: none; }
.text-blue { color: #00CFFF; }
.text-green { color: #00FF7F; }

/* --- 容器与自适应 --- */
.screen-wrapper {
  width: 100vw; height: 100vh;
  background-color: #000; overflow: hidden; position: relative;
  margin: 0 !important;
  padding: 0 !important;
}
.video-bg {
  position: absolute; top: 0; left: 0; width: 100%; height: 100%;
  object-fit: cover; z-index: 0;
}
.video-overlay {
  position: absolute; top: 0; left: 0; width: 100%; height: 100%;
  background: rgba(0, 5, 16, 0.5); z-index: 0;
}
.screen-container {
  width: 100%; height: 100%;
  position: relative;
  margin: 0;
  padding: 0;
  background: transparent;
  color: #fff; font-family: 'Helvetica Neue', Arial, sans-serif;
  display: flex; flex-direction: column;
  z-index: 1;
}

/* 返回按钮 */
.back-btn {
  position: absolute; top: 20px; left: 20px; z-index: 100;
  padding: 10px 20px; background: rgba(0, 207, 255, 0.2);
  border: 1px solid #00CFFF; color: #00CFFF; border-radius: 4px;
  cursor: pointer; font-size: 14px; transition: all 0.3s;
}
.back-btn:hover {
  background: rgba(0, 207, 255, 0.4);
}

/* 装饰背景特效 */
.bg-glow {
  position: absolute; width: 100%; height: 100%; top: 0; left: 0;
  background: url('data:image/svg+xml;utf8,<svg width="100%" height="100%" xmlns="http://www.w3.org/2000/svg"><defs><pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M 40 0 L 0 0 0 40" fill="none" stroke="rgba(0,207,255,0.05)" stroke-width="1"/></pattern></defs><rect width="100%" height="100%" fill="url(#grid)"/></svg>');
  pointer-events: none; z-index: 0;
}

/* --- 顶部状态栏 --- */
.main-header {
  height: 8vh; min-height: 50px; display: flex; justify-content: space-between; align-items: center;
  padding: 0 2%; background: linear-gradient(180deg, rgba(0,26,51,0.9) 0%, rgba(0,26,51,0.4) 100%);
  border-bottom: 1px solid rgba(0, 207, 255, 0.3);
  z-index: 1;
}
.header-side { width: 30%; display: flex; align-items: center; font-size: clamp(12px, 1.2vw, 16px); }
.right-side { justify-content: flex-end; gap: 3%; }
.header-title { font-size: clamp(18px, 2.5vw, 32px); font-weight: bold; letter-spacing: 2px; text-shadow: 0 0 10px rgba(0,207,255,0.5); color: #00CFFF; }

/* --- 主体布局 --- */
.main-content {
  flex: 1; display: flex; padding: 1%; gap: 1%; z-index: 1; overflow: hidden;
}
.panel-column { flex: 1; display: flex; flex-direction: column; gap: 1%; min-width: 0; }
.panel-column > .panel-box { flex: 1; }
.center-column { flex: 1.2; display: flex; flex-direction: column; gap: 1%; }

/* --- 面板通用样式 --- */
.panel-box {
  background: rgba(0, 15, 30, 0.4); border: 1px solid rgba(0, 207, 255, 0.3);
  padding: 1%; position: relative; display: flex; flex-direction: column;
  backdrop-filter: blur(5px);
}
.panel-box::before { 
  content: ""; position: absolute; top: -1px; left: -1px; width: 15px; height: 15px;
  border-top: 2px solid #00CFFF; border-left: 2px solid #00CFFF;
}
.panel-box::after {
  content: ""; position: absolute; bottom: -1px; right: -1px; width: 15px; height: 15px;
  border-bottom: 2px solid #00CFFF; border-right: 2px solid #00CFFF;
}
.panel-title {
  font-size: clamp(14px, 1.2vw, 18px); color: #fff; margin-bottom: 2%;
  padding-left: 10px; border-left: 4px solid #00CFFF;
  background: linear-gradient(90deg, rgba(0,207,255,0.2) 0%, transparent 100%);
  z-index: 2; /* 确保标题浮在地球图表之上 */
}
.chart-container { flex: 1; min-height: 150px; }

/* --- 左侧：滚动列表 --- */
.list-panel { flex: 1; }
.list-header { display: flex; color: #00CFFF; font-size: clamp(11px, 1vw, 14px); padding-bottom: 10px; border-bottom: 1px solid rgba(0,207,255,0.3); margin-bottom: 10px; }
.list-header span, .list-item span { flex: 1; text-align: center; }
.scroll-wrap { flex: 1; overflow: hidden; position: relative; }
.scroll-list.animating { animation: scrollUp 10s linear infinite; }
.list-item { display: flex; padding: 8px 0; font-size: clamp(11px, 1vw, 14px); margin-bottom: 5px; background: rgba(0,207,255,0.05); }
.list-item.critical { color: #FF4500; background: rgba(255,69,0,0.1); border-left: 2px solid #FF4500; }
@keyframes scrollUp { 0% { transform: translateY(0); } 100% { transform: translateY(-50%); } }

/* --- 中间：拓扑图与时序图 --- */
/* 移除了老式的背景图和遮罩，使其成为纯净的 Flex 容器 */
.center-top { 
  flex: 3; 
  position: relative;
  display: flex;
  flex-direction: column;
}
.globe-container {
  width: 100%;
  flex: 1;
}

.center-bottom { flex: 0.4!important; min-height: 120px; }

/* --- 时序图 --- */
.timeline-container { display: flex; justify-content: space-between; align-items: center; padding: 2% 0; height: 100%; gap: 1%; }
.step { display: flex; flex-direction: column; align-items: center; position: relative; width: 18%; text-align: center; }
.icon-circle {
  width: clamp(35px, 4vw, 45px); height: clamp(35px, 4vw, 45px); border: 2px solid #00CFFF; border-radius: 50%;
  display: flex; align-items: center; justify-content: center; font-size: clamp(12px, 1.5vw, 18px); font-weight: bold;
  background: rgba(0,207,255,0.1); margin-bottom: 8px; color: #00CFFF; box-shadow: 0 0 10px rgba(0,207,255,0.5);
}
.step-text h4 { font-size: clamp(10px, 1.2vw, 14px); color: #fff; margin-bottom: 3px; }
.step-text p { font-size: clamp(9px, 1vw, 12px); color: #aaa; }
.arrow {
  position: absolute; top: calc(clamp(35px, 4vw, 45px) / 2); right: -30%; width: 60%; height: 2px;
  background: linear-gradient(90deg, #00CFFF, transparent);
}

/* --- 右侧：任务与数据格 --- */
.task-list { flex: 1; display: flex; flex-direction: column; gap: 8px; overflow-y: auto; }
.task-card {
  background: rgba(255,215,0,0.05); border: 1px solid rgba(255,215,0,0.3); padding: 8px; border-radius: 4px;
}
.task-header { color: #FFD700; font-weight: bold; margin-bottom: 5px; font-size: clamp(12px, 1.2vw, 14px); }
.task-body { font-size: clamp(11px, 1vw, 13px); color: #ccc; margin-bottom: 8px; line-height: 1.5; }
.ai-suggest { color: #00FF7F; font-weight: bold; }
.task-actions { display: flex; gap: 8px; }
.btn {
  flex: 1; padding: 6px 0; border: none; cursor: pointer; color: #fff; border-radius: 2px; font-size: clamp(10px, 1vw, 12px);
}
.btn.confirm { background: #004e92; border: 1px solid #00CFFF; }
.btn.reject { background: transparent; border: 1px solid #666; color: #aaa; }
.btn:hover { filter: brightness(1.2); }

.grid-panel { flex: none; min-height: 180px; margin-top: auto; }
.data-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; height: 100%; }
.data-cell {
  background: rgba(0,207,255,0.05); display: flex; flex-direction: column; justify-content: center; align-items: center; border: 1px solid rgba(0,207,255,0.1);
}
.data-cell .label { font-size: clamp(11px, 1vw, 14px); color: #aaa; margin-bottom: 5px; }
.data-cell .value { font-size: clamp(16px, 2vw, 24px); font-weight: bold; }
</style>