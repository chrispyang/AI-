<template>
  <div class="trace-graph-wrapper">
    <div ref="graphContainer" class="graph-container"></div>
    <div v-if="!graphData || graphData.nodes.length === 0" class="empty-mask">
      <el-empty description="暂无溯源图数据" />
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onBeforeUnmount, watch, shallowRef } from 'vue';
import { Graph } from '@antv/g6'; // G6 v5 推荐按需导入 Graph 对象

const props = defineProps<{
  graphData: {
    nodes: any[];
    edges: any[];
  } | null;
}>();

const graphContainer = ref<HTMLElement | null>(null);
const graphInstance = shallowRef<any>(null); 

// 将后端的样式映射为 G6 v5 的扁平化样式规范
const formatGraphData = (data: any) => {
  if (!data) return { nodes: [], edges: [] };

  const nodes = data.nodes.map((node: any) => ({
    id: node.id,
    type: node.style?.shape === 'hexagon' ? 'diamond' : (node.style?.shape || 'circle'),
    // G6 v5 将尺寸和标签配置全部移入了 style 中
    style: {
      size: node.style?.size || 32,
      fill: node.style?.color || '#C6E5FF',
      stroke: node.style?.color || '#5B8FF9',
      lineWidth: 2,
      labelText: node.label,
      labelFontSize: 10,
      labelPlacement: 'bottom',
      labelFill: '#333'
    },
    data: node // 保留原始业务数据
  }));

  const edges = data.edges.map((edge: any) => ({
    source: edge.source,
    target: edge.target,
    style: {
      stroke: '#A3B1BF',
      lineWidth: 1,
      endArrow: true, // v5 箭头配置极简化
      labelText: edge.label,
      labelFontSize: 10,
      labelBackground: true,
      labelBackgroundFill: '#ffffff',
      labelBackgroundOpacity: 0.8
    },
    data: edge
  }));

  return { nodes, edges };
};

const initGraph = () => {
  if (!graphContainer.value) return;

  graphInstance.value = new Graph({
    container: graphContainer.value,
    width: graphContainer.value.clientWidth,
    height: 355,
    autoFit: 'view', // v5 替换了原来的 fitView
    behaviors: ['drag-canvas', 'zoom-canvas', 'drag-element'], // v5 替换了原来的 modes
    layout: {
      type: 'dagre', // 有向无环图布局
      rankdir: 'LR', // Left to Right (从左向右)
      nodesep: 60,   
      ranksep: 90,   
    }
  });

  if (props.graphData && props.graphData.nodes.length > 0) {
    graphInstance.value.setData(formatGraphData(props.graphData));
    graphInstance.value.render();
  }
};

// 监听数据变化，G6 v5 使用 setData + render 进行重绘
watch(() => props.graphData, (newData) => {
  if (graphInstance.value && newData && newData.nodes.length > 0) {
    graphInstance.value.setData(formatGraphData(newData));
    graphInstance.value.render();
  }
}, { deep: true });

onMounted(() => {
  initGraph();
  // 监听窗口大小变化自适应 (v5 使用 resize 方法)
  window.addEventListener('resize', () => {
    if (graphInstance.value && graphContainer.value) {
      graphInstance.value.resize(graphContainer.value.clientWidth, graphContainer.value.clientHeight);
    }
  });
});

onBeforeUnmount(() => {
  if (graphInstance.value) {
    graphInstance.value.destroy();
  }
});
</script>

<style scoped>
.trace-graph-wrapper { 
  position: relative; 
  width: 100%; 
  height: 355px; 
  border: 1px solid var(--el-border-color-lighter); 
  border-radius: 8px; 
  background: #fafafa; 
  overflow: hidden; 
}
.graph-container { width: 100%; height: 100%; }
.empty-mask { 
  position: absolute; 
  top: 0; 
  left: 0; 
  width: 100%; 
  height: 100%; 
  display: flex; 
  justify-content: center; 
  align-items: center; 
  background: rgba(255, 255, 255, 0.9); 
  z-index: 10; 
}
</style>