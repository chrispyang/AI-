<template>
  <div class="page-wrap">
    <div class="page-header">
      <div>
        <div class="page-title">专家检测规则管理</div>
        <div class="page-desc">自定义威胁检测规则，保存后立即生效 · 内置17项原子标签 · 9类威胁场景</div>
      </div>
      <el-space>
        <el-input
          v-model="searchText"
          placeholder="搜索规则名称..."
          style="width: 200px"
          clearable
          @keyup.enter="loadData"
        >
          <template #prefix>
            <el-icon><Search /></el-icon>
          </template>
        </el-input>
        <el-select v-model="filters.status" placeholder="状态" clearable style="width: 120px">
          <el-option label="启用" value="active" />
          <el-option label="停用" value="inactive" />
          <el-option label="测试中" value="testing" />
        </el-select>
        <el-select v-model="filters.severity" placeholder="严重度" clearable style="width: 100px">
          <el-option label="严重" value="critical" />
          <el-option label="高危" value="high" />
          <el-option label="中危" value="medium" />
          <el-option label="低危" value="low" />
        </el-select>
        <el-button @click="loadData">
          <el-icon><Refresh /></el-icon>
          刷新
        </el-button>
        <el-button type="success" @click="handleCreate">
          <el-icon><Plus /></el-icon>
          新建规则
        </el-button>
      </el-space>
    </div>

    <!-- ====== 主内容区：左 Tabs (自定义规则 + 内置可视化) ====== -->
    <el-tabs v-model="mainTab" class="main-tabs" type="border-card">
      <!-- TAB: 自定义规则列表 -->
      <el-tab-pane name="custom">
        <template #label>
          <span class="main-tab-label">
            <el-icon><List /></el-icon>
            自定义规则列表
          </span>
        </template>
        <SecurityCard>
          <el-table :data="paginatedRules" stripe highlight-current-row @row-click="handleRowClick">
            <el-table-column prop="rule_id" label="ID" width="250" />
            <el-table-column prop="name" label="规则名称" min-width="200" show-overflow-tooltip />
            <el-table-column prop="threat_type" label="威胁类型" width="200" show-overflow-tooltip />
            <el-table-column label="严重度" width="90">
              <template #default="scope">
                <SeverityTag :value="scope.row.severity" />
              </template>
            </el-table-column>
            <el-table-column label="状态" width="90">
              <template #default="scope">
                <el-tag
                  :type="scope.row.status === 'active' ? 'success' : scope.row.status === 'inactive' ? 'info' : 'warning'"
                  size="small"
                >
                  {{ statusLabel(scope.row.status) }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="版本" width="70">
              <template #default="scope">
                <span class="version-tag">v{{ scope.row.version || 1 }}</span>
              </template>
            </el-table-column>
            <el-table-column label="匹配条件" min-width="350">
              <template #default="scope">
                <span class="condition-preview">
                  {{ formatConditions(scope.row.conditions) }}
                </span>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="140" fixed="right">
              <template #default="scope">
                <el-space>
                  <el-button size="small" type="primary" link @click.stop="handleEdit(scope.row)">编辑</el-button>
                  <el-button
                    size="small"
                    :type="scope.row.status === 'active' ? 'warning' : 'success'"
                    link
                    @click.stop="toggleStatus(scope.row)"
                  >
                    {{ scope.row.status === 'active' ? '停用' : '启用' }}
                  </el-button>
                  <el-button size="small" type="danger" link @click.stop="deleteRule(scope.row)">删除</el-button>
                </el-space>
              </template>
            </el-table-column>
          </el-table>
          <div class="pagination-wrap">
            <el-pagination
              v-model:current-page="currentPage"
              v-model:page-size="pageSize"
              :total="filteredRules.length"
              layout="total, prev, pager, next"
            />
          </div>
        </SecurityCard>
      </el-tab-pane>

      <!-- TAB: 内置规则可视化 -->
      <el-tab-pane name="builtin">
        <template #label>
          <span class="main-tab-label">
            <el-icon><DataAnalysis /></el-icon>
            内置规则可视化
          </span>
        </template>
        <BuiltInRulesViz ref="builtInVizRef" />
      </el-tab-pane>
    </el-tabs>

    <RuleEditDialog
      v-model="dialogVisible"
      :rule="currentRule"
      @success="loadData"
    />
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { Search, Refresh, Plus, List, DataAnalysis } from "@element-plus/icons-vue";
import {
  fetchCustomRules,
  updateCustomRule,
  deleteCustomRule,
  reloadRules,
  type Rule
} from "@/api/security";
import SecurityCard from "../components/SecurityCard.vue";
import SeverityTag from "../components/SeverityTag.vue";
import RuleEditDialog from "./RuleEditDialog.vue";
import BuiltInRulesViz from "./BuiltInRulesViz.vue";

const rules = ref<Rule[]>([]);
const currentPage = ref(1);
const pageSize = ref(20);
const searchText = ref("");
const filters = ref({
  status: "",
  severity: ""
});
const dialogVisible = ref(false);
const currentRule = ref<Rule | null>(null);

const mainTab = ref("custom");
const builtInVizRef = ref<InstanceType<typeof BuiltInRulesViz>>();

const filteredRules = computed(() => {
  let result = rules.value;
  
  if (searchText.value) {
    const keyword = searchText.value.toLowerCase();
    result = result.filter(item => 
      item.name.toLowerCase().includes(keyword) ||
      item.threat_type?.toLowerCase().includes(keyword)
    );
  }
  
  if (filters.value.status) {
    result = result.filter(item => item.status === filters.value.status);
  }
  
  if (filters.value.severity) {
    result = result.filter(item => item.severity === filters.value.severity);
  }
  
  return result;
});

const paginatedRules = computed(() => {
  const start = (currentPage.value - 1) * pageSize.value;
  return filteredRules.value.slice(start, start + pageSize.value);
});

function statusLabel(status: string): string {
  const map: Record<string, string> = { active: "启用", inactive: "停用", testing: "测试中" };
  return map[status] || status;
}

function formatConditions(conditions?: Rule["conditions"]): string {
  if (!conditions?.match) return "-";
  
  const parts: string[] = [];
  const match = conditions.match;
  
  if (match.process_name?.length) {
    parts.push(`进程:${match.process_name.slice(0, 2).join(",")}${match.process_name.length > 2 ? "..." : ""}`);
  }
  if (match.command_contains?.length) {
    parts.push(`命令:${match.command_contains.slice(0, 2).join(",")}${match.command_contains.length > 2 ? "..." : ""}`);
  }
  if (match.event_type?.length) {
    parts.push(`事件:${match.event_type.join(",")}`);
  }
  if (conditions.labels?.length) {
    parts.push(`标签:${conditions.labels.join(",")}`);
  }
  
  return parts.join(" | ") || "-";
}

async function loadData() {
  try {
    const params: { status?: string } = {};
    if (filters.value.status) {
      params.status = filters.value.status;
    }
    rules.value = await fetchCustomRules(params);
    console.log(rules.value);
  } catch {
    ElMessage.error("获取规则列表失败");
  }
}

function handleCreate() {
  currentRule.value = null;
  dialogVisible.value = true;
}

function handleEdit(row: Rule) {
  currentRule.value = row;
  dialogVisible.value = true;
}

function handleRowClick(row: Rule) {
  currentRule.value = row;
}



async function toggleStatus(row: Rule) {
  const newStatus = row.status === "active" ? "inactive" : "active";
  try {
    await updateCustomRule(row.rule_id, { status: newStatus });
    row.status = newStatus;
    ElMessage.success(`规则已${newStatus === "active" ? "启用" : "停用"}`);
  } catch {
    ElMessage.error("操作失败");
  }
}

async function deleteRule(row: Rule) {
  try {
    await ElMessageBox.confirm(
      `确定要删除规则"${row.name}"吗？此操作不可恢复。`,
      "删除确认",
      {
        confirmButtonText: "删除",
        cancelButtonText: "取消",
        type: "warning"
      }
    );
    
    await deleteCustomRule(row.rule_id);
    rules.value = rules.value.filter(item => item.rule_id !== row.rule_id);
    ElMessage.warning("规则已删除");
  } catch (err) {
    if (err !== "cancel") {
      ElMessage.error("删除规则失败");
    }
  }
}

async function handleReload() {
  try {
    await reloadRules();
    ElMessage.success("规则已重新加载");
  } catch {
    ElMessage.error("重载规则失败");
  }
}

onMounted(() => {
  loadData();
});

watch(() => filters.value.status, () => {
  loadData();
});

watch(mainTab, (tab) => {
  if (tab === "builtin") {
    builtInVizRef.value?.activate();
  }
});


</script>

<style scoped>
.page-wrap { display: flex; flex-direction: column; gap: 16px; }
.page-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
.page-title { font-size: 24px; font-weight: 700; color: #111827; }
.page-desc { margin-top: 4px; color: #6b7280; font-size: 13px; }
.pagination-wrap { margin-top: 16px; display: flex; justify-content: flex-end; }
.version-tag {
  display: inline-block;
  padding: 2px 8px;
  background: #f0f2f5;
  border-radius: 4px;
  font-size: 12px;
  color: #606266;
}
.condition-preview {
  font-size: 12px;
  color: #909399;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 350px;
  display: inline-block;
}

/* ---- 主 Tabs ---- */
.main-tabs {
  border-radius: 12px;
  overflow: hidden;
  box-shadow: 0 4px 16px rgb(0 0 0 / 0.04);
}
.main-tabs :deep(.el-tabs__header) {
  background: #f9fafb;
  border-bottom: 1px solid #e5e7eb;
}
.main-tabs :deep(.el-tabs__content) {
  padding: 20px;
  background: #f3f4f6;
  min-height: 400px;
}
.main-tab-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 14px;
  font-weight: 500;
}
.tab-badge {
  margin-left: 4px;
}
.tab-badge :deep(.el-badge__content) {
  font-size: 10px;
}
</style>
