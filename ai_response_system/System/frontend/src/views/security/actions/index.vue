<template>
  <div class="page-wrap">
    <div class="page-header">
      <div>
        <div class="page-title">行动管理</div>
        <div class="page-desc">响应行动列表与执行历史</div>
      </div>
      <el-space>
        <el-select v-model="filters.status" placeholder="状态" clearable style="width: 140px">
          <el-option label="待审批" value="pending" />
          <el-option label="已批准" value="approved" />
          <el-option label="执行中" value="executing" />
          <el-option label="成功" value="success" />
          <el-option label="失败" value="failed" />
          <el-option label="已取消" value="cancelled" />
        </el-select>
        <el-button type="primary" @click="loadData">刷新数据</el-button>
      </el-space>
    </div>

    <div class="actions-layout">
      <SecurityCard title="响应行动列表">
        <el-table :data="paginatedActions" stripe>
          <el-table-column prop="id" label="行动ID" width="80" />
          <el-table-column prop="alert_id" label="关联告警" width="90" />
          <el-table-column prop="action_type" label="动作类型" width="120" />
          <el-table-column prop="target" label="对象" min-width="140" />
          <el-table-column prop="status" label="状态" width="100">
            <template #default="scope">
              <StatusTag :value="scope.row.status" mode="action" />
            </template>
          </el-table-column>
          <el-table-column prop="requested_at" label="申请时间" min-width="160">
            <template #default="scope">
              {{ formatTime(scope.row.requested_at) }}
            </template>
          </el-table-column>
          <el-table-column prop="executor" label="执行者" width="100">
            <template #default="scope">
              {{ scope.row.executor || '-' }}
            </template>
          </el-table-column>
          <el-table-column label="操作" width="160">
            <template #default="scope">
              <el-space>
                <el-button v-if="scope.row.status === 'pending'" size="small" type="primary" @click="openApproval(scope.row)">批准</el-button>
                <el-button v-if="scope.row.status === 'pending'" size="small" type="danger" plain @click="cancelAction(scope.row)">取消</el-button>
                <el-button v-if="scope.row.status === 'approved' || scope.row.status === 'executing'" size="small" type="warning" @click="executeAction(scope.row)">执行</el-button>
              </el-space>
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination-wrap">
          <el-pagination
            v-model:current-page="currentPage"
            v-model:page-size="pageSize"
            :total="filteredActions.length"
            layout="total, prev, pager, next"
          />
        </div>
      </SecurityCard>

      <SecurityCard title="执行历史">
        <el-table :data="historyActions" stripe>
          <el-table-column prop="id" label="行动ID" width="80" />
          <el-table-column prop="action_type" label="类型" width="120" />
          <el-table-column prop="target" label="对象" min-width="150" />
          <el-table-column prop="requested_at" label="开始时间" min-width="160">
            <template #default="scope">
              {{ formatTime(scope.row.requested_at) }}
            </template>
          </el-table-column>
          <el-table-column prop="executed_at" label="结束时间" min-width="160">
            <template #default="scope">
              {{ scope.row.executed_at ? formatTime(scope.row.executed_at) : '-' }}
            </template>
          </el-table-column>
          <el-table-column label="结果" width="100">
            <template #default="scope">
              <StatusTag :value="scope.row.status" mode="action" />
            </template>
          </el-table-column>
        </el-table>
        <div class="console-box">
          <div class="console-title">执行日志</div>
          <pre>{{ consoleText }}</pre>
        </div>
      </SecurityCard>
    </div>

    <el-dialog v-model="dialogVisible" title="审批行动" width="520px">
      <div v-if="currentAction" class="approval-box">
        <div class="approval-row"><span>行动ID</span><b>{{ currentAction.id }}</b></div>
        <div class="approval-row"><span>关联告警</span><b>{{ currentAction.alert_id }}</b></div>
        <div class="approval-row"><span>对象</span><b>{{ currentAction.target }}</b></div>
        <div class="approval-row"><span>动作</span><b>{{ currentAction.action_type }}</b></div>
        <el-input v-model="comment" type="textarea" :rows="5" placeholder="请输入审批意见" />
      </div>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" @click="approve">确认通过</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { fetchActions, type Action, type ActionStatus } from "@/api/security";
import SecurityCard from "../components/SecurityCard.vue";
import StatusTag from "../components/StatusTag.vue";

const actions = ref<Action[]>([]);
const dialogVisible = ref(false);
const currentAction = ref<Action | null>(null);
const comment = ref("");
const consoleText = ref("等待执行...\n");
const currentPage = ref(1);
const pageSize = ref(20);
const filters = ref({ status: "" });

const filteredActions = computed(() => {
  if (!filters.value.status) return actions.value;
  return actions.value.filter(item => item.status === filters.value.status);
});

const paginatedActions = computed(() => {
  const start = (currentPage.value - 1) * pageSize.value;
  return filteredActions.value.slice(start, start + pageSize.value);
});

const historyActions = computed(() =>
  actions.value.filter(item => ["success", "failed", "cancelled"].includes(item.status))
);

function formatTime(timeStr: string): string {
  if (!timeStr) return "-";
  const date = new Date(timeStr);
  return date.toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" });
}

async function loadData() {
  try {
    const result = await fetchActions();
    actions.value = result;
  } catch {
    ElMessage.error("获取行动列表失败");
  }
}

function openApproval(row: Action) {
  currentAction.value = row;
  comment.value = `同意执行 ${row.action_type}`;
  dialogVisible.value = true;
}

function approve() {
  if (!currentAction.value) return;
  currentAction.value.status = "approved";
  currentAction.value.executor = "admin";
  currentAction.value.result = comment.value;
  consoleText.value = `执行对象: ${currentAction.value.target}\n动作类型: ${currentAction.value.action_type}\n审批意见: ${comment.value}\n\n状态: 已批准，等待执行`;
  dialogVisible.value = false;
  ElMessage.success("行动已批准");
}

function executeAction(row: Action) {
  row.status = "executing";
  consoleText.value = `正在执行: ${row.action_type}\n目标: ${row.target}\n`;
  setTimeout(() => {
    row.status = "success";
    row.executed_at = new Date().toISOString();
    consoleText.value += `执行结果: success\n执行时间: ${formatTime(row.executed_at)}`;
    ElMessage.success("行动执行完成");
  }, 1500);
}

function cancelAction(row: Action) {
  row.status = "cancelled";
  row.result = "人工取消";
  row.executed_at = new Date().toISOString();
  ElMessage.warning(`行动 ${row.id} 已取消`);
}
</script>

<style scoped>
.page-wrap { display: flex; flex-direction: column; gap: 16px; }
.page-title { font-size: 24px; font-weight: 700; color: #111827; }
.page-desc { margin-top: 4px; color: #6b7280; font-size: 13px; }
.page-header { display: flex; justify-content: space-between; align-items: center; }
.actions-layout { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.pagination-wrap { margin-top: 16px; display: flex; justify-content: flex-end; }
.console-box { margin-top: 16px; padding: 14px; border-radius: 12px; background: #111827; color: #d1d5db; }
.console-title { margin-bottom: 8px; color: #fff; font-weight: 600; }
.console-box pre { margin: 0; white-space: pre-wrap; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
.approval-box { display: flex; flex-direction: column; gap: 14px; }
.approval-row { display: flex; justify-content: space-between; color: #4b5563; }
.approval-row b { color: #111827; }
@media (max-width: 1200px) { .actions-layout { grid-template-columns: 1fr; } }
</style>
