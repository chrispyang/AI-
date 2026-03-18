<template>
  <div class="page-wrap">
    <div class="page-header">
      <div>
        <div class="page-title">行动管理</div>
        <div class="page-desc">包括待审批行动列表与执行历史记录。</div>
      </div>
    </div>

    <div class="actions-layout">
      <SecurityCard title="待审批行动列表">
        <el-table :data="pendingActions" stripe>
          <el-table-column prop="id" label="行动ID" width="110" />
          <el-table-column prop="action_type" label="动作类型" width="120" />
          <el-table-column prop="target" label="对象" min-width="140" />
          <el-table-column prop="suggestion" label="建议/来源" min-width="180" />
          <el-table-column prop="requested_at" label="申请时间" min-width="150" />
          <el-table-column label="操作" width="180">
            <template #default="scope">
              <el-space>
                <el-button size="small" type="primary" @click="openApproval(scope.row)">通过并执行</el-button>
                <el-button size="small" type="danger" plain @click="reject(scope.row)">拒绝</el-button>
              </el-space>
            </template>
          </el-table-column>
        </el-table>
      </SecurityCard>

      <SecurityCard title="执行历史记录">
        <el-table :data="historyActions" stripe>
          <el-table-column prop="id" label="行动ID" width="110" />
          <el-table-column prop="action_type" label="类型" width="120" />
          <el-table-column prop="target" label="对象" min-width="150" />
          <el-table-column prop="requested_at" label="开始时间" min-width="150" />
          <el-table-column prop="executed_at" label="结束时间" min-width="150" />
          <el-table-column label="结果" width="100">
            <template #default="scope">
              <StatusTag :value="scope.row.status" mode="action" />
            </template>
          </el-table-column>
          <el-table-column prop="executor" label="执行者" width="100" />
        </el-table>

        <div class="console-box">
          <div class="console-title">结果回显</div>
          <pre>{{ consoleText }}</pre>
        </div>
      </SecurityCard>
    </div>

    <el-dialog v-model="dialogVisible" title="审批行动" width="520px">
      <div v-if="currentAction" class="approval-box">
        <div class="approval-row"><span>对象</span><b>{{ currentAction.target }}</b></div>
        <div class="approval-row"><span>动作</span><b>{{ currentAction.action_type }}</b></div>
        <div class="approval-row"><span>来源</span><b>{{ currentAction.suggestion }}</b></div>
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
import { computed, ref } from "vue";
import { ElMessage } from "element-plus";
import SecurityCard from "../components/SecurityCard.vue";
import StatusTag from "../components/StatusTag.vue";
import { mockActions, type Action } from "@/api/security";

const actions = ref<Action[]>(JSON.parse(JSON.stringify(mockActions)));
const dialogVisible = ref(false);
const currentAction = ref<Action | null>(null);
const comment = ref("");
const consoleText = ref(`执行脚本 isolation.ps1 ...\n成功，主机隔离已完成。\n\n执行脚本 firewall.ps1 ...\n防火墙规则已下发。`);

const pendingActions = computed(() => actions.value.filter(item => ["waiting", "approved", "running"].includes(item.status)));
const historyActions = computed(() => actions.value.filter(item => ["success", "failed", "rejected"].includes(item.status)).concat(actions.value.filter(item => item.status === "approved")));

function openApproval(row: Action) {
  currentAction.value = row;
  comment.value = `同意执行 ${row.action_type}`;
  dialogVisible.value = true;
}

function approve() {
  if (!currentAction.value) return;
  currentAction.value.status = "success";
  currentAction.value.executor = "admin";
  currentAction.value.executed_at = new Date().toLocaleString();
  currentAction.value.result = comment.value;
  consoleText.value = `执行对象: ${currentAction.value.target}\n动作类型: ${currentAction.value.action_type}\n审批意见: ${comment.value}\n\n执行结果: success`;
  dialogVisible.value = false;
  ElMessage.success("行动已批准并执行完成");
}

function reject(row: Action) {
  row.status = "rejected";
  row.result = "人工拒绝";
  row.executed_at = new Date().toLocaleString();
  ElMessage.warning(`行动 ${row.id} 已拒绝`);
}
</script>

<style scoped>
.page-wrap { display: flex; flex-direction: column; gap: 16px; }
.page-title { font-size: 24px; font-weight: 700; color: #111827; }
.page-desc { margin-top: 4px; color: #6b7280; font-size: 13px; }
.actions-layout { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.console-box { margin-top: 16px; padding: 14px; border-radius: 12px; background: #111827; color: #d1d5db; }
.console-title { margin-bottom: 8px; color: #fff; font-weight: 600; }
.console-box pre { margin: 0; white-space: pre-wrap; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
.approval-box { display: flex; flex-direction: column; gap: 14px; }
.approval-row { display: flex; justify-content: space-between; color: #4b5563; }
.approval-row b { color: #111827; }
@media (max-width: 1200px) { .actions-layout { grid-template-columns: 1fr; } }
</style>
