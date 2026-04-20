<template>
  <el-dialog
    v-model="visible"
    :title="isEdit ? '编辑检测规则' : '新建检测规则'"
    width="720px"
    :close-on-click-modal="false"
    @closed="resetForm"
    align-center
  >
    <el-form :model="form" label-width="90px" class="rule-form">
      <el-row :gutter="20">
        <el-col :span="24">
          <el-form-item label="规则名称" required>
            <el-input v-model="form.name" placeholder="请输入规则名称" />
          </el-form-item>
        </el-col>
        <el-col :span="24">
          <el-form-item label="描述">
            <el-input v-model="form.description" type="textarea" :rows="2" placeholder="请输入规则描述" />
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item label="威胁类型">
            <el-select v-model="form.threat_type" placeholder="选择威胁类型" style="width: 100%">
              <el-option label="可疑命令执行 (suspicious_command)" value="suspicious_command" />
              <el-option label="凭据窃取 (credential_theft)" value="credential_theft" />
              <el-option label="webshell上传 (webshell_upload)" value="webshell_upload" />
              <el-option label="异常进程行为 (anomaly_process)" value="anomaly_process" />
              <el-option label="注册表异常 (registry_anomaly)" value="registry_anomaly" />
              <el-option label="文件篡改 (file_tampering)" value="file_tampering" />
              <el-option label="网络异常 (network_anomaly)" value="network_anomaly" />
              <el-option label="权限提升 (privilege_escalation)" value="privilege_escalation" />
              <el-option label="专家规则 (expert_rule)" value="expert_rule" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item label="严重度" required>
            <el-radio-group v-model="form.severity" class="severity-group">
              <el-radio-button value="critical">严重</el-radio-button>
              <el-radio-button value="high">高危</el-radio-button>
              <el-radio-button value="medium">中危</el-radio-button>
              <el-radio-button value="low">低危</el-radio-button>
            </el-radio-group>
          </el-form-item>
        </el-col>
        <el-col :span="24">
          <el-form-item label="状态">
            <el-radio-group v-model="form.status">
              <el-radio value="active">启用</el-radio>
              <el-radio value="inactive">停用</el-radio>
              <el-radio value="testing">测试中</el-radio>
            </el-radio-group>
          </el-form-item>
        </el-col>
      </el-row>

      <el-divider>匹配条件 (字段间 AND, 同字段值间 OR)</el-divider>

      <div class="conditions-section">
        <div class="condition-row">
          <span class="condition-label">进程名</span>
          <div class="condition-inputs">
            <div v-for="(value, index) in form.conditions.match.process_name" :key="'pn'+index" class="input-item">
              <el-input v-model="form.conditions.match.process_name[index]" placeholder="如: mimikatz.exe" />
              <el-button type="danger" link @click="removeItem('process_name', index)">
                <el-icon><Delete /></el-icon>
              </el-button>
            </div>
            <el-button type="primary" link @click="addItem('process_name')">+ 添加</el-button>
          </div>
        </div>

        <div class="condition-row">
          <span class="condition-label">命令行包含</span>
          <div class="condition-inputs">
            <div v-for="(value, index) in form.conditions.match.command_contains" :key="'cmd'+index" class="input-item">
              <el-input v-model="form.conditions.match.command_contains[index]" placeholder="如: sekurlsa" />
              <el-button type="danger" link @click="removeItem('command_contains', index)">
                <el-icon><Delete /></el-icon>
              </el-button>
            </div>
            <el-button type="primary" link @click="addItem('command_contains')">+ 添加</el-button>
          </div>
        </div>

        <div class="condition-row">
          <span class="condition-label">事件类型</span>
          <div class="condition-inputs">
            <div v-for="(value, index) in form.conditions.match.event_type" :key="'et'+index" class="input-item">
              <el-select v-model="form.conditions.match.event_type[index]" placeholder="选择事件类型" style="width: 180px">
                <el-option label="进程创建 (process_create)" value="process_create" />
                <el-option label="进程退出 (process_exit)" value="process_exit" />
                <el-option label="文件创建 (file_create)" value="file_create" />
                <el-option label="注册表创建 (registry_create)" value="registry_create" />
                <el-option label="网络连接 (network_connect)" value="network_connect" />
                <el-option label="原始事件 (raw_event)" value="raw_event" />
              </el-select>
              <el-button type="danger" link @click="removeItem('event_type', index)">
                <el-icon><Delete /></el-icon>
              </el-button>
            </div>
            <el-button type="primary" link @click="addItem('event_type')">+ 添加</el-button>
          </div>
        </div>

        <div class="condition-row">
          <span class="condition-label">文件路径包含</span>
          <div class="condition-inputs">
            <div v-for="(value, index) in form.conditions.match.file_path_contains" :key="'fp'+index" class="input-item">
              <el-input v-model="form.conditions.match.file_path_contains[index]" placeholder="如: C:\\Temp" />
              <el-button type="danger" link @click="removeItem('file_path_contains', index)">
                <el-icon><Delete /></el-icon>
              </el-button>
            </div>
            <el-button type="primary" link @click="addItem('file_path_contains')">+ 添加</el-button>
          </div>
        </div>

        <div class="condition-row">
          <span class="condition-label">父进程名</span>
          <div class="condition-inputs">
            <div v-for="(value, index) in form.conditions.match.ppname" :key="'pp'+index" class="input-item">
              <el-input v-model="form.conditions.match.ppname[index]" placeholder="如: cmd.exe" />
              <el-button type="danger" link @click="removeItem('ppname', index)">
                <el-icon><Delete /></el-icon>
              </el-button>
            </div>
            <el-button type="primary" link @click="addItem('ppname')">+ 添加</el-button>
          </div>
        </div>

        <div class="condition-row">
          <span class="condition-label">注册表键包含</span>
          <div class="condition-inputs">
            <div v-for="(value, index) in form.conditions.match.registry_key_contains" :key="'rk'+index" class="input-item">
              <el-input v-model="form.conditions.match.registry_key_contains[index]" placeholder="如: HKLM\\Software" />
              <el-button type="danger" link @click="removeItem('registry_key_contains', index)">
                <el-icon><Delete /></el-icon>
              </el-button>
            </div>
            <el-button type="primary" link @click="addItem('registry_key_contains')">+ 添加</el-button>
          </div>
        </div>

        <div class="condition-row">
          <span class="condition-label">原始事件</span>
          <div class="condition-inputs">
            <div v-for="(value, index) in form.conditions.match.original_event" :key="'oe'+index" class="input-item">
              <el-select v-model="form.conditions.match.original_event[index]" placeholder="选择原始事件" style="width: 180px">
                <el-option label="进程启动 (ProcessStart)" value="ProcessStart" />
                <el-option label="进程退出 (ProcessExit)" value="ProcessExit" />
                <el-option label="文件创建 (FileCreate)" value="FileCreate" />
                <el-option label="注册表修改 (RegistryModify)" value="RegistryModify" />
                <el-option label="网络连接 (NetworkConnect)" value="NetworkConnect" />
              </el-select>
              <el-button type="danger" link @click="removeItem('original_event', index)">
                <el-icon><Delete /></el-icon>
              </el-button>
            </div>
            <el-button type="primary" link @click="addItem('original_event')">+ 添加</el-button>
          </div>
        </div>
      </div>

      <el-divider>触发标签</el-divider>

      <div class="labels-section">
        <el-checkbox-group v-model="form.conditions.labels">
          <el-checkbox value="PT1">PT1</el-checkbox>
          <el-checkbox value="PT2">PT2</el-checkbox>
          <el-checkbox value="PT3">PT3</el-checkbox>
          <el-checkbox value="PT4">PT4</el-checkbox>
          <el-checkbox value="PT5">PT5</el-checkbox>
          <el-checkbox value="PT6">PT6</el-checkbox>
          <el-checkbox value="PT7">PT7</el-checkbox>
          <el-checkbox value="PT8">PT8</el-checkbox>
          <el-checkbox value="PT9">PT9</el-checkbox>
          <el-checkbox value="PT10">PT10</el-checkbox>
          <el-checkbox value="PT11">PT11</el-checkbox>
          <el-checkbox value="FT1">FT1</el-checkbox>
          <el-checkbox value="FT7">FT7</el-checkbox>
          <el-checkbox value="FS3">FS3</el-checkbox>
          <el-checkbox value="PS1">PS1</el-checkbox>
          <el-checkbox value="PS2">PS2</el-checkbox>
          <el-checkbox value="PS3">PS3</el-checkbox>
          <el-checkbox value="PS4">PS4</el-checkbox>
          <el-checkbox value="PS5">PS5</el-checkbox>
        </el-checkbox-group>
      </div>
    </el-form>

    <template #footer>
      <el-button @click="visible = false">取消</el-button>
      <el-button type="primary" @click="handleSubmit" :loading="submitting">
        {{ isEdit ? '保存修改' : '保存并立即生效' }}
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { ref, computed, watch } from "vue";
import { ElMessage } from "element-plus";
import { Delete } from "@element-plus/icons-vue";
import { createCustomRule, updateCustomRule, type Rule, type Severity } from "@/api/security";

const props = defineProps<{
  modelValue: boolean;
  rule?: Rule | null;
}>();

const emit = defineEmits<{
  (e: "update:modelValue", value: boolean): void;
  (e: "success"): void;
}>();

const visible = computed({
  get: () => props.modelValue,
  set: (val) => emit("update:modelValue", val)
});

const isEdit = computed(() => !!props.rule);
const submitting = ref(false);

const defaultForm = {
  name: "",
  description: "",
  threat_type: "expert_rule",
  severity: "medium" as Severity,
  status: "active" as "active" | "inactive" | "testing",
  conditions: {
    match: {
      process_name: [] as string[],
      command_contains: [] as string[],
      event_type: [] as string[],
      file_path_contains: [] as string[],
      ppname: [] as string[],
      registry_key_contains: [] as string[],
      original_event: [] as string[]
    },
    labels: [] as string[]
  }
};

const form = ref({ ...defaultForm });

watch(() => props.rule, (newRule) => {
  if (newRule) {
    form.value = {
      name: newRule.name,
      description: newRule.description || "",
      threat_type: newRule.threat_type || "expert_rule",
      severity: newRule.severity,
      status: newRule.status,
      conditions: {
        match: {
          process_name: newRule.conditions?.match?.process_name ? [...newRule.conditions.match.process_name] : [],
          command_contains: newRule.conditions?.match?.command_contains ? [...newRule.conditions.match.command_contains] : [],
          event_type: newRule.conditions?.match?.event_type ? [...newRule.conditions.match.event_type] : [],
          file_path_contains: newRule.conditions?.match?.file_path_contains ? [...newRule.conditions.match.file_path_contains] : [],
          ppname: newRule.conditions?.match?.ppname ? [...newRule.conditions.match.ppname] : [],
          registry_key_contains: newRule.conditions?.match?.registry_key_contains ? [...newRule.conditions.match.registry_key_contains] : [],
          original_event: newRule.conditions?.match?.original_event ? [...newRule.conditions.match.original_event] : []
        },
        labels: newRule.conditions?.labels ? [...newRule.conditions.labels] : []
      }
    };
  }
}, { immediate: true });

function addItem(field: keyof typeof form.value.conditions.match) {
  form.value.conditions.match[field].push("");
}

function removeItem(field: keyof typeof form.value.conditions.match, index: number) {
  form.value.conditions.match[field].splice(index, 1);
}

function resetForm() {
  form.value = JSON.parse(JSON.stringify(defaultForm));
}

async function handleSubmit() {
  if (!form.value.name.trim()) {
    ElMessage.warning("请输入规则名称");
    return;
  }

  const hasCondition = Object.values(form.value.conditions.match).some(arr => arr.length > 0);
  if (!hasCondition && form.value.conditions.labels.length === 0) {
    ElMessage.warning("请至少添加一个匹配条件或触发标签");
    return;
  }

  submitting.value = true;
  try {
    const payload = {
      name: form.value.name,
      description: form.value.description,
      threat_type: form.value.threat_type,
      severity: form.value.severity,
      status: form.value.status,
      conditions: {
        match: {
          process_name: form.value.conditions.match.process_name.filter(s => s.trim()),
          command_contains: form.value.conditions.match.command_contains.filter(s => s.trim()),
          event_type: form.value.conditions.match.event_type.filter(s => s.trim()),
          file_path_contains: form.value.conditions.match.file_path_contains.filter(s => s.trim()),
          ppname: form.value.conditions.match.ppname.filter(s => s.trim()),
          registry_key_contains: form.value.conditions.match.registry_key_contains.filter(s => s.trim()),
          original_event: form.value.conditions.match.original_event.filter(s => s.trim())
        },
        labels: form.value.conditions.labels
      }
    };

    if (isEdit.value && props.rule) {
      await updateCustomRule(props.rule.rule_id, payload);
      ElMessage.success("规则更新成功");
    } else {
      await createCustomRule(payload);
      ElMessage.success("规则创建成功");
    }

    visible.value = false;
    await new Promise(resolve => setTimeout(resolve, 300));
    emit("success");
  } catch (err) {
    ElMessage.error(isEdit.value ? "更新规则失败" : "创建规则失败");
  } finally {
    submitting.value = false;
  }
}
</script>

<style scoped>
.rule-form :deep(.el-form-item) {
  margin-bottom: 18px;
}
.severity-group :deep(.el-radio-button__inner) {
  padding: 8px 12px;
}
.conditions-section {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.condition-row {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  min-height: 32px;
}
.condition-label {
  width: 100px;
  flex-shrink: 0;
  padding-top: 4px;
  font-size: 13px;
  color: #606266;
  justify-content: flex-end;
  text-align: right;
}
.condition-inputs {
  flex: 1;
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}
.input-item {
  display: flex;
  align-items: center;
  gap: 4px;
}
.input-item .el-input {
  width: 180px;
}
.labels-section :deep(.el-checkbox-group) {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 16px;
}
.labels-section :deep(.el-checkbox) {
  margin-right: 0;
}

/* 🌟 限制弹窗内容的最大高度，防止垂直居中时弹窗上下边缘超出屏幕 */
.dialog-scroll-body {
  max-height: calc(100vh - 200px); /* 减去弹窗头部、底部以及上下安全边距 */
  overflow-y: auto;
  overflow-x: hidden;
  padding-right: 12px; /* 给滚动条留出呼吸空间 */
  margin-right: -12px; /* 抵消 padding 带来的视觉偏移 */
}

/* 美化内部滚动条 (可选) */
.dialog-scroll-body::-webkit-scrollbar {
  width: 6px;
}
.dialog-scroll-body::-webkit-scrollbar-thumb {
  background: var(--el-border-color-darker);
  border-radius: 4px;
}
.dialog-scroll-body::-webkit-scrollbar-track {
  background: transparent;
}
</style>
