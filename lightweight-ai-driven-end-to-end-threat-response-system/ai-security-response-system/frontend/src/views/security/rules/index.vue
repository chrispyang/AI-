<template>
  <div class="security-rules">
    <security-card title="规则列表">
      <el-table :data="rules" style="width: 100%">
        <el-table-column prop="name" label="规则名称" width="180" />
        <el-table-column prop="type" label="规则类型" width="120" />
        <el-table-column prop="expression" label="表达式" width="120" />
      </el-table>
    </security-card>
  </div>
</template>
<script setup lang="ts">
import { onMounted, ref } from "vue";
import { fetchRules, mockRules, type Rule } from "@/api/security";
import SecurityCard from "../components/SecurityCard.vue";

const rules = ref<Rule[]>([]);

async function loadData() {
  rules.value = await fetchRules().catch(() => mockRules);
}

onMounted(loadData);
</script>