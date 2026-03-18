<template>
  <el-tag :type="tagType" effect="light" round>{{ text }}</el-tag>
</template>

<script setup lang="ts">
import { computed } from "vue";
import { actionStatusTextMap, statusTextMap } from "./types";

const props = defineProps<{ value: string; mode?: 'alert' | 'action' }>();
const text = computed(() => {
  const map = props.mode === "action" ? actionStatusTextMap : statusTextMap;
  return map[props.value as keyof typeof map] || props.value;
});
const tagType = computed(() => {
  switch (props.value) {
    case "resolved":
    case "success":
    case "approved":
      return "success";
    case "pending":
    case "waiting":
      return "warning";
    case "processing":
    case "running":
      return "primary";
    case "rejected":
    case "failed":
      return "danger";
    default:
      return "info";
  }
});
</script>
