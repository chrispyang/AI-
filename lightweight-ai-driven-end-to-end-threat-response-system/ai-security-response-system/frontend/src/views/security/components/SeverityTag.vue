<template>
  <el-tag :type="tagType" effect="light" round>{{ text }}</el-tag>
</template>

<script setup lang="ts">
import { computed } from "vue";
import { severityTextMap } from "./types";

const props = defineProps<{ value: string }>();
const text = computed(() => severityTextMap[props.value as keyof typeof severityTextMap] || props.value);
const tagType = computed(() => {
  switch (props.value) {
    case "critical":
      return "danger";
    case "high":
      return "warning";
    case "medium":
      return "success";
    default:
      return "info";
  }
});
</script>
