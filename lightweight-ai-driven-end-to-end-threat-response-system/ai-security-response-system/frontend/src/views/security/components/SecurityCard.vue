<template>
  <div class="security-card">
    <div v-if="title || extra" class="security-card__header">
      <div class="security-card__title">{{ title }}</div>
      <div class="security-card__extra"><slot name="extra">{{ extra }}</slot></div>
    </div>
    <div class="security-card__body"><slot /></div>
  </div>
</template>

<script setup lang="ts">
defineProps<{ title?: string; extra?: string }>();
</script>

<style scoped>
.security-card {
  border-radius: 16px;
  border: 1px solid var(--el-border-color-light);
  background: #fff;
  box-shadow: 0 8px 24px rgb(15 23 42 / 0.06);
}
.security-card__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 18px 12px;
  border-bottom: 1px solid var(--el-border-color-lighter);
}
.security-card__title {
  font-size: 15px;
  font-weight: 600;
  color: #1f2937;
}
.security-card__extra {
  font-size: 12px;
  color: #6b7280;
}
.security-card__body {
  padding: 16px 18px 18px;
}
</style>
