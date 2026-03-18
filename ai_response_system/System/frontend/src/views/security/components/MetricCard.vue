<template>
  <div class="metric-card" :class="variant">
    <div class="metric-card__label">{{ label }}</div>
    <div class="metric-card__value-row">
      <div class="metric-card__value">{{ value }}</div>
      <div class="metric-card__trend" :class="trend > 0 ? 'up' : trend < 0 ? 'down' : 'flat'">
        {{ trend > 0 ? `+${trend}%` : `${trend}%` }}
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
defineProps<{
  label: string;
  value: string | number;
  trend?: number;
  variant?: "primary" | "danger" | "success" | "warning";
}>();
</script>

<style scoped>
.metric-card {
  padding: 18px 20px;
  border-radius: 16px;
  border: 1px solid #e5e7eb;
  background: linear-gradient(135deg, #fff, #f8fafc);
  box-shadow: 0 10px 24px rgb(15 23 42 / 0.05);
}
.metric-card.primary {
  background: linear-gradient(135deg, #eff6ff, #f8fafc);
}
.metric-card.danger {
  background: linear-gradient(135deg, #fff1f2, #fff);
}
.metric-card.success {
  background: linear-gradient(135deg, #ecfdf5, #fff);
}
.metric-card.warning {
  background: linear-gradient(135deg, #fffbeb, #fff);
}
.metric-card__label {
  font-size: 13px;
  color: #6b7280;
}
.metric-card__value-row {
  display: flex;
  align-items: baseline;
  gap: 10px;
  margin-top: 8px;
}
.metric-card__value {
  font-size: 36px;
  font-weight: 700;
  line-height: 1;
  color: #111827;
}
.metric-card__trend {
  font-size: 14px;
  font-weight: 600;
}
.metric-card__trend.up { color: #16a34a; }
.metric-card__trend.down { color: #dc2626; }
.metric-card__trend.flat { color: #6b7280; }
</style>
