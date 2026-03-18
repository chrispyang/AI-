export default {
  path: "/alerts",
  redirect: "/alerts/index",
  meta: {
    icon: "ep:list",
    title: "告警列表",
    rank: 2
  },
  children: [
    {
      path: "/alerts/index",
      name: "Alerts",
      component: () => import("@/views/security/alerts/index.vue"),
      meta: { title: "告警列表" }
    }
  ]
} satisfies RouteConfigsTable;