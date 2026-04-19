export default {
  path: "/collector",
  redirect: "/collector/index",
  meta: {
    icon: "ri:database-fill",
    title: "采集器控制",
    rank: 2
  },
  children: [
    {
      path: "/collector/index",
      name: "Collector",
      component: () => import("@/views/security/collector/index.vue"),
      meta: { title: "采集器控制" }
    }
  ]
} satisfies RouteConfigsTable;
