export default {
  path: "/events",
  redirect: "/events/index",
  meta: {
    icon: "ri:file-list-3-fill",
    title: "日志事件",
    rank: 3
  },
  children: [
    {
      path: "/events/index",
      name: "Events",
      component: () => import("@/views/security/events/index.vue"),
      meta: { title: "日志事件" }
    }
  ]
} satisfies RouteConfigsTable;
