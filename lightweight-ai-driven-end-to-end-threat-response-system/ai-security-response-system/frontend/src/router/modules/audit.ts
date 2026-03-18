const Layout = () => import("@/layout/index.vue");

export default {
  path: "/audit",
  redirect: "/audit/index",
  component: Layout,
  meta: {
    icon: 'material-symbols:fact-check',
    title: "审计日志",
    rank: 4
  },
  children: [
    {
      path: "/audit/index",
      name: "Audit",
      component: () => import("@/views/security/audit/index.vue"),
      meta: { title: "审计日志" }
    }
  ]
} satisfies RouteConfigsTable;