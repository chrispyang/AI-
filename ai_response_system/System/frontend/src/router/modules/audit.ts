const Layout = () => import("@/layout/index.vue");

export default {
  path: "/audit",
  redirect: "/audit/index",
  component: Layout,
  meta: {
    icon: 'material-symbols:fact-check',
    title: "操作记录",
    rank: 7
  },
  children: [
    {
      path: "/audit/index",
      name: "Audit",
      component: () => import("@/views/security/audit/index.vue"),
      meta: { title: "操作记录" }
    }
  ]
} satisfies RouteConfigsTable;