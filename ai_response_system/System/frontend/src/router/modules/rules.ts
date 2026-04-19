export default {
  path: "/rules",
  redirect: "/rules/index",
  meta: {
    icon: "material-symbols:rule",
    title: "规则管理",
    rank: 6
  },
  children: [
    {
      path: "/rules/index",
      name: "Rules",
      component: () => import("@/views/security/rules/index.vue"),
      meta: {
        title: "规则列表"
      }
    }
  ]
};