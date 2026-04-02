export default {
  path: "/largescreen",
  redirect: "/largescreen/index",
  meta: {
    icon: "ep:list",
    title: "大屏展示",
    rank: 2
  },
  children: [
    {
      path: "/largescreen/index",
      name: "LargeScreen",
      component: () => import("@/views/security/largescreen/index.vue"),
      meta: {
        title: "大屏展示",
        // 关键配置：标记为全屏模式
        fullScreen: true,
        // 建议：大屏通常不需要缓存，且不需要出现在标签页中
        keepAlive: false,
        hiddenTag: true 
      }
    }
  ]
} satisfies RouteConfigsTable;