export default {
  path: "/llm",
  redirect: "/llm/index",
  meta: {
    icon: "ri:chat-ai-fill",
    title: "AI 安全助手",
    rank: 5
  },
  children: [
    {
      path: "/llm/index",
      name: "LLM",
      component: () => import("@/views/security/llm/index.vue"),
      meta: { title: "AI 安全助手" }
    }
  ]
} satisfies RouteConfigsTable;
