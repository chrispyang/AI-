<template>
  <div class="chat-message" :class="{ 'is-user': isUser }">
    <div class="message-content">
      <div class="message-header">
        <span class="message-role">{{ isUser ? '你' : 'AI 安全助手' }}</span>
        <span class="message-time">{{ formatTime(time) }}</span>
      </div>
      <div class="message-body">
        <template v-if="isUser">{{ content }}</template>
        <div v-else class="markdown-content" v-html="renderedContent"></div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from "vue";

interface Props {
  content: string;
  isUser?: boolean;
  time?: string;
}

const props = withDefaults(defineProps<Props>(), {
  isUser: false,
  time: ""
});

function formatTime(isoTime: string): string {
  if (!isoTime) return "";
  const date = new Date(isoTime);
  return date.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" });
}

function parseMarkdown(text: string): string {
  if (!text) return "";
  
  let html = text;
  
  html = html.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  
  html = html.replace(/^### (.+)$/gm, "<h4>$1</h4>");
  html = html.replace(/^## (.+)$/gm, "<h3>$1</h3>");
  html = html.replace(/^# (.+)$/gm, "<h2>$1</h2>");
  
  html = html.replace(/^(\d+)\.\s+(.+)$/gm, "<li>$2</li>");
  html = html.replace(/^[-*]\s+(.+)$/gm, "<li>$1</li>");
  
  html = html.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
  html = html.replace(/\*(.+?)\*/g, "<em>$1</em>");
  html = html.replace(/`(.+?)`/g, "<code>$1</code>");
  
  const lines = html.split("\n");
  const result: string[] = [];
  let inList = false;
  let i = 0;
  
  while (i < lines.length) {
    const line = lines[i];
    const liMatch = line.match(/^<li>(.+)<\/li>$/);
    
    if (liMatch) {
      if (!inList) {
        result.push("<ul>");
        inList = true;
      }
      result.push(`<li>${liMatch[1]}</li>`);
    } else {
      if (inList) {
        result.push("</ul>");
        inList = false;
      }
      if (line.trim()) {
        if (line.match(/^<h[234]>.*<\/h[234]>$/)) {
          result.push(line);
        } else {
          result.push(`<p>${line}</p>`);
        }
      }
    }
    i++;
  }
  
  if (inList) {
    result.push("</ul>");
  }
  
  return result.join("");
}

const renderedContent = computed(() => parseMarkdown(props.content));
</script>

<style scoped>
.chat-message {
  display: flex;
  gap: 12px;
  margin-bottom: 16px;
}
.chat-message.is-user {
  flex-direction: row-reverse;
}
.message-content {
  max-width: fit-content;
  max-width: -moz-fit-content;
  margin-left: 40px;
}
.is-user .message-content {
  margin-left: 0;
  margin-right: 40px;
  text-align: right;
}
.message-header {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 4px;
  font-size: 12px;
  color: #6b7280;
}
.is-user .message-header {
  flex-direction: row-reverse;
}
.message-body {
  padding: 10px 14px;
  border-radius: 12px;
  font-size: 14px;
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-word;
}
.chat-message:not(.is-user) .message-body {
  background: #f3f4f6;
  color: #1f2937;
}
.is-user .message-body {
  background: #3b82f6;
  color: white;
}
.markdown-content :deep(strong) {
  font-weight: 600;
}
.markdown-content :deep(h2),
.markdown-content :deep(h3),
.markdown-content :deep(h4) {
  margin: 8px 0;
  color: #111827;
}
.markdown-content :deep(h2) {
  font-size: 16px;
}
.markdown-content :deep(h3) {
  font-size: 15px;
}
.markdown-content :deep(h4) {
  font-size: 14px;
}
.markdown-content :deep(code) {
  background: #e5e7eb;
  padding: 2px 6px;
  border-radius: 4px;
  font-family: monospace;
  font-size: 13px;
}
.markdown-content :deep(p) {
  margin: 0;
  color: #111827;
}
.chat-message.is-user .markdown-content :deep(p) {
  color: white;
}
.markdown-content :deep(ul),
.markdown-content :deep(ol) {
  margin: 8px 0;
  padding-left: 20px;
}
.markdown-content :deep(li) {
  margin: 4px 0;
}
</style>
