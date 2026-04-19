<template>
  <div class="markdown-render" v-html="renderedContent"></div>
</template>

<script setup lang="ts">
import { computed } from "vue";

interface Props {
  content?: string;
}

const props = withDefaults(defineProps<Props>(), {
  content: ""
});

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
.markdown-render :deep(h2),
.markdown-render :deep(h3),
.markdown-render :deep(h4) {
  margin: 8px 0 6px;
  color: #111827;
  font-weight: 600;
}
.markdown-render :deep(h2) {
  font-size: 14px;
}
.markdown-render :deep(h3) {
  font-size: 13px;
}
.markdown-render :deep(h4) {
  font-size: 13px;
}
.markdown-render :deep(p) {
  margin: 0 0 6px;
  color: #374151;
  line-height: 1.6;
  font-size: 13px;
}
.markdown-render :deep(strong) {
  font-weight: 600;
}
.markdown-render :deep(code) {
  background: #e5e7eb;
  padding: 1px 4px;
  border-radius: 3px;
  font-family: monospace;
  font-size: 12px;
}
.markdown-render :deep(ul),
.markdown-render :deep(ol) {
  margin: 6px 0;
  padding-left: 18px;
}
.markdown-render :deep(li) {
  margin: 3px 0;
  color: #374151;
  font-size: 13px;
}
</style>
