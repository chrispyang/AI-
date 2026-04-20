"""
LLM 高层分析服务

封装所有面向业务的 LLM 调用，对外提供统一的 Python API。
当 LLM 不可用时自动降级为规则引擎的静态描述，保证系统不中断。
"""

from __future__ import annotations

import logging
from typing import Any

from .prompts import (
    THREAT_EXPLANATION_PROMPT,
    RESPONSE_RECOMMENDATION_PROMPT,
    RESPONSE_PLAN_WITH_SCRIPT_PROMPT,
    LOG_ANOMALY_PROMPT,
    EXECUTIVE_SUMMARY_PROMPT,
    MITRE_MAPPING_PROMPT,
    CHAT_SYSTEM_PROMPT,
)

logger = logging.getLogger(__name__)


class LLMAnalysisService:
    """
    LLM 分析服务

    所有方法均有故障降级：LLM 调用失败时返回基于规则引擎的静态摘要，
    并在返回字典中附带 `llm_used: False` 标记。
    """

    def __init__(self) -> None:
        self._llm = None  # 延迟初始化

    def _get_llm(self):
        """延迟获取 LLM 客户端，避免启动时就必须连接"""
        if self._llm is None:
            from .client import get_llm_client
            self._llm = get_llm_client()
        return self._llm

    def _invoke_chain(self, prompt_template, variables: dict) -> str:
        """执行 LangChain 链并返回字符串结果"""
        llm = self._get_llm()
        chain = prompt_template | llm
        response = chain.invoke(variables)
        return response.content

    # ------------------------------------------------------------------
    # 1. 威胁场景解读
    # ------------------------------------------------------------------

    def explain_threat(
        self,
        scenario: str,
        matched_labels: list[str],
        severity: str,
        confidence: float,
        normalized_events: list[dict],
    ) -> dict[str, Any]:
        labels = ", ".join(sorted(matched_labels)) if matched_labels else "无"
        event_types = ", ".join(sorted({e.get("event_type", "unknown") for e in normalized_events})) or "未知"
        hosts = ", ".join({e.get("host", "unknown") for e in normalized_events if e.get("host")}) or "未知"
        processes = ", ".join({e.get("process_name", "") for e in normalized_events if e.get("process_name")}) or "未知"
        file_paths = ", ".join({e.get("file_path", "") for e in normalized_events if e.get("file_path")}) or "无"
        ips = ", ".join({
            e.get("dst_ip", "") or e.get("src_ip", "")
            for e in normalized_events if e.get("dst_ip") or e.get("src_ip")
        }) or "无"

        try:
            analysis = self._invoke_chain(
                THREAT_EXPLANATION_PROMPT,
                {
                    "scenario": scenario,
                    "labels": labels,
                    "severity": severity,
                    "confidence": f"{confidence:.0%}" if confidence else "未知",
                    "event_types": event_types,
                    "hosts": hosts,
                    "processes": processes,
                    "file_paths": file_paths,
                    "ip_addresses": ips,
                },
            )
            logger.info("LLM 威胁解读完成，场景=%s", scenario)
            return {"analysis": analysis, "llm_used": True, "error": None}
        except Exception as exc:
            logger.warning("LLM 调用失败，降级为静态摘要: %s", exc)
            fallback = (
                f"检测到攻击场景 **{scenario}**（严重级别: {severity}）。\n"
                f"匹配标签: {labels}。观测事件类型: {event_types}。\n"
                "请人工进一步研判。"
            )
            return {"analysis": fallback, "llm_used": False, "error": str(exc)}

    # ------------------------------------------------------------------
    # 2. 应急响应建议
    # ------------------------------------------------------------------

    def recommend_response(
        self,
        scenario: str,
        severity: str,
        normalized_events: list[dict],
        recommended_actions: list[str],
    ) -> dict[str, Any]:
        """
        调用 LLM 生成详细的应急响应步骤。

        Returns:
            {
              "response_plan": str,
              "llm_used": bool,
              "error": str | None
            }
        """
        processes = ", ".join({e.get("process_name", "") for e in normalized_events if e.get("process_name")})
        file_paths = ", ".join({e.get("file_path", "") for e in normalized_events if e.get("file_path")})
        ips = ", ".join({e.get("dst_ip", "") or e.get("src_ip", "") for e in normalized_events if e.get("dst_ip") or e.get("src_ip")})
        actions_str = "\n".join(f"- {a}" for a in recommended_actions) or "无自动推荐"

        try:
            plan = self._invoke_chain(
                RESPONSE_RECOMMENDATION_PROMPT,
                {
                    "scenario": scenario,
                    "severity": severity,
                    "processes": processes or "未知",
                    "file_paths": file_paths or "无",
                    "ip_addresses": ips or "无",
                    "recommended_actions": actions_str,
                },
            )
            logger.info("LLM 应急响应方案生成完成")
            return {"response_plan": plan, "llm_used": True, "error": None}
        except Exception as exc:
            logger.warning("LLM 调用失败，降级为基础响应: %s", exc)
            fallback = "\n".join(f"- {a}" for a in recommended_actions) or "- 请人工评估"
            return {"response_plan": fallback, "llm_used": False, "error": str(exc)}

    # ------------------------------------------------------------------
    # 2b. 应急处置方案 + 自动化处置脚本（一体化）
    # ------------------------------------------------------------------

    def recommend_response_with_script(
        self,
        scenario: str,
        severity: str,
        matched_labels: list[str],
        normalized_events: list[dict],
    ) -> dict[str, Any]:
        """
        调用 LLM 同时生成案例处置意见和自动化处置脚本。

        Returns:
            {
              "content": str,       # Markdown 格式，包含处置意见和脚本两个章节
              "llm_used": bool,
              "error": str | None
            }
        """
        labels = ", ".join(sorted(matched_labels)) if matched_labels else "无"
        processes = ", ".join({
            e.get("process_name", "") for e in normalized_events if e.get("process_name")
        }) or "未知"
        file_paths = ", ".join({
            e.get("file_path", "") for e in normalized_events if e.get("file_path")
        }) or "无"
        ips = ", ".join({
            e.get("dst_ip", "") or e.get("src_ip", "")
            for e in normalized_events
            if e.get("dst_ip") or e.get("src_ip")
        }) or "无"

        try:
            content = self._invoke_chain(
                RESPONSE_PLAN_WITH_SCRIPT_PROMPT,
                {
                    "scenario": scenario,
                    "severity": severity,
                    "processes": processes,
                    "file_paths": file_paths,
                    "ip_addresses": ips,
                    "labels": labels,
                },
            )
            logger.info("LLM 应急方案+脚本生成完成，场景=%s", scenario)
            return {"content": content, "llm_used": True, "error": None}
        except Exception as exc:
            logger.warning("LLM 应急方案+脚本生成失败，降级: %s", exc)
            fallback = (
                f"## 一、案例处置意见\n\n"
                f"检测到攻击场景 **{scenario}**（严重级别: {severity}，匹配标签: {labels}）。\n"
                f"请立即隔离受影响主机，保留日志后进行人工研判。\n\n"
                f"## 二、自动化处置脚本\n\n"
                f"LLM 暂时不可用，请手动执行基础隔离命令。\n"
                f"```powershell\n# 隔离网络（示例）\nnetsh advfirewall set allprofiles state on\n```\n"
            )
            return {"content": fallback, "llm_used": False, "error": str(exc)}

    # ------------------------------------------------------------------
    # 3. 单条日志异常研判
    # ------------------------------------------------------------------

    def analyze_log_anomaly(self, event: dict) -> dict[str, Any]:
        """
        对单条未命中规则的可疑事件，请 LLM 给出研判意见。

        Args:
            event: 规范化的 SecurityEvent 字典

        Returns:
            {
              "assessment": str,
              "llm_used": bool,
              "error": str | None
            }
        """
        raw = event.get("raw", {})
        raw_snippet = str(raw)[:300] if raw else "无"

        try:
            assessment = self._invoke_chain(
                LOG_ANOMALY_PROMPT,
                {
                    "event_type": event.get("event_type", "unknown"),
                    "process_name": event.get("process_name", "unknown"),
                    "command_line": event.get("command_line", "无"),
                    "file_path": event.get("file_path", "无"),
                    "dst_ip": event.get("dst_ip", "无"),
                    "raw_snippet": raw_snippet,
                },
            )
            return {"assessment": assessment, "llm_used": True, "error": None}
        except Exception as exc:
            logger.warning("LLM 日志研判失败: %s", exc)
            return {
                "assessment": f"事件类型 {event.get('event_type')} 需要人工研判。",
                "llm_used": False,
                "error": str(exc),
            }

    # ------------------------------------------------------------------
    # 4. 管理层简报
    # ------------------------------------------------------------------

    def generate_executive_summary(
        self,
        detection_result: dict,
        actions_taken: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        生成供管理层阅读的安全事件简报。

        Args:
            detection_result: DetectionResult.to_dict() 的输出
            actions_taken:    已采取的响应行动列表

        Returns:
            {
              "summary": str,
              "llm_used": bool,
              "error": str | None
            }
        """
        hosts = ", ".join(
            {e.get("host", "unknown") for e in detection_result.get("normalized_events", [])}
        ) or "未知"
        actions_str = ", ".join(actions_taken) if actions_taken else "待确认"

        try:
            summary = self._invoke_chain(
                EXECUTIVE_SUMMARY_PROMPT,
                {
                    "analyzed_at": detection_result.get("analyzed_at", "未知"),
                    "hosts": hosts,
                    "scenario": detection_result.get("scenario", "未知"),
                    "severity": detection_result.get("severity", "未知"),
                    "confidence": f"{detection_result.get('confidence', 0):.0%}",
                    "actions_taken": actions_str,
                    "technical_summary": detection_result.get("llm_summary", ""),
                },
            )
            return {"summary": summary, "llm_used": True, "error": None}
        except Exception as exc:
            logger.warning("LLM 简报生成失败: %s", exc)
            return {
                "summary": (
                    f"安全事件摘要：检测到 {detection_result.get('scenario')}，"
                    f"严重级别 {detection_result.get('severity')}，"
                    f"置信度 {detection_result.get('confidence', 0):.0%}。"
                ),
                "llm_used": False,
                "error": str(exc),
            }

    # ------------------------------------------------------------------
    # 5. MITRE ATT&CK 映射
    # ------------------------------------------------------------------

    def map_to_mitre(self, behavior_description: str) -> dict[str, Any]:
        """
        根据行为描述映射 MITRE ATT&CK 技术。

        Returns:
            {
              "mitre_mapping": str,
              "llm_used": bool,
              "error": str | None
            }
        """
        try:
            mapping = self._invoke_chain(
                MITRE_MAPPING_PROMPT,
                {"behavior_description": behavior_description},
            )
            return {"mitre_mapping": mapping, "llm_used": True, "error": None}
        except Exception as exc:
            logger.warning("MITRE ATT&CK 映射失败: %s", exc)
            return {
                "mitre_mapping": "MITRE 映射需要 LLM 支持，请检查 LLM 连接。",
                "llm_used": False,
                "error": str(exc),
            }

    # ------------------------------------------------------------------
    # 6. 通用对话（带历史上下文）
    # ------------------------------------------------------------------

    def chat(
        self,
        question: str,
        history: list[dict] | None = None,
        alert_context: dict | None = None,
    ) -> dict[str, Any]:
        """
        通用对话接口，支持多轮历史和可选的告警上下文。

        Args:
            question:       用户本轮输入
            history:        历史消息列表，每条 {"role": "user"/"assistant", "content": str}
            alert_context:  可选的告警上下文字典（包含 threat_type/severity/alert_id 等）

        Returns:
            {"reply": str, "llm_used": bool, "error": str|None}
        """
        from langchain_core.messages import SystemMessage, HumanMessage, AIMessage

        system_content = CHAT_SYSTEM_PROMPT
        if alert_context:
            system_content += (
                f"\n\n当前用户选择了告警：\n"
                f"- 告警ID: {alert_context.get('alert_id', '未知')}\n"
                f"- 威胁类型: {alert_context.get('threat_type', '未知')}\n"
                f"- 严重级别: {alert_context.get('severity', '未知')}\n"
            )

        messages = [SystemMessage(content=system_content)]

        for h in (history or []):
            role = h.get("role", "")
            content = h.get("content", "")
            if role == "user":
                messages.append(HumanMessage(content=content))
            elif role == "assistant":
                messages.append(AIMessage(content=content))

        messages.append(HumanMessage(content=question))

        try:
            llm = self._get_llm()
            response = llm.invoke(messages)
            return {"reply": response.content, "llm_used": True, "error": None}
        except Exception as exc:
            logger.warning("LLM 对话失败: %s", exc)
            return {
                "reply": "抱歉，AI 助手暂时无法响应，请稍后重试。",
                "llm_used": False,
                "error": str(exc),
            }

    # ------------------------------------------------------------------
    # 工具方法
    # ------------------------------------------------------------------

    def health_check(self) -> dict[str, Any]:
        """检查 LLM 连通性"""
        from .client import check_llm_health
        return check_llm_health()

    def get_config_info(self) -> dict[str, Any]:
        """返回当前 LLM 配置信息（脱敏）"""
        from .config import get_config
        cfg = get_config()
        return cfg.to_dict()


# ---------------------------------------------------------------------------
# 全局单例
# ---------------------------------------------------------------------------
_service: LLMAnalysisService | None = None


def get_llm_service() -> LLMAnalysisService:
    """获取 LLMAnalysisService 全局单例"""
    global _service
    if _service is None:
        _service = LLMAnalysisService()
    return _service
