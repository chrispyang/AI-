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
    LOG_ANOMALY_PROMPT,
    EXECUTIVE_SUMMARY_PROMPT,
    MITRE_MAPPING_PROMPT,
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
        """
        调用 LLM 解读威胁场景，生成人类可读分析报告。

        Args:
            scenario:          检测到的攻击场景代码
            matched_labels:    规则引擎匹配的标签列表
            severity:          严重级别 (low/medium/high/critical)
            confidence:        置信度 (0.0 ~ 1.0)
            normalized_events: 规范化的事件列表

        Returns:
            {
              "analysis": str,      # LLM 生成的中文分析
              "llm_used": bool,
              "error": str | None   # 调用失败时记录异常
            }
        """
        labels = ", ".join(sorted(matched_labels)) if matched_labels else "无"
        event_types = ", ".join(sorted({e.get("event_type", "unknown") for e in normalized_events}))
        hosts = ", ".join({e.get("host", "unknown") for e in normalized_events if e.get("host")})

        try:
            analysis = self._invoke_chain(
                THREAT_EXPLANATION_PROMPT,
                {
                    "scenario": scenario,
                    "labels": labels,
                    "severity": severity,
                    "confidence": f"{confidence:.0%}",
                    "event_types": event_types,
                    "hosts": hosts or "未知",
                },
            )
            logger.info("LLM 威胁解读完成，场景=%s", scenario)
            return {"analysis": analysis, "llm_used": True, "error": None}
        except Exception as exc:
            logger.warning("LLM 调用失败，降级为静态摘要: %s", exc)
            fallback = (
                f"检测到攻击场景 {scenario}（严重级别: {severity}，置信度: {confidence:.0%}）。"
                f"匹配标签: {labels}。事件类型: {event_types}。"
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
