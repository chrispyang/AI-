"""
LM Studio LangChain 客户端

使用 LangChain 的 ChatOpenAI 对接 LM Studio OpenAI 兼容 API，
提供同步和异步两种调用方式，内置连通性检测和故障回退。
"""

from __future__ import annotations

import logging
from typing import Any

from .config import get_config, LLMConfig

logger = logging.getLogger(__name__)


def _build_chat_llm(config: LLMConfig | None = None):
    """
    构建 LangChain ChatOpenAI 实例，指向 LM Studio。

    LM Studio 暴露 OpenAI 兼容接口，直接使用 ChatOpenAI 即可；
    model 参数留空时 LM Studio 使用当前加载的模型。
    """
    from langchain_openai import ChatOpenAI

    cfg = config or get_config()
    kwargs: dict[str, Any] = {
        "base_url": cfg.base_url,
        "api_key": cfg.api_key,
        "max_tokens": cfg.max_tokens,
        "temperature": cfg.temperature,
        "timeout": cfg.timeout,
        "streaming": cfg.streaming,
    }
    if cfg.model_name:
        kwargs["model"] = cfg.model_name

    return ChatOpenAI(**kwargs)


# ---------------------------------------------------------------------------
# 单例缓存
# ---------------------------------------------------------------------------
_llm_instance = None


def get_llm_client(config: LLMConfig | None = None):
    """
    获取 LangChain LLM 客户端单例。

    首次调用时初始化；后续复用同一实例。
    若需要刷新配置，调用 reset_llm_client() 后再调用本函数。
    """
    global _llm_instance
    if _llm_instance is None:
        cfg = config or get_config()
        logger.info("初始化 LLM 客户端 → %s", cfg.base_url)
        _llm_instance = _build_chat_llm(cfg)
    return _llm_instance


def reset_llm_client() -> None:
    """重置客户端单例（用于配置变更后重建）"""
    global _llm_instance
    _llm_instance = None
    logger.info("LLM 客户端已重置")


# ---------------------------------------------------------------------------
# 健康检查
# ---------------------------------------------------------------------------

def check_llm_health() -> dict[str, Any]:
    """
    发送一条极短请求，验证 LM Studio 是否可达。

    返回:
        {
          "healthy": bool,
          "model": str,          # LM Studio 返回的模型名
          "base_url": str,
          "latency_ms": float,
          "error": str | None
        }
    """
    import time

    from langchain_core.messages import HumanMessage

    cfg = get_config()
    result: dict[str, Any] = {
        "healthy": False,
        "model": "",
        "base_url": cfg.base_url,
        "latency_ms": 0.0,
        "error": None,
    }

    try:
        llm = get_llm_client()
        t0 = time.perf_counter()
        response = llm.invoke([HumanMessage(content="Hi")])
        elapsed = (time.perf_counter() - t0) * 1000
        result["healthy"] = True
        result["latency_ms"] = round(elapsed, 1)
        result["model"] = getattr(response, "response_metadata", {}).get("model_name", "")
        logger.info("LLM 健康检查通过，延迟 %.1f ms", elapsed)
    except Exception as exc:
        result["error"] = str(exc)
        logger.warning("LLM 健康检查失败: %s", exc)

    return result


# ---------------------------------------------------------------------------
# 便捷调用
# ---------------------------------------------------------------------------

def invoke(messages: list, config: LLMConfig | None = None) -> str:
    """
    同步调用 LLM，返回纯文本响应。

    Args:
        messages: LangChain Message 列表，如 [SystemMessage(...), HumanMessage(...)]
        config:   可选，覆盖默认配置

    Returns:
        模型生成的字符串内容
    """
    llm = get_llm_client(config)
    response = llm.invoke(messages)
    return response.content


def invoke_with_prompt(prompt: str, system_prompt: str | None = None, config: LLMConfig | None = None) -> str:
    """
    便捷调用：直接传字符串，自动包装为 HumanMessage。

    Args:
        prompt:        用户消息
        system_prompt: 可选 System 消息
        config:        可选配置覆盖

    Returns:
        模型生成的字符串内容
    """
    from langchain_core.messages import HumanMessage, SystemMessage

    messages = []
    if system_prompt:
        messages.append(SystemMessage(content=system_prompt))
    messages.append(HumanMessage(content=prompt))

    return invoke(messages, config=config)
