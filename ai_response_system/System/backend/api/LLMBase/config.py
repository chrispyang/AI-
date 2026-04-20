"""
LLM 配置管理模块

优先从环境变量读取，环境变量不存在时使用默认值。
建议在生产环境中通过 .env 文件或系统环境变量配置。

环境变量:
  LLM_BASE_URL   - LM Studio 服务地址（默认已写入实验室地址）
  LLM_API_KEY    - API 密钥
  LLM_MODEL_NAME - 模型名称（从 LM Studio 加载的模型，留空时自动获取）
  LLM_TIMEOUT    - 请求超时秒数
  LLM_MAX_TOKENS - 最大生成 token 数
  LLM_TEMPERATURE - 采样温度
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass
class LLMConfig:
    """LM Studio 离线大模型配置"""

    # 实验室服务器地址（LM Studio OpenAI 兼容接口）
    base_url: str = field(
        default_factory=lambda: os.environ.get(
            "LLM_BASE_URL", "http://nps.ics2.cn:10034/v1"
        )
    )

    # API 密钥
    api_key: str = field(
        default_factory=lambda: os.environ.get(
            "LLM_API_KEY", "sk-lm-MUVfP7qV:ZLrmogT9jjCKxkUTs62n"
        )
    )

    # 模型名称（与 LM Studio 中加载的模型 ID 一致）
    model_name: str = field(
        default_factory=lambda: os.environ.get("LLM_MODEL_NAME", "baronllm")
    )

    # 请求超时（秒）
    timeout: int = field(
        default_factory=lambda: int(os.environ.get("LLM_TIMEOUT", "120"))
    )

    # 最大生成 token 数
    max_tokens: int = field(
        default_factory=lambda: int(os.environ.get("LLM_MAX_TOKENS", "2048"))
    )

    # 采样温度（0 = 确定性, 1 = 最高随机性）
    temperature: float = field(
        default_factory=lambda: float(os.environ.get("LLM_TEMPERATURE", "0.3"))
    )

    # 流式输出
    streaming: bool = field(
        default_factory=lambda: os.environ.get("LLM_STREAMING", "false").lower() == "true"
    )

    def __post_init__(self) -> None:
        if not self.base_url.endswith("/v1"):
            self.base_url = self.base_url.rstrip("/") + "/v1"

    def to_dict(self) -> dict:
        return {
            "base_url": self.base_url,
            "model_name": self.model_name or "(auto)",
            "timeout": self.timeout,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "streaming": self.streaming,
        }


# 全局单例
_config: LLMConfig | None = None


def get_config() -> LLMConfig:
    """获取全局 LLM 配置单例"""
    global _config
    if _config is None:
        _config = LLMConfig()
    return _config
