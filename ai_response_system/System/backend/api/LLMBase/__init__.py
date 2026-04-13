"""
LLMBase - 离线大模型集成模块

对接 LM Studio 部署的离线大语言模型，作为系统智能分析基座。
使用 LangChain 框架进行调用。

模块结构:
  config.py   - 模型配置和环境变量管理
  client.py   - LM Studio OpenAI 兼容客户端
  prompts.py  - 安全分析提示词模板库
  service.py  - 高层威胁分析服务
"""

from .client import get_llm_client, check_llm_health
from .service import LLMAnalysisService, get_llm_service
from .config import LLMConfig

__all__ = [
    "get_llm_client",
    "check_llm_health",
    "LLMAnalysisService",
    "get_llm_service",
    "LLMConfig",
]
