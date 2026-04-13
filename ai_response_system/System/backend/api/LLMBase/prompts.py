"""
威胁分析提示词模板库

所有提示词都使用 LangChain PromptTemplate / ChatPromptTemplate 构建，
方便统一管理、版本化和测试。
"""

from __future__ import annotations

from langchain_core.prompts import ChatPromptTemplate, SystemMessagePromptTemplate, HumanMessagePromptTemplate


# ---------------------------------------------------------------------------
# 系统角色基础定义
# ---------------------------------------------------------------------------

_SYSTEM_ROLE = (
    "你是一名资深网络安全分析师，专注于 APT（高级持续性威胁）攻击研究和事件响应。"
    "你的分析基于 MITRE ATT&CK 框架，输出必须简洁、准确、可操作，使用中文回答。"
)


# ---------------------------------------------------------------------------
# 1. 威胁场景解读模板
# ---------------------------------------------------------------------------

THREAT_EXPLANATION_PROMPT = ChatPromptTemplate.from_messages([
    SystemMessagePromptTemplate.from_template(_SYSTEM_ROLE),
    HumanMessagePromptTemplate.from_template(
        "## 威胁分析结果\n"
        "- 攻击场景: {scenario}\n"
        "- 匹配标签: {labels}\n"
        "- 严重级别: {severity}\n"
        "- 置信度: {confidence}\n"
        "- 观测事件类型: {event_types}\n"
        "- 受影响主机: {hosts}\n\n"
        "请从以下角度展开分析（每项不超过3句话）：\n"
        "1. **攻击路径**：攻击者可能采取了哪些步骤\n"
        "2. **威胁影响**：该攻击对系统或数据的潜在危害\n"
        "3. **研判结论**：是否为真实攻击，置信度评估\n"
        "4. **优先行动**：最紧迫的1~2项响应措施\n"
    ),
])


# ---------------------------------------------------------------------------
# 2. 应急响应建议模板
# ---------------------------------------------------------------------------

RESPONSE_RECOMMENDATION_PROMPT = ChatPromptTemplate.from_messages([
    SystemMessagePromptTemplate.from_template(_SYSTEM_ROLE),
    HumanMessagePromptTemplate.from_template(
        "## 需要制定应急响应方案\n"
        "- 攻击场景: {scenario}\n"
        "- 严重级别: {severity}\n"
        "- 受影响进程: {processes}\n"
        "- 相关文件路径: {file_paths}\n"
        "- 相关 IP 地址: {ip_addresses}\n"
        "- 自动推荐的行动: {recommended_actions}\n\n"
        "请输出结构化的应急响应步骤，格式如下：\n"
        "### 立即处置（0-1小时）\n"
        "[列出紧急行动]\n"
        "### 短期修复（1-24小时）\n"
        "[列出修复措施]\n"
        "### 长期加固（1-7天）\n"
        "[列出安全加固建议]\n"
        "### 取证保全\n"
        "[列出需要保留的证据]\n"
    ),
])


# ---------------------------------------------------------------------------
# 3. 日志异常解读模板（针对可疑但未匹配场景的事件）
# ---------------------------------------------------------------------------

LOG_ANOMALY_PROMPT = ChatPromptTemplate.from_messages([
    SystemMessagePromptTemplate.from_template(_SYSTEM_ROLE),
    HumanMessagePromptTemplate.from_template(
        "## 可疑日志事件（未命中已知规则）\n"
        "- 事件类型: {event_type}\n"
        "- 进程名称: {process_name}\n"
        "- 命令行: {command_line}\n"
        "- 文件路径: {file_path}\n"
        "- 外连 IP: {dst_ip}\n"
        "- 原始数据片段: {raw_snippet}\n\n"
        "请判断：\n"
        "1. 该事件是否存在安全风险（高/中/低/无）\n"
        "2. 最可能对应的 MITRE ATT&CK 技术 ID（如有）\n"
        "3. 建议的下一步调查方向\n"
    ),
])


# ---------------------------------------------------------------------------
# 4. 报告摘要模板（供人工审核使用）
# ---------------------------------------------------------------------------

EXECUTIVE_SUMMARY_PROMPT = ChatPromptTemplate.from_messages([
    SystemMessagePromptTemplate.from_template(
        "你是一名安全事件汇报专员，需要将技术分析结果整理为供管理层阅读的简报。"
        "语言简洁专业，不超过300字，使用中文。"
    ),
    HumanMessagePromptTemplate.from_template(
        "请根据以下信息生成一份安全事件简报：\n\n"
        "- 事件时间: {analyzed_at}\n"
        "- 受影响主机: {hosts}\n"
        "- 攻击场景: {scenario}\n"
        "- 严重级别: {severity}\n"
        "- 置信度: {confidence}\n"
        "- 已采取行动: {actions_taken}\n"
        "- 技术总结: {technical_summary}\n\n"
        "简报格式：\n"
        "**事件概述**：[1-2句]\n"
        "**影响范围**：[受影响资产]\n"
        "**当前状态**：[已处置/处置中/待处置]\n"
        "**风险等级**：[高/中/低]\n"
        "**管理建议**：[1-2句]\n"
    ),
])


# ---------------------------------------------------------------------------
# 5. MITRE ATT&CK 技术映射模板
# ---------------------------------------------------------------------------

MITRE_MAPPING_PROMPT = ChatPromptTemplate.from_messages([
    SystemMessagePromptTemplate.from_template(_SYSTEM_ROLE),
    HumanMessagePromptTemplate.from_template(
        "根据以下观测到的行为特征，识别最匹配的 MITRE ATT&CK 技术：\n\n"
        "观测特征:\n{behavior_description}\n\n"
        "请输出：\n"
        "1. Technique ID（如 T1003.001）\n"
        "2. Technique 名称\n"
        "3. 匹配理由（1-2句）\n"
        "4. 置信度（高/中/低）\n"
    ),
])
