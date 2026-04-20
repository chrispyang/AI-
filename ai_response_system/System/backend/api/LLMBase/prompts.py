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
        "## 告警详情\n"
        "- 攻击场景: {scenario}\n"
        "- 匹配检测标签: {labels}\n"
        "- 严重级别: {severity}\n"
        "- 置信度: {confidence}\n"
        "- 观测到的事件类型: {event_types}\n"
        "- 受影响主机: {hosts}\n"
        "- 受影响进程: {processes}\n"
        "- 相关文件路径: {file_paths}\n"
        "- 相关外联 IP: {ip_addresses}\n\n"
        "请结合你的网络安全知识，对上述告警进行深度分析，按以下结构输出：\n\n"
        "## 🔍 攻击路径还原\n"
        "详细描述攻击者在此场景下可能采取的完整攻击链（初始入侵→横向移动→权限提升→持久化→目标达成），"
        "结合匹配标签说明每个阶段对应的具体技术手法（引用 MITRE ATT&CK 技术 ID）。\n\n"
        "## ⚠️ 威胁影响分析\n"
        "分析该攻击对以下方面的潜在影响：\n"
        "- 数据安全（机密性）\n"
        "- 系统可用性\n"
        "- 横向扩散风险\n"
        "- 持久化/后门风险\n\n"
        "## 🧠 研判结论\n"
        "- 真实攻击可能性：（高/中/低）及理由\n"
        "- 当前攻击阶段研判：（已完成/进行中/早期信号）\n"
        "- 是否有误报可能：如有，说明可能的良性原因\n\n"
        "## 🚨 优先响应行动\n"
        "按优先级列出3-5条最紧迫的具体响应措施，每条注明执行对象和方法。\n"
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

# ---------------------------------------------------------------------------
# 6. 通用安全助手对话模板
# ---------------------------------------------------------------------------

CHAT_SYSTEM_PROMPT = (
    "你是一名专业的 AI 安全助手，主要帮助用户解答网络安全、系统安全、日志分析、"
    "威胁情报、APT 攻击研究等相关问题。"
    "当用户提供了具体告警上下文时，围绕该告警进行分析；"
    "否则正常回答用户的问题，不要强行套用安全分析模板。"
    "语言简洁专业，使用中文回答。"
)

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


# ---------------------------------------------------------------------------
# 7. 应急处置方案 + PowerShell 命令一体化模板
# ---------------------------------------------------------------------------

RESPONSE_PLAN_WITH_SCRIPT_PROMPT = ChatPromptTemplate.from_messages([
    SystemMessagePromptTemplate.from_template(
        "你是网络安全应急响应专家。"
        "输出必须简洁、具体、可直接执行，禁止输出废话、解释性文字或占位符。"
        "所有 PowerShell 代码必须是真实可运行的命令，不允许出现 [内容] 或 TODO 等占位符。"
        "使用中文标题，代码块用英文。"
    ),
    HumanMessagePromptTemplate.from_template(
        "告警信息：\n"
        "- 攻击场景: {scenario}\n"
        "- 严重级别: {severity}\n"
        "- 受影响进程: {processes}\n"
        "- 相关文件: {file_paths}\n"
        "- 相关 IP: {ip_addresses}\n"
        "- 匹配标签: {labels}\n\n"
        "请严格按以下格式输出，每个章节内容必须针对上述告警具体填写：\n\n"
        "## 📋 处置建议\n\n"
        "**威胁研判**：（1句话说明此攻击场景的核心危害）\n\n"
        "**立即处置**\n"
        "- （针对该场景的具体行动，3-5条，不要泛泛而谈）\n\n"
        "**短期修复**\n"
        "- （针对该场景的修复措施，2-3条）\n\n"
        "## 💻 PowerShell 处置命令\n\n"
        "以下命令根据告警中的进程名、文件路径、IP 地址直接生成，可在受害主机上执行：\n\n"
        "```powershell\n"
        "# 1. 终止可疑进程\n"
        "Stop-Process -Name \"{processes}\" -Force -ErrorAction SilentlyContinue\n\n"
        "# 2. 检查当前网络连接（重点关注可疑 IP）\n"
        "Get-NetTCPConnection | Where-Object {{ $_.RemoteAddress -like '*{ip_addresses}*' }} | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State\n\n"
        "# 3. 阻断可疑 IP 出站连接\n"
        "New-NetFirewallRule -DisplayName 'Block_Suspicious_IP' -Direction Outbound -RemoteAddress '{ip_addresses}' -Action Block -Profile Any\n\n"
        "# 4. 查找并列出可疑文件\n"
        "Get-Item -Path '{file_paths}' -ErrorAction SilentlyContinue\n\n"
        "# 5. 导出当前进程和网络连接快照（取证）\n"
        "Get-Process | Export-Csv $env:TEMP\\process_snapshot.csv -NoTypeInformation\n"
        "Get-NetTCPConnection | Export-Csv $env:TEMP\\network_snapshot.csv -NoTypeInformation\n\n"
        "# 6. 检查计划任务中是否有异常项\n"
        "Get-ScheduledTask | Where-Object {{ $_.TaskPath -notlike '\\Microsoft\\*' }} | Select-Object TaskName,TaskPath,State\n\n"
        "# 7. 检查自启动注册表项\n"
        "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'\n"
        "Get-ItemProperty 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'\n"
        "```\n\n"
        "## ✅ 验证命令\n\n"
        "```powershell\n"
        "# 确认可疑进程已终止\n"
        "Get-Process -Name \"{processes}\" -ErrorAction SilentlyContinue\n\n"
        "# 确认防火墙规则已生效\n"
        "Get-NetFirewallRule -DisplayName 'Block_Suspicious_IP' | Select-Object DisplayName,Enabled,Action\n"
        "```\n"
    ),
])
