from __future__ import annotations

from collections import defaultdict

from .rule_loader import load_labels, load_scenarios, load_transitions
from .schemas import SecurityEvent


def _match_expert_rule(match_spec: dict, process: str, cmd: str, path: str,
                       event_type: str, original_event: str, ppname: str,
                       registry_key: str) -> bool:
    """
    对单条专家规则的 match 字段做匹配。
    规则：每个非空字段之间为 AND，字段内各值之间为 OR。
    至少需要一个非空字段，否则视为不匹配（安全默认）。
    """
    checks: list[bool] = []

    if match_spec.get('process_name'):
        checks.append(process in {p.lower() for p in match_spec['process_name']})

    if match_spec.get('command_contains'):
        checks.append(any(s.lower() in cmd for s in match_spec['command_contains']))

    if match_spec.get('event_type'):
        checks.append(event_type in {e.lower() for e in match_spec['event_type']})

    if match_spec.get('file_path_contains'):
        checks.append(any(s.lower() in path for s in match_spec['file_path_contains']))

    if match_spec.get('original_event'):
        checks.append(original_event in {e.lower() for e in match_spec['original_event']})

    if match_spec.get('ppname'):
        checks.append(ppname in {p.lower() for p in match_spec['ppname']})

    if match_spec.get('registry_key_contains'):
        checks.append(any(s.lower() in registry_key for s in match_spec['registry_key_contains']))

    return bool(checks) and all(checks)


class ThreatAnalysisEngine:
    def __init__(self) -> None:
        self.labels = load_labels()
        self.transitions = load_transitions()
        self.scenarios = load_scenarios()
        self.label_index = {item["code"]: item for item in self.labels}

    def infer_direct_labels(self, event: SecurityEvent) -> set[str]:
        labels: set[str] = set()
        event_type = event.event_type.lower()
        cmd = event.command_line.lower()
        path = event.file_path.lower()
        process = event.process_name.lower()
        raw = event.raw or {}
        extra = raw.get("extra_data", raw.get("raw", {})) or {}
        original_event = (extra.get("original_event", "") or "").lower()
        ppname = (extra.get("ppname", "") or "").lower()
        registry_key = (extra.get("registry_key", "") or "").lower()
        args = extra.get("args", {}) or {}

        # ---- 原有 Linux / 通用规则 ----
        if event_type in {"network_connect", "event_recvmsg", "recv", "recvmsg", "socket_connect"}:
            labels.add("PT1")
            labels.add("PT3")

        if event_type in {"file_exec_from_network", "load_elf_from_network", "network_file_execute"}:
            labels.add("PT4")

        if event_type in {"sensitive_file_read", "credential_file_read"} or path.endswith("/etc/passwd"):
            labels.add("PT2")
            labels.add("PS3")

        if event_type in {"shell_command", "command_exec"} or any(
            token in cmd for token in ["bash -c", "sh -c", "curl ", "wget "]
        ):
            labels.add("PT10")

        if event_type in {"nonexistent_file_touch", "suspicious_nonexistent_file"}:
            labels.add("PT11")

        if event_type in {"webshell_file_upload"}:
            labels.add("FT7")

        if event_type in {"webshell_mmap"}:
            labels.add("PT7")

        if event_type in {"webshell_read"}:
            labels.add("PT8")

        if event_type in {"webshell_command_exec"}:
            labels.add("PT9")

        if event_type in {"information_collection"}:
            labels.add("PS4")

        if event_type in {"data_exfiltration"}:
            labels.add("PS5")

        if event_type in {"privilege_escalation"}:
            labels.add("PS2")

        if event_type in {"persistence_change"}:
            labels.add("PS1")

        # ---- Windows / Kellect 事件规则 ----

        # 可疑进程：net.exe / net1.exe 常用于侦察和账户操作
        # Priority 2: 增强命令行检测 - 区分查询vs创建
        if process in {"net.exe", "net1.exe"}:
            cmd_lower = (event.command_line or "").lower()
            
            # 查询操作 -> 信息收集
            if "query" in cmd_lower or ("group" in cmd_lower and "query" in cmd_lower):
                labels.add("PS4")  # 信息收集
            
            # 用户/组创建或修改 -> 持久化 + 命令执行
            if "user" in cmd_lower and ("add" in cmd_lower or "delete" in cmd_lower or "active" in cmd_lower):
                labels.add("PT10")  # 命令执行
                labels.add("PS1")   # 账户创建/修改 = 持久化
            elif "group" in cmd_lower and ("add" in cmd_lower or "delete" in cmd_lower):
                labels.add("PT10")  # 命令执行
                labels.add("PS1")   # 组权限修改 = 持久化
            
            # 共享相关 -> 持久化
            if "share" in cmd_lower and ("/add" in cmd_lower or "/grant" in cmd_lower or "delete" in cmd_lower):
                labels.add("PS1")   # 共享持久化
            
            # 其他net命令 -> 信息收集(备选)
            if not labels:  # 如果没有匹配到上述任何规则，标记为信息收集
                labels.add("PS4")
            
            if ppname in {"powershell.exe", "cmd.exe"}:
                labels.add("PT10")

        # PowerShell 由非标准父进程启动（可能来自 Webshell / RAT）
        if process == "powershell.exe" and ppname not in {"explorer.exe", "svchost.exe", "services.exe", ""}:
            labels.add("PT10")

        # cmd.exe 由 Web 服务或可疑进程启动
        if process == "cmd.exe" and ppname in {"w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe",
                                                  "casrapservice.exe", "php-cgi.exe", "java.exe"}:
            labels.add("PT9")   # Webshell 命令执行
            labels.add("FT7")   # Webshell 上传

        # 凭证获取 — lsass.exe 相关的异常活动
        if process == "lsass.exe" and original_event in {"threadstart"}:
            labels.add("PS3")   # 凭证获取

        # 注册表持久化写入 — Run/RunOnce 键、服务注册
        if event_type == "registry_write":
            persistence_keys = ["\\run\\", "\\runonce\\", "\\services\\",
                                "\\currentversion\\explorer\\", "\\winlogon\\",
                                "\\policies\\explorer\\run"]
            if any(k in registry_key for k in persistence_keys):
                labels.add("PS1")  # 持久化

        # 注册表写入 — 防火墙或安全策略修改
        if event_type == "registry_write":
            security_keys = ["\\firewall", "\\windowsdefender", "\\disableantispy",
                             "\\disableantivirus", "\\securityhealth"]
            if any(k in registry_key for k in security_keys):
                labels.add("PS2")  # 权限提升/安全绕过

        # 注册表查询 — SAM/Security/LSA 表明凭证访问
        if event_type in {"registry_query", "registry_read"}:
            cred_keys = ["\\sam\\", "\\security\\", "\\lsa\\", "\\secrets\\",
                         "\\cachedlogonscount", "\\ntds.dit"]
            if any(k in registry_key for k in cred_keys):
                labels.add("PS3")   # 凭证获取
                labels.add("PT10")

        # 注册表查询 — 枚举启动项/系统信息（侦察）
        if event_type in {"registry_query", "registry_read"}:
            recon_keys = ["\\currentversion\\run", "\\software\\microsoft\\windows nt",
                          "\\system\\currentcontrolset\\services"]
            if any(k in registry_key for k in recon_keys):
                labels.add("PS4")   # 信息收集

        # 网络连接事件 — 任何 network_connection 均标记为 PT1
        if event_type == "network_connection":
            labels.add("PT1")
            labels.add("PT3")

        # 可疑文件操作 — 创建/写入 Web 目录下的脚本文件
        webshell_exts = (".php", ".asp", ".aspx", ".jsp", ".jspx")
        web_dirs = ("\\www\\", "\\inetpub\\", "\\htdocs\\", "\\webapps\\", "\\rapserver\\")
        if path and any(path.endswith(ext) for ext in webshell_exts):
            if any(d in path for d in web_dirs):
                labels.add("FT7")  # Webshell 上传

        # 瑞友天翼 (CAS/Rap) 相关服务 — Solar 靶机场景
        cas_procs = {"casrapservice.exe", "caslicenceserver.exe", "casxmlservice.exe"}
        if process in cas_procs:
            if event_type == "registry_write":
                labels.add("PT10")  # 异常写入活动

        # 进程创建事件中的可疑命令行
        if original_event in {"processstart", "threadstart"}:
            suspicious_cmds = ["whoami", "ipconfig", "tasklist", "netstat", "systeminfo",
                               "reg query", "reg add", "schtasks", "at ", "wmic ",
                               "certutil", "bitsadmin", "mshta", "regsvr32",
                               "rundll32", "msiexec /q"]
            if any(s in cmd for s in suspicious_cmds):
                labels.add("PT10")
                labels.add("PS4")

        # ProcessStart/ProcessCreate 事件中，命令行包含可疑工具也标记
        if event_type in {"process_create", "command_exec", "shell_command"}:
            if any(s in cmd for s in ["whoami", "ipconfig", "tasklist", "netstat",
                                       "systeminfo", "reg query", "reg add",
                                       "schtasks", "wmic ", "certutil", "bitsadmin",
                                       "mshta", "regsvr32", "rundll32"]):
                labels.add("PT10")
                labels.add("PS4")
            # 凭证转储工具
            if any(s in cmd for s in ["sekurlsa", "logonpasswords", "dcsync",
                                       "lsadump", "hashdump", "mimikatz"]):
                labels.add("PS3")
            # 横向移动
            if any(s in cmd for s in ["psexec", "wmiexec", "smbexec", "at \\\\",
                                       "schtasks /s ", "net use \\\\"]):
                labels.add("PS5")

        # 数据外泄工具检测
        exfil_tools = {"rclone.exe", "rclone", "megacmd.exe", "winscp.exe", "pscp.exe"}
        if process in exfil_tools:
            labels.add("PS5")  # 数据外泄

        # 勒索软件特征 — 大量文件操作 + 可疑后缀
        ransomware_exts = (".f910ba", ".encrypted", ".locked", ".crypt")
        if path and any(path.endswith(ext) for ext in ransomware_exts):
            labels.add("PS5")
            labels.add("PS2")

        # ── 多源取证日志检测规则 ────────────────────────────────
        forensic_source = extra.get("forensic_source", "")

        if forensic_source == "windows_event_log":
            eid = extra.get("event_id", "")
            # 账户创建 → 持久化
            if eid == "4720":
                labels.add("PS1")
                labels.add("PT10")
            # 登录失败 → 暴力破解
            if eid == "4625":
                labels.add("PT1")
                labels.add("PT2")
            # 特殊权限 → 权限提升
            if eid == "4672":
                labels.add("PS2")
            # 服务安装 → 持久化 + 命令执行
            if eid in ("4697", "7045"):
                labels.add("PS1")
                labels.add("PT10")
            # 计划任务创建 → 持久化
            if eid in ("4698", "4700"):
                labels.add("PS1")
                labels.add("PT10")
            # 显式凭据登录 → 凭证获取
            if eid == "4648":
                labels.add("PS3")
            # 网络共享访问 → 横向移动
            if eid in ("5140", "5145"):
                labels.add("PS5")
                labels.add("PT1")

        if forensic_source == "file_artifact":
            artifact_type = extra.get("artifact_type", "")
            # Webshell文件
            if artifact_type == "webshell_suspect":
                content = extra.get("content_preview", "").lower()
                webshell_sigs = ["eval(", "system(", "exec(", "shell_exec(",
                                 "passthru(", "base64_decode(", "gzinflate(",
                                 "assert(", "preg_replace(", "<?php"]
                if any(s in content for s in webshell_sigs):
                    labels.add("FT7")   # Webshell上传
                    labels.add("PT9")   # Webshell命令执行
                    labels.add("PT7")   # Webshell内存映射
            # 勒索加密文件
            if artifact_type == "ransomware_encrypted":
                labels.add("PS5")
                labels.add("PS2")
            # rclone数据外泄工具
            if artifact_type == "rclone_tool":
                labels.add("PS5")   # 数据外泄
                labels.add("PT10")
            # 计划任务痕迹
            if artifact_type == "scheduled_task":
                labels.add("PS1")   # 持久化
                labels.add("PT10")
            # 启动项
            if artifact_type == "startup_item":
                labels.add("PS1")   # 持久化

        if forensic_source == "registry_artifact":
            labels.add("PS1")  # 注册表持久化

        if forensic_source == "application_log":
            if extra.get("is_sql_injection"):
                labels.add("PT1")   # 网络入侵
                labels.add("PT10")  # 命令执行
                labels.add("PT7")   # SQL注入 ≈ 应用层利用
            if extra.get("has_webshell_access"):
                labels.add("FT7")   # Webshell
                labels.add("PT8")   # Webshell访问

        if forensic_source == "system_info":
            if extra.get("info_type") == "suspicious_user_detail":
                labels.add("PS1")   # 可疑账户 = 持久化
                labels.add("PT10")

        # ---- 专家自定义规则（来自数据库，立即生效）----
        try:
            from django.apps import apps
            DetectionRule = apps.get_model('api', 'DetectionRule')
            expert_rules = DetectionRule.objects.filter(
                status='active'
            ).exclude(name='builtin-threat-analysis-v1')
            for rule in expert_rules:
                conditions = rule.conditions or {}
                match_spec = conditions.get('match', {})
                if match_spec and _match_expert_rule(
                    match_spec, process, cmd, path,
                    event_type, original_event, ppname, registry_key
                ):
                    for lbl in conditions.get('labels', []):
                        labels.add(lbl)
        except Exception:
            pass  # 数据库不可用时不影响主流程

        return labels

    def apply_transitions(self, event: SecurityEvent, labels: set[str]) -> set[str]:
        expanded = set(labels)
        changed = True
        while changed:
            changed = False
            for rule in self.transitions:
                if event.event_type not in rule["event_types"]:
                    continue
                if rule["source"] in expanded and rule["target"] not in expanded:
                    expanded.add(rule["target"])
                    changed = True
        return expanded

    def match_scenario(self, labels: set[str]) -> str:
        for scenario in self.scenarios:
            matched = True
            for group in scenario["match_all"]:
                if not any(item in labels for item in group["any_of"]):
                    matched = False
                    break
            if matched:
                return scenario["code"]
        return "BENIGN_OR_UNCLASSIFIED"

    def score(self, labels: set[str], scenario: str) -> tuple[str, float, list[str]]:
        label_types = defaultdict(int)
        confidence = 0.15
        matched_rules: list[str] = []

        for label in sorted(labels):
            definition = self.label_index.get(label)
            if not definition:
                continue
            label_types[definition["category"]] += 1
            confidence += definition["confidence_score"]
            matched_rules.append(f"{label}:{definition['description']}")

        confidence = min(round(confidence / 4, 2), 0.99)

        if scenario.endswith("APT") or "APT" in scenario:
            severity = "critical"
        elif scenario != "BENIGN_OR_UNCLASSIFIED":
            severity = "high"
        elif label_types["process"] >= 2:
            severity = "medium"
        else:
            severity = "low"

        return severity, confidence, matched_rules
