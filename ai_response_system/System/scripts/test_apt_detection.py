#!/usr/bin/env python3
"""
APT 攻击场景检测脚本
用真实的 T1003.001 攻击日志验证 analyzer 规则引擎
"""

import json
import sys
from pathlib import Path
from collections import defaultdict
from datetime import datetime

# 添加 analyzer 模块到路径
sys.path.insert(0, str(Path(__file__).parent / "backend" / "api"))

from analyzer.rule_engine import analyze_payload, analyze_payload_batch, rules_overview
from analyzer.schemas import SecurityEvent


def load_logs_from_directory(log_dir: Path) -> list[dict]:
    """从目录加载所有 JSON 日志文件"""
    logs = []
    json_files = sorted(log_dir.glob("*.json"))
    
    print(f"📂 发现 {len(json_files)} 个 JSON 日志文件")
    
    for json_file in json_files:
        try:
            with open(json_file, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            event = json.loads(line)
                            logs.append(event)
                        except json.JSONDecodeError:
                            continue
        except Exception as e:
            print(f"⚠️  读取 {json_file.name} 失败: {e}")
    
    print(f"✓ 加载了 {len(logs)} 条事件日志")
    return logs


def convert_event_to_payload(event: dict) -> dict | None:
    """将 Kellect4APT 日志转换为 analyzer 能理解的 payload 格式"""
    try:
        event_type = event.get("Event", "unknown").lower()
        pid = event.get("PID", 0)
        pname = event.get("PName", "unknown")
        ppid = event.get("PPID", 0)
        ppname = event.get("PPName", "unknown")
        timestamp = event.get("TimeStamp", 0) / 10000000  # Windows FILETIME 转秒
        
        # 将事件类型映射到 analyzer 能识别的类型
        mapped_event_type = _map_event_type(event_type)
        
        # 从 args 中提取有用信息
        args = event.get("args", {})
        
        # 构建 payload
        payload = {
            "source": "kellect4apt",
            "platform": "windows",
            "event_type": mapped_event_type,
            "timestamp": str(datetime.fromtimestamp(timestamp).isoformat()),
            "host": "target-host",
            "process_name": pname,
            "process_pid": pid,
            "parent_pid": ppid,
            "command_line": f"{pname} (parent: {ppname})",
            "file_path": args.get("OpenPath", "") or args.get("FileName", "") or "",
            "src_ip": "",
            "dst_ip": args.get("daddr", "") or "",
            "username": "",
            "severity_hint": "unknown",
            "raw": {
                "event_id": json.dumps(event, default=str),
                "original_event_type": event_type,
                "extra_data": args
            }
        }
        
        return payload
        
    except Exception as e:
        print(f"⚠️  转换事件失败: {e}")
        return None


def _map_event_type(event_type: str) -> str:
    """将 Kellect4APT 事件类型映射到 analyzer 能识别的类型"""
    
    mapping = {
        # 进程相关
        "processcreate": "command_exec",
        "processexecute": "command_exec",
        
        # 文件 I/O
        "fileioread": "file_read",
        "fileiowrite": "file_write",
        "fileiocreate": "file_create",
        
        # 网络连接
        "tcpiprecvipv4": "network_receive",
        "tcpipsendipv4": "network_send",
        "tcpipreceiveipv4": "network_receive",
        
        # 注册表操作
        "registryquery": "registry_read",
        "registrysetvalue": "registry_write",
        "registrycreatekey": "registry_write",
        
        # 其他
        "threadstart": "process_exec",
        "threadend": "process_exit",
    }
    
    return mapping.get(event_type.lower(), event_type.lower())


def detect_apt_patterns(payloads: list[dict]) -> dict:
    """分析所有事件并检测 APT 模式"""
    
    print("\n📊 开始分析事件...")
    print("=" * 80)
    
    # 统计信息
    stats = {
        "total_events": len(payloads),
        "analyzed_events": 0,
        "events_by_type": defaultdict(int),
        "detections": [],
        "process_coverage": defaultdict(set),
        "file_coverage": defaultdict(set),
        "ip_coverage": defaultdict(set),
    }
    
    # 分析
    result = analyze_payload_batch(payloads)
    result_dict = result.to_dict()
    
    stats["analyzed_events"] = len(result_dict.get("normalized_events", []))
    
    # 统计事件类型
    for event in payloads:
        event_type = event.get("event_type", "unknown")
        stats["events_by_type"][event_type] += 1
    
    # 统计进程、文件、IP 覆盖
    for event in payloads:
        if event.get("process_name"):
            stats["process_coverage"][event["process_name"]].add(event.get("process_pid"))
        if event.get("file_path"):
            stats["file_coverage"][event["file_path"]].add(1)
        if event.get("dst_ip"):
            stats["ip_coverage"][event["dst_ip"]].add(1)
    
    # 构建检测结果
    detection = {
        "scenario": result_dict.get("scenario", "BENIGN_OR_UNCLASSIFIED"),
        "severity": result_dict.get("severity", "low"),
        "confidence": result_dict.get("confidence", 0.0),
        "matched_labels": result_dict.get("matched_labels", []),
        "matched_rules": result_dict.get("matched_rules", []),
        "compression_ratio": result_dict.get("compression_summary", {}).get("compression_ratio", 0.0),
        "attack_timeline": result_dict.get("attack_timeline", []),
        "recommended_actions": result_dict.get("recommended_actions", []),
    }
    
    stats["detections"].append(detection)
    
    return stats, result_dict


def print_detection_summary(stats: dict, result_dict: dict):
    """打印检测摘要"""
    
    print("\n🎯 检测结果摘要")
    print("=" * 80)
    
    detection = stats["detections"][0]
    
    print(f"📌 攻击场景: {detection['scenario']}")
    print(f"🔴 严重级别: {detection['severity'].upper()}")
    print(f"📈 置信度: {detection['confidence']:.2%}")
    
    print(f"\n🏷️  匹配的标签 ({len(detection['matched_labels'])} 个):")
    for label in sorted(detection['matched_labels']):
        print(f"   • {label}")
    
    print(f"\n📋 匹配的规则 ({len(detection['matched_rules'])} 个):")
    for rule in detection['matched_rules'][:10]:  # 最多显示 10 个
        print(f"   • {rule}")
    if len(detection['matched_rules']) > 10:
        print(f"   ... 还有 {len(detection['matched_rules']) - 10} 个规则")
    
    print(f"\n✂️  事件压缩: {detection['compression_ratio']:.2%}")
    
    print(f"\n🎬 攻击时间线 ({len(detection['attack_timeline'])} 步骤):")
    for timeline_item in detection['attack_timeline'][:5]:  # 显示前 5 步
        print(f"   Step {timeline_item.get('step', '?')}: {timeline_item.get('event_type', 'unknown')} "
              f"on {timeline_item.get('process_name', 'unknown')}")
    if len(detection['attack_timeline']) > 5:
        print(f"   ... 还有 {len(detection['attack_timeline']) - 5} 步")
    
    print(f"\n💡 推荐行动 ({len(detection['recommended_actions'])} 个):")
    for action in detection['recommended_actions']:
        print(f"   ✓ {action}")


def print_event_statistics(stats: dict):
    """打印事件统计"""
    
    print("\n📊 事件统计")
    print("=" * 80)
    
    print(f"总事件数: {stats['total_events']}")
    print(f"已分析事件: {stats['analyzed_events']}")
    
    print(f"\n事件类型分布:")
    for event_type, count in sorted(stats["events_by_type"].items(), key=lambda x: -x[1])[:10]:
        percentage = (count / stats['total_events']) * 100
        print(f"   • {event_type:30s}: {count:5d} ({percentage:5.1f}%)")
    
    print(f"\n涉及的进程 ({len(stats['process_coverage'])} 个):")
    for process, pids in sorted(stats['process_coverage'].items())[:10]:
        print(f"   • {process:30s}: {len(pids)} 个 PID")
    
    print(f"\n访问的文件 ({len(stats['file_coverage'])} 组):")
    # 只显示最常见的文件路径
    top_files = sorted(stats['file_coverage'].items(), key=lambda x: -len(x[1]))[:5]
    for file_path, _ in top_files:
        print(f"   • {file_path[:60]}")


def print_threat_assessment(result_dict: dict):
    """打印威胁评估"""
    
    print("\n⚠️  威胁评估")
    print("=" * 80)
    
    llm_summary = result_dict.get("llm_summary", "No summary available")
    print(f"分析总结:\n{llm_summary}")
    
    correlation = result_dict.get("correlation_summary", {})
    print(f"\n关联分析:")
    print(f"   • 唯一进程数: {len(set(correlation.get('unique_processes', [])))}")
    print(f"   • 唯一文件数: {len(set(correlation.get('unique_files', [])))}")
    print(f"   • 唯一IP数: {len(set(correlation.get('unique_ips', [])))}")
    print(f"   • 攻击阶段: {', '.join(correlation.get('phase_markers', []))}")


def main():
    """主函数"""
    
    print("\n" + "=" * 80)
    print("🔍 APT 攻击检测实验系统")
    print("基于 MITRE ATT&CK T1003.001 (OS Credential Dumping: LSASS Memory)")
    print("=" * 80)
    
    # 日志目录
    log_dir = Path(__file__).parent / "data" / "Kellect4APT" / "T1003.001"
    
    if not log_dir.exists():
        print(f"❌ 日志目录不存在: {log_dir}")
        sys.exit(1)
    
    print(f"\n📂 日志目录: {log_dir}")
    
    # 1. 加载日志
    print("\n[第1步] 加载日志文件...")
    raw_logs = load_logs_from_directory(log_dir)
    if not raw_logs:
        print("❌ 未找到任何日志")
        sys.exit(1)
    
    # 2. 转换格式
    print("\n[第2步] 转换事件格式...")
    payloads = []
    for event in raw_logs:
        payload = convert_event_to_payload(event)
        if payload:
            payloads.append(payload)
    
    print(f"✓ 转换了 {len(payloads)}/{len(raw_logs)} 个事件")
    
    # 3. 显示规则概览
    print("\n[第3步] 规则库信息...")
    rules_info = rules_overview()
    print(f"   • 标签总数: {rules_info['label_count']}")
    print(f"   • 转移规则: {rules_info['transition_count']}")
    print(f"   • 攻击场景: {rules_info['scenario_count']}")
    
    # 4. 分析检测
    print("\n[第4步] 执行威胁分析...")
    stats, result_dict = detect_apt_patterns(payloads)
    
    # 5. 输出结果
    print_event_statistics(stats)
    print_detection_summary(stats, result_dict)
    print_threat_assessment(result_dict)
    
    # 6. 保存结果到文件
    output_file = Path(__file__).parent / f"detection_results_T1003.001_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump({
            "scenario": result_dict.get("scenario"),
            "severity": result_dict.get("severity"),
            "confidence": result_dict.get("confidence"),
            "matched_labels": result_dict.get("matched_labels"),
            "matched_rules": result_dict.get("matched_rules"),
            "attack_timeline": result_dict.get("attack_timeline"),
            "recommended_actions": result_dict.get("recommended_actions"),
            "compression_summary": result_dict.get("compression_summary"),
            "correlation_summary": result_dict.get("correlation_summary"),
            "statistics": {
                "total_events": stats["total_events"],
                "analyzed_events": stats["analyzed_events"],
                "event_type_distribution": dict(stats["events_by_type"]),
                "unique_processes": len(stats["process_coverage"]),
                "unique_files": len(stats["file_coverage"]),
                "unique_ips": len(stats["ip_coverage"]),
            }
        }, f, indent=2, ensure_ascii=False, default=str)
    
    print(f"\n✅ 检测结果已保存到: {output_file}")
    
    print("\n" + "=" * 80)
    print("✅ 检测实验完成")
    print("=" * 80)


if __name__ == "__main__":
    main()
