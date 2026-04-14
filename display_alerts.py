#!/usr/bin/env python3
import requests
import json
from datetime import datetime

BASE_URL = "http://192.168.179.1:8000"

def fetch_alerts():
    """获取所有告警"""
    try:
        response = requests.get(f"{BASE_URL}/api/alerts/?page_size=100")
        if response.status_code == 200:
            data = response.json()
            if data.get('success'):
                return data.get('data', {}).get('alerts', [])
    except Exception as e:
        print(f"❌ 错误: {e}")
    return []

def fetch_collector_status():
    """获取采集器状态"""
    try:
        response = requests.get(f"{BASE_URL}/api/collector/status/")
        if response.status_code == 200:
            data = response.json()
            if data.get('success'):
                return data.get('data', {})
    except Exception as e:
        print(f"❌ 错误: {e}")
    return {}

def display_alerts():
    """显示告警信息"""
    # 采集器状态
    status = fetch_collector_status()
    print("=" * 80)
    print(f"✅ 采集器运行: {status.get('is_running')} | 事件数: {status.get('event_count')} | 运行时长: {status.get('elapsed_seconds')}秒")
    print("=" * 80)
    print()

    # 获取告警
    alerts = fetch_alerts()
    print(f"📊 检测到 {len(alerts)} 条告警")
    print()

    for idx, alert in enumerate(alerts[:10], 1):  # 显示最多前10条
        print("━" * 80)
        print(f"【告警 #{idx}】 {alert.get('threat_type')}")
        print("━" * 80)
        print()

        # 基本信息
        print(f"  严重程度: {alert.get('severity')}")
        print(f"  置信度: {alert.get('confidence', 0)*100:.1f}%")
        print(f"  标签: {', '.join(alert.get('matched_labels', []))}")
        print(f"  规则: {', '.join(alert.get('matched_rules', []))}")
        print()

        # 原始事件
        event = alert.get('log_event', {})
        if event:
            print("  【事件详情】")
            print(f"    类型: {event.get('event_type')}")
            print(f"    主机: {event.get('hostname')}")
            print(f"    用户: {event.get('user')}")
            print(f"    进程: {event.get('process_name')}")
            print(f"    父进程: {event.get('ppname')}")
            if event.get('command'):
                print(f"    命令: {event.get('command')}")
            if event.get('file_path'):
                print(f"    文件: {event.get('file_path')}")
            print(f"    时间: {event.get('event_timestamp')}")
            print()

        # 告警描述
        print("  【告警描述】")
        print(f"  {alert.get('description', '')}")
        print()

        # LLM分析
        ai = alert.get('ai_analysis', {})
        if ai:
            if ai.get('llm_threat_analysis'):
                print("  【🤖 LLM威胁分析】")
                for line in ai.get('llm_threat_analysis', '').split('\n'):
                    if line.strip():
                        print(f"    {line}")
                print()

            if ai.get('llm_response_plan'):
                print("  【🤖 LLM应急响应】")
                for line in ai.get('llm_response_plan', '').split('\n'):
                    if line.strip():
                        print(f"    {line}")
                print()

        print()

if __name__ == '__main__':
    display_alerts()
