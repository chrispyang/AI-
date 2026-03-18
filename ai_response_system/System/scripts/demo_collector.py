#!/usr/bin/env python
"""
日志采集演示脚本
演示如何使用KellectCollector进行日志采集
"""

import os
import sys
import json
import time
import logging
from pathlib import Path

# 添加项目路径
project_root = Path(__file__).parent.parent
backend_path = project_root / 'backend'
sys.path.insert(0, str(backend_path))

# 设置Django环境
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')

import django
django.setup()

from api.collector.kellect_collector import get_collector
from api.models import LogEvent

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def demo_manual_event_creation():
    """演示1: 手动创建日志事件"""
    print("=== 演示1: 手动创建日志事件 ===")

    # 示例事件数据（模拟Kellect输出）
    sample_events = [
        {
            "Event": "RegistryQuery",
            "PID": 1260,
            "PName": "huyaplayerModule.exe",
            "PPID": 8808,
            "PPName": "HuyaClient.exe",
            "TID": 8700,
            "TimeStamp": 133341530928984576,
            "Host-UUID": "FBFFA15C-FEDE-4f96-9AF8-398294758A2A",
            "args": {
                "Index": 7,
                "InitialTime": 2027172342,
                "KeyHandle": 2125250912,
                "KeyName": "System\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
                "Status": 0
            }
        },
        {
            "Event": "TcpIpSendIPV4",
            "PID": 1260,
            "PName": "huyaplayerModule.exe",
            "PPID": 8808,
            "PPName": "HuyaClient.exe",
            "TID": -1,
            "TimeStamp": 133341530928739921,
            "Host-UUID": "FBFFA15C-FEDE-4f96-9AF8-398294758A2A",
            "args": {
                "PID": 1260,
                "connid": 0,
                "daddr": "113.200.112.49",
                "dport": 61441,
                "endtime": 908052,
                "saddr": "192.168.74.132",
                "seqnum": 0,
                "size": 174,
                "sport": 9717,
                "startime": 908052
            }
        },
        {
            "Event": "FileCreate",
            "PID": 1234,
            "PName": "notepad.exe",
            "PPID": 5678,
            "PPName": "explorer.exe",
            "TID": 1234,
            "TimeStamp": 133341530928984576,
            "Host-UUID": "FBFFA15C-FEDE-4f96-9AF8-398294758A2A",
            "args": {
                "FileName": "C:\\Users\\User\\Desktop\\test.txt",
                "CreateOptions": 0x00000040,
                "Status": 0
            }
        }
    ]

    collector = get_collector()

    for event_data in sample_events:
        try:
            # 使用采集器的转换逻辑
            log_event = collector._convert_kellect_event(event_data)
            if log_event:
                log_event.save()
                print(f"✓ 创建事件: {log_event.event_type} - {log_event.hostname}")
            else:
                print(f"✗ 转换失败: {event_data['Event']}")
        except Exception as e:
            print(f"✗ 保存失败: {e}")

    print(f"当前数据库中的事件数量: {LogEvent.objects.count()}\n")


def demo_collector_status():
    """演示2: 查看采集器状态"""
    print("=== 演示2: 查看采集器状态 ===")

    collector = get_collector()
    status = collector.get_status()

    print(json.dumps(status, indent=2, ensure_ascii=False))
    print()


def demo_start_collection():
    """演示3: 启动日志采集（如果Kellect可用）"""
    print("=== 演示3: 启动日志采集 ===")

    collector = get_collector()

    # 检查Kellect是否存在
    kellect_path = None
    if os.name == 'nt':  # Windows
        kellect_path = project_root / 'Kellect_Windows' / 'release' / 'KellectAgent.exe'
    else:  # Linux
        kellect_path = project_root / 'Kellect_Linux' / 'kellect'

    if kellect_path and kellect_path.exists():
        print(f"发现Kellect可执行文件: {kellect_path}")

        try:
            # 启动采集（仅Windows平台）
            if os.name == 'nt':
                collector.start_collection(['windows'])
                print("✓ 日志采集已启动")

                # 等待一段时间
                print("等待10秒采集数据...")
                time.sleep(10)

                # 查看状态
                status = collector.get_status()
                print("采集状态:")
                print(json.dumps(status, indent=2, ensure_ascii=False))

                # 停止采集
                collector.stop_collection()
                print("✓ 日志采集已停止")
            else:
                print("Linux平台Kellect集成待完善")

        except Exception as e:
            print(f"✗ 采集启动失败: {e}")
    else:
        print(f"✗ 未找到Kellect可执行文件: {kellect_path}")
        print("请先编译Kellect或检查路径")

    print()


def demo_query_events():
    """演示4: 查询日志事件"""
    print("=== 演示4: 查询日志事件 ===")

    # 查询最近的事件
    events = LogEvent.objects.all().order_by('-created_at')[:5]

    for event in events:
        print(f"事件ID: {event.event_id}")
        print(f"类型: {event.event_type}")
        print(f"主机: {event.hostname}")
        print(f"进程: {event.process_name} (PID: {event.process_id})")
        print(f"时间: {event.event_timestamp}")
        if event.extra_data:
            print(f"额外数据: {json.dumps(event.extra_data, indent=2, ensure_ascii=False)}")
        print("-" * 50)

    print()


def main():
    """主函数"""
    print("🚀 日志采集演示脚本")
    print("=" * 50)

    try:
        # 演示1: 手动创建事件
        demo_manual_event_creation()

        # 演示2: 查看采集器状态
        demo_collector_status()

        # 演示3: 启动采集（如果可用）
        demo_start_collection()

        # 演示4: 查询事件
        demo_query_events()

        print("✅ 演示完成！")
        print("\n📋 接下来你可以：")
        print("1. 运行Django服务器: python manage.py runserver")
        print("2. 访问API: http://localhost:8000/api/events/")
        print("3. 查看采集器状态: http://localhost:8000/api/collector/status/")
        print("4. 启动采集: POST http://localhost:8000/api/collector/start/")

    except KeyboardInterrupt:
        print("\n⚠️  用户中断")
    except Exception as e:
        print(f"\n❌ 演示失败: {e}")
        import traceback
        traceback.print_exc()


if __name__ == '__main__':
    main()