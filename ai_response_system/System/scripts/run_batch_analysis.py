#!/usr/bin/env python
"""批量分析已采集的 Kellect 事件 — 规则检测 + LLM 分析"""

import os
import sys
import time

# Django setup
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'backend'))
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')

import django
django.setup()

from django.db.models import Count
from api.models import LogEvent, Alert
from api.analyzer.rule_loader import reload_all_rules
from api.integration_hooks import analyze_log_event_and_create_alert


def main():
    # 热重载规则（确保使用最新的 labels/scenarios/transitions）
    reload_all_rules()
    print("=" * 60)
    print("规则引擎已重载")

    total = LogEvent.objects.count()
    existing_alerts = Alert.objects.count()
    print(f"总事件数: {total}")
    print(f"已有告警: {existing_alerts}")

    # 事件类型分布
    print("\n事件类型分布:")
    types = LogEvent.objects.values('event_type').annotate(
        c=Count('event_id')).order_by('-c')
    for t in types:
        print(f"  {t['event_type']}: {t['c']}")

    # 进程分布
    print("\n进程分布:")
    procs = LogEvent.objects.values('process_name').annotate(
        c=Count('event_id')).order_by('-c')[:15]
    for p in procs:
        print(f"  {p['process_name']}: {p['c']}")

    print("\n" + "=" * 60)
    print("开始批量规则分析...")
    start_time = time.time()

    # 分批处理，每批 500 条
    batch_size = 500
    analyzed = 0
    alerts_created = 0
    label_stats = {}
    scenario_stats = {}

    events = LogEvent.objects.all().order_by('event_timestamp')
    total_count = events.count()

    for offset in range(0, total_count, batch_size):
        batch = list(events[offset:offset + batch_size])
        for event in batch:
            try:
                result = analyze_log_event_and_create_alert(event, create_actions=True)
                analyzed += 1

                if result.get('created'):
                    alerts_created += 1
                    det = result['result']
                    scenario = det['scenario']
                    scenario_stats[scenario] = scenario_stats.get(scenario, 0) + 1
                    for label in det.get('matched_labels', []):
                        label_stats[label] = label_stats.get(label, 0) + 1

                    if alerts_created <= 10:
                        print(f"\n  [告警 #{alerts_created}] 场景={scenario}, "
                              f"严重度={det['severity']}, 置信度={det['confidence']}")
                        print(f"    进程={event.process_name}, "
                              f"标签={det['matched_labels']}")

            except Exception as e:
                print(f"  分析事件 {event.event_id} 出错: {e}")

        elapsed = time.time() - start_time
        progress = min(offset + batch_size, total_count)
        rate = progress / elapsed if elapsed > 0 else 0
        print(f"\r  进度: {progress}/{total_count} "
              f"({progress*100//total_count}%) "
              f"告警={alerts_created} "
              f"速率={rate:.0f}条/秒", end="", flush=True)

    elapsed = time.time() - start_time
    print(f"\n\n{'=' * 60}")
    print(f"分析完成!")
    print(f"  总耗时: {elapsed:.1f}秒")
    print(f"  分析事件: {analyzed}")
    print(f"  创建告警: {alerts_created}")

    if scenario_stats:
        print(f"\n场景统计:")
        for scenario, count in sorted(scenario_stats.items(), key=lambda x: -x[1]):
            print(f"  {scenario}: {count}")

    if label_stats:
        print(f"\n标签统计:")
        for label, count in sorted(label_stats.items(), key=lambda x: -x[1]):
            print(f"  {label}: {count}")

    # 打印告警汇总
    final_alerts = Alert.objects.count()
    print(f"\n数据库告警总数: {final_alerts}")
    if final_alerts > 0:
        severity_dist = Alert.objects.values('severity').annotate(
            c=Count('alert_id')).order_by('-c')
        print("告警严重度分布:")
        for s in severity_dist:
            print(f"  {s['severity']}: {s['c']}")


if __name__ == '__main__':
    main()
