import json

with open(r'C:\Users\User\Desktop\Bisai\alerts_dump.json', encoding='utf-16') as f:
    data = json.load(f)

alerts = data['data']['alerts']
print(f"=== 共 {len(alerts)} 条告警 ===\n")

for a in alerts:
    ts = (a.get('created_at') or '')[:19]
    ttype = a.get('threat_type', '')
    sev = a.get('severity', '')
    desc = (a.get('description') or '')[:150]
    ai = (a.get('ai_analysis') or '')

    rule_details = a.get('rule_match_details') or {}
    matched_labels = rule_details.get('matched_labels', [])

    log_ev = a.get('log_event') or {}
    if isinstance(log_ev, str):
        log_ev = {}
    etype = log_ev.get('event_type', '')
    host = log_ev.get('hostname', '')
    extra = log_ev.get('extra_data') or {}
    fpath = log_ev.get('file_path') or ''
    cmd = (log_ev.get('command') or '')[:120]
    fsource = extra.get('forensic_source', '')
    artifact = extra.get('artifact_type', '')
    eid = extra.get('event_id', '')
    orig_evt = extra.get('original_event', '')
    content_preview = (extra.get('content_preview') or '')[:200]

    print(f"[{ts}] [{sev.upper()}] {ttype}")
    print(f"  数据来源: {fsource or 'Kellect ETW实时'}  事件类型: {etype}  主机: {host}")
    if fpath:
        print(f"  文件路径: {fpath}")
    if cmd:
        print(f"  命令行: {cmd}")
    if artifact:
        print(f"  取证痕迹类型: {artifact}")
    if eid:
        print(f"  Windows事件ID: {eid}")
    if orig_evt:
        print(f"  原始事件: {orig_evt}")
    if content_preview:
        print(f"  文件内容预览: {content_preview}")
    if matched_labels:
        print(f"  匹配标签: {matched_labels}")
    print(f"  描述: {desc}")
    if ai and len(ai) > 20:
        print(f"  AI分析: {ai[:400]}")
    print("-" * 80)
