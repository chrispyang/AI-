import sys, os, django
sys.path.insert(0, r'C:\Users\User\Desktop\Bisai\ai_response_system\System\backend')
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from api.models import Alert, LogEvent
from django.db.models import Count

print('=== 数据库实时统计 ===')
print(f'总告警数: {Alert.objects.count()}')
print(f'总日志事件数: {LogEvent.objects.count()}')
print()

qs = Alert.objects.values('threat_type', 'severity').annotate(cnt=Count('alert_id')).order_by('-cnt')
print('=== 告警按类型统计 ===')
for r in qs:
    print(f"  {r['threat_type']} [{r['severity']}]: {r['cnt']}")
print()

# 主机维度
qs_host = Alert.objects.values('log_event__hostname').annotate(cnt=Count('alert_id')).order_by('-cnt')
print('=== 告警按主机统计 ===')
for r in qs_host:
    print(f"  {r['log_event__hostname']}: {r['cnt']}")
print()

# forensic vs kellect
import json
forensic_count = 0
kellect_count = 0
for ev in LogEvent.objects.all().iterator():
    extra = ev.extra_data or {}
    if isinstance(extra, str):
        try: extra = json.loads(extra)
        except: extra = {}
    if extra.get('forensic_source'):
        forensic_count += 1
    else:
        kellect_count += 1

print(f'Kellect ETW事件数: {kellect_count}')
print(f'Forensic取证事件数: {forensic_count}')
print()

qs2 = LogEvent.objects.values('event_type').annotate(cnt=Count('event_id')).order_by('-cnt')
print('=== 日志事件按类型统计 ===')
for r in qs2:
    print(f"  {r['event_type']}: {r['cnt']}")
print()

from django.db import connection as db_conn
import json as _json
# === 追加：服务安装和WebShell文件列表 ===
with db_conn.cursor() as cur2:
    cur2.execute("""SELECT l.hostname, l.event_type, l.extra_data, l.created_at
        FROM api_logevent l
        WHERE l.extra_data LIKE '%7045%' AND l.extra_data LIKE '%forensic_source%'
        ORDER BY l.created_at ASC LIMIT 10""")
    rows2 = cur2.fetchall()
    print('=== EventID 7045 (新服务安装) ===')
    for host, etype, extra_raw, ts in rows2:
        try: extra2 = _json.loads(extra_raw)
        except: extra2 = {}
        orig = extra2.get('original_event','')[:300]
        content = extra2.get('content_preview','')[:300]
        print(f'  [{str(ts)[:19]}] 主机:{host}')
        if orig: print(f'  原始事件: {orig}')
        if content: print(f'  内容: {content}')
        print()

    cur2.execute("""SELECT DISTINCT l.file_path FROM api_logevent l
        WHERE l.extra_data LIKE '%webshell_suspect%'
        AND l.file_path IS NOT NULL AND l.file_path != ''
        ORDER BY l.file_path LIMIT 30""")
    files2 = cur2.fetchall()
    print('=== Webshell 文件列表 (取证来源) ===')
    for (fp,) in files2:
        print(f'  {fp}')

# 取证告警详情（用原生SQL + LIKE）
with db_conn.cursor() as cur:
    cur.execute("""
        SELECT a.threat_type, a.severity, a.created_at,
               l.hostname, l.event_type, l.extra_data
        FROM api_alert a
        JOIN api_logevent l ON a.log_event_id = l.event_id
        WHERE l.extra_data LIKE '%forensic_source%'
        ORDER BY a.created_at DESC
        LIMIT 30
    """)
    rows = cur.fetchall()
    print(f'=== 取证数据触发告警 (最多显示30) ===')
    for r in rows:
        threat, sev, ts, host, etype, extra_raw = r
        try: extra = _json.loads(extra_raw) if extra_raw else {}
        except: extra = {}
        art = extra.get('artifact_type', '')
        src = extra.get('forensic_source', '')
        eid = extra.get('event_id', '')
        print(f'  [{str(ts)[:19]}] [{sev.upper()}] {threat}')
        print(f'    主机:{host}  类型:{etype}  来源:{src}  痕迹:{art}  EventID:{eid}')

    cur.execute("SELECT COUNT(*) FROM api_alert a JOIN api_logevent l ON a.log_event_id = l.event_id WHERE l.extra_data LIKE '%forensic_source%'")
    total = cur.fetchone()[0]
    print(f'\n取证告警总数: {total}')

    cur.execute("SELECT json_extract(extra_data,'$.artifact_type'), json_extract(extra_data,'$.event_id'), COUNT(*) FROM api_logevent WHERE extra_data LIKE '%forensic_source%' GROUP BY 1,2 ORDER BY 3 DESC LIMIT 20")
    dist = cur.fetchall()
    print('\n=== 取证事件分布(artifact_type / event_id) ===')
    for art, eid, cnt in dist:
        print(f'  {art or "(none)"} / EventID:{eid or "N/A"}: {cnt}')

