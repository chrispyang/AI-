from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.utils import timezone
from django.core.paginator import Paginator
from django.db.models import Q
import json
import logging

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import LogEvent, Alert, Action, AuditLog, DetectionRule
from .collector.kellect_collector import get_collector
from .collector.forensic_converter import convert_forensic_events
from .integration_hooks import analyze_log_event_and_create_alert

logger = logging.getLogger(__name__)


def _safe_int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _build_collector_start_payload(data: dict) -> tuple[list, dict, int]:
    """规范化采集启动参数，兼容前端不同命名。"""
    platforms = data.get('platforms') or ['windows']
    if isinstance(platforms, str):
        platforms = [platforms]

    global_host = (
        data.get('listen_host')
        or data.get('listen_address')
        or data.get('bind_host')
        or data.get('host')
        or '0.0.0.0'
    )
    global_port = _safe_int(data.get('port'), 9999)

    duration = data.get('duration', data.get('collection_duration', 300))
    duration = _safe_int(duration, 300)
    if duration < 0:
        duration = 300

    input_configs = data.get('configs') or {}
    configs = {}
    for platform in platforms:
        base_port = 9999 if platform == 'windows' else 9998
        platform_cfg = input_configs.get(platform, {}) if isinstance(input_configs, dict) else {}
        host = (
            platform_cfg.get('listen_host')
            or platform_cfg.get('listen_address')
            or platform_cfg.get('bind_host')
            or platform_cfg.get('host')
            or global_host
        )
        port = _safe_int(platform_cfg.get('port'), global_port if 'port' in data else base_port)
        if port < 1 or port > 65535:
            port = base_port

        configs[platform] = {
            **platform_cfg,
            'listen_host': host,
            'host': host,
            'port': port,
        }

    return platforms, configs, duration


# ============================================
# 主页和文档
# ============================================

@api_view(['GET'])
@permission_classes([AllowAny])
def api_root(request):
    """API根路由 - 显示API文档"""
    return JsonResponse({
        'success': True,
        'system': '轻量级AI驱动安全应急响应系统',
        'version': '1.0.0',
        'message': '欢迎使用AI安全应急响应系统API',
        'api_endpoints': {
            '日志事件': {
                'GET /api/events/': '查询日志事件（支持分页、过滤）',
                'POST /api/events/': '创建日志事件',
            },
            '采集器控制': {
                'GET /api/collector/status/': '获取采集器状态',
                'POST /api/collector/start/': '启动日志采集',
                'POST /api/collector/stop/': '停止日志采集',
            },
            '告警管理': {
                'GET /api/alerts/': '查询告警',
                'PUT /api/alerts/<uuid>/': '更新告警状态',
            },
            '响应行动': {
                'GET /api/actions/': '查询响应行动',
                'POST /api/actions/': '创建响应行动',
            },
            '审计日志': {
                'GET /api/audit/': '查询审计日志',
            },
            '统计信息': {
                'GET /api/statistics/': '获取统计信息',
            }
        },
        'quick_start': {
            'step1': '查看采集器状态: GET /api/collector/status/',
            'step2': '启动日志采集: POST /api/collector/start/',
            'step3': '查询日志事件: GET /api/events/',
            'step4': '查询告警: GET /api/alerts/',
        },
        'documentation': '/docs/',
        'demo_script': 'python scripts/demo_collector.py'
    })


@api_view(['GET'])
@permission_classes([AllowAny])
def api_docs(request):
    """API文档页面"""
    docs_html = """
    <!DOCTYPE html>
    <html lang="zh-CN">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>AI安全应急响应系统 - API文档</title>
        <style>
            * { margin: 0; padding: 0; box-sizing: border-box; }
            body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                min-height: 100vh;
                padding: 20px;
            }
            .container {
                max-width: 1200px;
                margin: 0 auto;
                background: white;
                border-radius: 10px;
                box-shadow: 0 10px 40px rgba(0,0,0,0.2);
                overflow: hidden;
            }
            .header {
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
                padding: 40px;
                text-align: center;
            }
            .header h1 {
                font-size: 2.5em;
                margin-bottom: 10px;
            }
            .header p {
                font-size: 1.1em;
                opacity: 0.9;
            }
            .content {
                padding: 40px;
            }
            .section {
                margin-bottom: 40px;
            }
            .section h2 {
                color: #333;
                border-bottom: 2px solid #667eea;
                padding-bottom: 10px;
                margin-bottom: 20px;
            }
            .endpoint {
                background: #f5f5f5;
                padding: 15px;
                margin-bottom: 15px;
                border-left: 4px solid #667eea;
                border-radius: 4px;
            }
            .method {
                display: inline-block;
                padding: 4px 12px;
                border-radius: 4px;
                color: white;
                font-weight: bold;
                margin-right: 10px;
                font-size: 0.9em;
            }
            .get { background: #61affe; }
            .post { background: #49cc90; }
            .put { background: #fca130; }
            .delete { background: #f93e3e; }
            .path {
                font-family: 'Courier New', monospace;
                color: #333;
                font-weight: bold;
            }
            .desc {
                color: #666;
                margin-top: 8px;
                font-size: 0.95em;
            }
            .code {
                background: #f4f4f4;
                padding: 15px;
                border-radius: 4px;
                overflow-x: auto;
                margin: 10px 0;
            }
            .code pre {
                margin: 0;
                font-family: 'Courier New', monospace;
                font-size: 0.9em;
            }
            .note {
                background: #e3f2fd;
                border-left: 4px solid #2196f3;
                padding: 15px;
                margin: 20px 0;
                border-radius: 4px;
            }
            .footer {
                background: #f5f5f5;
                padding: 20px;
                text-align: center;
                color: #666;
                border-top: 1px solid #ddd;
            }
            table {
                width: 100%;
                border-collapse: collapse;
                margin: 15px 0;
            }
            th, td {
                padding: 12px;
                text-align: left;
                border-bottom: 1px solid #ddd;
            }
            th {
                background: #f5f5f5;
                font-weight: bold;
            }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>🛡️ AI 安全应急响应系统</h1>
                <p>轻量级AI驱动端到端威胁应急响应平台</p>
            </div>
            <div class="content">
                <!-- 快速开始 -->
                <div class="section">
                    <h2>🚀 快速开始</h2>
                    <div class="note">
                        <strong>3个步骤开始使用：</strong>
                        <ol style="margin-left: 20px; margin-top: 10px;">
                            <li><code>GET /api/</code> - 查看API列表</li>
                            <li><code>POST /api/collector/start/</code> - 启动日志采集</li>
                            <li><code>GET /api/events/</code> - 查询采集的日志</li>
                        </ol>
                    </div>
                </div>

                <!-- 日志采集API -->
                <div class="section">
                    <h2>📊 日志采集相关API</h2>
                    
                    <div class="endpoint">
                        <span class="method get">GET</span>
                        <span class="path">/api/events/</span>
                        <p class="desc">查询日志事件（支持分页、过滤）</p>
                        <p class="desc"><strong>查询参数：</strong> page, page_size, event_type, hostname, start_time, end_time, search</p>
                    </div>

                    <div class="endpoint">
                        <span class="method post">POST</span>
                        <span class="path">/api/events/</span>
                        <p class="desc">创建日志事件</p>
                        <div class="code"><pre>{
  "event_type": "file_write",
  "hostname": "web-server",
  "user": "root",
  "source_ip": "192.168.1.1",
  "file_path": "/tmp/shell.php",
  "event_timestamp": "2024-03-15T10:30:00Z",
  "extra_data": {}
}</pre></div>
                    </div>
                </div>

                <!-- 采集器控制API -->
                <div class="section">
                    <h2>🔧 采集器控制API</h2>
                    
                    <div class="endpoint">
                        <span class="method get">GET</span>
                        <span class="path">/api/collector/status/</span>
                        <p class="desc">获取采集器运行状态</p>
                    </div>

                    <div class="endpoint">
                        <span class="method post">POST</span>
                        <span class="path">/api/collector/start/</span>
                        <p class="desc">启动日志采集</p>
                        <div class="code"><pre>{
  "platforms": ["windows"],
  "configs": {
    "windows": {
      "host": "localhost",
      "port": 9999
    }
  }
}</pre></div>
                    </div>

                    <div class="endpoint">
                        <span class="method post">POST</span>
                        <span class="path">/api/collector/stop/</span>
                        <p class="desc">停止日志采集</p>
                    </div>
                </div>

                <!-- 告警管理API -->
                <div class="section">
                    <h2>⚠️ 告警管理API</h2>
                    
                    <div class="endpoint">
                        <span class="method get">GET</span>
                        <span class="path">/api/alerts/</span>
                        <p class="desc">查询告警信息</p>
                        <p class="desc"><strong>查询参数：</strong> page, page_size, status, severity, threat_type</p>
                    </div>

                    <div class="endpoint">
                        <span class="method put">PUT</span>
                        <span class="path">/api/alerts/&lt;uuid&gt;/</span>
                        <p class="desc">更新告警状态</p>
                        <div class="code"><pre>{
  "status": "confirmed"
}</pre></div>
                    </div>
                </div>

                <!-- 响应行动API -->
                <div class="section">
                    <h2>🎯 响应行动API</h2>
                    
                    <div class="endpoint">
                        <span class="method get">GET</span>
                        <span class="path">/api/actions/</span>
                        <p class="desc">查询响应行动</p>
                        <p class="desc"><strong>查询参数：</strong> page, page_size, status</p>
                    </div>

                    <div class="endpoint">
                        <span class="method post">POST</span>
                        <span class="path">/api/actions/</span>
                        <p class="desc">创建响应行动</p>
                        <div class="code"><pre>{
  "alert_id": "uuid",
  "action_type": "isolate_file",
  "target": "/path/to/file",
  "requires_approval": true
}</pre></div>
                    </div>
                </div>

                <!-- 审计和统计API -->
                <div class="section">
                    <h2>📈 审计和统计API</h2>
                    
                    <div class="endpoint">
                        <span class="method get">GET</span>
                        <span class="path">/api/audit/</span>
                        <p class="desc">查询审计日志</p>
                        <p class="desc"><strong>查询参数：</strong> page, page_size, log_type, operator</p>
                    </div>

                    <div class="endpoint">
                        <span class="method get">GET</span>
                        <span class="path">/api/statistics/</span>
                        <p class="desc">获取统计信息（事件统计、告警统计等）</p>
                    </div>
                </div>

                <!-- 数据模型 -->
                <div class="section">
                    <h2>💾 数据模型</h2>
                    <table>
                        <tr>
                            <th>模型</th>
                            <th>说明</th>
                            <th>主要字段</th>
                        </tr>
                        <tr>
                            <td>LogEvent</td>
                            <td>日志事件</td>
                            <td>event_type, hostname, user, file_path, command, process_name, extra_data</td>
                        </tr>
                        <tr>
                            <td>Alert</td>
                            <td>告警</td>
                            <td>threat_type, severity, status, confidence, ai_analysis</td>
                        </tr>
                        <tr>
                            <td>Action</td>
                            <td>响应行动</td>
                            <td>action_type, target, status, requires_approval, result</td>
                        </tr>
                        <tr>
                            <td>AuditLog</td>
                            <td>审计日志</td>
                            <td>log_type, operator, before_state, after_state, note</td>
                        </tr>
                        <tr>
                            <td>DetectionRule</td>
                            <td>检测规则</td>
                            <td>name, conditions, threat_type, severity, status</td>
                        </tr>
                    </table>
                </div>

                <!-- 常见问题 -->
                <div class="section">
                    <h2>❓ 常见问题</h2>
                    <div class="note">
                        <strong>Q: 如何使用Kellect采集日志？</strong><br>
                        A: 查看 /docs/COLLECTOR_README.md 文档
                    </div>
                    <div class="note">
                        <strong>Q: 我可以导入之前采集的JSON数据吗？</strong><br>
                        A: 可以，使用 POST /api/events/ 接口上传JSON数据
                    </div>
                    <div class="note">
                        <strong>Q: 如何启用威胁检测和AI分析？</strong><br>
                        A: 等待规则引擎和AI模块的实现
                    </div>
                </div>
            </div>

            <div class="footer">
                <p>🛡️ 轻量级AI驱动安全应急响应系统 v1.0.0</p>
                <p>API Documentation | Powered by Django & Vue3</p>
            </div>
        </div>
    </body>
    </html>
    """
    return JsonResponse(docs_html, safe=False)


# ============================================
# 日志事件 API
# ============================================

@api_view(['GET', 'POST'])
@permission_classes([AllowAny])
def events_api(request):
    """
    日志事件API
    GET: 查询日志事件
    POST: 创建日志事件（手动或从采集器接收）
    """
    if request.method == 'GET':
        return get_events(request)
    elif request.method == 'POST':
        return create_event(request)


def get_events(request):
    """查询日志事件"""
    try:
        # 获取查询参数
        page = int(request.GET.get('page', 1))
        page_size = int(request.GET.get('page_size', 20))
        event_type = request.GET.get('event_type')
        hostname = request.GET.get('hostname')
        start_time = request.GET.get('start_time')
        end_time = request.GET.get('end_time')
        search = request.GET.get('search')

        # 构建查询
        queryset = LogEvent.objects.all().order_by('-event_timestamp')

        if event_type:
            queryset = queryset.filter(event_type=event_type)
        if hostname:
            queryset = queryset.filter(hostname=hostname)
        if start_time:
            queryset = queryset.filter(event_timestamp__gte=start_time)
        if end_time:
            queryset = queryset.filter(event_timestamp__lte=end_time)
        if search:
            queryset = queryset.filter(
                Q(user__icontains=search) |
                Q(process_name__icontains=search) |
                Q(file_path__icontains=search) |
                Q(command__icontains=search)
            )

        # 分页
        paginator = Paginator(queryset, page_size)
        page_obj = paginator.get_page(page)

        # 序列化数据
        events_data = []
        for event in page_obj:
            events_data.append({
                'event_id': str(event.event_id),
                'event_type': event.event_type,
                'hostname': event.hostname,
                'user': event.user,
                'source_ip': event.source_ip,
                'file_path': event.file_path,
                'command': event.command,
                'process_name': event.process_name,
                'process_id': event.process_id,
                'extra_data': event.extra_data,
                'event_timestamp': event.event_timestamp.isoformat(),
                'created_at': event.created_at.isoformat(),
            })

        return JsonResponse({
            'success': True,
            'data': {
                'events': events_data,
                'total': paginator.count,
                'page': page,
                'page_size': page_size,
                'total_pages': paginator.num_pages,
            }
        })

    except Exception as e:
        logger.error(f"查询日志事件失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@csrf_exempt
@require_http_methods(["POST"])
def create_event(request):
    """创建日志事件"""
    try:
        data = json.loads(request.body)

        # 创建LogEvent对象
        event = LogEvent(
            event_type=data.get('event_type', 'other'),
            hostname=data.get('hostname', 'unknown'),
            user=data.get('user', ''),
            source_ip=data.get('source_ip'),
            file_path=data.get('file_path'),
            command=data.get('command'),
            process_name=data.get('process_name'),
            process_id=data.get('process_id'),
            extra_data=data.get('extra_data', {}),
            event_timestamp=data.get('event_timestamp', timezone.now()),
        )

        event.save()

        # 调用规则引擎进行威胁分析
        analysis = analyze_log_event_and_create_alert(event)

        return JsonResponse({
            'success': True,
            'data': {
                'event_id': str(event.event_id),
                'message': '事件创建成功',
                'analysis': analysis
            }
        })

    except Exception as e:
        logger.error(f"创建日志事件失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=400)


# ============================================
# 多源取证日志上传 API
# ============================================

@csrf_exempt
@require_http_methods(["POST"])
def forensic_upload(request):
    """接收靶机取证采集器上传的多源日志"""
    try:
        data = json.loads(request.body)
        hostname = data.get('hostname', 'unknown')
        events = data.get('events', [])

        if not events:
            return JsonResponse({'success': False, 'error': '无事件数据'}, status=400)

        logger.info(f"收到取证数据上传: 主机={hostname}, 事件数={len(events)}")
        result = convert_forensic_events(events, hostname)

        logger.info(
            f"取证数据处理完成: 入库={result['created']}, "
            f"告警={result['alerts_created']}, 错误={result['errors']}"
        )

        return JsonResponse({
            'success': True,
            'created': result['created'],
            'alerts_created': result['alerts_created'],
            'errors': result['errors'],
        })

    except json.JSONDecodeError:
        return JsonResponse({'success': False, 'error': 'JSON格式错误'}, status=400)
    except Exception as e:
        logger.error(f"取证数据上传失败: {e}")
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


# ============================================
# 采集器控制 API
# ============================================

@api_view(['GET'])
@permission_classes([AllowAny])
def collector_status(request):
    """获取采集器状态"""
    try:
        collector = get_collector()
        status_data = collector.get_status()

        return JsonResponse({
            'success': True,
            'data': status_data
        })

    except Exception as e:
        logger.error(f"获取采集器状态失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def start_collection(request):
    """启动日志采集"""
    try:
        data = json.loads(request.body) if request.body else {}
        platforms, configs, duration = _build_collector_start_payload(data)

        collector = get_collector()
        collector.start_collection(platforms, configs, duration=duration)
        status_data = collector.get_status()

        return JsonResponse({
            'success': True,
            'message': '日志采集已启动',
            'data': status_data,
        })

    except Exception as e:
        logger.error(f"启动采集失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@csrf_exempt
@api_view(['POST'])
@permission_classes([AllowAny])
def stop_collection(request):
    """停止日志采集"""
    try:
        collector = get_collector()
        collector.stop_collection()

        status_data = collector.get_status()

        return JsonResponse({
            'success': True,
            'message': '日志采集已停止',
            'data': status_data,
        })

    except Exception as e:
        logger.error(f"停止采集失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


# ============================================
# 告警 API
# ============================================

@api_view(['GET'])
@permission_classes([AllowAny])
def alerts_api(request):
    """查询告警"""
    try:
        page = int(request.GET.get('page', 1))
        page_size = int(request.GET.get('page_size', 20))
        status_filter = request.GET.get('status')
        severity = request.GET.get('severity')
        threat_type = request.GET.get('threat_type')

        queryset = Alert.objects.select_related('log_event').order_by('-created_at')

        if status_filter:
            queryset = queryset.filter(status=status_filter)
        if severity:
            queryset = queryset.filter(severity=severity)
        if threat_type:
            queryset = queryset.filter(threat_type=threat_type)

        paginator = Paginator(queryset, page_size)
        page_obj = paginator.get_page(page)

        alerts_data = []
        for alert in page_obj:
            log_event = alert.log_event
            extra = log_event.extra_data or {} if log_event else {}
            ai = alert.ai_analysis or {}

            event_info = None
            if log_event:
                event_info = {
                    'event_id': str(log_event.event_id),
                    'event_type': log_event.event_type,
                    'hostname': log_event.hostname,
                    'process_name': log_event.process_name,
                    'process_id': log_event.process_id,
                    'command': log_event.command or '',
                    'file_path': log_event.file_path or '',
                    'source_ip': log_event.source_ip or '',
                    'user': log_event.user or '',
                    'ppname': extra.get('ppname', ''),
                    'original_event': extra.get('original_event', ''),
                    'event_timestamp': log_event.event_timestamp.isoformat(),
                }

            alerts_data.append({
                'alert_id': str(alert.alert_id),
                'threat_type': alert.threat_type,
                'severity': alert.severity,
                'status': alert.status,
                'confidence': alert.confidence,
                'description': alert.description,
                'recommendation': alert.recommendation,
                'ai_analysis': ai,
                'llm_threat_analysis': ai.get('llm_threat_analysis', ''),
                'llm_response_plan': ai.get('llm_response_plan', ''),
                'llm_used': ai.get('llm_used', False),
                'matched_labels': (alert.rule_match_details or {}).get('matched_labels', []),
                'matched_rules': (alert.rule_match_details or {}).get('matched_rules', []),
                'created_at': alert.created_at.isoformat(),
                'log_event': event_info,
            })

        return JsonResponse({
            'success': True,
            'data': {
                'alerts': alerts_data,
                'total': paginator.count,
                'page': page,
                'page_size': page_size,
                'total_pages': paginator.num_pages,
            }
        })

    except Exception as e:
        logger.error(f"查询告警失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@api_view(['PUT'])
@permission_classes([AllowAny])
def update_alert(request, alert_id):
    """更新告警状态"""
    try:
        data = json.loads(request.body)
        new_status = data.get('status')

        alert = Alert.objects.get(alert_id=alert_id)
        old_status = alert.status
        alert.status = new_status
        alert.save()

        # 记录审计日志
        AuditLog.objects.create(
            log_type='alert_status_changed',
            alert=alert,
            before_state={'status': old_status},
            after_state={'status': new_status},
            operator=request.META.get('REMOTE_ADDR', 'system'),
            note=f"告警状态从 {old_status} 变更为 {new_status}"
        )

        return JsonResponse({
            'success': True,
            'message': '告警状态更新成功'
        })

    except Alert.DoesNotExist:
        return JsonResponse({
            'success': False,
            'error': '告警不存在'
        }, status=404)
    except Exception as e:
        logger.error(f"更新告警失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


# ============================================
# 响应行动 API
# ============================================

@api_view(['GET'])
@permission_classes([AllowAny])
def actions_api(request):
    """查询响应行动"""
    try:
        page = int(request.GET.get('page', 1))
        page_size = int(request.GET.get('page_size', 20))
        status_filter = request.GET.get('status')

        queryset = Action.objects.select_related('alert').order_by('-created_at')

        if status_filter:
            queryset = queryset.filter(status=status_filter)

        paginator = Paginator(queryset, page_size)
        page_obj = paginator.get_page(page)

        actions_data = []
        for action in page_obj:
            actions_data.append({
                'action_id': str(action.action_id),
                'action_type': action.action_type,
                'target': action.target,
                'status': action.status,
                'requires_approval': action.requires_approval,
                'approved_by': action.approved_by,
                'result': action.result,
                'error_message': action.error_message,
                'created_at': action.created_at.isoformat(),
                'alert': {
                    'alert_id': str(action.alert.alert_id),
                    'threat_type': action.alert.threat_type,
                    'severity': action.alert.severity,
                } if action.alert else None,
            })

        return JsonResponse({
            'success': True,
            'data': {
                'actions': actions_data,
                'total': paginator.count,
                'page': page,
                'page_size': page_size,
                'total_pages': paginator.num_pages,
            }
        })

    except Exception as e:
        logger.error(f"查询行动失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def create_action(request):
    """创建响应行动"""
    try:
        data = json.loads(request.body)
        alert_id = data.get('alert_id')

        alert = Alert.objects.get(alert_id=alert_id)

        action = Action.objects.create(
            alert=alert,
            action_type=data.get('action_type'),
            target=data.get('target'),
            requires_approval=data.get('requires_approval', True),
        )

        # 记录审计日志
        AuditLog.objects.create(
            log_type='action_created',
            alert=alert,
            action=action,
            operator=request.META.get('REMOTE_ADDR', 'system'),
            note=f"创建行动: {action.action_type} on {action.target}"
        )

        return JsonResponse({
            'success': True,
            'data': {
                'action_id': str(action.action_id),
                'message': '行动创建成功'
            }
        })

    except Alert.DoesNotExist:
        return JsonResponse({
            'success': False,
            'error': '关联告警不存在'
        }, status=404)
    except Exception as e:
        logger.error(f"创建行动失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


# ============================================
# 审计日志 API
# ============================================

@api_view(['GET'])
@permission_classes([AllowAny])
def audit_logs_api(request):
    """查询审计日志"""
    try:
        page = int(request.GET.get('page', 1))
        page_size = int(request.GET.get('page_size', 20))
        log_type = request.GET.get('log_type')
        operator = request.GET.get('operator')

        queryset = AuditLog.objects.select_related('alert', 'action').order_by('-created_at')

        if log_type:
            queryset = queryset.filter(log_type=log_type)
        if operator:
            queryset = queryset.filter(operator=operator)

        paginator = Paginator(queryset, page_size)
        page_obj = paginator.get_page(page)

        logs_data = []
        for log in page_obj:
            logs_data.append({
                'log_id': str(log.log_id),
                'log_type': log.log_type,
                'operator': log.operator,
                'before_state': log.before_state,
                'after_state': log.after_state,
                'note': log.note,
                'created_at': log.created_at.isoformat(),
                'alert_id': str(log.alert.alert_id) if log.alert else None,
                'action_id': str(log.action.action_id) if log.action else None,
            })

        return JsonResponse({
            'success': True,
            'data': {
                'logs': logs_data,
                'total': paginator.count,
                'page': page,
                'page_size': page_size,
                'total_pages': paginator.num_pages,
            }
        })

    except Exception as e:
        logger.error(f"查询审计日志失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


# ============================================
# 统计 API
# ============================================

@api_view(['GET'])
@permission_classes([AllowAny])
def statistics_api(request):
    """获取统计信息"""
    try:
        from django.db.models import Count
        from django.db.models.functions import TruncDate

        # 事件统计
        event_stats = LogEvent.objects.values('event_type').annotate(
            count=Count('event_id')
        ).order_by('-count')[:10]

        # 告警统计
        alert_stats = Alert.objects.values('threat_type', 'severity').annotate(
            count=Count('alert_id')
        ).order_by('-count')[:10]

        # 最近24小时的事件数量
        last_24h = timezone.now() - timezone.timedelta(hours=24)
        recent_events = LogEvent.objects.filter(
            created_at__gte=last_24h
        ).count()

        # 活跃告警数量
        active_alerts = Alert.objects.filter(
            status__in=['new', 'in_review']
        ).count()

        return JsonResponse({
            'success': True,
            'data': {
                'event_stats': list(event_stats),
                'alert_stats': list(alert_stats),
                'recent_events': recent_events,
                'active_alerts': active_alerts,
            }
        })

    except Exception as e:
        logger.error(f"获取统计信息失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


# ============================================
# 威胁分析 API（规则引擎集成）
# ============================================

@api_view(['POST'])
@permission_classes([AllowAny])
def analyze_single(request):
    """单个事件威胁分析"""
    try:
        data = json.loads(request.body)
        event_id = data.get('event_id')
        
        if not event_id:
            return JsonResponse({
                'success': False,
                'error': '缺少 event_id 参数'
            }, status=400)
        
        # 获取事件
        event = LogEvent.objects.get(event_id=event_id)
        
        # 执行分析
        analysis = analyze_log_event_and_create_alert(event)
        
        return JsonResponse({
            'success': True,
            'data': analysis
        })
        
    except LogEvent.DoesNotExist:
        return JsonResponse({
            'success': False,
            'error': '事件不存在'
        }, status=404)
    except Exception as e:
        logger.error(f"事件分析失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def analyze_batch(request):
    """批量事件分析"""
    try:
        from .integration_hooks import analyze_log_events_batch
        data = json.loads(request.body)
        event_ids = data.get('event_ids', [])
        
        if not event_ids:
            return JsonResponse({
                'success': False,
                'error': '缺少 event_ids 参数'
            }, status=400)
        
        # 获取事件列表
        events = LogEvent.objects.filter(event_id__in=event_ids)
        
        # 批量分析
        analysis = analyze_log_events_batch(events)
        
        return JsonResponse({
            'success': True,
            'data': analysis
        })
        
    except Exception as e:
        logger.error(f"批量分析失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@api_view(['GET'])
@permission_classes([AllowAny])
def rules_overview(request):
    """获取内置规则概览"""
    try:
        from .integration_hooks import builtin_rules_overview
        
        overview = builtin_rules_overview()
        
        return JsonResponse({
            'success': True,
            'data': overview
        })
        
    except Exception as e:
        logger.error(f"获取规则概览失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def rules_reload(request):
    """重新加载规则"""
    try:
        from .analyzer.rule_loader import reload_detection_rules
        
        reload_detection_rules()
        
        return JsonResponse({
            'success': True,
            'data': {
                'message': '规则已重新加载'
            }
        })
        
    except Exception as e:
        logger.error(f"规则重新加载失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def generate_explanation(request):
    """生成威胁解释"""
    try:
        from .analyzer.explainer import generate_explanation
        data = json.loads(request.body)
        alert_id = data.get('alert_id')
        
        if not alert_id:
            return JsonResponse({
                'success': False,
                'error': '缺少 alert_id 参数'
            }, status=400)
        
        # 获取告警
        alert = Alert.objects.get(alert_id=alert_id)
        
        # 获取关联的事件和分析数据
        rule_match_details = alert.rule_match_details or {}
        
        # 生成解释
        explanation = generate_explanation(rule_match_details)
        
        return JsonResponse({
            'success': True,
            'data': {
                'explanation': explanation
            }
        })
        
    except Alert.DoesNotExist:
        return JsonResponse({
            'success': False,
            'error': '告警不存在'
        }, status=404)
    except Exception as e:
        logger.error(f"生成解释失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


# ============================================
# LLM 大模型 API
# ============================================

@api_view(['GET'])
@permission_classes([AllowAny])
def llm_health(request):
    """检测 LM Studio 离线大模型连通性"""
    try:
        from .LLMBase.service import get_llm_service
        service = get_llm_service()
        result = service.health_check()
        return JsonResponse({
            'success': True,
            'data': result
        })
    except Exception as e:
        logger.error(f"LLM 健康检查失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@api_view(['GET'])
@permission_classes([AllowAny])
def llm_config(request):
    """获取当前 LLM 配置信息（脱敏）"""
    try:
        from .LLMBase.service import get_llm_service
        service = get_llm_service()
        config_info = service.get_config_info()
        return JsonResponse({
            'success': True,
            'data': config_info
        })
    except Exception as e:
        logger.error(f"获取 LLM 配置失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def llm_explain_threat(request):
    """
    使用 LLM 解读威胁场景
    Body:
        scenario (str): 攻击场景代码
        alert_id (str, 可选): 若提供则自动从 DB 补全 matched_labels/confidence/normalized_events
        matched_labels (list): 匹配标签
        severity (str): 严重级别
        confidence (float): 置信度
        normalized_events (list): 规范化事件列表（可选）
    """
    try:
        from .LLMBase.service import get_llm_service
        data = json.loads(request.body)

        matched_labels = data.get('matched_labels', [])
        confidence = float(data.get('confidence', 0.0))
        normalized_events = data.get('normalized_events', [])
        severity = data.get('severity', 'unknown')
        scenario = data.get('scenario', 'UNKNOWN')

        # 若前端传了 alert_id，从 DB 补全更丰富的上下文
        alert_id = data.get('alert_id')
        if alert_id:
            try:
                alert_obj = Alert.objects.get(alert_id=alert_id)
                ai = alert_obj.ai_analysis or {}
                if not matched_labels:
                    matched_labels = ai.get('matched_labels', []) or alert_obj.matched_labels or []
                if confidence == 0.0:
                    confidence = float(ai.get('confidence', 0.0))
                if severity == 'unknown':
                    severity = alert_obj.severity or severity
                if scenario == 'UNKNOWN':
                    scenario = alert_obj.threat_type or scenario
                if not normalized_events:
                    normalized_events = ai.get('normalized_events', [])
            except Alert.DoesNotExist:
                pass

        result = get_llm_service().explain_threat(
            scenario=scenario,
            matched_labels=matched_labels,
            severity=severity,
            confidence=confidence,
            normalized_events=normalized_events,
        )
        return JsonResponse({'success': True, 'data': result})
    except Exception as e:
        logger.error(f"LLM 威胁解读失败: {e}")
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def llm_response_plan(request):
    """
    使用 LLM 生成应急响应方案
    Body:
        scenario (str): 攻击场景
        severity (str): 严重级别
        normalized_events (list): 规范化事件
        recommended_actions (list): 规则引擎推荐行动
    """
    try:
        from .LLMBase.service import get_llm_service
        data = json.loads(request.body)

        result = get_llm_service().recommend_response(
            scenario=data.get('scenario', 'UNKNOWN'),
            severity=data.get('severity', 'unknown'),
            normalized_events=data.get('normalized_events', []),
            recommended_actions=data.get('recommended_actions', []),
        )
        return JsonResponse({'success': True, 'data': result})
    except Exception as e:
        logger.error(f"LLM 响应方案生成失败: {e}")
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def llm_executive_summary(request):
    """
    生成管理层安全事件简报
    Body:
        detection_result (dict): DetectionResult.to_dict() 的输出
        actions_taken (list): 已采取的行动（可选）
    """
    try:
        from .LLMBase.service import get_llm_service
        data = json.loads(request.body)

        result = get_llm_service().generate_executive_summary(
            detection_result=data.get('detection_result', {}),
            actions_taken=data.get('actions_taken'),
        )
        return JsonResponse({'success': True, 'data': result})
    except Exception as e:
        logger.error(f"LLM 简报生成失败: {e}")
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def llm_mitre_map(request):
    """
    将行为描述映射到 MITRE ATT&CK 技术
    Body:
        behavior_description (str): 行为描述文本
    """
    try:
        from .LLMBase.service import get_llm_service
        data = json.loads(request.body)
        description = data.get('behavior_description', '')
        if not description:
            return JsonResponse({'success': False, 'error': '缺少 behavior_description'}, status=400)

        result = get_llm_service().map_to_mitre(behavior_description=description)
        return JsonResponse({'success': True, 'data': result})
    except Exception as e:
        logger.error(f"MITRE ATT&CK 映射失败: {e}")
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def llm_response_plan_with_script(request):
    """
    生成应急处置方案 + 自动化处置脚本（一体化）
    Body:
        scenario (str): 攻击场景
        severity (str): 严重级别
        matched_labels (list): 匹配标签
        normalized_events (list): 规范化事件（可选）
    """
    try:
        from .LLMBase.service import get_llm_service
        data = json.loads(request.body)
        result = get_llm_service().recommend_response_with_script(
            scenario=data.get('scenario', 'UNKNOWN'),
            severity=data.get('severity', 'unknown'),
            matched_labels=data.get('matched_labels', []),
            normalized_events=data.get('normalized_events', []),
        )
        return JsonResponse({'success': True, 'data': result})
    except Exception as e:
        logger.error(f"LLM 应急方案+脚本生成失败: {e}")
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def llm_chat(request):
    """
    通用 AI 安全助手对话接口（支持多轮历史）
    Body:
        question (str): 用户本轮问题
        history (list): 历史消息 [{"role": "user"/"assistant", "content": str}]
        alert_context (dict, 可选): 当前选中的告警上下文
    """
    try:
        from .LLMBase.service import get_llm_service
        data = json.loads(request.body)
        question = data.get('question', '').strip()
        if not question:
            return JsonResponse({'success': False, 'error': '缺少 question'}, status=400)

        result = get_llm_service().chat(
            question=question,
            history=data.get('history', []),
            alert_context=data.get('alert_context'),
        )
        return JsonResponse({'success': True, 'data': result})
    except Exception as e:
        logger.error(f"LLM 对话失败: {e}")
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


# ============================================
# 全流程 Pipeline API
# ============================================

@api_view(['POST'])
@permission_classes([AllowAny])
def pipeline_start(request):
    """
    一键启动全流程：开始监听 → 自动存储 → 自动规则研判 → 自动LLM分析
    Body (可选):
        duration (int): 采集时长秒数，默认 600（10分钟）
        port (int): 监听端口，默认 9999
        clear_alerts (bool): 是否先清除旧告警，默认 false
    """
    try:
        data = json.loads(request.body) if request.body else {}
        duration = data.get('duration', 600)
        port = data.get('port', 9999)

        collector = get_collector()
        if collector.is_running:
            return JsonResponse({
                'success': True,
                'message': '采集器已在运行中',
                'data': collector.get_status(),
            })

        clear = data.get('clear_alerts', False)
        if clear:
            old_count = Alert.objects.count()
            Alert.objects.all().delete()
            logger.info("Pipeline: 清除旧告警 %d 条", old_count)

        configs = {
            'windows': {
                'event_flags': '0xaf',
                'host': '0.0.0.0',
                'port': port,
            }
        }

        collector.start_collection(
            platforms=['windows'],
            configs=configs,
            duration=duration,
        )

        return JsonResponse({
            'success': True,
            'message': f'全流程已启动：监听端口 {port}，时长 {duration}s，收到事件自动存储→规则研判→LLM分析',
            'data': {
                'port': port,
                'duration': duration,
                'pipeline': '采集 → 存储DB → 规则引擎 → 生成告警 → LLM深度分析',
            }
        })
    except Exception as e:
        logger.error("Pipeline 启动失败: %s", e)
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


@api_view(['GET'])
@permission_classes([AllowAny])
def pipeline_status(request):
    """获取全流程运行状态：采集器 + 告警 + LLM 分析进度"""
    try:
        collector = get_collector()
        collector_status_data = collector.get_status()

        total_events = LogEvent.objects.count()
        total_alerts = Alert.objects.count()

        llm_done = 0
        llm_pending = 0
        for alert in Alert.objects.all().only('ai_analysis'):
            ai = alert.ai_analysis or {}
            if ai.get('llm_used') or ai.get('llm_threat_analysis'):
                llm_done += 1
            else:
                llm_pending += 1

        recent_alerts = []
        for alert in Alert.objects.select_related('log_event').order_by('-created_at')[:5]:
            le = alert.log_event
            ai = alert.ai_analysis or {}
            recent_alerts.append({
                'alert_id': str(alert.alert_id),
                'threat_type': alert.threat_type,
                'severity': alert.severity,
                'process': le.process_name if le else '',
                'command': (le.command or '')[:80] if le else '',
                'llm_done': bool(ai.get('llm_threat_analysis')),
            })

        return JsonResponse({
            'success': True,
            'data': {
                'collector': collector_status_data,
                'total_events': total_events,
                'total_alerts': total_alerts,
                'llm_analysis_done': llm_done,
                'llm_analysis_pending': llm_pending,
                'recent_alerts': recent_alerts,
                'pipeline_stage': _get_pipeline_stage(collector_status_data, total_alerts, llm_done),
            }
        })
    except Exception as e:
        logger.error("Pipeline 状态查询失败: %s", e)
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


def _get_pipeline_stage(collector_status_data, total_alerts, llm_done):
    """判断当前流程阶段"""
    if collector_status_data.get('is_running'):
        if total_alerts == 0:
            return '采集中（等待事件触发告警）'
        elif llm_done < total_alerts:
            return f'采集+分析中（{llm_done}/{total_alerts} 条LLM分析完成）'
        else:
            return f'采集中（全部 {total_alerts} 条告警已完成LLM分析）'
    else:
        if total_alerts == 0:
            return '空闲（无告警）'
        elif llm_done < total_alerts:
            return f'LLM分析中（{llm_done}/{total_alerts}）'
        else:
            return f'全部完成（{total_alerts} 条告警，{llm_done} 条LLM分析）'


@api_view(['GET'])
@permission_classes([AllowAny])
def pipeline_results(request):
    """
    获取全流程结果：所有告警 + LLM 分析文本，供前端展示
    Query params:
        limit (int): 返回条数，默认 50
        with_llm (bool): 只返回有LLM分析的告警，默认 false
    """
    try:
        limit = int(request.GET.get('limit', 50))
        with_llm_only = request.GET.get('with_llm', '').lower() in ('true', '1', 'yes')

        queryset = Alert.objects.select_related('log_event').order_by('-created_at')

        results = []
        count = 0
        for alert in queryset.iterator():
            if count >= limit:
                break

            ai = alert.ai_analysis or {}
            llm_text = ai.get('llm_threat_analysis', '')
            llm_plan = ai.get('llm_response_plan', '')

            if with_llm_only and not llm_text:
                continue

            le = alert.log_event
            extra = le.extra_data or {} if le else {}

            results.append({
                'alert_id': str(alert.alert_id),
                'threat_type': alert.threat_type,
                'severity': alert.severity,
                'confidence': alert.confidence,
                'status': alert.status,
                'description': alert.description,
                'recommendation': alert.recommendation,
                'matched_labels': (alert.rule_match_details or {}).get('matched_labels', []),
                'matched_rules': (alert.rule_match_details or {}).get('matched_rules', []),
                'created_at': alert.created_at.isoformat(),
                'llm_threat_analysis': llm_text,
                'llm_response_plan': llm_plan,
                'llm_used': ai.get('llm_used', False),
                'event': {
                    'event_id': str(le.event_id),
                    'event_type': le.event_type,
                    'hostname': le.hostname,
                    'process_name': le.process_name or '',
                    'process_id': le.process_id,
                    'command': le.command or '',
                    'file_path': le.file_path or '',
                    'source_ip': le.source_ip or '',
                    'ppname': extra.get('ppname', ''),
                    'original_event': extra.get('original_event', ''),
                    'timestamp': le.event_timestamp.isoformat() if le.event_timestamp else '',
                } if le else None,
            })
            count += 1

        total_alerts = Alert.objects.count()
        total_events = LogEvent.objects.count()

        return JsonResponse({
            'success': True,
            'data': {
                'summary': {
                    'total_events': total_events,
                    'total_alerts': total_alerts,
                    'returned': len(results),
                    'llm_analyzed': sum(1 for r in results if r['llm_threat_analysis']),
                },
                'alerts': results,
            }
        })
    except Exception as e:
        logger.error("Pipeline 结果查询失败: %s", e)
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def pipeline_reanalyze(request):
    """
    对已有告警重新触发 LLM 分析（用于 LLM 连接恢复后补充分析）
    Body (可选):
        limit (int): 最多处理条数，默认 20
    """
    try:
        data = json.loads(request.body) if request.body else {}
        limit = data.get('limit', 20)

        from .LLMBase.service import get_llm_service
        service = get_llm_service()

        pending = []
        for alert in Alert.objects.select_related('log_event').order_by('-created_at'):
            ai = alert.ai_analysis or {}
            if not ai.get('llm_threat_analysis'):
                pending.append(alert)
            if len(pending) >= limit:
                break

        success_count = 0
        for alert in pending:
            try:
                details = alert.rule_match_details or {}
                llm_result = service.explain_threat(
                    scenario=alert.threat_type,
                    matched_labels=details.get('matched_labels', []),
                    severity=alert.severity,
                    confidence=alert.confidence,
                    normalized_events=[],
                )
                resp_result = service.recommend_response(
                    scenario=alert.threat_type,
                    severity=alert.severity,
                    normalized_events=[],
                    recommended_actions=alert.recommendation.split('\n') if alert.recommendation else [],
                )

                ai_data = alert.ai_analysis or {}
                ai_data['llm_threat_analysis'] = llm_result.get('analysis', '')
                ai_data['llm_used'] = llm_result.get('llm_used', False)
                ai_data['llm_response_plan'] = resp_result.get('response_plan', '')
                ai_data['llm_response_used'] = resp_result.get('llm_used', False)
                alert.ai_analysis = ai_data
                alert.save(update_fields=['ai_analysis'])
                success_count += 1
            except Exception as exc:
                logger.warning("LLM 补充分析失败 (alert=%s): %s", alert.alert_id, exc)

        return JsonResponse({
            'success': True,
            'data': {
                'total_pending': len(pending),
                'success': success_count,
                'failed': len(pending) - success_count,
            }
        })
    except Exception as e:
        logger.error("Pipeline 重新分析失败: %s", e)
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


# ============================================
# 专家自定义规则 CRUD
# ============================================

# 合法标签码集合，用于输入校验
_VALID_LABEL_CODES = {
    "PT1", "PT2", "PT3", "PT4", "PT7", "PT8", "PT9", "PT10", "PT11",
    "FT1", "FT7", "FS3", "PS1", "PS2", "PS3", "PS4", "PS5",
}

# conditions.match 支持的字段
_VALID_MATCH_FIELDS = {
    "process_name", "command_contains", "event_type",
    "file_path_contains", "original_event", "ppname", "registry_key_contains",
}


def _validate_rule_conditions(conditions: dict) -> str | None:
    """
    校验 conditions JSON 格式。
    返回 None 表示合法；返回字符串表示错误信息。
    """
    if not isinstance(conditions, dict):
        return "conditions 必须是 JSON 对象"

    match_spec = conditions.get('match')
    if match_spec is None:
        return "conditions 必须包含 'match' 字段"
    if not isinstance(match_spec, dict):
        return "conditions.match 必须是 JSON 对象"

    for key, val in match_spec.items():
        if key not in _VALID_MATCH_FIELDS:
            return f"conditions.match 包含未知字段: {key}，允许字段: {sorted(_VALID_MATCH_FIELDS)}"
        if not isinstance(val, list):
            return f"conditions.match.{key} 必须是字符串列表"
        if not all(isinstance(v, str) for v in val):
            return f"conditions.match.{key} 列表元素必须全为字符串"

    labels = conditions.get('labels', [])
    if not isinstance(labels, list):
        return "conditions.labels 必须是列表"
    invalid = [l for l in labels if l not in _VALID_LABEL_CODES]
    if invalid:
        return f"conditions.labels 包含无效标签码: {invalid}，有效码: {sorted(_VALID_LABEL_CODES)}"

    # match 或 labels 至少一个非空
    has_match = any(bool(v) for v in match_spec.values())
    has_labels = len(labels) > 0
    if not has_match and not has_labels:
        return "conditions.match 和 conditions.labels 不能同时为空，至少需要一个匹配条件或触发标签"

    return None


@csrf_exempt
@api_view(['GET', 'POST'])
@permission_classes([AllowAny])
def custom_rules_api(request):
    """
    GET  /api/rules/custom/  — 列出所有专家自定义规则
    POST /api/rules/custom/  — 新增专家自定义规则（立即生效）

    POST Body:
        name        (str, 必填)  规则名称，全局唯一
        description (str, 可选)  规则描述
        threat_type (str, 可选)  威胁类型标签，如 "credential_theft"
        severity    (str, 可选)  critical / high / medium / low，默认 medium
        conditions  (obj, 必填)  {
            "match": {
                "process_name":         ["mimikatz.exe"],
                "command_contains":     ["lsass"],
                "event_type":           ["process_create"],
                "file_path_contains":   [".encrypted"],
                "original_event":       ["processstart"],
                "ppname":               ["cmd.exe"],
                "registry_key_contains":["\\\\run\\\\"]
            },
            "labels": ["PS3", "PT10"]
        }
    """
    if request.method == 'GET':
        status_filter = request.GET.get('status')  # 可选：active/inactive/testing
        qs = DetectionRule.objects.exclude(name='builtin-threat-analysis-v1').order_by('-created_at')
        if status_filter:
            qs = qs.filter(status=status_filter)
        rules = []
        for r in qs:
            rules.append({
                'rule_id': str(r.rule_id),
                'name': r.name,
                'description': r.description,
                'threat_type': r.threat_type,
                'severity': r.severity,
                'status': r.status,
                'conditions': r.conditions,
                'version': r.version,
                'created_at': r.created_at.isoformat(),
                'updated_at': r.updated_at.isoformat(),
            })
        return JsonResponse({'success': True, 'data': rules, 'total': len(rules)})

    # POST — 新增规则
    try:
        body = json.loads(request.body)
    except (json.JSONDecodeError, ValueError):
        return JsonResponse({'success': False, 'error': '请求体必须是合法 JSON'}, status=400)

    name = (body.get('name') or '').strip()
    if not name:
        return JsonResponse({'success': False, 'error': 'name 字段不能为空'}, status=400)

    conditions = body.get('conditions')
    err = _validate_rule_conditions(conditions)
    if err:
        return JsonResponse({'success': False, 'error': err}, status=400)

    severity = body.get('severity', 'medium')
    if severity not in {'critical', 'high', 'medium', 'low'}:
        return JsonResponse({'success': False, 'error': 'severity 必须是 critical/high/medium/low'}, status=400)

    if DetectionRule.objects.filter(name=name).exists():
        return JsonResponse({'success': False, 'error': f'规则名称 "{name}" 已存在'}, status=409)

    rule = DetectionRule.objects.create(
        name=name,
        description=body.get('description', ''),
        threat_type=body.get('threat_type', 'expert_rule'),
        severity=severity,
        conditions=conditions,
        status='active',
        version=1,
    )
    logger.info("专家规则已创建并生效: %s (id=%s)", name, rule.rule_id)
    return JsonResponse({
        'success': True,
        'message': f'规则 "{name}" 已创建并立即生效',
        'data': {
            'rule_id': str(rule.rule_id),
            'name': rule.name,
            'description': rule.description,
            'threat_type': rule.threat_type,
            'severity': rule.severity,
            'status': rule.status,
            'conditions': rule.conditions,
            'created_at': rule.created_at.isoformat(),
        }
    }, status=201)


@csrf_exempt
@api_view(['GET', 'PUT', 'DELETE'])
@permission_classes([AllowAny])
def custom_rule_detail(request, rule_id):
    """
    GET    /api/rules/custom/<uuid>/  — 查看单条规则详情
    PUT    /api/rules/custom/<uuid>/  — 更新规则（支持 name/description/conditions/severity/status/threat_type）
    DELETE /api/rules/custom/<uuid>/  — 删除规则

    PUT Body (所有字段均可选，只更新传入的字段):
        name, description, threat_type, severity, conditions, status
    """
    try:
        rule = DetectionRule.objects.get(rule_id=rule_id)
    except DetectionRule.DoesNotExist:
        return JsonResponse({'success': False, 'error': '规则不存在'}, status=404)

    if rule.name == 'builtin-threat-analysis-v1':
        return JsonResponse({'success': False, 'error': '内置规则不可修改'}, status=403)

    if request.method == 'GET':
        return JsonResponse({
            'success': True,
            'data': {
                'rule_id': str(rule.rule_id),
                'name': rule.name,
                'description': rule.description,
                'threat_type': rule.threat_type,
                'severity': rule.severity,
                'status': rule.status,
                'conditions': rule.conditions,
                'version': rule.version,
                'created_at': rule.created_at.isoformat(),
                'updated_at': rule.updated_at.isoformat(),
            }
        })

    if request.method == 'DELETE':
        rule_name = rule.name
        rule.delete()
        logger.info("专家规则已删除: %s", rule_name)
        return JsonResponse({'success': True, 'message': f'规则 "{rule_name}" 已删除'})

    # PUT — 更新规则
    try:
        body = json.loads(request.body)
    except (json.JSONDecodeError, ValueError):
        return JsonResponse({'success': False, 'error': '请求体必须是合法 JSON'}, status=400)

    update_fields = []

    if 'name' in body:
        new_name = (body['name'] or '').strip()
        if not new_name:
            return JsonResponse({'success': False, 'error': 'name 不能为空'}, status=400)
        if DetectionRule.objects.filter(name=new_name).exclude(rule_id=rule_id).exists():
            return JsonResponse({'success': False, 'error': f'规则名称 "{new_name}" 已存在'}, status=409)
        rule.name = new_name
        update_fields.append('name')

    if 'description' in body:
        rule.description = body['description'] or ''
        update_fields.append('description')

    if 'threat_type' in body:
        rule.threat_type = body['threat_type'] or 'expert_rule'
        update_fields.append('threat_type')

    if 'severity' in body:
        sev = body['severity']
        if sev not in {'critical', 'high', 'medium', 'low'}:
            return JsonResponse({'success': False, 'error': 'severity 必须是 critical/high/medium/low'}, status=400)
        rule.severity = sev
        update_fields.append('severity')

    if 'status' in body:
        st = body['status']
        if st not in {'active', 'inactive', 'testing'}:
            return JsonResponse({'success': False, 'error': 'status 必须是 active/inactive/testing'}, status=400)
        rule.status = st
        update_fields.append('status')

    if 'conditions' in body:
        err = _validate_rule_conditions(body['conditions'])
        if err:
            return JsonResponse({'success': False, 'error': err}, status=400)
        rule.conditions = body['conditions']
        rule.version += 1
        update_fields.extend(['conditions', 'version'])

    if update_fields:
        rule.save(update_fields=update_fields + ['updated_at'])
        logger.info("专家规则已更新: %s (fields=%s)", rule.name, update_fields)

    return JsonResponse({
        'success': True,
        'message': f'规则 "{rule.name}" 已更新并立即生效',
        'data': {
            'rule_id': str(rule.rule_id),
            'name': rule.name,
            'description': rule.description,
            'threat_type': rule.threat_type,
            'severity': rule.severity,
            'status': rule.status,
            'conditions': rule.conditions,
            'version': rule.version,
            'updated_at': rule.updated_at.isoformat(),
        }
    })


# ============================================
# 溯源图 API
# ============================================

@api_view(['GET'])
@permission_classes([AllowAny])
def alert_provenance_graph(request, alert_id):
    """
    GET /api/alerts/<uuid>/graph/

    返回指定告警的溯源图数据，包含：
      - nodes: 进程、文件、IP、注册表、用户、标签、场景节点
      - edges: 节点间关系（TRIGGERS / SPAWNED_BY / READS_FILE 等）
      - meta: 统计信息
      - threat_logs: 参与检测的危险日志列表

    前端可直接将 nodes/edges 传入 G6 / Cytoscape / vis.js 等图库渲染。
    """
    try:
        alert = Alert.objects.select_related('log_event').get(alert_id=alert_id)
    except Alert.DoesNotExist:
        return JsonResponse({'success': False, 'error': '告警不存在'}, status=404)

    from .models import ThreatLog
    from .analyzer.graph import build_graph_from_threat_logs

    threat_logs_qs = ThreatLog.objects.filter(alert=alert).order_by('event_timestamp')

    threat_logs_data = []
    for tl in threat_logs_qs:
        threat_logs_data.append({
            'log_id': str(tl.log_id),
            'host': tl.host,
            'event_type': tl.event_type,
            'process_name': tl.process_name,
            'process_pid': tl.process_pid,
            'parent_pid': tl.parent_pid,
            'ppname': tl.ppname,
            'command_line': tl.command_line,
            'file_path': tl.file_path,
            'src_ip': tl.src_ip,
            'dst_ip': tl.dst_ip,
            'username': tl.username,
            'contributed_labels': tl.contributed_labels,
            'event_timestamp': tl.event_timestamp.isoformat() if tl.event_timestamp else None,
            'log_event_id': str(tl.log_event_id) if tl.log_event_id else None,
            'normalized_data': tl.normalized_data,
        })

    alert_data = {
        'threat_type': alert.threat_type,
        'matched_labels': (alert.rule_match_details or {}).get('matched_labels', []),
        'severity': alert.severity,
        'confidence': alert.confidence,
    }

    # 优先从 ThreatLog 重建图；若无则降级使用 rule_match_details 中存储的 graph_payload
    if threat_logs_data:
        graph = build_graph_from_threat_logs(alert_data, threat_logs_data)
    else:
        stored_graph = (alert.rule_match_details or {}).get('graph_payload', {})
        graph = stored_graph if stored_graph else {'nodes': [], 'edges': [], 'meta': {}}

    return JsonResponse({
        'success': True,
        'data': {
            'alert_id': str(alert.alert_id),
            'threat_type': alert.threat_type,
            'severity': alert.severity,
            'confidence': alert.confidence,
            'description': alert.description,
            'matched_labels': alert_data['matched_labels'],
            'graph': graph,
            'threat_logs': threat_logs_data,
            'threat_logs_count': len(threat_logs_data),
            'created_at': alert.created_at.isoformat(),
        }
    })


@api_view(['GET'])
@permission_classes([AllowAny])
def threat_logs_api(request):
    """
    GET /api/threat-logs/

    查询危险日志列表，支持分页和过滤。
    这些是经规则引擎确认为恶意的日志，单独存储供溯源分析。

    查询参数：
      alert_id   (uuid)   过滤指定告警的日志
      host       (str)    按主机过滤
      event_type (str)    按事件类型过滤
      page / page_size    分页
    """
    try:
        page = int(request.GET.get('page', 1))
        page_size = int(request.GET.get('page_size', 50))
        alert_id = request.GET.get('alert_id')
        host = request.GET.get('host')
        event_type = request.GET.get('event_type')

        from .models import ThreatLog
        qs = ThreatLog.objects.select_related('alert').order_by('-created_at')

        if alert_id:
            qs = qs.filter(alert__alert_id=alert_id)
        if host:
            qs = qs.filter(host=host)
        if event_type:
            qs = qs.filter(event_type=event_type)

        paginator = Paginator(qs, page_size)
        page_obj = paginator.get_page(page)

        logs = []
        for tl in page_obj:
            logs.append({
                'log_id': str(tl.log_id),
                'alert_id': str(tl.alert_id),
                'threat_type': tl.alert.threat_type if tl.alert else '',
                'severity': tl.alert.severity if tl.alert else '',
                'host': tl.host,
                'event_type': tl.event_type,
                'process_name': tl.process_name,
                'process_pid': tl.process_pid,
                'ppname': tl.ppname,
                'command_line': tl.command_line,
                'file_path': tl.file_path,
                'src_ip': tl.src_ip,
                'dst_ip': tl.dst_ip,
                'username': tl.username,
                'contributed_labels': tl.contributed_labels,
                'event_timestamp': tl.event_timestamp.isoformat() if tl.event_timestamp else None,
                'created_at': tl.created_at.isoformat(),
            })

        return JsonResponse({
            'success': True,
            'data': {
                'logs': logs,
                'total': paginator.count,
                'page': page,
                'page_size': page_size,
                'total_pages': paginator.num_pages,
            }
        })
    except Exception as e:
        logger.error("查询 ThreatLog 失败: %s", e)
        return JsonResponse({'success': False, 'error': str(e)}, status=500)
