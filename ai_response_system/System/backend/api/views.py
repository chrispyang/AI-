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
from .integration_hooks import analyze_log_event_and_create_alert

logger = logging.getLogger(__name__)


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
        platforms = data.get('platforms', None)  # ['windows', 'linux']
        configs = data.get('configs', None)

        collector = get_collector()
        collector.start_collection(platforms, configs)

        return JsonResponse({
            'success': True,
            'message': '日志采集已启动'
        })

    except Exception as e:
        logger.error(f"启动采集失败: {e}")
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
def stop_collection(request):
    """停止日志采集"""
    try:
        collector = get_collector()
        collector.stop_collection()

        return JsonResponse({
            'success': True,
            'message': '日志采集已停止'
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
            alerts_data.append({
                'alert_id': str(alert.alert_id),
                'threat_type': alert.threat_type,
                'severity': alert.severity,
                'status': alert.status,
                'confidence': alert.confidence,
                'description': alert.description,
                'recommendation': alert.recommendation,
                'ai_analysis': alert.ai_analysis,
                'created_at': alert.created_at.isoformat(),
                'log_event': {
                    'event_id': str(alert.log_event.event_id),
                    'event_type': alert.log_event.event_type,
                    'hostname': alert.log_event.hostname,
                    'event_timestamp': alert.log_event.event_timestamp.isoformat(),
                } if alert.log_event else None,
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
        matched_labels (list): 匹配标签
        severity (str): 严重级别
        confidence (float): 置信度
        normalized_events (list): 规范化事件列表（可选）
    """
    try:
        from .LLMBase.service import get_llm_service
        data = json.loads(request.body)

        result = get_llm_service().explain_threat(
            scenario=data.get('scenario', 'UNKNOWN'),
            matched_labels=data.get('matched_labels', []),
            severity=data.get('severity', 'unknown'),
            confidence=float(data.get('confidence', 0.0)),
            normalized_events=data.get('normalized_events', []),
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
