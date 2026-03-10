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

logger = logging.getLogger(__name__)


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

        return JsonResponse({
            'success': True,
            'data': {
                'event_id': str(event.event_id),
                'message': '事件创建成功'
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
