from django.urls import path
from . import views

app_name = 'api'

urlpatterns = [
    # 日志事件 API
    path('events/', views.events_api, name='events'),
    path('events/create/', views.create_event, name='create_event'),

    # 采集器控制 API
    path('collector/status/', views.collector_status, name='collector_status'),
    path('collector/start/', views.start_collection, name='start_collection'),
    path('collector/stop/', views.stop_collection, name='stop_collection'),

    # 告警 API
    path('alerts/', views.alerts_api, name='alerts'),
    path('alerts/<uuid:alert_id>/', views.update_alert, name='update_alert'),

    # 响应行动 API
    path('actions/', views.actions_api, name='actions'),
    path('actions/create/', views.create_action, name='create_action'),

    # 审计日志 API
    path('audit/', views.audit_logs_api, name='audit_logs'),

    # 统计 API
    path('statistics/', views.statistics_api, name='statistics'),

    # 威胁分析 API（规则引擎集成）
    path('analyze/', views.analyze_single, name='analyze_single'),
    path('analyze/batch/', views.analyze_batch, name='analyze_batch'),
    path('rules/', views.rules_overview, name='rules_overview'),
    path('rules/reload/', views.rules_reload, name='rules_reload'),
    path('explanations/generate/', views.generate_explanation, name='generate_explanation'),
]