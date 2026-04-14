from django.db import models
from django.utils import timezone
import uuid
import json


class LogEvent(models.Model):
    """
    日志事件模型 - 存储采集的原始日志
    对应数据库表：api_logevent
    """
    
    # 事件类型选择
    EVENT_TYPE_CHOICES = [
        ('file_write', '文件写入'),
        ('file_read', '文件读取'),
        ('process_execute', '进程执行'),
        ('login_attempt', '登录尝试'),
        ('network_connection', '网络连接'),
        ('privilege_change', '权限变更'),
        ('command_execution', '命令执行'),
        ('other', '其他'),
    ]
    
    # 基本字段
    event_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    event_type = models.CharField(max_length=50, choices=EVENT_TYPE_CHOICES)
    
    # 主机和用户信息
    hostname = models.CharField(max_length=255)
    user = models.CharField(max_length=255)
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    
    # 事件详情
    file_path = models.CharField(max_length=1024, null=True, blank=True)
    command = models.TextField(null=True, blank=True)
    process_name = models.CharField(max_length=255, null=True, blank=True)
    process_id = models.IntegerField(null=True, blank=True)
    
    # 额外信息（JSON格式，用于存储不规则字段）
    extra_data = models.JSONField(default=dict, blank=True)
    
    # 时间戳
    event_timestamp = models.DateTimeField()  # 事件发生时间
    created_at = models.DateTimeField(auto_now_add=True)  # 记录创建时间
    
    # 索引优化查询
    class Meta:
        db_table = 'api_logevent'
        indexes = [
            models.Index(fields=['event_type', '-event_timestamp']),
            models.Index(fields=['hostname', '-event_timestamp']),
            models.Index(fields=['source_ip', '-event_timestamp']),
        ]
        verbose_name = '日志事件'
        verbose_name_plural = '日志事件'
    
    def __str__(self):
        return f"{self.hostname} - {self.event_type} - {self.event_timestamp}"


class DetectionRule(models.Model):
    """
    检测规则模型 - 存储YAML规则配置
    对应数据库表：api_detectionrule
    """
    
    STATUS_CHOICES = [
        ('active', '激活'),
        ('inactive', '停用'),
        ('testing', '测试中'),
    ]
    
    rule_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=255, unique=True)
    description = models.TextField()
    
    # 规则内容（YAML格式）
    conditions = models.JSONField()  # 存储规则条件（从YAML解析）
    threat_type = models.CharField(max_length=100)  # WebShell, BruteForce等
    severity = models.CharField(max_length=20, choices=[
        ('critical', '严重'),
        ('high', '高'),
        ('medium', '中'),
        ('low', '低'),
    ])
    
    # 规则版本和状态
    version = models.IntegerField(default=1)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='active')
    
    # 时间戳
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'api_detectionrule'
        verbose_name = '检测规则'
        verbose_name_plural = '检测规则'
    
    def __str__(self):
        return f"{self.name} (v{self.version})"


class Alert(models.Model):
    """
    告警模型 - 存储生成的告警
    对应数据库表：api_alert
    """
    
    STATUS_CHOICES = [
        ('new', '新建'),
        ('in_review', '审查中'),
        ('confirmed', '已确认'),
        ('resolved', '已解决'),
        ('false_positive', '误报'),
    ]
    
    SEVERITY_CHOICES = [
        ('critical', '严重'),
        ('high', '高'),
        ('medium', '中'),
        ('low', '低'),
        ('info', '信息'),
    ]
    
    alert_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # 关联日志
    log_event = models.ForeignKey(LogEvent, on_delete=models.CASCADE, related_name='alerts')
    
    # 关联规则
    rule = models.ForeignKey(DetectionRule, on_delete=models.SET_NULL, null=True, blank=True)
    
    # 告警基本信息
    threat_type = models.CharField(max_length=100)
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='new')
    
    # 置信度（0-1）
    confidence = models.FloatField(default=0.0)
    
    # 描述
    description = models.TextField()
    recommendation = models.TextField(null=True, blank=True)
    
    # AI分析结果
    ai_analysis = models.JSONField(default=dict, blank=True)
    # 示例结构：{
    #     "threat_assessment": "...",
    #     "confidence": 0.95,
    #     "reasoning": "...",
    #     "suggested_actions": [...]
    # }
    
    # 规则匹配详情
    rule_match_details = models.JSONField(default=dict, blank=True)
    
    # 时间戳
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'api_alert'
        indexes = [
            models.Index(fields=['threat_type', '-created_at']),
            models.Index(fields=['severity', '-created_at']),
            models.Index(fields=['status', '-created_at']),
        ]
        verbose_name = '告警'
        verbose_name_plural = '告警'
    
    def __str__(self):
        return f"Alert: {self.threat_type} ({self.severity})"


class Action(models.Model):
    """
    响应行动模型 - 存储自动响应和手动干预
    对应数据库表：api_action
    """
    
    ACTION_TYPE_CHOICES = [
        ('isolate_file', '隔离文件'),
        ('kill_process', '杀死进程'),
        ('block_ip', '封禁IP'),
        ('delete_file', '删除文件'),
        ('increase_monitoring', '增加监控'),
        ('quarantine', '隔离'),
        ('terminate_session', '终止会话'),
        ('manual_review', '手动审查'),
    ]
    
    STATUS_CHOICES = [
        ('pending', '待执行'),
        ('approved', '已批准'),
        ('executing', '执行中'),
        ('success', '成功'),
        ('failed', '失败'),
        ('cancelled', '已取消'),
    ]
    
    action_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # 关联告警
    alert = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name='actions')
    
    # 行动类型和目标
    action_type = models.CharField(max_length=50, choices=ACTION_TYPE_CHOICES)
    target = models.CharField(max_length=1024)
    
    # 状态
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    
    # 批准信息
    requires_approval = models.BooleanField(default=True)
    approved_by = models.CharField(max_length=255, null=True, blank=True)
    approved_at = models.DateTimeField(null=True, blank=True)
    
    # 执行信息
    executed_at = models.DateTimeField(null=True, blank=True)
    execution_time_ms = models.IntegerField(null=True, blank=True)  # 执行耗时（毫秒）
    
    # 结果
    result = models.TextField(null=True, blank=True)
    error_message = models.TextField(null=True, blank=True)
    
    # 时间戳
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'api_action'
        verbose_name = '响应行动'
        verbose_name_plural = '响应行动'
    
    def __str__(self):
        return f"Action: {self.action_type} on {self.target} ({self.status})"


class AuditLog(models.Model):
    """
    审计日志模型 - 记录所有操作和状态变更
    对应数据库表：api_auditlog
    """
    
    LOG_TYPE_CHOICES = [
        ('alert_created', '告警创建'),
        ('alert_status_changed', '告警状态变更'),
        ('action_created', '行动创建'),
        ('action_approved', '行动批准'),
        ('action_executed', '行动执行'),
        ('rule_updated', '规则更新'),
        ('config_changed', '配置变更'),
        ('manual_intervention', '手动干预'),
    ]
    
    log_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # 日志类型
    log_type = models.CharField(max_length=50, choices=LOG_TYPE_CHOICES)
    
    # 操作者
    operator = models.CharField(max_length=255, null=True, blank=True)
    
    # 关联对象
    alert = models.ForeignKey(Alert, on_delete=models.CASCADE, null=True, blank=True)
    action = models.ForeignKey(Action, on_delete=models.CASCADE, null=True, blank=True)
    rule = models.ForeignKey(DetectionRule, on_delete=models.CASCADE, null=True, blank=True)
    
    # 状态变更
    before_state = models.JSONField(null=True, blank=True)
    after_state = models.JSONField(null=True, blank=True)
    
    # 备注
    note = models.TextField(null=True, blank=True)
    
    # 时间戳
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        db_table = 'api_auditlog'
        indexes = [
            models.Index(fields=['log_type', '-created_at']),
            models.Index(fields=['operator', '-created_at']),
        ]
        verbose_name = '审计日志'
        verbose_name_plural = '审计日志'
    
    def __str__(self):
        return f"AuditLog: {self.log_type} by {self.operator}"


class ThreatLog(models.Model):
    """
    威胁日志模型 - 存储触发告警的规范化危险事件
    每条告警对应 1~N 条 ThreatLog，记录参与检测的具体日志行
    对应数据库表：api_threatlog
    """
    log_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # 关联告警（告警删除时同步删除）
    alert = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name='threat_logs')

    # 关联原始日志（可为空：批量分析时原始 LogEvent 可能不唯一）
    log_event = models.ForeignKey(
        'LogEvent', on_delete=models.SET_NULL, null=True, blank=True, related_name='threat_logs'
    )

    # 规范化后的完整事件数据（SecurityEvent.to_dict() 的结果）
    normalized_data = models.JSONField(default=dict)

    # 常用字段提取（便于查询和溯源图渲染，不需要反序列化 JSON）
    host = models.CharField(max_length=255, default='')
    event_type = models.CharField(max_length=100, default='')
    process_name = models.CharField(max_length=255, default='')
    process_pid = models.IntegerField(null=True, blank=True)
    parent_pid = models.IntegerField(null=True, blank=True)
    ppname = models.CharField(max_length=255, default='', blank=True)   # 父进程名
    command_line = models.TextField(default='', blank=True)
    file_path = models.CharField(max_length=1024, default='', blank=True)
    src_ip = models.CharField(max_length=64, default='', blank=True)
    dst_ip = models.CharField(max_length=64, default='', blank=True)
    username = models.CharField(max_length=255, default='', blank=True)

    # 该事件贡献的标签
    contributed_labels = models.JSONField(default=list, blank=True)

    # 事件原始时间戳
    event_timestamp = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'api_threatlog'
        indexes = [
            models.Index(fields=['alert', 'event_timestamp']),
            models.Index(fields=['host', 'process_name']),
        ]
        ordering = ['event_timestamp']
        verbose_name = '威胁日志'
        verbose_name_plural = '威胁日志'

    def __str__(self):
        return f"ThreatLog: {self.event_type} @ {self.host} ({self.process_name})"


class ThreatStatistic(models.Model):
    """
    威胁统计模型 - 存储统计数据（可选）
    对应数据库表：api_threatstatistic
    """
    
    stat_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # 统计日期
    date = models.DateField(auto_now_add=True)
    
    # 统计数据
    threat_type = models.CharField(max_length=100)
    severity = models.CharField(max_length=20)
    count = models.IntegerField(default=0)
    
    # 其他指标
    total_alerts = models.IntegerField(default=0)
    resolved_count = models.IntegerField(default=0)
    
    class Meta:
        db_table = 'api_threatstatistic'
        verbose_name = '威胁统计'
        verbose_name_plural = '威胁统计'
        unique_together = ['date', 'threat_type', 'severity']
    
    def __str__(self):
        return f"Statistic: {self.date} - {self.threat_type}"
