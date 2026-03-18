# 日志采集模块

这个模块集成了Kellect日志采集工具到Django项目中，支持Windows和Linux平台的内核日志采集。

## 📋 功能特性

- ✅ **跨平台支持**: Windows (KellectAgent) 和 Linux (kellect)
- ✅ **实时采集**: Socket通信，实时接收日志事件
- ✅ **数据转换**: 自动将Kellect JSON格式转换为Django模型
- ✅ **多线程处理**: 异步事件处理，不阻塞主进程
- ✅ **队列缓冲**: 支持高并发事件处理
- ✅ **状态监控**: 实时查看采集器运行状态
- ✅ **错误恢复**: 自动重连和错误处理

## 🏗️ 架构设计

```
Kellect进程 → Socket → 采集器监听器 → 事件队列 → 处理器 → 数据库
     ↓              ↓            ↓            ↓         ↓        ↓
  内核日志      TCP连接      多线程监听   缓冲队列   数据转换  LogEvent表
```

## 🚀 快速开始

### 1. 环境准备

确保Kellect可执行文件存在：

**Windows:**
```
Kellect_Windows/release/KellectAgent.exe
```

**Linux:**
```
Kellect_Linux/kellect
```

### 2. 运行演示脚本

```bash
cd scripts
python demo_collector.py
```

这个脚本会：
- 创建示例日志事件
- 显示采集器状态
- 尝试启动真实采集（如果Kellect可用）

### 3. 启动Django服务器

```bash
cd backend
python manage.py runserver
```

### 4. API接口测试

**查看采集器状态:**
```bash
curl http://localhost:8000/api/collector/status/
```

**启动日志采集:**
```bash
curl -X POST http://localhost:8000/api/collector/start/ \
  -H "Content-Type: application/json" \
  -d '{"platforms": ["windows"]}'
```

**查询日志事件:**
```bash
curl http://localhost:8000/api/events/
```

## 📡 API接口

### 采集器控制

- `GET /api/collector/status/` - 获取采集器状态
- `POST /api/collector/start/` - 启动日志采集
- `POST /api/collector/stop/` - 停止日志采集

### 日志事件

- `GET /api/events/` - 查询日志事件（支持分页、过滤）
- `POST /api/events/` - 创建日志事件

### 告警和响应

- `GET /api/alerts/` - 查询告警
- `PUT /api/alerts/<id>/` - 更新告警状态
- `GET /api/actions/` - 查询响应行动
- `POST /api/actions/` - 创建响应行动

### 审计和统计

- `GET /api/audit/` - 查询审计日志
- `GET /api/statistics/` - 获取统计信息

## 🔧 配置说明

### Kellect配置文件

位于 `Kellect_Windows/config/kellect_config.xml`:

```xml
<configuration>
    <output>
        <socket>
            <enabled>true</enabled>
            <host>localhost</host>
            <port>9999</port>
        </socket>
    </output>
    <filters>
        <events>
            <registry>true</registry>
            <file>true</file>
            <process>true</process>
            <network>true</network>
        </events>
    </filters>
</configuration>
```

### Django设置

在 `settings.py` 中可以配置：

```python
# AI配置（如果需要）
QIANWEN_API_KEY = "your-api-key"
QIANWEN_MODEL = "qwen-turbo"

# 采集器配置
COLLECTOR_CONFIG = {
    'windows': {
        'host': 'localhost',
        'port': 9999,
        'config_file': 'config/kellect_config.xml'
    }
}
```

## 📊 数据格式

### Kellect原始格式

```json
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
    "KeyHandle": 2125250912,
    "KeyName": "System\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
    "Status": 0
  }
}
```

### 转换后的LogEvent

```python
{
  'event_type': 'registry_query',
  'hostname': 'DESKTOP-XXXX',
  'user': 'huyaplayerModule.exe',
  'process_name': 'huyaplayerModule.exe',
  'process_id': 1260,
  'extra_data': {
    'ppid': 8808,
    'ppname': 'HuyaClient.exe',
    'tid': 8700,
    'host_uuid': 'FBFFA15C-FEDE-4f96-9AF8-398294758A2A',
    'registry_key': 'System\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces',
    'registry_status': 0,
    'args': {...}
  }
}
```

## 🛠️ 故障排除

### 常见问题

1. **Kellect启动失败**
   - 检查可执行文件是否存在
   - 确认有管理员权限（Windows）
   - 检查配置文件路径

2. **Socket连接失败**
   - 确认端口未被占用
   - 检查防火墙设置
   - 验证IP地址和端口配置

3. **数据转换错误**
   - 检查Kellect输出格式
   - 查看Django日志
   - 确认数据库连接正常

4. **性能问题**
   - 调整队列大小
   - 增加处理线程数
   - 优化数据库索引

### 日志查看

```bash
# Django日志
tail -f logs/django.log

# 系统日志
journalctl -u kellect.service

# 采集器状态
curl http://localhost:8000/api/collector/status/
```

## 🔄 工作流程

1. **启动阶段**
   - 初始化采集器
   - 启动Socket监听器
   - 启动Kellect进程

2. **运行阶段**
   - Kellect收集内核事件
   - 通过Socket发送JSON数据
   - 采集器接收并解析
   - 转换并保存到数据库

3. **监控阶段**
   - 实时检查进程状态
   - 监控队列大小
   - 处理错误和重连

4. **停止阶段**
   - 优雅关闭Kellect进程
   - 清理资源
   - 保存状态

## 📈 性能优化

- **缓冲队列**: 使用Queue进行事件缓冲
- **多线程**: 监听器和处理器分离
- **批量处理**: 支持批量数据库操作
- **连接池**: 复用数据库连接
- **异步处理**: 非阻塞的事件处理

## 🔒 安全考虑

- **权限控制**: Kellect需要管理员权限
- **数据验证**: 验证输入数据的完整性
- **访问控制**: API接口需要适当的认证
- **日志审计**: 记录所有操作和状态变更

## 🚀 扩展开发

### 添加新的事件类型

1. 在 `EVENT_TYPE_CHOICES` 中添加新类型
2. 更新 `_convert_kellect_event` 方法
3. 添加相应的数据字段

### 自定义处理器

```python
collector = get_collector()
collector.register_processor(my_custom_processor)
```

### 集成其他采集工具

继承 `KellectCollector` 类，实现自己的采集逻辑。

---

**集成完成！** 🎉

现在你可以：
- 运行 `python scripts/demo_collector.py` 测试功能
- 启动Django服务器访问API
- 根据需要调整配置文件