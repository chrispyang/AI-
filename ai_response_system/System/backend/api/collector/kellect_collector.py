import os
import json
import re
import subprocess
import threading
import time
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Callable
import queue

from django.conf import settings
from django.utils import timezone
from ..models import LogEvent

logger = logging.getLogger(__name__)

# 采集时长（秒），默认5分钟
DEFAULT_COLLECTION_DURATION = 5 * 60


class KellectCollector:
    """
    Kellect日志采集器 - 集成Kellect采集工具
    支持Windows和Linux平台的内核日志采集
    """

    def __init__(self, hostname: str = None):
        self.hostname = hostname or self._get_hostname()
        self.collectors = {}  # platform -> collector instance
        self.is_running = False
        self.threads = []
        self.event_queue = queue.Queue(maxsize=10000)  # 事件队列
        self.processors = []  # 事件处理器

        # Kellect路径配置 — 项目根目录下的 KellectAgent-Windows-2.0
        self.base_path = Path(settings.BASE_DIR).parent.parent.parent / 'KellectAgent-Windows-2.0'

        # Solar_target 数据持久化目录
        self.solar_target_dir = Path(settings.BASE_DIR).parent / 'data' / 'Solar_target'
        self.solar_target_dir.mkdir(parents=True, exist_ok=True)

        # 采集计时
        self._collection_start_time = None
        self._collection_duration = DEFAULT_COLLECTION_DURATION
        self._auto_stop_timer = None
        self._event_count = 0

        # 注册事件处理器
        self.register_processor(self._process_and_save_event)
        self.register_processor(self._file_output_processor)

    def _get_hostname(self) -> str:
        """获取主机名"""
        import socket
        return socket.gethostname()

    def register_processor(self, processor: Callable[[Dict], None]):
        """注册事件处理器"""
        self.processors.append(processor)

    def _process_and_save_event(self, event_data: Dict):
        """默认事件处理器：Kellect 与取证事件统一流程（转换 → 保存 → 规则分析）"""
        try:
            if event_data.get('_forensic'):
                from .forensic_converter import convert_single_forensic_event
                hostname = event_data.get('_hostname', self.hostname)
                log_event = convert_single_forensic_event(event_data, hostname)
            else:
                log_event = self._convert_kellect_event(event_data)

            if log_event:
                log_event.save()
                self._event_count += 1
                if self._event_count % 100 == 0:
                    logger.info(f"已采集 {self._event_count} 条事件")
                try:
                    from ..integration_hooks import analyze_log_event_and_create_alert
                    analyze_log_event_and_create_alert(log_event, create_actions=False)
                except Exception as ae:
                    logger.debug(f"规则分析跳过: {ae}")
        except Exception as e:
            logger.error(f"保存事件失败: {e}")

    def _file_output_processor(self, event_data: Dict):
        """文件输出处理器：原始 JSON 追写到 Solar_target 目录"""
        try:
            output_file = self.solar_target_dir / 'kellect_events.jsonl'
            with open(output_file, 'a', encoding='utf-8') as f:
                f.write(json.dumps(event_data, ensure_ascii=False) + '\n')
        except Exception as e:
            logger.error(f"写入Solar_target文件失败: {e}")

    def _convert_kellect_event(self, kellect_event: Dict) -> Optional[LogEvent]:
        """
        将Kellect事件转换为LogEvent模型

        Kellect事件格式:
        {
            "Event": "RegistryQuery",
            "PID": 1260,
            "PName": "huyaplayerModule.exe",
            "PPID": 8808,
            "PPName": "HuyaClient.exe",
            "TID": 8700,
            "TimeStamp": 133341530928984576,
            "Host-UUID": "FBFFA15C-FEDE-4f96-9AF8-398294758A2A",
            "args": {...}
        }
        """
        try:
            # 映射事件类型
            event_type_mapping = {
                'RegistryQuery': 'registry_query',
                'RegistrySetInformation': 'registry_write',
                'RegistrySetValue': 'registry_write',
                'RegistryClose': 'registry_close',
                'RegistryQueryValue': 'registry_read',
                'RegistryEnumerateKey': 'registry_query',
                'RegistryEnumerateValueKey': 'registry_read',
                'RegistryOpenKey': 'registry_query',
                'RegistryCreateKey': 'registry_write',
                'RegistryDeleteKey': 'registry_write',
                'RegistryDeleteValue': 'registry_write',
                'TcpIpSendIPV4': 'network_send',
                'TcpIpRecvIPV4': 'network_receive',
                'TcpIpConnect': 'network_connection',
                'TcpIpConnectIPV4': 'network_connection',
                'TcpIpDisconnect': 'network_connection',
                'TcpIpAccept': 'network_connection',
                'TcpIpSendIPV6': 'network_send',
                'TcpIpRecvIPV6': 'network_receive',
                'UdpIpSendIPV4': 'network_send',
                'UdpIpRecvIPV4': 'network_receive',
                'FileCreate': 'file_create',
                'FileWrite': 'file_write',
                'FileRead': 'file_read',
                'FileDelete': 'file_delete',
                'FileRename': 'file_rename',
                'ProcessCreate': 'process_create',
                'ProcessStart': 'process_create',
                'ProcessTerminate': 'process_terminate',
                'ProcessEnd': 'process_terminate',
                'ThreadCreate': 'thread_create',
                'ImageLoad': 'module_load',
            }

            event_type = event_type_mapping.get(kellect_event.get('Event', ''), 'other')

            # 转换时间戳 (Windows FILETIME to Unix timestamp)
            timestamp_ns = kellect_event.get('TimeStamp', 0)
            # Windows FILETIME: 100-nanosecond intervals since January 1, 1601
            # Convert to Unix timestamp (seconds since 1970-01-01)
            unix_timestamp = (timestamp_ns / 10000000) - 11644473600
            event_timestamp = datetime.fromtimestamp(unix_timestamp, tz=timezone.utc)

            # 从 args 中提取文件路径和命令行
            args = kellect_event.get('args', {})
            file_path = args.get('OpenPath') or args.get('FileName') or None
            command_line = args.get('CommandLine') or None

            # 构建LogEvent
            log_event = LogEvent(
                event_type=event_type,
                hostname=self.hostname,
                user=kellect_event.get('PName', ''),  # 使用进程名作为用户标识
                source_ip=None,
                file_path=file_path,
                command=command_line,
                process_name=kellect_event.get('PName'),
                process_id=kellect_event.get('PID'),
                extra_data={
                    'ppid': kellect_event.get('PPID'),
                    'ppname': kellect_event.get('PPName'),
                    'tid': kellect_event.get('TID'),
                    'host_uuid': kellect_event.get('Host-UUID'),
                    'args': kellect_event.get('args', {}),
                    'original_event': kellect_event.get('Event'),
                },
                event_timestamp=event_timestamp,
            )

            # 根据事件类型填充特定字段

            # 网络事件
            if 'TcpIp' in kellect_event.get('Event', ''):
                log_event.source_ip = args.get('saddr')
                log_event.extra_data['dest_ip'] = args.get('daddr')
                log_event.extra_data['dest_port'] = args.get('dport')
                log_event.extra_data['source_port'] = args.get('sport')

            # 注册表事件
            elif 'Registry' in kellect_event.get('Event', ''):
                log_event.extra_data['registry_key'] = args.get('KeyName')
                log_event.extra_data['registry_status'] = args.get('Status')

            return log_event

        except Exception as e:
            logger.error(f"转换Kellect事件失败: {e}")
            return None

    def _start_kellect_process(self, platform: str, config: Dict) -> Optional[subprocess.Popen]:
        """
        启动Kellect进程（仅当 kellect.exe 在本机存在时有效）。
        靶机场景下 kellect 需在远程靶机手动运行，此方法会静默跳过。
        """
        try:
            if platform == 'windows':
                exe_path = self.base_path / 'release' / 'kellect.exe'
                if not exe_path.exists():
                    logger.warning(
                        f"Kellect 可执行文件不存在: {exe_path}\n"
                        f"请在靶机上手动运行: kellect.exe -e 0xaf -s <宿主机IP>:{config.get('port', 9999)}"
                    )
                    return None

                host = config.get('host', '0.0.0.0')
                port = config.get('port', 9999)
                cmd = [
                    str(exe_path),
                    '-e', config.get('event_flags', '0xaf'),
                    '-s', f"{host}:{port}",
                ]

            elif platform == 'linux':
                exe_path = self.base_path / 'kellect'
                if not exe_path.exists():
                    logger.warning(f"Kellect Linux可执行文件不存在: {exe_path}")
                    return None

                host = config.get('host', '0.0.0.0')
                port = config.get('port', 9998)
                cmd = [
                    str(exe_path),
                    '-e', config.get('event_flags', '0xaf'),
                    '-s', f"{host}:{port}",
                ]

            else:
                raise ValueError(f"不支持的平台: {platform}")

            logger.info(f"启动Kellect进程: {' '.join(cmd)}")
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(self.base_path / 'release'),
                text=True
            )

            return process

        except Exception as e:
            logger.error(f"启动Kellect进程失败: {e}")
            return None

    def _event_consumer_thread(self):
        """事件消费线程：is_running=False 后继续排空队列再退出"""
        while True:
            try:
                # 优先排空队列；停止后队列空了才退出
                try:
                    event_data = self.event_queue.get(timeout=1)
                except queue.Empty:
                    if not self.is_running:
                        break
                    continue

                # 调用所有处理器
                for processor in self.processors:
                    try:
                        processor(event_data)
                    except Exception as e:
                        logger.error(f"事件处理器执行失败: {e}")

                self.event_queue.task_done()

            except Exception as e:
                logger.error(f"事件消费线程异常: {e}")

    def _socket_listener_thread(self, host: str, port: int):
        """Socket监听线程 - 接收Kellect输出"""
        import socket

        server_socket = None
        try:
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.bind((host, port))
            server_socket.listen(5)
            server_socket.settimeout(1)  # 1秒超时，用于检查停止信号

            logger.info(f"开始监听Kellect输出: {host}:{port}")

            while self.is_running:
                try:
                    client_socket, addr = server_socket.accept()
                    logger.info(f"接受Kellect连接: {addr}")

                    # 在新线程中处理客户端连接
                    client_thread = threading.Thread(
                        target=self._handle_kellect_connection,
                        args=(client_socket,),
                        daemon=True
                    )
                    client_thread.start()

                except socket.timeout:
                    continue
                except Exception as e:
                    logger.error(f"Socket监听异常: {e}")
                    break

        except Exception as e:
            logger.error(f"Socket监听线程异常: {e}")
        finally:
            if server_socket:
                server_socket.close()

    def _handle_kellect_connection(self, client_socket):
        """处理Kellect客户端连接"""
        try:
            buffer = ""
            while self.is_running:
                try:
                    data = client_socket.recv(8192)
                    if not data:
                        break

                    # 解码数据
                    text = data.decode('utf-8', errors='ignore')
                    buffer += text

                    # 按行分割JSON对象
                    lines = buffer.split('\n')
                    buffer = lines[-1]  # 保留不完整的行

                    for line in lines[:-1]:
                        line = line.strip()
                        if line:
                            try:
                                event_data = json.loads(line)
                            except json.JSONDecodeError:
                                # Kellect 在 Windows 路径/StackInfo 中输出非法转义：
                                # 1. \u 后面不是 4 位十六进制（如 \uXXXX 路径片段）
                                # 2. \ 后面不是合法 JSON 转义字符
                                # 两步修复，顺序不能颠倒
                                fixed = re.sub(r'\\u(?![0-9a-fA-F]{4})', r'\\\\u', line)
                                fixed = re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', fixed)
                                try:
                                    event_data = json.loads(fixed)
                                except json.JSONDecodeError as e2:
                                    logger.warning(f"JSON解析失败(已尝试修复): {line[:200]}... {e2}")
                                    continue
                            # 放入队列
                            try:
                                self.event_queue.put(event_data, timeout=1)
                            except queue.Full:
                                logger.warning("事件队列已满，丢弃事件")

                except OSError:
                    continue
                except Exception as e:
                    logger.error(f"处理Kellect连接异常: {e}")
                    break

        except Exception as e:
            logger.error(f"处理Kellect连接失败: {e}")
        finally:
            client_socket.close()

    def start_collection(self, platforms: List[str] = None, configs: Dict = None,
                          duration: int = None):
        """
        开始日志采集

        Args:
            platforms: 要启动的平台 ['windows', 'linux']
            configs: 各平台的配置
            duration: 采集时长（秒），默认5分钟
        """
        if self.is_running:
            logger.warning("采集器已在运行")
            return

        platforms = platforms or self._detect_platforms()
        configs = configs or self._get_default_configs()
        self._collection_duration = duration or DEFAULT_COLLECTION_DURATION

        self.is_running = True
        self._collection_start_time = time.time()
        self._event_count = 0
        logger.info(f"开始日志采集，平台: {platforms}，时长: {self._collection_duration}秒")

        try:
            # 启动事件消费线程
            consumer_thread = threading.Thread(
                target=self._event_consumer_thread,
                daemon=True
            )
            consumer_thread.start()
            self.threads.append(consumer_thread)

            # 为每个平台启动采集
            for platform in platforms:
                if platform in configs:
                    config = configs[platform]

                    # Socket 始终绑定 0.0.0.0 以接受远程靶机连接
                    listen_host = '0.0.0.0'
                    listen_port = config.get('port', 9999)

                    # 启动Socket监听线程
                    listener_thread = threading.Thread(
                        target=self._socket_listener_thread,
                        args=(listen_host, listen_port),
                        daemon=True
                    )
                    listener_thread.start()
                    self.threads.append(listener_thread)

                    # 尝试启动本地Kellect进程（靶机场景下会静默跳过）
                    process = self._start_kellect_process(platform, config)
                    self.collectors[platform] = {
                        'process': process,
                        'config': config,
                        'start_time': time.time()
                    }
                    if process:
                        logger.info(f"{platform} Kellect进程启动成功")
                    else:
                        logger.info(f"{platform} Socket监听已就绪，等待远程Kellect连接 {listen_host}:{listen_port}")

            # 启动自动停止定时器
            self._auto_stop_timer = threading.Timer(
                self._collection_duration, self._auto_stop_collection
            )
            self._auto_stop_timer.daemon = True
            self._auto_stop_timer.start()
            logger.info(f"日志采集启动完成，将在 {self._collection_duration} 秒后自动停止")

        except Exception as e:
            logger.error(f"启动采集失败: {e}")
            self.stop_collection()

    def _auto_stop_collection(self):
        """定时自动停止采集"""
        logger.info(f"采集时间到（{self._collection_duration}秒），自动停止采集。共采集 {self._event_count} 条事件")
        self.stop_collection()

    def stop_collection(self):
        """停止日志采集"""
        if not self.is_running:
            return

        logger.info("停止日志采集...")
        self.is_running = False

        # 取消自动停止定时器
        if self._auto_stop_timer and self._auto_stop_timer.is_alive():
            self._auto_stop_timer.cancel()
            self._auto_stop_timer = None

        # 停止所有进程
        for platform, collector in self.collectors.items():
            try:
                process = collector.get('process')
                if process and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                logger.info(f"{platform}采集器已停止")
            except Exception as e:
                logger.error(f"停止{platform}采集器失败: {e}")

        self.collectors.clear()

        # 等待线程结束
        for thread in self.threads:
            thread.join(timeout=2)

        self.threads.clear()

        elapsed = time.time() - self._collection_start_time if self._collection_start_time else 0
        logger.info(f"日志采集已完全停止。运行时长: {elapsed:.0f}秒，共采集 {self._event_count} 条事件")
        logger.info(f"原始数据已保存到: {self.solar_target_dir / 'kellect_events.jsonl'}")

    def get_status(self) -> Dict:
        """获取采集器状态"""
        elapsed = time.time() - self._collection_start_time if self._collection_start_time else 0
        remaining = max(0, self._collection_duration - elapsed) if self.is_running else 0

        status = {
            'is_running': self.is_running,
            'hostname': self.hostname,
            'collectors': {},
            'queue_size': self.event_queue.qsize(),
            'threads_count': len(self.threads),
            'event_count': self._event_count,
            'elapsed_seconds': round(elapsed, 1),
            'remaining_seconds': round(remaining, 1),
            'collection_duration': self._collection_duration,
            'solar_target_path': str(self.solar_target_dir / 'kellect_events.jsonl'),
        }

        for platform, collector in self.collectors.items():
            process = collector.get('process')
            status['collectors'][platform] = {
                'running': process.poll() is None if process else False,
                'pid': process.pid if process else None,
                'start_time': collector.get('start_time'),
                'uptime': time.time() - collector.get('start_time', 0) if collector.get('start_time') else 0,
                'mode': 'local' if process else 'remote_socket',
            }

        return status

    def _detect_platforms(self) -> List[str]:
        """检测可用的平台"""
        import platform as pf
        system = pf.system().lower()

        if system == 'windows':
            return ['windows']
        elif system == 'linux':
            return ['linux']
        else:
            return []

    def _get_default_configs(self) -> Dict:
        """获取默认配置"""
        return {
            'windows': {
                'event_flags': '0xaf',
                'host': '0.0.0.0',
                'port': 9999,
            },
            'linux': {
                'event_flags': '0xaf',
                'host': '0.0.0.0',
                'port': 9998,
            }
        }


# 全局采集器实例
_collector_instance = None

def get_collector() -> KellectCollector:
    """获取全局采集器实例"""
    global _collector_instance
    if _collector_instance is None:
        _collector_instance = KellectCollector()
    return _collector_instance