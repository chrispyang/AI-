import os
import json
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

        # Kellect路径配置
        self.base_path = Path(settings.BASE_DIR).parent / 'Kellect_Windows'
        if not self.base_path.exists():
            self.base_path = Path(settings.BASE_DIR).parent / 'Kellect_Linux'

        # 注册事件处理器
        self.register_processor(self._process_and_save_event)

    def _get_hostname(self) -> str:
        """获取主机名"""
        import socket
        return socket.gethostname()

    def register_processor(self, processor: Callable[[Dict], None]):
        """注册事件处理器"""
        self.processors.append(processor)

    def _process_and_save_event(self, event_data: Dict):
        """默认事件处理器：保存到数据库"""
        try:
            # 转换Kellect事件格式到LogEvent模型
            log_event = self._convert_kellect_event(event_data)
            if log_event:
                log_event.save()
                logger.info(f"保存事件: {log_event.event_type} - {log_event.hostname}")
        except Exception as e:
            logger.error(f"保存事件失败: {e}")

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
                'RegistryClose': 'registry_close',
                'RegistryQueryValue': 'registry_read',
                'TcpIpSendIPV4': 'network_send',
                'TcpIpRecvIPV4': 'network_receive',
                'FileCreate': 'file_create',
                'FileWrite': 'file_write',
                'FileRead': 'file_read',
                'ProcessCreate': 'process_create',
                'ProcessTerminate': 'process_terminate',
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

            # 构建LogEvent
            log_event = LogEvent(
                event_type=event_type,
                hostname=self.hostname,
                user=kellect_event.get('PName', ''),  # 使用进程名作为用户标识
                source_ip=None,  # Kellect事件中可能没有IP信息
                file_path=None,
                command=None,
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
            args = kellect_event.get('args', {})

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

    def _start_kellect_process(self, platform: str, config: Dict) -> subprocess.Popen:
        """启动Kellect进程"""
        try:
            if platform == 'windows':
                exe_path = self.base_path / 'release' / 'KellectAgent.exe'
                if not exe_path.exists():
                    # 尝试编译版本
                    exe_path = self.base_path / 'build' / 'Release' / 'KellectAgent.exe'

                if not exe_path.exists():
                    raise FileNotFoundError(f"Kellect Windows可执行文件不存在: {exe_path}")

                cmd = [
                    str(exe_path),
                    '-c', config.get('config_file', 'conf.xml'),
                    '-o', 'socket',  # 输出到socket
                    '-p', str(config.get('port', 9999)),
                    '-h', config.get('host', 'localhost'),
                ]

            elif platform == 'linux':
                exe_path = self.base_path / 'kellect'
                if not exe_path.exists():
                    raise FileNotFoundError(f"Kellect Linux可执行文件不存在: {exe_path}")

                cmd = [
                    str(exe_path),
                    '-c', config.get('config_file', 'conf.xml'),
                    '-o', 'socket',
                    '-p', str(config.get('port', 9999)),
                    '-h', config.get('host', 'localhost'),
                ]

            else:
                raise ValueError(f"不支持的平台: {platform}")

            logger.info(f"启动Kellect进程: {' '.join(cmd)}")
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(self.base_path),
                text=True
            )

            return process

        except Exception as e:
            logger.error(f"启动Kellect进程失败: {e}")
            raise

    def _event_consumer_thread(self):
        """事件消费线程"""
        while self.is_running:
            try:
                # 从队列获取事件
                event_data = self.event_queue.get(timeout=1)

                # 调用所有处理器
                for processor in self.processors:
                    try:
                        processor(event_data)
                    except Exception as e:
                        logger.error(f"事件处理器执行失败: {e}")

                self.event_queue.task_done()

            except queue.Empty:
                continue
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
                                # 放入队列
                                self.event_queue.put(event_data, timeout=1)
                            except json.JSONDecodeError as e:
                                logger.warning(f"JSON解析失败: {line[:100]}... {e}")

                except socket.timeout:
                    continue
                except Exception as e:
                    logger.error(f"处理Kellect连接异常: {e}")
                    break

        except Exception as e:
            logger.error(f"处理Kellect连接失败: {e}")
        finally:
            client_socket.close()

    def start_collection(self, platforms: List[str] = None, configs: Dict = None):
        """
        开始日志采集

        Args:
            platforms: 要启动的平台 ['windows', 'linux']
            configs: 各平台的配置
        """
        if self.is_running:
            logger.warning("采集器已在运行")
            return

        platforms = platforms or self._detect_platforms()
        configs = configs or self._get_default_configs()

        self.is_running = True
        logger.info(f"开始日志采集，平台: {platforms}")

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

                    # 启动Socket监听线程
                    listener_thread = threading.Thread(
                        target=self._socket_listener_thread,
                        args=(config.get('host', 'localhost'), config.get('port', 9999)),
                        daemon=True
                    )
                    listener_thread.start()
                    self.threads.append(listener_thread)

                    # 启动Kellect进程
                    try:
                        process = self._start_kellect_process(platform, config)
                        self.collectors[platform] = {
                            'process': process,
                            'config': config,
                            'start_time': time.time()
                        }
                        logger.info(f"{platform}采集器启动成功")
                    except Exception as e:
                        logger.error(f"{platform}采集器启动失败: {e}")

            logger.info("日志采集启动完成")

        except Exception as e:
            logger.error(f"启动采集失败: {e}")
            self.stop_collection()

    def stop_collection(self):
        """停止日志采集"""
        if not self.is_running:
            return

        logger.info("停止日志采集...")
        self.is_running = False

        # 停止所有进程
        for platform, collector in self.collectors.items():
            try:
                process = collector['process']
                if process and process.poll() is None:
                    process.terminate()
                    # 等待最多5秒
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
        logger.info("日志采集已完全停止")

    def get_status(self) -> Dict:
        """获取采集器状态"""
        status = {
            'is_running': self.is_running,
            'hostname': self.hostname,
            'collectors': {},
            'queue_size': self.event_queue.qsize(),
            'threads_count': len(self.threads)
        }

        for platform, collector in self.collectors.items():
            process = collector['process']
            status['collectors'][platform] = {
                'running': process.poll() is None if process else False,
                'pid': process.pid if process else None,
                'start_time': collector.get('start_time'),
                'uptime': time.time() - collector.get('start_time', 0) if collector.get('start_time') else 0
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
                'config_file': 'conf.xml',
                'host': 'localhost',
                'port': 9999,
            },
            'linux': {
                'config_file': 'conf.xml',
                'host': 'localhost',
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