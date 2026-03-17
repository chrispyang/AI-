import numpy as np
import torch
import torch.nn as nn
from torch.nn import functional as F
import simplejson
import json
import joblib
import keras
import requests
import tensorflow as tf
import os
from keract import get_activations
import pandas as pd
from keras.preprocessing.text import Tokenizer
from keras_preprocessing.sequence import pad_sequences
from keras.utils import np_utils

from django.conf.global_settings import MEDIA_URL, MEDIA_ROOT
from django.urls import re_path as url
from django.http import JsonResponse
from django.shortcuts import render
from django.http import HttpResponse
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST, require_GET

# 告警日志记录
import logging
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
import threading
import shutil

logger = logging.getLogger("SecurityAlert")
logger.setLevel(logging.INFO)

# 告警配置
ALERT_CONFIG = {
    "enabled": True,
    "email": {
        "enabled": True,
        "smtp_server": "smtp.example.com",
        "smtp_port": 587,
        "sender": "security@example.com",
        "recipients": ["admin@example.com", "soc@example.com"],
        "use_tls": True,
        "username": "security@example.com",
        "password": "your_email_password"
    },
    "webhook": {
        "enabled": True,
        "urls": [
            "https://hooks.slack.com/services/YOUR/SLACK/WEBHOOK",
            "https://oapi.dingtalk.com/robot/send?access_token=YOUR_DINGTALK_TOKEN"
        ],
        "secret": "your_webhook_secret"
    },
    "log": {
        "enabled": True,
        "log_file": "./security_alerts.log",
        "log_level": "WARNING"
    },
    "severity_threshold": 0.5
}

# 处置配置
REMEDIATION_CONFIG = {
    "enabled": True,
    "file_isolation": {
        "enabled": True,
        "quarantine_dir": "./quarantine",
        "backup_original": True,
        "backup_dir": "./backup"
    },
    "network_block": {
        "enabled": True,
        "block_ips": [],
        "block_ports": [3389, 445, 139],
        "block_processes": [],
        "firewall_rules": True
    },
    "process_kill": {
        "enabled": True,
        "kill_malicious_processes": True
    }
}

# 确保隔离目录存在
if REMEDIATION_CONFIG["file_isolation"]["enabled"]:
    quarantine_dir = REMEDIATION_CONFIG["file_isolation"]["quarantine_dir"]
    backup_dir = REMEDIATION_CONFIG["file_isolation"]["backup_dir"]
    if not os.path.exists(quarantine_dir):
        os.makedirs(quarantine_dir)
    if not os.path.exists(backup_dir):
        os.makedirs(backup_dir)

alert_handler = logging.FileHandler(ALERT_CONFIG["log"]["log_file"], encoding='utf-8')
alert_handler.setLevel(logging.WARNING)
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
alert_handler.setFormatter(formatter)
logger.addHandler(alert_handler)

# 告警消息队列
alert_queue = []
alert_lock = threading.Lock()
report_id=0
LabelDict = {'正常':0, '勒索病毒':1, '挖矿病毒':2, 'DDos木马':3, '蠕虫病毒':4, '感染型病毒':5, '后门程序':6, '木马程序':7}
result_list = []
cuckoo_list = []

token = "P6FeO5QDJGAuXQFVfkvxKg"
header = {
    "Authorization": "Bearer " + token
}
data = {
    "priority": 3
}

# 千问API配置
QwenAPI = {
    "api_key": "your_api_key_here",
    "api_url": "https://ark.cn-beijing.volces.com/api/v3/chat/completions"
}

def log_alert(alert_type, program_name, severity, message):
    if not ALERT_CONFIG["log"]["enabled"]:
        return
    log_entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "type": alert_type,
        "program": program_name,
        "severity": severity,
        "message": message
    }
    with alert_lock:
        alert_queue.append(log_entry)
    logger.warning(f"[{alert_type}] {program_name}: {message}")

def send_email_alert(subject, body, severity):
    if not ALERT_CONFIG["email"]["enabled"]:
        return
    try:
        email_config = ALERT_CONFIG["email"]
        msg = MIMEMultipart()
        msg['From'] = email_config["sender"]
        msg['To'] = ", ".join(email_config["recipients"])
        msg['Subject'] = f"[{severity}] {subject}"
        
        html_body = f"""
        <html>
        <head>
            <style>
                .alert {{ border: 2px solid #ff0000; padding: 20px; margin: 10px 0; }}
                .high {{ background-color: #ffcccc; }}
                .medium {{ background-color: #fff3cc; }}
                .low {{ background-color: #ccffcc; }}
                h2 {{ color: #333; }}
                table {{ border-collapse: collapse; width: 100%; }}
                td {{ padding: 8px; border: 1px solid #ddd; }}
            </style>
        </head>
        <body>
            <div class="alert {severity.lower()}">
                <h2>🚨 安全告警通知</h2>
                <table>
                    <tr><td><b>告警类型</b></td><td>{subject}</td></tr>
                    <tr><td><b>严重程度</b></td><td>{severity}</td></tr>
                    <tr><td><b>发生时间</b></td><td>{datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</td></tr>
                    <tr><td><b>详情</b></td><td>{body}</td></tr>
                </table>
            </div>
        </body>
        </html>
        """
        msg.attach(MIMEText(html_body, 'html', 'utf-8'))
        
        server = smtplib.SMTP(email_config["smtp_server"], email_config["smtp_port"])
        if email_config["use_tls"]:
            server.starttls()
        server.login(email_config["username"], email_config["password"])
        server.sendmail(email_config["sender"], email_config["recipients"], msg.as_string())
        server.quit()
        print(f"邮件告警发送成功: {subject}")
    except Exception as e:
        print(f"邮件告警发送失败: {str(e)}")

def send_webhook_alert(title, content, severity):
    if not ALERT_CONFIG["webhook"]["enabled"]:
        return
    try:
        webhook_config = ALERT_CONFIG["webhook"]
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        for url in webhook_config["urls"]:
            if "slack" in url:
                payload = {
                    "text": f"🚨 *安全告警*",
                    "attachments": [{
                        "color": "danger" if severity == "HIGH" else "warning",
                        "fields": [
                            {"title": "告警类型", "value": title, "short": False},
                            {"title": "严重程度", "value": severity, "short": True},
                            {"title": "时间", "value": timestamp, "short": True},
                            {"title": "详情", "value": content, "short": False}
                        ]
                    }]
                }
            elif "dingtalk" in url:
                payload = {
                    "msgtype": "markdown",
                    "markdown": {
                        "title": f"[{severity}] {title}",
                        "text": f"## 🚨 安全告警\n\n**告警类型**: {title}\n\n**严重程度**: {severity}\n\n**时间**: {timestamp}\n\n**详情**: {content}"
                    }
                }
            else:
                payload = {
                    "title": title,
                    "content": content,
                    "severity": severity,
                    "timestamp": timestamp
                }
            
            headers = {"Content-Type": "application/json"}
            response = requests.post(url, json=payload, headers=headers)
            if response.status_code == 200:
                print(f"Webhook告警发送成功: {title}")
            else:
                print(f"Webhook告警发送失败: {response.status_code}")
    except Exception as e:
        print(f"Webhook告警发送失败: {str(e)}")

def get_severity_level(probability):
    prob = float(probability)
    if prob >= 0.8:
        return "HIGH"
    elif prob >= 0.5:
        return "MEDIUM"
    else:
        return "LOW"

def trigger_alert(alert_type, program_name, probability, class_name, qwen_analysis, qwen_decision, file_path=None, ip_address=None, process_name=None):
    if not ALERT_CONFIG["enabled"]:
        return
    
    severity = get_severity_level(probability)
    if float(probability) < ALERT_CONFIG["severity_threshold"]:
        return
    
    alert_title = f"恶意软件检测告警 - {program_name}"
    alert_content = f"""
检测到恶意软件威胁:
- 程序名称: {program_name}
- 恶意概率: {probability}
- 恶意类型: {class_name}
- 千问分析: {qwen_analysis[:200] if qwen_analysis else 'N/A'}...
- 决策建议: {qwen_decision[:200] if qwen_decision else 'N/A'}...
"""
    
    log_alert(alert_type, program_name, severity, alert_content)
    
    thread = threading.Thread(target=send_email_alert, args=(alert_title, alert_content, severity))
    thread.start()
    
    thread2 = threading.Thread(target=send_webhook_alert, args=(alert_title, alert_content, severity))
    thread2.start()
    
    # 自动执行威胁处置（高危威胁）
    if severity == "HIGH" and REMEDIATION_CONFIG["enabled"]:
        thread3 = threading.Thread(target=remediate_threat, args=(program_name, file_path, ip_address, process_name, severity))
        thread3.start()

def trigger_action_alert(needapi, program_name):
    if not ALERT_CONFIG["enabled"]:
        return
    
    severity = "MEDIUM"
    alert_title = f"对抗样本生成告警 - {program_name}"
    alert_content = f"""
生成了对抗样本:
- 程序名称: {program_name}
- 需要添加的API: {needapi}
"""
    
    log_alert("对抗样本", program_name, severity, alert_content)
    
    thread = threading.Thread(target=send_email_alert, args=(alert_title, alert_content, severity))
    thread.start()
    
    thread2 = threading.Thread(target=send_webhook_alert, args=(alert_title, alert_content, severity))
    thread2.start()

# 文件隔离功能
def isolate_file(file_path, program_name):
    if not REMEDIATION_CONFIG["enabled"] or not REMEDIATION_CONFIG["file_isolation"]["enabled"]:
        return "文件隔离功能未启用"
    
    try:
        if not os.path.exists(file_path):
            return f"文件不存在: {file_path}"
        
        quarantine_dir = REMEDIATION_CONFIG["file_isolation"]["quarantine_dir"]
        backup_dir = REMEDIATION_CONFIG["file_isolation"]["backup_dir"]
        
        # 生成唯一文件名
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        file_name = os.path.basename(file_path)
        quarantine_path = os.path.join(quarantine_dir, f"{timestamp}_{file_name}")
        backup_path = os.path.join(backup_dir, f"{timestamp}_{file_name}")
        
        # 备份原始文件
        if REMEDIATION_CONFIG["file_isolation"]["backup_original"]:
            shutil.copy2(file_path, backup_path)
            print(f"文件备份成功: {backup_path}")
        
        # 移动到隔离目录
        shutil.move(file_path, quarantine_path)
        
        # 记录隔离操作
        log_alert("文件隔离", program_name, "HIGH", f"文件已隔离: {file_path} -> {quarantine_path}")
        
        return f"文件隔离成功: {file_path} -> {quarantine_path}"
    except Exception as e:
        error_msg = f"文件隔离失败: {str(e)}"
        print(error_msg)
        log_alert("文件隔离", program_name, "ERROR", error_msg)
        return error_msg

# 网络阻断功能
def block_network(target, block_type="ip"):
    if not REMEDIATION_CONFIG["enabled"] or not REMEDIATION_CONFIG["network_block"]["enabled"]:
        return "网络阻断功能未启用"
    
    try:
        if block_type == "ip":
            # 添加到阻断IP列表
            if target not in REMEDIATION_CONFIG["network_block"]["block_ips"]:
                REMEDIATION_CONFIG["network_block"]["block_ips"].append(target)
            
            # 在Windows上使用netsh命令阻断IP
            if os.name == "nt":
                command = f"netsh advfirewall firewall add rule name=\"Block Malicious IP {target}\" dir=in action=block remoteip={target}"
                os.system(command)
                command = f"netsh advfirewall firewall add rule name=\"Block Malicious IP {target}\" dir=out action=block remoteip={target}"
                os.system(command)
            
        elif block_type == "port":
            # 添加到阻断端口列表
            if target not in REMEDIATION_CONFIG["network_block"]["block_ports"]:
                REMEDIATION_CONFIG["network_block"]["block_ports"].append(target)
            
            # 在Windows上使用netsh命令阻断端口
            if os.name == "nt":
                command = f"netsh advfirewall firewall add rule name=\"Block Malicious Port {target}\" dir=in action=block protocol=TCP localport={target}"
                os.system(command)
                command = f"netsh advfirewall firewall add rule name=\"Block Malicious Port {target}\" dir=out action=block protocol=TCP localport={target}"
                os.system(command)
        
        log_alert("网络阻断", "System", "HIGH", f"已阻断{block_type}: {target}")
        return f"网络阻断成功: {block_type} = {target}"
    except Exception as e:
        error_msg = f"网络阻断失败: {str(e)}"
        print(error_msg)
        log_alert("网络阻断", "System", "ERROR", error_msg)
        return error_msg

# 进程终止功能
def kill_process(process_name):
    if not REMEDIATION_CONFIG["enabled"] or not REMEDIATION_CONFIG["process_kill"]["enabled"]:
        return "进程终止功能未启用"
    
    try:
        if os.name == "nt":
            # 在Windows上使用taskkill命令
            command = f"taskkill /F /IM {process_name}"
            os.system(command)
        else:
            # 在Linux上使用kill命令
            command = f"pkill -f {process_name}"
            os.system(command)
        
        # 添加到阻断进程列表
        if process_name not in REMEDIATION_CONFIG["network_block"]["block_processes"]:
            REMEDIATION_CONFIG["network_block"]["block_processes"].append(process_name)
        
        log_alert("进程终止", process_name, "HIGH", f"已终止进程: {process_name}")
        return f"进程终止成功: {process_name}"
    except Exception as e:
        error_msg = f"进程终止失败: {str(e)}"
        print(error_msg)
        log_alert("进程终止", process_name, "ERROR", error_msg)
        return error_msg

# 综合处置函数，隔离删除
def remediate_threat(program_name, file_path=None, ip_address=None, process_name=None, severity="HIGH"):
    if not REMEDIATION_CONFIG["enabled"]:
        return "处置功能未启用"
    
    results = []
    
    if file_path and os.path.exists(file_path):
        result = isolate_file(file_path, program_name)
        results.append(result)
    
    if ip_address:
        result = block_network(ip_address, "ip")
        results.append(result)
    
    if process_name:
        result = kill_process(process_name)
        results.append(result)
    
    # 记录处置操作
    log_alert("威胁处置", program_name, severity, f"执行了{len(results)}项处置操作: {'; '.join(results)}")
    
    return "\n".join(results)

# 千问API调用函数
def call_qwen_api(prompt, model="ep-20260316143344-5n56b"):
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {QwenAPI['api_key']}"
    }
    payload = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": "你是一个网络安全专家，擅长分析恶意软件和API调用模式"
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        "temperature": 0.3,
        "max_tokens": 1000
    }
    response = requests.post(QwenAPI['api_url'], headers=headers, json=payload)
    if response.status_code == 200:
        result = response.json()
        return result['choices'][0]['message']['content']
    else:
        return f"API调用失败: {response.status_code}"

# 使用千问分析API序列
def analyze_with_qwen(api_sequence):
    prompt = f"请分析以下API调用序列，判断是否为恶意软件，并详细说明分析理由：\n{api_sequence}"
    return call_qwen_api(prompt)

# 使用千问生成决策建议
def generate_decision_with_qwen(api_sequence, model_result):
    prompt = f"基于以下API调用序列和模型分析结果，请生成详细的安全决策建议：\n\nAPI序列：{api_sequence}\n\n模型分析结果：{model_result}\n\n请提供：1. 风险评估 2. 建议的防护措施 3. 进一步分析方向"
    return call_qwen_api(prompt)

# 使用千问生成行动执行建议
def generate_action_with_qwen(api_sequence, decision_result, adv_result):
    prompt = f"基于以下信息，请生成详细的行动执行建议：\n\nAPI序列：{api_sequence}\n\n决策结果：{decision_result}\n\n对抗样本分析结果：{adv_result}\n\n请提供：1. 具体的行动步骤 2. 执行优先级 3. 预期效果 4. 可能的风险和应对措施"
    return call_qwen_api(prompt)

class VAE(nn.Module):
    def __init__(self):
        super(VAE, self).__init__()

        H1 = 40
        H2 = 40
        H3 = 32
        H4 = 16
        H5 = 8

        # Four Hidden Layers
        self.fc1 = nn.Linear(236, H1)
        self.fc1_1 = nn.Linear(H1, H2)
        self.fc1_2 = nn.Linear(H2, H3)
        self.fc1_3 = nn.Linear(H3, H4)
        self.fc21 = nn.Linear(H4, H5)
        self.fc22 = nn.Linear(H4, H5)
        self.fc3 = nn.Linear(H5, H4)
        self.fc3_1 = nn.Linear(H4, H3)
        self.fc3_2 = nn.Linear(H3, H2)
        self.fc3_3 = nn.Linear(H2, H1)
        self.fc4 = nn.Linear(H1, 236)

    def encode(self, x):
        h1 = F.relu(self.fc1(x))
        h1 = F.relu(self.fc1_1(h1))
        h1 = F.relu(self.fc1_2(h1))
        h1 = F.relu(self.fc1_3(h1))

        return self.fc21(h1), self.fc22(h1)

    def reparameterize(self, mu, logvar):
        std = torch.exp(0.5 * logvar)
        eps = torch.randn_like(std)
        return mu + eps * std

    def decode(self, z):
        h3 = F.relu(self.fc3(z))
        h3 = F.relu(self.fc3_1(h3))
        h3 = F.relu(self.fc3_2(h3))
        h3 = F.relu(self.fc3_3(h3))

        return torch.sigmoid(self.fc4(h3))
        # return self.fc4(h3)
        # return torch.tanh(self.fc4(h3))
        # return F.relu(self.fc4(h3))

    def forward(self, x):
        mu, logvar = self.encode(x)
        z = self.reparameterize(mu, logvar)
        return self.decode(z), mu, logvar

#****************威胁分析*****************#
def readjson(filename):#提取AIP调用序列
    #f = open("C:/Users/79825/Desktop/reports/report.json", encoding="utf-8")
    f = open(filename, encoding="utf-8")
    file = json.load(f)
    df = pd.DataFrame(columns=['api'])
    jlist = []
    s = ""
    ss=""
    a = file['behavior']['processes']
    for b in a:
        if b['calls'] != []:
            for c in b['calls']:
                jlist.append(c['api'])
                s = c['api'].rstrip("AWEx")
                df = pd.concat([df, pd.DataFrame({'api':[s]})], ignore_index=True)
                #d = pd.DataFrame({'api':[c['api']]})
                #df.merge(df,d)
                ss = ss+c['api'].rstrip("AWEx")+" "
    df = df.drop_duplicates(keep='first')
    print(jlist)
    print(ss.strip())
    print(df)
    return ss.strip()

def get_report(task_id):
    Report_URL = "http://8.130.22.38:8090/tasks/report/{0}/json".format(task_id)
    rep = requests.get(Report_URL, headers=header, data=data)
    file_path = os.path.join(MEDIA_ROOT, "{0}.json".format(task_id))
    with open(file_path, 'wb') as f:
        for chunk in rep.iter_content(chunk_size=512):
            if chunk:
                f.write(chunk)
        f.close()
    return file_path

@csrf_exempt
def predict(request):
    req = simplejson.loads(request.body)
    ProgramName = req['ProgramName']
    ApiSequence = req['ApiSequence']
    model_type = req['model'].strip()
    print(request)
    print(ProgramName)
    print(ApiSequence)
    print(model_type)
    Probability = np.around(getPredict2(ApiSequence, model_type,ProgramName),decimals=4)
    #print(Probability)
    ClassId = np.argmax(Probability)
    ClassName = [k for k, v in LabelDict.items() if v == ClassId][0]
    MalProbability = 0
    for i in range(1, 8):
        MalProbability += Probability[0][i]
    if MalProbability > Probability[0][0]:
        ClassId=1
    else:
        ClassId=0
    # print("\n\nMalProbability", MalProbability)
    Probability = {'正常': str(Probability[0][0]), '恶意': str(MalProbability)}
    
    # 使用千问API进行辅助分析
    qwen_analysis = analyze_with_qwen(ApiSequence)
    
    # 使用千问生成决策建议
    model_result = f"类别ID: {ClassId}, 概率: {Probability}, 类别名称: {ClassName}"
    qwen_decision = generate_decision_with_qwen(ApiSequence, model_result)
    
    # 触发告警机制
    # 从请求中获取文件路径、IP地址和进程名称（如果提供）
    file_path = req.get('file_path', None)
    ip_address = req.get('ip_address', None)
    process_name = req.get('process_name', None)
    trigger_alert("恶意软件检测", ProgramName, MalProbability, ClassName, qwen_analysis, qwen_decision, file_path, ip_address, process_name)
    
    # Probability = {'正常': str(Probability[0][0]), '勒索病毒':  str(Probability[0][1]),
    #                '挖矿病毒':  str(Probability[0][2]), 'DDos木马':  str(Probability[0][3]),
    #                '蠕虫病毒':  str(Probability[0][4]), '感染型病毒':  str(Probability[0][5]),
    #                '后门程序':  str(Probability[0][6]), '木马程序':  str(Probability[0][7])}
    # data = {'ProgramName':ProgramName,'ClassName':ClassName,'Probability':Probability}
    # data_list.append(data)
    # print(data)
    # return render(request, 'table.html',{'data':data_list})
    ClassId = str(ClassId)
    result = {'ProgramName':ProgramName,'ClassId':ClassId,'Probability':Probability, 'qwen_analysis': qwen_analysis, 'qwen_decision': qwen_decision}
    result_list.append(result)
    return JsonResponse({'result_list':result_list})


@csrf_exempt
def download_pe(request):
    req = simplejson.loads(request.body)
    task_id = req['task_id']
    # task_id = request.POST.get('task_id')
    # task_status = request.POST.get('task_status')
    task_status = ''
    for t in cuckoo_list:
        if t["task_id"] == task_id:
            task_status = t["task_status"]
    file_path = ''
    apiSequence = ''
    print("ts"+task_status)
    if task_status == 'reported':
        file_path = get_report(task_id)
        apiSequence = readjson(file_path)
    print("filepath"+file_path)
    return JsonResponse({"file_path":file_path,
                         "ApiSequence":apiSequence})

@csrf_exempt
def mergecode(request):
    req = simplejson.loads(request.body)
    apis = req['apis']
    code = req['Code']
    apilist = getApi2(r'./API/report{}.json'.format(report_id))
    needAddAPI = Adversatial(apilist)
    needapi=""
    for k,v in needAddAPI.items():
        needapi+=k+": "+str(v)+",  "
    with open('./sourcecode/new_{}.txt'.format(report_id), 'r', encoding="utf-8") as f:
        newcode=f.read()
    
    # 使用千问生成行动执行建议
    decision_result = f"需要添加的API: {needapi}"
    adv_result = f"对抗样本分析结果: {needAddAPI}"
    qwen_action = generate_action_with_qwen(apis, decision_result, adv_result)
    
    # 触发对抗样本告警
    trigger_action_alert(needapi, apis[:50] if apis else "unknown")

    return JsonResponse({"needapi":needapi, "newcode":newcode, "qwen_action": qwen_action})

def getPredict2(data,model_type,ProgramName):
    max_length = 1200
    model_path = "login/Att_model.h5"
    if model_type == "TextCNN":
        model_path = "login/TextCNNmodel.h5"
    elif model_type == "LSTM-Att":
        model_path = "login/Att_model.h5"
    model = keras.models.load_model(model_path)
    data_text = deal_string(data)
    dlist = []
    dlist.append(data_text)
    # X = tokenizer.texts_to_sequences(dlist)
    X = pad_sequences(dlist, maxlen=max_length, padding='post', truncating='post')
    res = model.predict(X) #type:ignore

    #visualize#
    # if model_type == "HAN-SeqPt" or model_type == "LSTM-Att-SemanticP":
    if model_type == "LSTM-Att-SemanticP":
        # 获取注意力权重矩阵
        attention_map = get_activations(model, X)['attention_weight'] #type:ignore

        # 构建API字典索引到API的映射
        jsonFile = open('./RawData/api2index.json')
        word_index = json.load(jsonFile)
        index_word = {value: key for key, value in word_index.items()}

        # 用API而不是索引表示样本，并且删除补充的0
        words = list(map(index_word.get, X[0]))
        words_del = filter(None, words)

        # 使用HTML可视化
        # 创建visualization文件夹保存可视化结果
        # output_dir = Path('visualization')
        # if not output_dir.exists():
        #     output_dir.mkdir(parents=True, exist_ok=True)
        #with open("E:/PycharmProjects/djangotest/templates/vis_{}.html".format(ProgramName.rstrip(".exe")), "w") as html_file:
        with open("./templates/vis_{}.html".format(ProgramName.rstrip(".exe")), "w") as html_file:
        #with open("D:/Desktop/project/visualization/vis_{}.html".format(ProgramName.rstrip(".exe")), "w") as html_file:
            for word, alpha in zip(words_del, (attention_map / attention_map.max())[0]):
                html_color = '#%02X%02X%02X' % (255, int(255 * (1 - alpha)), int(255 * (1 - alpha)))
                # html_file.write('<span style="background-color: {}">{}</span></span></span></span></span></span>\n'.format(html_color, word))
                html_file.write(
                    '<a href="https://www.baidu.com/s?wd={}" target="_blank"><span style="background-color: {}">{}</span></span></span></span></span></span></a>\n'.format(
                        word, html_color, word))
        print('\nOpen visualization.html to checkout the attention coefficients visualization.')

    return(res)

def getApi(path):
    #path='data/report_Azorult.json'
    with open(path, 'r', encoding='utf8') as f:
        report = json.load(f)
        apiNameList=[]
        processes = report['behavior']['processes']
        for process in processes:
            calls=process['calls']
            for api in calls:
                apiNameList.append(api['api'])

    return apiNameList

#*************决策生成*************#
def deal_string(data):
    data_list = data.split()
    df = pd.DataFrame(columns=['api'])
    json_path = r"./RawData/api2index.json"
    f2 = open(json_path, encoding="utf-8")
    dic = json.load(f2)
    for i in data_list:
        df = pd.concat([df, pd.DataFrame({'api':[i]})], ignore_index=True)
    a = df['api'].map(dic).values.tolist()
    a = [a_ for a_ in a if a_ == a_]
    print(a)
    return a

def detect(apilist: list):
    blackbox_detector = joblib.load('../MalwareAdversarial/blackbox_0123.pkl')
    jsonFile = open('../MalwareAdversarial/api2index.json')
    word_index = json.load(jsonFile)

    api_list2 = [0] * (len(word_index))
    malware = apilist
    for api in malware:
        api = api.rstrip('AWEx')
        api_list2[word_index[api]-1] += 1

    api_list = np.array(api_list2)
    y=blackbox_detector.predict(api_list.reshape(1,-1))
    if y[0]==1:
        print("检测完成，该样本为恶意样本")
    else:
        print("检测完成，该样本为良性样本")

#*************行动执行*****************#
def getApi2(path: str):
    with open(path, 'r')as f:
        file=json.load(f)
        apilist=file['api']
    return apilist

def Adversatial(apilist: list):
    np.set_printoptions(suppress=True, threshold=None)

    jsonFile = open('./MalwareAdversarial/api2index.json')
    word_index = json.load(jsonFile)

    label = [1]
    api_list2 = [0]*len(word_index)
    api_list=[]
    # jsonFile = open('../MalwareAdversarial/malware.json')
    # malware = json.load(jsonFile)
    # malware=malware['RansomwareS12']
    malware=apilist
    for api in malware:
        api=api.rstrip('AWEx')
        api_list2[word_index[api]-1]+=1
    # api_list2[5]+=2
    api_list.append(api_list2)
    api_list=np.array(api_list)
    # print(api_list2)
    # label = np.load('data/label.npy')
    # api_list = np.load('data/all_list.npy')

    # 划分api_list为ben和mal
    ben_api_list = []
    mal_api_list = []
    mal_label = []
    ben_label = []

    for i in range(len(label)):
        if label[i] == 0:
            ben_api_list.append(api_list[i])
            ben_label.append(0)
        else:
            mal_api_list.append(api_list[i])
            mal_label.append(1)

    # blackbox_detector = torch.load('blackbox/torch/blackbox_RandomForest_num.pth')
    # G = torch.load('model/generator_RandomForest_epoch_50.pth')

    blackbox_detector=joblib.load('./MalwareAdversarial/blackbox_0123.pkl')
    G=VAE()
    state_dict_load = torch.load('./MalwareAdversarial/g_state_0123.pth')
    G.load_state_dict(state_dict_load)


    def minmax(li):
        l_max = li.max()
        l_min = li.min()
        new_li = []
        for item in li:
            x = (item - l_min) / (l_max - l_min)
            new_li.append(x)

        return new_li


    def re_minmax(li, l_max, l_min):
        new_li = []
        for item in li:
            x = item * (l_max - l_min) + l_min
            new_li.append(np.around(x))

        return new_li


    # x_train_mal, x_test_mal, y_train_mal, y_test_mal = train_test_split(mal_api_list, mal_label, test_size=0.20,
    #                                                                     shuffle=False)
    count_test_blackbox = 0
    n = 0

    adv_li = []
    ori_li = []
    while True:

        for i in range(len(mal_api_list)):
            flag = 0
            api_li_test = mal_api_list[i]
            real_label_test = 1

            n_test = np.random.randint(0, 30, 236)
            n_test = np.add(n_test, api_li_test)
            n_test = minmax(n_test)
            n_test = torch.from_numpy(np.array(n_test)).float()
            noise_test, mu_test, logvar_test = G(n_test)  # 生成噪声

            li_max = api_li_test.max()
            li_min = api_li_test.min()
            api_li_test = np.array(minmax(api_li_test))

            noise_test = noise_test.detach().numpy()
            api_li_test = (api_li_test + noise_test)
            re_api_li_test = re_minmax(api_li_test, li_max, li_min)
            re_api_li_test = torch.from_numpy(np.array(re_api_li_test)).float()

            y_pre_gen_test_blackbox = blackbox_detector.predict(re_api_li_test.reshape(1, -1))
            y_blackbox = blackbox_detector.predict(mal_api_list[i].reshape(1, -1))

            if y_pre_gen_test_blackbox < 0.5 and y_blackbox == 1:
                count_test_blackbox += 1
                for item in adv_li:
                    if np.array_equal(item, re_api_li_test.numpy()):
                        flag = 1
                        break
                if flag == 0:
                    adv_li.append(re_api_li_test.numpy())
                    ori_li.append(mal_api_list[i])
                # elif re_api_li_test.numpy() != adv_li.all():
                #     adv_li.append(re_api_li_test.numpy())
        if len(adv_li) > 0:
            # print(count_test_blackbox)
            # print('共生成对抗样本' + str(len(ori_li)) + '个')
            # # np.savez('data/adv_sample_num/adv_RandomForest_num.npz', adv_li=adv_li, ori_li=ori_li)
            # print(adv_li)
            adv_li=adv_li[0].tolist()
            num=[adv_li[i]-api_list2[i] for i in range(len(adv_li))]
            i=0
            needAddAPI={}
            for api in word_index.keys():
                needAddAPI[api]=int(num[i])
                i+=1
            # print(needAddAPI)
            return needAddAPI