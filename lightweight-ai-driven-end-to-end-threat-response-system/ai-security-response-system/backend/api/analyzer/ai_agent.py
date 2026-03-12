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
from django.conf.urls import url
from django.http import JsonResponse
from django.shortcuts import render
from django.http import HttpResponse
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST, require_GET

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
def readjson(filename):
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
    # Probability = {'正常': str(Probability[0][0]), '勒索病毒':  str(Probability[0][1]),
    #                '挖矿病毒':  str(Probability[0][2]), 'DDos木马':  str(Probability[0][3]),
    #                '蠕虫病毒':  str(Probability[0][4]), '感染型病毒':  str(Probability[0][5]),
    #                '后门程序':  str(Probability[0][6]), '木马程序':  str(Probability[0][7])}
    # data = {'ProgramName':ProgramName,'ClassName':ClassName,'Probability':Probability}
    # data_list.append(data)
    # print(data)
    # return render(request, 'table.html',{'data':data_list})
    ClassId = str(ClassId)
    result = {'ProgramName':ProgramName,'ClassId':ClassId,'Probability':Probability}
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

    return JsonResponse({"needapi":needapi, "newcode":newcode})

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