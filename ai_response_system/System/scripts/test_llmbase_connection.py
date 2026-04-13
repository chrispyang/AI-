#!/usr/bin/env python3
"""
测试 LLMBase API 端点和远程大模型基座连接
"""

import sys
import os
import json
from pathlib import Path

# 添加 backend 路径
backend_path = Path(__file__).parent.parent / "backend"
sys.path.insert(0, str(backend_path))

from api.LLMBase.config import get_config, LLMConfig
from api.LLMBase.client import get_llm_client, check_llm_health, invoke_with_prompt


def print_section(title: str):
    """打印分号标题"""
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


def test_config():
    """测试配置加载"""
    print_section("1. 配置加载测试")
    try:
        config = get_config()
        print(f"✓ 配置加载成功")
        print(f"  Base URL:     {config.base_url}")
        print(f"  API Key:      {config.api_key[:20]}...***")
        print(f"  Model Name:   {config.model_name or '(自动)'}")
        print(f"  Timeout:      {config.timeout}s")
        print(f"  Max Tokens:   {config.max_tokens}")
        print(f"  Temperature:  {config.temperature}")
        print(f"  Streaming:    {config.streaming}")
        return True
    except Exception as e:
        print(f"✗ 配置加载失败: {e}")
        return False


def test_health_check():
    """测试健康检查"""
    print_section("2. API 健康检查")
    try:
        result = check_llm_health()
        
        print(f"  Base URL:     {result['base_url']}")
        print(f"  Healthy:      {'✓ Yes' if result['healthy'] else '✗ No'}")
        print(f"  Latency:      {result['latency_ms']} ms")
        
        if result['model']:
            print(f"  Model:        {result['model']}")
        
        if result['error']:
            print(f"  Error:        {result['error']}")
            return False
        else:
            print(f"✓ 健康检查通过")
            return True
            
    except Exception as e:
        print(f"✗ 健康检查异常: {e}")
        return False


def test_simple_call():
    """测试简单的 API 调用"""
    print_section("3. 简单 API 调用测试")
    try:
        print("发送测试请求: '你好，请自我介绍一下'")
        response = invoke_with_prompt("你好，请自我介绍一下")
        print(f"✓ 调用成功")
        print(f"响应内容:\n{response[:500]}{'...(截断)' if len(response) > 500 else ''}")
        return True
    except Exception as e:
        print(f"✗ API 调用失败: {e}")
        import traceback
        traceback.print_exc()
        return False


def test_system_prompt():
    """测试带 System Prompt 的调用"""
    print_section("4. 带 System Prompt 的调用测试")
    try:
        system_prompt = "你是一个有用的编程助手。用简洁的中文回答问题。"
        prompt = "Python 中如何读取 JSON 文件？"
        print(f"System Prompt: {system_prompt}")
        print(f"User Prompt:   {prompt}")
        
        response = invoke_with_prompt(prompt, system_prompt=system_prompt)
        print(f"✓ 调用成功")
        print(f"响应内容:\n{response[:500]}{'...(截断)' if len(response) > 500 else ''}")
        return True
    except Exception as e:
        print(f"✗ API 调用失败: {e}")
        import traceback
        traceback.print_exc()
        return False


def test_custom_config():
    """测试自定义配置"""
    print_section("5. 自定义配置测试")
    try:
        custom_config = LLMConfig(
            base_url="http://nps.ics2.cn:10034/v1",
            api_key="sk-lm-MUVfP7qV:ZLrmogT9jjCKxkUTs62n",
            temperature=0.5,
            max_tokens=512
        )
        print(f"✓ 自定义配置创建成功")
        print(f"  Temperature:  {custom_config.temperature}")
        print(f"  Max Tokens:   {custom_config.max_tokens}")
        
        # 使用自定义配置调用
        print(f"\n使用自定义配置调用 API...")
        response = invoke_with_prompt(
            "请用一句话总结您的功能",
            config=custom_config
        )
        print(f"✓ 调用成功")
        print(f"响应: {response[:200]}...")
        return True
    except Exception as e:
        print(f"✗ 自定义配置测试失败: {e}")
        import traceback
        traceback.print_exc()
        return False


def main():
    """运行所有测试"""
    print(f"\n{'*'*60}")
    print(f"*  LLMBase API 端点测试工具")
    print(f"*  远程大模型基座连接验证")
    print(f"{'*'*60}")
    
    results = {}
    
    # 按顺序运行测试
    results['配置加载'] = test_config()
    
    if results['配置加载']:
        results['健康检查'] = test_health_check()
        
        if results['健康检查']:
            results['简单调用'] = test_simple_call()
            results['System Prompt'] = test_system_prompt()
            results['自定义配置'] = test_custom_config()
    
    # 总结
    print_section("测试总结")
    total = len(results)
    passed = sum(1 for v in results.values() if v)
    
    for test_name, passed_flag in results.items():
        status = "✓ 通过" if passed_flag else "✗ 失败"
        print(f"  {test_name:20} {status}")
    
    print(f"\n总体: {passed}/{total} 测试通过")
    
    if passed == total:
        print("\n✓ 所有测试通过！LLMBase 连接正常。")
        return 0
    else:
        print(f"\n✗ 有 {total - passed} 个测试失败")
        return 1


if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)
