import os
import re
import json
from typing import Dict, List, Tuple
import requests
from openai import OpenAI



class PasswordStrengthEvaluator:
    def __init__(self):
        self.client = OpenAI(
            # 若没有配置环境变量，请用百炼API Key将下行替换为：api_key="sk-xxx",
            api_key="",
            base_url="https://dashscope.aliyuncs.com/compatible-mode/v1",
        )

        self.common_passwords = self.load_common_passwords()

    def load_common_passwords(self) -> set:
        """加载常见密码字典"""
        common_passwords = {
            "123456", "password", "123456789", "12345678", "12345",
            "1234567", "1234567890", "qwerty", "abc123", "111111"
        }
        return common_passwords
    
    def traditional_strength_check(self, password: str) -> Dict:
        """传统密码强度检查"""
        score = 0
        feedback = []
        
        # 长度检查
        if len(password) >= 12:
            score += 25
        elif len(password) >= 8:
            score += 15
        else:
            feedback.append("密码长度过短，建议至少8位")
            
        # 字符类型检查
        has_lower = bool(re.search(r'[a-z]', password))
        has_upper = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password))
        
        char_types = sum([has_lower, has_upper, has_digit, has_special])
        score += char_types * 15
        
        if char_types < 3:
            feedback.append("建议包含大小写字母、数字和特殊字符")
            
        # 常见密码检查
        if password.lower() in self.common_passwords:
            score = max(0, score - 50)
            feedback.append("密码过于常见，容易被破解")
            
        # 重复字符检查
        if len(set(password)) < len(password) * 0.6:
            score -= 20
            feedback.append("密码中重复字符过多")
            
        return {
            "traditional_score": min(100, max(0, score)),
            "feedback": feedback,
            "char_analysis": {
                "has_lower": has_lower,
                "has_upper": has_upper,
                "has_digit": has_digit,
                "has_special": has_special
            }
        }
    
    def llm_strength_evaluation(self, password: str) -> Dict:
        """基于开放平台API（OpenAI兼容chat/completions）的密码强度评估"""
        prompt = f"""
        作为网络安全专家，请评估以下密码的安全强度：
        密码：{password}
        
        请从以下维度进行评估：
        1. 复杂度（长度、字符多样性）
        2. 可预测性（是否包含常见模式）
        3. 抗破解能力（字典攻击、暴力破解）
        4. 实用性（是否容易记忆和输入）
        
        请给出1-100的评分，并提供具体的安全建议。
        格式：评分：XX分，建议：具体建议内容
        """
        completion = self.client.chat.completions.create(
            # 模型列表：https://help.aliyun.com/zh/model-studio/getting-started/models
            model="qwen-plus",
            messages=[
                {"role": "system", "content": "你是一名资深的网络安全专家，擅长密码强度与风险评估。"},
                {"role": "user", "content": prompt}
            ],
            # Qwen3模型通过enable_thinking参数控制思考过程（开源版默认True，商业版默认False）
            # 使用Qwen3开源版模型时，若未启用流式输出，请将下行取消注释，否则会报错
            # extra_body={"enable_thinking": False},
        )
        # 解析LLM响应
        #print(completion.model_dump_json())
        # 优先直接从 SDK 对象读取 content；失败则回退到 model_dump()/model_dump_json()
        content = ""
        try:
            content = completion.choices[0].message.content or ""
        except Exception:
            try:
                data = completion.model_dump()
            except Exception:
                try:
                    data = json.loads(completion.model_dump_json())
                except Exception:
                    data = {}
            try:
                content = ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
            except Exception:
                content = str(completion)
        print(content)
        
        # 在文本 content 上做正则提取
        score_match = re.search(r'评分：(\d+)分', content)
        llm_score = int(score_match.group(1)) if score_match else 50
        
        advice_match = re.search(r'建议：(.+)', content, re.S)
        llm_advice = advice_match.group(1).strip() if advice_match else "建议增强密码复杂度"
        
        return {
            "llm_score": llm_score,
            "llm_advice": llm_advice,
            "full_response": content
        }
    
    def comprehensive_evaluation(self, password: str) -> Dict:
        """综合评估密码强度"""
        traditional_result = self.traditional_strength_check(password)
        llm_result = self.llm_strength_evaluation(password)
        
        # 综合评分（传统方法权重0.4，LLM权重0.6）
        final_score = int(traditional_result["traditional_score"] * 0.4 + 
                         llm_result["llm_score"] * 0.6)
        
        # 安全等级判定
        if final_score >= 80:
            security_level = "强"
            level_color = "green"
        elif final_score >= 60:
            security_level = "中等"
            level_color = "orange"
        else:
            security_level = "弱"
            level_color = "red"
            
        return {
            "password": password,
            "final_score": final_score,
            "security_level": security_level,
            "level_color": level_color,
            "traditional_analysis": traditional_result,
            "llm_analysis": llm_result,
            "recommendations": self.generate_recommendations(traditional_result, llm_result)
        }
    
    def generate_recommendations(self, traditional_result: Dict, llm_result: Dict) -> List[str]:
        """生成改进建议"""
        recommendations = []
        
        # 基于传统分析的建议
        recommendations.extend(traditional_result["feedback"])
        
        # 基于LLM分析的建议
        if llm_result["llm_advice"]:
            recommendations.append(llm_result["llm_advice"])
            
        # 去重并返回
        return list(set(recommendations))

# 使用示例
if __name__ == "__main__":
    # 运行前请设置环境变量：
    #   export LLM_API_KEY="你的API密钥"
    # 可选：
    #   export LLM_API_BASE="https://api.openai.com/v1"  # 或者你的平台OpenAI兼容网关
    #   export LLM_API_MODEL="gpt-4o-mini"               # 或者你平台提供的模型名
    evaluator = PasswordStrengthEvaluator()
    
    test_passwords = [
        "123456",
        "Password123!",
        "MyS3cur3P@ssw0rd2024",
        "iloveyou",
        "Tr0ub4dor&3"
    ]
    
    for pwd in test_passwords:
        result = evaluator.comprehensive_evaluation(pwd)
        print(f"密码: {pwd}")
        print(f"综合评分: {result['final_score']}")
        print(f"安全等级: {result['security_level']}")
        print(f"建议: {result['recommendations']}")
        print("-" * 50)