import random
import string
from typing import List, Dict, Optional
import hashlib
import secrets
from transformers import GPT2LMHeadModel, GPT2Tokenizer
from openai import OpenAI

class IntelligentPasswordGenerator:
    def __init__(self, model_name="gpt2"):
        self.client = OpenAI(
            # 若没有配置环境变量，请用百炼API Key将下行替换为：api_key="sk-xxx",
            api_key="",
            base_url="https://dashscope.aliyuncs.com/compatible-mode/v1",
        )
    def rule_based_generation(self, length: int = 12, 
                            include_upper: bool = True,
                            include_lower: bool = True,
                            include_digits: bool = True,
                            include_special: bool = True) -> str:
        """基于规则的密码生成"""
        characters = ""
        if include_lower:
            characters += string.ascii_lowercase
        if include_upper:
            characters += string.ascii_uppercase
        if include_digits:
            characters += string.digits
        if include_special:
            characters += "!@#$%^&*()_+-=[]{}|;:,.<>?"
            
        if not characters:
            raise ValueError("至少需要选择一种字符类型")
            
        password = ''.join(secrets.choice(characters) for _ in range(length))
        
        # 确保包含所需的字符类型
        if include_upper and not any(c.isupper() for c in password):
            password = password[:-1] + secrets.choice(string.ascii_uppercase)
        if include_lower and not any(c.islower() for c in password):
            password = password[:-1] + secrets.choice(string.ascii_lowercase)
        if include_digits and not any(c.isdigit() for c in password):
            password = password[:-1] + secrets.choice(string.digits)
        if include_special and not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
            password = password[:-1] + secrets.choice("!@#$%^&*()_+-=[]{}|;:,.<>?")
            
        return password
    
    def template_based_generation(self, template: str) -> str:
        """基于模板的密码生成
        模板格式：
        L - 小写字母
        U - 大写字母  
        D - 数字
        S - 特殊字符
        ? - 任意字符
        """
        password = ""
        for char in template:
            if char == 'L':
                password += secrets.choice(string.ascii_lowercase)
            elif char == 'U':
                password += secrets.choice(string.ascii_uppercase)
            elif char == 'D':
                password += secrets.choice(string.digits)
            elif char == 'S':
                password += secrets.choice("!@#$%^&*()_+-=[]{}|;:,.<>?")
            elif char == '?':
                password += secrets.choice(string.ascii_letters + string.digits + "!@#$%^&*")
            else:
                password += char
                
        return password
    
    def llm_guided_generation(self, requirements: Dict) -> List[str]:
        """基于LLM的智能密码生成"""
        length = requirements.get('length', 12)
        theme = requirements.get('theme', '通用')
        memorability = requirements.get('memorability', '中等')
        
        prompt = f"""
        请生成5个安全的密码，要求如下：
        - 长度：{length}位
        - 主题：{theme}
        - 记忆难度：{memorability}
        - 必须包含大小写字母、数字和特殊字符
        - 避免常见密码模式
        
        请直接输出密码，每行一个：
        """
        
        completion = self.client.chat.completions.create(
            # 模型列表：https://help.aliyun.com/zh/model-studio/getting-started/models
            model="qwen-plus",
            messages=[
                {"role": "system", "content": "你是一名资深的网络安全专家，擅长密码。"},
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
        
        # 解析生成的密码
        passwords = []
        lines = content.split('\n')
        for line in lines:
            line = line.strip()
            if line and len(line) >= 8:  # 基本长度要求
                passwords.append(line)
                
        # 如果LLM生成的密码不够，用规则方法补充
        while len(passwords) < 3:
            passwords.append(self.rule_based_generation(length))
            
        return passwords[:5]
    
    def password_optimization(self, original_password: str, 
                            optimization_goals: List[str]) -> Dict:
        """密码优化功能"""
        optimized_versions = []
        
        for goal in optimization_goals:
            if goal == "增强安全性":
                optimized = self.enhance_security(original_password)
            elif goal == "提高记忆性":
                optimized = self.improve_memorability(original_password)
            elif goal == "增加长度":
                optimized = self.increase_length(original_password)
            elif goal == "符合策略":
                optimized = self.comply_with_policy(original_password)
            else:
                optimized = original_password
                
            optimized_versions.append({
                "goal": goal,
                "original": original_password,
                "optimized": optimized,
                "improvement": self.calculate_improvement(original_password, optimized)
            })
            
        return {
            "original_password": original_password,
            "optimizations": optimized_versions,
            "best_option": max(optimized_versions, key=lambda x: x["improvement"]["score"])
        }
    
    def enhance_security(self, password: str) -> str:
        """增强密码安全性"""
        enhanced = list(password)
        
        # 随机替换一些字符为更复杂的字符
        for i in range(len(enhanced)):
            if random.random() < 0.3:  # 30%概率替换
                if enhanced[i].isalpha():
                    if enhanced[i].islower():
                        enhanced[i] = secrets.choice(string.ascii_uppercase + string.digits)
                    else:
                        enhanced[i] = secrets.choice("!@#$%^&*")
                elif enhanced[i].isdigit():
                    enhanced[i] = secrets.choice("!@#$%^&*")
                    
        # 确保长度足够
        while len(enhanced) < 12:
            enhanced.append(secrets.choice(string.ascii_letters + string.digits + "!@#$%^&*"))
            
        return ''.join(enhanced)
    
    def improve_memorability(self, password: str) -> str:
        """提高密码记忆性"""
        # 使用助记词方法
        words = ["Sun", "Moon", "Star", "Ocean", "Mountain", "River", "Forest", "Sky"]
        numbers = ["2024", "365", "100", "777", "999"]
        symbols = ["!", "@", "#", "$", "%"]
        
        memorable = (secrets.choice(words) + 
                    secrets.choice(numbers) + 
                    secrets.choice(symbols) + 
                    secrets.choice(words).lower())
        
        return memorable
    
    def increase_length(self, password: str) -> str:
        """增加密码长度"""
        additional_chars = string.ascii_letters + string.digits + "!@#$%^&*"
        target_length = max(16, len(password) + 4)
        
        extended = password
        while len(extended) < target_length:
            extended += secrets.choice(additional_chars)
            
        return extended
    
    def comply_with_policy(self, password: str) -> str:
        """使密码符合安全策略"""
        compliant = list(password)
        
        # 确保包含各种字符类型
        has_upper = any(c.isupper() for c in compliant)
        has_lower = any(c.islower() for c in compliant)
        has_digit = any(c.isdigit() for c in compliant)
        has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in compliant)
        
        if not has_upper:
            compliant[0] = compliant[0].upper() if compliant[0].isalpha() else 'A'
        if not has_lower:
            compliant[1] = compliant[1].lower() if compliant[1].isalpha() else 'a'
        if not has_digit:
            compliant[2] = '1' if not compliant[2].isdigit() else compliant[2]
        if not has_special:
            compliant[-1] = '!'
            
        return ''.join(compliant)
    
    def calculate_improvement(self, original: str, optimized: str) -> Dict:
        """计算优化改进程度"""
        original_score = self.calculate_password_score(original)
        optimized_score = self.calculate_password_score(optimized)
        
        return {
            "original_score": original_score,
            "optimized_score": optimized_score,
            "score": optimized_score - original_score,
            "improvement_percentage": ((optimized_score - original_score) / original_score * 100) if original_score > 0 else 0
        }
    
    def calculate_password_score(self, password: str) -> int:
        """计算密码评分"""
        score = 0
        
        # 长度评分
        score += min(25, len(password) * 2)
        
        # 字符类型评分
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password)
        
        score += sum([has_upper, has_lower, has_digit, has_special]) * 15
        
        # 复杂度评分
        unique_chars = len(set(password))
        score += min(20, unique_chars * 2)
        
        return min(100, score)
    
    def batch_generation(self, count: int, requirements: Dict) -> List[Dict]:
        """批量生成密码"""
        passwords = []
        
        for i in range(count):
            # 混合使用不同的生成方法
            if i % 3 == 0:
                pwd = self.rule_based_generation(
                    length=requirements.get('length', 12),
                    include_upper=requirements.get('include_upper', True),
                    include_lower=requirements.get('include_lower', True),
                    include_digits=requirements.get('include_digits', True),
                    include_special=requirements.get('include_special', True)
                )
                method = "规则生成"
            elif i % 3 == 1:
                template = requirements.get('template', 'UUULLLDDDSS')
                pwd = self.template_based_generation(template)
                method = "模板生成"
            else:
                llm_passwords = self.llm_guided_generation(requirements)
                pwd = llm_passwords[0] if llm_passwords else self.rule_based_generation()
                method = "LLM生成"
                
            passwords.append({
                "password": pwd,
                "method": method,
                "score": self.calculate_password_score(pwd),
                "length": len(pwd)
            })
            
        return passwords

# 使用示例
if __name__ == "__main__":
    generator = IntelligentPasswordGenerator()
    
    # 测试不同生成方法
    print("规则生成:", generator.rule_based_generation(16))
    print("模板生成:", generator.template_based_generation("UULLDDSS!!"))
    
    # LLM引导生成
    requirements = {
        'length': 14,
        'theme': '科技',
        'memorability': '容易记忆'
    }
    llm_passwords = generator.llm_guided_generation(requirements)
    print("LLM生成:", llm_passwords)
    
    # 密码优化
    original = "password123"
    optimization_result = generator.password_optimization(
        original, 
        ["增强安全性", "提高记忆性", "增加长度"]
    )
    print("优化结果:", optimization_result["best_option"])