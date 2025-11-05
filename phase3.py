import itertools
import time
import hashlib
from typing import List, Dict, Optional
from concurrent.futures import ThreadPoolExecutor
import queue
import json
import os
import re
from openai import OpenAI


class PasswordAttackSimulator:
    def __init__(self):
        self.common_passwords = self.load_common_passwords()
        self.attack_statistics = {
            "attempts": 0,
            "successful_cracks": 0,
            "time_elapsed": 0,
            "attack_methods": {}
        }
        # 初始化OpenAI兼容客户端（参考 phase1.py）
        self.client = OpenAI(
            api_key="",
            base_url=os.getenv("LLM_API_BASE", "https://dashscope.aliyuncs.com/compatible-mode/v1"),
        )
        self.llm_model = os.getenv("LLM_API_MODEL", "qwen-plus")
        # 打印所有尝试的密码的开关
        self.verbose = True

    def _log_attempt(self, method: str, password: str) -> None:
        """统一打印尝试的密码"""
        if getattr(self, "verbose", True):
            print(f"[{method}] 尝试密码: {password}")

    def load_common_passwords(self) -> List[str]:
        """加载常见密码字典"""
        common_passwords = [
            "123456", "password", "123456789", "12345678", "12345",
            "1234567", "1234567890", "qwerty", "abc123", "111111",
            "dragon", "master", "monkey", "letmein", "login",
            "princess", "qwertyuiop", "solo", "passw0rd", "starwars"
        ]

        # 扩展字典：添加常见变形
        extended_passwords = []
        for pwd in common_passwords:
            extended_passwords.extend([
                pwd,
                pwd.capitalize(),
                pwd.upper(),
                pwd + "123",
                pwd + "!",
                pwd + "2024",
                "123" + pwd,
                pwd + pwd[:3],
            ])

        return list(set(extended_passwords))

    def hash_password(self, password: str, method: str = "md5") -> str:
        """密码哈希函数"""
        if method == "md5":
            return hashlib.md5(password.encode()).hexdigest()
        elif method == "sha256":
            return hashlib.sha256(password.encode()).hexdigest()
        elif method == "sha1":
            return hashlib.sha1(password.encode()).hexdigest()
        else:
            raise ValueError("不支持的哈希方法")

    def dictionary_attack(self, target_hash: str, hash_method: str = "md5") -> Optional[str]:
        """字典攻击"""
        print("开始字典攻击...")
        start_time = time.time()

        for password in self.common_passwords:
            self._log_attempt("dictionary", password)
            self.attack_statistics["attempts"] += 1

            if self.hash_password(password, hash_method) == target_hash:
                elapsed_time = time.time() - start_time
                self.attack_statistics["time_elapsed"] += elapsed_time
                self.attack_statistics["successful_cracks"] += 1

                print(f"字典攻击成功！密码: {password}")
                print(f"尝试次数: {self.attack_statistics['attempts']}")
                print(f"用时: {elapsed_time:.2f}秒")
                return password

        print("字典攻击失败")
        return None

    def brute_force_attack(self, target_hash: str, max_length: int = 6,
                           charset: Optional[str] = None, hash_method: str = "md5") -> Optional[str]:
        """暴力破解攻击"""
        if charset is None:
            charset = "abcdefghijklmnopqrstuvwxyz0123456789"

        print(f"开始暴力破解攻击（最大长度: {max_length}）...")
        start_time = time.time()

        for length in range(1, max_length + 1):
            print(f"尝试长度 {length} 的密码...")

            for password_tuple in itertools.product(charset, repeat=length):
                password = ''.join(password_tuple)
                self._log_attempt("brute_force", password)
                self.attack_statistics["attempts"] += 1

                if self.hash_password(password, hash_method) == target_hash:
                    elapsed_time = time.time() - start_time
                    self.attack_statistics["time_elapsed"] += elapsed_time
                    self.attack_statistics["successful_cracks"] += 1

                    print(f"暴力破解成功！密码: {password}")
                    print(f"尝试次数: {self.attack_statistics['attempts']}")
                    print(f"用时: {elapsed_time:.2f}秒")
                    return password

                # 每10000次尝试显示进度
                if self.attack_statistics["attempts"] % 10000 == 0:
                    print(f"已尝试 {self.attack_statistics['attempts']} 次...")

        print("暴力破解失败")
        return None

    def rule_based_attack(self, target_hash: str, base_words: List[str],
                          hash_method: str = "md5") -> Optional[str]:
        """基于规则的攻击"""
        print("开始基于规则的攻击...")
        start_time = time.time()

        # 定义变换规则
        rules = [
            lambda x: x,  # 原始
            lambda x: x.capitalize(),  # 首字母大写
            lambda x: x.upper(),  # 全大写
            lambda x: x.lower(),  # 全小写
            lambda x: x + "123",  # 添加数字
            lambda x: x + "!",  # 添加感叹号
            lambda x: x + "2024",  # 添加年份
            lambda x: "123" + x,  # 前缀数字
            lambda x: x[::-1],  # 反转
            lambda x: x + x[:3],  # 重复前三个字符
        ]

        for base_word in base_words:
            for rule in rules:
                try:
                    password = rule(base_word)
                    self._log_attempt("rule_based", password)
                    self.attack_statistics["attempts"] += 1

                    if self.hash_password(password, hash_method) == target_hash:
                        elapsed_time = time.time() - start_time
                        self.attack_statistics["time_elapsed"] += elapsed_time
                        self.attack_statistics["successful_cracks"] += 1

                        print(f"规则攻击成功！密码: {password}")
                        print(f"基础词: {base_word}, 应用规则: {rule.__name__}")
                        print(f"尝试次数: {self.attack_statistics['attempts']}")
                        print(f"用时: {elapsed_time:.2f}秒")
                        return password
                except Exception:
                    continue

        print("规则攻击失败")
        return None

    def hybrid_attack(self, target_hash: str, hash_method: str = "md5") -> Optional[str]:
        """混合攻击策略"""
        print("开始混合攻击...")

        # 1. 首先尝试字典攻击
        result = self.dictionary_attack(target_hash, hash_method)
        if result:
            return result

        # 2. 基于常见词汇的规则攻击
        common_words = ["admin", "user", "test", "demo", "guest", "root"]
        result = self.rule_based_attack(target_hash, common_words, hash_method)
        if result:
            return result

        # 3. 有限的暴力破解（短密码）
        result = self.brute_force_attack(target_hash, max_length=4, hash_method=hash_method)
        if result:
            return result

        print("混合攻击失败")
        return None

    def llm_guided_attack(self, target_info: Dict, target_hash: str,
                          hash_method: str = "md5") -> Optional[str]:
        """基于LLM的智能攻击"""
        print("开始LLM引导的智能攻击...")

        # 根据目标信息生成可能的密码
        name = target_info.get("name", "")
        birth_year = target_info.get("birth_year", "")
        interests = target_info.get("interests", [])

        candidate_passwords: List[str] = []

        # 基于个人信息生成候选密码
        if name:
            candidate_passwords.extend([
                name.lower(),
                name.capitalize(),
                name.lower() + "123",
                name.lower() + str(birth_year),
                name.lower() + "!",
            ])

        if birth_year:
            candidate_passwords.extend([
                str(birth_year),
                str(birth_year) + "!",
                "password" + str(birth_year),
            ])

        for interest in interests:
            candidate_passwords.extend([
                interest.lower(),
                interest.lower() + "123",
                interest.lower() + str(birth_year),
            ])

        # 添加基于LLM推理的密码模式
        llm_patterns = self.generate_llm_patterns(target_info)
        candidate_passwords.extend(llm_patterns)

        # 实际调用LLM获取候选密码（JSON），并合并到候选集中
        try:
            llm_candidates = self.llm_suggest_passwords(target_info)
            if llm_candidates:
                print(f"LLM提供的候选密码数量: {len(llm_candidates)}")
            candidate_passwords.extend(llm_candidates)
        except Exception:
            pass

        # 去重并保持顺序
        candidate_passwords = list(dict.fromkeys(candidate_passwords))
        # 打印全部候选密码总览
        if getattr(self, "verbose", True):
            print(f"候选密码（共 {len(candidate_passwords)} 个）: {candidate_passwords}")
        
        # 测试候选密码
        start_time = time.time()
        for password in candidate_passwords:
            self._log_attempt("llm_guided", password)
            self.attack_statistics["attempts"] += 1

            if self.hash_password(password, hash_method) == target_hash:
                elapsed_time = time.time() - start_time
                self.attack_statistics["time_elapsed"] += elapsed_time
                self.attack_statistics["successful_cracks"] += 1

                print(f"LLM引导攻击成功！密码: {password}")
                print(f"用时: {elapsed_time:.2f}秒")
                return password

        print("LLM引导攻击失败")
        return None

    def generate_llm_patterns(self, target_info: Dict) -> List[str]:
        """生成基于LLM推理的密码模式"""
        patterns: List[str] = []

        name = target_info.get("name", "").lower()
        birth_year = target_info.get("birth_year", "")

        if name and birth_year:
            # 常见的个人信息组合模式
            patterns.extend([
                f"{name}{birth_year}",
                f"{name}_{birth_year}",
                f"{name}.{birth_year}",
                f"{birth_year}{name}",
                f"{name}{birth_year[-2:]}",  # 年份后两位
                f"{name[0]}{birth_year}",    # 名字首字母+年份
            ])

        # 基于兴趣的模式
        for interest in target_info.get("interests", []):
            interest = interest.lower()
            patterns.extend([
                f"{interest}123",
                f"{interest}!",
                f"i_love_{interest}",
                f"{interest}_{birth_year}",
            ])

        return patterns

    def llm_suggest_passwords(self, target_info: Dict) -> List[str]:
        """调用LLM，根据OSINT信息生成候选密码（JSON返回）"""
        prompt = f"""
        你是一名密码破解专家。请基于以下目标的公开信息，生成最可能的10-30个候选密码：
        目标信息（JSON）：
        {json.dumps(target_info, ensure_ascii=False, indent=2)}

        要求：
        - 仅输出JSON，格式严格如下：
        {{"candidates": ["pwd1","pwd2", "..."]}}
        - 每个候选尽量短且真实可用，不超过30个字符。
        """
        try:
            completion = self.client.chat.completions.create(
                model=self.llm_model,
                messages=[
                    {"role": "system", "content": "你是资深的密码学与安全专家，擅长根据OSINT推测口令。只输出JSON。"},
                    {"role": "user", "content": prompt},
                ],
            )
            # 解析content（与phase1.py一致的健壮解析）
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

            candidates: List[str] = []
            # 优先直接解析JSON
            try:
                obj = json.loads(content)
                candidates = obj.get("candidates") or []
            except Exception:
                # 兜底：从文本中提取JSON块
                m = re.search(r"\{[\s\S]*\}", content)
                if m:
                    try:
                        obj = json.loads(m.group(0))
                        candidates = obj.get("candidates") or []
                    except Exception:
                        pass
            candidates = [str(c).strip() for c in candidates if str(c).strip()]
            return candidates[:50]
        except Exception:
            return []

    def parallel_attack(self, target_hash: str, attack_methods: List[str],
                        hash_method: str = "md5", max_workers: int = 4) -> Optional[str]:
        """并行攻击"""
        print(f"开始并行攻击，使用 {max_workers} 个线程...")

        result_queue = queue.Queue()

        def attack_worker(method: str):
            if method == "dictionary":
                result = self.dictionary_attack(target_hash, hash_method)
            elif method == "brute_force":
                result = self.brute_force_attack(target_hash, max_length=5, hash_method=hash_method)
            elif method == "rule_based":
                result = self.rule_based_attack(target_hash, ["admin", "user", "test"], hash_method)
            else:
                result = None

            if result:
                result_queue.put((method, result))

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [executor.submit(attack_worker, method) for method in attack_methods]

            # 等待第一个成功的结果
            while True:
                try:
                    method, password = result_queue.get(timeout=1)
                    print(f"并行攻击成功！方法: {method}, 密码: {password}")

                    # 取消其他任务
                    for future in futures:
                        future.cancel()

                    return password
                except queue.Empty:
                    # 检查是否所有任务都完成了
                    if all(future.done() for future in futures):
                        break

        print("并行攻击失败")
        return None

    def defense_analysis(self, password: str) -> Dict:
        """防御分析"""
        analysis = {
            "password": password,
            "vulnerabilities": [],
            "defense_recommendations": [],
            "estimated_crack_time": {}
        }

        # 检查常见漏洞
        if password.lower() in [p.lower() for p in self.common_passwords]:
            analysis["vulnerabilities"].append("密码在常见密码字典中")
            analysis["defense_recommendations"].append("避免使用常见密码")

        if len(password) < 8:
            analysis["vulnerabilities"].append("密码长度过短")
            analysis["defense_recommendations"].append("使用至少8位密码")

        if password.isdigit():
            analysis["vulnerabilities"].append("密码只包含数字")
            analysis["defense_recommendations"].append("使用字母、数字和特殊字符的组合")

        if password.isalpha():
            analysis["vulnerabilities"].append("密码只包含字母")
            analysis["defense_recommendations"].append("添加数字和特殊字符")

        # 估算破解时间
        analysis["estimated_crack_time"] = self.estimate_crack_time(password)

        return analysis

    def estimate_crack_time(self, password: str) -> Dict:
        """估算密码破解时间"""
        charset_size = 0

        if any(c.islower() for c in password):
            charset_size += 26
        if any(c.isupper() for c in password):
            charset_size += 26
        if any(c.isdigit() for c in password):
            charset_size += 10
        if any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
            charset_size += 32

        total_combinations = charset_size ** len(password)

        # 假设每秒可以尝试1000万次（现代GPU）
        attempts_per_second = 10_000_000

        # 平均需要尝试一半的组合
        average_attempts = total_combinations // 2

        seconds = average_attempts / attempts_per_second

        return {
            "charset_size": charset_size,
            "total_combinations": total_combinations,
            "average_attempts": average_attempts,
            "estimated_seconds": seconds,
            "estimated_days": seconds / (24 * 3600),
            "estimated_years": seconds / (365 * 24 * 3600)
        }

    def generate_attack_report(self) -> Dict:
        """生成攻击报告"""
        return {
            "attack_statistics": self.attack_statistics,
            "success_rate": (self.attack_statistics["successful_cracks"] /
                              max(1, self.attack_statistics["attempts"])) * 100,
            "average_time_per_crack": (self.attack_statistics["time_elapsed"] /
                                        max(1, self.attack_statistics["successful_cracks"])),
            "recommendations": [
                "使用长密码（至少12位）",
                "包含大小写字母、数字和特殊字符",
                "避免使用个人信息",
                "定期更换密码",
                "使用密码管理器",
                "启用多因素认证"
            ]
        }


# 使用示例
if __name__ == "__main__":
    simulator = PasswordAttackSimulator()
    # 可按需关闭或开启打印
    simulator.verbose = True

    # 测试密码
    test_password = "admin123"
    target_hash = simulator.hash_password(test_password)

    print(f"目标密码哈希: {target_hash}")
    print(f"实际密码: {test_password}")
    print("-" * 50)

    # 字典攻击测试
    result = simulator.dictionary_attack(target_hash)
    # 可选：尝试LLM引导攻击（需要先设置 LLM_API_KEY 等环境变量）
    lm_result = simulator.llm_guided_attack({"name": "admin", "birth_year": "1990", "interests": ["game", "music"]}, target_hash)

    # 防御分析
    defense_analysis = simulator.defense_analysis(test_password)
    print("\n防御分析:")
    print(f"漏洞: {defense_analysis['vulnerabilities']}")
    print(f"建议: {defense_analysis['defense_recommendations']}")
    print(f"估算破解时间: {defense_analysis['estimated_crack_time']['estimated_days']:.2f} 天")

    # 生成攻击报告
    report = simulator.generate_attack_report()
    print(f"\n攻击报告: {report}")