import json
from dataclasses import dataclass
from typing import List

import requests


AVAILABLE_MODELS = [
    "llama3",
    "llama3:8b",
    "llama3:70b",
    "mistral",
    "mistral:7b",
    "mixtral",
    "gemma",
    "gemma:7b",
    "gemma2",
    "phi3",
    "phi3:mini",
    "qwen2",
    "deepseek-r1",
    "deepseek-r1:7b",
    "codellama",
    "neural-chat",
]


@dataclass
class AIAnalysis:
    summary: str
    critical_findings: List[str]
    recommendations: List[str]
    attack_vectors: List[str]
    overall_risk: str
    detailed_analysis: str
    model_used: str


class LocalAIAnalyzer:
    def __init__(self, host: str = "http://localhost:11434", model: str = "llama3"):
        self.host = host.rstrip("/")
        self.model = model

    def is_available(self) -> bool:
        try:
            resp = requests.get(f"{self.host}/api/tags", timeout=3)
            return resp.status_code == 200
        except Exception:
            return False

    def list_models(self) -> List[str]:
        try:
            resp = requests.get(f"{self.host}/api/tags", timeout=5)
            if resp.status_code == 200:
                data = resp.json()
                return [m["name"] for m in data.get("models", [])]
        except Exception:
            pass
        return []

    def _pull_model(self, model: str) -> bool:
        try:
            resp = requests.post(
                f"{self.host}/api/pull",
                json={"name": model},
                timeout=300,
                stream=True,
            )
            return resp.status_code == 200
        except Exception:
            return False

    def _chat(self, prompt: str, system: str = "") -> str:
        payload = {
            "model": self.model,
            "messages": [],
            "stream": False,
            "options": {
                "temperature": 0.3,
                "num_predict": 2048,
            },
        }

        if system:
            payload["messages"].append({"role": "system", "content": system})

        payload["messages"].append({"role": "user", "content": prompt})

        try:
            resp = requests.post(
                f"{self.host}/api/chat",
                json=payload,
                timeout=120,
            )
            resp.raise_for_status()
            data = resp.json()
            return data["message"]["content"]
        except requests.exceptions.ConnectionError:
            raise ConnectionError(
                "Ollama не запущен. Установите и запустите: https://ollama.ai"
            )
        except Exception as e:
            raise RuntimeError(f"Ошибка запроса к модели: {e}")

    def _build_context(self, results: List, domain: str) -> str:
        total = len(results)
        critical = [r for r in results if r.risk_level == "critical"]
        high = [r for r in results if r.risk_level == "high"]
        medium = [r for r in results if r.risk_level == "medium"]
        low = [r for r in results if r.risk_level == "low"]

        critical_details = []
        for r in critical[:10]:
            critical_details.append({
                "domain": r.full_domain,
                "ips": r.ip_addresses,
                "cname": r.cname,
                "http": r.http_status,
                "https": r.https_status,
                "title": r.http_title,
                "server": r.server_header,
                "ssl": r.ssl_valid,
                "ports": r.ports_open,
                "techs": r.technologies,
                "risks": r.risk_reasons,
            })

        all_subs = [
            {
                "domain": r.full_domain,
                "risk": r.risk_level,
                "ips": r.ip_addresses[:2],
                "techs": r.technologies[:3],
            }
            for r in results[:50]
        ]

        return f"""
FASTSECH SCAN RESULTS
Target: {domain}
Total found: {total}
Critical: {len(critical)} | High: {len(high)} | Medium: {len(medium)} | Low: {len(low)}

CRITICAL FINDINGS:
{json.dumps(critical_details, indent=2, ensure_ascii=False)}

ALL SUBDOMAINS:
{json.dumps(all_subs, indent=2, ensure_ascii=False)}
"""

    def analyze(self, results: List, domain: str) -> AIAnalysis:
        context = self._build_context(results, domain)

        system = """You are a cybersecurity expert specializing in attack surface analysis and subdomain security.
Analyze the scan results and provide a security report.
Always respond in the same language as the user's input.
Return ONLY valid JSON, no markdown, no explanation outside JSON."""

        prompt = f"""Analyze these subdomain scan results and return a JSON security report.

{context}

Return this exact JSON structure:
{{
  "summary": "brief overview of findings",
  "critical_findings": ["finding1", "finding2"],
  "recommendations": ["rec1", "rec2"],
  "attack_vectors": ["vector1", "vector2"],
  "overall_risk": "CRITICAL or HIGH or MEDIUM or LOW",
  "detailed_analysis": "in-depth analysis"
}}"""

        raw = self._chat(prompt, system)

        try:
            start = raw.find("{")
            end = raw.rfind("}") + 1
            if start != -1 and end > start:
                raw = raw[start:end]
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {
                "summary": raw[:500] if raw else "Analysis completed",
                "critical_findings": [],
                "recommendations": [],
                "attack_vectors": [],
                "overall_risk": "UNKNOWN",
                "detailed_analysis": raw,
            }

        return AIAnalysis(
            summary=data.get("summary", ""),
            critical_findings=data.get("critical_findings", []),
            recommendations=data.get("recommendations", []),
            attack_vectors=data.get("attack_vectors", []),
            overall_risk=data.get("overall_risk", "UNKNOWN"),
            detailed_analysis=data.get("detailed_analysis", ""),
            model_used=self.model,
        )

    def ask(self, question: str, results: List, domain: str) -> str:
        context = self._build_context(results, domain)
        prompt = f"Scan data:\n{context}\n\nQuestion: {question}"
        system = "You are a cybersecurity expert. Answer clearly and concisely based on the provided scan data."
        return self._chat(prompt, system)
