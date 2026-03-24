"""Tier 2: Iterative Refinement Engine.

Loop (max K iterations):
  Stage 1 – Generate PoC via LLM + grounding context
  Stage 2 – Static analysis gate (AST validation)
  Stage 3 – Sandbox execution
  Stage 4 – Feedback synthesis → next iteration
"""
import logging
from typing import Dict, List
from langchain_openai import ChatOpenAI
from app.groundpoc.sandbox import DockerSandbox
from app.groundpoc.hallucination import static_analyze, classify_feedback
from app.models import PoCResult
from app import config

logger = logging.getLogger(__name__)

CWE_VULN_NAME = {
    "CWE-89":"SQL Injection",  "CWE-79":"Cross-Site Scripting (XSS)",
    "CWE-78":"OS Command Injection", "CWE-22":"Path Traversal",
    "CWE-90":"LDAP Injection", "CWE-643":"XPath Injection",
}

POC_PROMPT = """You are a security researcher writing a proof-of-concept exploit for a controlled lab environment.

## Target Environment
- Application: Java Servlet / Spring Boot application running on http://localhost:8080.
- Vulnerability: {cwe_id} — {vuln_type}
- Target Code (Java):
```java
{code_snippet}
```

## SecRAG Analysis
{secrag_analysis}

## Grounding Context (Java Vulnerability Patterns)
- Vulnerability patterns : {vuln_patterns}
- Validated PoC examples : {poc_examples}
- API constraints        : {api_constraints}

## Feedback from Previous Attempts
{feedback}

## Task
Write a MINIMAL, COMPLETE Python script (using `requests`) that:
1. Sends a malicious HTTP request to the Java application to trigger the vulnerability.
2. Demonstrates the {vuln_type} vulnerability is exploitable.
3. Prints "VULNERABILITY TRIGGERED: <evidence>" on success.

Output ONLY executable Python code. No markdown fences, no explanations."""


class IterativeRefinementEngine:
    def __init__(self, max_iterations: int = None, model_name: str = "gpt-4o"):
        self.max_iterations = max_iterations or config.MAX_POC_ITERATIONS
        self.sandbox = DockerSandbox()
        llm_cfg = config.get_llm_config()
        if llm_cfg["provider"] == "openai":
            self.llm = ChatOpenAI(model=model_name,
                                  temperature=config.POC_TEMPERATURE,
                                  max_tokens=2000,
                                  api_key=llm_cfg["api_key"])
        else:
            from langchain_ollama import ChatOllama
            base_url = llm_cfg["base_url"].replace("/api/chat", "").replace("/api/generate", "")
            self.llm = ChatOllama(base_url=base_url,
                                  model=llm_cfg["model"],
                                  temperature=config.POC_TEMPERATURE)

    async def generate_and_verify(
        self, cwe_id: str, code_snippet: str,
        grounding_ctx: Dict, secrag_analysis: str = ""
    ) -> PoCResult:
        vuln_type = CWE_VULN_NAME.get(cwe_id,"Unknown vulnerability")
        feedback_history: List[str] = []
        poc_code = ""

        for iteration in range(1, self.max_iterations + 1):
            # Stage 1: Generate
            poc_code = self._generate(cwe_id, vuln_type, code_snippet,
                                       grounding_ctx, secrag_analysis, feedback_history)

            # Stage 2: Static gate
            severe, htypes, hints = static_analyze(poc_code)
            if severe:
                feedback_history.append(
                    f"[iter {iteration}] STATIC FAIL ({', '.join(htypes)}): {hints}")
                continue

            # Stage 3: Execute
            exec_res = await self.sandbox.execute(poc_code, cwe_id)

            # Stage 4: Oracle
            if exec_res.get("vulnerability_triggered"):
                return PoCResult(
                    alert_id=f"{cwe_id}_{hash(code_snippet)%10000}",
                    poc_code=poc_code, success=True,
                    iterations=iteration,
                    execution_output=exec_res.get("output",""),
                    execution_trace=exec_res.get("trace",""),
                    feedback_history=feedback_history,
                    sandbox_evidence=exec_res)

            fb_types = classify_feedback({"warnings":htypes}, exec_res)
            feedback_history.append(
                f"[iter {iteration}] EXEC FAIL types={fb_types} "
                f"exit={exec_res.get('exit_code')} "
                f"output={exec_res.get('output','')[:300]}")

        return PoCResult(
            alert_id=f"{cwe_id}_{hash(code_snippet)%10000}",
            poc_code=poc_code, success=False,
            iterations=self.max_iterations,
            feedback_history=feedback_history)

    # ── LLM generation ────────────────────────────────
    def _generate(self, cwe_id, vuln_type, code,
                  ctx, secrag, feedback) -> str:
        prompt = POC_PROMPT.format(
            cwe_id=cwe_id, vuln_type=vuln_type,
            code_snippet=code[:2000],
            secrag_analysis=secrag[:500],
            vuln_patterns="; ".join(ctx.get("vulnerability_patterns",[])[:2])[:500],
            poc_examples="; ".join(ctx.get("poc_examples",[])[:1])[:500],
            api_constraints=ctx.get("api_constraints",""),
            feedback="\n".join(feedback[-3:]) if feedback else "(first attempt)",
        )
        try:
            resp = self.llm.invoke(prompt)
            text = resp.content if hasattr(resp,"content") else str(resp)
            return self._extract_code(text)
        except Exception as exc:
            logger.error("PoC generation failed: %s", exc)
            return "# generation failed"

    @staticmethod
    def _extract_code(text: str) -> str:
        if "```" in text:
            for block in text.split("```")[1:]:
                lines = block.strip().split("\n")
                if lines[0].strip().lower() in ("python","py","python3",""):
                    lines = lines[1:]
                code = "\n".join(lines).rstrip("`").strip()
                if code:
                    return code
        return text.strip()
