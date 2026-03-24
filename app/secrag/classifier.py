"""Module 5: Security-Context Augmented Generation with Chain-of-Thought.

Structured CoT across 4 dimensions → Verdict (TP/FP) + Confidence 0-1.
"""
import logging
from typing import List
from langchain.schema import Document
from langchain_openai import ChatOpenAI
from app.models import SASTAlert, ClassificationResult, Verdict
from app import config

logger = logging.getLogger(__name__)

COT_SYSTEM = (
    "You are a senior web security analyst specialising in SAST false positive triage. "
    "Analyse each alert methodically using the four-step reasoning chain. "
    "Pay extremely close attention to the FIX_CHECK step. Look for specific mitigations by vulnerability type:\\n"
    "- SQL Injection (CWE-89): Parameterized Queries (PreparedStatement), ORM (Hibernate/JPA), Input Validation.\\n"
    "- XSS (CWE-79): Context-aware Output Encoding (ESAPI, HtmlUtils), Content Security Policy (CSP).\\n"
    "- Path Traversal (CWE-22): Path normalization (Path.normalize(), FilenameUtils.getName()), validating against allow-list.\\n"
    "- Command Injection (CWE-78): Avoid Runtime.exec() string concatenation, use ProcessBuilder with list arguments, strict input validation (allow-list).\\n"
    "- LDAP Injection (CWE-90): LdapName/Rdn classes, proper LDAP filtering/encoding, framework helpers (Spring LdapQuery).\\n"
    "- XPath Injection (CWE-643): Parameterized XPath queries (XPathVariableResolver), pre-compiled expressions.\\n"
    "If ANY valid mitigation is present and safely implemented, the VERDICT MUST BE FALSE_POSITIVE. "
    "You MUST choose EXACTLY ONE: TRUE_POSITIVE or FALSE_POSITIVE. UNKNOWN is NOT allowed. If you are unsure, choose the one you lean towards and reflect your uncertainty in the CONFIDENCE score."
)

COT_TEMPLATE = """## Retrieved Vulnerability Knowledge
{context}

## Static Analysis Findings
- Is Tainted: {is_tainted}
- Taint Break Reason: {taint_break_reason}
- Source Type: {source_type}
- Sanitization: {sanitization}
- Static Confidence: {taint_confidence}

## SAST Alert Under Review
- **Full Source Code**:
```
{source_code}
```
- **Flagged Code** (lines {line_start}–{line_end}):
```
{code_snippet}
```
- **SAST Rule** : {rule_id}
- **CWE**       : {cwe_id}
- **Message**   : {message}

## Analysis Instructions
Reason step-by-step. For each step provide a CONCISE but complete assessment.

1. **Code Pattern Analysis**   – What does this code actually do? Identify source→sink data flow.
2. **CWE Match Assessment**    – Does the code exhibit the root-cause conditions for {cwe_id}?
3. **Fix Pattern Check**       – Are known mitigations already present (parameterised queries, output encoding, etc.)?
4. **Context Evaluation**      – Do framework/library safety mechanisms (Spring, Django ORM, etc.) apply?
5. **Verdict**                 – TRUE_POSITIVE or FALSE_POSITIVE (NO UNKNOWN ALLOWED)
6. **Confidence**              – 0.0–1.0

Respond in EXACTLY this format (one item per line, no extra text):
CODE_ANALYSIS: <your analysis>
CWE_MATCH: <your assessment>
FIX_CHECK: <your check>
CONTEXT_EVAL: <your evaluation>
VERDICT: <TRUE_POSITIVE or FALSE_POSITIVE>
CONFIDENCE: <float 0.0–1.0>"""


class SecRAGClassifier:
    def __init__(self, model_name: str = "gpt-4o", temperature: float = 0.1):
        llm_cfg = config.get_llm_config()
        if llm_cfg["provider"] == "openai":
            self.llm = ChatOpenAI(model=model_name, temperature=temperature,
                                  max_tokens=1500, api_key=llm_cfg["api_key"])
        else:
            from langchain_ollama import ChatOllama
            # Remove "base_url" if it contains full endpoint like /api/chat because ChatOllama expects host only
            base_url = llm_cfg["base_url"].replace("/api/chat", "").replace("/api/generate", "")
            self.llm = ChatOllama(base_url=base_url,
                                  model=llm_cfg["model"], temperature=temperature)

    def classify(self, alert: SASTAlert, docs: List[Document]) -> ClassificationResult:
        context = self._format_context(docs)
        source_code = alert.source_code or alert.code_snippet

        # Run Static Taint Analysis
        try:
            from app.secrag.taint_analyzer import analyze_taint_flow
            taint_result = analyze_taint_flow(source_code, alert.cwe_id, analysis_depth=3)
        except ImportError:
            taint_result = {"is_tainted": "Unknown", "taint_break_reason": "Analyzer unavailable", "source_type": "Unknown", "sanitization": "Unknown", "confidence": "Unknown"}
            logger.warning("taint_analyzer module not found. Static analysis skipped.")

        prompt  = COT_TEMPLATE.format(
            context=context,
            is_tainted=taint_result.get("is_tainted"),
            taint_break_reason=taint_result.get("taint_break_reason"),
            source_type=taint_result.get("source_type"),
            sanitization=taint_result.get("sanitization"),
            taint_confidence=taint_result.get("confidence"),
            source_code=source_code[:3000],
            code_snippet=alert.code_snippet[:2000],
            line_start=alert.line_start,
            line_end=alert.line_end,
            rule_id=alert.rule_id, cwe_id=alert.cwe_id, message=alert.message)
        messages = [{"role":"system","content":COT_SYSTEM},
                    {"role":"user",  "content":prompt}]
        try:
            resp = self.llm.invoke(messages)
            text = resp.content if hasattr(resp,"content") else str(resp)
            return self._parse(alert, text)
        except Exception as exc:
            logger.error("LLM classification failed: %s", exc)
            return ClassificationResult(alert=alert, verdict=Verdict.FALSE_POSITIVE,
                                        reasoning=str(exc))

    @staticmethod
    def _format_context(docs: List[Document]) -> str:
        buckets: dict = {}
        for doc in docs:
            dim = doc.metadata.get("dimension","vulnerability")
            buckets.setdefault(dim,[]).append(doc.page_content)
        parts = []
        for dim, texts in buckets.items():
            parts.append(f"### {dim.title()} Knowledge")
            parts.extend(texts[:2])
        return "\n\n".join(parts) if parts else "(no knowledge retrieved — using internal knowledge)"

    @staticmethod
    def _parse(alert: SASTAlert, text: str) -> ClassificationResult:
        import re
        fields = {}
        keys = ["CODE_ANALYSIS", "CWE_MATCH", "FIX_CHECK", "CONTEXT_EVAL", "VERDICT", "CONFIDENCE"]

        # Allow headings like "## CODE ANALYSIS" by accepting underscores, spaces, or dashes interchangeably.
        key_patterns = {k: k.replace("_", r"[\s_-]+") for k in keys}
        combined = "|".join(f"(?:{pat})" for pat in key_patterns.values())

        for key in keys:
            pattern = rf"(?is)(?:#|\*)*\s*{key_patterns[key]}\s*(?:#|\*|:)*\s*\n*(.*?)(?=(?:#|\*)*\s*(?:{combined})\s*(?:#|\*|:)*\s*\n*|\Z)"
            match = re.search(pattern, text)
            fields[key] = match.group(1).strip() if match else ""
                
        verdict_str = fields.get("VERDICT", "FALSE_POSITIVE").upper().strip()
        # Clean up verdict (sometimes LLM says "FALSE_POSITIVE (Confidence 0.9)" or similar)
        if "TRUE_POSITIVE" in verdict_str or "TRUE POSITIVE" in verdict_str:
            verdict_str = "TRUE_POSITIVE"
        elif "FALSE_POSITIVE" in verdict_str or "FALSE POSITIVE" in verdict_str:
            verdict_str = "FALSE_POSITIVE"
        else:
            verdict_str = "FALSE_POSITIVE"
            
        try:
            verdict = Verdict(verdict_str)
        except ValueError:
            verdict = Verdict.FALSE_POSITIVE
            
        try:
            # Handle cases where confidence is "0.95" or "**0.95**"
            conf_str = re.sub(r'[^\d.]', '', fields.get("CONFIDENCE", "0.5"))
            confidence = float(conf_str) if conf_str else 0.5
        except (ValueError, TypeError):
            confidence = 0.5
            
        return ClassificationResult(
            alert=alert,
            verdict=verdict,
            confidence=max(0.0, min(1.0, confidence)),
            reasoning=text,
            code_analysis=fields.get("CODE_ANALYSIS",""),
            cwe_match=fields.get("CWE_MATCH",""),
            fix_check=fields.get("FIX_CHECK",""),
            context_eval=fields.get("CONTEXT_EVAL",""),
        )
