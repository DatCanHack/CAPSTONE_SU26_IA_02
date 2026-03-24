"""Build enriched context string from SecRAG output for GroundPoC."""
from app.models import ClassificationResult


def build_poc_context(cls: ClassificationResult) -> str:
    parts = [
        f"CWE: {cls.alert.cwe_id}",
        f"Verdict: {cls.verdict.value} (confidence={cls.confidence:.2f})",
    ]
    if cls.code_analysis: parts.append(f"Code Analysis: {cls.code_analysis}")
    if cls.cwe_match:     parts.append(f"CWE Match: {cls.cwe_match}")
    if cls.fix_check:     parts.append(f"Fix Check: {cls.fix_check}")
    if cls.context_eval:  parts.append(f"Context: {cls.context_eval}")
    return "\n".join(parts)
