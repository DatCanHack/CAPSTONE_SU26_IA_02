"""Module 2: Adaptive Multi-Dimensional Query Formulation + RRF Fusion.

Generates three queries per SAST alert:
  q_code  – Source-sink code patterns
  q_cwe   – CWE class knowledge
  q_ctx   – Framework / library context

RRF fusion (c=60) merges ranked lists from all query types.
"""
from typing import List, Tuple
from langchain.schema import Document
from app.models import SASTAlert
from app import config

CWE_DESCRIPTIONS = {
    "CWE-89":  "SQL Injection improper neutralization special elements SQL command source sink taint",
    "CWE-79":  "Cross-Site Scripting XSS improper neutralization input web page generation output encoding",
    "CWE-78":  "OS Command Injection improper neutralization special elements OS command shell metacharacter",
    "CWE-22":  "Path Traversal improper limitation pathname restricted directory traversal sequences",
    "CWE-90":  "LDAP Injection improper neutralization special elements LDAP query metacharacters",
    "CWE-643": "XPath Injection improper neutralization data XPath expressions query logic",
}

FRAMEWORK_MARKERS = {
    "Spring":     ["@RequestMapping","@GetMapping","@PostMapping",
                   "@RequestParam","JdbcTemplate","ResponseBody","RestController"],
    "Hibernate":  ["@Entity","Session","HQL","Criteria","CriteriaBuilder"],
    "JDBC":       ["PreparedStatement","Statement","DriverManager","ResultSet"],
}


class AdaptiveQueryEngine:
    def formulate(self, alert: SASTAlert) -> List[Tuple[str,str]]:
        return [
            (self._code_query(alert.code_snippet), "code"),
            (self._cwe_query(alert.cwe_id, alert.message), "cwe"),
            (self._context_query(alert.code_snippet), "context"),
        ]

    def reformulate(self, alert: SASTAlert, angle: str="fix") -> List[Tuple[str,str]]:
        if angle == "fix":
            return [
                (f"fix pattern remediation safe coding {alert.cwe_id} {alert.message}", "fix"),
                (self._cwe_query(alert.cwe_id, alert.message), "cwe"),
                (self._context_query(alert.code_snippet), "context"),
            ]
        return [
            (self._cwe_query(alert.cwe_id, alert.message), "cwe"),
            (f"vulnerability root cause {alert.cwe_id} taint flow source sink", "cwe"),
            (self._context_query(alert.code_snippet), "context"),
        ]

    @staticmethod
    def _code_query(code: str) -> str:
        keywords = ("(","+","import","new ","return","query","execute",
                    "executeQuery","executeUpdate","getParameter","request.","response.",
                    "ProcessBuilder","Runtime","Statement","PreparedStatement")
        lines = code.strip().split("\n")
        relevant = [l.strip() for l in lines if any(k in l for k in keywords)]
        return " ".join(relevant[:10])

    @staticmethod
    def _cwe_query(cwe_id: str, message: str) -> str:
        desc = CWE_DESCRIPTIONS.get(cwe_id, message)
        return f"{cwe_id} {desc}"

    @staticmethod
    def _context_query(code: str) -> str:
        detected = [fw for fw,markers in FRAMEWORK_MARKERS.items()
                    if any(m in code for m in markers)]
        fw_str = ", ".join(detected) if detected else "generic"
        return f"Framework {fw_str} security safe usage patterns {code[:200]}"

    @staticmethod
    def reciprocal_rank_fusion(ranked_lists: List[List[Document]],
                                c: int = None) -> List[Document]:
        """RRF merge – Eq.1 in SecRAG paper."""
        c = c or config.RRF_CONSTANT
        scores: dict = {}
        for rlist in ranked_lists:
            for rank, doc in enumerate(rlist):
                key = id(doc)
                if key not in scores:
                    scores[key] = {"doc": doc, "score": 0.0}
                scores[key]["score"] += 1.0 / (rank + c)
        return [v["doc"] for v in sorted(
            scores.values(), key=lambda x: x["score"], reverse=True)]
