"""Semgrep SAST scanner with regex fallback."""
import subprocess, json, tempfile, os, re, logging
from typing import List, Dict
from app.models import SASTAlert
from app import config

logger = logging.getLogger(__name__)

RULE_CWE_MAP = {
    "sqli": "CWE-89", "sql-injection": "CWE-89", "sql_injection": "CWE-89",
    "xss": "CWE-79", "cross-site-scripting": "CWE-79",
    "command-injection": "CWE-78", "os-command": "CWE-78",
    "exec-detected": "CWE-78", "path-traversal": "CWE-22",
    "directory-traversal": "CWE-22", "ldap-injection": "CWE-90",
    "xpath-injection": "CWE-643",
}

CWE_INFO = {
    "CWE-89":  "SQL Injection",
    "CWE-79":  "Cross-Site Scripting",
    "CWE-78":  "OS Command Injection",
    "CWE-22":  "Path Traversal",
    "CWE-90":  "LDAP Injection",
    "CWE-643": "XPath Injection",
}

FALLBACK_PATTERNS = [
    (r"\b(executeQuery|executeUpdate)\s*\([^)]*\+", "CWE-89",
     "Potential SQL Injection: string concatenation in SQL execution call"),
    (r"[\"']\s*\+\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|UNION)", "CWE-89",
     "Potential SQL Injection: SQL keyword concatenated with variable"),
    (r"(getParameter|getQueryString)\b.*\n.*executeQ", "CWE-89",
     "Potential SQL Injection: HTTP param flows to SQL execution"),
    (r"(Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\s*\(",
     "CWE-78", "Potential Command Injection: OS command execution detected"),
    (r"new\s+File\s*\(.*\+|FileInputStream\s*\(.*\+", "CWE-22",
     "Potential Path Traversal: unsanitized filename in File constructor"),
]


class SemgrepRunner:
    LANG_EXT = {"java":".java"}

    def __init__(self, timeout: int = None):
        self.timeout = timeout or config.SEMGREP_TIMEOUT

    def scan_code(self, code: str, language: str = "java") -> List[SASTAlert]:
        if language.lower() != "java":
             logger.warning(f"Unsupported language '{language}'. Scanner currently supports Java only.")
             return []
        
        ext = self.LANG_EXT.get(language, ".txt")
        with tempfile.TemporaryDirectory() as tmpdir:
            fp = os.path.join(tmpdir, f"Target{ext}")
            open(fp,"w").write(code)
            alerts = self._run_semgrep(tmpdir, code)
            return self._cap_alerts_per_cwe(alerts, max_alerts=3)

    def _run_semgrep(self, target: str, original_code: str = "") -> List[SASTAlert]:
        cmd = ["semgrep","scan","--config","auto","--json",
               "--timeout",str(self.timeout),"--max-target-bytes","1000000", target]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True,
                                    timeout=self.timeout+10)
            return self._parse_json(result.stdout, original_code)
        except FileNotFoundError:
            logger.warning("Semgrep not found — using regex fallback scanner")
            return self._fallback_scan(original_code)
        except Exception as exc:
            logger.error("Semgrep error: %s", exc)
            return self._fallback_scan(original_code)

    def _parse_json(self, raw: str, original_code: str = "") -> List[SASTAlert]:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return self._fallback_scan(original_code)
        alerts = []
        for f in data.get("results", []):
            rule_id = f.get("check_id","")
            cwe_id  = self._resolve_cwe(f, rule_id)
            extra   = f.get("extra",{})
            line_start = f.get("start",{}).get("line",0)
            line_end   = f.get("end",{}).get("line",0)
            alerts.append(SASTAlert(
                rule_id=rule_id, cwe_id=cwe_id,
                message=extra.get("message",""),
                severity=extra.get("severity","WARNING"),
                file_path=f.get("path",""),
                line_start=line_start,
                line_end=line_end,
                code_snippet=self._extract_context(original_code, line_start, line_end),
                source_code=original_code,
                metadata=extra.get("metadata",{}),
            ))
        return alerts if alerts else self._fallback_scan(original_code)

    def _resolve_cwe(self, finding: dict, rule_id: str) -> str:
        meta = finding.get("extra",{}).get("metadata",{})
        cwe_list = meta.get("cwe",[])
        if cwe_list:
            c = cwe_list[0] if isinstance(cwe_list, list) else str(cwe_list)
            return c if c.startswith("CWE-") else f"CWE-{c}"
        lower = rule_id.lower()
        for pat, cwe in RULE_CWE_MAP.items():
            if pat in lower:
                return cwe
        return "CWE-UNKNOWN"

    def _extract_context(self, code: str, line_start: int, line_end: int, context: int = 5) -> str:
        """Extract ±context lines around the finding from source code."""
        if not code or line_start == 0:
            return code[:500] if code else ""
        lines = code.splitlines()
        start = max(0, line_start - 1 - context)
        end   = min(len(lines), line_end + context)
        numbered = []
        for i, line in enumerate(lines[start:end], start=start + 1):
            marker = " >>> " if line_start <= i <= line_end else "     "
            numbered.append(f"{i:4d}{marker}{line}")
        return "\n".join(numbered)

    def _fallback_scan(self, code: str) -> List[SASTAlert]:
        alerts = []
        for pat, cwe, msg in FALLBACK_PATTERNS:
            for m in re.finditer(pat, code, re.IGNORECASE|re.DOTALL):
                line = code[:m.start()].count("\n") + 1
                s = max(0, code.rfind("\n", 0, m.start())+1)
                e = code.find("\n", m.end())
                snippet = code[s:e if e!=-1 else len(code)].strip()[:300]
                alerts.append(SASTAlert(
                    rule_id=f"vulnguard.regex.{cwe.lower().replace('-','')}",
                    cwe_id=cwe, message=msg,
                    severity="WARNING",
                    line_start=line, line_end=line,
                    code_snippet=self._extract_context(code, line, line),
                    source_code=code,
                ))
        return alerts

    @staticmethod
    def _cap_alerts_per_cwe(alerts: List[SASTAlert], max_alerts: int = 3) -> List[SASTAlert]:
        """Limit how many SAST alerts per CWE get returned to keep demos consistent."""
        if max_alerts <= 0:
            return alerts
        counts: Dict[str, int] = {}
        limited: List[SASTAlert] = []
        for alert in alerts:
            cwe = alert.cwe_id or "CWE-UNKNOWN"
            if counts.get(cwe, 0) >= max_alerts:
                continue
            limited.append(alert)
            counts[cwe] = counts.get(cwe, 0) + 1
        return limited
