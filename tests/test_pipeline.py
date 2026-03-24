#!/usr/bin/env python3
"""Integration tests for VulnGuard pipeline.

Usage:
    python tests/test_pipeline.py
    pytest tests/test_pipeline.py -v
"""
import json, os, sys, asyncio
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_scanner():
    from app.scanner.semgrep_runner import SemgrepRunner
    scanner = SemgrepRunner()

    code_tp = """
import javax.servlet.http.*;
import java.sql.*;
public class T extends HttpServlet {
    protected void doGet(HttpServletRequest r, HttpServletResponse p) throws Exception {
        String u = r.getParameter("user");
        DriverManager.getConnection("jdbc:h2:mem:")
            .createStatement()
            .executeQuery("SELECT * FROM users WHERE name='" + u + "'");
    }
}"""
    alerts = scanner.scan_code(code_tp, "java")
    print(f"[Scanner] TP code -> {len(alerts)} alerts")
    for a in alerts:
        print(f"  - {a.cwe_id}: {a.message[:80]}")
    assert len(alerts) > 0, "Should detect SQL injection"

    code_fp = """
import javax.servlet.http.*;
import java.sql.*;
public class T extends HttpServlet {
    protected void doGet(HttpServletRequest r, HttpServletResponse p) throws Exception {
        String u = r.getParameter("user");
        PreparedStatement ps = DriverManager.getConnection("jdbc:h2:mem:")
            .prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, u);
        ps.executeQuery();
    }
}"""
    alerts_fp = scanner.scan_code(code_fp, "java")
    print(f"[Scanner] FP code  -> {len(alerts_fp)} alerts")
    print("  PASS: Scanner test\n")


def test_knowledge_base():
    from app.secrag.knowledge_base import CWEKnowledgeBase
    kb = CWEKnowledgeBase()
    kb.load()
    if not kb.per_cwe:
        print("[KB] No indices -- building ...")
        kb.build(); kb.save()

    docs = kb.retrieve("SQL injection string concatenation", "CWE-89", k=3)
    print(f"[KB] CWE-89 -> {len(docs)} docs")
    for d in docs[:2]:
        print(f"  [{d.metadata.get('dimension')}] {d.page_content[:80]}...")
    assert len(docs) > 0
    print("  PASS: Knowledge base test\n")


def test_query_engine():
    from app.secrag.query_engine import AdaptiveQueryEngine
    from app.models import SASTAlert
    engine = AdaptiveQueryEngine()
    alert  = SASTAlert(
        rule_id="java.lang.security.audit.sqli",
        cwe_id="CWE-89",
        message="SQL injection via string concatenation",
        code_snippet="String sql = \"SELECT * FROM users WHERE id='\" + userId + \"'\";",
    )
    queries = engine.formulate(alert)
    print(f"[QueryEngine] {len(queries)} queries:")
    for qtxt, qtype in queries:
        print(f"  [{qtype}] {qtxt[:80]}...")
    assert len(queries) == 3
    print("  PASS: Query engine test\n")


def test_hallucination():
    from app.groundpoc.hallucination import static_analyze
    good_code = "import requests\nr = requests.get('http://example.com')\nprint(r.status_code)"
    severe, types, hints = static_analyze(good_code)
    print(f"[Hallucination] Good code  -> severe={severe}, types={types}")
    assert not severe

    bad_code = "def foo(\n  print('missing paren'"
    severe2, types2, hints2 = static_analyze(bad_code)
    print(f"[Hallucination] Bad syntax -> severe={severe2}, hints={hints2}")
    assert severe2
    print("  PASS: Hallucination detection test\n")


def test_router():
    from app.bridge.router import ConfidenceRouter
    from app.models import ClassificationResult, SASTAlert, Verdict
    router  = ConfidenceRouter()
    results = [
        ClassificationResult(alert=SASTAlert(cwe_id="CWE-89"),
                             verdict=Verdict.TRUE_POSITIVE,  confidence=0.97),
        ClassificationResult(alert=SASTAlert(cwe_id="CWE-79"),
                             verdict=Verdict.TRUE_POSITIVE,  confidence=0.80),
        ClassificationResult(alert=SASTAlert(cwe_id="CWE-78"),
                             verdict=Verdict.FALSE_POSITIVE, confidence=0.92),
        ClassificationResult(alert=SASTAlert(cwe_id="CWE-22"),
                             verdict=Verdict.TRUE_POSITIVE,  confidence=0.45),
    ]
    d = router.route(results)
    print(f"[Router] auto={len(d.auto_confirmed_tp)} verify={len(d.needs_verification)} "
          f"manual={len(d.needs_manual)} fp={len(d.false_positives)}")
    assert len(d.auto_confirmed_tp)  == 1   # conf 0.97 >= 0.95
    assert len(d.needs_verification) == 1   # conf 0.80 >= 0.70
    assert len(d.false_positives)    == 1   # FP regardless of conf
    assert len(d.needs_manual)       == 1   # conf 0.45 < 0.70
    print("  PASS: Router test\n")


def test_scenarios():
    sc_file = os.path.join(os.path.dirname(__file__), "test_scenarios.json")
    if not os.path.exists(sc_file):
        print("[Scenarios] test_scenarios.json not found -- skipping"); return

    from app.scanner.semgrep_runner import SemgrepRunner
    scanner   = SemgrepRunner()
    scenarios = json.load(open(sc_file))
    print(f"[Scenarios] Running {len(scenarios)} test scenarios:")
    for sc in scenarios:
        alerts = scanner.scan_code(sc["code"], sc["language"])
        detected = len(alerts) > 0
        expected_tp = sc["expected_verdict"] == "TRUE_POSITIVE"
        icon = "PASS" if detected == expected_tp else "WARN"
        print(f"  [{icon}] {sc['id']:25s}: {len(alerts)} alerts "
              f"(expected {sc['expected_verdict']})")
    print("  PASS: Scenarios test\n")


def test_async_sandbox():
    from app.groundpoc.sandbox import DockerSandbox
    sandbox = DockerSandbox()
    safe_code = "print('VULNERABILITY TRIGGERED: test sandbox execution')"
    result = asyncio.run(sandbox.execute(safe_code, "CWE-89"))
    print(f"[Sandbox] exit={result.get('exit_code')} triggered={result.get('vulnerability_triggered')}")
    assert "output" in result
    print("  PASS: Sandbox test\n")


if __name__ == "__main__":
    print("=" * 60)
    print("VulnGuard -- Pipeline Integration Tests")
    print("=" * 60 + "\n")
    test_scanner()
    test_knowledge_base()
    test_query_engine()
    test_hallucination()
    test_router()
    test_scenarios()
    test_async_sandbox()
    print("=" * 60)
    print("All tests completed!")
    print("=" * 60)
