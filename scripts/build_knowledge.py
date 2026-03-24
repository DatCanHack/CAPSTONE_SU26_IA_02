#!/usr/bin/env python3
"""Build FAISS indices and ChromaDB collections from knowledge JSON files."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.secrag.knowledge_base import CWEKnowledgeBase
from app.groundpoc.rag_module import SecurityRAG


def main():
    print("=" * 60)
    print("VulnGuard -- Knowledge Base Builder")
    print("=" * 60)

    # ── 1. FAISS (SecRAG) ─────────────────────────────────
    print("\n[1/3] Building FAISS indices for SecRAG ...")
    kb = CWEKnowledgeBase()
    kb.build()
    kb.save()
    print(f"  CWEs indexed : {list(kb.per_cwe.keys())}")
    print(f"  Unified index: {'built' if kb.unified else 'empty'}")

    # ── 2. ChromaDB (GroundPoC) ────────────────────────────
    print("\n[2/3] Populating ChromaDB for GroundPoC ...")
    rag = SecurityRAG()

    patterns = {
        "CWE-89": ("SQL Injection pattern: user input concatenated into SQL query string "
                   "without parameterization. Source: HTTP parameter. Sink: SQL execution "
                   "(Statement.execute, cursor.execute). Exploit: inject SQL syntax to "
                   "modify query logic, extract data, or bypass authentication."),
        "CWE-79": ("Cross-Site Scripting pattern: user input echoed in HTML response without "
                   "output encoding. Source: HTTP parameter. Sink: response writer, innerHTML. "
                   "Exploit: inject JavaScript that executes in victim browser context."),
        "CWE-78": ("OS Command Injection pattern: user input passed to shell command without "
                   "sanitization. Source: HTTP parameter. Sink: subprocess.call shell=True, "
                   "os.system(). Exploit: inject shell metacharacters to execute arbitrary commands."),
        "CWE-22": ("Path Traversal pattern: user input used to construct file paths without "
                   "canonicalization. Source: HTTP parameter. Sink: File constructor, FileInputStream. "
                   "Exploit: use dot-dot-slash sequences to access files outside intended directory."),
    }
    for cwe, pattern in patterns.items():
        rag.add_vulnerability_pattern(f"vuln_{cwe}", pattern, cwe)
    print(f"  {len(patterns)} vulnerability patterns added")

    poc_examples = {
        "CWE-89": """# SQL Injection PoC
import requests
target = "http://localhost:8080/app/search"
payload = "' OR '1'='1' -- "
r = requests.get(target, params={"name": payload})
if r.status_code == 200 and "admin" in r.text.lower():
    print("VULNERABILITY TRIGGERED: SQL injection successful")
""",
        "CWE-79": """# Reflected XSS PoC
import requests
target = "http://localhost:8080/app/search"
payload = '<script>alert("XSS")</script>'
r = requests.get(target, params={"q": payload})
if payload in r.text:
    print("VULNERABILITY TRIGGERED: XSS payload reflected unencoded")
""",
        "CWE-78": """# Command Injection PoC
import requests
target = "http://localhost:5000/ping"
payload = "127.0.0.1; echo PWNED"
r = requests.get(target, params={"host": payload})
if "PWNED" in r.text:
    print("VULNERABILITY TRIGGERED: command injection successful")
""",
        "CWE-22": """# Path Traversal PoC
import requests
target = "http://localhost:8080/app/download"
payload = "../../../etc/passwd"
r = requests.get(target, params={"file": payload})
if "root:" in r.text:
    print("VULNERABILITY TRIGGERED: path traversal read /etc/passwd")
""",
    }
    for cwe, code in poc_examples.items():
        rag.add_poc_example(f"poc_{cwe}", code, cwe)
    print(f"  {len(poc_examples)} PoC examples added")

    # ── 3. Verify ─────────────────────────────────────────
    print("\n[3/3] Verifying FAISS indices ...")
    kb2 = CWEKnowledgeBase()
    kb2.load()
    for cwe in kb2.per_cwe:
        docs = kb2.retrieve("SQL injection string concatenation", cwe, k=3)
        print(f"  {cwe}: {len(docs)} docs retrieved")

    print("\n" + "=" * 60)
    print("Knowledge base build complete!")
    print("=" * 60)


if __name__ == "__main__":
    main()
