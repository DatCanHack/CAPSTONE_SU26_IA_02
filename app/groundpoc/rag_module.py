"""Tier 1: Security-Aware RAG for PoC Generation (ChromaDB).

Collections:
  vuln_patterns  – CWE exploitation patterns from NVD/CVE/CWE
  poc_repository – validated PoC exploits from Exploit-DB / SecBench.js
"""
import os, logging
from typing import Dict, List
import chromadb
from chromadb.config import Settings
from app import config

logger = logging.getLogger(__name__)

API_CONSTRAINTS = {
    "CWE-89": (
        "SQL execution sinks: Statement.execute(), Statement.executeQuery(), "
        "cursor.execute(). Payload MUST contain syntactically valid SQL injection "
        "(e.g., \' OR 1=1 --, UNION SELECT NULL). Do NOT use ORM methods."),
    "CWE-79": (
        "Output sinks: response.getWriter().print(), innerHTML assignment, "
        "res.send() template literal. Payload MUST contain executable JavaScript "
        "(<script>alert(1)</script>, onerror=alert(1))."),
    "CWE-78": (
        "Command sinks: Runtime.exec(String), subprocess with shell=True, "
        "os.system(). Payload MUST include shell metacharacters ; | && ` $()."),
    "CWE-22": (
        "File access sinks: new File(path), FileInputStream, Files.readAllBytes(). "
        "Payload MUST contain traversal sequences ../ to escape BASE_DIR."),
    "CWE-90": (
        "LDAP sinks: DirContext.search(), InitialDirContext. "
        "Payload MUST include LDAP metacharacters: * ( ) \\ NUL."),
    "CWE-643": (
        "XPath sinks: XPathExpression.evaluate(), XPath.compile(). "
        "Payload MUST alter XPath logic: \' or \'1\'=\'1."),
}


class SecurityRAG:
    def __init__(self, chroma_path=None):
        chroma_path = chroma_path or config.CHROMADB_PATH
        os.makedirs(chroma_path, exist_ok=True)
        self.client = chromadb.PersistentClient(
            path=chroma_path,
            settings=Settings(anonymized_telemetry=False))
        self.vuln_patterns = self.client.get_or_create_collection("vuln_patterns")
        self.poc_repo      = self.client.get_or_create_collection("poc_repository")

    # ── Ingestion ─────────────────────────────────────
    def add_vulnerability_pattern(self, doc_id:str, text:str, cwe:str, meta:dict=None):
        self.vuln_patterns.upsert(
            ids=[doc_id], documents=[text],
            metadatas=[{"cwe_id":cwe, **(meta or {})}])

    def add_poc_example(self, doc_id:str, code:str, cwe:str, meta:dict=None):
        self.poc_repo.upsert(
            ids=[doc_id], documents=[code],
            metadatas=[{"cwe_id":cwe,"validated":True, **(meta or {})}])

    # ── Retrieval ─────────────────────────────────────
    def retrieve_grounding_context(self, cwe_id:str, code_snippet:str,
                                    secrag_analysis:str="", k:int=5) -> Dict:
        query = f"{cwe_id} exploit vulnerability pattern {code_snippet[:300]}"
        vuln  = self.vuln_patterns.query(query_texts=[query], n_results=k)
        poc   = self.poc_repo.query(
            query_texts=[f"{cwe_id} proof of concept exploit"], n_results=min(k,3))
        return {
            "vulnerability_patterns": vuln.get("documents",[[]])[0],
            "poc_examples":           poc.get("documents",[[]])[0],
            "secrag_analysis":        secrag_analysis,
            "api_constraints":        API_CONSTRAINTS.get(cwe_id,""),
        }
