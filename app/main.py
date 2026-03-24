"""VulnGuard FastAPI Backend.

Endpoints:
  GET  /api/v1/health            – health check
  POST /api/v1/scan              – SAST scan only (Semgrep)
  POST /api/v1/classify          – SecRAG classification
  POST /api/v1/verify            – GroundPoC verification
  POST /api/v1/full-pipeline     – end-to-end pipeline
"""
import logging, uuid
from typing import List

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import config
from app.models import (SASTAlert, ScanRequest, ScanResponse,
                        ClassificationResult, VulnGuardReport, Finding)
from app.scanner.semgrep_runner import SemgrepRunner
from app.secrag.knowledge_base import CWEKnowledgeBase
from app.secrag.retriever import HybridRetriever
from app.secrag.corrective import CorrectiveEvaluator
from app.secrag.classifier import SecRAGClassifier
from app.groundpoc.rag_module import SecurityRAG
from app.groundpoc.refinement import IterativeRefinementEngine
from app.bridge.router import ConfidenceRouter
from app.bridge.context_builder import build_poc_context

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s")
logger = logging.getLogger(__name__)

# Suppress noisy Posthog telemetry error from chromadb
logging.getLogger("chromadb.telemetry.product.posthog").setLevel(logging.CRITICAL)

app = FastAPI(title="VulnGuard API",
              description="SecRAG + GroundPoC – Web Vulnerability Detection",
              version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["*"], allow_headers=["*"])

# ── Singletons ────────────────────────────────────────
scanner       = SemgrepRunner()
kb            = CWEKnowledgeBase()
retriever:    HybridRetriever           = None
corrective:   CorrectiveEvaluator       = None
classifier:   SecRAGClassifier          = None
sec_rag:      SecurityRAG               = None
poc_engine:   IterativeRefinementEngine = None
bridge_router = ConfidenceRouter()


@app.on_event("startup")
async def startup():
    global retriever, corrective, classifier, sec_rag, poc_engine
    logger.info("Loading FAISS indices …")
    kb.load()
    if not kb.per_cwe and not kb.unified:
        logger.warning("No FAISS indices – building from knowledge directory …")
        kb.build(); kb.save()
    retriever  = HybridRetriever(kb)
    corrective = CorrectiveEvaluator()
    classifier = SecRAGClassifier()
    sec_rag    = SecurityRAG()
    poc_engine = IterativeRefinementEngine()
    logger.info("VulnGuard API ready  (CWEs indexed: %s)", list(kb.per_cwe.keys()))


# ── Health ────────────────────────────────────────────
@app.get("/api/v1/health")
async def health():
    return {"status":"ok",
            "kb_loaded":  bool(kb.per_cwe or kb.unified),
            "cwes_indexed": list(kb.per_cwe.keys())}


# ── Stage 0: SAST scan ────────────────────────────────
@app.post("/api/v1/scan")
async def scan_only(req: ScanRequest):
    alerts = scanner.scan_code(req.code, req.language)
    return {"alerts_count": len(alerts),
            "alerts": [a.model_dump() for a in alerts]}


# ── Stage 1: SecRAG classify ──────────────────────────
@app.post("/api/v1/classify")
async def classify(alerts: List[SASTAlert]):
    results: List[ClassificationResult] = []
    for alert in alerts:
        docs            = retriever.retrieve(alert)
        refined, action, iters = corrective.evaluate_and_refine(
            alert, docs, retriever)
        cls             = classifier.classify(alert, refined)
        cls.retrieval_action       = action
        cls.corrective_iterations  = iters
        results.append(cls)
    routed = bridge_router.route(results)
    return {
        "total":   len(results),
        "routing": {
            "auto_confirmed_tp": len(routed.auto_confirmed_tp),
            "needs_verification": len(routed.needs_verification),
            "needs_manual":       len(routed.needs_manual),
            "false_positives":    len(routed.false_positives),
        },
        "results": [r.model_dump() for r in results],
    }


# ── Stage 2: GroundPoC verify ─────────────────────────
@app.post("/api/v1/verify")
async def verify(alert: SASTAlert, secrag_analysis: str = ""):
    ctx = sec_rag.retrieve_grounding_context(
        alert.cwe_id, alert.code_snippet, secrag_analysis)
    result = await poc_engine.generate_and_verify(
        alert.cwe_id, alert.code_snippet, ctx, secrag_analysis)
    return result.model_dump()


# ── Full pipeline ─────────────────────────────────────
@app.post("/api/v1/full-pipeline", response_model=ScanResponse)
async def full_pipeline(req: ScanRequest):
    scan_id = str(uuid.uuid4())[:8]

    # Stage 0
    alerts = scanner.scan_code(req.code, req.language)
    if not alerts:
        return ScanResponse(
            report=VulnGuardReport(scan_id=scan_id, language=req.language),
            raw_alerts=[])

    # Stage 1 – SecRAG
    classifications: List[ClassificationResult] = []
    for alert in alerts:
        docs            = retriever.retrieve(alert)
        refined, action, iters = corrective.evaluate_and_refine(
            alert, docs, retriever)
        cls             = classifier.classify(alert, refined)
        cls.retrieval_action       = action
        cls.corrective_iterations  = iters
        classifications.append(cls)

    routed = bridge_router.route(classifications)

    # Stage 2 – GroundPoC
    findings: List[Finding] = []
    verified_count = 0

    for cls_r in routed.auto_confirmed_tp:
        findings.append(Finding(classification=cls_r, status="auto_confirmed"))

    if req.run_poc:
        for cls_r in routed.needs_verification:
            ctx        = sec_rag.retrieve_grounding_context(
                cls_r.alert.cwe_id, cls_r.alert.code_snippet,
                build_poc_context(cls_r))
            poc_result = await poc_engine.generate_and_verify(
                cls_r.alert.cwe_id, cls_r.alert.code_snippet,
                ctx, build_poc_context(cls_r))
            if poc_result.success:
                verified_count += 1
            findings.append(Finding(
                classification=cls_r, poc_verification=poc_result,
                status="verified" if poc_result.success else "unverified"))
    else:
        for cls_r in routed.needs_verification:
            findings.append(Finding(classification=cls_r,
                                    status="pending_verification"))

    for cls_r in routed.false_positives:
        findings.append(Finding(classification=cls_r, status="false_positive"))

    for cls_r in routed.needs_manual:
        findings.append(Finding(classification=cls_r, status="needs_manual"))

    report = VulnGuardReport(
        scan_id=scan_id, language=req.language,
        total_alerts=len(alerts),
        true_positives=len(routed.auto_confirmed_tp)+len(routed.needs_verification),
        false_positives=len(routed.false_positives),
        verified_exploitable=verified_count+len(routed.auto_confirmed_tp),
        needs_manual_review=len(routed.needs_manual),
        findings=findings)
    return ScanResponse(report=report, raw_alerts=alerts)
