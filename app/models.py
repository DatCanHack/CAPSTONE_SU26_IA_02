"""Pydantic data models for VulnGuard."""
from __future__ import annotations
from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from enum import Enum
from datetime import datetime
import uuid


class Verdict(str, Enum):
    TRUE_POSITIVE  = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    UNKNOWN        = "UNKNOWN"


class HallucinationType(str, Enum):
    NAMING                  = "naming"
    RESOURCE                = "resource"
    LOGIC                   = "logic"
    KNOWLEDGE_CONFLICT      = "knowledge_conflict"
    EXPLOIT_LOGIC           = "exploit_logic"
    PAYLOAD_CONSTRUCTION    = "payload_construction"
    VULNERABILITY_TRIGGERING = "vulnerability_triggering"


class SASTAlert(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    rule_id: str = ""
    cwe_id: str = ""
    message: str = ""
    severity: str = "WARNING"
    file_path: str = ""
    line_start: int = 0
    line_end: int = 0
    code_snippet: str = ""
    source_code: str = ""
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ClassificationResult(BaseModel):
    alert: SASTAlert
    verdict: Verdict = Verdict.FALSE_POSITIVE
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    reasoning: str = ""
    code_analysis: str = ""
    cwe_match: str = ""
    fix_check: str = ""
    context_eval: str = ""
    retrieval_action: str = ""
    corrective_iterations: int = 0


class PoCResult(BaseModel):
    alert_id: str = ""
    poc_code: str = ""
    success: bool = False
    iterations: int = 0
    execution_output: str = ""
    execution_trace: str = ""
    hallucinations_detected: List[str] = Field(default_factory=list)
    feedback_history: List[str] = Field(default_factory=list)
    sandbox_evidence: Dict[str, Any] = Field(default_factory=dict)


class RoutingDecision(BaseModel):
    auto_confirmed_tp: List[ClassificationResult] = Field(default_factory=list)
    needs_verification: List[ClassificationResult] = Field(default_factory=list)
    needs_manual: List[ClassificationResult] = Field(default_factory=list)
    false_positives: List[ClassificationResult] = Field(default_factory=list)


class Finding(BaseModel):
    classification: ClassificationResult
    poc_verification: Optional[PoCResult] = None
    status: str = "classified"


class VulnGuardReport(BaseModel):
    scan_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    language: str = "java"
    total_alerts: int = 0
    true_positives: int = 0
    false_positives: int = 0
    verified_exploitable: int = 0
    needs_manual_review: int = 0
    findings: List[Finding] = Field(default_factory=list)


class ScanRequest(BaseModel):
    code: str
    language: str = "java"
    run_poc: bool = True


class ScanResponse(BaseModel):
    report: VulnGuardReport
    raw_alerts: List[SASTAlert] = Field(default_factory=list)
