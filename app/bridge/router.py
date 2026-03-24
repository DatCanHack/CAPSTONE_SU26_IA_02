"""Confidence-Based Router between SecRAG and GroundPoC.

Thresholds (default):
  ≥ 0.95  → auto_confirmed_tp   (skip PoC – high confidence TP)
  ≥ 0.70  → needs_verification  (send to GroundPoC)
  ≥ 0.50  → needs_manual        (low-confidence, flag for human)
  FP      → false_positives     (regardless of confidence)
"""
from typing import List
from app.models import ClassificationResult, RoutingDecision, Verdict


class ConfidenceRouter:
    def __init__(self, auto_threshold=0.95,
                 verify_threshold=0.70, manual_threshold=0.50):
        self.auto    = auto_threshold
        self.verify  = verify_threshold
        self.manual  = manual_threshold

    def route(self, results: List[ClassificationResult]) -> RoutingDecision:
        d = RoutingDecision()
        for r in results:
            if r.verdict == Verdict.FALSE_POSITIVE:
                d.false_positives.append(r)
            elif r.confidence >= self.auto:
                d.auto_confirmed_tp.append(r)
            elif r.confidence >= self.verify:
                d.needs_verification.append(r)
            else:
                d.needs_manual.append(r)
        return d
