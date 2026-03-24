"""Module 4: Corrective Retrieval Evaluator (Enhanced).

Classifies docs as Correct / Ambiguous / Incorrect via cross-encoder.
Implements Refinement & Extraction strategies for higher precision.

Corrective actions (in order):
  1. Query reformulation (shift angle)
  2. Cross-CWE expansion
Max Nmax=2 iterations (config.MAX_CORRECTIVE_LOOPS).
"""
import logging
import numpy as np
from typing import List, Tuple
from langchain.schema import Document
from sentence_transformers import CrossEncoder
from app.models import SASTAlert
from app import config

logger = logging.getLogger(__name__)

CWE_RELATIONS = {
    "CWE-89":  ["CWE-564","CWE-943"],
    "CWE-79":  ["CWE-80","CWE-87"],
    "CWE-78":  ["CWE-77","CWE-88"],
    "CWE-22":  ["CWE-23","CWE-36"],
    "CWE-90":  ["CWE-89","CWE-643"],
    "CWE-643": ["CWE-89","CWE-90"],
}


class CorrectiveEvaluator:
    def __init__(self, cross_encoder_model=None):
        self._ce_name  = cross_encoder_model or config.CROSS_ENCODER_MODEL
        self._ce       = None
        # Thresholds defined in [-1, 1] space
        self.tau_upper = config.TAU_UPPER
        self.tau_lower = config.TAU_LOWER
        self.max_iters = config.MAX_CORRECTIVE_LOOPS

    @property
    def cross_encoder(self):
        if self._ce is None:
            self._ce = CrossEncoder(self._ce_name, max_length=512)
        return self._ce

    def evaluate_and_refine(self, alert: SASTAlert, documents: List[Document],
                             retriever) -> Tuple[List[Document], str, int]:
        """Returns (refined_docs, action, iterations)."""
        alert_text = self._build_alert_text(alert)
        current_docs = documents
        
        for iteration in range(self.max_iters + 1):
            refined_docs = []
            has_correct = False
            
            # Score and classify each document individually
            classifications = self._classify_individual(alert_text, current_docs)
            
            for doc, score, label in classifications:
                if label == "correct":
                    # Refine: keep only relevant strips
                    refined_docs.append(self._refine_document(doc, alert))
                    has_correct = True
                elif label == "ambiguous":
                    # Extract: keep only CWE-specific segments
                    refined_docs.append(self._extract_cwe_segments(doc, alert.cwe_id))
                # Incorrect docs are discarded

            # If we found good docs, return immediately
            if refined_docs:
                status = "correct" if has_correct else "corrected"
                return refined_docs[:5], status, iteration

            # Stop if max iterations reached
            if iteration == self.max_iters:
                break

            # Corrective Action: Reformulate or Expand
            if iteration == 0:
                current_docs = retriever.retrieve_reformulated(alert, angle="fix")
                logger.info("Corrective: query reformulated (fix angle)")
            elif iteration == 1:
                related = CWE_RELATIONS.get(alert.cwe_id, [])
                if related:
                    current_docs = retriever.retrieve_cross_cwe(alert, related)
                    logger.info("Corrective: cross-CWE expansion %s", related)
                else:
                    break # No related CWEs, stop early

        # Fallback: return original docs if everything failed
        return documents[:5], "fallback", self.max_iters

    def _classify_individual(self, alert_text: str, docs: List[Document]) -> List[Tuple[Document, float, str]]:
        if not docs:
            return []
        
        pairs = [(alert_text, d.page_content) for d in docs]
        raw_scores = self.cross_encoder.predict(pairs)
        
        results = []
        for doc, raw_score in zip(docs, raw_scores):
            # Normalize score to [-1, 1] using tanh
            score = float(np.tanh(raw_score))
            
            if score > self.tau_upper:
                label = "correct"
            elif score >= self.tau_lower:
                label = "ambiguous"
            else:
                label = "incorrect"
            results.append((doc, score, label))
            
        return results

    def _build_alert_text(self, alert: SASTAlert) -> str:
        """Create a clean, focused representation of the alert for scoring."""
        # Simple cleanup to remove noise
        lines = [l.strip() for l in alert.code_snippet.split("\n") 
                 if len(l.strip()) > 5 and not l.strip().startswith(("//", "import", "package"))]
        code_summary = " ".join(lines[:10])
        return f"SAST Alert {alert.cwe_id}: {alert.message}. Code: {code_summary}"

    def _refine_document(self, doc: Document, alert: SASTAlert) -> Document:
        """Keep only sentences containing key terms."""
        keywords = {alert.cwe_id.lower(), "fix", "vulnerability", "secure", "unsafe"}
        sentences = doc.page_content.split(". ")
        kept = [s for s in sentences if any(k in s.lower() for k in keywords)]
        
        # If refinement removes everything, keep original (safety net)
        new_content = ". ".join(kept) if kept else doc.page_content
        
        return Document(page_content=new_content, metadata={**doc.metadata, "refined": True})

    def _extract_cwe_segments(self, doc: Document, cwe_id: str) -> Document:
        """Keep only sentences mentioning the specific CWE."""
        sentences = doc.page_content.split(". ")
        kept = [s for s in sentences if cwe_id in s or f"CWE-{cwe_id}" in s]
        
        new_content = ". ".join(kept) if kept else doc.page_content
        return Document(page_content=new_content, metadata={**doc.metadata, "extracted": True})

