"""Module 3: Multi-Level Retrieval with CWE-Aware Re-ranking.

Level 1 – Coarse hybrid retrieval: BM25 + Dense (bi-encoder).
Level 2 – CWE-aware re-ranking:
    score(d,q) = α·sim_dense + β·sim_BM25 + γ·1[CWE(d)==CWE(q)]
    default α=0.4, β=0.3, γ=0.3  (Eq.2 in SecRAG paper)
"""
import logging
from typing import List
from rank_bm25 import BM25Okapi
from langchain.schema import Document
from sentence_transformers import CrossEncoder
from app.secrag.knowledge_base import CWEKnowledgeBase
from app.secrag.query_engine import AdaptiveQueryEngine
from app.models import SASTAlert
from app import config

logger = logging.getLogger(__name__)


class HybridRetriever:
    def __init__(self, kb: CWEKnowledgeBase, cross_encoder_model=None):
        self.kb           = kb
        self.query_engine = AdaptiveQueryEngine()
        self._ce_name     = cross_encoder_model or config.CROSS_ENCODER_MODEL
        self._ce          = None
        self.alpha = config.RERANK_ALPHA
        self.beta  = config.RERANK_BETA
        self.gamma = config.RERANK_GAMMA

    @property
    def cross_encoder(self):
        if self._ce is None:
            self._ce = CrossEncoder(self._ce_name, max_length=512)
        return self._ce

    # ── Main entry ────────────────────────────────────
    def retrieve(self, alert: SASTAlert, top_k: int = None) -> List[Document]:
        top_k = top_k or config.TOP_K_RETRIEVAL
        queries = self.query_engine.formulate(alert)
        all_lists: List[List[Document]] = []
        for qtxt, _ in queries:
            dense = self.kb.retrieve(qtxt, alert.cwe_id, k=20)
            bm25  = self._bm25_retrieve(qtxt, alert.cwe_id, k=20)
            merged = self._dedup(dense + bm25)
            all_lists.append(merged)
        fused = AdaptiveQueryEngine.reciprocal_rank_fusion(all_lists)
        if not fused:
            return []
        reranked = self._cwe_rerank(fused[:30], alert.code_snippet, alert.cwe_id)
        return reranked[:top_k]

    def retrieve_reformulated(self, alert: SASTAlert, angle: str="fix",
                               top_k: int = 10) -> List[Document]:
        queries = self.query_engine.reformulate(alert, angle)
        all_lists = []
        for qtxt,_ in queries:
            docs = self.kb.retrieve(qtxt, alert.cwe_id, k=20)
            all_lists.append(docs)
        return AdaptiveQueryEngine.reciprocal_rank_fusion(all_lists)[:top_k]

    def retrieve_cross_cwe(self, alert: SASTAlert, related_cwes: List[str],
                            top_k: int = 10) -> List[Document]:
        all_docs = []
        for cwe in related_cwes:
            docs = self.kb.retrieve(f"{cwe} {alert.message}", cwe, k=5)
            all_docs.extend(docs)
        return self._dedup(all_docs)[:top_k]

    # ── BM25 ──────────────────────────────────────────
    def _bm25_retrieve(self, query: str, cwe_id: str, k: int = 20) -> List[Document]:
        all_docs = self.kb.get_all_docs_for_cwe(cwe_id)
        if not all_docs:
            return []
        corpus = [d.page_content.split() for d in all_docs]
        bm25   = BM25Okapi(corpus)
        scores = bm25.get_scores(query.split())
        ranked = sorted(zip(all_docs, scores), key=lambda x: x[1], reverse=True)
        return [d for d,_ in ranked[:k]]

    # ── CWE-aware rerank ──────────────────────────────
    def _cwe_rerank(self, candidates: List[Document],
                    query: str, cwe_id: str) -> List[Document]:
        if not candidates:
            return []
        pairs = [(query, d.page_content) for d in candidates]
        ce_scores = self.cross_encoder.predict(pairs)
        scored = []
        for doc, ce in zip(candidates, ce_scores):
            cwe_match = 1.0 if doc.metadata.get("cwe_id") == cwe_id else 0.0
            score = self.alpha * float(ce) + self.gamma * cwe_match
            scored.append((doc, score))
        scored.sort(key=lambda x: x[1], reverse=True)
        return [d for d,_ in scored]

    @staticmethod
    def _dedup(docs: List[Document]) -> List[Document]:
        seen, unique = set(), []
        for d in docs:
            h = hash(d.page_content[:200])
            if h not in seen:
                seen.add(h); unique.append(d)
        return unique
