"""Module 1: CWE-Aware Multi-Dimensional Knowledge Base.

Four knowledge dimensions per CWE:
  functional   (D_func)  – code behaviour semantics
  vulnerability (D_vuln) – root cause & taint flow patterns
  fix          (D_fix)   – remediation & safe coding patterns
  contextual   (D_ctx)   – framework / library safety indicators

Storage: per-CWE FAISS index + unified cross-CWE FAISS index.
"""
import json, os, logging
from typing import List, Dict, Optional

from langchain.text_splitter import RecursiveCharacterTextSplitter
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_community.vectorstores import FAISS
from langchain.schema import Document
from app import config

logger = logging.getLogger(__name__)

DIMENSIONS     = ("functional","vulnerability","fix","contextual")
SUPPORTED_CWES = ("CWE-89","CWE-79","CWE-78","CWE-22","CWE-90","CWE-643")


class CWEKnowledgeBase:
    def __init__(self, kb_path=None, embedding_model=None):
        self.kb_path   = kb_path or config.KNOWLEDGE_PATH
        self.embeddings = HuggingFaceEmbeddings(
            model_name=embedding_model or config.EMBEDDING_MODEL)
        self.splitter   = RecursiveCharacterTextSplitter(
            chunk_size=512, chunk_overlap=64,
            separators=["\n\n","\n",". "," "])
        self.per_cwe: Dict[str, FAISS] = {}
        self.unified: Optional[FAISS]  = None

    # ── Build ─────────────────────────────────────────
    def build(self):
        all_docs: List[Document] = []
        for cwe in SUPPORTED_CWES:
            docs = self._load_cwe_docs(cwe)
            if docs:
                self.per_cwe[cwe] = FAISS.from_documents(docs, self.embeddings)
                all_docs.extend(docs)
                logger.info("Indexed %d chunks for %s", len(docs), cwe)
        if all_docs:
            self.unified = FAISS.from_documents(all_docs, self.embeddings)

    def _load_cwe_docs(self, cwe: str) -> List[Document]:
        docs: List[Document] = []
        for dim in DIMENSIONS:
            path = os.path.join(self.kb_path,"cwe_data",f"{cwe}_{dim}.json")
            if not os.path.exists(path):
                continue
            data = json.load(open(path))
            for entry in data.get("entries",[]):
                for chunk in self.splitter.split_text(entry.get("content","")):
                    docs.append(Document(page_content=chunk, metadata={
                        "cwe_id":    cwe,
                        "dimension": dim,
                        "severity":  entry.get("severity","medium"),
                        "source":    entry.get("source",""),
                    }))
        return docs

    # ── Persist ───────────────────────────────────────
    def save(self, path=None):
        path = path or config.FAISS_INDEX_PATH
        os.makedirs(path, exist_ok=True)
        for cwe, idx in self.per_cwe.items():
            idx.save_local(os.path.join(path,f"faiss_{cwe}"))
        if self.unified:
            self.unified.save_local(os.path.join(path,"faiss_unified"))

    def load(self, path=None):
        path = path or config.FAISS_INDEX_PATH
        for cwe in SUPPORTED_CWES:
            d = os.path.join(path,f"faiss_{cwe}")
            if os.path.isdir(d):
                self.per_cwe[cwe] = FAISS.load_local(
                    d, self.embeddings, allow_dangerous_deserialization=True)
        d = os.path.join(path,"faiss_unified")
        if os.path.isdir(d):
            self.unified = FAISS.load_local(
                d, self.embeddings, allow_dangerous_deserialization=True)

    # ── Query ─────────────────────────────────────────
    def retrieve(self, query: str, cwe_id: str, k: int = 20) -> List[Document]:
        store = self.per_cwe.get(cwe_id) or self.unified
        return store.similarity_search(query, k=k) if store else []

    def retrieve_cross_cwe(self, query: str, k: int = 20) -> List[Document]:
        return self.unified.similarity_search(query, k=k) if self.unified else []

    def get_all_docs_for_cwe(self, cwe_id: str) -> List[Document]:
        store = self.per_cwe.get(cwe_id)
        return list(store.docstore._dict.values()) if store else []
