"""Centralized configuration from environment variables."""
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent

KNOWLEDGE_PATH    = os.getenv("KNOWLEDGE_PATH",    str(BASE_DIR / "knowledge"))
FAISS_INDEX_PATH  = os.getenv("FAISS_INDEX_PATH",  str(BASE_DIR / "data" / "indices"))
CHROMADB_PATH     = os.getenv("CHROMADB_PATH",     str(BASE_DIR / "data" / "chromadb"))

OPENAI_API_KEY    = os.getenv("OPENAI_API_KEY",    "")
OLLAMA_BASE_URL   = os.getenv("OLLAMA_BASE_URL",   "")
OLLAMA_MODEL      = os.getenv("OLLAMA_MODEL",      "llama3.1:8b")

EMBEDDING_MODEL   = os.getenv("EMBEDDING_MODEL",   "sentence-transformers/all-MiniLM-L6-v2")
CROSS_ENCODER_MODEL = os.getenv("CROSS_ENCODER_MODEL", "BAAI/bge-reranker-base")

SEMGREP_TIMEOUT   = int(os.getenv("SEMGREP_TIMEOUT",    "120"))
SANDBOX_TIMEOUT   = int(os.getenv("SANDBOX_TIMEOUT",    "30"))
SANDBOX_MEMORY_LIMIT = os.getenv("SANDBOX_MEMORY_LIMIT","512m")
SANDBOX_IMAGE     = os.getenv("SANDBOX_IMAGE",     "vulnguard-sandbox:latest")

MAX_CORRECTIVE_LOOPS = int(os.getenv("MAX_CORRECTIVE_LOOPS","2"))
TOP_K_RETRIEVAL   = int(os.getenv("TOP_K_RETRIEVAL","5"))
RRF_CONSTANT      = int(os.getenv("RRF_CONSTANT",  "60"))
RERANK_ALPHA      = float(os.getenv("RERANK_ALPHA","0.4"))
RERANK_BETA       = float(os.getenv("RERANK_BETA", "0.3"))
RERANK_GAMMA      = float(os.getenv("RERANK_GAMMA","0.3"))
TAU_UPPER         = float(os.getenv("TAU_UPPER",   "0.85"))
TAU_LOWER         = float(os.getenv("TAU_LOWER",   "0.65"))

MAX_POC_ITERATIONS = int(os.getenv("MAX_POC_ITERATIONS","5"))
POC_TEMPERATURE   = float(os.getenv("POC_TEMPERATURE","0.2"))

API_HOST = os.getenv("API_HOST","0.0.0.0")
API_PORT = int(os.getenv("API_PORT","8000"))
UI_HOST  = os.getenv("UI_HOST", "0.0.0.0")
UI_PORT  = int(os.getenv("UI_PORT", "7860"))


def get_llm_config() -> dict:
    if OLLAMA_BASE_URL:
        return {"provider": "ollama", "base_url": OLLAMA_BASE_URL, "model": OLLAMA_MODEL}
    elif OPENAI_API_KEY:
        return {"provider": "openai", "model": "gpt-4o", "api_key": OPENAI_API_KEY}
    raise ValueError("No LLM configured. Set OPENAI_API_KEY or OLLAMA_BASE_URL in .env")
