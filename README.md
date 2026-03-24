# VulnGuard — Web Application Vulnerability Detection

**Integrated SecRAG + GroundPoC Demo System**

VulnGuard combines two research frameworks:
- **SecRAG** — Advanced RAG for False Positive classification of SAST alerts
- **GroundPoC** — Grounded iterative refinement for Proof-of-Concept exploit generation

---

## Architecture

```
Source Code
    ↓
[Semgrep SAST Scanner]  (+ Regex fallback)
    ↓
SAST Alerts (CWE-89/79/78/22/90/643)
    ↓
[SecRAG — FP/TP Classification]
    Module 1: CWE-Aware Multi-Dimensional Knowledge Base (FAISS)
    Module 2: Adaptive Multi-Dimensional Query Formulation + RRF
    Module 3: Multi-Level Hybrid Retrieval + CWE-Aware Re-ranking
    Module 4: Corrective Retrieval Evaluator (CRAG-inspired)
    Module 5: Chain-of-Thought Security Generation (GPT-4o)
    ↓
[Confidence Router]
  ≥ 0.95 → Auto Confirmed TP  (skip PoC)
  ≥ 0.70 → Send to GroundPoC
  < 0.70 → Manual Review
  FP     → Filtered Out
    ↓
[GroundPoC — Exploit Verification]
    Tier 1: Security-Aware RAG (ChromaDB grounding context)
    Tier 2: Iterative Refinement Engine (LLM + feedback loop)
    Tier 3: Docker Sandbox Execution (isolated, 30s timeout)
    ↓
Final VulnGuard Report
```

---

## Project Structure

```
vulnguard-demo/
├── app/
│   ├── main.py               # FastAPI application (5 endpoints)
│   ├── config.py             # Env-based configuration
│   ├── models.py             # Pydantic data models
│   ├── scanner/
│   │   └── semgrep_runner.py # Semgrep SAST + regex fallback
│   ├── secrag/
│   │   ├── knowledge_base.py # Module 1 — FAISS KB (4 dimensions × N CWEs)
│   │   ├── query_engine.py   # Module 2 — Query formulation + RRF fusion
│   │   ├── retriever.py      # Module 3 — BM25 + dense + CWE reranking
│   │   ├── corrective.py     # Module 4 — Corrective retrieval evaluator
│   │   └── classifier.py     # Module 5 — CoT classification via LLM
│   ├── groundpoc/
│   │   ├── rag_module.py     # Tier 1 — ChromaDB grounding context
│   │   ├── refinement.py     # Tier 2 — Iterative refinement engine
│   │   ├── sandbox.py        # Tier 3 — Docker sandbox execution
│   │   └── hallucination.py  # Hallucination detection (AST + runtime)
│   ├── bridge/
│   │   ├── router.py         # Confidence-based routing
│   │   └── context_builder.py# SecRAG → GroundPoC context bridge
│   └── ui/
│       └── gradio_app.py     # Gradio frontend UI
├── knowledge/
│   └── cwe_data/             # 24 JSON files (6 CWEs × 4 dimensions)
├── sandbox/
│   └── Dockerfile            # Sandboxed PoC execution image
├── scripts/
│   └── build_knowledge.py    # Build FAISS + ChromaDB indices
├── tests/
│   ├── test_pipeline.py      # Integration test suite (7 tests)
│   ├── test_scenarios.json   # 10 combined scenarios
│   └── scenarios/            # 10 individual scenario JSON files
├── .env.example
├── requirements.txt
├── Dockerfile
└── docker-compose.yml
```

---

## Quick Start

### Option A — Local Development

```bash
# 1. Clone and create virtual environment
git clone <repo-url>
cd vulnguard-demo
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment
cp .env.example .env
# Edit .env: add OPENAI_API_KEY (required)

# 4. Build knowledge base (FAISS + ChromaDB)
python scripts/build_knowledge.py

# 5. Build sandbox Docker image
docker build -t vulnguard-sandbox:latest -f sandbox/Dockerfile .

# 6. Start FastAPI backend
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

# 7. Start Gradio frontend (new terminal)
source venv/bin/activate
python -m app.ui.gradio_app
```

Open:
- **UI**:      http://localhost:7860
- **API docs**: http://localhost:8000/docs

### Option B — Docker Compose

```bash
cp .env.example .env
# Edit .env: add OPENAI_API_KEY
docker-compose up --build
```

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET  | `/api/v1/health`         | Health check + loaded CWEs |
| POST | `/api/v1/scan`            | SAST scan only (Semgrep) |
| POST | `/api/v1/classify`        | SecRAG FP/TP classification |
| POST | `/api/v1/verify`          | GroundPoC exploit verification |
| POST | `/api/v1/full-pipeline`   | End-to-end pipeline |

### Example: Full Pipeline

```bash
curl -X POST http://localhost:8000/api/v1/full-pipeline \
  -H "Content-Type: application/json" \
  -d '{
    "code": "String q = \"SELECT * FROM users WHERE id=\"+req.getParameter(\"id\");stmt.executeQuery(q);",
    "language": "java",
    "run_poc": true
  }'
```

---

## Running Tests

```bash
# Run all integration tests
python tests/test_pipeline.py

# Run with pytest
pytest tests/test_pipeline.py -v
```

---

## Test Scenarios

| ID | CWE | Expected | Description |
|----|-----|----------|-------------|
| TP-SQLI-001    | CWE-89 | TRUE_POSITIVE  | String concatenation in SQL query (Java) |
| FP-SQLI-001    | CWE-89 | FALSE_POSITIVE | PreparedStatement with bind variable (Java) |
| TP-XSS-001     | CWE-79 | TRUE_POSITIVE  | Direct echo without encoding (Java Servlet) |
| FP-XSS-001     | CWE-79 | FALSE_POSITIVE | ESAPI encodeForHTML applied (Java) |
| TP-CMDI-001    | CWE-78 | TRUE_POSITIVE  | subprocess shell=True (Python Flask) |
| FP-CMDI-001    | CWE-78 | FALSE_POSITIVE | List args + regex allowlist (Python) |
| TP-XSS-JS-001  | CWE-79 | TRUE_POSITIVE  | Template literal in Express.js (JavaScript) |
| TP-PATH-001    | CWE-22 | TRUE_POSITIVE  | FileInputStream without canonicalization (Java) |
| FP-PATH-001    | CWE-22 | FALSE_POSITIVE | toRealPath() + startsWith() check (Java) |
| TP-SQLI-PY-001 | CWE-89 | TRUE_POSITIVE  | Django raw() with f-string (Python) |

---

## Technology Stack

| Component | Technology |
|-----------|-----------|
| Frontend | Gradio 5.x |
| Backend | FastAPI + Uvicorn |
| LLM | OpenAI GPT-4o (or Ollama local) |
| SAST | Semgrep CLI (auto rules) |
| Vector Store (SecRAG) | FAISS + BM25 (rank-bm25) |
| Vector Store (GroundPoC) | ChromaDB |
| Embeddings | sentence-transformers/all-MiniLM-L6-v2 |
| Re-ranker | BAAI/bge-reranker-base (CrossEncoder) |
| Sandbox | Docker containers (isolated execution) |

---

## Supported CWEs

| CWE | Name |
|-----|------|
| CWE-89  | SQL Injection |
| CWE-79  | Cross-Site Scripting (XSS) |
| CWE-78  | OS Command Injection |
| CWE-22  | Path Traversal |
| CWE-90  | LDAP Injection |
| CWE-643 | XPath Injection |

---

## License

MIT License — For research and educational purposes.
