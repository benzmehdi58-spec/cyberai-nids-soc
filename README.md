# CyberAI — Multi-Domain NIDS & Autonomous SOC Platform

CyberAI is an end-to-end **Network Intrusion Detection System (NIDS)** and **Security Operations Center (SOC) Intelligence Platform** combining four specialized machine-learning and deep-learning detection pipelines with MITRE ATT&CK enrichment, cross-domain alert correlation, Retrieval-Augmented Generation (RAG), an autonomous LLM incident-response agent, and privacy-preserving biometric authentication.

---

## Problem Statement & Motivation

Modern enterprise environments generate heterogeneous telemetry across network flows, distributed system logs, authentication logs, and employee activity. Traditional signature-based IDS tools struggle to:

1. Detect **novel or zero-day attacks** alongside known intrusion families.
2. Correlate alerts across **multiple telemetry domains** (network traffic, SSH auth, HDFS system logs, and insider behavior).
3. Translate raw ML predictions into **actionable SOC intelligence** mapped to MITRE ATT&CK tactics, techniques, and remediation steps.

## Main Objectives & Key Features

- **Four Multi-Domain ML/DL Detection Pipelines**:
  - **Network Flows (3-Stage Pipeline)**: LightGBM binary gate (`ATTACK` vs `BENIGN`) → XGBoost multiclass classifier (`Bot`, `DDoS`, `DoS`, `FTP-Patator`, `PortScan`, `Rare Attack`, `SSH-Patator`, `Web Attack`) → PyTorch Autoencoder zero-day anomaly detector (`ZERO_DAY` when MSE exceeds threshold), with **SHAP TreeExplainer** feature attributions.
  - **HDFS System Logs**: Keras LSTM sequence model classifying block-level log sequences (`Normal` vs `Anomaly`).
  - **SSH Authentication Logs (Model A)**: CNN + BiLSTM + Multi-Head Attention model (`bruteforce`, `invalid_user_scan`, `normal`) with Drain-style log template tokenization.
  - **UEBA Insider Threat (Model B)**: MultiScale CNN + BiLSTM + 8-Head Attention over 7-day behavioral windows (32 engineered features across logon, device, file, HTTP, and email channels).
- **MITRE ATT&CK Enrichment & Cross-Domain Correlation**:
  - Maps detections to tactics, techniques, sub-techniques (using NetFlow features such as destination port and packet asymmetry), and Cyber Kill Chain stages (`backend/mitre_mapper.py`).
  - Links alerts across distinct domains occurring within a 300-second window and elevates severity (`backend/correlation_engine.py`).
- **Real-Time Simulation & WebSocket Streaming**:
  - Live replay engines for Network scenarios, SSH sessions, UEBA windows, and HDFS blocks (`backend/simulators.py`) streaming verdicts over `WS /ws/alerts`.
  - Interactive React dashboard featuring a live particle-flow network pipeline visualizer (`NetworkCanvas`), Log Explorer, Active Alerts Explorer, and Alert Investigation view.
- **RAG Security Analyst & Autonomous SOC Agent**:
  - **Autonomous Agent (`/api/agent/analyze`)**: Generates structured SOC incident reports (`Incident Summary`, `MITRE ATT&CK Context`, `Threat Assessment`, `Recommended Actions`, `Analyst Notes`) via OpenRouter tool-calling / single-shot synthesis.
  - **Interactive SOC Chatbot (`/api/agent/chat`)**: Queries SQLite SIEM stats, SSH/UEBA evidence, network flows, and an uploaded document knowledge base.
  - **Document RAG (`/api/analyst/*`)**: Hybrid semantic (SentenceTransformers `all-MiniLM-L6-v2` + ChromaDB) and keyword (`BM25Okapi`) retrieval fused with Reciprocal Rank Fusion (RRF), plus optional Upstash Redis caching.
  - **Vulnerability Intelligence (`RAGAnalyzer`)**: Optional Anthropic Claude synthesis over MITRE ATT&CK ChromaDB chunks.
- **Edge AI Biometric Authentication**:
  - Client-side face detection, 68-point landmark alignment, motion-based liveness detection, and 128-D descriptor extraction using `face-api.js` (no raw face images leave the browser).
  - Server-side AES-256-GCM encryption (`backend/face_crypto.py`) and Euclidean distance verification (`backend/face_auth.py`).

---

## Architecture & Workflow

```mermaid
flowchart LR
    subgraph Telemetry["Telemetry & Replay Sources"]
        NET["Network Flows\n(CIC-IDS2017)"]
        SSH["SSH Auth Logs\n(LogHub)"]
        UEBA["UEBA Windows\n(CERT r4.2)"]
        HDFS["HDFS Block Logs"]
        HP["Honeypot Tailer"]
    end

    subgraph Models["ML / DL Inference Core"]
        N3["3-Stage Network\nLGBM → XGB → AE + SHAP"]
        M_SSH["SSH CNN-BiLSTM\n+ Attention"]
        M_UEBA["UEBA MultiScale\nCNN-BiLSTM"]
        M_HDFS["HDFS LSTM"]
    end

    subgraph Intel["Enrichment & Persistence"]
        MITRE["MITRE ATT&CK\nMapper"]
        CORR["Cross-Domain\nCorrelator (300s)"]
        DB[("SQLite\ncyberai.db")]
        CHROMA[("ChromaDB\nMITRE + Docs")]
    end

    subgraph AI["SOC AI & UI"]
        AGENT["SOC Incident Agent\n& Analyst Chat"]
        WS["FastAPI + WebSocket\n/ws/alerts"]
        UI["React + Vite\nCommand Center"]
    end

    NET --> N3 --> MITRE
    SSH --> M_SSH --> MITRE
    UEBA --> M_UEBA --> MITRE
    HDFS --> M_HDFS --> MITRE
    HP --> CORR
    MITRE --> CORR --> DB
    MITRE --> WS --> UI
    DB --> AGENT
    CHROMA --> AGENT
    AGENT --> WS
```

---

## Technologies & Frameworks

| Layer | Technologies |
|---|---|
| **Backend API** | Python 3.12, FastAPI, Uvicorn, Pydantic, WebSockets, SQLite |
| **ML & Deep Learning** | TensorFlow / Keras, PyTorch (CPU), LightGBM, XGBoost, scikit-learn, SHAP, pandas, NumPy, PyArrow |
| **RAG & AI Agents** | ChromaDB, `sentence-transformers` (`all-MiniLM-L6-v2`), LangChain, `rank_bm25`, `pdfminer.six`, OpenRouter API, Anthropic SDK, Upstash Redis |
| **Frontend** | React 18, TypeScript, Vite 6, Tailwind CSS v4, React Router v7, Recharts, Motion, Lucide Icons, shadcn/ui, `face-api.js` |
| **Deployment** | Docker, Docker Compose, Hugging Face Spaces, Render, Vercel |

---

## Project Structure

```text
.
├── .github/workflows/ci.yml      # Automated frontend build & backend unit tests
├── .env.example                  # Environment variable template
├── CONTRIBUTING.md               # Contribution guidelines
├── Dockerfile                    # Docker image for Hugging Face Spaces / backend
├── docker-compose.yml            # Local multi-container setup (backend + frontend)
├── render.yaml / vercel.json     # Frontend static deployment configs
├── package.json                  # Frontend dependencies & Vite scripts
├── vite.config.ts                # Vite configuration
├── scripts/
│   └── download_assets.py        # Downloads MITRE STIX & ML model/dataset artifacts
├── public/models/                # Client-side face-api.js TF.js weight shards
├── src/                          # React + TypeScript frontend
│   └── app/
│       ├── api/                  # REST & simulation API clients
│       ├── components/           # NetworkCanvas, ChatBot, FaceCapture, MitreRadar, UI
│       ├── contexts/             # AuthContext, ThemeContext, WebSocketContext
│       ├── hooks/                # useWebSocket hook
│       ├── pages/                # Dashboard, LogExplorer, AlertsExplorer, AlertDetail,
│       │                         # LiveSimulation, ModelPerformance, Settings, Login
│       └── services/             # Edge AI face recognition service
├── notebook/                     # Training & evaluation Jupyter notebooks
└── backend/                      # FastAPI backend & ML pipelines
    ├── main.py                   # App entrypoint, model loading, REST & WS routes
    ├── run_server.py             # Uvicorn launcher (PORT env aware)
    ├── network_pipeline.py       # 3-stage LightGBM + XGBoost + PyTorch AE + SHAP
    ├── hdfs_pipeline.py          # HDFS log template parser & LSTM inference
    ├── mitre_mapper.py           # MITRE ATT&CK tactic/technique/sub-technique mapper
    ├── correlation_engine.py     # Cross-domain 300s alert correlator
    ├── simulators.py             # Network, SSH, UEBA, and HDFS replay engines
    ├── agent_router.py           # SOC incident agent & interactive chat routes
    ├── analyst_router.py         # Document upload, RAG retrieval & SSE chat routes
    ├── analyst_store.py          # Hybrid ChromaDB + BM25 RRF retriever
    ├── analyst_chat.py           # Query rewriting & OpenRouter streaming
    ├── analyst_cache.py          # Optional Upstash Redis retrieval cache
    ├── rag_manager.py            # MITRE ATT&CK STIX ingestion into ChromaDB
    ├── rag_analyzer.py           # Optional Anthropic Claude vulnerability synthesis
    ├── database.py               # SQLite schema & CRUD helpers
    ├── face_auth.py              # 128-D face descriptor validation & matching
    ├── face_crypto.py            # AES-256-GCM face embedding encryption
    ├── honeypot_parser.py        # Live JSON honeypot log tailer
    ├── verify_startup.py         # Pre-flight artifact & environment check script
    ├── build_knowledge_base.py   # MITRE ATT&CK ChromaDB builder
    ├── import_ueba_logs.py       # Raw CERT CSV -> SQLite ueba_logs importer
    ├── send_inference_attacks.py # Helper script to POST test attack flows
    ├── requirements.txt          # Pinned Python dependencies (CPU PyTorch wheel)
    └── tests/
        ├── test_unit.py          # Fast unit tests (no model weights required)
        └── test_integration.py   # Full FastAPI + ML integration smoke tests
```

---

## Installation & Setup

### Prerequisites

- **Python 3.12**
- **Node.js 20+** and **npm**

### 1. Clone & Configure Environment

```bash
git clone <your-repo-url>
cd <repo-dir>
cp .env.example backend/.env
```

Edit `backend/.env` and add your API keys:
- `OPENROUTER_API_KEY` — required for the AI SOC Incident Agent and Analyst Chat.
- `ANTHROPIC_API_KEY` — optional, used by `RAGAnalyzer` for structured vulnerability synthesis.
- `FACE_ENCRYPTION_KEY` — recommended 64-char hex AES-256 key (`python -c "import secrets; print(secrets.token_hex(32))"`). Defaults to a development-only key if unset.

### 2. Backend Setup

```bash
cd backend
python -m venv .venv

# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# Linux / macOS
# source .venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Download ML Models & Inference Datasets

Large binary weights (`.keras`, `.h5`, `.pt`, `.pkl`), inference datasets, and `enterprise-attack.json` are excluded from Git. Fetch them using:

```bash
python scripts/download_assets.py
python backend/verify_startup.py
```

*(Optional)* Build the MITRE ATT&CK vector database ahead of time (otherwise built automatically on first startup if `enterprise-attack.json` is present):

```bash
python backend/build_knowledge_base.py
```

### 4. Frontend Setup

From the project root:

```bash
npm install
```

---

## Running the Project

### Local Development

**Start the Backend** (from `backend/`):

```bash
python run_server.py
```

The API listens on `http://localhost:8000` (Swagger docs at `http://localhost:8000/docs`). Model loading and startup smoke-tests take ~15–40 seconds on CPU.

**Start the Frontend** (from project root):

```bash
npm run dev
```

Open the Vite URL (typically `http://localhost:5173`).
- Demo login credentials on the Login page: `admin` / `cyberai` (any 6-digit MFA code in demo mode, or Face ID after enrolling in **Settings → Biometric Authentication**).

### Docker Compose

```bash
docker compose up --build
```

- Backend: `http://localhost:8000`
- Frontend: `http://localhost:5173`

---

## Datasets & Large Artifacts

| Component | Source / Dataset | Notes |
|---|---|---|
| Network Flows | CIC-IDS2017 (`inference_set.parquet`, 9.2 MB) | Pre-processed held-out flows for 3-stage pipeline & simulator |
| HDFS Logs | LogHub HDFS (`inference_samples.txt`, 44.5 MB + `inference_labels.csv`) | 17,252 unique block sessions |
| SSH Auth Logs | LogHub SSH (`ssh_inference_samples.txt`, 2.1 MB + results JSON) | 32 held-out IP sessions |
| UEBA Insider | CMU SEI CERT r4.2 (`ueba_inference_results.json`, 8.1 MB) | 9,733 7-day behavioral windows (44 anomalies) |
| MITRE ATT&CK | MITRE CTI STIX (`enterprise-attack.json`, 46 MB) | Used to populate `backend/chroma_db/` |

Raw multi-gigabyte CERT CSVs (`device/email/file/http/logon_inference_raw.csv`, ~2.5 GB) are **not** required for normal backend operation; they are only needed if re-running `backend/import_ueba_logs.py` to populate raw log drill-down evidence in `cyberai.db`.

---

## Testing & Verification

### Automated Tests

```bash
# 1. Lightweight unit tests (runs in CI without ML weights)
python -m unittest discover -s backend/tests -p "test_unit.py" -v

# 2. Full FastAPI + ML integration tests (requires downloaded model weights)
python backend/tests/test_integration.py

# 3. Frontend production build
npm run build
```

### Observed Verification Results

Verified locally after final fixes:
- **Frontend Production Build (`npm run build`)**: Passed (`vite v6.3.5`, 2,915 modules transformed).
- **Backend Unit Tests (`test_unit.py`)**: 9/9 passed (`MITREMapper`, `agent_router` context/urgency, `face_auth` descriptor validation, `face_crypto` AES-256-GCM round-trip, SQLite CRUD).
- **Backend Integration Tests (`test_integration.py`)**: 9/9 passed with all 4 ML pipelines loaded:
  - **HDFS LSTM**: `99.95%` accuracy, `99.21%` F1 (`TP: 504`, `TN: 16,740`, `FP: 7`, `FN: 1`) across `17,252` block sessions.
  - **Network 3-Stage Pipeline**: `0.8463` Macro F1, `1.0000` AUC, `0.76%` zero-day rate across `111,591` flows (`BENIGN: 94,592`, `ATTACK: 16,154`, `ZERO_DAY: 845`).
  - **SSH Model**: Loaded (`bruteforce`, `invalid_user_scan`, `normal`), 32 pre-computed sessions (`21` attacks).
  - **UEBA Model**: Loaded (32 features, `insider_threat`, `normal`), 9,733 pre-computed windows (`44` threats).
  - All REST endpoints (`/api/health`, `/api/dashboard`, `/api/logs` source filters, `/api/alerts`, `/api/model/*`, `/api/analyst/documents`, `/api/incidents`, `/api/simulate/status/all`, `/api/predict/*`, `/api/auth/verify`) and WebSocket `/ws/alerts` verified.
- **External LLM APIs**: Live LLM calls via OpenRouter/Anthropic were **not** verified in this audit because local API keys were expired/unfunded; the endpoints and error-handling paths were verified.

---

## Limitations & Future Improvements

- **Authentication**: Demo login (`admin` / `cyberai`) uses client-side demo MFA in `Login.tsx`; replace with server-issued JWT/session cookies and bcrypt password hashing for production deployments.
- **Model Performance Page**: `src/app/pages/ModelPerformance.tsx` displays static benchmark figures rather than dynamically fetching `/api/model/*` live metrics.
- **Pickle / Scikit-Learn Version**: Saved `.pkl` scalers/encoders were pickled with `scikit-learn 1.6.1` while `requirements.txt` pins `1.4.2` (triggers `InconsistentVersionWarning`); re-export artifacts or align versions cleanly.
- **Live UEBA Drill-down**: `/api/explorer/UEBA-*` queries the `ueba_logs` table in `cyberai.db`, which requires running `import_ueba_logs.py` against raw CERT CSVs.

---

## Contributing & License

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

**License:** [MIT License](LICENSE)
