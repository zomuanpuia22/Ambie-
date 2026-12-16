# AEGIS // Sentinel — Multimodal Phishing & Fake Website Threat Intelligence Engine

AEGIS // Sentinel is a full-stack cybersecurity awareness and forensic inspection platform covering **4 input vectors**:
1. **Direct URLs**
2. **WhatsApp / SMS Messages** (panic-trigger + hidden link extraction)
3. **Screenshot / Photo OCR** (Tesseract.js client-side + backend URL/text forensics)
4. **QR Code "Quishing"** (Browser BarcodeDetector / jsQR + OpenCV server-side fallback)

---

## System Architecture

```mermaid
flowchart LR
  subgraph Client["Frontend HUD (HTML/CSS/JS)"]
    U["URL Input"]
    S["WhatsApp / SMS Extractor"]
    O["Screenshot OCR (Tesseract.js)"]
    Q["QR Quishing Scanner (jsQR / Camera)"]
  end

  subgraph Gateway["FastAPI API Gateway (backend/main.py)"]
    API["REST Endpoints (/api/scan/*, /api/history, /api/stats, /api/quiz)"]
    STATIC["Static HUD Host (/, /styles.css, /app.js)"]
  end

  subgraph Orchestrator["Async Forensic Orchestrator (backend/services/orchestrator.py)"]
    HEUR["4-Pillar & 8-Point Lexical Engine"]
    SSRF["SSRF Guard (Public-IP Validator)"]
    DNS["DNS Resolver (A/AAAA)"]
    TLS["TLS X.509 Certificate Inspector"]
    RDAP["RDAP Domain Age & Registrar Lookup"]
    DOM["Redirect Unroller + BeautifulSoup DOM Audit"]
    CV["OpenCV QRCodeDetector"]
  end

  subgraph Data["Persistence & Cache (SQLite WAL)"]
    LOGS[("scan_logs & quiz_attempts")]
    CACHE[("intel_cache (15m TTL)")]
  end

  U & S & O & Q --> API
  API --> CV
  API --> HEUR
  API --> Orchestrator
  Orchestrator --> SSRF
  SSRF --> DNS & TLS & RDAP & DOM
  Orchestrator --> LOGS & CACHE
```

### Why This Architecture Matters
- **Defense-in-Depth (SSRF Guard):** Before any outbound TLS or HTTP request runs, `probe_dns()` and `is_public_ip()` reject private, loopback, link-local, and reserved IPs (e.g. `127.0.0.1`, `169.254.169.254`, `198.51.100.0/24`) at every redirect hop.
- **Non-Blocking Async Fan-Out:** DNS, TLS X.509 inspection, RDAP registration-age lookups, and HTTP/DOM inspection run concurrently via `asyncio.gather()` with strict per-probe timeouts and a 256 KB HTML size cap (never executing target JavaScript).
- **Resilient Hybrid UX:** When the FastAPI backend is online, scans fuse local heuristics with live network telemetry and persist to SQLite (`backend/aegis.db`). If opened offline as static files, the UI falls back seamlessly to local heuristics.

---

## Hackathon Tech Stack

| Layer | Tools / Libraries | Purpose |
| :--- | :--- | :--- |
| **API & Server** | FastAPI, Uvicorn, Pydantic v2 | Typed async REST API, Swagger UI (`/docs`), static HUD hosting |
| **Network Forensics** | `httpx`, `ssl`, `cryptography` (X.509), `ipaddress` | SSRF-safe redirect unrolling, live TLS issuer/expiry checks, RDAP domain age |
| **DOM & Media** | `BeautifulSoup4` + `lxml`, `OpenCV` (`cv2.QRCodeDetector`) | External form-action / password / urgency HTML audit, server-side QR decoding |
| **Persistence** | `SQLite` (WAL mode) | Scan history (`scan_logs`), 15-min probe cache (`intel_cache`), quiz stats (`quiz_attempts`) |
| **Testing** | `pytest` | API, SSRF guard, heuristic, QR, and DB persistence tests |

---

## Quickstart

```powershell
# 1. From the project folder (d:\ambie1\Ambie-)
pip install -r requirements.txt

# 2. Start the backend + frontend server
python -m uvicorn backend.main:app --reload --port 8000
```

Then open:
- **App HUD:** http://localhost:8000
- **Interactive API Docs (Swagger):** http://localhost:8000/docs

### Run Tests
```powershell
python -m pytest backend/tests/test_api.py -v
```
