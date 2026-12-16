"""FastAPI application entrypoint for AEGIS // Sentinel."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.config import BASE_DIR, settings
from backend.db.database import db
from backend.models.schemas import (
    HealthResponse,
    HistoryEntry,
    QrScanResponse,
    QuizSubmitRequest,
    ScanOcrTextRequest,
    ScanResultResponse,
    ScanSmsRequest,
    ScanUrlRequest,
    SmsScanResponse,
    ThreatStatsResponse,
)
from backend.services.heuristics import detect_panic_phrases, extract_urls_from_text, parse_target_url
from backend.services.media_service import decode_qr_from_bytes
from backend.services.orchestrator import run_forensic_scan

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Multimodal phishing & fake-website forensic engine combining deterministic 4-pillar "
        "lexical heuristics with SSRF-guarded live DNS, TLS certificate, RDAP domain age, "
        "redirect-chain unrolling, BeautifulSoup DOM auditing, and OpenCV QR decoding."
    ),
)

origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins if origins else ["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------
# HEALTH & ARCHITECTURE METADATA
# ---------------------------------------------------------
@app.get("/api/health", response_model=HealthResponse, tags=["System"])
def health_check() -> HealthResponse:
    stats = db.get_stats()
    return HealthResponse(
        status="online",
        version=settings.app_version,
        engines={
            "heuristics_4pillar": True,
            "dns_ssrf_guard": True,
            "tls_x509_inspector": True,
            "rdap_domain_age": True,
            "http_redirect_dom_audit": True,
            "opencv_qr_decoder": True,
            "sqlite_persistence": True,
        },
        total_scans_logged=stats.total_scans,
    )


@app.get("/api/architecture", tags=["System"])
def system_architecture() -> dict:
    return {
        "name": "AEGIS // Sentinel Layered Architecture",
        "layers": [
            {
                "layer": "1. Multimodal Ingestion",
                "vectors": ["Direct URL", "WhatsApp/SMS Text", "Screenshot OCR", "QR Quishing"],
            },
            {
                "layer": "2. API Gateway & Validation",
                "tech": "FastAPI + Pydantic v2 + SSRF Public-IP Guard",
            },
            {
                "layer": "3. Async Forensic Orchestrator",
                "stages": [
                    "Deterministic 4-Pillar Lexical Engine",
                    "DNS A/AAAA + SSRF Validation",
                    "TLS Socket + X.509 Certificate Parser",
                    "RDAP Registration Age Lookup",
                    "Redirect Unroller + BeautifulSoup DOM Audit",
                ],
            },
            {
                "layer": "4. Persistence & Threat Cache",
                "tech": "SQLite WAL (scan_logs, intel_cache, quiz_attempts)",
            },
        ],
    }


# ---------------------------------------------------------
# MULTIMODAL SCAN ENDPOINTS
# ---------------------------------------------------------
@app.post("/api/scan/url", response_model=ScanResultResponse, tags=["Forensic Scanner"])
async def scan_url(payload: ScanUrlRequest) -> ScanResultResponse:
    try:
        return await run_forensic_scan(
            payload.url,
            source_label=payload.source_label,
            panic_phrases=payload.panic_phrases,
            deep_scan=payload.deep_scan,
            persist=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/scan/sms", response_model=SmsScanResponse, tags=["Forensic Scanner"])
async def scan_sms(payload: ScanSmsRequest) -> SmsScanResponse:
    urls = extract_urls_from_text(payload.text)
    panic = detect_panic_phrases(payload.text)
    primary_scan = None
    if urls:
        try:
            primary_scan = await run_forensic_scan(
                urls[0],
                source_label="WhatsApp/SMS Message",
                panic_phrases=panic,
                deep_scan=payload.deep_scan,
                persist=True,
            )
        except ValueError:
            primary_scan = None
    return SmsScanResponse(
        extracted_urls=urls,
        panic_phrases=panic,
        primary_scan=primary_scan,
    )


@app.post("/api/scan/ocr-text", response_model=SmsScanResponse, tags=["Forensic Scanner"])
async def scan_ocr_text(payload: ScanOcrTextRequest) -> SmsScanResponse:
    urls = extract_urls_from_text(payload.text)
    panic = detect_panic_phrases(payload.text)
    primary_scan = None
    if urls:
        try:
            primary_scan = await run_forensic_scan(
                urls[0],
                source_label="Screenshot OCR",
                panic_phrases=panic,
                deep_scan=payload.deep_scan,
                persist=True,
            )
        except ValueError:
            primary_scan = None
    return SmsScanResponse(
        extracted_urls=urls,
        panic_phrases=panic,
        primary_scan=primary_scan,
    )


@app.post("/api/scan/qr", response_model=QrScanResponse, tags=["Forensic Scanner"])
async def scan_qr_image(
    file: UploadFile = File(...),
    deep_scan: bool = Form(default=True),
) -> QrScanResponse:
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(content) > 8 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Image exceeds 8 MB limit.")

    decoded, decoder_used = decode_qr_from_bytes(content)
    if not decoded:
        return QrScanResponse(
            decoded_payload=None,
            payload_type="not_found",
            decoder_used=decoder_used,
            note="No readable QR code detected in the uploaded image.",
            scan_result=None,
        )

    lower = decoded.lower()
    if lower.startswith("upi://"):
        return QrScanResponse(
            decoded_payload=decoded,
            payload_type="upi",
            decoder_used=decoder_used,
            note="UPI payment intent detected. Verify payee name and amount before entering any PIN.",
            scan_result=None,
        )

    extracted = extract_urls_from_text(decoded)
    target = extracted[0] if extracted else (decoded if parse_target_url(decoded) else None)
    if target:
        scan_result = await run_forensic_scan(
            target,
            source_label="QR Quishing Scan",
            deep_scan=deep_scan,
            persist=True,
        )
        return QrScanResponse(
            decoded_payload=decoded,
            payload_type="url",
            decoder_used=decoder_used,
            note="Decoded URL safely via OpenCV without opening target.",
            scan_result=scan_result,
        )

    return QrScanResponse(
        decoded_payload=decoded,
        payload_type="text",
        decoder_used=decoder_used,
        note="QR code contains plain text rather than a web URL.",
        scan_result=None,
    )


# ---------------------------------------------------------
# HISTORY, STATS & QUIZ TELEMETRY
# ---------------------------------------------------------
@app.get("/api/history", response_model=list[HistoryEntry], tags=["Telemetry"])
def get_scan_history(limit: int = 12) -> list[HistoryEntry]:
    return db.get_history(limit=limit)


@app.delete("/api/history", tags=["Telemetry"])
def clear_scan_history() -> dict[str, int]:
    deleted = db.clear_history()
    return {"deleted": deleted}


@app.get("/api/stats", response_model=ThreatStatsResponse, tags=["Telemetry"])
def get_threat_stats() -> ThreatStatsResponse:
    return db.get_stats()


@app.post("/api/quiz/submit", tags=["Awareness Sim"])
def submit_quiz_result(payload: QuizSubmitRequest) -> dict:
    return db.log_quiz_attempt(score=payload.score, total=payload.total, rank=payload.rank)


# ---------------------------------------------------------
# FRONTEND STATIC HOSTING
# ---------------------------------------------------------
FRONTEND_DIR = Path(BASE_DIR)


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")


@app.get("/styles.css", include_in_schema=False)
def serve_css() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "styles.css", media_type="text/css")


@app.get("/app.js", include_in_schema=False)
def serve_js() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "app.js", media_type="application/javascript")


# Mount optional assets if added later
if (FRONTEND_DIR / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIR / "assets"), name="assets")
