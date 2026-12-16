"""Typed request/response models for AEGIS // Sentinel."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field


SeverityLevel = Literal["safe", "warn", "danger"]
CheckStatus = Literal["pass", "warn", "fail"]


# ---------------------------------------------------------
# REQUEST MODELS
# ---------------------------------------------------------
class ScanUrlRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="Target URL or domain to inspect")
    source_label: str = Field(default="Direct URL", max_length=64)
    panic_phrases: list[str] = Field(default_factory=list)
    deep_scan: bool = Field(
        default=True,
        description="When true, runs live DNS, TLS certificate, RDAP age, redirect unrolling, and safe DOM audit.",
    )


class ScanSmsRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=8000, description="SMS or WhatsApp message body")
    deep_scan: bool = Field(default=True)


class ScanOcrTextRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=12000, description="OCR extracted text from screenshot")
    deep_scan: bool = Field(default=True)


class QuizSubmitRequest(BaseModel):
    score: int = Field(..., ge=0, le=50)
    total: int = Field(..., ge=1, le=50)
    rank: str = Field(..., min_length=1, max_length=64)


# ---------------------------------------------------------
# CORE FORENSIC STRUCTURES
# ---------------------------------------------------------
class DomainParts(BaseModel):
    subdomain: str
    registrableDomain: str
    sld: str
    tld: str


class ForensicCheck(BaseModel):
    name: str
    status: CheckStatus
    label: str
    detail: str
    source: Literal["heuristic", "live_probe"] = "heuristic"


class PillarState(BaseModel):
    state: CheckStatus
    badge: str
    text: str


class PillarsSummary(BaseModel):
    p1: PillarState
    p2: PillarState
    p3: PillarState
    p4: PillarState


# ---------------------------------------------------------
# LIVE NETWORK & DOM PROBE TELEMETRY
# ---------------------------------------------------------
class DnsProbeResult(BaseModel):
    status: Literal["ok", "blocked", "error", "skipped"] = "skipped"
    resolved_ips: list[str] = Field(default_factory=list)
    ssrf_safe: bool = True
    note: str = ""


class SslProbeResult(BaseModel):
    status: Literal["ok", "unavailable", "blocked", "error", "skipped"] = "skipped"
    issuer: str | None = None
    subject_cn: str | None = None
    valid_from: str | None = None
    valid_until: str | None = None
    days_remaining: int | None = None
    self_signed: bool = False
    san_count: int = 0
    note: str = ""


class RdapProbeResult(BaseModel):
    status: Literal["ok", "not_found", "blocked", "error", "skipped"] = "skipped"
    registrar: str | None = None
    created_at: str | None = None
    domain_age_days: int | None = None
    note: str = ""


class RedirectHop(BaseModel):
    url: str
    status_code: int


class RedirectProbeResult(BaseModel):
    status: Literal["ok", "blocked", "error", "skipped"] = "skipped"
    hops: list[RedirectHop] = Field(default_factory=list)
    final_url: str | None = None
    final_host: str | None = None
    cross_domain_redirect: bool = False
    note: str = ""


class DomAuditResult(BaseModel):
    status: Literal["ok", "non_html", "blocked", "error", "skipped"] = "skipped"
    page_title: str | None = None
    form_count: int = 0
    password_inputs: int = 0
    external_form_actions: list[str] = Field(default_factory=list)
    sensitive_field_cues: list[str] = Field(default_factory=list)
    urgency_cues_in_page: list[str] = Field(default_factory=list)
    dead_anchor_ratio: float = 0.0
    fake_seal_detected: bool = False
    note: str = ""


class LiveTelemetry(BaseModel):
    mode: Literal["deep_live", "heuristic_only", "cached_live"] = "heuristic_only"
    duration_ms: int = 0
    dns: DnsProbeResult = Field(default_factory=DnsProbeResult)
    ssl: SslProbeResult = Field(default_factory=SslProbeResult)
    rdap: RdapProbeResult = Field(default_factory=RdapProbeResult)
    redirects: RedirectProbeResult = Field(default_factory=RedirectProbeResult)
    dom: DomAuditResult = Field(default_factory=DomAuditResult)


# ---------------------------------------------------------
# RESPONSE MODELS
# ---------------------------------------------------------
class ParsedUrlInfo(BaseModel):
    raw: str
    hadExplicitScheme: bool
    protocol: str
    username: str
    password: str
    hostname: str
    port: str
    pathname: str
    search: str
    hash: str


class ScanResultResponse(BaseModel):
    scan_id: int | None = None
    input_url: str
    parsed: ParsedUrlInfo
    risk: int = Field(..., ge=0, le=100)
    level: SeverityLevel
    pill: str
    title: str
    desc: str
    domainParts: DomainParts
    isIp: bool
    pillars: PillarsSummary
    checks: list[ForensicCheck]
    advice: list[str]
    telemetry: LiveTelemetry
    created_at: str | None = None


class SmsScanResponse(BaseModel):
    extracted_urls: list[str]
    panic_phrases: list[str]
    primary_scan: ScanResultResponse | None = None


class QrScanResponse(BaseModel):
    decoded_payload: str | None = None
    payload_type: Literal["url", "upi", "text", "not_found"]
    decoder_used: str
    note: str
    scan_result: ScanResultResponse | None = None


class HistoryEntry(BaseModel):
    id: int
    url: str
    host: str
    source_vector: str
    risk: int
    level: SeverityLevel
    pill: str
    created_at: str


class ThreatStatsResponse(BaseModel):
    total_scans: int
    danger_scans: int
    warn_scans: int
    safe_scans: int
    avg_risk: float
    quiz_attempts: int
    avg_quiz_accuracy: float
    top_hosts: list[dict[str, int | str]]


class HealthResponse(BaseModel):
    status: str
    version: str
    engines: dict[str, bool]
    total_scans_logged: int
