"""Async forensic scan orchestrator combining heuristics, live probes, caching, and persistence."""

from __future__ import annotations

import asyncio
import time

from backend.config import settings
from backend.db.database import db
from backend.models.schemas import (
    DnsProbeResult,
    DomAuditResult,
    LiveTelemetry,
    RdapProbeResult,
    RedirectProbeResult,
    ScanResultResponse,
    SslProbeResult,
)
from backend.services.heuristics import (
    evaluate_url_heuristics,
    fuse_live_telemetry,
    parse_target_url,
)
from backend.services.network_probe import (
    is_public_ip,
    probe_dns,
    probe_http_and_dom,
    probe_rdap,
    probe_ssl,
)


async def run_forensic_scan(
    raw_url: str,
    *,
    source_label: str = "Direct URL",
    panic_phrases: list[str] | None = None,
    deep_scan: bool = True,
    persist: bool = True,
) -> ScanResultResponse:
    """Parse URL, run deterministic heuristics, optionally execute live network probes, and log to SQLite."""
    t0 = time.perf_counter()
    parsed = parse_target_url(raw_url)
    if parsed is None:
        raise ValueError("Could not parse a valid URL or domain from input.")

    eval_res = evaluate_url_heuristics(
        parsed,
        source_label=source_label,
        panic_phrases=panic_phrases,
    )

    telemetry = LiveTelemetry(mode="heuristic_only")
    target_url = f"{parsed.protocol}://{parsed.hostname}{f':{parsed.port}' if parsed.port else ''}{parsed.pathname}{parsed.search}"

    if deep_scan:
        cache_key = f"deep::{parsed.protocol}::{parsed.hostname}:{parsed.port or ''}::{parsed.pathname}{parsed.search}"
        cached = db.get_cached_intel(cache_key, settings.intel_cache_ttl_seconds)
        if cached:
            telemetry = LiveTelemetry.model_validate(cached)
            telemetry.mode = "cached_live"
        else:
            if eval_res.is_ip and not is_public_ip(parsed.hostname):
                dns_res = DnsProbeResult(
                    status="blocked",
                    resolved_ips=[parsed.hostname],
                    ssrf_safe=False,
                    note="Blocked by SSRF guard: private, loopback, or reserved IP literal.",
                )
                telemetry = LiveTelemetry(
                    mode="deep_live",
                    dns=dns_res,
                    ssl=SslProbeResult(status="blocked", note="Skipped due to SSRF guard."),
                    rdap=RdapProbeResult(status="skipped", note="RDAP inapplicable to raw IP literal."),
                    redirects=RedirectProbeResult(status="blocked", note="Skipped due to SSRF guard."),
                    dom=DomAuditResult(status="blocked", note="Skipped due to SSRF guard."),
                )
            else:
                dns_res = await probe_dns(parsed.hostname)
                if not dns_res.ssrf_safe:
                    rdap_task = (
                        probe_rdap(eval_res.domain_parts.registrableDomain)
                        if not eval_res.is_ip
                        else asyncio.sleep(0, result=RdapProbeResult(status="skipped", note="No domain for IP."))
                    )
                    rdap_res = await rdap_task
                    telemetry = LiveTelemetry(
                        mode="deep_live",
                        dns=dns_res,
                        ssl=SslProbeResult(status="blocked", note="Skipped because DNS failed or was blocked by SSRF guard."),
                        rdap=rdap_res,
                        redirects=RedirectProbeResult(status="blocked", note="Skipped because DNS failed or was blocked."),
                        dom=DomAuditResult(status="blocked", note="Skipped because DNS failed or was blocked."),
                    )
                else:
                    tls_port = int(parsed.port) if parsed.port.isdigit() else 443
                    ssl_coro = probe_ssl(parsed.hostname, tls_port)
                    rdap_coro = (
                        probe_rdap(eval_res.domain_parts.registrableDomain)
                        if not eval_res.is_ip
                        else asyncio.sleep(0, result=RdapProbeResult(status="skipped", note="RDAP inapplicable to raw IP."))
                    )
                    http_coro = probe_http_and_dom(target_url, eval_res.domain_parts.registrableDomain)

                    ssl_res, rdap_res, (redirect_res, dom_res) = await asyncio.gather(
                        ssl_coro, rdap_coro, http_coro
                    )
                    telemetry = LiveTelemetry(
                        mode="deep_live",
                        dns=dns_res,
                        ssl=ssl_res,
                        rdap=rdap_res,
                        redirects=redirect_res,
                        dom=dom_res,
                    )
                    db.set_cached_intel(cache_key, telemetry.model_dump())

    final_risk, final_pillars, final_checks, final_advice = fuse_live_telemetry(
        eval_res, telemetry, source_label=source_label
    )
    telemetry.duration_ms = int((time.perf_counter() - t0) * 1000)

    level = "safe"
    pill = "LOW RISK"
    title = "No Major Spoofing Signals Found"
    desc = "Structure and live telemetry appear normal. Still confirm the domain matches the brand you expect before entering sensitive data."

    if final_risk >= 55:
        level = "danger"
        pill = "HIGH RISK • LIKELY FAKE"
        title = "Multiple Phishing & Spoofing Indicators"
        desc = f"Detected via {source_label}: strong signs of deception. Do not enter passwords, OTPs, PINs, or payment details."
    elif final_risk >= 24:
        level = "warn"
        pill = "SUSPICIOUS • CAUTION"
        title = "Unusual Signals Require Verification"
        desc = f"Detected via {source_label}: one or more red flags were found. Independently verify this site before trusting it."

    response = ScanResultResponse(
        input_url=parsed.raw,
        parsed=parsed,
        risk=final_risk,
        level=level,
        pill=pill,
        title=title,
        desc=desc,
        domainParts=eval_res.domain_parts,
        isIp=eval_res.is_ip,
        pillars=final_pillars,
        checks=final_checks,
        advice=final_advice,
        telemetry=telemetry,
    )

    if persist:
        scan_id, created_at = db.log_scan(
            url=parsed.raw,
            host=eval_res.domain_parts.registrableDomain,
            source_vector=source_label,
            risk=final_risk,
            level=level,
            pill=pill,
            payload=response.model_dump(),
        )
        response.scan_id = scan_id
        response.created_at = created_at

    return response
