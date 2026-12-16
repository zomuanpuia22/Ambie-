"""SSRF-guarded live forensic network probes (DNS, TLS, RDAP, Redirects, DOM)."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup
from cryptography import x509

from backend.config import settings
from backend.models.schemas import (
    DnsProbeResult,
    DomAuditResult,
    RdapProbeResult,
    RedirectHop,
    RedirectProbeResult,
    SslProbeResult,
)
from backend.services.heuristics import MESSAGE_PANIC_PHRASES, split_domain_parts

SENSITIVE_INPUT_TOKENS = ("pin", "cvv", "otp", "kyc", "aadhaar", "pan", "seed phrase", "mnemonic", "atm")
FAKE_SEAL_TOKENS = ("256-bit", "verified secure", "norton secured", "mcafee secure", "ssl verified")
USER_AGENT = "AEGIS-Sentinel-ForensicScanner/2.0 (+https://github.com/zomuanpuia22/Ambie-)"


def is_public_ip(ip_str: str) -> bool:
    """Return True only for globally routable public IP addresses (SSRF guard)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False
    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


async def probe_dns(hostname: str) -> DnsProbeResult:
    """Resolve hostname via system DNS and enforce SSRF public-IP validation."""
    loop = asyncio.get_running_loop()
    try:
        addr_info = await asyncio.wait_for(
            loop.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP),
            timeout=settings.dns_timeout,
        )
        ips = list(dict.fromkeys(item[4][0] for item in addr_info if item[4]))
        if not ips:
            return DnsProbeResult(status="error", resolved_ips=[], ssrf_safe=False, note="DNS returned no records.")

        all_public = all(is_public_ip(ip) for ip in ips)
        if not all_public:
            return DnsProbeResult(
                status="blocked",
                resolved_ips=ips[:6],
                ssrf_safe=False,
                note="Blocked by SSRF guard: target resolved to private, loopback, or reserved IP space.",
            )
        return DnsProbeResult(
            status="ok",
            resolved_ips=ips[:6],
            ssrf_safe=True,
            note=f"Resolved {len(ips)} public IP(s).",
        )
    except asyncio.TimeoutError:
        return DnsProbeResult(status="error", ssrf_safe=False, note="DNS resolution timed out.")
    except socket.gaierror as exc:
        return DnsProbeResult(status="error", ssrf_safe=False, note=f"DNS lookup failed ({exc.strerror or 'NXDOMAIN'}).")
    except Exception as exc:  # pragma: no cover - defensive guard
        return DnsProbeResult(status="error", ssrf_safe=False, note=f"DNS error: {exc}")


def _sync_fetch_tls(hostname: str, port: int) -> SslProbeResult:
    ctx = ssl.create_default_context()
    # Allow inspecting invalid/self-signed certs without crashing handshake
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    with socket.create_connection((hostname, port), timeout=settings.tls_timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            der_cert = tls_sock.getpeercert(binary_form=True)
            if not der_cert:
                return SslProbeResult(status="unavailable", note="No peer TLS certificate presented.")

            cert = x509.load_der_x509_certificate(der_cert)
            issuer_attrs = cert.issuer.rfc4514_string()
            subject_attrs = cert.subject.rfc4514_string()

            def _extract_cn_or_org(name: x509.Name) -> str:
                for oid in (x509.NameOID.ORGANIZATION_NAME, x509.NameOID.COMMON_NAME):
                    vals = name.get_attributes_for_oid(oid)
                    if vals:
                        return str(vals[0].value)
                return name.rfc4514_string()

            issuer = _extract_cn_or_org(cert.issuer)
            subject_cn = _extract_cn_or_org(cert.subject)
            valid_from = cert.not_valid_before_utc
            valid_until = cert.not_valid_after_utc
            days_rem = int((valid_until - datetime.now(timezone.utc)).total_seconds() // 86400)
            self_signed = issuer_attrs == subject_attrs

            san_count = 0
            try:
                san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                san_count = len(san_ext.value.get_values_for_type(x509.DNSName))
            except x509.ExtensionNotFound:
                san_count = 0

            return SslProbeResult(
                status="ok",
                issuer=issuer,
                subject_cn=subject_cn,
                valid_from=valid_from.date().isoformat(),
                valid_until=valid_until.date().isoformat(),
                days_remaining=days_rem,
                self_signed=self_signed,
                san_count=san_count,
                note="Live TLS handshake certificate parsed.",
            )


async def probe_ssl(hostname: str, port: int = 443) -> SslProbeResult:
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_sync_fetch_tls, hostname, port),
            timeout=settings.tls_timeout + 0.5,
        )
    except asyncio.TimeoutError:
        return SslProbeResult(status="unavailable", note="TLS handshake timed out.")
    except OSError as exc:
        return SslProbeResult(status="unavailable", note=f"TLS connection unavailable ({exc.strerror or type(exc).__name__}).")
    except Exception as exc:
        return SslProbeResult(status="error", note=f"TLS parse error: {exc}")


async def probe_rdap(registrable_domain: str) -> RdapProbeResult:
    """Query public RDAP bootstrap API for domain registration age and registrar."""
    url = f"https://rdap.org/domain/{registrable_domain}"
    try:
        async with httpx.AsyncClient(
            timeout=settings.rdap_timeout,
            follow_redirects=True,
            headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"},
        ) as client:
            resp = await client.get(url)
            if resp.status_code == 404:
                return RdapProbeResult(status="not_found", note="Domain not found in RDAP directory.")
            if resp.status_code >= 400:
                return RdapProbeResult(status="error", note=f"RDAP returned HTTP {resp.status_code}.")
            data = resp.json()
    except httpx.TimeoutException:
        return RdapProbeResult(status="error", note="RDAP lookup timed out.")
    except Exception as exc:
        return RdapProbeResult(status="error", note=f"RDAP unavailable: {type(exc).__name__}")

    created_iso: str | None = None
    age_days: int | None = None
    for event in data.get("events", []):
        if event.get("eventAction") in ("registration", "registered"):
            raw_date = event.get("eventDate")
            if raw_date:
                try:
                    dt = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    created_iso = dt.date().isoformat()
                    age_days = max(0, (datetime.now(timezone.utc) - dt).days)
                except ValueError:
                    created_iso = raw_date
                break

    registrar: str | None = None
    for entity in data.get("entities", []):
        if "registrar" in (entity.get("roles") or []):
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1:
                for item in vcard[1]:
                    if isinstance(item, list) and item and item[0] == "fn" and len(item) >= 4:
                        registrar = str(item[3])
                        break
            if not registrar:
                registrar = entity.get("handle")
            if registrar:
                break

    return RdapProbeResult(
        status="ok" if (created_iso or registrar) else "not_found",
        registrar=registrar,
        created_at=created_iso,
        domain_age_days=age_days,
        note="Verified via public RDAP registry." if created_iso else "RDAP record lacks registration event date.",
    )


def _audit_html_dom(html: str, final_url: str) -> DomAuditResult:
    soup = BeautifulSoup(html, "lxml")
    title = soup.title.string.strip()[:140] if soup.title and soup.title.string else None

    final_host = (urlparse(final_url).hostname or "").lower()
    final_reg = split_domain_parts(final_host).registrableDomain

    forms = soup.find_all("form")
    password_inputs = len(soup.find_all("input", attrs={"type": lambda v: v and v.lower() == "password"}))

    external_actions: list[str] = []
    for form in forms:
        action = (form.get("action") or "").strip()
        if not action or action.startswith("#") or action.lower().startswith("javascript:"):
            continue
        resolved_action = urljoin(final_url, action)
        action_host = (urlparse(resolved_action).hostname or "").lower()
        if action_host:
            action_reg = split_domain_parts(action_host).registrableDomain
            if action_reg and action_reg != final_reg and action_reg not in external_actions:
                external_actions.append(action_reg)

    visible_text = " ".join(soup.stripped_strings)[:12000].lower()
    sensitive_cues = [tok for tok in SENSITIVE_INPUT_TOKENS if tok in visible_text] if forms else []
    urgency_cues = [phrase for phrase in MESSAGE_PANIC_PHRASES if phrase in visible_text]
    fake_seal = any(tok in visible_text for tok in FAKE_SEAL_TOKENS)

    anchors = soup.find_all("a")
    dead_anchors = sum(1 for a in anchors if (a.get("href") or "").strip() in ("", "#", "#!"))
    dead_ratio = round(dead_anchors / len(anchors), 2) if anchors else 0.0

    return DomAuditResult(
        status="ok",
        page_title=title,
        form_count=len(forms),
        password_inputs=password_inputs,
        external_form_actions=external_actions[:5],
        sensitive_field_cues=sensitive_cues[:6],
        urgency_cues_in_page=urgency_cues[:5],
        dead_anchor_ratio=dead_ratio,
        fake_seal_detected=fake_seal,
        note="HTML inspected safely in memory (no scripts executed).",
    )


async def probe_http_and_dom(target_url: str, initial_reg_domain: str) -> tuple[RedirectProbeResult, DomAuditResult]:
    """Safely unroll HTTP redirects with per-hop SSRF validation and audit landing HTML."""
    hops: list[RedirectHop] = []
    current_url = target_url
    visited: set[str] = set()

    try:
        async with httpx.AsyncClient(
            timeout=settings.http_timeout,
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"},
        ) as client:
            resp: httpx.Response | None = None
            for _ in range(settings.max_redirects + 1):
                parsed = urlparse(current_url)
                if parsed.scheme not in ("http", "https") or not parsed.hostname:
                    return (
                        RedirectProbeResult(status="blocked", hops=hops, note="Blocked unsupported URL scheme."),
                        DomAuditResult(status="skipped", note="Skipped due to invalid scheme."),
                    )

                # Validate every redirect hop against SSRF before connecting
                hop_dns = await probe_dns(parsed.hostname)
                if not hop_dns.ssrf_safe:
                    return (
                        RedirectProbeResult(status="blocked", hops=hops, note=f"Hop blocked by SSRF guard ({parsed.hostname})."),
                        DomAuditResult(status="blocked", note="Blocked by SSRF guard."),
                    )

                if current_url in visited:
                    break
                visited.add(current_url)

                resp = await client.get(current_url)
                hops.append(RedirectHop(url=current_url, status_code=resp.status_code))

                if 300 <= resp.status_code < 400 and resp.headers.get("location"):
                    current_url = urljoin(current_url, resp.headers["location"])
                    continue
                break

            if resp is None:
                return (
                    RedirectProbeResult(status="error", note="No HTTP response received."),
                    DomAuditResult(status="skipped"),
                )

            final_host = (urlparse(current_url).hostname or "").lower()
            final_reg = split_domain_parts(final_host).registrableDomain
            cross_domain = bool(final_reg and final_reg != initial_reg_domain)

            redirect_res = RedirectProbeResult(
                status="ok",
                hops=hops,
                final_url=current_url,
                final_host=final_host,
                cross_domain_redirect=cross_domain,
                note=f"Followed {len(hops)} HTTP hop(s).",
            )

            content_type = (resp.headers.get("content-type") or "").lower()
            if "html" not in content_type:
                return redirect_res, DomAuditResult(
                    status="non_html",
                    note=f"Content-Type is '{content_type or 'unknown'}' (not HTML).",
                )

            raw_bytes = resp.content[: settings.max_html_bytes]
            html_text = raw_bytes.decode(resp.encoding or "utf-8", errors="replace")
            return redirect_res, _audit_html_dom(html_text, current_url)

    except httpx.TimeoutException:
        return (
            RedirectProbeResult(status="error", hops=hops, note="HTTP probe timed out."),
            DomAuditResult(status="error", note="Timed out before HTML could be inspected."),
        )
    except Exception as exc:
        return (
            RedirectProbeResult(status="error", hops=hops, note=f"HTTP probe error: {type(exc).__name__}"),
            DomAuditResult(status="error", note=f"Could not inspect HTML: {type(exc).__name__}"),
        )
