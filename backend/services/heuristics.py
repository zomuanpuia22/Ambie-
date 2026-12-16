"""Core 4-Pillar & 8-Point forensic URL + message heuristic engine."""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse

from backend.models.schemas import (
    DomainParts,
    ForensicCheck,
    LiveTelemetry,
    ParsedUrlInfo,
    PillarState,
    PillarsSummary,
)

TARGETED_BRANDS = [
    {"name": "PayPal", "domain": "paypal.com", "tokens": ["paypal"]},
    {"name": "Google", "domain": "google.com", "tokens": ["google", "gmail", "youtube"]},
    {"name": "Microsoft", "domain": "microsoft.com", "tokens": ["microsoft", "office365", "outlook", "onedrive"]},
    {"name": "Apple", "domain": "apple.com", "tokens": ["apple", "icloud"]},
    {"name": "Amazon", "domain": "amazon.com", "tokens": ["amazon", "aws"]},
    {"name": "Netflix", "domain": "netflix.com", "tokens": ["netflix"]},
    {"name": "GitHub", "domain": "github.com", "tokens": ["github"]},
    {"name": "Instagram", "domain": "instagram.com", "tokens": ["instagram"]},
    {"name": "Facebook", "domain": "facebook.com", "tokens": ["facebook", "meta"]},
    {"name": "Chase", "domain": "chase.com", "tokens": ["chase"]},
    {"name": "Binance", "domain": "binance.com", "tokens": ["binance", "coinbase", "metamask"]},
    {"name": "SBI", "domain": "onlinesbi.sbi", "tokens": ["onlinesbi", "sbionline", "sbi"]},
    {"name": "HDFC", "domain": "hdfcbank.com", "tokens": ["hdfcbank", "hdfc"]},
    {"name": "IndiaPost", "domain": "indiapost.gov.in", "tokens": ["indiapost"]},
    {"name": "Paytm", "domain": "paytm.com", "tokens": ["paytm"]},
    {"name": "DHL", "domain": "dhl.com", "tokens": ["dhl"]},
    {"name": "NovaPay", "domain": "novapay.com", "tokens": ["novapay"]},
]

TRUSTED_EXACT_DOMAINS = {
    "paypal.com", "google.com", "gmail.com", "youtube.com",
    "microsoft.com", "live.com", "outlook.com", "apple.com",
    "icloud.com", "amazon.com", "amazon.in", "netflix.com",
    "github.com", "instagram.com", "facebook.com", "chase.com",
    "binance.com", "coinbase.com", "onlinesbi.sbi", "hdfcbank.com",
    "indiapost.gov.in", "paytm.com", "dhl.com", "wikipedia.org",
    "mozilla.org", "cloudflare.com",
}

HIGH_RISK_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov",
    "click", "work", "loan", "win", "bid", "buzz", "rest", "cam", "ru",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy",
}

PHISHING_KEYWORDS = [
    "verify", "verification", "urgent", "suspend", "suspended", "locked",
    "unlock", "security-alert", "signin", "login", "auth", "oauth",
    "kyc", "wallet", "claim", "prize", "bonus", "giveaway", "refund",
    "confirm", "update-billing", "redelivery", "recover", "reset", "netbanking",
]

MESSAGE_PANIC_PHRASES = [
    "disconnected tonight", "will be cut", "temporarily blocked", "permanent freeze",
    "within 2 hours", "immediately", "urgent", "last warning", "legal action",
    "pending pan kyc", "update kyc", "incomplete address", "redelivery fee",
    "account suspended", "unusual activity", "claim your prize", "expire today",
    "penalty", "power cut", "electricity power",
]

REDIRECT_PARAM_KEYS = ["redirect", "next", "url", "target", "dest", "goto", "continue", "return_to"]

MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "co.in", "org.in", "net.in",
    "gov.in", "com.au", "co.jp", "com.br", "co.za",
}


def levenshtein(a: str, b: str) -> int:
    m, n = len(a), len(b)
    dp = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m + 1):
        dp[i][0] = i
    for j in range(n + 1):
        dp[0][j] = j
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
    return dp[m][n]


def normalize_leet(value: str) -> str:
    return (
        value.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())


def is_ip_address(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    if re.fullmatch(r"0x[0-9a-fA-F]+|\d{8,12}", clean):
        return True
    return False


def split_domain_parts(hostname: str) -> DomainParts:
    if is_ip_address(hostname):
        return DomainParts(subdomain="", registrableDomain=hostname, sld=hostname, tld="")
    clean = hostname.rstrip(".").lower()
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 1:
        return DomainParts(subdomain="", registrableDomain=clean, sld=clean, tld="")
    last_two = ".".join(parts[-2:])
    if len(parts) >= 3 and last_two in MULTI_PART_SUFFIXES:
        return DomainParts(
            subdomain=".".join(parts[:-3]),
            registrableDomain=".".join(parts[-3:]),
            sld=parts[-3],
            tld=last_two,
        )
    return DomainParts(
        subdomain=".".join(parts[:-2]),
        registrableDomain=".".join(parts[-2:]),
        sld=parts[-2],
        tld=parts[-1],
    )


def parse_target_url(raw_input: str) -> ParsedUrlInfo | None:
    trimmed = raw_input.strip()
    if not trimmed:
        return None

    had_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", trimmed))
    candidate = trimmed if had_scheme else f"https://{trimmed}"

    try:
        parsed = urlparse(candidate)
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            return None
        if "." not in hostname and not is_ip_address(hostname):
            return None
        port = str(parsed.port) if parsed.port else ""
        return ParsedUrlInfo(
            raw=trimmed,
            hadExplicitScheme=had_scheme,
            protocol=parsed.scheme.lower() or "https",
            username=parsed.username or "",
            password=parsed.password or "",
            hostname=hostname,
            port=port,
            pathname=parsed.path or "/",
            search=f"?{parsed.query}" if parsed.query else "",
            hash=f"#{parsed.fragment}" if parsed.fragment else "",
        )
    except ValueError:
        return None


def extract_urls_from_text(text: str) -> list[str]:
    matches: list[str] = []
    seen_lower: set[str] = set()

    explicit_re = re.compile(r"https?://[^\s\"'<>()]+", re.IGNORECASE)
    for m in explicit_re.findall(text):
        cleaned = re.sub(r"[.,;!?)]+$", "", m)
        if cleaned.lower() not in seen_lower:
            matches.append(cleaned)
            seen_lower.add(cleaned.lower())

    bare_re = re.compile(
        r"\b(?:[a-z0-9-]+\.)+(?:com|org|net|in|xyz|top|tk|ml|ga|cf|gq|ly|co|io|info|biz|ru|gov|edu|sbi|zip|mov)(?:/[^\s\"'<>()]*)?",
        re.IGNORECASE,
    )
    for m in bare_re.findall(text):
        cleaned = re.sub(r"[.,;!?)]+$", "", m)
        if not any(cleaned.lower() in existing for existing in seen_lower):
            matches.append(cleaned)
            seen_lower.add(cleaned.lower())

    return matches


def detect_panic_phrases(text: str) -> list[str]:
    lower = text.lower()
    return [phrase for phrase in MESSAGE_PANIC_PHRASES if phrase in lower]


@dataclass
class HeuristicEvaluation:
    risk: int
    domain_parts: DomainParts
    is_ip: bool
    is_shortener: bool
    is_exact_trusted: bool
    pillars: PillarsSummary
    checks: list[ForensicCheck]
    advice: list[str]


def evaluate_url_heuristics(
    info: ParsedUrlInfo,
    *,
    source_label: str = "Direct URL",
    panic_phrases: list[str] | None = None,
) -> HeuristicEvaluation:
    domain_parts = split_domain_parts(info.hostname)
    subdomain = domain_parts.subdomain
    registrable = domain_parts.registrableDomain
    sld = domain_parts.sld
    tld = domain_parts.tld

    is_exact_trusted = registrable in TRUSTED_EXACT_DOMAINS
    is_ip = is_ip_address(info.hostname)
    is_shortener = registrable in URL_SHORTENERS
    external_panic = panic_phrases or []

    risk = 0
    checks: list[ForensicCheck] = []
    advice: list[str] = []

    p1 = PillarState(state="pass", badge="CLEAR", text="No lookalike domain or homograph spoofing detected.")
    p2 = PillarState(state="pass", badge="VERIFIED", text="Encrypted HTTPS over a standard domain extension.")
    p3 = PillarState(state="pass", badge="CLEAN", text="No '@', raw IP, shortener, or open-redirect traps found.")
    p4 = PillarState(state="pass", badge="CALM", text="No high-pressure urgency or panic lure detected.")

    # 1. Transport Protocol, SSL & Port
    if info.protocol != "https":
        risk += 18
        p2.state = "fail"
        p2.badge = "NO SSL"
        p2.text = f"Plain {info.protocol.upper()} lacks SSL encryption. Verify domain age before trusting."
        checks.append(
            ForensicCheck(
                name="HTTPS & SSL Integrity",
                status="fail",
                label="UNENCRYPTED",
                detail=f"Uses {info.protocol.upper()} without SSL/TLS encryption. Never enter passwords or card details.",
            )
        )
        advice.append("Do not submit credentials on plain HTTP sites; traffic can be intercepted or altered.")
    elif not info.hadExplicitScheme:
        risk += 4
        p2.state = "warn"
        p2.badge = "CHECK SSL"
        p2.text = "Protocol omitted; verify valid HTTPS & check domain registration age."
        checks.append(
            ForensicCheck(
                name="HTTPS & SSL Integrity",
                status="warn",
                label="SCHEME OMITTED",
                detail="Input omitted http:// or https://. Always confirm the browser loads HTTPS with a trusted domain.",
            )
        )
    elif info.port and info.port not in ("443", "80"):
        risk += 14
        p3.state = "warn"
        p3.badge = f"PORT :{info.port}"
        p3.text = f"Non-standard port :{info.port} detected—common in rogue login servers."
        checks.append(
            ForensicCheck(
                name="HTTPS & SSL Integrity",
                status="warn",
                label=f"PORT :{info.port}",
                detail=f"Uses non-standard port :{info.port}, often seen on ad-hoc phishing servers.",
            )
        )
    else:
        checks.append(
            ForensicCheck(
                name="HTTPS & SSL Integrity",
                status="pass",
                label="ENCRYPTED",
                detail="HTTPS scheme detected. Live TLS certificate and RDAP domain age checks verify authenticity.",
            )
        )

    # 2. Host Masking (@), Raw IP & Open Redirect Params
    query_params = parse_qs(info.search.lstrip("?"))
    redirect_keys_found = [k for k in REDIRECT_PARAM_KEYS if k in query_params]
    slash_pos = info.raw.find("/", 8)
    at_pos = info.raw.find("@")
    has_at_mask = bool(info.username or info.password or (at_pos != -1 and at_pos < (len(info.raw) if slash_pos == -1 else slash_pos)))

    if has_at_mask:
        risk += 34
        p3.state = "fail"
        p3.badge = "@ TRAP"
        p3.text = f"Deceptive '@' credential mask hides true host ({info.hostname})."
        checks.append(
            ForensicCheck(
                name="Host Masking & Redirect Traps",
                status="fail",
                label="@ USERINFO TRAP",
                detail=f"Contains '@' before the real host ({info.hostname}). Browsers ignore text before '@'.",
            )
        )
        advice.append("Treat any URL with '@' in the domain section as deceptive—everything before '@' is ignored.")
    elif is_ip:
        risk += 32
        p3.state = "fail"
        p3.badge = "RAW IP"
        p3.text = f"Connects to raw IP ({info.hostname}) instead of a registered domain."
        checks.append(
            ForensicCheck(
                name="Host Masking & Redirect Traps",
                status="fail",
                label="RAW IP HOST",
                detail=f"Connects directly to IP ({info.hostname}) instead of a verifiable domain name.",
            )
        )
        advice.append("Legitimate consumer banks and services never ask you to log in on a bare IP address.")
    elif not is_exact_trusted and redirect_keys_found:
        risk += 14
        p3.state = "warn"
        p3.badge = "REDIRECT PARAM"
        p3.text = f"Query parameter (?{redirect_keys_found[0]}=) may bounce users to another site."
        checks.append(
            ForensicCheck(
                name="Host Masking & Redirect Traps",
                status="warn",
                label="REDIRECT TRAP",
                detail=f"Uses redirect parameter ({', '.join(redirect_keys_found)}) on an unverified domain.",
            )
        )
    else:
        checks.append(
            ForensicCheck(
                name="Host Masking & Redirect Traps",
                status="pass",
                label="CLEAN HOST",
                detail="No '@' credential masking, raw IP literals, or suspicious open-redirect parameters.",
            )
        )

    # 3. Brand Typosquatting & Lookalike Impersonation
    spoof_match: dict[str, str] | None = None
    if not is_ip and not is_exact_trusted:
        normalized_sld = normalize_leet(sld)
        compact_host = normalize_leet(info.hostname.replace(".", ""))
        for brand in TARGETED_BRANDS:
            for token in brand["tokens"]:
                if registrable != brand["domain"] and (token in sld or token in normalized_sld):
                    spoof_match = {
                        "brand": str(brand["name"]),
                        "official": str(brand["domain"]),
                        "reason": f'Domain embeds "{token}" (or leet-speak variant) while owned by {registrable} instead of {brand["domain"]}.',
                    }
                    break
                dist = levenshtein(normalized_sld, token)
                if len(token) >= 5 and 0 < dist <= 2:
                    spoof_match = {
                        "brand": str(brand["name"]),
                        "official": str(brand["domain"]),
                        "reason": f'Domain "{sld}" closely mimics "{token}" (edit distance {dist}) — classic typosquatting.',
                    }
                    break
                if subdomain and (token in subdomain or token in compact_host):
                    spoof_match = {
                        "brand": str(brand["name"]),
                        "official": str(brand["domain"]),
                        "reason": f'Subdomain references "{brand["name"]}" while true registered domain is {registrable}.',
                    }
                    break
            if spoof_match:
                break

    if spoof_match:
        risk += 36
        p1.state = "fail"
        p1.badge = f"SPOOF: {spoof_match['brand'].upper()}"
        p1.text = f"Impersonates {spoof_match['brand']} ({spoof_match['official']}) via {registrable}."
        checks.append(
            ForensicCheck(
                name="Brand Spoof & Typosquat",
                status="fail",
                label=f"MIMICS {spoof_match['brand'].upper()}",
                detail=spoof_match["reason"],
            )
        )
        advice.append(f"If you intended to visit {spoof_match['brand']}, navigate directly to {spoof_match['official']} via bookmark.")
    else:
        if is_exact_trusted:
            p1.badge = "OFFICIAL"
            p1.text = f"Exact match for known official domain {registrable}."
        checks.append(
            ForensicCheck(
                name="Brand Spoof & Typosquat",
                status="pass",
                label="VERIFIED BRAND" if is_exact_trusted else "NO SPOOF MATCH",
                detail=(
                    f"Matches known official domain ({registrable})."
                    if is_exact_trusted
                    else "No obvious similarity or leet-speak impersonation of major targeted brands."
                ),
            )
        )

    # 4. IDN Homograph / Punycode / Non-ASCII
    has_punycode = any(lbl.startswith("xn--") for lbl in info.hostname.split("."))
    has_non_ascii = any(ord(ch) > 127 for ch in info.raw)
    if has_punycode or has_non_ascii:
        risk += 48 if has_punycode else 38
        p1.state = "fail"
        p1.badge = "HOMOGRAPH"
        p1.text = "Punycode ('xn--') or non-ASCII lookalike glyphs detected in domain."
        checks.append(
            ForensicCheck(
                name="IDN / Homograph Defense",
                status="fail",
                label="PUNYCODE (xn--)" if has_punycode else "NON-ASCII CHARS",
                detail="Contains internationalized Punycode or non-ASCII glyphs used to visually imitate Latin letters.",
            )
        )
        advice.append("Inspect Punycode ('xn--') domains carefully—lookalike Unicode glyphs can disguise fake brand names.")
    else:
        checks.append(
            ForensicCheck(
                name="IDN / Homograph Defense",
                status="pass",
                label="PURE ASCII",
                detail="Hostname uses standard ASCII characters with no Punycode ('xn--') encoding.",
            )
        )

    # 5. Subdomain Depth & Deceptive Nesting
    sub_labels = [lbl for lbl in subdomain.split(".") if lbl] if subdomain else []
    domain_looks_like_url = any(ext in subdomain for ext in (".com", ".org", ".net"))
    if domain_looks_like_url or len(sub_labels) >= 3:
        risk += 26 if domain_looks_like_url else 14
        if p1.state == "pass":
            p1.state = "fail" if domain_looks_like_url else "warn"
            p1.badge = "SUBDOMAIN TRICK"
            p1.text = f'Subdomain "{subdomain}" obscures real owner {registrable}.'
        checks.append(
            ForensicCheck(
                name="Subdomain Architecture",
                status="fail" if domain_looks_like_url else "warn",
                label="DECEPTIVE SUBDOMAIN" if domain_looks_like_url else f"{len(sub_labels)} SUBDOMAINS",
                detail=(
                    f'Subdomain "{subdomain}" impersonates a full domain name before the real owner ({registrable}).'
                    if domain_looks_like_url
                    else f"Deeply nested subdomain chain ({len(sub_labels)} levels) can push the real domain out of view."
                ),
            )
        )
    else:
        checks.append(
            ForensicCheck(
                name="Subdomain Architecture",
                status="pass",
                label="STANDARD DEPTH",
                detail=f"Clean subdomain ({subdomain}) attached to {registrable}." if sub_labels else f"Direct root domain ({registrable}).",
            )
        )

    # 6. TLD Age/Abuse Risk & URL Shorteners
    if is_shortener:
        risk += 26
        if p3.state != "fail":
            p3.state = "warn"
        p3.badge = "SHORTENER MASK"
        p3.text = f"Shortener ({registrable}) hides final redirect target."
        checks.append(
            ForensicCheck(
                name="TLD Age & Link Transparency",
                status="warn",
                label="SHORTENED LINK",
                detail=f"{registrable} hides the real destination via server redirect. Live probe attempts to expand destination.",
            )
        )
        advice.append("Never trust shortened links in unsolicited SMS/WhatsApp alerts without expanding the final destination first.")
    elif tld in HIGH_RISK_TLDS:
        risk += 18
        if p2.state == "pass":
            p2.state = "warn"
            p2.badge = f"RISKY .{tld.upper()}"
            p2.text = f"Disposable .{tld} TLD—frequently newly registered for short-lived scams."
        checks.append(
            ForensicCheck(
                name="TLD Age & Link Transparency",
                status="warn",
                label=f"HIGH-ABUSE .{tld.upper()}",
                detail=f"The .{tld} extension is low-cost and heavily abused in newly registered phishing campaigns.",
            )
        )
        advice.append(f"Verify the registration age of {registrable}—scam domains are often under 30 days old.")
    else:
        checks.append(
            ForensicCheck(
                name="TLD Age & Link Transparency",
                status="pass",
                label=f".{tld.upper()} STANDARD" if tld else "N/A",
                detail=f"Uses standard .{tld} extension without URL-shortener masking." if tld else "No TLD present.",
            )
        )

    # 7. Urgency & Panic Signals
    lower_full = f"{info.hostname}{info.pathname}{info.search}".lower()
    matched_keywords = [kw for kw in PHISHING_KEYWORDS if kw in lower_full]
    total_urgency = (0 if is_exact_trusted else len(matched_keywords)) + len(external_panic)

    if total_urgency >= 2:
        risk += 24 if external_panic else 18
        p4.state = "fail"
        p4.badge = f"{total_urgency} PANIC CUES"
        p4.text = (
            f"Message & link use panic triggers ({', '.join(external_panic[:2])})."
            if external_panic
            else f"Multiple lure terms ({', '.join(matched_keywords[:3])}) on unverified domain."
        )
        checks.append(
            ForensicCheck(
                name="Text & Page Urgency Signals",
                status="fail",
                label=f"{total_urgency} TRIGGER TERMS",
                detail=f"High-pressure lure terms detected across {source_label} ({', '.join((external_panic + matched_keywords)[:4])}).",
            )
        )
    elif total_urgency == 1:
        risk += 10
        p4.state = "warn"
        p4.badge = "1 LURE TERM"
        first_term = external_panic[0] if external_panic else matched_keywords[0]
        p4.text = f'Detected urgency/auth cue ("{first_term}").'
        checks.append(
            ForensicCheck(
                name="Text & Page Urgency Signals",
                status="warn",
                label="1 LURE TERM",
                detail=f'Contains sensitive trigger "{first_term}". Verify ownership independently.',
            )
        )
    else:
        checks.append(
            ForensicCheck(
                name="Text & Page Urgency Signals",
                status="pass",
                label="LOW LURE SIGNAL",
                detail=(
                    "Auth keywords appear on an officially recognized domain."
                    if is_exact_trusted
                    else "No suspicious urgency, cutoff threat, or KYC lure keywords detected."
                ),
            )
        )

    # 8. Structural Complexity
    hyphen_count = registrable.count("-")
    entropy = shannon_entropy(sld)
    if len(info.raw) > 110 or hyphen_count >= 3 or (entropy > 4.0 and len(sld) > 14):
        risk += 12
        checks.append(
            ForensicCheck(
                name="Structural Complexity",
                status="warn",
                label=f"{hyphen_count} HYPHENS" if hyphen_count >= 3 else "HIGH COMPLEXITY",
                detail=f"Unusual domain hyphenation ({hyphen_count}) or length ({len(info.raw)} chars) often indicates generated phishing links.",
            )
        )
    else:
        checks.append(
            ForensicCheck(
                name="Structural Complexity",
                status="pass",
                label="NORMAL PROFILE",
                detail=f"Clean structural length ({len(info.raw)} chars) and normal character entropy ({entropy:.2f}).",
            )
        )

    return HeuristicEvaluation(
        risk=risk,
        domain_parts=domain_parts,
        is_ip=is_ip,
        is_shortener=is_shortener,
        is_exact_trusted=is_exact_trusted,
        pillars=PillarsSummary(p1=p1, p2=p2, p3=p3, p4=p4),
        checks=checks,
        advice=advice,
    )


def fuse_live_telemetry(
    eval_res: HeuristicEvaluation,
    telemetry: LiveTelemetry,
    *,
    source_label: str,
) -> tuple[int, PillarsSummary, list[ForensicCheck], list[str]]:
    """Merge live DNS/TLS/RDAP/Redirect/DOM probes into heuristic scores and checks."""
    risk = eval_res.risk
    pillars = eval_res.pillars.model_copy(deep=True)
    checks = list(eval_res.checks)
    advice = list(eval_res.advice)

    # A. Live RDAP Domain Age Fusion (Pillar 2)
    if telemetry.rdap.status == "ok" and telemetry.rdap.domain_age_days is not None:
        age = telemetry.rdap.domain_age_days
        if age < 30 and not eval_res.is_exact_trusted:
            risk += 24
            pillars.p2.state = "fail"
            pillars.p2.badge = f"AGE: {age}D NEW"
            pillars.p2.text = f"Newly registered domain ({age} days old via RDAP)—high phishing indicator."
            checks.append(
                ForensicCheck(
                    name="RDAP Domain Registration Age",
                    status="fail",
                    label=f"{age} DAYS OLD",
                    detail=f"Registered {age} days ago ({telemetry.rdap.created_at or 'unknown date'}). Phishing sites are typically <30 days old.",
                    source="live_probe",
                )
            )
            advice.append(f"Avoid trusting {eval_res.domain_parts.registrableDomain}: RDAP shows it was created only {age} days ago.")
        elif age < 90 and not eval_res.is_exact_trusted:
            risk += 10
            if pillars.p2.state == "pass":
                pillars.p2.state = "warn"
                pillars.p2.badge = f"AGE: {age}D"
                pillars.p2.text = f"Young domain ({age} days old via RDAP). Verify organization identity."
            checks.append(
                ForensicCheck(
                    name="RDAP Domain Registration Age",
                    status="warn",
                    label=f"{age} DAYS OLD",
                    detail=f"Registered {age} days ago via {telemetry.rdap.registrar or 'registrar'}.",
                    source="live_probe",
                )
            )
        else:
            checks.append(
                ForensicCheck(
                    name="RDAP Domain Registration Age",
                    status="pass",
                    label=f"{age} DAYS OLD",
                    detail=f"Established domain registered {age} days ago ({telemetry.rdap.registrar or 'RDAP verified'}).",
                    source="live_probe",
                )
            )

    # B. Live TLS Certificate Fusion (Pillar 2)
    if telemetry.ssl.status == "ok":
        if telemetry.ssl.self_signed:
            risk += 22
            pillars.p2.state = "fail"
            pillars.p2.badge = "SELF-SIGNED TLS"
            pillars.p2.text = "Server presented a self-signed TLS certificate not trusted by public CAs."
            checks.append(
                ForensicCheck(
                    name="Live TLS Certificate Audit",
                    status="fail",
                    label="SELF-SIGNED",
                    detail="Certificate issuer equals subject; not issued by a trusted public Certificate Authority.",
                    source="live_probe",
                )
            )
        else:
            checks.append(
                ForensicCheck(
                    name="Live TLS Certificate Audit",
                    status="pass",
                    label="CA ISSUED",
                    detail=f"Issuer: {telemetry.ssl.issuer or 'Public CA'} • Expires in {telemetry.ssl.days_remaining}d.",
                    source="live_probe",
                )
            )

    # C. Redirect Chain & Shortener Expansion Fusion (Pillar 3)
    if telemetry.redirects.status == "ok" and telemetry.redirects.hops:
        if telemetry.redirects.cross_domain_redirect and not eval_res.is_exact_trusted:
            risk += 16
            if pillars.p3.state == "pass":
                pillars.p3.state = "warn"
            pillars.p3.badge = f"{len(telemetry.redirects.hops)} REDIRECTS"
            pillars.p3.text = f"Redirects across domains to {telemetry.redirects.final_host or 'another host'}."
            checks.append(
                ForensicCheck(
                    name="Live Redirect Chain Unroller",
                    status="warn",
                    label=f"{len(telemetry.redirects.hops)} HOPS",
                    detail=f"Redirected to final host: {telemetry.redirects.final_host} ({telemetry.redirects.final_url}).",
                    source="live_probe",
                )
            )
        else:
            checks.append(
                ForensicCheck(
                    name="Live Redirect Chain Unroller",
                    status="pass",
                    label=f"{len(telemetry.redirects.hops)} HOP(S)",
                    detail=f"Resolved cleanly to {telemetry.redirects.final_host or eval_res.domain_parts.registrableDomain}.",
                    source="live_probe",
                )
            )

    # D. Live DOM / Hidden Form / Credential Trap Audit (Pillar 3 & 4)
    if telemetry.dom.status == "ok":
        dom = telemetry.dom
        dom_flags: list[str] = []
        if dom.external_form_actions and not eval_res.is_exact_trusted:
            risk += 20
            dom_flags.append(f"external form action ({dom.external_form_actions[0]})")
        if dom.sensitive_field_cues and not eval_res.is_exact_trusted:
            risk += 16
            dom_flags.append(f"sensitive fields ({', '.join(dom.sensitive_field_cues[:3])})")
        if dom.fake_seal_detected and not eval_res.is_exact_trusted:
            risk += 10
            dom_flags.append("inline trust-seal copy")

        if dom_flags:
            pillars.p3.state = "fail"
            pillars.p3.badge = "DOM FORM TRAP"
            pillars.p3.text = f"Live page DOM exposes {', '.join(dom_flags)}."
            checks.append(
                ForensicCheck(
                    name="Live DOM & Form Forensics",
                    status="fail",
                    label="HARVESTING SIGNALS",
                    detail=f"HTML audit found {dom.form_count} form(s), {dom.password_inputs} password field(s): {', '.join(dom_flags)}.",
                    source="live_probe",
                )
            )
        else:
            checks.append(
                ForensicCheck(
                    name="Live DOM & Form Forensics",
                    status="pass",
                    label="CLEAN DOM",
                    detail=f"Inspected live HTML ({dom.form_count} forms, {dom.password_inputs} password fields); no external exfiltration actions.",
                    source="live_probe",
                )
            )

        if dom.urgency_cues_in_page and not eval_res.is_exact_trusted:
            risk += 14
            pillars.p4.state = "fail"
            pillars.p4.badge = "PAGE URGENCY"
            pillars.p4.text = f"Live page body uses urgency phrases ({', '.join(dom.urgency_cues_in_page[:2])})."

    clamped_risk = min(100, max(2, round(risk)))
    if not advice:
        advice.append("Verify the true destination host box above matches the exact organization you expect.")
        advice.append("Enable multi-factor authentication (MFA) so a leaked password alone cannot compromise your account.")

    return clamped_risk, pillars, checks, advice
