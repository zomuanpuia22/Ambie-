"""Pytest suite for AEGIS // Sentinel backend."""

from __future__ import annotations

import io
import os
import tempfile

import cv2
import numpy as np
import pytest
from fastapi.testclient import TestClient

from backend.db.database import DatabaseManager
from backend.services.heuristics import detect_panic_phrases, extract_urls_from_text, parse_target_url
from backend.services.network_probe import is_public_ip


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """Provide a FastAPI TestClient backed by an isolated temporary SQLite database."""
    test_db = DatabaseManager(str(tmp_path / "test_aegis.db"))
    monkeypatch.setattr("backend.main.db", test_db)
    monkeypatch.setattr("backend.services.orchestrator.db", test_db)

    from backend.main import app

    return TestClient(app)


def test_health_and_architecture(client: TestClient):
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "online"
    assert body["engines"]["heuristics_4pillar"] is True
    assert body["engines"]["opencv_qr_decoder"] is True

    arch = client.get("/api/architecture")
    assert arch.status_code == 200
    assert len(arch.json()["layers"]) == 4


def test_ssrf_guard_blocks_private_and_reserved_ips():
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("10.0.0.5") is False
    assert is_public_ip("192.168.1.1") is False
    assert is_public_ip("169.254.169.254") is False
    assert is_public_ip("198.51.100.42") is False  # TEST-NET-2
    assert is_public_ip("8.8.8.8") is True


def test_url_scan_phishing_and_persistence(client: TestClient):
    phishing = "http://login.paypal.com.verify-account-now.xyz/signin?session=urgent&redirect=http://evil.ru"
    res = client.post("/api/scan/url", json={"url": phishing, "deep_scan": False})
    assert res.status_code == 200
    data = res.json()
    assert data["level"] == "danger"
    assert data["risk"] >= 55
    assert data["domainParts"]["registrableDomain"] == "verify-account-now.xyz"
    assert data["scan_id"] is not None

    # Verify history & stats reflect the persisted scan
    hist = client.get("/api/history").json()
    assert len(hist) == 1
    assert hist[0]["host"] == "verify-account-now.xyz"

    stats = client.get("/api/stats").json()
    assert stats["total_scans"] == 1
    assert stats["danger_scans"] == 1


def test_url_scan_safe_brand(client: TestClient):
    res = client.post("/api/scan/url", json={"url": "https://github.com/login", "deep_scan": False})
    assert res.status_code == 200
    data = res.json()
    assert data["level"] == "safe"
    assert data["risk"] < 24
    assert data["domainParts"]["registrableDomain"] == "github.com"


def test_ssrf_reserved_ip_deep_scan_never_connects(client: TestClient):
    res = client.post(
        "/api/scan/url",
        json={"url": "https://accounts.google.com@198.51.100.42:8443/oauth", "deep_scan": True},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["level"] == "danger"
    assert data["telemetry"]["dns"]["status"] == "blocked"
    assert data["telemetry"]["dns"]["ssrf_safe"] is False


def test_sms_extraction_and_scan(client: TestClient):
    msg = (
        "Dear Customer, your SBI YONO account has been temporarily blocked due to pending PAN KYC. "
        "Click http://sbi-kyc-verify.xyz/yono within 2 hours to avoid permanent freeze."
    )
    res = client.post("/api/scan/sms", json={"text": msg, "deep_scan": False})
    assert res.status_code == 200
    body = res.json()
    assert "http://sbi-kyc-verify.xyz/yono" in body["extracted_urls"]
    assert "temporarily blocked" in body["panic_phrases"]
    assert body["primary_scan"]["level"] == "danger"


def test_quiz_submit_and_clear_history(client: TestClient):
    qres = client.post("/api/quiz/submit", json={"score": 6, "total": 6, "rank": "APEX CYBER SENTINEL"})
    assert qres.status_code == 200
    assert qres.json()["accuracy_pct"] == 100.0

    client.post("/api/scan/url", json={"url": "https://icloud.com", "deep_scan": False})
    del_res = client.delete("/api/history")
    assert del_res.status_code == 200
    assert del_res.json()["deleted"] == 1
    assert client.get("/api/history").json() == []


def test_qr_upload_graceful_non_qr(client: TestClient):
    blank = np.full((120, 120, 3), 255, dtype=np.uint8)
    ok, buf = cv2.imencode(".png", blank)
    assert ok
    res = client.post(
        "/api/scan/qr",
        files={"file": ("blank.png", io.BytesIO(buf.tobytes()), "image/png")},
        data={"deep_scan": "false"},
    )
    assert res.status_code == 200
    assert res.json()["payload_type"] == "not_found"


def test_extract_and_parse_helpers():
    urls = extract_urls_from_text("Visit bit.ly/3xPowerPay or https://example.com/a.")
    assert "bit.ly/3xPowerPay" in urls
    assert "https://example.com/a" in urls
    assert "disconnected tonight" in detect_panic_phrases("Your power will be disconnected tonight!")
    assert parse_target_url("not a valid url") is None
