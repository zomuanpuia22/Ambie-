"""SQLite persistence & threat intelligence cache for AEGIS // Sentinel."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.config import settings
from backend.models.schemas import HistoryEntry, ThreatStatsResponse


class DatabaseManager:
    """Thread-safe SQLite store for scan logs, probe caches, and quiz telemetry."""

    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or settings.db_path
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scan_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    host TEXT NOT NULL,
                    source_vector TEXT NOT NULL,
                    risk INTEGER NOT NULL,
                    level TEXT NOT NULL,
                    pill TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scan_logs_created
                    ON scan_logs(created_at DESC);

                CREATE TABLE IF NOT EXISTS intel_cache (
                    cache_key TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    cached_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS quiz_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    score INTEGER NOT NULL,
                    total INTEGER NOT NULL,
                    rank TEXT NOT NULL,
                    accuracy_pct REAL NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def log_scan(
        self,
        *,
        url: str,
        host: str,
        source_vector: str,
        risk: int,
        level: str,
        pill: str,
        payload: dict[str, Any],
    ) -> tuple[int, str]:
        created_at = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO scan_logs (url, host, source_vector, risk, level, pill, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (url, host, source_vector, risk, level, pill, json.dumps(payload), created_at),
            )
            return int(cursor.lastrowid), created_at

    def get_history(self, limit: int = 20) -> list[HistoryEntry]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, url, host, source_vector, risk, level, pill, created_at
                FROM scan_logs
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(limit, 100)),),
            ).fetchall()
        return [
            HistoryEntry(
                id=row["id"],
                url=row["url"],
                host=row["host"],
                source_vector=row["source_vector"],
                risk=row["risk"],
                level=row["level"],
                pill=row["pill"],
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def clear_history(self) -> int:
        with self._lock, self._connect() as conn:
            cursor = conn.execute("DELETE FROM scan_logs")
            return cursor.rowcount

    def get_cached_intel(self, cache_key: str, ttl_seconds: int) -> dict[str, Any] | None:
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json, cached_at FROM intel_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            if now - float(row["cached_at"]) > ttl_seconds:
                conn.execute("DELETE FROM intel_cache WHERE cache_key = ?", (cache_key,))
                return None
            return json.loads(row["payload_json"])

    def set_cached_intel(self, cache_key: str, payload: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO intel_cache (cache_key, payload_json, cached_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    cached_at = excluded.cached_at
                """,
                (cache_key, json.dumps(payload), time.time()),
            )

    def log_quiz_attempt(self, *, score: int, total: int, rank: str) -> dict[str, Any]:
        accuracy = round((score / total) * 100.0, 1)
        created_at = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO quiz_attempts (score, total, rank, accuracy_pct, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (score, total, rank, accuracy, created_at),
            )
            attempt_id = int(cursor.lastrowid)
        return {
            "attempt_id": attempt_id,
            "score": score,
            "total": total,
            "rank": rank,
            "accuracy_pct": accuracy,
            "created_at": created_at,
        }

    def get_stats(self) -> ThreatStatsResponse:
        with self._lock, self._connect() as conn:
            scan_agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN level = 'danger' THEN 1 ELSE 0 END) AS danger_cnt,
                    SUM(CASE WHEN level = 'warn' THEN 1 ELSE 0 END) AS warn_cnt,
                    SUM(CASE WHEN level = 'safe' THEN 1 ELSE 0 END) AS safe_cnt,
                    COALESCE(AVG(risk), 0) AS avg_risk
                FROM scan_logs
                """
            ).fetchone()

            quiz_agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS attempts,
                    COALESCE(AVG(accuracy_pct), 0) AS avg_acc
                FROM quiz_attempts
                """
            ).fetchone()

            top_rows = conn.execute(
                """
                SELECT host, COUNT(*) AS hits, MAX(risk) AS max_risk
                FROM scan_logs
                GROUP BY host
                ORDER BY hits DESC, max_risk DESC
                LIMIT 5
                """
            ).fetchall()

        return ThreatStatsResponse(
            total_scans=int(scan_agg["total"] or 0),
            danger_scans=int(scan_agg["danger_cnt"] or 0),
            warn_scans=int(scan_agg["warn_cnt"] or 0),
            safe_scans=int(scan_agg["safe_cnt"] or 0),
            avg_risk=round(float(scan_agg["avg_risk"] or 0.0), 1),
            quiz_attempts=int(quiz_agg["attempts"] or 0),
            avg_quiz_accuracy=round(float(quiz_agg["avg_acc"] or 0.0), 1),
            top_hosts=[
                {"host": row["host"], "hits": int(row["hits"]), "max_risk": int(row["max_risk"])}
                for row in top_rows
            ],
        )


db = DatabaseManager()
