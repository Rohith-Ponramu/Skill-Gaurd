"""SQLite persistence for scans, installations, and egress audit events."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from skillguard.models import EgressEvent, InstallationRecord, ScanRecord


class SkillGuardDB:
    """Lightweight SQLite store for local scan history and installation state."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    skill_name TEXT NOT NULL,
                    canonical_source TEXT NOT NULL,
                    bundle_sha256 TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS installations (
                    installation_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    skill_name TEXT NOT NULL,
                    target_agent TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    destination_path TEXT NOT NULL,
                    bundle_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    installed_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS egress_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT,
                    timestamp TEXT NOT NULL,
                    privacy_mode TEXT NOT NULL,
                    destination TEXT NOT NULL,
                    data_class TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    allowed INTEGER NOT NULL,
                    reason TEXT NOT NULL
                );
                """
            )

    def save_scan(self, scan: ScanRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                (scan_id, skill_name, canonical_source, bundle_sha256, verdict, created_at, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan.scan_id,
                    scan.artifact.skill_name,
                    scan.artifact.canonical_source,
                    scan.artifact.bundle_sha256,
                    scan.policy.verdict.value,
                    scan.created_at.isoformat(),
                    scan.model_dump_json(),
                ),
            )
            for ev in scan.egress_events:
                self._insert_egress(conn, ev, scan.scan_id)

    def _insert_egress(
        self, conn: sqlite3.Connection, ev: EgressEvent, scan_id: str | None
    ) -> None:
        conn.execute(
            """
            INSERT INTO egress_events
            (scan_id, timestamp, privacy_mode, destination, data_class, purpose, allowed, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                ev.timestamp.isoformat(),
                ev.privacy_mode.value,
                ev.destination,
                ev.data_class,
                ev.purpose,
                1 if ev.allowed else 0,
                ev.reason,
            ),
        )

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
        if row is None:
            return None
        return ScanRecord.model_validate_json(row["payload_json"])

    def list_scans(self, limit: int = 25) -> list[dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, skill_name, verdict, bundle_sha256, created_at, canonical_source
                FROM scans ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def save_installation(self, record: InstallationRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO installations
                (installation_id, scan_id, skill_name, target_agent, scope, destination_path,
                 bundle_sha256, status, installed_at, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.installation_id,
                    record.scan_id,
                    record.skill_name,
                    record.target_agent,
                    record.scope,
                    record.destination_path,
                    record.bundle_sha256,
                    record.status,
                    record.installed_at.isoformat(),
                    record.model_dump_json(),
                ),
            )

    def get_installation(self, installation_id: str) -> InstallationRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM installations WHERE installation_id = ?",
                (installation_id,),
            ).fetchone()
        if row is None:
            return None
        return InstallationRecord.model_validate_json(row["payload_json"])

    def list_installations(self, limit: int = 25) -> list[dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT installation_id, scan_id, skill_name, target_agent, scope, status, destination_path
                FROM installations ORDER BY installed_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
