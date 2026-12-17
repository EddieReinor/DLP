import json
import logging
import getpass
import socket
import sqlite3
import threading
from datetime import datetime, timedelta
from typing import Optional


class DLPStorage:
    def __init__(self, db_path: str = "dlp_inspections.db") -> None:
        self.db_path = db_path
        self.logger = logging.getLogger("DLPStorage")
        self.conn: sqlite3.Connection | None = None
        # Соединение общее для потоков GUI и защищено блокировкой.
        self._lock = threading.RLock()
        self._connect()
        self._create_tables()

    def _connect(self) -> None:
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=10)
        self.conn.row_factory = sqlite3.Row
        self.logger.info("Connected to database: %s", self.db_path)

    def _create_tables(self) -> None:
        assert self.conn is not None
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS inspections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                violation_count INTEGER DEFAULT 0,
                violations_json TEXT,
                sanitized_text TEXT,
                original_preview TEXT,
                policy_action TEXT,
                processing_time REAL,
                violation_types TEXT,
                violation_message TEXT,
                computer_name TEXT,
                user_name TEXT
            )
            """
        )
        self._ensure_column("inspections", "violation_types", "TEXT")
        self._ensure_column("inspections", "violation_message", "TEXT")
        self._ensure_column("inspections", "computer_name", "TEXT")
        self._ensure_column("inspections", "user_name", "TEXT")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_timestamp ON inspections(timestamp)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_status ON inspections(status)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_source ON inspections(source)")
        self.conn.commit()

    def _ensure_column(self, table: str, column: str, column_type: str) -> None:
        assert self.conn is not None
        columns = {row["name"] for row in self.conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_type}")

    def save_inspection(self, source: str, result: dict) -> None:
        with self._lock:
            if self.conn is None:
                self._connect()
            violations = result.get("violations", [])
            violation_types = ", ".join(sorted({item.get("type", "UNKNOWN") for item in violations}))
            violation_message = self._build_violation_message(result)
            self.conn.execute(
                """
                INSERT INTO inspections
                (timestamp, source, status, violation_count, violations_json,
                 sanitized_text, original_preview, policy_action, processing_time,
                 violation_types, violation_message, computer_name, user_name)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.now().isoformat(),
                    source,
                    result.get("status", "UNKNOWN"),
                    len(violations),
                    json.dumps(violations, ensure_ascii=False),
                    result.get("sanitized_data", ""),
                    result.get("original_text", "")[:500],
                    result.get("policy_decision", {}).get("action", "N/A"),
                    result.get("processing_time", 0),
                    violation_types,
                    violation_message,
                    socket.gethostname(),
                    getpass.getuser(),
                ),
            )
            self.conn.commit()

    def _build_violation_message(self, result: dict) -> str:
        violations = result.get("violations", [])
        original_text = (result.get("original_text") or "").replace("\r", " ").replace("\n", " ")
        if not violations:
            return original_text[:240]

        first = violations[0]
        snippet = (first.get("snippet") or "").replace("\r", " ").replace("\n", " ")
        entity_type = first.get("type", "UNKNOWN")
        if snippet:
            return f"{entity_type}: {snippet}"[:240]
        return f"{entity_type}: {original_text[:200]}"[:240]

    @staticmethod
    def _cutoff_iso(days: int) -> str:
        """Возвращает границу периода в формате timestamp записей."""
        return (datetime.now() - timedelta(days=days)).isoformat()

    def get_inspections(
        self,
        limit: int = 100,
        status: Optional[str] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
    ) -> list[dict]:
        with self._lock:
            return self._get_inspections(limit, status, start_date, end_date)

    def _get_inspections(
        self,
        limit: int,
        status: Optional[str],
        start_date: Optional[str],
        end_date: Optional[str],
    ) -> list[dict]:
        assert self.conn is not None
        query = "SELECT * FROM inspections WHERE 1=1"
        params: list = []

        if status:
            query += " AND status = ?"
            params.append(status)
        if start_date:
            query += " AND timestamp >= ?"
            params.append(start_date)
        if end_date:
            query += " AND timestamp <= ?"
            params.append(end_date)

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        cursor = self.conn.execute(query, params)
        return [self._normalize_inspection(dict(row)) for row in cursor.fetchall()]

    def _normalize_inspection(self, row: dict) -> dict:
        violations = []
        try:
            violations = json.loads(row.get("violations_json") or "[]")
        except json.JSONDecodeError:
            violations = []

        if not row.get("violation_types") and violations:
            row["violation_types"] = ", ".join(sorted({item.get("type", "UNKNOWN") for item in violations}))
        if not row.get("violation_message"):
            if violations:
                first = violations[0]
                row["violation_message"] = f"{first.get('type', 'UNKNOWN')}: {first.get('snippet', '')}"[:240]
            else:
                row["violation_message"] = (row.get("original_preview") or "")[:240]
        if not row.get("computer_name"):
            row["computer_name"] = socket.gethostname()
        if not row.get("user_name"):
            row["user_name"] = getpass.getuser()

        return row

    def get_statistics(self, days: int = 7) -> dict:
        with self._lock:
            return self._get_statistics(days)

    def _get_statistics(self, days: int) -> dict:
        assert self.conn is not None
        cutoff = self._cutoff_iso(days)
        cursor = self.conn.execute(
            """
            SELECT
                status,
                COUNT(*) as count,
                AVG(violation_count) as avg_violations,
                MAX(violation_count) as max_violations,
                AVG(processing_time) as avg_processing_time
            FROM inspections
            WHERE timestamp >= ?
            GROUP BY status
            """,
            (cutoff,),
        )
        rows = cursor.fetchall()

        total_cursor = self.conn.execute(
            """
            SELECT
                COUNT(*) as total,
                SUM(CASE WHEN status = 'VIOLATION' THEN 1 ELSE 0 END) as violations,
                SUM(CASE WHEN status = 'CLEAN' THEN 1 ELSE 0 END) as clean,
                SUM(CASE WHEN status = 'ERROR' THEN 1 ELSE 0 END) as errors
            FROM inspections
            WHERE timestamp >= ?
            """,
            (cutoff,),
        )
        total_stats = dict(total_cursor.fetchone())

        return {
            "period_days": days,
            "total": total_stats["total"],
            "violations_count": total_stats["violations"],
            "clean_count": total_stats["clean"],
            "errors_count": total_stats["errors"],
            "details": [dict(row) for row in rows],
        }

    def delete_old_records(self, days: int = 30) -> int:
        cutoff = self._cutoff_iso(days)
        with self._lock:
            assert self.conn is not None
            cursor = self.conn.execute(
                """
                DELETE FROM inspections
                WHERE timestamp < ?
                """,
                (cutoff,),
            )
            deleted = cursor.rowcount
            self.conn.commit()
            return deleted

    def delete_inspections(self, ids: list[int]) -> int:
        """Удаляет записи по идентификаторам, возвращает число удалённых."""
        prepared = [int(value) for value in ids if value is not None]
        if not prepared:
            return 0

        with self._lock:
            if self.conn is None:
                return 0
            placeholders = ",".join("?" for _ in prepared)
            cursor = self.conn.execute(
                f"DELETE FROM inspections WHERE id IN ({placeholders})",
                prepared,
            )
            self.conn.commit()
            return cursor.rowcount

    def delete_all_inspections(self) -> int:
        """Удаляет всю историю проверок, возвращает число удалённых записей."""
        with self._lock:
            if self.conn is None:
                return 0
            cursor = self.conn.execute("DELETE FROM inspections")
            self.conn.commit()
            return cursor.rowcount

    def close(self) -> None:
        with self._lock:
            if self.conn:
                self.conn.close()
                self.conn = None

    def __enter__(self) -> "DLPStorage":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()
