from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

from .executor import ExecutionResult
from .models import (
    ActionStatus,
    ActivitySnapshot,
    PolicyDecision,
    ActionRequest,
)


class DuplicateRequestError(Exception):
    """Raised when a request_id already exists in action_audits."""


def canonical_request_fingerprint(request: ActionRequest) -> str:
    canonical = {
        "request_id": request.request_id,
        "actor_id": request.actor_id,
        "action": request.action,
        "target_system": request.target_system,
        "payload": request.payload,
    }
    serialized = json.dumps(canonical, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS action_audits (
    request_id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_system TEXT NOT NULL,
    recipient_id TEXT,
    amount REAL,
    request_timestamp TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    request_hash TEXT,
    decision TEXT NOT NULL,
    status TEXT NOT NULL,
    matched_rules_json TEXT NOT NULL,
    evaluated_at TEXT NOT NULL,
    reviewed_by TEXT,
    reviewed_at TEXT,
    review_note TEXT,
    executed INTEGER NOT NULL DEFAULT 0,
    execution_target_url TEXT,
    execution_status_code INTEGER,
    execution_error TEXT,
    executed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_audits_actor_ts
    ON action_audits (actor_id, request_timestamp);

CREATE INDEX IF NOT EXISTS idx_audits_recipient_ts
    ON action_audits (recipient_id, request_timestamp);

CREATE INDEX IF NOT EXISTS idx_audits_status
    ON action_audits (status);
"""

EXTRA_COLUMNS: dict[str, str] = {
    "request_hash": "TEXT",
    "executed": "INTEGER NOT NULL DEFAULT 0",
    "execution_target_url": "TEXT",
    "execution_status_code": "INTEGER",
    "execution_error": "TEXT",
    "executed_at": "TEXT",
}


def _parse_iso(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class AuditStore:
    def __init__(self, db_path: str | Path = "bouncer.db") -> None:
        self.db_path = Path(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            existing_cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(action_audits)").fetchall()
            }
            for col_name, col_def in EXTRA_COLUMNS.items():
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE action_audits ADD COLUMN {col_name} {col_def}")

    def get_activity_snapshot(
        self,
        actor_id: str,
        recipient_id: str | None,
        reference_time: datetime,
    ) -> ActivitySnapshot:
        ref_utc = (
            reference_time.replace(tzinfo=timezone.utc)
            if reference_time.tzinfo is None
            else reference_time.astimezone(timezone.utc)
        )
        window_start = ref_utc - timedelta(hours=1)

        with self._connect() as conn:
            actor_rows = conn.execute(
                """
                SELECT request_timestamp, amount, status
                FROM action_audits
                WHERE actor_id = ? AND status != ?
                """,
                (actor_id, ActionStatus.BLOCKED.value),
            ).fetchall()

            recipient_rows = []
            if recipient_id:
                recipient_rows = conn.execute(
                    """
                    SELECT request_timestamp, status
                    FROM action_audits
                    WHERE recipient_id = ? AND status != ?
                    """,
                    (recipient_id, ActionStatus.BLOCKED.value),
                ).fetchall()

        actor_count = 0
        actor_sum = 0.0
        for row in actor_rows:
            ts = _parse_iso(row["request_timestamp"])
            if window_start <= ts <= ref_utc:
                actor_count += 1
                if row["amount"] is not None:
                    actor_sum += float(row["amount"])

        recipient_count = 0
        for row in recipient_rows:
            ts = _parse_iso(row["request_timestamp"])
            if window_start <= ts <= ref_utc:
                recipient_count += 1

        return ActivitySnapshot(
            actor_count_last_1h=actor_count,
            actor_sum_amount_last_1h=round(actor_sum, 4),
            recipient_count_last_1h=recipient_count,
        )

    def record_evaluation(
        self,
        request: ActionRequest,
        decision: PolicyDecision,
    ) -> None:
        req_ts = (
            request.timestamp.replace(tzinfo=timezone.utc)
            if request.timestamp.tzinfo is None
            else request.timestamp.astimezone(timezone.utc)
        )
        eval_ts = (
            decision.evaluated_at.replace(tzinfo=timezone.utc)
            if decision.evaluated_at.tzinfo is None
            else decision.evaluated_at.astimezone(timezone.utc)
        )

        raw_amount = request.get_field("payload.amount")
        amount = (
            float(raw_amount)
            if isinstance(raw_amount, (int, float)) and not isinstance(raw_amount, bool)
            else None
        )
        raw_recipient = request.get_field("payload.recipient_id")
        recipient_id = str(raw_recipient) if raw_recipient is not None else None

        matched_payload = [rule.model_dump(mode="json") for rule in decision.matched_rules]
        req_hash = canonical_request_fingerprint(request)

        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO action_audits (
                        request_id, actor_id, action, target_system,
                        recipient_id, amount, request_timestamp, payload_json,
                        request_hash, decision, status, matched_rules_json, evaluated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        request.request_id,
                        request.actor_id,
                        request.action,
                        request.target_system,
                        recipient_id,
                        amount,
                        req_ts.isoformat(),
                        json.dumps(request.payload),
                        req_hash,
                        decision.decision.value,
                        decision.status.value,
                        json.dumps(matched_payload),
                        eval_ts.isoformat(),
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise DuplicateRequestError(f"Duplicate request_id '{request.request_id}'.") from exc

    def record_execution(
        self,
        request_id: str,
        result: ExecutionResult,
    ) -> dict[str, Any] | None:
        exec_ts = (
            result.executed_at.replace(tzinfo=timezone.utc)
            if result.executed_at.tzinfo is None
            else result.executed_at.astimezone(timezone.utc)
        )
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE action_audits
                SET executed = ?,
                    execution_target_url = ?,
                    execution_status_code = ?,
                    execution_error = ?,
                    executed_at = ?
                WHERE request_id = ?
                """,
                (
                    1 if result.executed else 0,
                    result.target_url,
                    result.status_code,
                    result.error,
                    exec_ts.isoformat(),
                    request_id,
                ),
            )
            if cur.rowcount == 0:
                return None

        return self.get_record(request_id)

    def get_record(self, request_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM action_audits WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            return None
        record = dict(row)
        record["payload"] = json.loads(record.pop("payload_json"))
        record["matched_rules"] = json.loads(record.pop("matched_rules_json"))
        record["executed"] = bool(record.get("executed", 0))
        return record

    def list_pending_approvals(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM action_audits
                WHERE status = ?
                ORDER BY request_timestamp ASC
                """,
                (ActionStatus.PENDING_APPROVAL.value,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["payload"] = json.loads(item.pop("payload_json"))
            item["matched_rules"] = json.loads(item.pop("matched_rules_json"))
            item["executed"] = bool(item.get("executed", 0))
            results.append(item)
        return results

    def resolve_approval(
        self,
        request_id: str,
        *,
        approve: bool,
        reviewed_by: str,
        review_note: str | None = None,
    ) -> dict[str, Any] | None:
        new_status = ActionStatus.APPROVED.value if approve else ActionStatus.REJECTED.value
        reviewed_at = datetime.now(timezone.utc).isoformat()

        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE action_audits
                SET status = ?, reviewed_by = ?, reviewed_at = ?, review_note = ?
                WHERE request_id = ? AND status = ?
                """,
                (
                    new_status,
                    reviewed_by,
                    reviewed_at,
                    review_note,
                    request_id,
                    ActionStatus.PENDING_APPROVAL.value,
                ),
            )
            if cur.rowcount == 0:
                return None

        return self.get_record(request_id)