"""Append-only hash-chained audit log for HK2026."""
import hashlib
import json
from datetime import datetime, timezone

GENESIS_HASH = "0" * 64
AUDIT_LOCK_ID = 20261214


def canonical_json(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, default=str,
    ).encode("utf-8")


def normalize_timestamp(at):
    if isinstance(at, datetime):
        if at.tzinfo is None:
            at = at.replace(tzinfo=timezone.utc)
        return at.isoformat()
    if isinstance(at, str):
        return at
    raise TypeError("at must be a datetime or string")


def audit_entry_content(at, action, role, case_id, reason, result, details):
    return {
        "at": normalize_timestamp(at),
        "action": action,
        "role": role,
        "case_id": case_id,
        "reason": reason,
        "result": result,
        "details": details or {},
    }


def calculate_audit_hash(previous_hash, content):
    if (
        not isinstance(previous_hash, str)
        or len(previous_hash) != 64
        or any(c not in "0123456789abcdef" for c in previous_hash)
    ):
        raise ValueError("Invalid previous audit hash")

    return hashlib.sha256(
        previous_hash.encode("utf-8") + canonical_json(content)
    ).hexdigest()


def verify_audit_chain(records):
    previous_hash = GENESIS_HASH

    for record in records:
        content = audit_entry_content(
            at=record["at"],
            action=record["action"],
            role=record["role"],
            case_id=record["case_id"],
            reason=record["reason"],
            result=record["result"],
            details=record["details"],
        )

        if record["previous_hash"] != previous_hash:
            return False

        expected_hash = calculate_audit_hash(previous_hash, content)
        if record["current_hash"] != expected_hash:
            return False

        previous_hash = record["current_hash"]

    return True


def _row_to_dict(cursor, row):
    if row is None:
        return None
    return dict(zip((column.name for column in cursor.description), row))


async def append_audit_entry(
    conn, action, result, role=None, case_id=None,
    reason=None, details=None,
):
    """Append one audit entry using Psycopg 3."""
    if not action or not result:
        raise ValueError("action and result are required")

    safe_details = details or {}
    if not isinstance(safe_details, dict):
        raise ValueError("details must be a dictionary")

    at = datetime.now(timezone.utc)

    async with conn.transaction():
        await conn.execute(
            "SELECT pg_advisory_xact_lock(%s)",
            (AUDIT_LOCK_ID,),
        )

        cur = await conn.execute(
            "SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        )
        previous_row = await cur.fetchone()
        previous = previous_row[0] if previous_row else GENESIS_HASH

        content = audit_entry_content(
            at, action, role, case_id, reason, result, safe_details
        )
        current_hash = calculate_audit_hash(previous, content)

        cur = await conn.execute(
            """
            INSERT INTO audit_log (
                at, action, role, case_id, reason, result,
                details, previous_hash, current_hash
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
            RETURNING seq, at, action, result, previous_hash, current_hash
            """,
            (
                at, action, role, case_id, reason, result,
                json.dumps(safe_details, ensure_ascii=False),
                previous, current_hash,
            ),
        )
        row = await cur.fetchone()

    return _row_to_dict(cur, row)


async def verify_audit_database(conn):
    """Load and verify the complete audit chain using Psycopg 3."""
    cur = await conn.execute(
        """
        SELECT at, action, role, case_id, reason, result,
               details, previous_hash, current_hash
        FROM audit_log
        ORDER BY seq ASC
        """
    )

    rows = await cur.fetchall()
    records = [_row_to_dict(cur, row) for row in rows]

    for record in records:
        if isinstance(record["details"], str):
            record["details"] = json.loads(record["details"])

    return verify_audit_chain(records)
