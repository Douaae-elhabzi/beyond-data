
"""Background integrity verification and N1 repair service."""

import asyncio
import hashlib
import json
import re
from datetime import datetime, timezone

from minio.error import S3Error

from .integrity_storage import (
    _read_object,
    restore_n1_from_n2_async,
)
from .audit import append_audit_entry


BUCKET = "logs"
BATCH_LIMIT = 100
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _as_dict(row, cursor):
    """Convert a Psycopg tuple row into a dictionary."""
    return dict(
        zip(
            (column.name for column in cursor.description),
            row,
        )
    )


def _json_object(value):
    """Normalize a PostgreSQL JSONB value."""
    if isinstance(value, str):
        value = json.loads(value)

    if not isinstance(value, dict):
        raise ValueError("Invalid custody storage metadata")

    return value


def _is_missing_object(exc):
    """Return True only for known MinIO missing-object errors."""
    return isinstance(exc, S3Error) and exc.code in (
        "NoSuchKey",
        "NoSuchVersion",
        "NoSuchObject",
    )


async def _read_minio(client, key):
    """Read a MinIO object without blocking the event loop."""
    return await asyncio.to_thread(
        _read_object,
        client,
        key,
    )


async def verify_batch(app, batch):
    """
    Verify N1 using the independently verified N2 manifest.
    Restore N1 automatically if it is missing or corrupted.
    """
    batch_id = str(batch["batch_id"])
    storage = _json_object(batch["storage"])

    n1_info = storage.get("n1", {}).get("archive") or {}
    n2_info = storage.get("n2", {}).get("archive") or {}
    manifest_info = storage.get("n2", {}).get("manifest") or {}

    n1_key = n1_info.get("key")
    n2_key = n2_info.get("key")
    manifest_key = manifest_info.get("key")

    if not n1_key or not n2_key or not manifest_key:
        raise ValueError(
            "Missing N1/N2 archive or N2 manifest metadata"
        )

    if n1_key != n2_key:
        raise ValueError("N1 and N2 archive keys do not match")

    # 1. Read the manifest from N2.
    manifest_bytes = await _read_minio(
        app.state.minio["n2"],
        manifest_key,
    )

    manifest = json.loads(manifest_bytes.decode("utf-8"))
    expected_hash = manifest.get("archive_object_hash")

    if (
        not isinstance(expected_hash, str)
        or not SHA256_RE.fullmatch(expected_hash)
    ):
        raise ValueError("Invalid archive hash in N2 manifest")

    # 2. Verify N2 itself before trusting it as a repair source.
    n2_data = await _read_minio(
        app.state.minio["n2"],
        n2_key,
    )

    actual_n2_hash = hashlib.sha256(n2_data).hexdigest()

    if actual_n2_hash != expected_hash:
        raise ValueError(
            "N2 archive does not match its manifest"
        )

    # 3. Read N1. A missing object is treated as corruption.
    try:
        n1_data = await _read_minio(
            app.state.minio["n1"],
            n1_key,
        )
        n1_hash = hashlib.sha256(n1_data).hexdigest()

    except S3Error as exc:
        if not _is_missing_object(exc):
            raise

        n1_data = None
        n1_hash = None

    if n1_hash == expected_hash:
        async with app.state.db.connection(timeout=5) as conn:
            await conn.execute(
                """
                UPDATE custody
                SET integrity_status = 'valid',
                    last_verified_at = %s
                WHERE batch_id = %s
                """,
                (datetime.now(timezone.utc), batch_id),
            )

        return {
            "batch_id": batch_id,
            "status": "valid",
        }

    # 4. Record the corruption before attempting restoration.
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            """
            INSERT INTO integrity_incidents (
                batch_id,
                node,
                object_key,
                expected_sha256,
                found_sha256,
                status
            )
            VALUES (%s, 'n1', %s, %s, %s, 'open')
            RETURNING id
            """,
            (
                batch_id,
                n1_key,
                expected_hash,
                n1_hash,
            ),
        )

        incident_row = await cur.fetchone()
        incident_id = incident_row[0]

        await conn.execute(
            """
            UPDATE custody
            SET integrity_status = 'corrupt',
                last_verified_at = %s
            WHERE batch_id = %s
            """,
            (datetime.now(timezone.utc), batch_id),
        )

        await append_audit_entry(
            conn,
            action="integrity_corruption_detected",
            result="detected",
            details={
                "batch_id": batch_id,
                "node": "n1",
                "object_key": n1_key,
                "incident_id": incident_id,
                "missing": n1_data is None,
            },
        )

    # 5. Restore N1 using the verified N2 copy.
    try:
        restoration = await restore_n1_from_n2_async(
            app.state.minio["n1"],
            app.state.minio["n2"],
            n1_key,
            expected_hash,
        )

        if restoration["status"] not in (
            "restored",
            "already_valid",
        ):
            raise RuntimeError(
                "Unexpected N1 restoration status"
            )

        # 6. Close the incident after successful verification.
        async with app.state.db.connection(timeout=5) as conn:
            await conn.execute(
                """
                UPDATE integrity_incidents
                SET status = 'resolved',
                    resolved_at = %s
                WHERE id = %s
                """,
                (
                    datetime.now(timezone.utc),
                    incident_id,
                ),
            )

            await conn.execute(
                """
                UPDATE custody
                SET integrity_status = 'restored',
                    last_verified_at = %s
                WHERE batch_id = %s
                """,
                (
                    datetime.now(timezone.utc),
                    batch_id,
                ),
            )

            await append_audit_entry(
                conn,
                action="integrity_n1_restored",
                result="success",
                details={
                    "batch_id": batch_id,
                    "node": "n1",
                    "object_key": n1_key,
                    "source": "n2",
                },
            )

        return {
            "batch_id": batch_id,
            "status": "restored",
            "incident_id": incident_id,
        }

    except Exception as exc:
        # Keep the incident open if restoration failed.
        async with app.state.db.connection(timeout=5) as conn:
            await append_audit_entry(
                conn,
                action="integrity_n1_restoration_failed",
                result="failure",
                details={
                    "batch_id": batch_id,
                    "node": "n1",
                    "object_key": n1_key,
                    "incident_id": incident_id,
                    "error": str(exc)[:300],
                },
            )

        raise


async def verify_recent_batches(app, limit=BATCH_LIMIT):
    """
    Verify recent custody batches.
    One failed batch must not stop the verification of others.
    """
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            """
            SELECT batch_id, storage
            FROM custody
            ORDER BY received_at DESC
            LIMIT %s
            """,
            (limit,),
        )

        rows = await cur.fetchall()
        batches = [
            _as_dict(row, cur)
            for row in rows
        ]

    results = []

    for batch in batches:
        try:
            result = await verify_batch(app, batch)

        except Exception as exc:
            result = {
                "batch_id": str(batch["batch_id"]),
                "status": "error",
                "error": str(exc),
            }

        results.append(result)

    return results


async def integrity_verifier_loop(app, interval_seconds=10):
    """Run periodic integrity verification."""
    interval = max(
        1,
        min(int(interval_seconds), 10),
    )

    while True:
        try:
            await verify_recent_batches(app)

        except asyncio.CancelledError:
            raise

        except Exception:
            # Keep the verifier alive after transient failures.
            pass

        await asyncio.sleep(interval)
