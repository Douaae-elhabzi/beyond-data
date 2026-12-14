"""Crypto-erasure service for HK2026 using Psycopg 3."""
from . import integrity_service, ingestion, hklib
import hmac

from .audit import append_audit_entry


async def erase_subject_key(
    conn,
    subject_pseudo,
    jury_token,
    expected_jury_token,
    approval_a,
    expected_approval_a,
    approval_b,
    expected_approval_b,
):
    """Destroy a subject's wrapped encryption key after dual approval."""

    if not expected_jury_token or not hmac.compare_digest(
        str(jury_token or ""), str(expected_jury_token)
    ):
        raise PermissionError("Invalid jury token")

    if not expected_approval_a or not hmac.compare_digest(
        str(approval_a or ""), str(expected_approval_a)
    ):
        raise PermissionError("Approval A is missing or invalid")

    if not expected_approval_b or not hmac.compare_digest(
        str(approval_b or ""), str(expected_approval_b)
    ):
        raise PermissionError("Approval B is missing or invalid")

    if not isinstance(subject_pseudo, str) or not subject_pseudo.strip():
        raise ValueError("Invalid subject pseudonym")

    subject_pseudo = subject_pseudo.strip()

    async with conn.transaction():
        cur = await conn.execute(
            """
            SELECT wrapped_key, destroyed_at
            FROM subject_keys
            WHERE subject_pseudo = %s
            FOR UPDATE
            """,
            (subject_pseudo,),
        )
        row = await cur.fetchone()

        if row is None:
            raise LookupError("Subject key not found")

        wrapped_key, destroyed_at = row

        if destroyed_at is not None or wrapped_key is None:
            return {
                "status": "already_erased",
                "subject_pseudo": subject_pseudo,
            }

        await conn.execute(
            """
            UPDATE subject_keys
            SET wrapped_key = NULL,
                destroyed_at = NOW()
            WHERE subject_pseudo = %s
            """,
            (subject_pseudo,),
        )

        await append_audit_entry(
            conn=conn,
            action="privacy.crypto_erasure",
            result="success",
            role="privacy_operator",
            details={
                "subject_pseudo": subject_pseudo,
                "key_destroyed": True,
            },
        )

    return {
        "status": "erased",
        "subject_pseudo": subject_pseudo,
    }


async def get_erasure_status(conn, subject_pseudo):
    """Return erasure status without exposing the encryption key."""

    cur = await conn.execute(
        """
        SELECT destroyed_at
        FROM subject_keys
        WHERE subject_pseudo = %s
        """,
        (subject_pseudo,),
    )
    row = await cur.fetchone()

    if row is None:
        return {"status": "not_found"}

    destroyed_at = row[0]

    if destroyed_at is not None:
        return {
            "status": "erased",
            "destroyed_at": destroyed_at.isoformat(),
        }

    return {"status": "active"}