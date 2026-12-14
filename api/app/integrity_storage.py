"""MinIO object verification and N1 restoration for HK2026."""

import asyncio
import io

from minio.error import S3Error

from .integrity import verify_object_integrity


BUCKET = "logs"


def _read_object(client, object_key):
    response = client.get_object(BUCKET, object_key)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


def restore_n1_from_n2(n1_client, n2_client, object_key, expected_sha256):
    """
    Restore a corrupted or missing N1 object from a verified N2 copy.
    N1 versioning preserves the previous version.
    """

    if not isinstance(object_key, str) or not object_key:
        raise ValueError("invalid object key")

    if not isinstance(expected_sha256, str):
        raise ValueError("invalid expected SHA-256")

    # Read N1. A missing object is treated as requiring restoration.
    try:
        n1_data = _read_object(n1_client, object_key)
    except S3Error as exc:
        if exc.code not in ("NoSuchKey", "NoSuchVersion", "NoSuchObject"):
            raise
        n1_data = None

    if n1_data is not None and verify_object_integrity(
        n1_data, expected_sha256
    ):
        return {
            "status": "already_valid",
            "source": "n1",
            "sha256": expected_sha256,
            "version_id": None,
        }

    # N2 is the trusted source. Never restore from an unverified copy.
    n2_data = _read_object(n2_client, object_key)

    if not verify_object_integrity(n2_data, expected_sha256):
        raise ValueError("N2 copy is corrupted or has an unexpected hash")

    # Write a new N1 version. Do not delete the old version.
    result = n1_client.put_object(
        BUCKET,
        object_key,
        io.BytesIO(n2_data),
        length=len(n2_data),
        content_type="application/json",
    )

    # Read back the newly written N1 object.
    restored_data = _read_object(n1_client, object_key)

    if not verify_object_integrity(restored_data, expected_sha256):
        raise RuntimeError("N1 restoration verification failed")

    if restored_data != n2_data:
        raise RuntimeError("N1 and N2 copies differ after restoration")

    return {
        "status": "restored",
        "source": "n2",
        "sha256": expected_sha256,
        "version_id": result.version_id,
        "size": len(restored_data),
    }


async def restore_n1_from_n2_async(
    n1_client, n2_client, object_key, expected_sha256
):
    """Run synchronous MinIO operations without blocking the event loop."""
    return await asyncio.to_thread(
        restore_n1_from_n2,
        n1_client,
        n2_client,
        object_key,
        expected_sha256,
    )
