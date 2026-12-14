"""Merkle tree and integrity verification for HK2026."""

import re
from . import hklib


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def calculate_merkle_root(logs):
    """Calculate the Merkle root from events in their original order."""
    if not isinstance(logs, list) or not logs:
        raise ValueError("logs must be a non-empty list")

    leaves = hklib.merkle_leaves(logs)
    return hklib.merkle_root(leaves)


def generate_merkle_proof(logs, index):
    """Generate a Merkle proof for one event."""
    if not isinstance(logs, list) or not logs:
        raise ValueError("logs must be a non-empty list")

    if isinstance(index, bool) or not isinstance(index, int):
        raise TypeError("index must be an integer")

    if not 0 <= index < len(logs):
        raise IndexError("index out of range")

    leaves = hklib.merkle_leaves(logs)
    return hklib.merkle_proof(leaves, index)


def verify_event_proof(event, proof, expected_root):
    """Verify that an event belongs to a Merkle tree."""
    if not isinstance(expected_root, str):
        return False

    if not SHA256_RE.fullmatch(expected_root):
        return False

    if not isinstance(proof, list):
        return False

    try:
        leaf_hash = hklib.sha256_hex(hklib.canonical_json(event))
        return hklib.verify_merkle_proof(
            leaf_hash,
            proof,
            expected_root,
        )
    except (TypeError, ValueError, KeyError, IndexError):
        return False


# --- Custody chain verification -----------------------------------------------

def calculate_custody_hash(record):
    """Calculate the official custody hash for one batch record."""
    required = (
        "previous_hash",
        "batch_id",
        "payload_hash",
        "merkle_root",
        "created_at",
        "source_module",
        "pow_nonce",
        "pow_difficulty",
    )

    if not isinstance(record, dict):
        raise TypeError("record must be a dictionary")

    if any(field not in record for field in required):
        raise ValueError("missing custody field")

    for field in ("previous_hash", "payload_hash", "merkle_root"):
        value = record[field]
        if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
            raise ValueError(f"invalid {field}")

    for field in ("batch_id", "created_at", "source_module"):
        if not isinstance(record[field], str) or not record[field]:
            raise ValueError(f"invalid {field}")

    for field in ("pow_nonce", "pow_difficulty"):
        if isinstance(record[field], bool) or not isinstance(record[field], int):
            raise ValueError(f"invalid {field}")

    return hklib.custody_hash(
        previous_hash=record["previous_hash"],
        batch_id=record["batch_id"],
        payload_hash=record["payload_hash"],
        merkle_root=record["merkle_root"],
        created_at=record["created_at"],
        source_module=record["source_module"],
        pow_nonce=record["pow_nonce"],
        pow_difficulty=record["pow_difficulty"],
    )


def verify_custody_record(record):
    """Check whether one custody record has a valid current hash."""
    if not isinstance(record, dict):
        return False

    current_hash = record.get("current_hash")

    if not isinstance(current_hash, str) or not SHA256_RE.fullmatch(current_hash):
        return False

    try:
        calculated = calculate_custody_hash(record)
        return calculated == current_hash
    except (TypeError, ValueError, KeyError):
        return False


def verify_custody_chain(records):
    """
    Verify the complete custody chain in sequence order.
    The first record must reference the official genesis hash.
    """
    if not isinstance(records, (list, tuple)):
        return False

    previous_hash = hklib.GENESIS_HASH

    for record in records:
        if not isinstance(record, dict):
            return False

        if record.get("previous_hash") != previous_hash:
            return False

        if not verify_custody_record(record):
            return False

        previous_hash = record["current_hash"]

    return True

# --- Object integrity verification --------------------------------------------

def verify_object_integrity(object_data, expected_sha256):
    """Check whether object bytes match a trusted SHA-256 hash."""
    if not isinstance(object_data, bytes):
        return False

    if not isinstance(expected_sha256, str):
        return False

    if not SHA256_RE.fullmatch(expected_sha256):
        return False

    actual_sha256 = hklib.sha256_hex(object_data)

    return actual_sha256 == expected_sha256

# --- Restoration preparation from N2 ------------------------------------------

def prepare_n1_restoration(n1_data, n2_data, expected_sha256):
    """Return a healthy copy from N2 when the N1 object is corrupted."""

    if not isinstance(expected_sha256, str):
        raise ValueError("invalid expected SHA-256")

    if not SHA256_RE.fullmatch(expected_sha256):
        raise ValueError("invalid expected SHA-256")

    if not isinstance(n2_data, bytes):
        raise TypeError("N2 data must be bytes")

    if verify_object_integrity(n1_data, expected_sha256):
        return {
            "status": "already_valid",
            "data": n1_data,
            "source": "n1",
        }

    if not verify_object_integrity(n2_data, expected_sha256):
        raise ValueError("N2 copy is corrupted or invalid")

    return {
        "status": "restoration_ready",
        "data": n2_data,
        "source": "n2",
    }