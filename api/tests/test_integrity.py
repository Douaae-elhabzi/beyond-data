import pytest

from api.app import hklib
from api.app.integrity import (
    calculate_merkle_root,
    generate_merkle_proof,
    verify_event_proof,
    calculate_custody_hash,
    verify_custody_record,
    verify_custody_chain,
    verify_object_integrity,
    prepare_n1_restoration,
)


def test_merkle_proof():
    logs = [
        {"id": 1, "action": "login"},
        {"id": 2, "action": "logout"},
        {"id": 3, "action": "upload"},
    ]

    root = calculate_merkle_root(logs)
    proof = generate_merkle_proof(logs, 0)

    assert verify_event_proof(logs[0], proof, root) is True

    modified = {"id": 1, "action": "modified"}
    assert verify_event_proof(modified, proof, root) is False


def test_custody_chain():
    record1 = {
        "previous_hash": hklib.GENESIS_HASH,
        "batch_id": "batch-001",
        "payload_hash": "a" * 64,
        "merkle_root": "b" * 64,
        "created_at": "2026-12-14T16:00:00Z",
        "source_module": "test",
        "pow_nonce": 123,
        "pow_difficulty": 4,
    }
    record1["current_hash"] = calculate_custody_hash(record1)

    record2 = {
        "previous_hash": record1["current_hash"],
        "batch_id": "batch-002",
        "payload_hash": "c" * 64,
        "merkle_root": "d" * 64,
        "created_at": "2026-12-14T16:01:00Z",
        "source_module": "test",
        "pow_nonce": 456,
        "pow_difficulty": 4,
    }
    record2["current_hash"] = calculate_custody_hash(record2)

    assert verify_custody_record(record1) is True
    assert verify_custody_chain([record1, record2]) is True

    record2["previous_hash"] = "f" * 64
    assert verify_custody_chain([record1, record2]) is False


def test_object_integrity():
    original = b"HK2026 original data"
    expected_hash = hklib.sha256_hex(original)

    assert verify_object_integrity(original, expected_hash) is True
    assert verify_object_integrity(b"modified data", expected_hash) is False


def test_restoration_from_n2():
    healthy = b"HK2026 healthy batch"
    corrupted = b"HK2026 corrupted batch"
    expected_hash = hklib.sha256_hex(healthy)

    result = prepare_n1_restoration(corrupted, healthy, expected_hash)

    assert result["status"] == "restoration_ready"
    assert result["source"] == "n2"
    assert result["data"] == healthy


def test_restoration_rejected_if_n2_corrupted():
    healthy = b"HK2026 healthy batch"
    corrupted = b"HK2026 corrupted batch"
    expected_hash = hklib.sha256_hex(healthy)

    with pytest.raises(ValueError):
        prepare_n1_restoration(corrupted, corrupted, expected_hash)
