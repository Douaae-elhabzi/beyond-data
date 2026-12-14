
import sys
from pathlib import Path
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.audit import (
    GENESIS_HASH,
    audit_entry_content,
    calculate_audit_hash,
    verify_audit_chain,
)


def make_record(previous_hash, action, result):
    at = datetime.now(timezone.utc)
    content = audit_entry_content(
        at=at,
        action=action,
        role="investigator",
        case_id="CASE-TEST-001",
        reason="Test technique de la chaine audit",
        result=result,
        details={"test": True},
    )

    current_hash = calculate_audit_hash(previous_hash, content)

    return {
        **content,
        "previous_hash": previous_hash,
        "current_hash": current_hash,
    }


# Test 1: create a valid chain of three entries.
records = []
previous = GENESIS_HASH

for action in ("search", "access", "verification"):
    record = make_record(previous, action, "success")
    records.append(record)
    previous = record["current_hash"]

assert verify_audit_chain(records) is True
print("TEST 1 OK : chaine de 3 entrees valide")

# Test 2: modify an entry without recalculating its hash.
tampered = [dict(record) for record in records]
tampered[1]["result"] = "modified"

assert verify_audit_chain(tampered) is False
print("TEST 2 OK : modification detectee")

# Test 3: modify the link to the previous entry.
broken_link = [dict(record) for record in records]
broken_link[1]["previous_hash"] = "f" * 64

assert verify_audit_chain(broken_link) is False
print("TEST 3 OK : rupture de chaine detectee")

# Test 4: empty chain.
assert verify_audit_chain([]) is True
print("TEST 4 OK : chaine vide valide")

print("\nSUCCESS : les 4 tests audit sont passes.")
