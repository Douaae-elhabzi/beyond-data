
import hashlib
import os
import io


from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import base64
import binascii
import re
import uuid
from datetime import datetime, timezone

from . import hklib
import asyncio
import time
from collections import deque


class PowWindow:
    """Fenêtre glissante de 1 seconde pour adapter la difficulté PoW."""

    def __init__(self):
        self.entries = deque()
        self.total_events = 0
        self.lock = asyncio.Lock()

    async def register(self, event_count):
        async with self.lock:
            now = time.monotonic()

            # Supprimer les événements âgés d'au moins une seconde.
            while self.entries and now - self.entries[0][0] >= 1.0:
                _, old_count = self.entries.popleft()
                self.total_events -= old_count

            # Ajouter le lot actuel avant de calculer la difficulté.
            self.entries.append((now, event_count))
            self.total_events += event_count

            difficulty = 6 if self.total_events <= 20000 else 8

            return self.total_events, difficulty

# Codes HTTP et causes de rejet, dans l'ordre officiel.
VALIDATION_ORDER = (
    ("structure", 422),
    ("pow", 429),
    ("hash", 422),
    ("key", 403),
    ("signature", 403),
    ("clock", 422),
    ("replay", 409),
)

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

BATCH_FIELDS = {
    "batch_id", "created_at", "source_module", "public_key",
    "payload_hash", "signature", "pow_challenge", "pow_nonce",
    "pow_difficulty", "logs",
}

EVENT_FIELDS = {
    "log_id", "timestamp", "source_type", "source_node",
    "src_ip", "dst_ip", "subject_id", "actor", "action",
    "status", "free_text", "event_type",
}


class IngestionError(Exception):
    def __init__(self, cause: str, status_code: int):
        self.cause = cause
        self.status_code = status_code
        super().__init__(cause)



def validate_structure(batch):
    """Validation structurelle conforme aux schemas officiels."""

    def valid_uuid(value):
        if not isinstance(value, str):
            return False
        return bool(re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            value
        ))

    def valid_datetime(value):
        if not isinstance(value, str):
            return False

        if not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}"
            r"(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})",
            value
        ):
            return False

        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00").replace("z", "+00:00")
            )
            return parsed.tzinfo is not None and parsed.utcoffset() is not None
        except (ValueError, OverflowError):
            return False

    def valid_base64(value):
        if not isinstance(value, str):
            return False
        try:
            base64.b64decode(value, validate=True)
            return True
        except (ValueError, binascii.Error):
            return False

    if not isinstance(batch, dict) or set(batch) != BATCH_FIELDS:
        raise IngestionError("structure", 422)

    if not valid_uuid(batch["batch_id"]):
        raise IngestionError("structure", 422)

    if not valid_datetime(batch["created_at"]):
        raise IngestionError("structure", 422)

    created_at = datetime.fromisoformat(
        batch["created_at"].replace("Z", "+00:00").replace("z", "+00:00")
    )

    if not isinstance(batch["source_module"], str) or not (
        1 <= len(batch["source_module"]) <= 64
    ):
        raise IngestionError("structure", 422)

    public_key = batch["public_key"]
    if not isinstance(public_key, str) or not (
        80 <= len(public_key) <= 1024
    ) or not valid_base64(public_key):
        raise IngestionError("structure", 422)

    if not isinstance(batch["payload_hash"], str) or not SHA256_RE.fullmatch(
        batch["payload_hash"]
    ):
        raise IngestionError("structure", 422)

    signature = batch["signature"]
    if not isinstance(signature, str) or not (
        80 <= len(signature) <= 256
    ) or not valid_base64(signature):
        raise IngestionError("structure", 422)

    if not isinstance(batch["pow_challenge"], str) or not (
        8 <= len(batch["pow_challenge"]) <= 128
    ):
        raise IngestionError("structure", 422)

    nonce = batch["pow_nonce"]
    if isinstance(nonce, bool) or not isinstance(nonce, int) or nonce < 0:
        raise IngestionError("structure", 422)

    difficulty = batch["pow_difficulty"]
    if isinstance(difficulty, bool) or not isinstance(difficulty, int):
        raise IngestionError("structure", 422)
    if difficulty not in (6, 8):
        raise IngestionError("structure", 422)

    logs = batch["logs"]
    if not isinstance(logs, list) or not (1 <= len(logs) <= 500):
        raise IngestionError("structure", 422)

    for event in logs:
        if not isinstance(event, dict) or set(event) != EVENT_FIELDS:
            raise IngestionError("structure", 422)

        for field in (
            "log_id", "timestamp", "source_type", "source_node",
            "src_ip", "dst_ip", "subject_id", "actor",
            "action", "free_text", "event_type",
        ):
            if not isinstance(event[field], str):
                raise IngestionError("structure", 422)

        if not valid_uuid(event["log_id"]):
            raise IngestionError("structure", 422)

        if not valid_datetime(event["timestamp"]):
            raise IngestionError("structure", 422)

        if event["source_type"] not in ("http", "ssh", "db"):
            raise IngestionError("structure", 422)

        if not 1 <= len(event["source_node"]) <= 64:
            raise IngestionError("structure", 422)

        if not 2 <= len(event["src_ip"]) <= 45:
            raise IngestionError("structure", 422)

        if not 2 <= len(event["dst_ip"]) <= 45:
            raise IngestionError("structure", 422)

        if not 1 <= len(event["subject_id"]) <= 128:
            raise IngestionError("structure", 422)

        if not 1 <= len(event["actor"]) <= 128:
            raise IngestionError("structure", 422)

        if not 1 <= len(event["action"]) <= 512:
            raise IngestionError("structure", 422)

        status = event["status"]
        if isinstance(status, bool) or not isinstance(status, int):
            raise IngestionError("structure", 422)
        if not 0 <= status <= 599:
            raise IngestionError("structure", 422)

        if len(event["free_text"]) > 4096:
            raise IngestionError("structure", 422)

        if event["event_type"] not in (
            "normal", "ddos", "brute_force", "sqli", "secret_leak"
        ):
            raise IngestionError("structure", 422)

    return created_at



def validate_pow(batch, required_bits):
    if not hklib.pow_ok(
        batch["pow_challenge"],
        batch["payload_hash"],
        batch["pow_nonce"],
        required_bits,
    ):
        raise IngestionError("pow", 429)


def validate_payload_hash(batch):
    calculated = hklib.payload_hash(batch["logs"])
    if calculated != batch["payload_hash"]:
        raise IngestionError("hash", 422)


def validate_key(batch, expected_fingerprint):
    try:
        fingerprint = hklib.key_fingerprint(batch["public_key"])
    except Exception:
        raise IngestionError("key", 403)

    if fingerprint != expected_fingerprint:
        raise IngestionError("key", 403)


def validate_signature(batch):
    try:
        public_key = hklib.load_public_key(batch["public_key"])
        valid = hklib.verify_signature(
            public_key,
            batch["logs"],
            batch["signature"],
        )
    except Exception:
        valid = False

    if not valid:
        raise IngestionError("signature", 403)


def validate_clock(created_at, now=None):
    now = now or datetime.now(timezone.utc)
    difference = abs((now - created_at).total_seconds())

    if difference > 120:
        raise IngestionError("clock", 422)


async def validate_replay(conn, batch_id):
    try:
        batch_uuid = uuid.UUID(batch_id)
    except (ValueError, TypeError, AttributeError):
        raise IngestionError("structure", 422)

    cursor = await conn.execute(
        "SELECT 1 FROM custody WHERE batch_id = %s",
        (batch_uuid,),
    )

    if await cursor.fetchone():
        raise IngestionError("replay", 409)


async def validate_batch(batch, conn, expected_fingerprint, required_bits):
    """
    Exécute les validations dans l'ordre officiel.
    Ne réalise aucune écriture en base ou dans MinIO.
    """
    created_at = validate_structure(batch)

    validate_pow(batch, required_bits)
    validate_payload_hash(batch)
    validate_key(batch, expected_fingerprint)
    validate_signature(batch)
    validate_clock(created_at)
    await validate_replay(conn, batch["batch_id"])

    return {
        "batch_id": batch["batch_id"],
        "created_at": batch["created_at"],
        "logs": batch["logs"],
        "payload_hash": batch["payload_hash"],
        "source_module": batch["source_module"],
        "pow_nonce": batch["pow_nonce"],
        "pow_difficulty": required_bits,
        "public_key_fingerprint": hklib.key_fingerprint(
            batch["public_key"]
        ),
    }


SECRET_PATTERNS = [
    (
        "key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?"
            r"-----END [A-Z ]*PRIVATE KEY-----",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "token",
        re.compile(
            r"(Authorization\s*:\s*Bearer\s+|Bearer\s+)[^\s,;]+",
            re.IGNORECASE,
        ),
    ),
    (
        "token",
        re.compile(
            r"\b(access[_-]?token|refresh[_-]?token|token)"
            r"\s*[:=]\s*[^\s,;]+",
            re.IGNORECASE,
        ),
    ),
    (
        "cookie",
        re.compile(
            r"\b(session_id|sessionid|session_token|session)"
            r"\s*=\s*[^;\s,]+",
            re.IGNORECASE,
        ),
    ),
    (
        "password",
        re.compile(
            r"\b(password|passwd|pwd)\s*[:=]\s*[^\s,;]+",
            re.IGNORECASE,
        ),
    ),
    (
        "key",
        re.compile(
            r"\b(api[_-]?key|secret[_-]?key|private[_-]?key)"
            r"\s*[:=]\s*[^\s,;]+",
            re.IGNORECASE,
        ),
    ),
]


def redact_secrets(text):
    """Masque les secrets avant tout stockage et retourne leurs compteurs."""
    counts = {
        "token": 0,
        "password": 0,
        "cookie": 0,
        "key": 0,
    }

    cleaned = text

    for kind, pattern in SECRET_PATTERNS:
        def replace(match, category=kind):
            counts[category] += 1
            if category == "token" and match.lastindex:
               prefix = match.group(1)

               if prefix.lower().startswith(("authorization", "bearer")):
                 return prefix + "[SECRET:token]"

               separator = re.search(r"[:=]\s*", match.group(0))
               if separator:
                 return match.group(0)[:separator.end()] + "[SECRET:token]"

               return prefix + "[SECRET:token]"
            if category in ("password", "key") and match.lastindex:
                return match.group(1) + "=[SECRET:" + category + "]"
            if category == "cookie" and match.lastindex:
                return match.group(1) + "=[SECRET:cookie]"
            return "[SECRET:" + category + "]"

        cleaned = pattern.sub(replace, cleaned)

    return cleaned, counts

def prepare_event(event, hmac_key):
    """
    Minimise un événement avant stockage dans PostgreSQL.
    Aucun identifiant sensible brut ne doit être retourné.
    """
    action, action_counts = redact_secrets(event["action"])
    content, content_counts = redact_secrets(event["free_text"])

    redactions = {
        kind: action_counts[kind] + content_counts[kind]
        for kind in action_counts
    }

    prepared = {
        "log_id": event["log_id"],
        "event_ts": event["timestamp"],
        "source_type": event["source_type"],
        "source_node": event["source_node"],
        "src_ip_pseudo": hklib.pseudonym(hmac_key, event["src_ip"]),
        "dst_ip_pseudo": hklib.pseudonym(hmac_key, event["dst_ip"]),
        "subject_pseudo": hklib.pseudonym(hmac_key, event["subject_id"]),
        "actor_pseudo": hklib.pseudonym(hmac_key, event["actor"]),
        "action": action,
        "status": event["status"],
        "event_type": event["event_type"],
        "content_masked": content,
    }

    return prepared, redactions

# --- chiffrement des donnees personnelles ------------------------------------

def derive_master_key(master_key: str) -> bytes:
    """Derive une cle AES-256 depuis le secret maitre HK_MASTER_KEY."""
    if not isinstance(master_key, str) or len(master_key) < 32:
        raise ValueError("HK_MASTER_KEY doit contenir au moins 32 caracteres.")

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"HK2026-HKDF-SHA256-v1",
        info=b"HK2026-subject-key-wrapping-v1",
    ).derive(master_key.encode("utf-8"))


def create_subject_key(master_key: str, subject_pseudo: str):
    """Genere une cle individuelle et retourne (cle, cle_enveloppee)."""
    if not subject_pseudo:
        raise ValueError("subject_pseudo obligatoire.")

    data_key = AESGCM.generate_key(bit_length=256)
    wrapping_key = derive_master_key(master_key)
    nonce = os.urandom(12)

    aad = b"HK2026:subject-key:v1:" + subject_pseudo.encode("utf-8")
    ciphertext = AESGCM(wrapping_key).encrypt(nonce, data_key, aad)

    # Format stocke en base : nonce (12 octets) + ciphertext.
    wrapped_key = nonce + ciphertext

    return data_key, wrapped_key


def unwrap_subject_key(
    master_key: str,
    subject_pseudo: str,
    wrapped_key: bytes,
) -> bytes:
    """Dechiffre une cle individuelle depuis subject_keys.wrapped_key."""
    if not subject_pseudo:
        raise ValueError("subject_pseudo obligatoire.")

    if not isinstance(wrapped_key, bytes) or len(wrapped_key) < 28:
        raise ValueError("Cle enveloppee invalide.")

    wrapping_key = derive_master_key(master_key)
    nonce = wrapped_key[:12]
    ciphertext = wrapped_key[12:]

    aad = b"HK2026:subject-key:v1:" + subject_pseudo.encode("utf-8")

    return AESGCM(wrapping_key).decrypt(nonce, ciphertext, aad)


def encrypt_subject_data(
    subject_key: bytes,
    subject_pseudo: str,
    plaintext: bytes,
) -> bytes:
    """Chiffre les donnees personnelles d'un sujet avec AES-GCM."""
    if not subject_pseudo:
        raise ValueError("subject_pseudo obligatoire.")

    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext doit etre de type bytes.")

    if len(subject_key) != 32:
        raise ValueError("La cle individuelle doit faire 32 octets.")

    nonce = os.urandom(12)
    aad = b"HK2026:subject-data:v1:" + subject_pseudo.encode("utf-8")

    ciphertext = AESGCM(subject_key).encrypt(nonce, plaintext, aad)

    # Format archive : nonce (12 octets) + ciphertext.
    return nonce + ciphertext


def decrypt_subject_data(
    subject_key: bytes,
    subject_pseudo: str,
    encrypted_data: bytes,
) -> bytes:
    """Dechiffre les donnees personnelles avec AES-GCM."""
    if not subject_pseudo:
        raise ValueError("subject_pseudo obligatoire.")

    if not isinstance(encrypted_data, bytes) or len(encrypted_data) < 28:
        raise ValueError("Donnees chiffrees invalides.")

    if len(subject_key) != 32:
        raise ValueError("La cle individuelle doit faire 32 octets.")

    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]

    aad = b"HK2026:subject-data:v1:" + subject_pseudo.encode("utf-8")

    return AESGCM(subject_key).decrypt(nonce, ciphertext, aad)

# --- gestion des cles individuelles dans PostgreSQL -------------------------

async def get_or_create_subject_key(conn, master_key: str, subject_pseudo: str) -> bytes:
    """
    Recupere la cle d'un sujet ou en cree une nouvelle.
    Une cle deja effacee ne peut jamais etre recreee.
    """
    if not subject_pseudo:
        raise ValueError("subject_pseudo obligatoire.")

    async with conn.transaction():
        data_key, wrapped_key = create_subject_key(master_key, subject_pseudo)

        cur = await conn.execute(
            """
            INSERT INTO subject_keys (subject_pseudo, wrapped_key)
            VALUES (%s, %s)
            ON CONFLICT (subject_pseudo) DO NOTHING
            RETURNING wrapped_key
            """,
            (subject_pseudo, wrapped_key),
        )

        created = await cur.fetchone()

        if created is not None:
            return data_key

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
            raise RuntimeError("Cle du sujet introuvable.")

        stored_wrapped_key, destroyed_at = row

        if destroyed_at is not None or stored_wrapped_key is None:
            raise ValueError("Cle du sujet deja effacee : recreation interdite.")

        return unwrap_subject_key(
            master_key,
            subject_pseudo,
            bytes(stored_wrapped_key),
        )


async def erase_subject_key(conn, subject_pseudo: str) -> bool:
    """
    Efface irreversiblement la cle enveloppee d'un sujet.
    Retourne True si une cle active a ete effacee.
    """
    if not subject_pseudo:
        raise ValueError("subject_pseudo obligatoire.")

    async with conn.transaction():
        cur = await conn.execute(
            """
            UPDATE subject_keys
            SET wrapped_key = NULL,
                destroyed_at = COALESCE(destroyed_at, now())
            WHERE subject_pseudo = %s
              AND destroyed_at IS NULL
              AND wrapped_key IS NOT NULL
            RETURNING subject_pseudo
            """,
            (subject_pseudo,),
        )

        return await cur.fetchone() is not None
async def prepare_archive_event(conn, event, hmac_key, master_key):
    """
    Prepare un evenement pour l'archive :
    - secrets masques ;
    - identifiants personnels chiffres par sujet ;
    - aucune donnee personnelle brute dans le resultat.
    """
    prepared, redactions = prepare_event(event, hmac_key)

    subject_pseudo = prepared["subject_pseudo"]

    personal_data = {
        "src_ip": event["src_ip"],
        "dst_ip": event["dst_ip"],
        "subject_id": event["subject_id"],
        "actor": event["actor"],
    }

    subject_key = await get_or_create_subject_key(
        conn,
        master_key,
        subject_pseudo,
    )

    plaintext = hklib.canonical_json(personal_data)

    encrypted = encrypt_subject_data(
        subject_key,
        subject_pseudo,
        plaintext,
    )

    archived = {
        **prepared,
        "personal_data_encrypted": base64.b64encode(encrypted).decode("ascii"),
        "encryption": "AES-256-GCM",
    }

    return archived, redactions

async def prepare_archive_batch(conn, batch, hmac_key, master_key):
    """
    Construit l'objet JSON nettoyé d'un lot accepté.
    Les données personnelles restent chiffrées par sujet.
    """
    archived_events = []
    total_redactions = {
        "token": 0,
        "password": 0,
        "cookie": 0,
        "key": 0,
    }

    for event in batch["logs"]:
        archived, redactions = await prepare_archive_event(
            conn,
            event,
            hmac_key,
            master_key,
        )

        archived_events.append(archived)

        for kind in total_redactions:
            total_redactions[kind] += redactions[kind]

    archive = {
        "schema_version": 1,
        "batch_id": batch["batch_id"],
        "created_at": batch["created_at"],
        "source_module": batch["source_module"],
        "payload_hash": batch["payload_hash"],
        "public_key_fingerprint": batch["public_key_fingerprint"],
        "pow_nonce": batch["pow_nonce"],
        "pow_difficulty": batch["pow_difficulty"],
        "events": archived_events,
    }

    archive_bytes = hklib.canonical_json(archive)

    return archive_bytes, total_redactions


async def replicate_archive(
    minio_clients,
    batch_id,
    archive_bytes,
    manifest,
    retention_days=365,
):
    import asyncio
    import io
    import hashlib
    from datetime import datetime, timedelta, timezone
    from minio.retention import Retention
    from minio.commonconfig import COMPLIANCE

    bucket = "logs"
    object_name = f"batches/{batch_id}.json"
    manifest_name = f"batches/{batch_id}.manifest.json"

    archive_hash = hashlib.sha256(archive_bytes).hexdigest()

    manifest_data = {
        **manifest,
        "batch_id": batch_id,
        "archive_object_hash": archive_hash,
    }
    manifest_bytes = hklib.canonical_json(manifest_data)

    def put(client, name, data, worm=False):
        retention = None

        if worm:
            retention = Retention(
                COMPLIANCE,
                datetime.now(timezone.utc)
                + timedelta(days=retention_days),
            )

        result = client.put_object(
            bucket,
            name,
            io.BytesIO(data),
            len(data),
            content_type="application/json",
            retention=retention,
        )

        return {
            "key": name,
            "version_id": result.version_id,
            "etag": result.etag,
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    async def write_node(node):
        client = minio_clients[node]
        worm = node in ("n2", "n3")

        archive_result = await asyncio.to_thread(
            put, client, object_name, archive_bytes, worm
        )

        manifest_result = None

        if worm:
            manifest_result = await asyncio.to_thread(
                put, client, manifest_name, manifest_bytes, True
            )

        return {
            "archive": archive_result,
            "manifest": manifest_result,
        }

    nodes = ("n1", "n2", "n3")

    results = await asyncio.gather(
        *(write_node(node) for node in nodes),
        return_exceptions=True,
    )

    errors = {
        node: str(result)
        for node, result in zip(nodes, results)
        if isinstance(result, Exception)
    }

    if errors:
        raise RuntimeError(
            f"Echec replication MinIO : {errors}"
        )

    storage = {
        node: result
        for node, result in zip(nodes, results)
    }

    return {
        "object_name": object_name,
        "manifest_name": manifest_name,
        "archive_object_hash": archive_hash,
        "replicated_nodes": list(nodes),
        "storage": storage,
    }