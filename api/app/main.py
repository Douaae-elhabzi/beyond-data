
"""API HK 2026 : point de départ fourni par l'organisation."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import time
import traceback

from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)
from psycopg_pool import AsyncConnectionPool

from . import audit, integrity_service, ingestion, hklib, privacy


BUCKET = "logs"
NODES = ("n1", "n2", "n3")


# --- configuration ------------------------------------------------------------

@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(
        default_factory=lambda: os.environ.get(
            "HK_GENERATOR_PUBLIC_KEY_B64", ""
        )
    )
    generator_key_fingerprint: str = field(
        default_factory=lambda: os.environ.get(
            "HK_GENERATOR_KEY_FINGERPRINT", ""
        ).lower()
    )
    jury_token: str = field(
        default_factory=lambda: os.environ.get("HK_JURY_TOKEN", "")
    )
    approval_a: str = field(
        default_factory=lambda: os.environ.get("HK_APPROVAL_A", "")
    )
    approval_b: str = field(
        default_factory=lambda: os.environ.get("HK_APPROVAL_B", "")
    )
    hmac_key: str = field(
        default_factory=lambda: os.environ.get("HK_HMAC_KEY", "")
    )
    master_key: str = field(
        default_factory=lambda: os.environ.get("HK_MASTER_KEY", "")
    )
    db_dsn: str = field(
        default_factory=lambda: (
            f"host=hot "
            f"dbname={os.environ.get('HK_DB_NAME', 'hk2026')} "
            f"user={os.environ.get('HK_DB_USER', 'hk2026')} "
            f"password={os.environ.get('HK_DB_PASSWORD', '')}"
        )
    )
    minio_user: str = field(
        default_factory=lambda: os.environ.get(
            "HK_MINIO_ROOT_USER", ""
        )
    )
    minio_password: str = field(
        default_factory=lambda: os.environ.get(
            "HK_MINIO_ROOT_PASSWORD", ""
        )
    )
    hot_retention_hours: int = field(
        default_factory=lambda: int(
            os.environ.get("HK_HOT_RETENTION_HOURS", "24")
        )
    )
    worm_retention_days: int = field(
        default_factory=lambda: int(
            os.environ.get("HK_WORM_RETENTION_DAYS", "365")
        )
    )
    integrity_interval_s: int = field(
        default_factory=lambda: int(
            os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")
        )
    )


MINIO_HOSTS = {
    "n1": "warm-n1:9000",
    "n2": "cold-n2:9000",
    "n3": "cold-n3:9000",
}


# --- métriques Prometheus -----------------------------------------------------

class metrics:
    logs_received = Counter(
        "hk_logs_received_total",
        "Événements reçus (avant contrôles)",
    )
    logs_accepted = Counter(
        "hk_logs_accepted_total",
        "Événements acceptés et stockés",
    )
    batches = Counter(
        "hk_batches_total",
        "Lots traités",
        ["result"],
    )
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds",
        "Réception complète -> écriture durable Hot",
        buckets=(
            0.005, 0.01, 0.02, 0.03, 0.05, 0.075,
            0.1, 0.15, 0.25, 0.5, 1.0, 2.5,
        ),
    )
    pow_validations = Counter(
        "hk_pow_validations_total",
        "Contrôles de preuve de travail",
        ["result"],
    )
    pow_difficulty = Gauge(
        "hk_pow_difficulty",
        "Difficulté PoW exigée (bits)",
    )
    replication_lag = Gauge(
        "hk_replication_lag_seconds",
        "Retard de réplication",
        ["node"],
    )
    storage_healthy = Gauge(
        "hk_storage_healthy",
        "1 si le stockage répond",
        ["node"],
    )
    integrity_last_verification = Gauge(
        "hk_integrity_last_verification_timestamp",
        "Horodatage Unix de la dernière vérification",
    )
    integrity_incidents = Counter(
        "hk_integrity_incidents_total",
        "Corruptions détectées",
    )
    restorations = Counter(
        "hk_restorations_total",
        "Restaurations",
        ["source", "target"],
    )
    secret_redactions = Counter(
        "hk_secret_redactions_total",
        "Secrets masqués",
        ["kind"],
    )
    privacy_erasure = Counter(
        "hk_privacy_erasure_total",
        "Crypto-effacements",
        ["result"],
    )
    forensic_access = Counter(
        "hk_forensic_access_total",
        "Accès forensiques",
        ["result"],
    )

    # Métriques de tableau de bord

    http_requests = Counter(
        "hk_http_requests_total",
        "Requêtes HTTP par route, méthode et code",
        ["route", "method", "code"],
    )
    http_duration = Histogram(
        "hk_http_request_duration_seconds",
        "Durée des requêtes HTTP par route",
        ["route"],
        buckets=(
            0.005, 0.01, 0.025, 0.05, 0.1,
            0.25, 0.5, 1.0, 2.0, 5.0,
        ),
    )
    build_info = Gauge(
        "hk_build_info",
        "Identité du rendu (valeur 1)",
        ["team"],
    )
    custody_chain_length = Gauge(
        "hk_custody_chain_length",
        "Nombre de maillons dans custody",
    )
    privacy_subjects = Gauge(
        "hk_privacy_subjects",
        "Sujets dont la clé est active ou détruite",
        ["state"],
    )
    integrity_incidents_open = Gauge(
        "hk_integrity_incidents_open",
        "Incidents d'intégrité non résolus",
    )

    rejections = Counter(
        "hk_rejections_total",
        "Lots refusés par cause",
        ["cause"],
    )
    pow_window_events = Gauge(
        "hk_pow_window_events",
        "Événements comptés dans la fenêtre glissante de 1 s",
    )
    replication_writes = Counter(
        "hk_replication_writes_total",
        "Écritures d'objets par nœud",
        ["node", "result"],
    )
    replication_pending = Gauge(
        "hk_replication_pending_objects",
        "Objets en attente de copie par nœud",
        ["node"],
    )
    integrity_objects_verified = Counter(
        "hk_integrity_objects_verified_total",
        "Objets N1 relus et vérifiés",
    )
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds",
        "Durée d'un passage du vérificateur",
        buckets=(
            0.05, 0.1, 0.25, 0.5,
            1.0, 2.0, 5.0, 10.0,
        ),
    )
    chain_valid = Gauge(
        "hk_chain_valid",
        "1 si la chaîne recalculée est intacte",
        ["chain"],
    )
    audit_entries = Counter(
        "hk_audit_entries_total",
        "Lignes ajoutées au journal d'audit",
        ["action", "result"],
    )
    forensic_denials = Counter(
        "hk_forensic_denials_total",
        "Accès forensiques refusés par motif",
        ["reason"],
    )


REJECTION_CAUSES = (
    "structure", "pow", "hash", "key",
    "signature", "clock", "replay",
)

DENIAL_REASONS = (
    "role", "case", "reason", "approval", "export",
)


def _init_label_sets() -> None:
    """Initialise les séries Prometheus."""

    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)

    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
        metrics.replication_pending.labels(node=node).set(0)

        for result in ("ok", "failed"):
            metrics.replication_writes.labels(
                node=node,
                result=result,
            )

    metrics.restorations.labels(
        source="n2",
        target="n1",
    )

    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)

    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)

    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)

    metrics.pow_difficulty.set(6)

    metrics.build_info.labels(
        team=os.environ.get("HK_TEAM_SLUG", "inconnue")
    ).set(1)

    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)

    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)

    metrics.pow_window_events.set(0)


# --- dépendances --------------------------------------------------------------

async def check_hot(app: FastAPI) -> dict:
    start = time.perf_counter()

    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")

        return {
            "status": "healthy",
            "latency_ms": round(
                (time.perf_counter() - start) * 1000,
                2,
            ),
        }

    except Exception as exc:
        return {
            "status": "unhealthy",
            "detail": type(exc).__name__,
        }


async def check_minio(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()

    try:
        ok = await asyncio.wait_for(
            asyncio.to_thread(
                app.state.minio[node].bucket_exists,
                BUCKET,
            ),
            timeout=2,
        )

        status = "healthy" if ok else "degraded"

        metrics.storage_healthy.labels(node=node).set(
            1 if ok else 0
        )

        return {
            "status": status,
            "latency_ms": round(
                (time.perf_counter() - start) * 1000,
                2,
            ),
        }

    except Exception as exc:
        metrics.storage_healthy.labels(node=node).set(0)

        return {
            "status": "unhealthy",
            "detail": type(exc).__name__,
        }


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(
            *(check_minio(app, node) for node in NODES)
        )
        await asyncio.sleep(5)


async def db_watch(app: FastAPI) -> None:
    """Met à jour les métriques lues directement en base."""

    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    """
                    SELECT
                        (SELECT count(*) FROM custody),
                        (SELECT count(*) FROM subject_keys
                         WHERE destroyed_at IS NULL),
                        (SELECT count(*) FROM subject_keys
                         WHERE destroyed_at IS NOT NULL),
                        (SELECT count(*) FROM integrity_incidents
                         WHERE status = 'open')
                    """
                )

                links, active, erased, open_incidents = (
                    await cur.fetchone()
                )

            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(
                state="active"
            ).set(active)
            metrics.privacy_subjects.labels(
                state="erased"
            ).set(erased)
            metrics.integrity_incidents_open.set(open_incidents)

        except Exception:
            pass

        await asyncio.sleep(10)


# --- vérification automatique d'intégrité ------------------------------------

async def _integrity_counts(app: FastAPI) -> tuple[int, int]:
    """
    Retourne le nombre total d'incidents et le nombre
    de lots restaurés.
    """

    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM integrity_incidents),
                (SELECT COUNT(*) FROM custody
                 WHERE integrity_status = 'restored')
            """
        )

        incidents, restored = await cur.fetchone()

    return incidents, restored


async def integrity_watch(app: FastAPI) -> None:
    """
    Vérifie périodiquement les lots récents.

    Le hash attendu doit être obtenu depuis la custody
    ou le manifeste N2, jamais depuis N1.
    """

    interval = max(
        1,
        min(int(app.state.settings.integrity_interval_s), 10),
    )

    while True:
        started = time.perf_counter()

        try:
            incidents_before, restored_before = (
                await _integrity_counts(app)
            )

            results = await integrity_service.verify_recent_batches(
                app
            )

            incidents_after, restored_after = (
                await _integrity_counts(app)
            )

            duration = time.perf_counter() - started

            metrics.integrity_last_verification.set(time.time())
            metrics.integrity_verification_seconds.observe(duration)

            # Chaque résultat correspond à un lot vérifié.
            metrics.integrity_objects_verified.inc(len(results))

            # Comptabilise les nouveaux incidents créés pendant le passage.
            new_incidents = max(
                0,
                incidents_after - incidents_before,
            )

            if new_incidents:
                metrics.integrity_incidents.inc(new_incidents)

            # Comptabilise les nouveaux lots restaurés.
            new_restorations = max(
                0,
                restored_after - restored_before,
            )

            if new_restorations:
                metrics.restorations.labels(
                    source="n2",
                    target="n1",
                ).inc(new_restorations)

            app.state.integrity_last_results = results
            app.state.integrity_last_verification = (
                datetime.now(timezone.utc).isoformat()
            )

        except asyncio.CancelledError:
            raise

        except Exception:
            # Le vérificateur réessaie au passage suivant.
            pass

        await asyncio.sleep(interval)


# --- application lifecycle ----------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.pow_window = ingestion.PowWindow()

    app.state.db = AsyncConnectionPool(
        settings.db_dsn,
        min_size=2,
        max_size=10,
        open=False,
    )

    await app.state.db.open(wait=False)

    app.state.minio = {
        node: Minio(
            MINIO_HOSTS[node],
            access_key=settings.minio_user,
            secret_key=settings.minio_password,
            secure=False,
        )
        for node in NODES
    }

    _init_label_sets()

    app.state.integrity_last_results = []
    app.state.integrity_last_verification = None

    watchers = [
        asyncio.create_task(storage_watch(app)),
        asyncio.create_task(db_watch(app)),
        asyncio.create_task(integrity_watch(app)),
    ]

    try:
        yield

    finally:
        for watcher in watchers:
            watcher.cancel()

        await asyncio.gather(
            *watchers,
            return_exceptions=True,
        )

        await app.state.db.close()


app = FastAPI(
    title="HK 2026 - Chronique de confiance",
    lifespan=lifespan,
)


# --- HTTP metrics middleware --------------------------------------------------

@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Compte les requêtes HTTP par route, méthode et code."""

    start = time.perf_counter()
    code = 500

    try:
        response = await call_next(request)
        code = response.status_code
        return response

    finally:
        route = getattr(
            request.scope.get("route"),
            "path",
            "autre",
        )

        metrics.http_requests.labels(
            route=route,
            method=request.method,
            code=str(code),
        ).inc()

        metrics.http_duration.labels(
            route=route
        ).observe(time.perf_counter() - start)


# --- health -------------------------------------------------------------------

@app.get("/health")
async def health(request: Request):
    hot = await check_hot(request.app)

    nodes = await asyncio.gather(
        *(check_minio(request.app, node) for node in NODES)
    )

    dependencies = {
        "hot": hot,
        **dict(zip(NODES, nodes)),
    }

    states = [
        dep["status"]
        for dep in dependencies.values()
    ]

    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"

    body = {
        "status": status,
        "timestamp": (
            datetime.now(timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        ),
        "dependencies": dependencies,
    }

    return JSONResponse(
        body,
        status_code=503 if status == "unhealthy" else 200,
    )


# --- Prometheus ---------------------------------------------------------------

@app.get("/metrics")
async def prometheus_metrics():
    return Response(
        generate_latest(),
        media_type=CONTENT_TYPE_LATEST,
    )


# --- TODO helper --------------------------------------------------------------

def todo(part: str) -> JSONResponse:
    return JSONResponse(
        {"detail": f"non codé ({part} de SUJET.md)"},
        status_code=501,
    )


# --- partie 2 : ingestion ------------------------------------------------------

@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    started = time.perf_counter()
    settings = request.app.state.settings

    try:
        batch = await request.json()
        if not isinstance(batch, dict):
            batch = {}
    except Exception:
        batch = {}

    async def reject(cause, status_code):
        source = batch.get("source_module", "unknown")
        client_ip = request.client.host if request.client else "unknown"
        sender = hklib.pseudonym(
            settings.hmac_key,
            f"{source}|{client_ip}",
        )

        async with request.app.state.db.connection() as conn:
            await conn.execute(
                """
                INSERT INTO rejections
                    (batch_id, sender_pseudo, cause, http_code)
                VALUES (%s, %s, %s, %s)
                """,
                (str(batch.get("batch_id", "")), sender, cause, status_code),
            )

        metrics.batches.labels(result="rejected").inc()
        metrics.rejections.labels(cause=cause).inc()

        return JSONResponse(
            {"status": "rejected", "cause": cause},
            status_code=status_code,
        )

    # 1. Structure
    try:
        created_at = ingestion.validate_structure(batch)
    except ingestion.IngestionError as exc:
        return await reject(exc.cause, exc.status_code)
    except Exception:
        return await reject("structure", 422)

    event_count = len(batch["logs"])
    metrics.logs_received.inc(event_count)

    # 2. Fenetre PoW et difficulte imposee par le serveur
    window_events, required_bits = await request.app.state.pow_window.register(
        event_count
    )
    metrics.pow_window_events.set(window_events)
    metrics.pow_difficulty.set(required_bits)

    try:
        ingestion.validate_pow(batch, required_bits)
        metrics.pow_validations.labels(result="success").inc()
    except ingestion.IngestionError as exc:
        metrics.pow_validations.labels(result="failed").inc()
        return await reject(exc.cause, exc.status_code)

    # 3. Hash canonique
    try:
        ingestion.validate_payload_hash(batch)

        # 4. Empreinte de la cle publique
        ingestion.validate_key(
            batch,
            settings.generator_key_fingerprint,
        )

        # 5. Signature ECDSA
        ingestion.validate_signature(batch)

        # 6. Horloge
        ingestion.validate_clock(created_at)

        # 7. Replay
        async with request.app.state.db.connection() as conn:
            await ingestion.validate_replay(conn, batch["batch_id"])

    except ingestion.IngestionError as exc:
        return await reject(exc.cause, exc.status_code)

    normalized = {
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

    try:
        async with request.app.state.db.connection() as conn:
            async with conn.transaction():

                # Serialise les lots pour eviter deux branches de custody.
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(20261214)"
                )

                # Nouvelle verification contre les replays concurrents.
                await ingestion.validate_replay(
                    conn,
                    normalized["batch_id"],
                )

                # Merkle sur les evenements recus, dans leur ordre initial.
                leaves = hklib.merkle_leaves(normalized["logs"])
                merkle_root = hklib.merkle_root(leaves)

                # Archive nettoyee et chiffree par sujet.
                archive_bytes, redactions = (
                    await ingestion.prepare_archive_batch(
                        conn,
                        normalized,
                        settings.hmac_key,
                        settings.master_key,
                    )
                )

                manifest = {
                    "merkle_leaves": [leaf.hex() for leaf in leaves],
                    "merkle_root": merkle_root,
                    "payload_hash": normalized["payload_hash"],
                }

                # Replication N1, N2 et N3.
                replication = await ingestion.replicate_archive(
                    request.app.state.minio,
                    normalized["batch_id"],
                    archive_bytes,
                    manifest,
                    settings.worm_retention_days,
                )

                # Evenements nettoyes dans PostgreSQL.
                for index, event in enumerate(normalized["logs"]):
                    prepared, _ = ingestion.prepare_event(
                        event,
                        settings.hmac_key,
                    )

                    event_ts = datetime.fromisoformat(
                        event["timestamp"].replace("Z", "+00:00")
                    )

                    await conn.execute(
                        """
                        INSERT INTO events (
                            log_id, batch_id, event_ts,
                            source_type, source_node,
                            src_ip_pseudo, dst_ip_pseudo,
                            subject_pseudo, actor_pseudo,
                            action, status, event_type,
                            content_masked, leaf_index, leaf_hash
                        )
                        VALUES (
                            %s, %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s, %s, %s, %s, %s
                        )
                        """,
                        (
                            prepared["log_id"],
                            normalized["batch_id"],
                            event_ts,
                            prepared["source_type"],
                            prepared["source_node"],
                            prepared["src_ip_pseudo"],
                            prepared["dst_ip_pseudo"],
                            prepared["subject_pseudo"],
                            prepared["actor_pseudo"],
                            prepared["action"],
                            prepared["status"],
                            prepared["event_type"],
                            prepared["content_masked"],
                            index,
                            leaves[index].hex(),
                        ),
                    )

                # Calcul du maillon de garde.
                cursor = await conn.execute(
                    """
                    SELECT current_hash
                    FROM custody
                    ORDER BY seq DESC
                    LIMIT 1
                    """
                )
                previous = await cursor.fetchone()
                previous_hash = previous[0] if previous else "0" * 64

                current_hash = hklib.custody_hash(
                    previous_hash,
                    normalized["batch_id"],
                    normalized["payload_hash"],
                    merkle_root,
                    normalized["created_at"],
                    normalized["source_module"],
                    normalized["pow_nonce"],
                    normalized["pow_difficulty"],
                )

                await conn.execute(
                    """
                    INSERT INTO custody (
                        batch_id, source_module, key_fingerprint,
                        created_at, event_count, payload_hash,
                        merkle_root, previous_hash, current_hash,
                        signature_valid, pow_nonce, pow_difficulty,
                        storage
                    )
                    VALUES (
                        %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, TRUE, %s, %s, %s::jsonb
                    )
                    """,
                    (
                        normalized["batch_id"],
                        normalized["source_module"],
                        normalized["public_key_fingerprint"],
                        normalized["created_at"],
                        event_count,
                        normalized["payload_hash"],
                        merkle_root,
                        previous_hash,
                        current_hash,
                        normalized["pow_nonce"],
                        normalized["pow_difficulty"],
                        json.dumps(replication["storage"]),
                    ),
                )

        # Metriques apres validation des ecritures.
        metrics.logs_accepted.inc(event_count)
        metrics.batches.labels(result="accepted").inc()

        for kind, count in redactions.items():
            if count:
                metrics.secret_redactions.labels(kind=kind).inc(count)

        for node, result in replication["storage"].items():
            metrics.replication_writes.labels(
                node=node, result="ok"
            ).inc(1 + int(result["manifest"] is not None))

        metrics.ingestion_seconds.observe(
            time.perf_counter() - started
        )

        return JSONResponse(
            {
                "status": "accepted",
                "batch_id": normalized["batch_id"],
                "event_count": event_count,
                "payload_hash": normalized["payload_hash"],
                "merkle_root": merkle_root,
                "current_hash": current_hash,
                "replicated_nodes": replication["replicated_nodes"],
            },
            status_code=202,
        )

    except ingestion.IngestionError as exc:
        return await reject(exc.cause, exc.status_code)
    except Exception as exc:
     traceback.print_exc()
     for node in NODES:
        metrics.replication_writes.labels(
            node=node, result="failed"
        ).inc()
     return JSONResponse(
        {
            "status": "storage_error",
            "detail": type(exc).__name__,
        },
        status_code=503,
    )

@app.get("/storage/status")
async def storage_status():
    return todo("partie 3")


# --- partie 4 : intégrité ------------------------------------------------------

@app.get("/integrity/status")
async def integrity_status(request: Request):
    async with request.app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM custody),
                (SELECT COUNT(*) FROM integrity_incidents
                 WHERE status = 'open')
            """
        )

        total_batches, open_incidents = await cur.fetchone()

    return {
        "status": "running",
        "interval_seconds": min(
            max(request.app.state.settings.integrity_interval_s, 1),
            10,
        ),
        "total_batches": total_batches,
        "open_incidents": open_incidents,
        "last_verification": (
            request.app.state.integrity_last_verification
        ),
        "last_results": (
            request.app.state.integrity_last_results
        ),
    }


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    settings = request.app.state.settings

    authorization = request.headers.get(
        "Authorization",
        "",
    )

    expected = f"Bearer {settings.jury_token}"

    if (
        not settings.jury_token
        or not hmac.compare_digest(authorization, expected)
    ):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
        )

    started = time.perf_counter()

    incidents_before, restored_before = (
        await _integrity_counts(request.app)
    )

    results = await integrity_service.verify_recent_batches(
        request.app
    )

    incidents_after, restored_after = (
        await _integrity_counts(request.app)
    )

    duration = time.perf_counter() - started

    metrics.integrity_last_verification.set(time.time())
    metrics.integrity_verification_seconds.observe(duration)
    metrics.integrity_objects_verified.inc(len(results))

    new_incidents = max(
        0,
        incidents_after - incidents_before,
    )

    if new_incidents:
        metrics.integrity_incidents.inc(new_incidents)

    new_restorations = max(
        0,
        restored_after - restored_before,
    )

    if new_restorations:
        metrics.restorations.labels(
            source="n2",
            target="n1",
        ).inc(new_restorations)

    request.app.state.integrity_last_results = results
    request.app.state.integrity_last_verification = (
        datetime.now(timezone.utc).isoformat()
    )

    return {
        "status": "completed",
        "batches_checked": len(results),
        "duration_seconds": round(duration, 4),
        "results": results,
    }



# --- partie 5 : forensics et privacy ------------------------------------------

def _jury_authorized(request: Request) -> bool:
    """Vérifie le token du jury."""
    settings = request.app.state.settings
    authorization = request.headers.get("Authorization", "")
    expected = f"Bearer {settings.jury_token}"

    return bool(
        settings.jury_token
        and hmac.compare_digest(authorization, expected)
    )


async def _write_security_audit(
    request: Request,
    action: str,
    result: str,
    role: str = "unknown",
    case_id: str | None = None,
    reason: str | None = None,
    details: dict | None = None,
) -> None:
    """Enregistre les accès et refus dans la chaîne d'audit."""
    async with request.app.state.db.connection() as conn:
        await audit.append_audit_entry(
            conn,
            action=action,
            result=result,
            role=role,
            case_id=case_id,
            reason=reason,
            details=details or {},
        )


@app.get("/forensics/search")
async def forensics_search(request: Request):
    settings = request.app.state.settings

    role = request.headers.get("X-Role", "").strip()
    case_id = request.headers.get("X-Case-Id", "").strip()
    justification = request.headers.get("X-Justification", "").strip()

    # Authentification du jury
    if not _jury_authorized(request):
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="approval").inc()
        await _write_security_audit(
            request,
            action="forensics.search",
            result="denied",
            role=role or "unknown",
            case_id=case_id or None,
            reason="invalid_jury_token",
        )
        raise HTTPException(status_code=401, detail="Unauthorized")

    # Vérification des informations obligatoires
    if role != "jury":
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="role").inc()
        await _write_security_audit(
            request,
            action="forensics.search",
            result="denied",
            role=role or "unknown",
            case_id=case_id or None,
            reason="invalid_role",
        )
        raise HTTPException(status_code=403, detail="Role not authorized")

    if not case_id:
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="case").inc()
        await _write_security_audit(
            request,
            action="forensics.search",
            result="denied",
            role=role,
            reason="missing_case_id",
        )
        raise HTTPException(status_code=400, detail="X-Case-Id is required")

    if not justification:
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="reason").inc()
        await _write_security_audit(
            request,
            action="forensics.search",
            result="denied",
            role=role,
            case_id=case_id,
            reason="missing_justification",
        )
        raise HTTPException(
            status_code=400,
            detail="X-Justification is required",
        )

    # Filtres de recherche
    subject_id = request.query_params.get("subject_id")
    batch_id = request.query_params.get("batch_id")
    event_type = request.query_params.get("event_type")

    if not any((subject_id, batch_id, event_type)):
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="export").inc()
        await _write_security_audit(
            request,
            action="forensics.search",
            result="denied",
            role=role,
            case_id=case_id,
            reason="unfiltered_search",
        )
        raise HTTPException(
            status_code=400,
            detail="At least one search filter is required",
        )

    try:
        limit = int(request.query_params.get("limit", "100"))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid limit")

    if not 1 <= limit <= 500:
        raise HTTPException(
            status_code=400,
            detail="Limit must be between 1 and 500",
        )

    # Construction de filtres SQL fixes et paramétrés
    conditions = []
    params = []

    if subject_id:
        subject_pseudo = hklib.pseudonym(
            settings.hmac_key,
            subject_id,
        )
        conditions.append("subject_pseudo = %s")
        params.append(subject_pseudo)

    if batch_id:
        conditions.append("batch_id = %s")
        params.append(batch_id)

    if event_type:
        conditions.append("event_type = %s")
        params.append(event_type)

    where_clause = " AND ".join(conditions)

    async with request.app.state.db.connection() as conn:
        cursor = await conn.execute(
            f"""
            SELECT
                log_id::text,
                batch_id::text,
                event_ts,
                source_type,
                source_node,
                src_ip_pseudo,
                dst_ip_pseudo,
                subject_pseudo,
                actor_pseudo,
                action,
                status,
                event_type,
                content_masked,
                leaf_index,
                leaf_hash
            FROM events
            WHERE {where_clause}
            ORDER BY event_ts DESC
            LIMIT %s
            """,
            (*params, limit),
        )
        rows = await cursor.fetchall()

        results = []

        for row in rows:
            (
                log_id,
                event_batch_id,
                event_ts,
                source_type,
                source_node,
                src_ip_pseudo,
                dst_ip_pseudo,
                event_subject_pseudo,
                actor_pseudo,
                action,
                status,
                current_event_type,
                content_masked,
                leaf_index,
                leaf_hash,
            ) = row

            custody_cursor = await conn.execute(
                """
                SELECT merkle_root
                FROM custody
                WHERE batch_id = %s
                LIMIT 1
                """,
                (event_batch_id,),
            )
            custody_row = await custody_cursor.fetchone()

            proof_data = None

            if custody_row and leaf_index is not None and leaf_hash:
                leaves_cursor = await conn.execute(
                    """
                    SELECT leaf_hash
                    FROM events
                    WHERE batch_id = %s
                    ORDER BY leaf_index
                    """,
                    (event_batch_id,),
                )
                leaf_rows = await leaves_cursor.fetchall()

                leaves = [
                    bytes.fromhex(item[0])
                    for item in leaf_rows
                ]

                if 0 <= leaf_index < len(leaves):
                    siblings = hklib.merkle_proof(
                        leaves,
                        leaf_index,
                    )

                    proof_data = {
                        "leaf_hash": leaf_hash,
                        "leaf_index": leaf_index,
                        "merkle_root": custody_row[0],
                        "siblings": [
                            item.hex()
                            if isinstance(item, bytes)
                            else item
                            for item in siblings
                        ],
                    }

            results.append({
                "log_id": log_id,
                "batch_id": event_batch_id,
                "event_ts": (
                    event_ts.isoformat()
                    if event_ts else None
                ),
                "source_type": source_type,
                "source_node": source_node,
                "src_ip_pseudo": src_ip_pseudo,
                "dst_ip_pseudo": dst_ip_pseudo,
                "subject_pseudo": event_subject_pseudo,
                "actor_pseudo": actor_pseudo,
                "action": action,
                "status": status,
                "event_type": current_event_type,
                "content_masked": content_masked,
                "merkle_proof": proof_data,
            })

    await _write_security_audit(
        request,
        action="forensics.search",
        result="allowed",
        role=role,
        case_id=case_id,
        reason=justification,
        details={"result_count": len(results)},
    )

    metrics.forensic_access.labels(result="allowed").inc()

    return {
        "status": "success",
        "case_id": case_id,
        "count": len(results),
        "results": results,
    }


@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    settings = request.app.state.settings

    if not _jury_authorized(request):
        metrics.privacy_erasure.labels(result="failed").inc()
        await _write_security_audit(
            request,
            action="privacy.crypto_erasure",
            result="denied",
            reason="invalid_jury_token",
        )
        raise HTTPException(status_code=401, detail="Unauthorized")

    approval_a = request.headers.get("X-Approval-A", "")
    approval_b = request.headers.get("X-Approval-B", "")

    if not approval_a or not approval_b:
        metrics.privacy_erasure.labels(result="failed").inc()
        await _write_security_audit(
            request,
            action="privacy.crypto_erasure",
            result="denied",
            reason="missing_dual_approval",
        )
        raise HTTPException(
            status_code=403,
            detail="Two approvals are required",
        )

    subject_pseudo = hklib.pseudonym(
        settings.hmac_key,
        subject_id,
    )

    authorization = request.headers.get("Authorization", "")
    jury_token = authorization.removeprefix("Bearer ").strip()

    try:
        async with request.app.state.db.connection() as conn:
            result = await privacy.erase_subject_key(
                conn,
                subject_pseudo,
                jury_token,
                settings.jury_token,
                approval_a,
                settings.approval_a,
                approval_b,
                settings.approval_b,
            )

        metrics.privacy_erasure.labels(result="success").inc()

        return {
            "status": "success",
            "subject_pseudo": subject_pseudo,
            "erasure": result,
        }

    except LookupError:
        metrics.privacy_erasure.labels(result="failed").inc()
        raise HTTPException(
            status_code=404,
            detail="Subject not found",
        )

    except PermissionError:
        metrics.privacy_erasure.labels(result="failed").inc()
        await _write_security_audit(
            request,
            action="privacy.crypto_erasure",
            result="denied",
            reason="invalid_approval",
            details={"subject_pseudo": subject_pseudo},
        )
        raise HTTPException(
            status_code=403,
            detail="Invalid jury token or approvals",
        )


@app.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    settings = request.app.state.settings

    if not _jury_authorized(request):
        raise HTTPException(status_code=401, detail="Unauthorized")

    subject_pseudo = hklib.pseudonym(
        settings.hmac_key,
        subject_id,
    )

    async with request.app.state.db.connection() as conn:
        result = await privacy.get_erasure_status(
            conn,
            subject_pseudo,
        )

    await _write_security_audit(
        request,
        action="privacy.status",
        result="allowed",
        role="jury",
        details={"subject_pseudo": subject_pseudo},
    )

    return {
        "subject_pseudo": subject_pseudo,
        "status": result,
    }


@app.get("/audit/access")
async def audit_access(request: Request):
    if not _jury_authorized(request):
        raise HTTPException(status_code=401, detail="Unauthorized")

    async with request.app.state.db.connection() as conn:
        verification = await audit.verify_audit_database(conn)

    return {
        "status": "completed",
        "verification": verification,
    }
