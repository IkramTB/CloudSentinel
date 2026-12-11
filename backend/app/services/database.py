
import sqlite3
from pathlib import Path
from contextlib import contextmanager
from contextvars import ContextVar

# Chemin de la base de données
PROJECT_ROOT = Path(__file__).resolve().parents[3]
DATABASE_DIR = PROJECT_ROOT / "database"
DATABASE_PATH = DATABASE_DIR / "cloudsentinel.db"
_ingestion_connection: ContextVar[sqlite3.Connection | None] = ContextVar(
    "ingestion_connection", default=None
)


def initialize_database():
    """Crée le dossier et les tables si nécessaire."""
    new_database = not DATABASE_PATH.exists()
    DATABASE_DIR.mkdir(parents=True, exist_ok=True)

    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS detections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                rule_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                category TEXT,
                agent_id TEXT,
                username TEXT,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                occurrence_count INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'open',
                message TEXT,
                mitre_json TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS detection_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                detection_id INTEGER NOT NULL,
                source_event_id TEXT NOT NULL,
                event_timestamp TEXT NOT NULL,
                FOREIGN KEY (detection_id)
                    REFERENCES detections(id)
                    ON DELETE CASCADE,
                UNIQUE (detection_id, source_event_id)
            )
        """)

        # Registre global des événements récupérés depuis Wazuh.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS ingestion_events (
                source_event_id TEXT PRIMARY KEY,
                event_timestamp TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'processing'
                    CHECK (status IN ('processing', 'processed', 'failed')),
                attempt_count INTEGER NOT NULL DEFAULT 0,
                first_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_attempt_at TEXT,
                processed_at TEXT,
                error_message TEXT
            )
        """)

        # Point de progression de l'ingestion.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS ingestion_checkpoint (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                last_event_timestamp TEXT,
                last_event_id TEXT,
                last_success_at TEXT,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            INSERT OR IGNORE INTO ingestion_checkpoint (id)
            VALUES (1)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_ingestion_events_status
            ON ingestion_events(status)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_ingestion_events_timestamp
            ON ingestion_events(event_timestamp)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS pending_correlation_events (
                source_event_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                username TEXT NOT NULL,
                event_timestamp TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'consumed')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                consumed_at TEXT
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_pending_correlation_lookup
            ON pending_correlation_events(
                status, agent_id, username, event_timestamp
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_detections_status
            ON detections(status)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_detections_rule_id
            ON detections(rule_id)
        """)

        connection.commit()

    if new_database:
        from app.services.ingestion_store import migrate_ingestion_schema
        from app.services.security_schema import migrate_security_schema

        migrate_ingestion_schema(DATABASE_PATH)
        migrate_security_schema(DATABASE_PATH)


@contextmanager
def ingestion_transaction():
    """Partage une transaction courte entre les opérations métier d'une page."""
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        token = _ingestion_connection.set(connection)
        try:
            yield connection
        finally:
            _ingestion_connection.reset(token)


@contextmanager
def get_connection():
    """Fournit une connexion SQLite avec fermeture automatique."""
    current = _ingestion_connection.get()
    if current is not None:
        yield current
        return

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

import json
from datetime import datetime, timezone


def normalize_utc_timestamp(value: str) -> str:
    """Valide un timestamp ISO avec fuseau et le convertit en UTC."""
    if not value:
        raise ValueError("Timestamp obligatoire.")

    try:
        parsed = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Timestamp invalide : {value}") from exc

    if parsed.tzinfo is None:
        raise ValueError(
            "Timestamp invalide : fuseau horaire absent."
        )

    return parsed.astimezone(timezone.utc).isoformat()



def save_detection(
    detection: dict,
    source_event_ids: list[str] | None = None,

    source_events: list[dict] | None = None,
) -> dict:
    """
    Enregistre une détection et ses événements sources.
    Chaque événement conserve son propre timestamp.
    """

    fingerprint = detection.get("fingerprint")
    if not fingerprint:
        raise ValueError("Le fingerprint est obligatoire.")

    # Format recommandé : liste de dictionnaires avec leurs timestamps.
    events_by_id = {}

    if source_events is not None:
        for event in source_events:
            if not isinstance(event, dict):
                continue

            event_id = event.get("source_event_id")
            event_timestamp = event.get("event_timestamp")

            if not event_id or not event_timestamp:
                continue

            events_by_id[str(event_id)] = str(event_timestamp)

    # Compatibilité avec les anciens appels utilisant une liste d'IDs.
    if source_event_ids is not None:
        fallback_timestamp = detection.get("last_seen")

        for event_id in source_event_ids:
            if not event_id:
                continue

            events_by_id.setdefault(
                str(event_id),
                fallback_timestamp,
            )

    if not events_by_id:
        raise ValueError(
            "Au moins un événement source avec un timestamp valide est requis."
        )

    # Retirer les événements sans timestamp fiable.
    events_by_id = {
        event_id: normalize_utc_timestamp(timestamp)
        for event_id, timestamp in events_by_id.items()
        if timestamp
    }

    if not events_by_id:
        raise ValueError("Aucun événement source valide.")

    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:

        existing = connection.execute(
            """
            SELECT id, occurrence_count, first_seen, last_seen
            FROM detections
            WHERE fingerprint = ?
            """,
            (fingerprint,),
        ).fetchone()

        if existing:
            detection_id = existing["id"]
            action = "updated"

        else:
            cursor = connection.execute(
                """
                INSERT INTO detections (
                    fingerprint, rule_id, rule_name, category,
                    agent_id, username, severity, risk_score,
                    first_seen, last_seen, occurrence_count,
                    status, message, mitre_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                """,
                (
                    fingerprint,
                    detection["rule_id"],
                    detection["rule_name"],
                    detection.get("category"),
                    detection.get("agent_id"),
                    detection.get("username"),
                    detection["severity"],
                    detection["risk_score"],
                    detection["first_seen"],
                    detection["last_seen"],
                    detection.get("status", "open"),
                    detection.get("message"),
                    json.dumps(detection.get("mitre", {})),
                ),
            )

            detection_id = cursor.lastrowid
            action = "created"

        inserted_count = 0
        inserted_timestamps = []

        for event_id, event_timestamp in events_by_id.items():

            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO detection_events (
                    detection_id, source_event_id, event_timestamp
                )
                VALUES (?, ?, ?)
                """,
                (detection_id, event_id, event_timestamp),
            )

            if cursor.rowcount == 1:
                inserted_count += 1
                inserted_timestamps.append(event_timestamp)

        if inserted_count == 0:
            return {
                "saved": False,
                "reason": "duplicate_events",
                "detection_id": detection_id,
            }

        latest_timestamp = max(inserted_timestamps)

        connection.execute(
            """
            UPDATE detections
            SET occurrence_count = occurrence_count + ?,
                last_seen = CASE
                    WHEN last_seen < ? THEN ?
                    ELSE last_seen
                END,
                updated_at = ?
            WHERE id = ?
            """,
            (
                inserted_count,
                latest_timestamp,
                latest_timestamp,
                now,
                detection_id,
            ),
        )

        return {
            "saved": True,
            "action": action,
            "detection_id": detection_id,
            "new_events": inserted_count,
        }




def list_detections(
    limit: int = 50,
    offset: int = 0,
    status: str | None = None,
) -> dict:
    """Retourne les détections persistées, les plus récentes en premier."""

    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")

    if offset < 0:
        raise ValueError("offset must be positive")

    with get_connection() as connection:
        if status:
            total = connection.execute(
                "SELECT COUNT(*) FROM detections WHERE status = ?",
                (status,),
            ).fetchone()[0]

            rows = connection.execute(
                """
                SELECT * FROM detections
                WHERE status = ?
                ORDER BY last_seen DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (status, limit, offset),
            ).fetchall()
        else:
            total = connection.execute(
                "SELECT COUNT(*) FROM detections"
            ).fetchone()[0]

            rows = connection.execute(
                """
                SELECT * FROM detections
                ORDER BY last_seen DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()

    items = []
    for row in rows:
        item = dict(row)
        item["mitre"] = json.loads(item.pop("mitre_json") or "[]")
        items.append(item)

    return {
        "total": total,
        "returned": len(items),
        "limit": limit,
        "offset": offset,
        "items": items,
    }





def claim_ingestion_event(
    source_event_id: str,
    event_timestamp: str,
    retry_after_seconds: int = 300,
) -> dict:
    """Réserve un événement, avec reprise des traitements abandonnés."""
    if not source_event_id:
        raise ValueError("L'identifiant est obligatoire.")
    if retry_after_seconds < 0:
        raise ValueError("Le délai de reprise ne peut pas être négatif.")

    event_timestamp = normalize_utc_timestamp(event_timestamp)

    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT OR IGNORE INTO ingestion_events (
                source_event_id, event_timestamp, status,
                attempt_count, last_attempt_at
            )
            VALUES (?, ?, 'processing', 1, CURRENT_TIMESTAMP)
            """,
            (source_event_id, event_timestamp),
        )

        if cursor.rowcount == 1:
            return {
                "claimed": True,
                "reason": "claimed",
                "attempt_count": 1,
            }

        event = connection.execute(
            """
            SELECT status, attempt_count
            FROM ingestion_events
            WHERE source_event_id = ?
            """,
            (source_event_id,),
        ).fetchone()

        if event is None:
            raise RuntimeError("Événement introuvable.")

        if event["status"] == "processed":
            return {
                "claimed": False,
                "reason": "already_processed",
                "attempt_count": event["attempt_count"],
            }

        if event["status"] == "processing":
            cursor = connection.execute(
                """
                UPDATE ingestion_events
                SET attempt_count = attempt_count + 1,
                    last_attempt_at = CURRENT_TIMESTAMP,
                    event_timestamp = ?
                WHERE source_event_id = ?
                  AND status = 'processing'
                  AND (
                      last_attempt_at IS NULL
                      OR julianday('now') - julianday(last_attempt_at)
                         >= ? / 86400.0
                  )
                """,
                (event_timestamp, source_event_id, retry_after_seconds),
            )

            if cursor.rowcount == 0:
                return {
                    "claimed": False,
                    "reason": "already_processing",
                    "attempt_count": event["attempt_count"],
                }

        elif event["status"] == "failed":
            cursor = connection.execute(
                """
                UPDATE ingestion_events
                SET status = 'processing',
                    attempt_count = attempt_count + 1,
                    last_attempt_at = CURRENT_TIMESTAMP,
                    event_timestamp = ?,
                    error_message = NULL
                WHERE source_event_id = ?
                  AND status = 'failed'
                """,
                (event_timestamp, source_event_id),
            )

            if cursor.rowcount == 0:
                return {
                    "claimed": False,
                    "reason": "claim_conflict",
                    "attempt_count": event["attempt_count"],
                }

        refreshed = connection.execute(
            """
            SELECT attempt_count
            FROM ingestion_events
            WHERE source_event_id = ?
            """,
            (source_event_id,),
        ).fetchone()

        return {
            "claimed": True,
            "reason": "claimed",
            "attempt_count": refreshed["attempt_count"],
        }

def complete_ingestion_event(
    source_event_id: str,
    event_timestamp: str,
    *,
    rejection_reason: str | None = None,
) -> None:
    """Termine un événement réservé et avance le checkpoint atomiquement."""
    if not source_event_id:
        raise ValueError("L'identifiant est obligatoire.")

    event_timestamp = normalize_utc_timestamp(event_timestamp)

    with get_connection() as connection:
        cursor = connection.execute(
            """
            UPDATE ingestion_events
            SET status = 'processed',
                processed_at = CURRENT_TIMESTAMP,
                error_message = ?,
                event_timestamp = ?
            WHERE source_event_id = ?
              AND status = 'processing'
            """,
            (rejection_reason, event_timestamp, source_event_id),
        )

        if cursor.rowcount != 1:
            raise ValueError(
                "Événement absent ou non réservé pour traitement."
            )

        if rejection_reason is not None:
            return

        connection.execute(
            """
            UPDATE ingestion_checkpoint
            SET last_event_timestamp = ?,
                last_event_id = ?,
                last_success_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = 1
              AND (
                  last_event_timestamp IS NULL
                  OR last_event_timestamp < ?
                  OR (
                      last_event_timestamp = ?
                      AND COALESCE(last_event_id, '') < ?
                  )
              )
            """,
            (
                event_timestamp,
                source_event_id,
                event_timestamp,
                event_timestamp,
                source_event_id,
            ),
        )

def fail_ingestion_event(
    source_event_id: str,
    error_message: str,
) -> None:
    """Marque un événement en échec afin de permettre une nouvelle tentative."""
    if not source_event_id:
        raise ValueError("L'identifiant de l'événement est obligatoire.")

    with get_connection() as connection:
        cursor = connection.execute(
            """
            UPDATE ingestion_events
            SET status = 'failed',
                error_message = ?
            WHERE source_event_id = ?
              AND status = 'processing'
            """,
            (str(error_message)[:2000], source_event_id),
        )

        if cursor.rowcount != 1:
            raise ValueError(
                "Événement introuvable ou non réservable pour un échec."
            )


def get_ingestion_checkpoint() -> dict:
    """Retourne le dernier checkpoint d'ingestion."""
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT last_event_timestamp, last_event_id, last_success_at,
                   updated_at
            FROM ingestion_checkpoint
            WHERE id = 1
            """
        ).fetchone()

    return dict(row) if row else {}


def save_pending_correlation_event(event: dict) -> bool:
    """
    Persiste un événement en attente de corrélation,
    sans enregistrer de doublon.
    """

    if not isinstance(event, dict):
        raise ValueError("L'événement doit être un dictionnaire.")

    agent = event.get("agent")
    event_data = event.get("event")

    agent_id = (
        agent.get("id")
        if isinstance(agent, dict)
        else None
    )

    username = (
        event_data.get("username")
        if isinstance(event_data, dict)
        else None
    )

    source_event_id = event.get("source_event_id")

    if not source_event_id or not agent_id or not username:
        raise ValueError(
            "ID source, agent et utilisateur sont obligatoires "
            "pour une corrélation persistante."
        )

    timestamp = normalize_utc_timestamp(
        event.get("timestamp")
    )

    payload = json.dumps(
        event,
        ensure_ascii=False,
    )

    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT OR IGNORE INTO pending_correlation_events (
                source_event_id,
                agent_id,
                username,
                event_timestamp,
                payload_json
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                str(source_event_id),
                str(agent_id),
                str(username),
                timestamp,
                payload,
            ),
        )

        return cursor.rowcount == 1

def list_pending_correlation_events(
    agent_id: str | None = None,
    username: str | None = None,
    *,
    from_timestamp: str | None = None,
    to_timestamp: str | None = None,
    limit: int | None = None,
) -> list[dict]:
    """Retourne les événements encore disponibles pour corrélation."""
    query = """
        SELECT payload_json
        FROM pending_correlation_events
        WHERE status = 'pending'
    """
    params = []

    if agent_id is not None:
        query += " AND agent_id = ?"
        params.append(str(agent_id))

    if username is not None:
        query += " AND username = ?"
        params.append(str(username))

    if from_timestamp is not None and to_timestamp is not None:
        query += """ AND julianday(event_timestamp)
                     BETWEEN julianday(?) AND julianday(?) """
        params.extend((from_timestamp, to_timestamp))

    query += " ORDER BY event_timestamp ASC, source_event_id ASC"
    if limit is not None:
        query += " LIMIT ?"
        params.append(limit)

    with get_connection() as connection:
        rows = connection.execute(query, params).fetchall()

    return [json.loads(row["payload_json"]) for row in rows]


def mark_correlation_events_consumed(
    source_event_ids: list[str],
) -> int:
    """Marque comme consommés les événements d'une corrélation persistée."""
    ids = list(dict.fromkeys(
        str(item) for item in source_event_ids if item
    ))
    if not ids:
        return 0

    placeholders = ",".join("?" for _ in ids)

    with get_connection() as connection:
        cursor = connection.execute(
            f"""
            UPDATE pending_correlation_events
            SET status = 'consumed',
                consumed_at = CURRENT_TIMESTAMP
            WHERE status = 'pending'
              AND source_event_id IN ({placeholders})
            """,
            ids,
        )
        return cursor.rowcount
