"""Toutes les métriques Prometheus, dans un seul registre : celui du récepteur.

Les noms sont imposés par le kit (contracts/metrics-required.txt et metrics-dashboard.txt).
"""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram

from .models import HTTP_CODES
from .settings import NODES

# --- les 14 métriques obligatoires --------------------------------------------
logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
logs_accepted = Counter("hk_logs_accepted_total", "Événements des lots acceptés")
batches = Counter("hk_batches_total", "Lots traités", ["result"])
ingestion_seconds = Histogram(
    "hk_ingestion_seconds", "Réception complète du lot -> écriture durable en base (lots acceptés)",
    buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5))
pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
replication_lag = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"])
storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage répond", ["node"])
integrity_last_verification = Gauge("hk_integrity_last_verification_timestamp", "Horodatage Unix de la dernière vérification")
integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

# --- les 15 métriques de tableau de bord --------------------------------------
http_requests = Counter("hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"])
http_duration = Histogram(
    "hk_http_request_duration_seconds", "Durée des requêtes HTTP par route", ["route"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0))
build_info = Gauge("hk_build_info", "Identité du rendu (valeur 1)", ["team"])
custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
privacy_subjects = Gauge("hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"])
integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)")
rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
pow_window_events = Gauge("hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s")
replication_writes = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"])
replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"])
integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés")
integrity_verification_seconds = Histogram(
    "hk_integrity_verification_duration_seconds", "Durée d'un passage du vérificateur",
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0))
chain_valid = Gauge("hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"])
audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])

DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


def init_label_sets(team_slug: str) -> None:
    """Crée chaque série à 0 pour que Grafana affiche les panneaux dès le démarrage."""
    build_info.labels(team=team_slug).set(1)
    pow_difficulty.set(6)
    pow_window_events.set(0)
    for result in ("accepted", "rejected"):
        batches.labels(result=result)
        pow_validations.labels(result=result)
    for cause in HTTP_CODES:
        rejections.labels(cause=cause)
    for node in NODES:
        storage_healthy.labels(node=node).set(0)
        replication_lag.labels(node=node).set(0)
        replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            replication_writes.labels(node=node, result=result)
    http_requests.labels(route="/ingest/batch", method="POST", code="500")  # sans erreur, Grafana doit afficher 0, pas un vide
    restorations.labels(source="n2", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        forensic_access.labels(result=result)
    for reason in DENIAL_REASONS:
        forensic_denials.labels(reason=reason)
    # hk_chain_valid n'est volontairement PAS créé : tant que la chaîne n'est pas recalculée,
    # « pas de mesure » est plus honnête qu'un faux 1.


def restore_totals(accepted_batches: int, accepted_events: int, rejected: dict[str, tuple[int, int]]) -> None:
    """Au démarrage, les compteurs repartent des totaux en base : le jury compare les deux.

    `rejected` donne, par cause, (nombre de lots, nombre d'événements).
    """
    batches.labels(result="accepted").inc(accepted_batches)
    logs_accepted.inc(accepted_events)
    logs_received.inc(accepted_events)
    pow_validations.labels(result="accepted").inc(accepted_batches)
    for cause, (lots, events) in rejected.items():
        rejections.labels(cause=cause).inc(lots)
        batches.labels(result="rejected").inc(lots)
        logs_received.inc(events)
        if cause != "structure":  # un lot mal formé n'arrive jamais jusqu'au contrôle de la PoW
            pow_validations.labels(result="rejected" if cause == "pow" else "accepted").inc(lots)


def apply(message: tuple[str, str, dict[str, str], float]) -> None:
    """Applique la mesure d'un autre processus : (nom ci-dessus, "inc" | "set" | "observe", étiquettes, valeur)."""
    name, operation, labels, value = message
    metric = globals()[name]
    getattr(metric.labels(**labels) if labels else metric, operation)(value)


stage_seconds = Histogram(
    "brothers_ingestion_stage_seconds", "Temps par étape pour les lots acceptés", ["stage"],
    buckets=(0.001, 0.003, 0.005, 0.01, 0.02, 0.03, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5))
