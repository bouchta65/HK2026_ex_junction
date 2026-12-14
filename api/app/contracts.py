"""Contrats entre modules : ce que chacun fournit et ce que les autres peuvent appeler.

Ne changez pas une signature sans prévenir l'équipe : c'est ce qui permet à A, B et C de
travailler en parallèle et de fusionner sans conflit.

Flux d'un lot accepté :

    A ingest.handle
      ├─ pipeline.analyze (processus de calcul) ── appelle ──► C privacy.clean_event   (ligne `events`)
      ├─ transaction : events + custody (chaîne de garde) ; COMMIT
      └─ B storage.on_batch_accepted(app, AcceptedBatch)  ── appelle ──► C privacy.build_archive
                                                             puis écrit N1, N2, N3 + manifeste

Un lot REFUSÉ n'atteint jamais clean_event ni on_batch_accepted : aucune trace hors `rejections`.
"""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AcceptedBatch:
    """Lot accepté et déjà enregistré dans `events` et `custody` (transaction validée).

    `body` contient le lot SIGNÉ tel que reçu, EN CLAIR, uniquement en mémoire : il ne doit
    jamais être écrit tel quel (ni en base, ni dans MinIO, ni dans les journaux). Il sert à
    construire l'objet archivé (données personnelles chiffrées par sujet, secrets masqués).
    """
    batch_id: str
    created_at: str               # valeur exacte de l'enveloppe
    source_module: str
    payload_hash: str
    merkle_root: str
    merkle_leaves: tuple[str, ...]  # hex, dans l'ordre du tableau logs
    custody_seq: int
    custody_hash: str
    event_count: int
    body: bytes
