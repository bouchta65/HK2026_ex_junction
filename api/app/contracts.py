"""Contrats entre modules : ce que chacun fournit et ce que les autres peuvent appeler.

Ne changez pas une signature sans prévenir l'équipe : c'est ce qui permet à A, B et C de
travailler en parallèle et de fusionner sans conflit.

Flux d'un lot accepté :

    A ingest.handle
      ├─ pipeline.analyze (processus de calcul)
      │     └─ C privacy.clean_event + privacy.seal_events : lignes `events` nettoyées et
      │        événements archivés, données personnelles DÉJÀ chiffrées (clé aléatoire par sujet)
      ├─ transaction : events + custody (chaîne de garde) ; COMMIT
      └─ B storage.on_batch_accepted(app, AcceptedBatch)
            ├─ C privacy.build_archive : enveloppe les clés de lot avec la DEK de chaque sujet
            └─ écrit N1, N2, N3 (+ manifeste dans N2 et N3), rattrape les nœuds en panne

Un lot REFUSÉ n'atteint jamais on_batch_accepted : aucune trace hors `rejections`.
Le lot reçu en clair ne quitte jamais ingest/pipeline : rien en aval ne peut l'écrire par erreur.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class AcceptedBatch:
    """Lot accepté et déjà enregistré dans `events` et `custody` (transaction validée)."""
    batch_id: str
    created_at: str                   # valeur exacte de l'enveloppe
    source_module: str
    payload_hash: str
    merkle_root: str
    merkle_leaves: tuple[str, ...]    # hex, dans l'ordre du tableau logs
    custody_seq: int
    custody_hash: str
    event_count: int
    key_fingerprint: str
    # Produits par privacy.seal_events dans le processus de calcul :
    archive_events: bytes             # lignes JSON des événements archivés, sans donnée personnelle
    subjects: tuple[str, ...]         # pseudonymes des sujets, index = colonne "k" des lignes
    sealed_blocks: tuple[str, ...]    # données personnelles de chaque sujet, chiffrées (Base64)
    # Clés de lot EN CLAIR, en mémoire seulement, jamais écrites ni journalisées (repr masqué).
    batch_keys: tuple[bytes, ...] = field(repr=False)
