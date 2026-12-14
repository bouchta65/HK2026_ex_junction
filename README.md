# Équipe ex_junction — Chronique de confiance

Une chaîne de preuve pour des journaux : on reçoit des lots signés, on refuse tout ce qui est
douteux sans laisser de trace, on nettoie avant d'écrire, on range dans quatre lieux dont deux
inaltérables, on prouve que rien n'a bougé, on répare seul, et on peut effacer une personne sans
toucher à la preuve.

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer (base, archives) ; les migrations se rejouent au démarrage
```

Aucune autre commande : les buckets (versioning N1, verrou COMPLIANCE N2/N3) sont créés par
`storage-init`, le schéma par `db/migrations/*.sql`, et l'API démarre ses tâches de fond seule.
Tout fonctionne réseau coupé.

Vérifier :

```bash
python -m pytest api/tests -q                 # 113 tests unitaires, sans Docker
python tests_e2e/test_part2.py                # partie 2 : 68 vérifications contre la pile
python tests_e2e/test_parts345.py             # parties 3, 4, 5 : 99 vérifications (arrête et relance cold-n2)
```

Les tests de bout en bout constatent tout directement dans TimescaleDB et dans chaque MinIO
(`docker compose exec`), comme le jury ; ils provoquent les vraies pannes et attaques.

## Notre architecture

```
POST /ingest/batch ─► pipeline (2 processus de calcul) ─► ingest (boucle principale)
                       structure, PoW, hash, clé,          fenêtre PoW exacte, horloge, rejeu,
                       signature ; nettoyage et            COPY events + maillon custody
                       chiffrement par sujet (privacy)     (une transaction, validée par groupe)
                                                                  │ 202
                                                                  ▼
                       storage : objet archivé ─► N1 (versionné), N2 + N3 (WORM) + manifeste
                       integrity : relecture de N1 contre custody, réparation depuis N2/N3
                       audit : journal chaîné de chaque accès, refus, effacement, incident
```

- Un seul processus API (FastAPI) ; le calcul lourd part dans un pool de 2 processus : la
  fenêtre PoW et les compteurs Prometheus restent exacts, `/health` reste rapide.
- Un lot refusé s'arrête au premier contrôle raté : rien dans `events`, `custody` ni MinIO, une
  ligne dans `rejections` (écrite en arrière-plan, par paquets).
- Après le COMMIT, le lot part dans une file d'archivage ; l'ingestion n'attend jamais MinIO, et
  un nœud en panne ne produit aucun 5xx.
- Tâches de fond : fenêtre PoW (200 ms), archivage (2 rédacteurs), rattrapage des nœuds (1 s),
  vérificateur d'intégrité (≤ 10 s), vérificateur du journal d'audit (10 s), comptage des nœuds.
- Un module par responsable, `main.py` ne fait qu'assembler : `ingest.py`/`pipeline.py` (A),
  `storage.py`/`integrity.py` (B), `privacy.py`/`redaction.py`/`keystore.py`/`forensics.py`/
  `audit.py` (C). Les échanges passent par `contracts.py`.

## Nos choix de vie privée

**Ce qui est gardé, et où.**

| champ | base chaude `events` (24 h) | archive N1/N2/N3 (1 an, WORM) |
|---|---|---|
| `src_ip`, `dst_ip`, `subject_id`, `actor` | HMAC-SHA256 (`HK_HMAC_KEY`), 16 hex | chiffrés avec la clé du sujet |
| `free_text` | secrets masqués, IP et e-mails retirés | secrets masqués, puis chiffré |
| `action` | secrets masqués, IP et e-mails retirés | idem |
| `log_id`, horodatage, `source_type`, `source_node`, `status`, `event_type` | en clair | en clair |

L'archive ne contient aucun identifiant de personne, même pseudonymisé : chaque sujet y est
désigné par un `key_id` opaque. Après effacement, plus rien ne relie l'archive à la personne.

**Secrets** (`redaction.py`). Remplacés **avant tout stockage** par `[REDACTED:token|password|cookie|key]`
et comptés dans `hk_secret_redactions_total{kind}` : en-têtes `Authorization` (Bearer, Basic…),
`Cookie`/`Set-Cookie`, couples `nom=valeur` ou JSON (`password`, `pwd`, `mot de passe`, `secret`,
`api_key`, `client_secret`, `token`, `session_id`…), identifiants dans une URL, clés PEM/OpenSSH
(même tronquées), JWT, clés AWS, Stripe, GitHub, Google. En cas de doute on masque. Le jeton n'est
pas `[SECRET:…]` (exemple du sujet) : « SECRET: » déclencherait le détecteur du jury. Les secrets ne
sont stockés nulle part, même chiffrés : ils ne reviennent jamais, même avec les deux approbations.

**Chiffrement par sujet** (`keystore.py`) :
`HK_MASTER_KEY` ─HKDF─► KEK ─AES-GCM─► DEK du sujet (`subject_keys.wrapped_key`) ─AES-GCM─► clé de lot
du sujet ─AES-GCM─► bloc des données personnelles de ce sujet dans ce lot. Le chiffrement des blocs
se fait dans les processus de calcul avec des clés de lot aléatoires ; la boucle principale les
enveloppe ensuite avec la DEK (une opération par sujet, pas par événement). Chaque niveau a ses
données authentifiées : un bloc déplacé vers un autre sujet ou un autre lot ne se déchiffre pas.

**Crypto-effacement** (`POST /privacy/erase/{subject_id}`, Bearer + deux approbations) :
`wrapped_key = NULL` et `destroyed_at`, DEK retirée de la mémoire, pseudonymes et texte du sujet
retirés de la base chaude, preuve sans donnée personnelle dans `privacy_erasures` et `audit_log`.
Les objets WORM, leurs empreintes et la chaîne de garde ne bougent pas et restent valides. Les
données qui arrivent **après** l'effacement pour ce sujet sont illisibles dès l'écriture.

**Recherche** (`GET /forensics/search`) : trois en-têtes exigés, refus audités ; résultat masqué
par défaut ; contenu déchiffré seulement avec les deux approbations, audité à part ; une IP
cherchée en clair est pseudonymisée avant d'être cherchée ou journalisée.
**Limite d'export** : 100 résultats par page, 10 pages, pas de joker ni de paramètre
`export`/`format`/`all` (403) ; 60 recherches par minute et par dossier, 120 par client, 5 000
résultats par 10 minutes et par dossier (429). Chaque refus : `hk_forensic_denials_total{reason="export"}`.

**Journal d'audit** : `current_hash = SHA256(previous_hash + contenu canonique)`, un verrou et un
index unique empêchent toute branche, un déclencheur refuse UPDATE/DELETE, la chaîne est
recalculée en continu (`hk_chain_valid{chain="audit"}`). Aucune donnée personnelle dedans.

## Nos choix techniques

1. **Calcul dans un pool de processus, décision dans un seul processus.** La partie CPU
   (JSON strict, SHA-256, ECDSA, nettoyage, chiffrement : ~25 ms par lot de 500) ne bloque pas la
   boucle ; la PoW et les métriques restent exactes. Écarté : plusieurs workers uvicorn (fenêtre
   PoW et compteurs faux, à partager via la base).
2. **Archive regroupée selon la charge.** Mesuré : un MinIO à 0,25 vCPU absorbe ~20 écritures/s.
   Un objet par lot exigerait 30 (N1) et 60 (N2/N3, avec manifeste) écritures/s à 15 000 évts/s :
   le retard grandissait sans fin. Un rédacteur prend le lot en attente et tous ceux arrivés
   entre-temps : à faible charge `batches/<batch_id>.json`, sous charge un objet pour plusieurs lots
   (`batches/seg-…json`). Chaque lot garde dans `custody.storage` la clé, la version et le SHA-256 de
   son objet sur chaque nœud. Retard de copie mesuré sous charge : < 2 s. Aussi : `GOMAXPROCS=1`
   pour MinIO (+50 % d'écritures/s sous quota CFS), corps non signé + Content-MD5 (+20 %).
3. **Empreinte de référence hors de N1.** Le SHA-256 attendu est écrit en base (`archive_objects`)
   avant toute copie ; le vérificateur ne lit jamais la valeur posée à côté de l'objet. Le listage
   de N1 compare les ETag de tous les objets à chaque passage (toute réécriture S3 est vue en un
   passage, < 15 s), et des relectures complètes tournent sur tous les objets. Réparation depuis la
   **version** enregistrée sur N2/N3 : le verrou WORM protège une version, root peut empiler une
   nouvelle version par-dessus, jamais modifier la nôtre.
4. **Format d'archive en colonnes, un bloc chiffré par sujet** : 6 ms par lot au lieu de 15 ms
   avec un chiffrement par événement, objet 40 % plus petit.

## Limites connues

- **Charge** : sur notre poste, la pile complète tient ~12 000 évts/s ; au-delà, l'API (1,5 vCPU)
  et la base (1 vCPU) saturent et la latence p99 dépasse largement 50 ms. Aucune perte : les lots
  sont acceptés ou refusés, jamais perdus, et l'archivage suit (< 2 s de retard).
- Le détecteur du jury `hk_db_secret_scan` (expression régulière sur 20 000 lignes toutes les 5 s)
  coûte ~1 s de CPU base par passage dès que `content_masked` contient du texte : environ 20 % de la
  base, inclus dans la mesure ci-dessus.
- Un arrêt brutal de l'API entre le COMMIT d'un lot et l'écriture de son archive perd l'archive de ce
  lot (le lot en clair n'est gardé qu'en mémoire, volontairement) ; il est compté dans
  `unrecoverable_batches` de `/storage/status`.
- Une altération sur disque (sous MinIO) d'un vieil objet N1 est trouvée par la rotation des
  relectures, pas forcément en 15 s ; une réécriture par l'API S3 l'est toujours.
- Recherche par IP pseudonymisée : sur `src_ip` (indexé) ; recherche par feuille Merkle : dernière
  heure seulement (colonne non indexée, pour ne pas ralentir l'ingestion). Au-delà de 24 h (base
  chaude purgée), la recherche par `batch_id` ou hash reste possible via `custody` et les manifestes.
- Un nouvel objet N2/N3 empilé par root au-dessus du nôtre n'est pas signalé comme incident
  (notre version reste intacte et c'est elle que nous relisons).

## Outils d'assistance et licences

- **Assistant de programmation IA** : Claude Code (Anthropic) a été utilisé pour écrire et relire
  le code, les tests et cette documentation. L'équipe a relu, exécuté et vérifié chaque partie ; tout
  membre peut l'expliquer.
- Aucun code repris d'un autre projet. Aucune bibliothèque ajoutée au-delà de celles du socle
  (FastAPI/Starlette MIT, Uvicorn BSD-3, psycopg LGPL-3, minio Apache-2.0, cryptography
  Apache-2.0/BSD, prometheus-client Apache-2.0, pydantic MIT).
- Image MinIO reconstruite depuis les sources officielles (AGPL-3.0), voir `KIT/offline-images`.
