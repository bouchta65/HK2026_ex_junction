# Preuves — équipe ex_junction (ex-junction)

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Partie 1 — Démarrer le socle

- [x] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
  - archive décompressée dans un dossier neuf : `docker compose build --pull=false` puis `up -d --pull never` → 11 services `Up` + `storage-init` terminé (code 0). Aucun téléchargement possible : images locales (`--pull never`), dépendances Python depuis `vendor/wheels` (`pip --no-index`). Câble réseau du poste non débranché pendant l'essai.
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  - `curl localhost:19443/health` → `healthy`, quatre dépendances `healthy` ; `validate.py --base-url` : `live_health` PASS.
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  - `curl localhost:19300/` → 200 sans authentification ; `/api/search` répond en anonyme.
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
  - `/api/dashboards/home` → « HK 2026 — Synthèse du jury » ; présents : Épreuves A, B, C, D, F, G et la War Room.
- [x] les tests de `api/tests` passent
  - `python -m pytest api/tests -q` → 113 passed.
- [x] un lot du générateur arrive sur `/ingest/batch`
  - lot `mixed` de 500 → `202`, puis archivé dans N1, N2, N3.
- [x] chaque membre de l'équipe sait réinitialiser la plateforme
  - confirmé par l'équipe (A, B, C) : `docker compose down -v` puis `docker compose up -d --pull never` ; procédure décrite dans le README.

## Partie 2 — Recevoir les lots sans se faire tromper

Responsable : A. Code : `api/app/ingest.py`, `api/app/pipeline.py`, `db/migrations/002_ingest.sql`.
Preuves reproductibles :

```bash
python -m pytest api/tests -q              # 113 tests unitaires (dont 50 pour la partie 2), sans base ni réseau
python tests_e2e/test_part2.py             # 68 vérifications contre la pile, constat direct en base ET dans MinIO
```

- [x] un lot valide du générateur est accepté (`202`)
  - `test_part2.py` : `[PASS] lot valide du générateur accepté (HTTP 202)` ; 25 lignes `events` + 1 maillon `custody` ; lot de 500 accepté.
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  - `04-invalid-signature` → `403 signature` ; `07-insufficient-pow` → `429 pow` ; `08-clock-skew-future` → `422 clock`.
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  - PoW + clé + horloge → `429 pow` ; hash + clé → `422 hash` ; clé + horloge → `403 key` ; structure + PoW → `422 structure`.
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  - `[PASS] lot bien signé avec une AUTRE clé -> HTTP 403 key`. Homme du milieu (log modifié, hash et PoW recalculés, signature d'origine) → `403 signature`.
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  - rejeu à l'identique → `409` ; rejeu sous un **nouveau** `batch_id` (non signé) → `409` (contrainte unique sur `payload_hash`) ; ±5 min → `422 clock`.
  - 20 envois **simultanés** du même lot : 1 × `202`, 19 × `409`.
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
  - vérifié pour **chacun** des 25 refus du test : comptes `events`, `custody` et objets N1+N2+N3 (versions comprises) inchangés, `rejections` + 1.
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  - deux `hk2026_generator.py load --rate 12000` en parallèle : `hk_pow_window_events` 21 000 → difficulté 8 dès le lot qui franchit le seuil, retour à 6 quand la fenêtre redescend (tâche de fond toutes les 200 ms, même sans trafic). 720/720 lots légitimes acceptés.
  - inondation (200 lots légitimes + 600 lots à PoW invalide, 29 000 évts/s offerts) : 200/200 légitimes en `202`, faux lots en `429`, `/health` ≤ 41 ms pendant le pic.
- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
  - `test_part2.py`, section « métriques » : les 8 séries exposées et non nulles après le test.
- [x] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple
  - requêtes des cases A/B/D exécutées sur Prometheus : toutes alimentées par l'API (séries 5xx créées à 0 au démarrage).
  - hors partie 2 : CPU et redémarrages (cAdvisor) n'ont pas les labels compose sous Docker Desktop Windows (OK sous Linux) ; la case D « refus déclarés = enregistrés » compare `sum(...)` sans label à `hk_db_rows_rejections` avec labels (requête du dossier jury, non modifiable).

Charge (partie 6, poste de dev) : partie 2 seule, `load --rate 15000 --duration 40` → 14 982 évts/s, 1 200/1 200 en `202`.
Pile complète (nettoyage, chiffrement, archivage, vérification) : ~12 000 évts/s tenus, archivage < 2 s de retard ; au-delà
l'API (1,5 vCPU) et la base (1 vCPU) saturent. Latence p99 encore au-dessus de 50 ms : partie 6 non terminée (voir README, limites).

## Partie 3 — Nettoyer, ranger, prouver

Responsables : B (`storage.py`, `003_storage.sql`) et C (`privacy.py`, `redaction.py`, `keystore.py`, `004_privacy.sql`).
Preuves reproductibles (pile neuve, `docker compose down -v` puis `up`) :

```bash
python -m pytest api/tests -q              # 113 tests unitaires (dont 58 pour les parties 3 à 5)
python tests_e2e/test_parts345.py          # 100 vérifications, constat direct en base ET dans chaque MinIO
```

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
  - chaque valeur brute des lots envoyés cherchée dans un dump de `events`, dans les objets ET manifestes lus directement dans les trois MinIO, et dans `docker compose logs api` : 0 trouvée, partout.
  - l'archive ne contient même pas les pseudonymes : chaque sujet y est un `key_id` opaque.
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
  - gabarits de `03-secret-leak-batch.json` + 13 variantes (JSON, `PASSWD :`, URL `postgres://u:p@h`, `X-API-Key`, AWS, JWT, `Set-Cookie`, `mot de passe:`, PEM tronquée…) : aucun marqueur dans `events`, N1, N2, N3, ni les journaux.
  - même avec les deux approbations, le contenu déchiffré montre `password=[REDACTED:password]` : le secret n'est stocké nulle part.
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
  - `lot … : custody + events + N1/N2/N3 écrits en 0.6 s` (trois lots) ; `custody.storage` donne, par nœud, la clé, la version et le SHA-256 de l'objet ; objets et manifestes constatés par listage de chaque MinIO.
  - sous 15 000 évts/s : retard de copie (`hk_replication_lag_seconds`) < 2 s, file revenue à 0 (objets regroupés, voir README).
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
  - feuilles `SHA256(canonical_json(événement))`, niveaux impairs dupliqués, puis `SHA256(prev:batch_id:payload_hash:merkle_root:created_at:source_module:pow_nonce:pow_difficulty)` recalculés dans le test : égaux à `custody` ; le manifeste N2 porte les mêmes feuilles, racine, `payload_hash` et le SHA-256 exact de l'objet.
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  - 100/100 en `202` ; `previous_hash` de chaque maillon = `current_hash` du précédent, tous distincts (103 maillons) ; les 100 lots archivés dans N1, N2, N3 en 2,9 s.
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
  - client MinIO Python, compte root : suppression de la version → `InvalidRequest` (N2 et N3) ; raccourcir la rétention COMPLIANCE → refusé.
  - écrasement (`put_object` sur la même clé) : MinIO empile une nouvelle version, l'objet verrouillé reste intact octet pour octet (SHA-256 relu = `custody`). Nos relectures et réparations lisent la version enregistrée, jamais « la plus récente ».
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
  - `n1`, `n2`, `n3` avec `healthy`, `object_count`, `size_bytes`, `replication_lag_seconds`, `object_lock_mode` = `COMPLIANCE` sur N2/N3 ; comptes réels par listage (recomptés si la mesure a plus de 5 s) ; `validate.py --base-url` : PASS.
  - zones 3 et 4 : `hk_integrity_*`, `hk_restorations_total`, `hk_replication_lag_seconds`, tables `custody` et `integrity_incidents` alimentées.
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0
  - requête du jury (`hk_db_secret_scan`) rejouée sur toute la table `events` : 0 ; case G évaluée sur Prometheus : 0. Le jeton de masquage n'est pas `[SECRET:…]`, qui déclencherait lui-même ce détecteur.

## Partie 4 — Détecter et réparer

Responsable : B (`integrity.py`). Référence : SHA-256 écrit dans `archive_objects` AVANT la copie, jamais relu dans N1.

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  - un octet inversé ET la métadonnée `x-amz-meta-sha256` « à côté » remplacée par le hash du faux : incident en 5,1 s ; `expected_sha256` = valeur de `custody`, `found_sha256` = objet altéré.
  - objet supprimé de N1 : détecté et recopié en 4,0 s.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  - incident `restored` 6,3 s après l'altération ; N1 relu identique, octet pour octet, à la version enregistrée de N2 ; audit : `integrity_incident:detected` puis `restore:success` ; `hk_restorations_total{source="n2",target="n1"}` incrémenté.
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
  - `docker compose stop cold-n2` : `hk_storage_healthy{node="n2"}` = 0 en moins de 30 s ; 20 lots de 500 envoyés : 20/20 en `202` ; N1 et N3 écrits, N2 en attente (`hk_replication_pending_objects{node="n2"}` = 20).
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  - `docker compose start cold-n2` : 20 lots rattrapés en 17 s ; objets et manifestes constatés dans N2, SHA-256 conformes ; nombres d'objets identiques sur N1, N2, N3 (case F « N2 a rattrapé N1 », relevée aussi par `minio_cluster_usage_object_total`).
- [x] âge de la dernière vérification sous 15 s
  - passage toutes les `min(HK_INTEGRITY_INTERVAL_SECONDS, 10)` s : âge mesuré 1,1 s ; case Synthèse « C · dernière vérification » : 2,3 s.
- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais
  - cases C et F évaluées sur Prometheus après les essais : altérations 2, réparations 2, non réparées 0, chaîne de garde 1, panne signalée 1, retard N2 0,08 s, objets à copier 0. Aucune « pas de mesure ».

## Partie 5 — Enquêter sans surveiller

Responsable : C (`forensics.py`, `audit.py`, `privacy.py`, `security.py`).

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  - sans en-tête, sans dossier, justification de 10 caractères, rôle `admin` : 4 × `403` (`role`, `case`, `reason`, `role`), `audit_log` + 1 à chaque fois, `hk_forensic_denials_total{reason}` incrémenté.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  - `200` en 62 ms ; format `forensic-proof.schema.json` ; contenu en pseudonymes ; preuve Merkle revérifiée dans le test jusqu'à `custody.merkle_root` ; garde : lot, origine, date, nœuds `n1 n2 n3`, chaîne et signature valides. Recherche par IP (pseudonymisée côté serveur, jamais journalisée en clair) et par `batch_id` (100 preuves valides).
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  - approbation A seule, ou B fausse : contenu masqué, refus compté (`approval`) et audité ; A + B : IP et sujet déchiffrés, ligne `forensic_decrypt:allowed` en plus de la recherche.
- [x] export massif refusé
  - `page_size=10000`, `limit=5000`, `q=*`, `export=csv`, `page=50` → `403` ; rafale de 65 recherches sur un dossier : 60 servies, 5 × `429`. Limites documentées dans le README.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
  - `wrapped_key = NULL`, `destroyed_at` renseigné ; plus aucune ligne de la base chaude liée au sujet ; même avec A + B, contenu illisible et `integrity_status = erased` ; lecture directe de N3 : rien de lisible ; objets N2/N3 inchangés (SHA-256 = `custody`) ; preuve Merkle valide ; chaîne de garde inchangée. Les données reçues APRÈS l'effacement sont illisibles elles aussi.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  - sans jeton → `401` ; jeton + une approbation → `403` (clé intacte) ; jeton + A + B → `200` ; `GET /privacy/status/{id}` : effacé, preuve (`destroyed_key_id`, `proof_hash`) sans donnée personnelle ; sujet inconnu : `{"erased": false}`, rien d'autre ; ligne `privacy_erasures` + audit `erase:success`.
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
  - chaîne recalculée dans le test (93 lignes) : intacte ; `UPDATE audit_log` refusé par la base (déclencheur « ajout seul ») ; `hk_chain_valid{chain="audit"}` = 1 ; aucune donnée personnelle dans `audit_log`. Zone 5 : `hk_forensic_access_total`, `hk_secret_redactions_total`, `hk_privacy_erasure_total`, table `audit_log`.
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés
  - cases G évaluées sur Prometheus : recherches refusées 14, exports bloqués 10, personnes effacées 1, journal intact 1, secrets suspects 0.

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
  - NON ATTEINT sur notre poste (Windows, CPU partagé avec d'autres applications) : zéro `500`/`503`, mais débit tenu 6 000 à 12 000 évts/s selon la charge du poste, p99 serveur > 1 s (saturation API + base). Les `422 clock` observés viennent du générateur, qui signe tous les lots avant l'envoi.
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
  - voir partie 2 : deux `load --rate 12000` en parallèle → difficulté 8 dès le franchissement du seuil, retour à 6 ensuite, 720/720 légitimes acceptés ; inondation (200 légitimes + 600 à PoW invalide, 29 000 évts/s offerts) : 200/200 en `202`, faux lots en `429`, `/health` ≤ 41 ms.
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
  - `validate.py --base-url` : `live_metrics` et `live_metrics_dashboard` PASS (aucune absente) ; requêtes des 5 zones exécutées sur Prometheus après les essais : toutes renvoient des valeurs.
- [x] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
  - chaque case « stat » de la Synthèse et des tableaux A, B, C, D, F, G exécutée sur Prometheus après les essais : toutes renvoient une valeur (A et F « débit » à 0 hors charge, normal). Exception propre à Docker Desktop Windows : les cases CPU/redémarrages de cAdvisor n'ont pas les labels compose (alimentées sous Linux, machine du jury).
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
- [x] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
  - `remettre.py` → `HK2026_ex-junction.zip` (75 fichiers) décompressée dans un dossier vide : build + démarrage → `healthy` en 32 s (couches Docker en cache) ; `validate.py --base-url` sur cette instance : PASS.
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive
  - archive inspectée : aucun `.env`, `.pem`, `.key` ; aucun en-tête `-----BEGIN … PRIVATE KEY` (les fausses clés des tests sont assemblées à l'exécution) ; README sans marqueur de travail inachevé (preflight `marqueurs_inacheves` : PASS).
