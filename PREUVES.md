# Preuves — équipe mon-equipe

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Partie 1 — Démarrer le socle

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
- [ ] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
- [ ] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
- [ ] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
- [ ] les tests de `api/tests` passent
- [ ] un lot du générateur arrive sur `/ingest/batch`
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme

## Partie 2 — Recevoir les lots sans se faire tromper

Responsable : A. Code : `api/app/ingest.py`, `api/app/pipeline.py`, `db/migrations/002_ingest.sql`.
Preuves reproductibles :

```bash
python -m pytest api/tests -q              # 55 tests unitaires (dont 50 pour la partie 2), sans base ni réseau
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

Charge (partie 6, mesures du 14/12, poste de dev) : `load --rate 15000 --duration 40` → 14 982 évts/s, 1 200/1 200 lots en `202`, 0 erreur.
Latence p99 encore au-dessus de 50 ms à saturation (API ~1,4/1,5 vCPU, base ~0,85/1 vCPU) : optimisation en cours (partie 6).

## Partie 3 — Nettoyer, ranger, prouver

- [ ] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
- [ ] aucun secret des lots de test ne se retrouve en clair, nulle part
- [ ] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
- [ ] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
- [ ] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
- [ ] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
- [ ] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
- [ ] tableau de bord G : « secrets suspects restés en clair » reste à 0

## Partie 4 — Détecter et réparer

- [ ] un octet modifié dans un objet N1 : incident en moins de 15 s
- [ ] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
- [ ] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
- [ ] N2 relancé : objets manquants rattrapés en moins de 2 min
- [ ] âge de la dernière vérification sous 15 s
- [ ] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais

## Partie 5 — Enquêter sans surveiller

- [ ] sans rôle, dossier ou justification : `403` et une ligne d'audit
- [ ] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
- [ ] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
- [ ] export massif refusé
- [ ] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
- [ ] l'effacement exige les deux approbations et laisse une preuve consultable
- [ ] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
- [ ] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
- [ ] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
- [ ] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
- [ ] `README.md` complet, aucun `.env` ni clé privée dans l'archive
