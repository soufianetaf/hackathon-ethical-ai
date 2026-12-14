# Preuves — équipe brothers

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Partie 1 — Démarrer le socle

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  - Preuve : `python ci/check_stack.py` : healthy après 2 s, les 4 dépendances `healthy`. Essai local du 14/12/2026 avec l'image officielle MinIO RELEASE.2025-09-07, car celle du kit (2025-04-22) n'était pas disponible : à refaire avec l'image du kit.
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  - Preuve : `GET /api/dashboards/home` sans identifiant : HTTP 200.
- [ ] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
- [x] les tests de `api/tests` passent
  - Preuve : `python -m pytest api/tests -q` : 5 passed, avec les vecteurs officiels.
- [x] un lot du générateur arrive sur `/ingest/batch`
  - Preuve : `hk2026_generator.py send` : HTTP 501 attendu à ce stade, la route est atteinte.
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
  - Preuve : `load --rate 15000 --duration 60` : 1 800 lots sur 1 800 en 202.
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  - Preuve : `test_e2e_refus.py` : 04 donne 403, 07 donne 429, 08 donne 422. Le lot 06 est daté, il donne donc 422 (fraîcheur, contrôle 6) avant le rejeu ; le 409 est prouvé avec des lots frais.
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  - Preuve : `test_e2e_refus.py` : 21 paires et 5 cumuls de défauts. `HK_E2E=1 python -m pytest api/tests -m "not partie3"` sur la vraie pile : 640 passed (14/12/2026).
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  - Preuve : `test_e2e_refus.py`, cause `key` en base.
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  - Preuve : `test_e2e_refus.py` (±300 s) et `test_e2e_concurrence.py` (même lot 10 fois en parallèle : un seul 202).
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
  - Preuve : `test_e2e_refus.py` : comptages SQL et MinIO avant et après chaque refus.
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  - Preuve : `test_e2e_bascule.py` : seuil à 20 000 et 20 001 événements, passage 6, 8 puis 6 bits.
- [ ] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple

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
