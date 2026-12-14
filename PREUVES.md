# Preuves — équipe brothers

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Partie 1 — Démarrer le socle

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  - Preuve : `python ci/check_stack.py` : healthy après 2 s, les 4 dépendances `healthy`. Essai local du 14/12/2026 avec l'image officielle MinIO RELEASE.2025-09-07, car celle du kit (2025-04-22) n'était pas disponible : à refaire avec l'image du kit.
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  - Preuve : `GET /api/dashboards/home` sans identifiant : HTTP 200.
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
  - Le 14/12/2026, `GET /api/dashboards/home` renvoie « HK 2026 — Synthèse du jury » et `GET /api/search` recense les épreuves A, B, C, D, F et G.
- [x] les tests de `api/tests` passent
  - Le 14/12/2026 sur la pile isolée, `HK_E2E=1 python -m pytest api/tests -q` a exécuté 1 020 cas. Sur la première passe, 1 007 ont réussi et 13 n’ont pu lire le fichier .env.example omis lors de la copie. Après restitution du fichier et renforcement du masquage, les 376 tests relancés ont réussi. Les deux rapports JUnit couvrent 1 020 succès distincts. Les 635 tests hors ligne passent aussi dans le dépôt.
- [x] un lot du générateur arrive sur `/ingest/batch`
  - Les lots valides atteignent la route et reçoivent 202. Les essais de réception et de stockage sont décrits ci-dessous.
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

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
  - Le 14/12/2026, `test_lignes_et_objets_nettoyes` et `test_lot_accepte_sans_donnee_en_clair` ont recherché les valeurs témoins dans la base, les journaux, les métriques et les versions des trois stockages. Aucun témoin retrouvé. Un contrôle sur N2 a authentifié 80 blocs et comparé les quatre HMAC de chacune des 500 lignes à la base.
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
  - Le 14/12/2026, les tests de `api/tests/secrets` et `test_e2e_vie_privee.py` ont réussi, y compris le mot de passe répété sans libellé et la recherche de valeurs témoins dans le stockage. Les résultats portent sur le corpus testé.
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
  - Sur la pile isolée avec MinIO local, un lot de 500 événements a obtenu 202 puis 409 au rejeu. Les trois copies ont été confirmées en 0,312 s, lecture SQL comprise. Le test `test_e2e_stockage.py` relit les versions, les empreintes, les manifestes et les 500 lignes. Contrôle complémentaire sur 105 lots, 105 triplets confirmés, 1 191 lignes pour 1 191 attendues et file vide. Mesures hors charge.
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
  - `test_preuves_calculees_sur_le_lot_recu` et `test_cent_lots_valides_en_parallele` recalculent les preuves depuis les événements reçus avec hklib.
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  - `test_e2e_concurrence.py::test_cent_lots_valides_en_parallele` réussi. La chaîne est parcourue depuis sa racine, chaque lien et les 100 nouvelles empreintes sont vérifiés.
- [ ] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
- [ ] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
- [ ] tableau de bord G : « secrets suspects restés en clair » reste à 0

## Partie 4 — Détecter et réparer

- [ ] un octet modifié dans un objet N1 : incident en moins de 15 s
- [ ] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
- [ ] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  - Essai isolé avec un lot de 50 événements pendant l’arrêt de N2. N1 et N3 confirmés, redémarrage de l’API, puis reprise de N2 en 4,19 s après lancement de la commande de démarrage. Toujours 50 lignes, retard final nul. Reste à mesurer sous charge.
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

Mesures du 14/12/2026 sur secteur, pile de test isolée, générateur du kit en mode mixed, difficulté 8, lots de 500, cible 15 000 événements/s. Les mesures de la partie 2 précèdent l’ajout de l’archivage.

- Sur 60 s demandées, 1 267 lots acceptés et 533 refusés pour horodatage, aucun 500. Débit accepté de 7 899,8 événements/s, p99 client de 2 845 ms, p99 serveur supérieur à 2,5 s. Les 633 500 lignes sont présentes et les 1 267 lots ont leurs trois copies après rattrapage. Retard de réplication observé jusqu’à 36,06 s.
- Sur 10 s demandées avec des lots frais, 300 lots acceptés sur 300 et 150 000 lignes présentes. Débit de 10 242,9 événements/s et retard observé jusqu’à 7,31 s. Ces deux essais dépassent les cibles de latence et de réplication.
- Sur le Docker principal, le validateur public réussit 10 contrôles sur 11. La route /integrity/status répond 501 en attendant la partie 4.

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
- [ ] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
- [ ] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
- [ ] `README.md` complet, aucun `.env` ni clé privée dans l'archive
