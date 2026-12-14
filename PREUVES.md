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
  - Le 14/12/2026, `HK_E2E=1 python -m pytest api/tests -q` sur la vraie pile : 1 026 réussis et 1 échec (signature documentée, corrigée). Après les dernières modifications, les tests de structure, vie privée, stockage, intégrité, enquête, concurrence, secrets et unitaires : 788 réussis, 0 échec.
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
- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
  - Requêtes des tableaux de bord rejouées par l'interface de Grafana pendant un pic : toutes répondent, et `hk_pow_difficulty` passe de 6 à 8. 650 refus dans les compteurs, 650 lignes dans `rejections`.
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple
  - Constaté : tout est alimenté sauf deux groupes. cAdvisor ne voit pas les conteneurs sous Docker Desktop pour Windows (processeur et mémoire par service). La requête « Refus déclarés = refus enregistrés » du kit soustrait deux séries aux étiquettes différentes et reste vide, alors que les deux valeurs sont égales (650).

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
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
  - Suppression de la version refusée par MinIO : « Object is WORM protected and cannot be overwritten ». Rétention COMPLIANCE jusqu'au 14/12/2027. Une écriture sous le même nom crée une autre version ; l'original reste lisible par son `version_id`.
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
  - `test_e2e_stockage.py` ; les 18 requêtes de la War Room répondent.
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0
  - `test_e2e_vie_privee.py` et `api/tests/secrets` appliquent l'expression exacte du détecteur à chaque sortie : aucune réaction.

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  - `test_restauration_automatique` : un octet changé dans N1, objet réparé 3,02 s après la modification.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  - Même test : octets de N1 identiques à la version protégée de N2, incident `restored`, lignes `integrity_incident` puis `restore` dans l'audit.
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
  - `docker compose stop cold-n2` pendant une charge de 3 000 événements/s : 240 lots sur 240 en 202, `hk_storage_healthy{node="n2"}` à 0 après 3,7 s.
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  - `docker compose start cold-n2` après cette charge : 470 objets en attente recopiés, file vide 13,7 s après la commande.
- [x] âge de la dernière vérification sous 15 s
  - `GET /integrity/status` pendant les essais : dernière vérification 9 s plus tôt ; un passage commence toutes les 8 s.
- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais
  - Les 13 requêtes du tableau C et les 15 du tableau F répondent après la panne et la réparation.

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  - `test_e2e_enquete.py` : chaque en-tête retiré tour à tour donne 403 ; les refus sont relus dans `/audit/access`.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  - `test_e2e_enquete.py` : preuve recalculée avec `hklib.verify_merkle_proof`, recherche par `log_id`, lot, empreinte, racine et IP pseudonymisée.
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  - `test_e2e_enquete.py` : une approbation donne 403 ; avec les deux, le contenu est déchiffré et le mot de passe reste masqué.
- [x] export massif refusé
  - `test_e2e_enquete.py` : `limit=101` donne 403. Limites décrites dans le README.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
  - `test_e2e_enquete.py` : même avec les deux approbations, le contenu est `[EFFACÉ]`. Preuve de Merkle, empreintes et maillon inchangés.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  - `test_e2e_enquete.py` : 403 sans jeton ou avec une seule approbation ; la preuve d'effacement est relue dans `/audit/access?action=erase`.
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
  - `test_e2e_enquete.py` : `chain_valid` vrai après recalcul ; `test_audit_modifie` détecte une ligne changée.
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés
  - Les requêtes de ces cases répondent après `test_e2e_enquete.py`. Les deux graphiques par tranche de 10 s n'affichent que l'activité en cours.

## Partie 6 — Tenir la charge et remettre

Mesures du 14/12/2026 sur PC portable branché, générateur du kit en mode `mixed`, lots de 500.

| 60 s à 15 000 événements/s | Avant optimisation | Version remise |
|---|---:|---:|
| lots acceptés | 1 267 sur 1 800 | 1 800 sur 1 800 |
| p50 / p95 / p99 serveur | p99 au-dessus de 2 500 ms | 25 / 46 / 67 ms, puis 25 / 46 / 94 ms |
| p99 client | 2 845 ms | 95 ms, puis 116 ms |

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
  - Partiellement atteint : aucun 500, aucun lot perdu (1 800 lots, 1 800 fois trois copies, 900 000 lignes dans `events`). **Le p99 est de 67 ms, puis 94 ms au second essai, au-dessus de l'objectif de 50 ms.** Les copies sont complètes 80 à 92 s après la fin de la charge.
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
  - Deux générateurs à 13 000 événements/s pendant 20 s : 520 lots à 8 bits sur 520 acceptés ; 374 des 520 lots à 6 bits refusés en 429, les autres ayant par hasard 8 bits ou étant arrivés sous le seuil ; `/health` au plus en 0,34 s.
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
  - `validate.py --base-url` : aucune métrique absente. Les 18 requêtes de la War Room répondent pendant les essais.
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
  - Tous alimentés, sauf les cases de processeur et mémoire par conteneur, que cAdvisor ne fournit pas sous Docker Desktop pour Windows, et la requête du kit signalée en partie 2.
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
  - `validate.py` : PASS, 11 contrôles sur 11. Le contrôle final signale seulement les points non cochés de ce fichier, laissés ouverts volontairement.
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
  - Archive décompressée dans un dossier neuf, construite et `healthy` en 25 s avec `--pull=false` et `--pull never`. Réseau non coupé pendant cet essai.
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive
  - `python ci/check_archive.py` : 0 problème ; `python ci/check_secrets.py` : 0 problème.
