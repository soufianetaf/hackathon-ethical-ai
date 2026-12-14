# Architecture — équipe brothers — HK 2026, Phase 1
Référence commune des développeurs. Le SUJET.md du kit prime en cas de désaccord. Conventions : **[mesuré]** = chiffre obtenu sur notre PC, **[estimé]** = hypothèse à confirmer. Rien ici n'a encore été testé dans Docker.

**L'idée en une phrase.** Une transaction unique enregistre, avant le `202`, le maillon de garde **et** tout le travail restant ; une tâche de fond exécute ensuite ce travail autant de fois que nécessaire.

## 1. Parcours d'un lot
### Avant la réponse 202
1. Le récepteur lit le corps en entier et note `t_recv` (horloge murale et `time.monotonic()`).
2. Il lit le JSON, contrôle la structure, met à jour la fenêtre glissante, contrôle la preuve de travail (contrôles 1 et 2).
3. Il passe le corps à un processus de calcul : hash, clé, signature, fraîcheur (contrôles 3 à 6), puis nettoyage, chiffrement, feuilles et racine de Merkle, objet archivé, manifeste, lignes `events` prêtes pour `COPY`.
4. L'écrivain de chaîne ouvre **une transaction** : contrôle du rejeu (7) d'abord, puis vérification des clés de sujets, maillon `custody`, ligne `batch_outbox`.
5. `COMMIT` avec `synchronous_commit = on`. On observe `hk_ingestion_seconds`, puis on répond `202`.

`hk_ingestion_seconds` va de `t_recv` au retour du `COMMIT`, et n'est observé que pour les lots acceptés. À cet instant le lot nettoyé complet est durable **dans la base** (dans `batch_outbox`), même si ses lignes n'apparaissent dans `events` qu'un instant plus tard. Ce choix est écrit dans le README et posé aux organisateurs (section 10).
### Après la réponse
| Travail (processus de fond) | Objectif | Preuve de fin |
|---|---|---|
| copier les lignes dans `events` | < 1 s | `rows_copy` passe à NULL dans la transaction du COPY |
| écrire objet + manifeste dans N1, N2, N3 | < 5 s | retrait du travail dans `replica_jobs` et mise à jour de `custody.storage` dans la même transaction |
| relire et vérifier N1 | < 15 s | `custody.last_verified_at`, `integrity_status` |
### Arrêt brutal
| Moment de l'arrêt | Effet |
|---|---|
| avant le `COMMIT` | aucune trace ; le client n'a pas reçu de `202` et renvoie le lot |
| entre `COMMIT` et `202` | lot enregistré ; le renvoi reçoit `409`, ce qui est juste |
| pendant la copie vers `events` | transaction annulée, refaite au redémarrage |
| pendant une écriture MinIO | état « non confirmé » ; au redémarrage on cherche l'objet (`stat_object`, puis hash) avant de réécrire, pour éviter une version inutile dans N2/N3 |

Le processus de fond reprend les travaux de `batch_outbox` après redémarrage. La projection vide `rows_copy` et `subjects` à la fin du COPY. Le serveur conserve les octets de l’archive et du manifeste jusqu’à confirmation des trois nœuds, puis supprime la ligne si la projection est terminée. Prévoir de la place en base pendant les pannes.

## 2. Modules sous `api/app/`
### Répartition : un fichier = un seul responsable
| Responsable | Fichiers |
|---|---|
| **ingestion** | `main.py`, `settings.py`, `metrics.py`, `db.py`, `models.py`, `envelope.py`, `pow_window.py`, `rejections.py`, `cpu_pool.py`, `batch_task.py`, `ingest_routes.py`, `system_routes.py` |
| **vie privée** | `redaction.py`, `pseudonyms.py`, `subject_crypto.py`, `key_store.py`, `erasure.py`, `privacy_routes.py` |
| **stockage-intégrité** | `archive_format.py`, `custody.py`, `outbox.py`, `projection.py`, `object_store.py`, `replication.py`, `integrity.py`, `background.py`, `storage_routes.py`, `integrity_routes.py`, `db/migrations/002_brothers.sql` |
| **forensique** | `access.py`, `audit.py`, `forensic_search.py`, `forensic_routes.py`, `audit_routes.py` |
| **DevOps** | `docker-compose.yml`, `api/Dockerfile`, `ci/`, `.github/`, `monitoring/grafana/dashboards/`, `monitoring/prometheus/` |
| **testeur** | `api/tests/` sauf `test_hklib.py` |

`hklib.py` et `init_storage.py` restent intacts. **Ordre de travail :** `ingestion` livre d'abord `main.py`, `settings.py`, `metrics.py`, `db.py`, `models.py` ; ensuite ces fichiers sont gelés. Chaque fichier `*_routes.py` expose `router: APIRouter`, déjà inclus par `main.py`. Un besoin de changement se demande au responsable.
### Types partagés (`models.py`, `dataclass(frozen=True, slots=True)`)
```python
SubjectKey(pseudo: str, key_id: UUID, dek: bytes | None)       # dek None = sujet effacé ; repr masqué
Envelope(batch_id_raw: str, batch_id: UUID, created_at: str, source_module: str, payload_hash: str,
         pow_challenge: str, pow_nonce: int, pow_difficulty: int, event_count: int, subject_ids: frozenset[str])
BatchContext(received_at: datetime, subject_keys: dict[str, SubjectKey], known_replay: bool)
Rejected(cause: str, http_code: int)
Prepared(envelope: Envelope, key_fingerprint: str, public_key: bytes, signature: bytes, merkle_root: str,
         object_bytes: bytes, object_sha256: str, manifest_bytes: bytes, manifest_sha256: str,
         rows_copy: bytes, used_keys: tuple[tuple[str, UUID], ...], redactions: dict[str, int],
         received_at: datetime, pow_required: int)
Accepted(seq: int, current_hash: str);  Replay();  StaleKeys(pseudos: frozenset[str])
AuditEntry(action: str, result: str, role: str | None, case_id: str | None, reason: str | None, details: dict)
```
### Fonctions publiques
```python
# ingestion — dépend de hklib et des types ; ingest_routes assemble les briques
envelope.read_body(request: Request, limit: int) -> bytes                        # async ; lève EnvelopeError
envelope.parse_and_check(body: bytes) -> Envelope                                # contrôle 1 ; lève EnvelopeError
pow_window.PowWindow.add(events: int, now: float) -> tuple[int, int]              # (total 1 s, bits exigés)
pow_window.PowWindow.refresh(now: float) -> tuple[int, int]                       # toutes les 200 ms
rejections.RejectionWriter.record(r: Rejected, batch_id: UUID | None, sender_pseudo: str, events: int) -> None  # async
cpu_pool.CpuPool.run(fn: Callable[..., T], *args) -> T                            # async ; recrée un pool cassé
batch_task.process(body: bytes, ctx: BatchContext, pow_required: int) -> Prepared | Rejected  # pur, sans base ni réseau
db.lock_chain(conn) / db.lock_erase(conn, shared: bool) / db.lock_audit(conn) -> None   # async ; verrous consultatifs
metrics.apply(message: tuple) -> None                                             # reçoit les mesures du processus de fond
# vie privée
redaction.redact(text: str) -> tuple[str, dict[str, int]]
redaction.mask_identifiers(text: str, event: dict) -> str
pseudonyms.pseudo(value: str) -> str;  pseudonyms.log_ref(log_id: str) -> str
subject_crypto.encrypt_block(key: SubjectKey, batch_id: UUID, items: list) -> list
subject_crypto.decrypt_block(key: SubjectKey, batch_id: UUID, block: list) -> list
subject_crypto.wrap(key: SubjectKey) -> bytes;  subject_crypto.unwrap(pseudo: str, key_id: UUID, wrapped: bytes) -> SubjectKey
key_store.KeyStore.for_subjects(pseudos: Iterable[str]) -> dict[str, SubjectKey]        # async ; candidats en mémoire
key_store.confirm(conn, keys: list[SubjectKey], stored: dict | None = None) -> frozenset[str]  # async ; sujets périmés ; stored = versions déjà lues
key_store.KeyStore.invalidate(pseudos: Iterable[str]) -> None
erasure.erase(subject_id: str) -> ErasureProof | None;  erasure.status(subject_id: str) -> dict       # async
erasure.scrub(conn, pseudos: list[str], batch_ids: list[UUID] | None) -> int                         # async
# stockage-intégrité
archive_format.build(logs, env, ctx, leaves, root) -> tuple[bytes, bytes, bytes, dict]   # objet, manifeste, COPY, comptes
archive_format.read_events(object_bytes: bytes) -> list[dict]
custody.ChainWriter.submit(p: Prepared) -> Accepted | Replay | StaleKeys               # async
custody.verify_chain(conn, from_seq: int, limit: int | None) -> ChainReport             # async
outbox.insert(conn, p: Prepared, seq: int) -> None;  outbox.due(conn, node: str, limit: int) -> list[OutboxItem]
projection.project(conn, limit: int) -> int
object_store.NodeClient.put_verified(key: str, data: bytes, sha256: str) -> StoredRef
object_store.NodeClient.get(key: str, version_id: str | None) -> bytes;  .list_heads() -> Iterator[ObjectHead]
replication.run_node(node: str) -> None
integrity.run_pass(full: bool = False) -> IntegrityReport;  background.main(to_parent: Connection) -> None
# forensique
access.require_investigator(request: Request) -> Investigator;  access.require_jury(request: Request) -> None
access.approvals(request: Request) -> Literal["none", "both"]                           # lève Forbidden("approval")
audit.append(conn, entry: AuditEntry) -> int;  audit.verify_chain(conn, from_seq: int) -> ChainReport
forensic_search.search(q: str, page: int, limit: int, decrypt: bool) -> SearchPage
```

`audit.append` s'exécute dans la transaction de l'appelant : incidents et effacements ne peuvent pas exister sans leur ligne d'audit.

## 3. Performance
### Mesures
PC de développement, Intel Core 5 120U, Windows, Python 3.13 (la cible est Python 3.12 sous Linux), bibliothèque standard, lot `mixed` de 500 événements du générateur : corps 177 975 octets, 80 sujets. Médiane / p99 sur 400 répétitions. **[mesuré]**

| Opération | Médiane | p99 |
|---|---:|---:|
| `json.loads` du corps | 0,77 ms | 1,00 ms |
| contrôle de structure écrit à la main | 0,66 ms | 1,42 ms |
| `canonical_json(logs)` | 1,01 ms | 1,20 ms |
| SHA-256 du tableau canonique / des 500 feuilles déjà sérialisées | 0,27 / 0,57 ms | 0,35 / 1,26 ms |
| 500 feuilles avec `hklib` (sérialisation + SHA-256) | 2,47 ms | 2,78 ms |
| **fusion** : une sérialisation par événement, jointe pour le hash du lot | 2,61 ms | 4,89 ms |
| racine de Merkle | 0,38 ms | 1,25 ms |
| masquage de `free_text` et `action` | 2,45 ms | 5,65 ms |
| 2 000 pseudonymes sans cache / avec cache chaud | 5,02 / 0,22 ms | 9,97 / 0,50 ms |
| 500 HMAC de `log_id` (jamais en cache) | 1,28 ms | 3,61 ms |
| objet archivé compact, sans AES (155 919 octets) | 3,14 ms | non relevé |
| un lot d'inondation : lecture + structure + PoW | 1,55 ms | 2,91 ms |
| recalcul de 10 000 maillons de garde | 10,3 ms | 12,4 ms |

Fusion : `b"[" + b",".join(feuilles) + b"]"` est identique, octet pour octet, à `canonical_json(logs)` (vérifié sur ce lot). Elle remplace 1,01 + 2,47 ms.

Simulation de 15 s par cas, arrivées régulières, **calcul seul** : sans HTTP, ECDSA, AES, base, MinIO ni limite de CPU. 450 bons lots par cas, donc un p99 peu précis. **[mesuré]**

| Charge | Organisation | Bons lots p50 / p99 | Mauvais lots p99 |
|---|---|---:|---:|
| 30 bons/s | un processus | 17,4 / 38,4 ms | — |
| 30 bons/s | récepteur + pool de 2 | 17,5 / 33,5 ms | — |
| 30 bons/s + 70 mauvais/s | un processus | 13,9 / 49,5 ms | 39,7 ms |
| 30 bons/s + 70 mauvais/s | récepteur + pool de 2 | 15,1 / 48,8 ms | **8,6 ms** |

Conclusion honnête : le gain du pool est net pour le récepteur et les refus, faible pour les bons lots. La marge sous 50 ms n'est **pas acquise** : il manque encore la base (5 à 10 ms **[estimé]**).
### Comparaison
| Sujet | Un processus | Plusieurs processus uvicorn | Récepteur + pool de processus |
|---|---|---|---|
| calcul | un cœur ; le verrou global de Python bloque aussi `/health` et la réplication | plusieurs cœurs | plusieurs cœurs |
| fenêtre PoW globale | triviale | à partager par mémoire commune et verrou, sinon chaque processus voit une fraction du débit et ne passe jamais à 8 bits | triviale, dans le récepteur |
| `prometheus_client` | direct | mode multiprocessus obligatoire : dossier de fichiers, agrégation par jauge, remise à zéro | direct ; le processus de fond envoie ses mesures au récepteur |
| chaîne de garde | un écrivain | les processus se disputent le verrou en base | un écrivain, commits groupés |
| cache des clés | invalidation immédiate | message à tous les processus à chaque effacement | invalidation immédiate |
| inconvénient | p99 fragile dès qu'une tâche de fond travaille | état partagé partout | deux lectures JSON des bons lots (0,77 ms), pool à surveiller |
### Décision : un récepteur + un pool de 2 processus + un processus de fond
**Version remise :** les tâches de fond restent dans le récepteur, mais les échanges avec MinIO (copies, inventaire, relecture) sont faits par 3 processus de copie. Au-dessus de 5 000 événements/s, projection et copies attendent, sauf si le retard dépasse 120 s.
Tout vit dans le conteneur `api`, lancé par un seul uvicorn (`--workers 1`). Les limites CPU du compose totalisent déjà 4,0 : aucun service n'est ajouté. Le récepteur démarre les trois autres processus en mode `spawn` et relance ceux qui meurent.

- **Fenêtre PoW :** file de couples `(instant monotone, événements)` et somme courante dans le récepteur. On retire ce qui date d'au moins 1 000 ms, on ajoute le lot courant, **puis** on choisit 6 bits si total ≤ 20 000, sinon 8. Les lots refusés ensuite comptent aussi. Un rafraîchissement toutes les 200 ms fait redescendre `hk_pow_difficulty` sans trafic.
- **Métriques :** un seul registre, dans le récepteur. Le processus de fond envoie `(nom, opération, étiquettes, valeur)` par un tube. Au démarrage, les compteurs de refus, de lots et d'audit repartent des totaux en base, car le jury les compare aux tables.
- **Chaîne de garde :** une seule coroutine prend jusqu'à 16 lots prêts, calcule les maillons un par un et valide le groupe en un `COMMIT`.

| Budget à 30 lots/s | CPU de l'API [estimé] |
|---|---:|
| récepteur (HTTP, JSON, structure, PoW) | 0,10 |
| pool (mesure de 11,5 ms + ECDSA + AES) | 0,40 |
| copie vers `events` et réplication (180 écritures/s) | 0,30 |
| intégrité | 0,10 |
| **total, sur une limite de 1,5** | **0,90** |

À 100 lots/s dont 70 mauvais, ajouter environ 0,2. Base : 0,5 à 0,7 CPU sur 1,0 [estimé], dominé par les index de `events`. Un conteneur qui épuise son quota est gelé jusqu'à la période suivante : surveiller `nr_throttled`.

**Si l'essai réel dépasse 50 ms**, dans cet ordre : réduire les index de `events` ; ralentir projection et vérification pendant les pics ; commits groupés ; pool de 3. Ne jamais désactiver `synchronous_commit`.

Autres règles : remplacer le middleware HTTP du socle par un middleware ASGI simple, réutiliser l'encodeur JSON, garder `/health` sur un état rafraîchi toutes les 2 s (sinon une archive muette le bloque 2 s).

## 4. Contrôles d'un lot
| Ordre | Contrôle | Où | Refus |
|---:|---|---|---|
| 1 | structure complète, selon les deux schémas | récepteur | `422 structure` |
| 2 | PoW sur le `payload_hash` annoncé, bits exigés par le serveur | récepteur | `429 pow` |
| 3 | SHA-256 canonique = `payload_hash` | pool | `422 hash` |
| 4 | empreinte de la clé de l'enveloppe = variable d'environnement (Base64 ou DER illisible compris) | pool | `403 key` |
| 5 | signature ECDSA sur les octets canoniques | pool | `403 signature` |
| 6 | écart entre `created_at` et `t_recv` ≤ 120 s | pool | `422 clock` |
| 7 | `batch_id` absent de `custody` | transaction | `409 replay` |

- **Pour chaque refus :** une ligne `rejections`, +1 sur `hk_rejections_total{cause}` et `hk_batches_total{result="rejected"}` **après** le `COMMIT` de cette ligne, puis la réponse. Les refus sont groupés (50 ms ou 200 lignes) pour tenir l'inondation. Un `batch_id` qui n'est pas un UUID valide est enregistré `NULL` : il pourrait contenir un secret. Aucun contenu du lot dans la réponse ni dans les journaux, y compris dans les traces d'erreur.
- **Structure, cas limites, tous en `422` :** JSON illisible, UTF-8 invalide, `NaN`, caractère Unicode isolé (surrogate), imbrication extrême, entier géant, booléen à la place d'un entier, champ en trop, `created_at` sans fuseau, 0 ou plus de 500 événements. Deux ajouts au schéma, pour éviter une erreur `500` en base : `pow_nonce` > 2⁶³−1 et caractère nul dans `source_module`. Un caractère nul dans un texte d'événement est accepté et remplacé dans la copie stockée.
- **Taille du corps :** 16 Mio au plus (500 événements au maximum du schéma, accents échappés, font environ 15 Mo [estimé]). On contrôle `Content-Length` puis les octets réellement reçus ; au-delà, `422 structure`, car le sujet ne prévoit pas `413`. Total en cours de lecture limité à 256 Mio : on attend avant de lire, sans erreur. Délai de lecture : 10 s. Un corps de plus de 1 Mio est analysé dans le pool.
- **Compteurs :** `hk_logs_received_total` et la fenêtre reçoivent `len(logs)` si `logs` est une liste (au plus 500), sinon 0. `hk_pow_validations_total` bouge à chaque passage au contrôle 2.
- **Deux lots identiques simultanés :** les deux passent les contrôles 1 à 6, puis l'écrivain unique les traite l'un après l'autre. Il cherche l'identifiant en base et dans le groupe courant : un `202`, un `409`. `custody.batch_id UNIQUE` reste le dernier filet. L'UUID est normalisé, donc changer la casse ne contourne pas le contrôle. Une petite liste des lots déjà acceptés (`known_replay`) évite de nettoyer un rejeu, mais seule la base décide.
- **`pow_difficulty` dans `custody_hash` : la valeur de l'enveloppe.** Le jury recalcule la chaîne à partir de son corpus ; il ne connaît pas la difficulté que nous exigions à cet instant. La formule du sujet reprend d'ailleurs le nom du champ de l'enveloppe. C'est notre lecture : question 2 de la section 10. Cette valeur ne sert **jamais** au contrôle. La difficulté exigée est gardée à part dans `custody.pow_required`. De même, `batch_id` et `created_at` entrent dans le hash avec leur texte exact.
- **Base momentanément absente :** réessayer 5 s, puis `503`. Répondre `202` sans écriture durable serait mentir.

## 5. Vie privée
### Champs
| Champ reçu | Table `events` (24 h) | Archive N1/N2/N3 |
|---|---|---|
| `log_id` | en clair (recherche) | chiffré ; `log_ref` (HMAC) en clair |
| `timestamp`, `source_type`, `source_node`, `status`, `event_type` | en clair | en clair |
| `src_ip`, `dst_ip`, `subject_id`, `actor` | pseudonymes | chiffrés, aucun pseudonyme en clair |
| `action` | secrets et identifiants masqués | chiffrée, secrets masqués |
| `free_text` | `content_masked` : secrets et identifiants masqués | chiffré, **secrets masqués** |
| enveloppe | dans `custody` ; `pow_challenge` supprimé | identifiants du lot et empreintes |

Les pseudonymes d'IP n'entrent pas dans l'archive verrouillée : le détenteur de `HK_HMAC_KEY` pourrait essayer les 4 milliards d'IPv4, et on ne pourrait plus les retirer pendant un an. `pseudonyms.pseudo` = `hklib.pseudonym` sans préfixe, sur 16 caractères, pour que le jury retrouve nos valeurs.
### Masquage, avant tout stockage et tout chiffrement
Il s'applique à `free_text`, `action`, `source_node`, `actor` et `subject_id`. Une IP invalide est masquée comme un texte. Familles : `token` (Bearer, Basic, JWT), `password`, `cookie` (Cookie, Set-Cookie, `session_id`), `key` (clé d'API, AWS, bloc PEM même tronqué, identifiants dans une URL). Variantes à couvrir : casse, espaces, guillemets, JSON imbriqué, encodage URL, retours à la ligne, français (« mot de passe : »), Base64, séparateurs invisibles. Le remplacement absorbe les guillemets : `password="x"` devient `password=[SECRET-password]`. Le tiret remplace le deux-points de l'exemple du sujet : `[SECRET:token]` ferait réagir le détecteur du jury (« secret » suivi de « : » et d'un caractère). Après masquage, on repasse une expression équivalente au détecteur du jury (`hk_db_secret_scan`) ; si elle réagit encore, tout le texte devient `[SECRET-…]`. Limite : un secret sans mot-clé ni forme connue peut passer. `source_module` ne peut pas être masqué, car il entre dans le hash de garde ; il vient d'un expéditeur signé.
### Objet archivé `batches/<batch_id>.json` (JSON canonique, UTF-8)
```json
{"format": "brothers.archive/1", "batch_id": "…", "created_at": "…", "received_at": "…", "source_module": "…",
 "event_count": 500, "payload_hash": "…", "merkle_root": "…",
 "columns": ["i", "log_ref", "timestamp", "source_type", "source_node", "status", "event_type", "block"],
 "events": [[0, "<32 hex>", "…", "http", "node-01", 200, "normal", 0]],
 "blocks": [["<key_id>", "<nonce base64>", "<texte chiffré + étiquette, base64>"]]}
```

Un bloc contient, pour **un** sujet, la liste chiffrée `[i, log_id, src_ip, dst_ip, subject_id, actor, action, free_text]`. Sujet déjà effacé : bloc `[key_id, null, null]`, donnée perdue volontairement.
### Manifeste `manifests/<batch_id>.json`
```json
{"format": "brothers.manifest/1", "batch_id": "…", "object_key": "…", "object_sha256": "…", "object_size": 0,
 "payload_hash": "…", "merkle_root": "…", "leaves": ["<64 hex>"], "key_fingerprint": "…", "public_key": "…", "signature": "…"}
```

Il est écrit dans N2 et N3, **et aussi dans N1** : le tableau de bord F exige le même nombre d'objets dans N1 et N2. La copie N1 n'est jamais une autorité ; elle est contrôlée et réparée comme l'objet. La signature reste vérifiable sans le contenu, car elle porte sur les octets dont `payload_hash` est le SHA-256 (ECDSA « prehashed »).
### Clés
- Clé de protection : HKDF-SHA256(`HK_MASTER_KEY`, info `hk2026/kek/v1`), 32 octets. HKDF ne renforce pas une phrase faible.
- Clé du sujet : 32 octets aléatoires. `wrapped_key` = version (1) + nonce (12) + AES-256-GCM(clé) (48) ; données associées = `subject_pseudo|key_id`.
- Bloc : AES-256-GCM, nonce aléatoire de 12 octets ; données associées = `batch_id|key_id`, pour empêcher d'échanger deux blocs.
- Cache borné (20 000 sujets) dans le **seul** récepteur. Le pool reçoit les clés utiles à chaque lot et ne garde rien. Jamais de clé dans un journal.
- Un sujet inconnu reçoit une clé candidate **en mémoire**. Elle n'est écrite que dans la transaction d'acceptation : un lot refusé ne crée donc aucune ligne `subject_keys`.
### Course entre ingestion et effacement
1. L'ingestion et la projection prennent le verrou `erase` en mode **partagé** ; l'effacement le prend en mode **exclusif**. Les verrous durent jusqu'à la fin de la transaction.
2. Sous ce verrou, l'ingestion insère les nouvelles clés puis compare chaque `key_id` utilisé avec la base. Une différence ou une clé détruite donne `StaleKeys` : rien n'est écrit, le cache est vidé, le lot est préparé à nouveau (3 essais).
3. Si l'ingestion passe la première, l'effacement attend quelques millisecondes puis détruit la clé de ce qui vient d'être écrit. S'il passe le premier, l'ingestion voit la clé détruite.
4. La projection relit les sujets effacés et nettoie leurs lignes avant son `COMMIT`.

**Effacement :** clé à `NULL` et `destroyed_at`, ligne d'audit, `COMMIT`, invalidation du cache, puis dans `events` : `content_masked = '[EFFACÉ]'`, `action`, `actor_pseudo`, `src_ip_pseudo`, `dst_ip_pseudo` à `NULL`. `subject_pseudo` reste, pour constater l'effacement. Ce nettoyage est attendu 10 s au plus, puis repris par le fond (`hot_purged_at`). Un `VACUUM subject_keys` suit. Les nouveaux événements d'un sujet effacé sont acceptés, sans contenu personnel. Second appel : même preuve, `200`. Sujet inconnu : `404`. La route de statut répond de la même façon pour « inconnu » et « non effacé ».
### Risques résiduels, dits franchement
- **Les feuilles de Merkle peuvent confirmer une supposition.** Une feuille est le SHA-256 de l'événement **en clair**. Qui connaît tous les autres champs peut essayer des sujets, IP ou mots de passe jusqu'à retrouver la feuille, même après effacement ; N2/N3 gardent ces feuilles un an. Notre protection : `log_id`, aléatoire sur 122 bits, est chiffré dans l'archive et détruit avec la clé, donc il sert de sel. Elle **ne protège pas** contre qui a conservé le `log_id` (source, jury, copie du lot), ni pendant les 24 h où `events` le garde, ni si l'identifiant est prévisible, comme avec le générateur DEV à graine connue.
- Une racine ou un `payload_hash` d'un lot d'un seul événement pose le même problème.
- Une ancienne version de `wrapped_key` peut rester dans les journaux PostgreSQL jusqu'à leur recyclage. Avec le disque **et** `HK_MASTER_KEY`, elle serait lisible.
- Un nom propre libre dans `free_text` peut rester 24 h dans `content_masked`.

## 6. Chaînes de garde et d'audit
- **Ordre des verrous, partout :** `chain` → `erase` → `audit`. On peut en sauter, jamais les inverser. Ce sont des verrous consultatifs PostgreSQL de transaction.
- **Garde.** Sous `chain` : dernier `current_hash` par `seq`, recherche des rejeux, calcul `hklib.custody_hash(previous_hash, batch_id_raw, payload_hash, merkle_root, created_at, source_module, pow_nonce, pow_difficulty)`, insertion. Premier parent : 64 zéros. `UNIQUE(previous_hash)` interdit les branches.
- **Audit.** Sous `audit` : `current_hash = SHA256(previous_hash + canonical_json(contenu))`, en concaténation de textes UTF-8. `contenu` = `{"at", "action", "role", "case_id", "reason", "result", "details"}`, avec `at` en UTC à la microseconde, au format `2026-01-15T10:00:00.000000Z`, fourni par l'application. `details` ne contient que textes, entiers et booléens, pour être relu à l'identique depuis `jsonb`. Premier parent : 64 zéros. `seq` n'entre pas dans le hash. `reason` et `case_id` passent au masquage ; `q` est remplacé par son type et son HMAC. `hk_audit_entries_total` bouge après le `COMMIT`.
- **Vérification.** À chaque passage : tous les nouveaux maillons depuis `chain_state`, plus une tranche tournante de 20 000 anciens. Tant que la chaîne tient dans 20 000 maillons, elle est donc entièrement recalculée à chaque fois. `POST /integrity/verify` recalcule tout. On contrôle le premier parent, chaque lien, chaque hash et le fait que la tête déjà vérifiée existe encore (suppression des dernières lignes). `hk_chain_valid{chain}` = 1 seulement après un calcul réussi. Limite : un administrateur qui réécrit toute la base peut refaire une chaîne cohérente. La vérification complète compare aussi `custody` à un échantillon de manifestes N2.

## 7. Réplication, intégrité et pannes
- Une file et 4 fils d'exécution **par nœud** : N2 arrêté ne ralentit pas N1 ni N3. Client MinIO : connexion 1 s, lecture 5 s, aucune répétition automatique (par défaut : 5 minutes et 5 essais).
- Après 3 échecs, le nœud est déclaré absent : `hk_storage_healthy` passe à 0, une sonde passe toutes les 2 s, l'ingestion continue. `/health` répond `200 degraded`.
- **Retour de N2** — Les tâches dues reprennent à la première sonde réussie. Le serveur compare les octets de la file aux empreintes de garde avant envoi. Lors d’un nouvel essai, il relit la version existante et la réutilise si les octets correspondent. Mesuré : 470 objets rattrapés en 13,7 s après une charge de 3 000 événements/s.
- `hk_replication_lag_seconds{node}` = âge du plus ancien lot non copié, 0 s'il n'y en a pas. `hk_replication_pending_objects{node}` = objets et manifestes en attente.
- **WORM :** la rétention du bucket s'applique à chaque version. Une réécriture avec le même nom crée une autre version au lieu de modifier l'ancienne : toutes nos lectures de N2/N3 utilisent donc le `version_id` noté dans `custody.storage`. Vérifier en premier si MinIO exige l'en-tête `Content-MD5` : la bibliothèque fournie ne l'ajoute pas en HTTP simple.

**Vérificateur**, toutes les `min(HK_INTEGRITY_INTERVAL_SECONDS, 10)` secondes, début à début, 6 s au plus par passage :

**Version remise :** début toutes les 8 s au plus ; 32 lots récents et 32 anciens (8 et 8 sous forte charge), plus tout objet changé. Réparation depuis N2 uniquement. La chaîne de garde entière est recalculée par une requête SQL.

1. lister N1 et comparer `etag` et taille à `custody.storage` : repère vite tout remplacement ou suppression, même ancien ;
2. relire les objets suspects, puis les 100 derniers, puis les jamais vérifiés, puis les plus anciens vérifiés ;
3. comparer le SHA-256 à `custody.archive_sha256` et `manifest_sha256`, calculés avant toute écriture. **Jamais** à une valeur lue dans N1.

Un objet pas encore écrit n'est pas un incident. Une erreur de lecture d'un objet présent en est un (MinIO détecte lui-même certains dégâts sur disque) ; un nœud injoignable n'en est pas un. Réparation : lire N2 à sa version notée, contrôler, sinon N3 ; écrire une nouvelle version dans N1, relire, puis clore l'incident et auditer dans une même transaction. Incident ouvert au moment d'un arrêt : repris au démarrage. Limite : une modification faite directement sur le disque d'un **vieil** objet n'est vue qu'à son tour de relecture, pas en 15 s.

## 8. Recherche forensique
- **Accès**, dans l'ordre : rôle, dossier, justification de 20 à 300 caractères après retrait des espaces ; sinon `403`, compteur du premier motif et ligne d'audit. Sans en-tête d'approbation : résultat masqué. Un seul, ou un faux : `403 approval`, audité. Les deux, comparés à temps constant : contenu déchiffré, audité. La ligne d'audit est validée en base **avant** l'envoi du résultat ; si elle échoue, rien n'est renvoyé.
- **Recherche.** UUID : `log_id`, puis `batch_id`. 16 hexadécimaux : pseudonyme d'IP source ou destination. 64 hexadécimaux : feuille, `payload_hash`, racine ou maillon. Autre forme, dont une IP en clair : `422`.
- **Réponse.** Le premier résultat est au niveau racine pour respecter le schéma (`query`, `log`, `merkle_proof`, `custody`), plus `results`, `page`, `limit`, `total_capped`. Aucun résultat : `404`. `log.content` est un texte JSON. Sujet effacé : contenu `[EFFACÉ]`, `integrity_status = "erased"`, preuve de Merkle toujours valide. `chain_valid` vérifie le maillon, son voisin et l'état global de la chaîne.
- **Limites d'export, à recopier dans le README :** 100 résultats par page, 10 en mode déchiffré. Demander plus : `403 export`. Plus de 1 000 résultats en 10 minutes pour un même dossier, ou 3 000 tous dossiers confondus : `429 export`. Le compte vient de `audit_log`, il survit donc au redémarrage.
- **Vitesse :** les feuilles viennent de `events` par `batch_id` ; les arbres sont calculés dans le pool. Contenu déchiffré lu dans N2, sinon N3, sinon N1, après contrôle du hash.
- **Après 24 h**, `events` est vide, volontairement. `batch_id`, `payload_hash`, racine et maillon fonctionnent toujours : `custody` est permanent et le manifeste donne les feuilles. Un `log_id` seul ne suffit plus : le paramètre facultatif `batch_id` permet de le retrouver par `log_ref`. Une recherche par IP n'est plus possible. Réponse : `404` avec `"reason": "hors_fenetre_chaude"`, sans affirmer que l'événement n'a jamais existé. Nous ne gardons pas d'index permanent des personnes.

## 9. Migration `002_brothers.sql`
| Objet | Changement |
|---|---|
| `custody` | + `batch_id_raw text`, `archive_sha256 text`, `manifest_sha256 text`, `public_key bytea`, `signature bytea`, `pow_required integer`, tous `NOT NULL` ; `fillfactor = 70` ; index sur `payload_hash`, sur `merkle_root`, sur `last_verified_at NULLS FIRST` |
| `custody.storage` | par nœud : `key`, `version_id`, `sha256`, `etag`, `size`, `manifest_key`, `manifest_version_id`, `manifest_etag` |
| `batch_outbox` | `seq` clé primaire, `batch_id` unique, `accepted_at`, `subjects`, `rows_copy`, `object` et `manifest`. Stockage EXTERNAL des trois colonnes binaires. |
| `replica_jobs` | Une ligne par couple `seq`, `node`. La colonne `attempts` identifie la tentative et `due_at` la prochaine échéance. |
| `subject_keys` | + `key_id uuid NOT NULL UNIQUE`, `hot_purged_at timestamptz` |
| `rejections` | + `event_count integer NOT NULL DEFAULT 0` ; index `(cause, at DESC)` |
| `audit_log` | `UNIQUE(previous_hash)` ; index `(case_id, at DESC)`, `(action, at DESC)` |
| `integrity_incidents` | index unique partiel `(node, object_key)` quand `status = 'open'` : un seul incident ouvert par objet |
| `chain_state` (nouvelle) | `chain text` clé primaire (`custody`, `audit`), `verified_seq`, `verified_hash`, `cursor_seq`, `valid`, `checked_at` |
| `events` | tranches de 15 minutes au lieu de 1 h ; supprimer les index `events_action` et `events_event_type` ; ajouter `dst_ip_pseudo` (B-tree) et `leaf_hash` (index `hash`) |

Aucune colonne du socle n'est retirée. `HK_HOT_RETENTION_HOURS` est appliqué au démarrage par `db.py`, car la valeur de 24 h est figée dans `001`. La migration ne s'applique que sur un volume neuf.

## 10. Risques et questions
### Risques classés
| Rang | Risque | Réponse |
|---:|---|---|
| 1 | p99 > 50 ms sur la machine du jury : budget de calcul serré, base et quotas non mesurés | essai de charge dès que l'acceptation fonctionne, puis les mesures de la section 3 |
| 2 | 15 000 lignes/s avec 7 index sur 1 CPU : `events` prend du retard | projection unique et ralentie, index réduits, suivi de l'âge de `batch_outbox` |
| 3 | MinIO limité à 0,25 CPU : 60 écritures/s par nœud, rattrapage de N2 serré | mesurer chaque nœud, objet compact, réutilisation des connexions |
| 4 | secret sous une forme non prévue | variantes en tests, filet final, aucun corps dans les journaux |
| 5 | milliers de nouveaux sujets par seconde : autant de clés à écrire | insertion groupée, cache borné, essai avec sujets tous différents |
| 6 | feuilles de Merkle testables par essais | section 5 ; à écrire dans le README |
| 7 | disque : environ 5 Mo/s par archive à pleine charge, et verrou d'un an | surveiller, réduire les essais longs, `docker compose down -v` entre essais |
| 8 | mort d'un processus enfant | relance, file durable, test d'arrêt brutal à chaque étape |

Avant la remise, la fonction d'attente des routes `501` doit disparaître de `main.py` : son nom seul fait échouer le contrôle final.
### Questions aux organisateurs
1. Pour `hk_ingestion_seconds`, le lot nettoyé durable dans une table de travail de la base suffit-il, si les lignes `events` arrivent en moins de 5 s ?
2. Dans `custody_hash`, confirmez-vous la valeur `pow_difficulty` de l'enveloppe, même si le serveur exigeait une autre valeur ?
3. Le manifeste doit-il exister seulement dans N2/N3 ? Alors N1 et N2 n'ont pas le même nombre d'objets, que compare le tableau F.
4. Épreuve C : l'octet est-il modifié par l'API MinIO ou sur le disque, et sur un objet récent de quel âge au plus ?
5. Un lot refusé pour structure compte-t-il dans la fenêtre PoW ? Pour combien d'événements si `logs` est illisible ?
6. Corps trop gros : `422` ou `413` ? Un écart d'exactement 120 s est-il accepté ?
7. Les feuilles portent sur les données en clair : acceptez-vous le risque d'essais par qui connaît déjà le `log_id` ?
8. Après effacement, que doit-il se passer si la même personne réapparaît dans un nouveau lot ?
9. Une seule approbation : résultat masqué en `200`, ou refus en `403` ?
10. Recherche avec plusieurs résultats : premier résultat à la racine plus `results`, est-ce conforme ? Faut-il retrouver un `log_id` seul après 24 h ?
