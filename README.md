# Équipe brothers — Chronique de confiance

Notre plateforme reçoit des lots de journaux signés et répond à trois questions :

1. **Ce lot est-il authentique ?** Sept contrôles, sinon il est refusé.
2. **Les personnes sont-elles protégées ?** Les secrets sont masqués, les identités remplacées, les données chiffrées par personne.
3. **Peut-on prouver que rien n'a été modifié ?** Trois archives, une chaîne de garde et une réparation automatique.

## Démarrer en 3 commandes

Les valeurs `HK_*` viennent du fichier `.env` (modèle : `.env.example`). Aucune autre action n'est nécessaire : la base et les trois
archives se préparent seules au premier démarrage.

```bash
docker compose build --pull=false
docker compose up -d --pull never
curl http://localhost:19443/health     # doit répondre "healthy"
```

| Adresse | Contenu |
|---|---|
| `http://localhost:19443` | l'API |
| `http://localhost:19300` | Grafana, ouvert sur la Synthèse du jury |

```bash
docker compose down        # arrêter : les données restent
docker compose down -v     # tout effacer et repartir de zéro
```

Les migrations ne s'appliquent que sur une base neuve : après une mise à jour du code, utiliser `docker compose down -v`.

## Le parcours d'un lot

```mermaid
flowchart LR
  A[Lot signé] --> B{7 contrôles}
  B -- un échec --> R[Refus + trace minimale]
  B -- tout est bon --> C[Nettoyage et chiffrement]
  C --> D[(PostgreSQL : chaîne de garde + file)]
  D --> OK[Réponse 202]
  D --> E[(events : 24 h)]
  D --> N1[(N1 : copie de travail)]
  D --> N2[(N2 : archive verrouillée)]
  D --> N3[(N3 : archive verrouillée)]
  N2 -. répare .-> N1
```

1. **Contrôler**, dans cet ordre : structure, preuve de travail, hash, clé, signature, date, rejeu. Le premier échec décide du code HTTP.
   Un lot refusé ne laisse qu'une ligne dans `rejections`, sans son contenu.
2. **Prouver.** La racine de Merkle est calculée sur les événements tels qu'ils ont été reçus, avant le nettoyage.
3. **Nettoyer.** Les secrets sont masqués et les données de chaque personne sont chiffrées.
4. **Accepter.** Une seule transaction écrit le maillon de garde, les clés et le lot nettoyé. La réponse `202` part seulement après.
5. **Archiver.** Des tâches de fond remplissent `events` et copient le lot dans N1, N2 et N3. Après un arrêt, elles reprennent leur travail.

## Les services

| Service | Rôle |
|---|---|
| `api` | un récepteur, 2 processus de calcul et 3 processus de copie |
| `hot` | TimescaleDB : événements récents, chaîne de garde, refus, clés chiffrées, audit |
| `warm-n1` | N1, copie de travail, toutes les versions sont gardées |
| `cold-n2`, `cold-n3` | N2 et N3, archives que même le compte administrateur ne peut pas effacer avant `HK_WORM_RETENTION_DAYS` jours |
| `prometheus`, `grafana` et 4 exporteurs | mesures et tableaux de bord |

## Détecter et réparer

Toutes les 8 secondes au plus, un vérificateur :

- recalcule toute la chaîne de garde ;
- relit dans N1 les objets dont l'étiquette ou la taille a changé, les 32 lots les plus récents et 32 anciens à tour de rôle ;
- compare leur SHA-256 à l'empreinte gardée dans la base, jamais à une valeur lue dans N1.

Un objet abîmé ouvre un incident, il est recopié depuis N2, puis l'incident est clos dans le journal d'audit. Si N2 est arrêté, la réception
continue et les copies manquantes sont rattrapées à son retour.

## Nos choix de vie privée

| Donnée | Ce que nous en faisons |
|---|---|
| Mot de passe, jeton, cookie, clé | remplacé par `[SECRET-password]`, `[SECRET-token]`, etc., avant toute écriture |
| Adresse IP, personne, acteur | remplacés dans la base par un HMAC-SHA256 de 16 caractères, impossible à recalculer sans `HK_HMAC_KEY` |
| Contenu complet de l'événement | chiffré en AES-256-GCM avec une clé propre à chaque personne |
| Clé d'une personne | gardée chiffrée par une clé dérivée de `HK_MASTER_KEY` |

Nous écrivons `[SECRET-token]` avec un tiret : avec un deux-points, notre propre texte masqué ferait réagir le détecteur de secrets.

**Durée.** Les événements nettoyés restent `HK_HOT_RETENTION_HOURS` heures dans la base. Les archives restent chiffrées.

**Rechercher.** `GET /forensics/search` exige un rôle, un numéro de dossier et une justification. Le résultat est masqué ; il faut deux
approbations pour lire le contenu. Chaque accès, refus compris, ajoute une ligne au journal d'audit chaîné.

**Limites d'export.** 100 résultats par page, 10 en mode déchiffré, et jamais au-delà du millième résultat d'une recherche : sinon `403`.
Plus de 1 000 résultats en 10 minutes pour un dossier, ou 3 000 pour tous les dossiers : `429`.

**Effacer.** `POST /privacy/erase/{subject_id}` détruit la clé de la personne. Ses données deviennent illisibles partout, même dans les
archives verrouillées, et les preuves restent valides. Ses nouveaux événements sont acceptés sans contenu personnel.

## Nos choix techniques

| Choix | Pourquoi | Solution écartée |
|---|---|---|
| Un seul récepteur | la fenêtre de preuve de travail est exacte et la chaîne n'a qu'un écrivain | plusieurs serveurs web : chacun ne verrait qu'une partie du trafic |
| Une file dans PostgreSQL avant l'archivage | une panne après le `202` ne perd rien | attendre les trois archives : l'arrêt de N2 bloquerait tout |
| Une clé par personne | on peut effacer une personne dans une archive verrouillée | une clé par lot : effacer une personne détruirait les données des autres |
| L'archivage attend pendant les fortes charges | le p99 passe de plus de 2 s à moins de 100 ms | tout faire en même temps : toutes les limites de processeur étaient atteintes |

La conception détaillée est dans [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), et chaque résultat dans [PREUVES.md](PREUVES.md).

## Résultats mesurés

Sur notre PC portable branché, avec le générateur du kit, le 14/12/2026 :

| Essai | Résultat |
|---|---|
| 60 s à 15 000 événements/s | 1 800 lots acceptés sur 1 800, aucune erreur 500 |
| Temps de réponse côté serveur | p50 25 ms, p95 46 ms, **p99 de 67 à 94 ms** (objectif : 50 ms) |
| Pic à 26 000 événements/s | lots valides tous acceptés, `/health` au plus en 0,34 s |
| Octet modifié dans N1 | réparé en 3 s |
| N2 arrêté pendant une charge | 240 lots acceptés sur 240, rattrapage en 14 s |

## Tester

```bash
python -m pip install -r api/requirements.txt -r ci/requirements-dev.txt
python -m pytest api/tests                 # tests sans Docker
HK_E2E=1 python -m pytest api/tests        # avec la plateforme démarrée ; environ 10 minutes
```

## Limites connues

- **Vitesse.** Le p99 dépasse l'objectif de 50 ms. Deux fortes charges lancées l'une après l'autre peuvent créer un ralentissement de
  quelques secondes ; dans nos essais, aucun lot n'a été perdu.
- **Retard d'archivage.** Au-dessus de 5 000 événements/s, la réception passe avant les copies. Après 60 s de charge, tout est copié en
  80 à 92 s. Au-delà de 2 minutes de retard, l'archivage reprend même en pleine charge.
- **Masquage.** Un secret isolé, sans mot-clé ni format connu, peut passer.
- **Merkle.** Une personne qui a gardé tous les champs d'un événement, dont son `log_id`, peut vérifier qu'il existait, même après effacement.
- **Recherche après expiration.** Une fois l'événement sorti de la base, on le retrouve par lot ou par empreinte, plus par adresse IP.
- **Disque de N1.** Une modification faite directement sur le disque d'un ancien objet n'est vue qu'à son tour de relecture.
- **Administrateur de la base.** S'il réécrit toute la base, il peut recalculer une chaîne cohérente ; les manifestes verrouillés dans N2 et
  N3 permettent alors de comparer.
- **Image MinIO.** Nos essais utilisent l'image officielle de septembre 2025, car celle du kit n'était pas téléchargeable depuis notre poste.

## Outils d'assistance et licences

- **Claude Code (Anthropic)**
- **Codex (OpenAI)**

L'équipe a dirigé ces outils et reste responsable de chaque ligne.

Code repris : le socle fourni par l'organisation, dont `hklib.py`. Aucune bibliothèque n'a été ajoutée à celles du socle :
FastAPI (MIT), Uvicorn (BSD-3), psycopg (LGPL-3), MinIO Python (Apache-2.0), cryptography (Apache-2.0 ou BSD-3), prometheus-client (Apache-2.0).
