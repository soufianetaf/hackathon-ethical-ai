# Équipe brothers — Chronique de confiance

Notre plateforme reçoit des lots de journaux signés, refuse les faux, retire les données personnelles et les secrets,
archive les lots dans trois stockages et prouve à tout moment que rien n'a été modifié.

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer
```

Les valeurs `HK_*` viennent du fichier `.env` (modèle : `.env.example`). Aucune action manuelle n'est nécessaire : au premier
démarrage, la base reçoit ses migrations et les trois stockages sont créés. `curl http://localhost:19443/health` doit répondre `healthy`.

## Notre architecture

L’API contrôle les lots, calcule les feuilles de Merkle sur les événements reçus, puis nettoie les textes et chiffre les données personnelles par sujet.
La réponse HTTP 202 arrive après la transaction qui enregistre le maillon de garde, les clés et le lot nettoyé dans `batch_outbox`.
Une tâche copie ensuite les lignes dans `events` et retire les données de projection dans la même transaction.
Trois autres tâches répliquent indépendamment `batches/<batch_id>.json` et `manifests/<batch_id>.json`.
Chaque nœud confirme ses versions dans `custody.storage`. Au redémarrage, les travaux inachevés reprennent depuis PostgreSQL.
L’API conserve les octets chiffrés en base jusqu’à la dernière confirmation. Une panne prolongée augmente donc temporairement l’espace disque nécessaire.
La route `GET /storage/status` dénombre les objets courants, y compris les manifestes, et affiche leur taille, le retard et le verrouillage par nœud.

Toutes les `HK_INTEGRITY_INTERVAL_SECONDS` secondes (8 au plus), un vérificateur recalcule la chaîne de garde et relit les objets
de N1 : tous ceux dont l'étiquette ou la taille a changé, les 32 plus récents et 32 anciens à tour de rôle. Il compare leur SHA-256
à l'empreinte gardée dans `custody`, jamais à une valeur lue dans N1. Un objet abîmé ouvre un incident, puis il est recopié depuis N2.

Les migrations ne s'appliquent que sur une base neuve : après une mise à jour, faire `docker compose down -v`, puis redémarrer.

## Nos choix de vie privée

Les index de recherche remplacent les adresses source et destination, le sujet et l’acteur par des HMAC-SHA256 tronqués à 16 caractères hexadécimaux. Les textes sont nettoyés avant écriture. Le masquage traite notamment les mots de passe, les jetons, les cookies et les clés. Si une valeur détectée dans une paire apparaît à nouveau sans libellé dans le même message, le traitement masque aussi cette répétition. Un secret isolé sans contexte ni format reconnaissable peut encore échapper au filtrage.

Les archives séparent les métadonnées utiles à la vérification des blocs privés. Chaque sujet possède une clé AES-256-GCM aléatoire. La base conserve cette clé sous forme chiffrée avec une clé dérivée de HK_MASTER_KEY par HKDF-SHA256. L’authentification du bloc lie son contenu au lot et à l’identifiant de clé.

**Recherche.** `GET /forensics/search` exige un rôle, un numéro de dossier et une justification. Le résultat est masqué, sauf avec
les deux approbations. Chaque accès, refus compris, ajoute une ligne au journal d'audit chaîné. Le dossier et la justification y sont
remplacés par un HMAC.

**Limites d'export.** 100 résultats par page, 10 en mode déchiffré, et jamais au-delà du millième résultat d'une recherche : sinon `403`.
Plus de 1 000 résultats en 10 minutes pour un dossier, ou 3 000 pour tous les dossiers : `429`.

**Effacement.** Il détruit la clé de la personne. Ses données deviennent illisibles dans N1, N2 et N3, sans toucher aux objets
verrouillés, aux empreintes ni à la chaîne de garde. Les nouveaux événements d'une personne effacée sont acceptés sans contenu personnel.

**Durée.** Les événements nettoyés restent `HK_HOT_RETENTION_HOURS` heures dans la base ; les archives chiffrées restent
`HK_WORM_RETENTION_DAYS` jours dans N2 et N3.

## Nos choix techniques

1. **Un seul récepteur, deux processus de calcul et trois processus de copie.** Un récepteur unique garde une fenêtre de preuve de
   travail exacte et un seul écrivain de la chaîne. Les calculs et les envois aux archives sont faits ailleurs pour ne pas le bloquer.
   Écarté : plusieurs serveurs web, car chacun ne verrait qu'une partie du trafic et ne passerait pas à 8 bits au bon moment.
2. **Une file dans PostgreSQL entre l'acceptation et l'archivage.** Le lot nettoyé est enregistré dans la même transaction que son
   maillon de garde : une panne après la réponse `202` ne perd rien. Écarté : attendre les trois archives avant de répondre, car
   l'arrêt de N2 bloquerait la réception.
3. **Une clé de chiffrement par personne.** C'est ce qui rend l'effacement possible dans des archives verrouillées pendant un an.
   Écarté : une clé par lot, car effacer une personne détruirait aussi les données des autres.

`[SECRET-token]` s'écrit avec un tiret : avec un deux-points, notre propre texte masqué ferait réagir le détecteur de secrets.

## Limites connues

- **Temps de réponse légèrement au-dessus de la cible.** À 15 000 événements/s pendant 60 s, sur notre PC portable : 1 800 lots sur 1 800
  acceptés, aucune erreur, p50 de 25 ms, p95 de 46 ms et p99 de 67 à 94 ms selon l'essai côté serveur, pour un objectif de 50 ms.
- **L'archivage attend pendant les fortes charges.** Au-dessus de 5 000 événements/s, la réception passe avant les copies, sinon toutes
  les limites de processeur sont atteintes et le p99 dépasse 2 s. Le lot est déjà durable dans la base. Après 60 s de charge, les copies et
  les lignes `events` sont complètes en 80 à 92 s. Au-delà de 2 minutes de retard, l'archivage reprend même en pleine charge.
- Nos essais utilisent l'image MinIO officielle de septembre 2025, car celle du kit n'était pas téléchargeable depuis notre poste.
- Un secret isolé, sans mot-clé ni format connu, peut échapper au masquage.
- Une feuille de Merkle est le SHA-256 de l'événement d'origine. Une personne qui a gardé tous les champs d'un événement, dont son
  `log_id`, peut donc vérifier qu'il existait, même après effacement.
- Après la durée de conservation en base, la recherche fonctionne par lot ou par empreinte, plus par adresse IP.
- Une modification faite directement sur le disque d'un ancien objet N1 n'est vue qu'à son tour de relecture.
- Un administrateur capable de réécrire toute la base pourrait recalculer une chaîne cohérente. Les manifestes verrouillés dans N2 et
  N3 permettent alors de comparer.

## Outils d'assistance et licences

- **Claude Code (Anthropic)**, avec des agents spécialisés : architecture, réception, vie privée, tests, intégration continue,
  vérification et documentation.
- **Codex (OpenAI)** : stockage, réplication, intégrité, recherche et effacement.
- L'équipe a dirigé ces outils et reste responsable de chaque ligne.

Code repris : le socle fourni par l'organisation, dont `hklib.py`. Aucune bibliothèque n'a été ajoutée à celles du socle :
FastAPI (MIT), Uvicorn (BSD-3), psycopg (LGPL-3), MinIO Python (Apache-2.0), cryptography (Apache-2.0 ou BSD-3), prometheus-client (Apache-2.0).
