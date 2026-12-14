# Équipe brothers — Chronique de confiance

> Ce dossier a été créé à partir du socle de l'organisation. Remplacez chaque « TODO » avant la remise :
> `preflight-submission.py --stage final` refuse un dossier qui en contient encore.

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer
```

TODO : autres commandes nécessaires (aucune intervention manuelle ne doit être requise au démarrage).

## Notre architecture

L’API contrôle les lots, calcule les feuilles de Merkle sur les événements reçus, puis nettoie les textes et chiffre les données personnelles par sujet.
La réponse HTTP 202 arrive après la transaction qui enregistre le maillon de garde, les clés et le lot nettoyé dans `batch_outbox`.
Une tâche copie ensuite les lignes dans `events` et retire les données de projection dans la même transaction.
Trois autres tâches répliquent indépendamment `batches/<batch_id>.json` et `manifests/<batch_id>.json`.
Chaque nœud confirme ses versions dans `custody.storage`. Au redémarrage, les travaux inachevés reprennent depuis PostgreSQL.
L’API conserve les octets chiffrés en base jusqu’à la dernière confirmation. Une panne prolongée augmente donc temporairement l’espace disque nécessaire.
La route `GET /storage/status` dénombre les objets courants, y compris les manifestes, et affiche leur taille, le retard et le verrouillage par nœud.

### Migration 3B sur un volume existant

Sur une base neuve, Docker applique automatiquement les migrations. Sur une base déjà au niveau 003, appliquer une seule fois la migration 004 avant de relancer l’API. Depuis PowerShell dans le dossier d’équipe, conserver les volumes existants.

```powershell
docker compose exec -T hot sh -c 'psql -v ON_ERROR_STOP=1 -1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f /docker-entrypoint-initdb.d/004_stockage.sql'
docker compose build --pull=false api
docker compose up -d --no-deps --pull never api
```

Les lots acceptés avant la migration restent dans la chaîne de garde. Leur contenu n’a pas été conservé par la version précédente et ne peut pas être reconstitué.

## Nos choix de vie privée

Les index de recherche remplacent les adresses source et destination, le sujet et l’acteur par des HMAC-SHA256 tronqués à 16 caractères hexadécimaux. Les textes sont nettoyés avant écriture. Le masquage traite notamment les mots de passe, les jetons, les cookies et les clés. Si une valeur détectée dans une paire apparaît à nouveau sans libellé dans le même message, le traitement masque aussi cette répétition. Un secret isolé sans contexte ni format reconnaissable peut encore échapper au filtrage.

Les archives séparent les métadonnées utiles à la vérification des blocs privés. Chaque sujet possède une clé AES-256-GCM aléatoire. La base conserve cette clé sous forme chiffrée avec une clé dérivée de HK_MASTER_KEY par HKDF-SHA256. L’authentification du bloc lie son contenu au lot et à l’identifiant de clé.

TODO : documenter la limite d’export quand la recherche de la partie 5 sera implémentée.

## Nos choix techniques

TODO : 2 ou 3 choix argumentés (avec une mesure si possible) et les alternatives écartées.

## Limites connues

TODO : ce qui ne marche pas ou pas encore, ce qui pourrait casser sous charge.

## Outils d'assistance et licences

TODO : assistants de programmation utilisés (IA comprise), code repris, bibliothèques ajoutées et leur licence.
