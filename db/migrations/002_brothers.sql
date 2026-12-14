-- Ajouts de l'équipe brothers pour la partie 2 (réception des lots).
-- S'applique sur une base neuve : docker compose down -v puis docker compose up -d.
-- Rien ici ne concerne l'archivage : ces colonnes viendront avec le code qui les remplit.

ALTER TABLE custody
    ADD COLUMN batch_id_raw text    NOT NULL,  -- texte exact reçu : c'est lui qui entre dans current_hash
    ADD COLUMN public_key   bytea   NOT NULL,  -- clé DER et signature : l'origine reste vérifiable plus tard
    ADD COLUMN signature    bytea   NOT NULL,
    ADD COLUMN pow_required integer NOT NULL;  -- difficulté exigée par le serveur (pow_difficulty = celle annoncée)

-- Taille des lots refusés : permet de reprendre hk_logs_received_total après un redémarrage.
ALTER TABLE rejections
    ADD COLUMN event_count integer NOT NULL DEFAULT 0;
