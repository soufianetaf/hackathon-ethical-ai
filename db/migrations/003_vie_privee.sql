-- Ajouts de l'équipe brothers pour la partie 3a (une clé de chiffrement par personne).
-- S'applique sur une base neuve : docker compose down -v puis docker compose up -d.

ALTER TABLE subject_keys
    -- Référence publique de la clé : c'est elle, et pas le pseudonyme, qui figure dans les archives verrouillées.
    -- Elle reste après l'effacement, comme preuve de la clé détruite.
    ADD COLUMN key_id uuid NOT NULL UNIQUE;
