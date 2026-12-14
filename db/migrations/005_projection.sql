-- Aucune requête de l'API ne filtre sur ces deux colonnes. Conserver les colonnes et les index
-- de recherche par identifiant, sujet, IP, lot et date. Pas de suppression de données.
DROP INDEX IF EXISTS public.events_action;
DROP INDEX IF EXISTS public.events_event_type;
