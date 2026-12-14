-- Partie 2 (responsable A) : réception, rejeu, chaîne de garde.

-- Rejeu : le batch_id n'est PAS couvert par la signature (elle porte seulement sur `logs`).
-- Sans cette contrainte, un attaquant pourrait rejouer un lot capturé sous un nouveau batch_id.
-- Un même contenu signé (payload_hash) n'est donc accepté qu'une seule fois.
CREATE UNIQUE INDEX IF NOT EXISTS custody_payload_hash_uniq ON custody (payload_hash);

-- Performance d'ingestion : chaque index de `events` est maintenu à chaque ligne insérée
-- (15 000 lignes/s). Mesure sur un lot de 500 lignes, base limitée à 1 vCPU : 36 ms avec les
-- 6 index du socle, 21 ms sans les 4 index secondaires. Aucune exigence ne filtre `events` par
-- action ni par event_type : ces deux index sont retirés. log_id, batch_id, src_ip_pseudo
-- (recherche forensique) et subject_pseudo sont conservés.
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
