-- Parties 3 et 4 (responsable B) : archivage, réplication, intégrité.

-- Un objet archivé (un lot, ou plusieurs sous forte charge) : son empreinte ATTENDUE est écrite
-- ici AVANT toute copie vers N1/N2/N3. Après un arrêt brutal, aucun objet ne peut exister dans un
-- nœud sans sa valeur de référence en base. complete = copié sur les trois nœuds.
CREATE TABLE IF NOT EXISTS archive_objects (
    key        text        PRIMARY KEY,
    sha256     text        NOT NULL,
    md5        text        NOT NULL,
    size       bigint      NOT NULL,
    batch_ids  uuid[]      NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    complete   boolean     NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS archive_objects_incomplete ON archive_objects (created_at) WHERE NOT complete;

-- custody.storage (jsonb, colonne du socle), écrit UNE fois par lot, après ses copies :
--   {"key", "sha256", "md5", "size", "segment": {"index", "batches"},
--    "n1": {"key", "sha256", "etag", "version_id", "at"}, "n2": {...}, "n3": {...}}
-- Un nœud absent = copie pas encore faite (rattrapage après panne).
--
-- Aucun index sur storage, last_verified_at ni integrity_status, et 20 % de place libre par page :
-- ces mises à jour restent « HOT » (aucun des six index de custody n'est réécrit), ce qui compte
-- quand la base (1 vCPU) absorbe aussi 15 000 lignes events par seconde.
ALTER TABLE custody SET (fillfactor = 80);

-- Un seul incident ouvert par objet et par nœud : une corruption n'est déclarée qu'une fois.
CREATE UNIQUE INDEX IF NOT EXISTS integrity_incidents_one_open
    ON integrity_incidents (node, object_key) WHERE status = 'open';
