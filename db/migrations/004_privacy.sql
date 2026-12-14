-- Parties 3 et 5 (responsable C) : vie privée, audit, effacement.

-- Référence opaque de la clé d'un sujet. Les archives citent ce key_id, jamais le pseudonyme :
-- une archive WORM ne contient donc aucun identifiant de personne, même pseudonymisé.
ALTER TABLE subject_keys ADD COLUMN IF NOT EXISTS key_id uuid NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS subject_keys_key_id ON subject_keys (key_id);

-- Preuves d'effacement, consultables, sans donnée personnelle :
-- date, sujet pseudonymisé, référence de la clé détruite, empreinte de la preuve.
CREATE TABLE IF NOT EXISTS privacy_erasures (
    id                bigserial   PRIMARY KEY,
    erased_at         timestamptz NOT NULL,
    subject_pseudo    text        NOT NULL UNIQUE,
    key_id            uuid        NOT NULL,
    hot_rows_scrubbed bigint      NOT NULL,
    approvals         text        NOT NULL,          -- "A+B" : les deux approbations ont été vérifiées
    proof_hash        text        NOT NULL UNIQUE    -- SHA-256 du contenu canonique de la preuve
);

-- Journal d'audit : une seule ligne peut suivre un maillon donné (aucune branche).
CREATE UNIQUE INDEX IF NOT EXISTS audit_log_previous_hash_uniq ON audit_log (previous_hash);
CREATE INDEX IF NOT EXISTS audit_log_action_at ON audit_log (action, at DESC);

-- Tables en ajout seul : toute modification ou suppression est refusée par la base elle-même,
-- même en cas de bogue ou d'injection dans l'API.
CREATE OR REPLACE FUNCTION hk_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'table % en ajout seul : % refusé', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;

DROP TRIGGER IF EXISTS audit_log_append_only ON audit_log;
CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION hk_append_only();

DROP TRIGGER IF EXISTS privacy_erasures_append_only ON privacy_erasures;
CREATE TRIGGER privacy_erasures_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON privacy_erasures
    FOR EACH STATEMENT EXECUTE FUNCTION hk_append_only();
