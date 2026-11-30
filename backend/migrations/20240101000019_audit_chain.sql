-- Journal d'audit chaîné et durée de conservation.
--
-- Chaque entrée porte un numéro (seq, par organisation) et une empreinte (chain) calculée
-- à partir de l'entrée précédente : une entrée supprimée, déplacée ou modifiée casse la
-- chaîne. Les entrées existantes sont numérotées et chaînées au démarrage
-- (audit::chain_existing).

ALTER TABLE audit_logs ADD COLUMN seq BIGINT;
ALTER TABLE audit_logs ADD COLUMN chain TEXT;
CREATE UNIQUE INDEX audit_logs_seq_key ON audit_logs (organization_id, seq);

-- Le compte d'une action doit rester dans l'entrée même après sa suppression : sinon
-- la chaîne casserait toute seule. L'identifiant ne renvoie plus à personne une fois le
-- compte supprimé, et disparaît avec la purge.
ALTER TABLE audit_logs DROP CONSTRAINT IF EXISTS audit_logs_user_id_fkey;

-- Point de départ de la chaîne après une purge : empreinte de la dernière entrée supprimée
ALTER TABLE organizations ADD COLUMN audit_chain_anchor TEXT;
-- Durée de conservation du journal, en mois, chiffrée. NULL : 6 mois.
ALTER TABLE organizations ADD COLUMN audit_retention_months TEXT;
