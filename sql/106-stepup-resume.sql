-- radius-admin: an action that needed the admin to confirm their identity continues afterwards
-- (SPEC section 4). ui.resume_post keeps a POST that was bounced to step-up (session_id: the
-- session it belongs to) or that arrived just after its session expired (session_id NULL: sent
-- only after the same user signs in again), sealed with the data key (AES-256-GCM, bound to the
-- user and the id), until the browser sends it again, at most 10 minutes. id_sha256: SHA-256 of
-- the random id the browser holds. Rows go with their session or user.
-- Idempotent, additive only: an older release ignores the table (and asks for a resubmit).
--   sudo -u postgres psql -v ON_ERROR_STOP=1 -d radius -f 106-stepup-resume.sql
SET ROLE radius_owner;

CREATE TABLE IF NOT EXISTS ui.resume_post (
	id_sha256	text PRIMARY KEY CHECK (id_sha256 ~ '^[0-9a-f]{64}$'),
	user_id		integer NOT NULL REFERENCES ui.admin_user(id) ON DELETE CASCADE,
	session_id	integer REFERENCES ui.session(id) ON DELETE CASCADE,
	sealed		bytea NOT NULL,
	created_at	timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS resume_post_user_idx ON ui.resume_post (user_id);
CREATE INDEX IF NOT EXISTS resume_post_session_idx ON ui.resume_post (session_id);

GRANT SELECT, INSERT, DELETE ON ui.resume_post TO radius_admin;

RESET ROLE;
