-- radius-admin: an action bounced to step-up continues after it (SPEC section 4).
-- ui.session.resume_post holds the one POST of a session whose step-up had lapsed, sealed with
-- the data key (AES-256-GCM, bound to the session id), until the admin has confirmed their
-- identity and the browser sends it again, at most 10 minutes. It goes with the session row.
-- Idempotent, additive only: an older release ignores the column (and asks for a resubmit).
--   sudo -u postgres psql -v ON_ERROR_STOP=1 -d radius -f 106-stepup-resume.sql
SET ROLE radius_owner;

ALTER TABLE ui.session ADD COLUMN IF NOT EXISTS resume_post bytea;

RESET ROLE;
