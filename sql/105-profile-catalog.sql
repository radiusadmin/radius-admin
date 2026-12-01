-- radius-admin: built-in vendor profiles from the signed profiles catalog (SPEC section 32).
-- ui.vendor_profile_builtin holds the profiles an admin accepted from a verified catalog; the
-- app uses a row instead of the shipped file when its revision is higher (vendors.py), and
-- validates the document again on every read. ui.profile_catalog holds the newest verified
-- catalog the server has seen (downloaded or imported) and the serial an admin accepted last:
-- a catalog is taken only with a higher serial, so an old one cannot bring back a withdrawn or
-- older profile. The catalog text and its signature are kept as received, so the page can
-- verify them again before anything is accepted.
-- Idempotent, additive only: an older release ignores both tables (and uses its shipped files).
--   sudo -u postgres psql -v ON_ERROR_STOP=1 -d radius -f 105-profile-catalog.sql
SET ROLE radius_owner;

CREATE TABLE IF NOT EXISTS ui.vendor_profile_builtin (
	id		text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
	revision	integer NOT NULL CHECK (revision >= 1),
	withdrawn	boolean NOT NULL DEFAULT false,
	doc		jsonb NOT NULL CHECK (jsonb_typeof(doc) = 'object' AND doc->>'id' = id),
	catalog_serial	integer NOT NULL CHECK (catalog_serial >= 1),
	accepted_at	timestamptz NOT NULL DEFAULT now(),
	accepted_by	text NOT NULL DEFAULT ''
);
GRANT SELECT, INSERT, UPDATE, DELETE ON ui.vendor_profile_builtin TO radius_admin;

CREATE TABLE IF NOT EXISTS ui.profile_catalog (
	id		integer PRIMARY KEY CHECK (id = 1),
	-- newest verified catalog seen; NULL until one was downloaded or imported
	serial		integer CHECK (serial >= 1),
	body		text,
	signature	bytea,
	source		text NOT NULL DEFAULT '' CHECK (source IN ('', 'download', 'import')),
	fetched_at	timestamptz,
	-- an admin asked for a download (the update check service fetches it even when update
	-- checks are off) and the last download attempt, shown on the Device profiles page
	requested_at	timestamptz,
	checked_at	timestamptz,
	check_ok	boolean,
	check_error	text NOT NULL DEFAULT '',
	-- serial an admin accepted last (0 = none; the shipped index's serial counts as well)
	accepted_serial	integer NOT NULL DEFAULT 0 CHECK (accepted_serial >= 0),
	accepted_at	timestamptz,
	accepted_by	text NOT NULL DEFAULT '',
	CHECK ((serial IS NULL) = (body IS NULL) AND (body IS NULL) = (signature IS NULL))
);
GRANT SELECT, INSERT, UPDATE ON ui.profile_catalog TO radius_admin;

RESET ROLE;
