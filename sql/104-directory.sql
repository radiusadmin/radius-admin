-- radius-admin: the directory (LDAP) connection managed in the portal (SPEC section 33).
-- One row while the portal manages it; no row: mods-available/ldap stays as installed.
-- servers: JSON list of {host, port}, in the order FreeRADIUS tries them. password_enc:
-- AES-256-GCM (data key) of the bind password; NULL keeps the password that is installed.
-- ca_mode: keep (leave the installed CA setting) | client_ca | system | upload (ca_pem).
-- Changes need Review and apply. Idempotent, additive only: an older release ignores the table.
--   sudo -u postgres psql -v ON_ERROR_STOP=1 -d radius -f 104-directory.sql
SET ROLE radius_owner;

CREATE TABLE IF NOT EXISTS ui.directory (
	id			integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
	enabled			boolean NOT NULL,
	transport		text NOT NULL DEFAULT 'ldaps' CHECK (transport IN ('ldaps', 'starttls')),
	servers			jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(servers) = 'array'),
	identity		text NOT NULL DEFAULT '' CHECK (length(identity) <= 512),
	password_enc		bytea,
	base_dn			text NOT NULL DEFAULT '' CHECK (length(base_dn) <= 512),
	ca_mode			text NOT NULL DEFAULT 'keep' CHECK (ca_mode IN ('keep', 'client_ca', 'system', 'upload')),
	ca_pem			text CHECK (ca_pem IS NULL OR length(ca_pem) <= 65536),
	net_timeout		integer NOT NULL DEFAULT 1 CHECK (net_timeout BETWEEN 1 AND 30),
	res_timeout		integer NOT NULL DEFAULT 10 CHECK (res_timeout BETWEEN 2 AND 120),
	updated_at		timestamptz NOT NULL DEFAULT now(),
	updated_by		text,
	CHECK ((ca_mode = 'upload') = (ca_pem IS NOT NULL))
);

GRANT SELECT, INSERT, UPDATE, DELETE ON ui.directory TO radius_admin;
