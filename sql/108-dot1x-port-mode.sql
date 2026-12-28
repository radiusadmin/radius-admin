-- radius-admin: automatic or manual 802.1X port list per RADIUS client (SPEC section 35).
-- 'auto' (the default): the monitor service keeps ui.radius_client.dot1x_ports up to date, from
-- SNMP where the switch reports its 802.1X ports, else from the ports seen in RADIUS accounting.
-- 'manual': the list is what an operator entered or imported and is never changed by the service.
-- Existing clients become automatic, except those with a recorded list that SNMP does not
-- currently report on: they stay manual, so no hand-kept list is replaced by the (usually
-- shorter) list of ports seen in accounting. Done once, when the column is added.
-- ui.snmp_profile.auto_update_ports is no longer used; it stays for a rollback and is removed in
-- a later release.
-- Idempotent, additive only: an older release ignores the new column.
--   sudo -u postgres psql -v ON_ERROR_STOP=1 -d radius -f 108-dot1x-port-mode.sql
SET ROLE radius_owner;

DO $$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM information_schema.columns
	               WHERE table_schema = 'ui' AND table_name = 'radius_client'
	                 AND column_name = 'dot1x_ports_mode') THEN
		ALTER TABLE ui.radius_client ADD COLUMN dot1x_ports_mode text NOT NULL DEFAULT 'auto'
			CHECK (dot1x_ports_mode IN ('auto', 'manual'));
		UPDATE ui.radius_client c SET dot1x_ports_mode = 'manual'
			WHERE btrim(c.dot1x_ports) <> ''
			  AND NOT (c.is_switch
			           AND EXISTS (SELECT 1 FROM ui.snmp_profile p WHERE p.id = 1 AND p.enabled)
			           AND EXISTS (SELECT 1 FROM ui.switch_status s
			                       WHERE s.client_id = c.id AND s.dot1x_supported));
	END IF;
END
$$;

RESET ROLE;
