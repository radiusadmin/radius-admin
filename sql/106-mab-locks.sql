-- radius-admin: MAB devices locked to switches and ports (SPEC section 34).
-- mab_device_lock lists where a registered MAC may use MAB: a switch address (or a subnet of
-- switches) and optionally one port, matched against the NAS-IP-Address and NAS-Port-Id the
-- switch sends. A device without lock rows is accepted on any switch, as before. A locked
-- device seen elsewhere is rejected ('wrong-location'), and the latest such attempt is kept in
-- mab_lock_violation for the MAB page. radius_admin_mab_hex() is replaced here; its arguments
-- and the values it returned before are unchanged, so a running policy keeps working (an older
-- policy rejects 'wrong-location' through its catch-all branch, with the "not registered" reason).
-- Idempotent, additive only: an older release ignores both tables, which then means no locks.
--   sudo -u postgres psql -v ON_ERROR_STOP=1 -d radius -f 106-mab-locks.sql
SET ROLE radius_owner;

CREATE TABLE IF NOT EXISTS public.mab_device_lock (
	id		serial PRIMARY KEY,
	device_id	integer NOT NULL REFERENCES mab_device (id) ON DELETE CASCADE,
	-- switch address (a host route) or a subnet of switches
	nas		cidr NOT NULL,
	-- NAS-Port-Id as the switch sends it, compared case-insensitively; '' = any port
	port		text NOT NULL DEFAULT '' CHECK (length(port) <= 64 AND port !~ '[[:cntrl:]]'
					AND port = btrim(port)),
	created_at	timestamptz NOT NULL DEFAULT now(),
	created_by	text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS mab_device_lock_uniq ON public.mab_device_lock (device_id, nas, lower(port));
GRANT SELECT, INSERT, UPDATE, DELETE ON public.mab_device_lock TO radius_admin;
GRANT USAGE, SELECT ON SEQUENCE public.mab_device_lock_id_seq TO radius_admin;

-- Latest attempt of a locked device from a switch or port it is not locked to. Written only by
-- radius_admin_mab_hex(); one row per device.
CREATE TABLE IF NOT EXISTS public.mab_lock_violation (
	device_id	integer PRIMARY KEY REFERENCES mab_device (id) ON DELETE CASCADE,
	first_seen	timestamptz NOT NULL DEFAULT now(),
	last_seen	timestamptz NOT NULL DEFAULT now(),
	attempts	integer NOT NULL DEFAULT 1,
	nas_ip		inet,
	nas_port_id	text
);
GRANT SELECT, DELETE ON public.mab_lock_violation TO radius_admin;

-- MAB decision for FreeRADIUS. p_mac is the normalized AA-BB-CC-DD-EE-FF built by the
-- policy from regex captures (hex digits and dashes only); NAS address and port are
-- passed hex-encoded (see 40-live-policy.sql for why). Returns:
--   '<vlan>'    registered, enabled, not expired, and either not locked or seen on a
--               switch/port it is locked to                     -> accept into that VLAN
--   'disabled'  registered but disabled                         -> reject
--   'expired'   registration expired                            -> reject
--   'wrong-location' registered and locked, but the request came from another switch or
--               port (or carried no usable NAS-IP-Address)      -> reject, recorded
--   'certificate' not registered, but has authenticated with 802.1X (an EAP-TLS or
--               EAP-TTLS or PEAP Access-Accept from this MAC) -> reject, never queued
--   'unknown'   not registered (recorded in mab_pending)        -> reject
--   NULL        bad input or any error                          -> reject
CREATE OR REPLACE FUNCTION public.radius_admin_mab_hex(p_mac text, p_nas_hex text, p_port_hex text)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
	d record;
	v_nas inet;
	v_port text;
	v_bytes bytea;
BEGIN
	IF p_mac IS NULL OR p_mac !~ '^[0-9A-F]{2}(-[0-9A-F]{2}){5}$' THEN
		RETURN NULL;
	END IF;
	-- NAS address (IPv4 NAS-IP-Address) and port. A value that does not decode stays NULL/''.
	BEGIN
		IF p_nas_hex ~ '^[0-9a-fA-F]{8}$' THEN
			v_bytes := decode(p_nas_hex, 'hex');
			v_nas := (get_byte(v_bytes, 0) || '.' || get_byte(v_bytes, 1) || '.' ||
				  get_byte(v_bytes, 2) || '.' || get_byte(v_bytes, 3))::inet;
		END IF;
		v_port := left(coalesce(radius_admin_unhex(coalesce(p_port_hex, '')), ''), 64);
	EXCEPTION WHEN others THEN
		v_nas := NULL;
		v_port := '';
	END;
	SELECT id, vlan, enabled, expires_at INTO d FROM mab_device WHERE mac = p_mac;
	IF FOUND THEN
		IF NOT d.enabled THEN
			RETURN 'disabled';
		END IF;
		IF d.expires_at IS NOT NULL AND d.expires_at <= now() THEN
			RETURN 'expired';
		END IF;
		IF EXISTS (SELECT 1 FROM mab_device_lock WHERE device_id = d.id)
		   AND NOT EXISTS (SELECT 1 FROM mab_device_lock l
				   WHERE l.device_id = d.id AND v_nas IS NOT NULL AND v_nas <<= l.nas
				     AND (l.port = '' OR lower(l.port) = lower(v_port))) THEN
			-- remember the attempt for the console (best effort; never changes the answer)
			BEGIN
				INSERT INTO mab_lock_violation (device_id, nas_ip, nas_port_id)
				VALUES (d.id, v_nas, nullif(v_port, ''))
				ON CONFLICT (device_id) DO UPDATE SET last_seen = now(),
					attempts = least(mab_lock_violation.attempts + 1, 1000000000),
					nas_ip = EXCLUDED.nas_ip, nas_port_id = EXCLUDED.nas_port_id;
			EXCEPTION WHEN others THEN
				NULL;
			END;
			RETURN 'wrong-location';
		END IF;
		RETURN d.vlan::text;
	END IF;
	-- A device that authenticates with a certificate is not a MAB candidate (the switch
	-- tried MAB first or fell back to it): never queue it, and drop an earlier queue row.
	IF EXISTS (SELECT 1 FROM radpostauth
		   WHERE reply = 'Access-Accept' AND authmethod IN ('eap-tls', 'ttls-pap', 'ttls-ldap', 'peap', 'peap-ldap')
		     AND upper(regexp_replace(callingstationid, '[^0-9A-Fa-f]', '', 'g')) = replace(p_mac, '-', '')) THEN
		BEGIN
			DELETE FROM mab_pending WHERE mac = p_mac;
		EXCEPTION WHEN others THEN
			NULL;
		END;
		RETURN 'certificate';
	END IF;
	-- Unknown: remember it for the approval queue (best effort; never blocks the reply).
	BEGIN
		IF EXISTS (SELECT 1 FROM mab_pending WHERE mac = p_mac) THEN
			UPDATE mab_pending SET last_seen = now(), attempts = least(attempts + 1, 1000000000),
				nas_ip = coalesce(v_nas, nas_ip), nas_port_id = coalesce(nullif(v_port, ''), nas_port_id)
			WHERE mac = p_mac;
		ELSIF (SELECT count(*) FROM mab_pending) < 2000 THEN
			INSERT INTO mab_pending (mac, nas_ip, nas_port_id) VALUES (p_mac, v_nas, nullif(v_port, ''))
			ON CONFLICT (mac) DO NOTHING;
		END IF;
	EXCEPTION WHEN others THEN
		NULL;
	END;
	RETURN 'unknown';
EXCEPTION WHEN others THEN
	RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION public.radius_admin_mab_hex(text, text, text) FROM PUBLIC, radius_fr, radius_admin;
GRANT EXECUTE ON FUNCTION public.radius_admin_mab_hex(text, text, text) TO radius_fr;

RESET ROLE;
