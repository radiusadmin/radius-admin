"""radius-admin-snmp: the monitor service (python3 -m radius_admin.snmp_poller).

Runs as OS user radius-admin in its own systemd unit, the only radius-admin
component allowed to send network traffic (UDP to the management subnet). It:
  * polls the RADIUS clients marked as switches over SNMPv3 (when enabled), stores
    the result and per-port 802.1X state in ui.switch_status;
  * keeps the 802.1X port list of every client in automatic mode up to date
    (ui.radius_client.dot1x_ports, audited): from SNMP, or from the ports seen in RADIUS
    accounting where SNMP does not report them (SPEC section 35);
  * executes "test this switch" requests (ui.snmp_test) and CoA / Disconnect
    requests (ui.coa_request) queued by the web UI;
  * evaluates the alerts once a minute (alerts.py), including the second-factor provider's
    state from the helper (integration_status; the signed catalog once an hour), and writes a
    heartbeat;
  * every 5 minutes closes accounting records that never got an Accounting-Stop
    (replaced by a newer session of the same device, or no interim update for a day);
  * removes old queue rows once an hour.
"""
import concurrent.futures
import datetime
import json
import signal
import sys
import time

from . import alerts, audit, coa, db, helper_client, services, vendors
from .config import ConfigError, load_config
from .crypto import DataKey, fips_status
from .ports import auto_source, is_port_name, same_ports
from .snmp import Session, SnmpError, cli_port_name, compress_ports, poll_switch, single_host

ACTOR = "system:snmp-poller"
WORKERS = 8
TICK = 5            # seconds between checks for tests / refresh / CoA requests
ALERT_EVERY = 60    # seconds between alert evaluations
HEARTBEAT_EVERY = 30   # the UI treats the service as stopped after 3 minutes without one
HOUSEKEEP_EVERY = 3600
CLOSE_SESSIONS_EVERY = 300  # seconds between passes over accounting records without a Stop
ACCT_PORTS_EVERY = 300      # seconds between updates of port lists from accounting
ACCT_PORTS_DAYS = 30        # a port without a session for this long leaves the list
STALE_HOURS = 24            # interim updates stopped this long ago: the session has ended
NOT_FOUND = "Session-Context-Not-Found"
_stop = False


def aad(field):
    return b"radius-admin/snmp_profile/" + field.encode()


def encrypt_pass(key, field, value):
    return key.encrypt(value.encode("utf-8"), aad(field))


def decrypt_pass(key, field, blob):
    return key.decrypt(bytes(blob), aad(field)).decode("utf-8")


def load_profile(conn):
    return db.query_one("SELECT * FROM ui.snmp_profile WHERE id = 1", conn=conn)


def make_session(profile, key):
    if not profile or not profile["username"] or not profile["auth_pass_enc"] or not profile["priv_pass_enc"]:
        raise SnmpError("SNMPv3 credentials are not set")
    return Session(profile["username"], profile["auth_protocol"],
                   decrypt_pass(key, "auth", profile["auth_pass_enc"]),
                   profile["priv_protocol"], decrypt_pass(key, "priv", profile["priv_pass_enc"]))


def _save_status(conn, client_id, st=None, error=""):
    if st is None:
        db.execute("INSERT INTO ui.switch_status (client_id, polled_at, reachable, error, fail_count)"
                   " VALUES (%s, now(), false, %s, 1)"
                   " ON CONFLICT (client_id) DO UPDATE SET polled_at = now(), reachable = false,"
                   " error = EXCLUDED.error, fail_count = ui.switch_status.fail_count + 1",
                   (client_id, error[:300]), conn=conn)
        return
    db.execute(
        "INSERT INTO ui.switch_status (client_id, polled_at, reachable, error, sys_name, sys_descr, uptime_seconds,"
        " dot1x_supported, dot1x_ports, dot1x_port_count, radius_servers, ports, fail_count, last_ok_at)"
        " VALUES (%s, now(), true, '', %s, %s, %s, %s, %s, %s, %s, %s, 0, now())"
        " ON CONFLICT (client_id) DO UPDATE SET polled_at = now(), reachable = true, error = '',"
        " sys_name = EXCLUDED.sys_name, sys_descr = EXCLUDED.sys_descr, uptime_seconds = EXCLUDED.uptime_seconds,"
        " dot1x_supported = EXCLUDED.dot1x_supported, dot1x_ports = EXCLUDED.dot1x_ports,"
        " dot1x_port_count = EXCLUDED.dot1x_port_count, radius_servers = EXCLUDED.radius_servers,"
        " ports = EXCLUDED.ports, fail_count = 0, last_ok_at = now()",
        (client_id, st["sys_name"], st["sys_descr"], st["uptime_seconds"], st["dot1x_supported"],
         st["dot1x_ports"], st["dot1x_port_count"], json.dumps(st["radius_servers"]),
         json.dumps(st.get("ports", []))), conn=conn)


def client_profile(client, default_id, cat=None):
    """The client's vendor profile (SPEC section 26) from the catalog `cat`; the default one if
    it names none or one this server does not have."""
    try:
        return vendors.resolve(client.get("vendor_profile"), default_id, cat)
    except vendors.ProfileError:
        try:
            return vendors.resolve(None, default_id, cat)
        except vendors.ProfileError:
            return vendors.default()


def poll_one(session, client, default_id=None, cat=None):
    host = single_host(client["ipaddr"])
    if host is None:
        return client, None, "not a single address (network entries are not polled)"
    try:
        return client, poll_switch(session, host, client_profile(client, default_id, cat)), ""
    except SnmpError as e:
        return client, None, str(e)


def store_ports(conn, client, ports, source):
    """Save a detected port list on a client in automatic mode; True if the list changed.
    The mode is checked again in the UPDATE: an operator may have switched it to manual."""
    if client["dot1x_ports_mode"] != "auto" or same_ports(client["dot1x_ports"], ports):
        return False
    if not db.execute("UPDATE ui.radius_client SET dot1x_ports = %s, updated_at = now()"
                      " WHERE id = %s AND dot1x_ports_mode = 'auto'", (ports, client["id"]), conn=conn):
        return False
    audit.write("client.dot1x_ports_auto", actor=ACTOR, object_type="radius_client", object_id=client["id"],
                detail={"name": client["name"], "source": source, "from": client["dot1x_ports"], "to": ports},
                conn=conn)
    return True


def sync_accounting_ports(conn, profile):
    """Port lists of the automatic clients SNMP does not report on, from the wired sessions of
    the last ACCT_PORTS_DAYS days. A client without any such session keeps its list. Returns
    the number of lists changed."""
    enabled = bool(profile and profile["enabled"])
    clients = {}
    for c in db.query("SELECT c.id, c.name, c.ipaddr, c.dot1x_ports, c.dot1x_ports_mode, c.vendor_profile,"
                      " c.is_switch, s.dot1x_supported FROM ui.radius_client c"
                      " LEFT JOIN ui.switch_status s ON s.client_id = c.id"
                      " WHERE c.dot1x_ports_mode = 'auto' ORDER BY c.id", conn=conn):
        host = single_host(c["ipaddr"])     # a network entry covers several devices: no list
        if host is not None and auto_source(enabled, c["is_switch"], c["dot1x_supported"]) == "accounting":
            clients[str(host)] = c
    updated = 0
    if clients:
        seen = {}
        for r in db.query("SELECT DISTINCT host(nasipaddress) AS nas, nasportid FROM radacct"
                          " WHERE (acctstarttime > now() - make_interval(days => %s) OR acctstoptime IS NULL)"
                          " AND coalesce(nasporttype, '') IN ('', 'Ethernet') AND nasportid IS NOT NULL"
                          " ORDER BY 1, 2", (ACCT_PORTS_DAYS,), conn=conn):
            if r["nas"] in clients and is_port_name(r["nasportid"]):
                seen.setdefault(r["nas"], []).append(r["nasportid"])
        if seen:
            cat = vendors.catalog(conn)
            default_id = vendors.load_default_id(conn, cat)
            for nas, names in seen.items():
                vp = client_profile(clients[nas], default_id, cat)
                ports = compress_ports([cli_port_name(n, vp) for n in names])
                updated += store_ports(conn, clients[nas], ports, "accounting")
    conn.commit()
    return updated


def run_cycle(conn, key, profile):
    """Poll every client once. Returns (polled, reachable, ports_updated)."""
    clients = db.query("SELECT id, name, ipaddr, dot1x_ports, dot1x_ports_mode, vendor_profile"
                       " FROM ui.radius_client WHERE is_switch"
                       " ORDER BY id", conn=conn)
    cat = vendors.catalog(conn)
    default_id = vendors.load_default_id(conn, cat)
    session = make_session(profile, key)
    reachable = updated = 0
    with session:
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
            results = list(pool.map(lambda c: poll_one(session, c, default_id, cat), clients))
    for client, st, err in results:
        _save_status(conn, client["id"], st, err)
        if st is None:
            continue
        reachable += 1
        if st["dot1x_supported"]:
            updated += store_ports(conn, client, st["dot1x_ports"], "snmp")
    conn.commit()
    return len(clients), reachable, updated


def run_tests(conn, key, profile):
    pending = db.query("SELECT t.id, t.client_id, c.name, c.ipaddr, c.dot1x_ports, c.dot1x_ports_mode, c.is_switch,"
                       " c.vendor_profile FROM ui.snmp_test t"
                       " JOIN ui.radius_client c ON c.id = t.client_id"
                       " WHERE t.done_at IS NULL ORDER BY t.id LIMIT 10", conn=conn)
    if not pending:
        return 0
    try:
        session = make_session(profile, key)
    except (SnmpError, ValueError) as e:
        for t in pending:
            db.execute("UPDATE ui.snmp_test SET done_at = now(), ok = false, message = %s WHERE id = %s",
                       (str(e)[:300], t["id"]), conn=conn)
        conn.commit()
        return len(pending)
    cat = vendors.catalog(conn)
    default_id = vendors.load_default_id(conn, cat)
    with session:
        for t in pending:
            client = dict(t, id=t["client_id"])
            _, st, err = poll_one(session, client, default_id, cat)
            if st is not None:
                _save_status(conn, t["client_id"], st)
                if auto_source(profile["enabled"], t["is_switch"], st["dot1x_supported"]) == "snmp":
                    store_ports(conn, client, st["dot1x_ports"], "snmp")
                msg = "%s answered: %s; 802.1X ports (auto): %s; %d RADIUS server(s)." % (
                    t["ipaddr"], st["sys_name"] or "(no name)", st["dot1x_ports"] or "none",
                    len(st["radius_servers"]))
            else:
                _save_status(conn, t["client_id"], None, err)
                msg = err
            db.execute("UPDATE ui.snmp_test SET done_at = now(), ok = %s, message = %s WHERE id = %s",
                       (st is not None, msg[:500], t["id"]), conn=conn)
            conn.commit()
    return len(pending)


# ---------------------------------------------------------------- CoA / Disconnect
def coa_tool(cfg):
    """(radclient, dict_dir, None) or (None, None, reason)."""
    try:
        rc = coa.find_radclient(cfg.get("radclient", ""))
        return rc, coa.find_dict_dir(rc, cfg.get("radius_dict_dir", "")), None
    except coa.CoaError as e:
        return None, None, str(e)


def run_coa(conn, cfg, profile, key=None):
    pending = db.query("SELECT r.*, host(r.nas_ip) AS nas, c.name, c.ipaddr, c.secret, c.enabled, c.key_status,"
                       " c.vendor_profile, c.coa_port, c.secret_enc"
                       " FROM ui.coa_request r JOIN ui.radius_client c ON c.id = r.client_id"
                       " WHERE r.done_at IS NULL ORDER BY r.id LIMIT 10", conn=conn)
    if not pending:
        return 0
    rc, dd, why = coa_tool(cfg)
    cat = vendors.catalog(conn)
    default_id = vendors.load_default_id(conn, cat)
    silent = set()      # switches that timed out in this pass: their other requests are not tried
    for r in pending:
        ok, msg = False, ""
        if why:
            msg = "Cannot send: %s" % why
        elif r["client_id"] in silent:
            msg = "Not sent: %s did not answer the request before this one." % r["name"]
        elif not r["enabled"] or r.get("key_status", "ok") != "ok":
            msg = "%s is disabled or has no usable shared key in this console." % r["name"]
        else:
            host = single_host(r["ipaddr"]) or r["nas"]
            vp = client_profile(r, default_id, cat)     # its attributes and port (SPEC section 26)
            try:
                req = coa.build_request(r["action"], r["nas"], r["acct_session_id"], r["calling_station_id"],
                                        r["nas_port_id"], profile=vp)
                secret = services.client_secret(r, key)     # sealed at rest (SPEC section 3.2)
                ok, msg = coa.send(r["action"], host, vendors.coa_port(r, vp), secret, req, rc, dd, profile=vp)
                if not ok and msg.startswith(coa.NO_REPLY):
                    silent.add(r["client_id"])
            except coa.CoaError as e:
                msg = "Not sent: %s" % e
        db.execute("UPDATE ui.coa_request SET done_at = now(), ok = %s, message = %s WHERE id = %s",
                   (ok, msg[:500], r["id"]), conn=conn)
        if not ok and NOT_FOUND in msg and r.get("radacct_id"):
            # the switch has no session for this MAC on this port: the record missed its Stop
            closed = db.query_one("SELECT radius_admin_close_after_coa(%s) AS closed", (r["id"],), conn=conn)
            if closed and closed["closed"]:
                msg = (msg + " The switch no longer has this session; its accounting record was marked as ended.")
                db.execute("UPDATE ui.coa_request SET message = %s WHERE id = %s", (msg[:500], r["id"]), conn=conn)
        audit.write("coa.result", actor=ACTOR, success=ok, object_type="radius_client", object_id=r["client_id"],
                    detail={"request_id": r["id"], "action": r["action"], "switch": r["name"], "message": msg[:200]},
                    conn=conn)
        conn.commit()
    return len(pending)


# ---------------------------------------------------------------- alerts / heartbeat
def smtp_password(key, settings):
    if not settings or not settings.get("smtp_pass_enc"):
        return None
    try:
        return key.decrypt(bytes(settings["smtp_pass_enc"]), b"radius-admin/alert_settings/smtp").decode("utf-8")
    except Exception:
        return None


def helper_status(cfg):
    try:
        return helper_client.call(cfg["helper_socket"], "status", timeout=30)
    except helper_client.HelperError as e:
        return {"ok": False, "message": str(e)}


CATALOG_EVERY = 3600    # seconds between catalog reads (it changes only with a release)


def helper_integrations(cfg):
    """integration_status, or {'ok': False} (an older helper answers 'unknown action')."""
    try:
        return helper_client.call(cfg["helper_socket"], "integration_status", timeout=30)
    except (helper_client.HelperError, KeyError) as e:
        return {"ok": False, "message": str(e)}


def helper_catalog(cfg, mfa_state):
    """integration_catalog, read at most once per CATALOG_EVERY and kept in mfa_state."""
    now = time.monotonic()
    cached = mfa_state.get("catalog")
    if cached is not None and cached.get("ok") and now - mfa_state.get("catalog_at", -1e9) < CATALOG_EVERY:
        return cached
    try:
        cat = helper_client.call(cfg["helper_socket"], "integration_catalog", timeout=30)
    except (helper_client.HelperError, KeyError) as e:
        cat = {"ok": False, "message": str(e)}
    mfa_state["catalog"], mfa_state["catalog_at"] = cat, now
    return cat


def run_alerts(conn, cfg, key, profile, radius_state, portal_state=None, mfa_state=None):
    settings = alerts.load_settings(conn)
    if settings is None:
        return
    pw = smtp_password(key, settings)
    status = helper_status(cfg)
    alerts.check_radius(conn, settings, status, radius_state, pw)
    conn.commit()
    alerts.check_portal(conn, settings, status, portal_state if portal_state is not None else {}, pw)
    conn.commit()
    alerts.check_rejects(conn, settings, pw)
    conn.commit()
    alerts.check_switches(conn, settings, bool(profile and profile["enabled"]), pw)
    conn.commit()
    mfa_state = mfa_state if mfa_state is not None else {}
    alerts.check_mfa_timeouts(conn, settings, pw)
    conn.commit()
    integ = helper_integrations(cfg)
    alerts.check_mfa_provider(conn, settings, integ, mfa_state.setdefault("provider", {}), pw)
    conn.commit()
    installed = ((integ.get("integrations") or {}).get("duo") or {}).get("installed") if integ.get("ok") else None
    catalog = helper_catalog(cfg, mfa_state) if installed else {"ok": True, "entries": []}
    alerts.check_mfa_builds(conn, settings, integ, catalog, pw)
    conn.commit()


def run_alert_test(conn, key):
    """Send a requested test alert once. The request is cleared when it is sent, so a restart of
    this service (an update, a reboot) does not send it again."""
    settings = alerts.load_settings(conn)
    req = settings and settings["test_requested_at"]
    if req is None:
        return
    # releases before 0.3.3 left the request in place after sending it
    sent = db.query_one("SELECT EXISTS (SELECT 1 FROM ui.alert WHERE kind = 'test' AND opened_at >= %s) AS sent",
                        (req,), conn=conn)["sent"]
    if not sent:
        alerts.send_test(conn, settings, settings["test_requested_by"], smtp_password(key, settings))
    # a request made while this one was being sent stays
    db.execute("UPDATE ui.alert_settings SET test_requested_at = NULL WHERE id = 1 AND test_requested_at = %s",
               (req,), conn=conn)
    conn.commit()


def heartbeat(conn, radclient_note):
    db.execute("UPDATE ui.monitor_state SET heartbeat_at = now(), radclient = %s WHERE id = 1",
               (radclient_note[:300],), conn=conn)
    conn.commit()


def close_stale_sessions(conn, stale_hours=STALE_HOURS):
    """Close accounting records that never got an Accounting-Stop (SPEC section 25):
    replaced by a newer session of the same device on the same switch, or no interim
    update for `stale_hours`. Returns {"superseded": n, "stale": n}."""
    r = db.query_one("SELECT superseded, stale FROM radius_admin_close_stale_sessions(%s)", (int(stale_hours),),
                     conn=conn)
    conn.commit()
    res = {"superseded": r["superseded"], "stale": r["stale"]}
    if res["superseded"] or res["stale"]:
        audit.log_syslog("accounting: closed %d replaced and %d stale sessions without Accounting-Stop"
                         % (res["superseded"], res["stale"]))
    return res


def housekeeping(conn):
    db.execute("DELETE FROM mab_pending WHERE last_seen < now() - interval '30 days'", conn=conn)
    db.execute("DELETE FROM ui.coa_request WHERE requested_at < now() - interval '90 days'", conn=conn)
    db.execute("DELETE FROM ui.snmp_test WHERE requested_at < now() - interval '7 days'", conn=conn)
    db.execute("DELETE FROM ui.alert WHERE state = 'resolved' AND resolved_at < now() - interval '400 days'",
               conn=conn)
    conn.commit()


def loop(cfg, once=False):
    key = DataKey.from_file(cfg["key_file"])
    conn = db.connect(cfg["db_dsn"])
    last_cycle = 0.0
    last_alerts = last_housekeep = last_beat = last_close = last_acct_ports = -1e9
    last_refresh_seen = None
    radius_state = {}
    portal_state = {}
    mfa_state = {}
    rc, _, why = coa_tool(cfg)
    radclient_note = rc or ("unavailable: " + why)
    while not _stop:
        try:
            profile = load_profile(conn)
            conn.commit()
            now = time.monotonic()
            if now - last_beat >= HEARTBEAT_EVERY:
                heartbeat(conn, radclient_note)
                last_beat = now
            run_coa(conn, cfg, profile, key)
            if profile:
                run_tests(conn, key, profile)
            if profile and profile["enabled"]:
                due = now - last_cycle >= profile["poll_minutes"] * 60
                req = profile["refresh_requested_at"]
                if req is not None and req != last_refresh_seen:
                    due, last_refresh_seen = True, req
                if due or once:
                    started = time.monotonic()
                    n, ok, upd = run_cycle(conn, key, profile)
                    last_cycle = started
                    audit.log_syslog("snmp poll: %d clients, %d reachable, %d port lists updated" % (n, ok, upd))
                    last_alerts = -1e9      # evaluate switch alerts right after a poll
            run_alert_test(conn, key)
            if now - last_alerts >= ALERT_EVERY or once:
                run_alerts(conn, cfg, key, profile, radius_state, portal_state, mfa_state)
                last_alerts = now
            if now - last_close >= CLOSE_SESSIONS_EVERY or once:
                close_stale_sessions(conn)
                last_close = now
            if now - last_acct_ports >= ACCT_PORTS_EVERY or once:
                sync_accounting_ports(conn, profile)
                last_acct_ports = now
            if now - last_housekeep >= HOUSEKEEP_EVERY:
                housekeeping(conn)
                last_housekeep = now
        except (SnmpError, ValueError) as e:
            conn.rollback()
            audit.log_syslog("snmp poll error: %s" % e)
        except Exception as e:  # keep the service alive; DB errors reconnect
            audit.log_syslog("monitor error: %s: %s" % (type(e).__name__, e))
            try:
                conn.close()
            except Exception:
                pass
            time.sleep(TICK)
            try:
                conn = db.connect(cfg["db_dsn"])
            except Exception as e2:
                audit.log_syslog("monitor: database unavailable: %s" % e2)
                time.sleep(TICK)
                continue
        if once:
            break
        time.sleep(TICK)
    conn.close()


def _sigterm(*_):
    global _stop
    _stop = True


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        cfg = load_config()
    except ConfigError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    audit.configure_syslog(cfg["log_syslog"])
    if cfg["require_fips"] and not fips_status()["ok"]:
        print("error: FIPS mode required but not active", file=sys.stderr)
        return 3
    signal.signal(signal.SIGTERM, _sigterm)
    loop(cfg, once="--once" in argv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
