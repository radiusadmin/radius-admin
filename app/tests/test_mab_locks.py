"""SPEC section 34: MAB devices locked to switches and ports (public.mab_device_lock),
the 'wrong-location' decision and its record (public.mab_lock_violation), and the console."""
import ipaddress

import pytest

from test_operations import q, _client

SW1 = "192.0.2.10"
SW2 = "192.0.2.11"


def _hex_ip(ip):
    return ipaddress.ip_address(ip).packed.hex()


def _hex(s):
    return s.encode().hex()


def decide(superconn, mac, nas=SW1, port="gi1/0/7", nas_hex=None, port_hex=None):
    """Call the FreeRADIUS-facing function as radius_fr, the way the policy does."""
    q(superconn, "SET ROLE radius_fr")
    try:
        return q(superconn, "SELECT radius_admin_mab_hex(%s, %s, %s)",
                 (mac, _hex_ip(nas) if nas_hex is None else nas_hex,
                  _hex(port) if port_hex is None else port_hex))[0][0]
    finally:
        q(superconn, "RESET ROLE")


def _device(superconn, mac="00-1B-0C-00-00-01", vlan=40, locks=()):
    did = q(superconn, "INSERT INTO mab_device (mac, vlan) VALUES (%s, %s) RETURNING id", (mac, vlan))[0][0]
    for nas, port in locks:
        q(superconn, "INSERT INTO mab_device_lock (device_id, nas, port) VALUES (%s, %s, %s)", (did, nas, port))
    return did


# ======================================================================= decision function
def test_unlocked_device_accepted_anywhere(clean_db):
    _device(clean_db)
    assert decide(clean_db, "00-1B-0C-00-00-01") == "40"
    assert decide(clean_db, "00-1B-0C-00-00-01", nas=SW2, port="anything") == "40"
    assert decide(clean_db, "00-1B-0C-00-00-01", nas_hex="", port_hex="") == "40"


def test_port_lock(clean_db):
    did = _device(clean_db, locks=[(SW1, "Gi1/0/7")])
    assert decide(clean_db, "00-1B-0C-00-00-01", port="gi1/0/7") == "40"          # case ignored
    assert decide(clean_db, "00-1B-0C-00-00-01", port="GI1/0/7") == "40"
    assert q(clean_db, "SELECT count(*) FROM mab_lock_violation")[0][0] == 0
    assert decide(clean_db, "00-1B-0C-00-00-01", port="gi1/0/8") == "wrong-location"
    assert decide(clean_db, "00-1B-0C-00-00-01", port="gi1/0/70") == "wrong-location"   # no prefix match
    assert decide(clean_db, "00-1B-0C-00-00-01", nas=SW2) == "wrong-location"
    v = q(clean_db, "SELECT device_id, attempts, host(nas_ip), nas_port_id FROM mab_lock_violation")
    assert v == [(did, 3, SW2, "gi1/0/7")]
    # no port sent, or no NAS-IP-Address: fail closed
    assert decide(clean_db, "00-1B-0C-00-00-01", port_hex="") == "wrong-location"
    assert decide(clean_db, "00-1B-0C-00-00-01", nas_hex="") == "wrong-location"
    v = q(clean_db, "SELECT attempts, nas_ip, nas_port_id FROM mab_lock_violation")
    assert v == [(5, None, "gi1/0/7")]
    # never queued as unknown
    assert q(clean_db, "SELECT count(*) FROM mab_pending")[0][0] == 0


def test_switch_and_subnet_locks(clean_db):
    _device(clean_db, locks=[(SW1, "")])
    _device(clean_db, mac="00-1B-0C-00-00-02", vlan=41, locks=[("198.51.100.0/24", ""), (SW2, "ge-0/0/5.0")])
    assert decide(clean_db, "00-1B-0C-00-00-01", port="any/port") == "40"
    assert decide(clean_db, "00-1B-0C-00-00-01", port_hex="") == "40"
    assert decide(clean_db, "00-1B-0C-00-00-01", nas=SW2) == "wrong-location"
    assert decide(clean_db, "00-1B-0C-00-00-02", nas="198.51.100.77", port="x") == "41"
    assert decide(clean_db, "00-1B-0C-00-00-02", nas=SW2, port="ge-0/0/5.0") == "41"
    assert decide(clean_db, "00-1B-0C-00-00-02", nas=SW2, port="ge-0/0/6.0") == "wrong-location"
    assert decide(clean_db, "00-1B-0C-00-00-02", nas="198.51.101.1") == "wrong-location"


def test_disabled_and_expired_come_first(clean_db):
    _device(clean_db, locks=[(SW1, "gi1/0/7")])
    q(clean_db, "UPDATE mab_device SET enabled=false")
    assert decide(clean_db, "00-1B-0C-00-00-01", nas=SW2) == "disabled"
    q(clean_db, "UPDATE mab_device SET enabled=true, expires_at=now() - interval '1 hour'")
    assert decide(clean_db, "00-1B-0C-00-00-01", nas=SW2) == "expired"
    assert q(clean_db, "SELECT count(*) FROM mab_lock_violation")[0][0] == 0


@pytest.mark.parametrize("port_hex", ["zz", "2", "ff", "e2", "27204f52202731273d2731"])
def test_bad_port_values_never_accept_a_locked_device(clean_db, port_hex):
    """Malformed hex, invalid UTF-8 and quote payloads fail closed; tables stay intact."""
    _device(clean_db, locks=[(SW1, "gi1/0/7")])
    assert decide(clean_db, "00-1B-0C-00-00-01", port_hex=port_hex) == "wrong-location"
    assert q(clean_db, "SELECT count(*) FROM mab_device_lock")[0][0] == 1


def test_locks_go_with_the_device(clean_db):
    did = _device(clean_db, locks=[(SW1, "gi1/0/7")])
    decide(clean_db, "00-1B-0C-00-00-01", nas=SW2)
    q(clean_db, "DELETE FROM mab_device WHERE id=%s", (did,))
    assert q(clean_db, "SELECT (SELECT count(*) FROM mab_device_lock), (SELECT count(*) FROM mab_lock_violation)")[0] \
        == (0, 0)


def test_lock_table_constraints(clean_db):
    import psycopg2
    did = _device(clean_db)
    for port in ("gi1/0/7\n", " gi1", "x" * 65):
        with pytest.raises(psycopg2.Error):
            q(clean_db, "INSERT INTO mab_device_lock (device_id, nas, port) VALUES (%s, %s, %s)", (did, SW1, port))
    q(clean_db, "INSERT INTO mab_device_lock (device_id, nas, port) VALUES (%s, %s, 'Gi1/0/7')", (did, SW1))
    with pytest.raises(psycopg2.Error):
        q(clean_db, "INSERT INTO mab_device_lock (device_id, nas, port) VALUES (%s, %s, 'gi1/0/7')", (did, SW1))


def test_radius_fr_cannot_touch_lock_tables(clean_db):
    import psycopg2
    for sql in ("SELECT * FROM mab_device_lock", "SELECT * FROM mab_lock_violation",
                "DELETE FROM mab_lock_violation"):
        q(clean_db, "SET ROLE radius_fr")
        try:
            with pytest.raises(psycopg2.Error):
                q(clean_db, sql)
        finally:
            q(clean_db, "RESET ROLE")


# ======================================================================= parsing
def test_parse_locations():
    from radius_admin.views.mab import parse_locations, location_label
    clients = {"sw-core-1": "192.0.2.21", "access-ap": "203.0.113.0/24"}
    locs = parse_locations("192.0.2.10 GigabitEthernet1/0/5\n\n# comment\nsw-core-1\nSW-CORE-1 Gi1/0/1\n"
                           "198.51.100.0/24 *\naccess-ap any\n192.0.2.10 gigabitethernet1/0/5\n", clients)
    assert [location_label(lo) for lo in locs] == [
        "192.0.2.10 GigabitEthernet1/0/5", "192.0.2.21", "192.0.2.21 Gi1/0/1", "198.51.100.0/24", "203.0.113.0/24"]
    assert locs[0] == {"nas": "192.0.2.10/32", "port": "GigabitEthernet1/0/5"}
    assert parse_locations("192.0.2.10 Gi1/0/5;sw-core-1", clients, sep=";")[1]["nas"] == "192.0.2.21/32"
    for bad, msg in (("nosuchswitch", "neither"), ("192.0.2.300", "not a valid address"),
                     ("192.0.2.5/24", "not a valid address"), ("2001:db8::1", "IPv4 only"),
                     ("192.0.2.10 " + "x" * 65, "at most 64"), ("192.0.2.10 a\x07b", "printable")):
        with pytest.raises(ValueError, match=msg):
            parse_locations("192.0.2.1\n" + bad, clients)
    with pytest.raises(ValueError, match="Location 2"):
        parse_locations("192.0.2.1\nnosuchswitch", clients)
    with pytest.raises(ValueError, match="At most 50"):
        parse_locations("\n".join("192.0.2.10 p%d" % i for i in range(51)), clients)


# ======================================================================= console
def test_form_sets_and_replaces_locations(app, browser, superconn, logged_in):
    _client(superconn, name="sw-east", ip=SW1)
    logged_in("operator")
    r = browser.post("/mab/new", {"mac": "00:1b:0c:00:00:01", "vlan": "40", "enabled": "1",
                                  "locations": "sw-east Gi1/0/7\n198.51.100.0/24"}, csrf_page="/mab/new")
    assert r.status_code == 302
    did = q(superconn, "SELECT id FROM mab_device")[0][0]
    assert q(superconn, "SELECT nas::text, port, created_by FROM mab_device_lock ORDER BY nas") == [
        ("192.0.2.10/32", "Gi1/0/7", "operator1"), ("198.51.100.0/24", "", "operator1")]
    ad = q(superconn, "SELECT detail FROM ui.audit_log WHERE action='mab.create'")[0][0]
    assert ad["locations"] == ["192.0.2.10 Gi1/0/7", "198.51.100.0/24"]
    t = browser.text(browser.get("/mab/"))
    assert "sw-east" in t and "Gi1/0/7" in t and "any port" in t
    assert "00-1B-0C-00-00-01" in browser.text(browser.get("/mab/?show=locked"))
    form = browser.text(browser.get("/mab/%d/edit" % did))
    assert "192.0.2.10 Gi1/0/7\n198.51.100.0/24" in form
    # a bad line: nothing saved
    r = browser.post("/mab/%d/edit" % did, {"mac": "00-1B-0C-00-00-01", "vlan": "40", "enabled": "1",
                                            "locations": "sw-east\nsw-west"}, csrf_page="/mab/%d/edit" % did)
    assert r.status_code == 400 and "sw-west is neither" in browser.text(r)
    assert q(superconn, "SELECT count(*) FROM mab_device_lock")[0][0] == 2
    # cleared: any switch again
    r = browser.post("/mab/%d/edit" % did, {"mac": "00-1B-0C-00-00-01", "vlan": "40", "enabled": "1",
                                            "locations": ""}, csrf_page="/mab/%d/edit" % did)
    assert r.status_code == 302 and q(superconn, "SELECT count(*) FROM mab_device_lock")[0][0] == 0
    ad = q(superconn, "SELECT detail FROM ui.audit_log WHERE action='mab.update'")[0][0]
    assert ad["before"]["locations"] == ["192.0.2.10 Gi1/0/7", "198.51.100.0/24"] and ad["after"]["locations"] == []
    assert "Any switch" in browser.text(browser.get("/mab/"))


def test_wrong_location_shown_allowed_and_cleared(app, browser, superconn, logged_in):
    _client(superconn, name="sw-east", ip=SW1)
    _client(superconn, name="sw-west", ip=SW2)
    did = _device(superconn, locks=[(SW1, "gi1/0/7")])
    assert decide(superconn, "00-1B-0C-00-00-01", nas=SW2, port="gi1/0/9") == "wrong-location"
    logged_in("operator")
    t = browser.text(browser.get("/mab/"))
    assert "Wrong location" in t and "sw-west gi1/0/9" in t
    assert "(1)" in browser.text(browser.get("/mab/")).split("Seen at a wrong location")[1][:6]
    assert "00-1B-0C-00-00-01" in browser.text(browser.get("/mab/?show=wrong-location"))
    form = browser.text(browser.get("/mab/%d/edit" % did))
    assert "sw-west" in form and "gi1/0/9" in form and "Also allow this port" in form
    r = browser.post("/mab/%d/edit" % did, {"mac": "00-1B-0C-00-00-01", "vlan": "40", "enabled": "1",
                                            "locations": "192.0.2.10 gi1/0/7", "allow_violation": "1"},
                     csrf_page="/mab/%d/edit" % did)
    assert r.status_code == 302
    assert q(superconn, "SELECT nas::text, port FROM mab_device_lock ORDER BY nas") == [
        ("192.0.2.10/32", "gi1/0/7"), ("192.0.2.11/32", "gi1/0/9")]
    assert q(superconn, "SELECT count(*) FROM mab_lock_violation")[0][0] == 0      # judged on the old list
    assert decide(superconn, "00-1B-0C-00-00-01", nas=SW2, port="gi1/0/9") == "40"
    # clearing the warning keeps the lock
    assert decide(superconn, "00-1B-0C-00-00-01", nas=SW2, port="gi1/0/1") == "wrong-location"
    r = browser.post("/mab/%d/clear-wrong-location" % did, {}, csrf_page="/mab/")
    assert r.status_code == 302
    assert q(superconn, "SELECT (SELECT count(*) FROM mab_lock_violation), (SELECT count(*) FROM mab_device_lock)")[0] \
        == (0, 2)
    ad = q(superconn, "SELECT detail FROM ui.audit_log WHERE action='mab.wrong_location_clear'")[0][0]
    assert ad["nas_ip"] == SW2 and ad["nas_port_id"] == "gi1/0/1"
    assert "Wrong location" not in browser.text(browser.get("/mab/"))


def test_approve_and_lock(app, browser, superconn, logged_in):
    _client(superconn, name="sw-east", ip=SW1)
    q(superconn, "INSERT INTO mab_pending (mac, nas_ip, nas_port_id) VALUES"
                 " ('00-1B-0C-00-00-01', %s, 'gi1/0/7'), ('00-1B-0C-00-00-02', %s, 'gi1/0/8'),"
                 " ('00-1B-0C-00-00-03', %s, NULL), ('00-1B-0C-00-00-04', NULL, NULL)", (SW1, SW1, SW1))
    logged_in("operator")
    t = browser.text(browser.get("/mab/unknown"))
    assert t.count("This switch only") == 3 and t.count("This port only") == 2
    r = browser.post("/mab/unknown/00-1B-0C-00-00-01/approve", {"vlan": "40", "lock": "port"}, csrf_page="/mab/unknown")
    assert r.status_code == 302
    r = browser.post("/mab/unknown/00-1B-0C-00-00-02/approve", {"vlan": "40", "lock": "switch"},
                     csrf_page="/mab/unknown")
    assert r.status_code == 302
    rows = q(superconn, "SELECT d.mac, l.nas::text, l.port FROM mab_device_lock l JOIN mab_device d ON d.id = l.device_id"
                        " ORDER BY d.mac")
    assert rows == [("00-1B-0C-00-00-01", "192.0.2.10/32", "gi1/0/7"), ("00-1B-0C-00-00-02", "192.0.2.10/32", "")]
    ad = q(superconn, "SELECT detail FROM ui.audit_log WHERE action='mab.approve' ORDER BY id")[0][0]
    assert ad["locations"] == ["192.0.2.10 gi1/0/7"]
    # 'port' needs a port, any lock needs a switch, and only listed values count
    for mac, lock in (("00-1B-0C-00-00-03", "port"), ("00-1B-0C-00-00-04", "switch"), ("00-1B-0C-00-00-03", "x")):
        browser.post("/mab/unknown/%s/approve" % mac, {"vlan": "40", "lock": lock}, csrf_page="/mab/unknown")
        assert q(superconn, "SELECT count(*) FROM mab_device WHERE mac=%s", (mac,))[0][0] == 0
    browser.post("/mab/unknown/00-1B-0C-00-00-04/approve", {"vlan": "40", "lock": ""}, csrf_page="/mab/unknown")
    assert q(superconn, "SELECT count(*) FROM mab_device WHERE mac='00-1B-0C-00-00-04'")[0][0] == 1


def test_csv_locations_column(app, browser, superconn, logged_in):
    _client(superconn, name="sw-east", ip=SW1)
    logged_in("operator")
    r = browser.post("/mab/import", {"text": "mac,vlan,description,expires,locations\n"
                                             "00-1B-0C-00-00-01,40,cam,,sw-east Gi1/0/7;198.51.100.0/24\n"
                                             "00-1B-0C-00-00-02,40,cam\n", "mode": "add"}, csrf_page="/mab/import")
    assert r.status_code == 302
    assert q(superconn, "SELECT d.mac, l.nas::text, l.port FROM mab_device_lock l JOIN mab_device d ON d.id = l.device_id"
                        " ORDER BY l.nas") == [("00-1B-0C-00-00-01", "192.0.2.10/32", "Gi1/0/7"),
                                               ("00-1B-0C-00-00-01", "198.51.100.0/24", "")]
    assert q(superconn, "SELECT expires_at FROM mab_device WHERE mac='00-1B-0C-00-00-01'")[0][0] is None
    # update: an empty column keeps the locations, a value replaces them
    r = browser.post("/mab/import", {"text": "00-1B-0C-00-00-01,41,cam,\n00-1B-0C-00-00-02,41,cam,,192.0.2.11\n",
                                     "mode": "upsert"}, csrf_page="/mab/import")
    assert r.status_code == 302
    assert q(superconn, "SELECT count(*) FROM mab_device_lock l JOIN mab_device d ON d.id = l.device_id"
                        " WHERE d.mac='00-1B-0C-00-00-01'")[0][0] == 2
    assert q(superconn, "SELECT l.nas::text FROM mab_device_lock l JOIN mab_device d ON d.id = l.device_id"
                        " WHERE d.mac='00-1B-0C-00-00-02'") == [("192.0.2.11/32",)]
    r = browser.post("/mab/import", {"text": "00-1B-0C-00-00-03,40,cam,,nowhere\n", "mode": "add"},
                     csrf_page="/mab/import")
    assert r.status_code == 400 and "Line 1" in browser.text(r) and "nowhere" in browser.text(r)
    assert q(superconn, "SELECT count(*) FROM mab_device WHERE mac='00-1B-0C-00-00-03'")[0][0] == 0


def test_viewer_sees_locations_but_cannot_change(app, browser, superconn, logged_in):
    did = _device(superconn, locks=[(SW1, "gi1/0/7")])
    decide(superconn, "00-1B-0C-00-00-01", nas=SW2)
    logged_in("viewer")
    t = browser.text(browser.get("/mab/"))
    assert "gi1/0/7" in t and "Wrong location" in t and "Clear warning" not in t
    assert browser.post("/mab/%d/clear-wrong-location" % did, {}, csrf_page="/mab/").status_code == 403
    assert q(superconn, "SELECT count(*) FROM mab_lock_violation")[0][0] == 1


def test_wrong_location_reason_hint():
    from radius_admin import insight
    h = insight.reason_hint("radius-admin: MAB device is locked to other switch ports", "Access-Reject")
    assert h and "locations" in h
