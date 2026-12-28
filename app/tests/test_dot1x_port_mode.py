"""Automatic and manual 802.1X port lists of RADIUS clients (SPEC section 35)."""
import os

import pytest

from conftest import APP_DSN
from test_snmp import q

SQL = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "sql", "108-dot1x-port-mode.sql")
KEY = "Plaintext-Key-0001-abcdef"


def add_client(superconn, name, ip, ports="", mode="auto", switch=True):
    return q(superconn, "INSERT INTO ui.radius_client (name, ipaddr, secret, dot1x_ports, dot1x_ports_mode, is_switch)"
                        " VALUES (%s,%s,%s,%s,%s,%s) RETURNING id", (name, ip, KEY, ports, mode, switch))[0][0]


def add_status(superconn, cid, ports, supported=True):
    q(superconn, "INSERT INTO ui.switch_status (client_id, reachable, dot1x_supported, dot1x_ports)"
                 " VALUES (%s, true, %s, %s)", (cid, supported, ports))


_n = iter(range(1, 10000))


def add_session(superconn, nas, port, age_days=1, stopped=True, porttype="Ethernet"):
    n = next(_n)
    q(superconn, "INSERT INTO radacct (acctsessionid, acctuniqueid, username, nasipaddress, nasportid, nasporttype,"
                 " acctstarttime, acctstoptime) VALUES (%s,%s,'u',%s,%s,%s, now() - make_interval(days => %s),"
                 " CASE WHEN %s THEN now() - make_interval(days => %s) + interval '1 hour' END)",
      ("s%d" % n, "pm%d" % n, nas, port, porttype, age_days, stopped, age_days))


def sync(app, superconn, enabled=True):
    from radius_admin import db, snmp_poller
    q(superconn, "UPDATE ui.snmp_profile SET enabled=%s", (enabled,))
    conn = db.connect(APP_DSN)
    try:
        return snmp_poller.sync_accounting_ports(conn, snmp_poller.load_profile(conn))
    finally:
        conn.close()


def ports(superconn):
    return dict(q(superconn, "SELECT name, dot1x_ports FROM ui.radius_client"))


def test_poll_updates_only_automatic_lists(app, superconn, clean_db, monkeypatch):
    from radius_admin import db, snmp_poller
    add_client(superconn, "sw-auto", "192.0.2.1", "gi1/0/1")
    add_client(superconn, "sw-manual", "192.0.2.2", "gi1/0/1", "manual")
    q(superconn, "UPDATE ui.snmp_profile SET enabled=true")
    st = {"sys_name": "", "sys_descr": "", "uptime_seconds": 1, "dot1x_supported": True, "dot1x_ports": "gi1/0/4-5",
          "dot1x_port_count": 2, "radius_servers": []}

    class NoSession:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    monkeypatch.setattr(snmp_poller, "make_session", lambda profile, key: NoSession())
    monkeypatch.setattr(snmp_poller, "poll_switch", lambda session, host, profile=None: dict(st))
    conn = db.connect(APP_DSN)
    try:
        assert snmp_poller.run_cycle(conn, None, snmp_poller.load_profile(conn)) == (2, 2, 1)
        assert ports(superconn) == {"sw-auto": "gi1/0/4-5", "sw-manual": "gi1/0/1"}
        # "Test one switch" stores its answer the same way
        st["dot1x_ports"] = "gi1/0/4-6"
        q(superconn, "INSERT INTO ui.snmp_test (client_id) SELECT id FROM ui.radius_client")
        assert snmp_poller.run_tests(conn, None, snmp_poller.load_profile(conn)) == 2
    finally:
        conn.close()
    assert ports(superconn) == {"sw-auto": "gi1/0/4-6", "sw-manual": "gi1/0/1"}


def test_mode_changed_during_a_poll_wins(app, superconn, clean_db):
    from radius_admin import db, snmp_poller
    cid = add_client(superconn, "sw1", "192.0.2.1", "gi1/0/1", "manual")
    conn = db.connect(APP_DSN)
    try:    # read as automatic before the operator saved it as manual
        assert snmp_poller.store_ports(conn, {"id": cid, "name": "sw1", "dot1x_ports": "", "dot1x_ports_mode": "auto"},
                                       "gi1/0/9", "snmp") is False
        conn.commit()
    finally:
        conn.close()
    assert ports(superconn) == {"sw1": "gi1/0/1"}


def test_accounting_fills_lists_snmp_does_not(app, superconn, clean_db):
    snmp = add_client(superconn, "sw-snmp", "192.0.2.1", "gi1/0/1-4")
    add_status(superconn, snmp, "gi1/0/1-4")
    nomib = add_client(superconn, "sw-nomib", "192.0.2.2")
    add_status(superconn, nomib, "", supported=False)
    add_client(superconn, "sw-unpolled", "192.0.2.3/32", switch=False)
    add_client(superconn, "sw-manual", "192.0.2.4", "gi1/0/7", "manual")
    add_client(superconn, "sw-quiet", "192.0.2.5", "gi1/0/8")
    add_client(superconn, "net", "198.51.100.0/28")
    for nas in ("192.0.2.1", "192.0.2.2", "192.0.2.4", "198.51.100.3"):
        for p in ("gi1/0/2", "gi1/0/3", "gi1/0/3", "gi1/0/10"):
            add_session(superconn, nas, p)
    add_session(superconn, "192.0.2.2", "gi1/0/20", age_days=40)                    # too old
    add_session(superconn, "192.0.2.2", "gi1/0/21", age_days=40, stopped=False)     # old but still open
    add_session(superconn, "192.0.2.2", "wlan1", porttype="Wireless-802.11")
    add_session(superconn, "192.0.2.2", "not a port; x")
    add_session(superconn, "192.0.2.3", "1/0/5")
    assert sync(app, superconn) == 2
    assert ports(superconn) == {"sw-snmp": "gi1/0/1-4", "sw-nomib": "gi1/0/2-3,gi1/0/10,gi1/0/21",
                                "sw-unpolled": "1/0/5", "sw-manual": "gi1/0/7", "sw-quiet": "gi1/0/8", "net": ""}
    a = q(superconn, "SELECT actor, detail FROM ui.audit_log WHERE action='client.dot1x_ports_auto' ORDER BY id")
    assert len(a) == 2 and a[0][0] == "system:snmp-poller" and a[0][1]["source"] == "accounting"
    assert sync(app, superconn) == 0        # nothing new: no write, no audit entry
    # monitoring turned off: accounting takes over for the polled switch too
    assert sync(app, superconn, enabled=False) == 1
    assert ports(superconn)["sw-snmp"] == "gi1/0/2-3,gi1/0/10"


@pytest.mark.parametrize("name,ok", [("gi1/0/4", True), ("GigabitEthernet1/0/4", True), ("ge-0/0/1.0", True), ("7", True),
                                     ("", False), (None, False), ("uplink", False), ("gi1/0/1,gi1/0/2", False),
                                     ("gi1/0/4\n", False), ("a b1", False), ("x1" * 40, False)])
def test_port_name(name, ok):
    from radius_admin.ports import is_port_name
    assert is_port_name(name) is ok


FORM = {"name": "sw1", "ipaddr": "192.0.2.1", "secret_mode": "keep", "nas_type": "other", "require_ma": "auto",
        "limit_proxy_state": "auto", "enabled": "1", "is_switch": "1"}


def test_form(browser, superconn, logged_in):
    cid = add_client(superconn, "sw1", "192.0.2.1", "gi1/0/1", "manual")
    add_status(superconn, cid, "gi1/0/4-5")
    q(superconn, "UPDATE ui.snmp_profile SET enabled=true")
    logged_in("operator")
    url = "/clients/%d/edit" % cid

    def row():
        return q(superconn, "SELECT dot1x_ports_mode, dot1x_ports FROM ui.radius_client WHERE id=%s", (cid,))[0]
    assert "Differs from the manual list" in browser.text(browser.get(url))
    # back to automatic: what the switch reported is used at once, a submitted list is ignored
    assert browser.post(url, dict(FORM, dot1x_ports_mode="auto", dot1x_ports="gi1/0/9")).status_code == 302
    assert row() == ("auto", "gi1/0/4-5")
    t = browser.text(browser.get(url))
    assert "Differs from" not in t and "Reported by the switch over SNMP" in t
    assert browser.post(url, dict(FORM, dot1x_ports_mode="manual", dot1x_ports="gi1/0/9")).status_code == 302
    assert row() == ("manual", "gi1/0/9")
    assert browser.post(url, dict(FORM, dot1x_ports_mode="never")).status_code == 400
    # new clients start automatic
    t = browser.text(browser.get("/clients/new"))
    assert 'value="auto" checked' in t and "No ports detected" not in t


def test_import(browser, superconn, logged_in):
    from test_client_import import HDR, do_import
    add_client(superconn, "sw-same", "192.0.2.1", "gi1/0/1-2")
    add_client(superconn, "sw-other", "192.0.2.2", "gi1/0/1-2")
    add_client(superconn, "sw-empty", "192.0.2.3", "gi1/0/1-2", "manual")
    logged_in("operator")
    text = HDR + "".join("192.0.2.%d,,%s,none,,%s\n" % r for r in (
        (1, "sw-same", "gi1/0/1,gi1/0/2"), (2, "sw-other", "gi1/0/7"), (3, "sw-empty", ""),
        (4, "sw-new", ""), (5, "sw-list", "gi1/0/3")))
    r, _ = do_import(browser, text)
    t = browser.text(r)
    assert "802.1X ports: automatic → manual" in t and "802.1X ports: manual → automatic" in t
    assert {n: (m, p) for n, m, p in q(superconn, "SELECT name, dot1x_ports_mode, dot1x_ports FROM ui.radius_client")} == {
        "sw-same": ("auto", "gi1/0/1-2"), "sw-other": ("manual", "gi1/0/7"), "sw-empty": ("auto", "gi1/0/1-2"),
        "sw-new": ("auto", ""), "sw-list": ("manual", "gi1/0/3")}


def test_migration_keeps_hand_kept_lists(superconn, clean_db):
    """The step an upgrade runs: a list SNMP reports on becomes automatic, any other stays."""
    for i, (name, lst, switch) in enumerate((("polled", "gi1/0/1", True), ("nomib", "gi1/0/1", True),
                                             ("ap", "gi1/0/1", False), ("empty", "", True)), 1):
        add_client(superconn, name, "192.0.2.%d" % i, lst, switch=switch)
    add_status(superconn, 1, "gi1/0/1-2")
    add_status(superconn, 2, "", supported=False)
    sql = "\n".join(ln for ln in open(SQL, encoding="utf-8").read().splitlines() if not ln.startswith("--"))

    def modes():
        return dict(q(superconn, "SELECT name, dot1x_ports_mode FROM ui.radius_client"))
    try:
        for enabled, polled in ((True, "auto"), (False, "manual")):
            q(superconn, "UPDATE ui.snmp_profile SET enabled=%s", (enabled,))
            q(superconn, "ALTER TABLE ui.radius_client DROP COLUMN dot1x_ports_mode")
            with superconn.cursor() as cur:
                cur.execute(sql)
            assert modes() == {"polled": polled, "nomib": "manual", "ap": "manual", "empty": "auto"}
        # run again (every upgrade does): an operator's choice stays
        q(superconn, "UPDATE ui.radius_client SET dot1x_ports_mode='auto'")
        with superconn.cursor() as cur:
            cur.execute(sql)
        assert set(modes().values()) == {"auto"}
    finally:
        with superconn.cursor() as cur:
            cur.execute(sql)
