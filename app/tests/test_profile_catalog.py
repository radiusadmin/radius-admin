"""The signed profiles catalog (radius_admin.profile_catalog, SPEC section 32): signature and
format checks, the serial ratchet, what accepting would change, and the precedence of accepted
built-in profiles over the shipped files (vendors.catalog)."""
import copy
import json
import re

import psycopg2
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from conftest import APP_DSN
from radius_admin import profile_catalog as pc
from radius_admin import vendors
from radius_admin.profile_catalog import CatalogError

KEY = ec.generate_private_key(ec.SECP384R1())
PUB = KEY.public_key()
SHIPPED = vendors.shipped_index()["serial"]


def sign(body, key=KEY):
    return key.sign(body, ec.ECDSA(hashes.SHA384()))


def profile(pid="cisco-c1300", **changes):
    p = copy.deepcopy(vendors.builtin(pid)) if pid in vendors.builtin_ids() else \
        dict(copy.deepcopy(vendors.builtin("generic-rfc")), id=pid, label=pid.title())
    p.update(changes)
    return p


def entry(pid="cisco-c1300", revision=2, withdrawn=False, doc=None, **extra):
    return dict({"id": pid, "revision": revision, "withdrawn": withdrawn, "doc": doc or profile(pid)}, **extra)


def body_of(*entries, serial=None, **top):
    cat = dict({"format": 1, "serial": SHIPPED + 1 if serial is None else serial,
                "issued": "2026-12-01T00:00:00Z", "profiles": list(entries)}, **top)
    return json.dumps(cat, sort_keys=True).encode()


def signed(*entries, **kw):
    b = body_of(*entries, **kw)
    return b, sign(b)


# ------------------------------------------------------------------ parse (no database)
def test_a_signed_catalog_parses():
    b, s = signed(entry(), entry("new-ap", revision=1))
    cat = pc.parse(b, s, PUB)
    assert cat["serial"] == SHIPPED + 1 and sorted(cat["profiles"]) == ["cisco-c1300", "new-ap"]
    assert cat["profiles"]["new-ap"]["doc"] == vendors.validate(profile("new-ap"))
    assert cat["profiles"]["cisco-c1300"]["min_radius_admin"] == ""


def test_the_signature_is_checked_before_anything_else():
    b, s = signed(entry())
    with pytest.raises(CatalogError, match="signature"):
        pc.parse(b + b" ", s, PUB)                      # one byte more
    with pytest.raises(CatalogError, match="signature"):
        pc.parse(b, sign(b, ec.generate_private_key(ec.SECP384R1())), PUB)   # another key
    with pytest.raises(CatalogError, match="signature"):
        pc.parse(b"not json", sign(b"x"), PUB)          # not JSON, but the signature fails first
    with pytest.raises(CatalogError, match="no signature"):
        pc.parse(b, b"", PUB)
    with pytest.raises(CatalogError, match="larger"):
        pc.parse(b"x" * (pc.MAX_BODY + 1), s, PUB)


@pytest.mark.parametrize("mutate, message", [
    (lambda c: c.update(format=2), "format"),
    (lambda c: c.update(format=True), "format"),
    (lambda c: c.update(extra=1), "unknown or missing"),
    (lambda c: c.update(serial=0), "serial"),
    (lambda c: c.update(serial="5"), "serial"),
    (lambda c: c.update(issued="yesterday"), "issue time"),
    (lambda c: c["profiles"].append(c["profiles"][0]), "listed twice"),
    (lambda c: c["profiles"][0].update(id="../x"), "valid profile id"),
    (lambda c: c["profiles"][0].update(revision=0), "revision"),
    (lambda c: c["profiles"][0].update(withdrawn="no"), "withdrawn"),
    (lambda c: c["profiles"][0].update(min_radius_admin="0.4"), "min_radius_admin"),
    (lambda c: c["profiles"][0].update(note="x"), "unknown or missing"),
    (lambda c: c["profiles"][0]["doc"].update(id="cisco-iosxe"), "another id"),
    # a document the validator refuses makes the whole catalog invalid
    (lambda c: c["profiles"][0]["doc"]["reply"]["vlan"].append(
        {"attr": "Auth-Type", "op": ":=", "value": "Accept"}), "cannot be set"),
    (lambda c: c["profiles"][0]["doc"]["reply"]["vlan"].append(
        {"attr": "Reply-Message", "op": ":=", "value": "%{exec:/bin/sh}"}), "printable"),
])
def test_invalid_catalogs_are_refused(mutate, message):
    cat = json.loads(body_of(entry(), entry("cisco-iosxe")))
    mutate(cat)
    b = json.dumps(cat).encode()
    with pytest.raises(CatalogError, match=message):
        pc.parse(b, sign(b), PUB)


def test_field_diff():
    a = profile()
    b = copy.deepcopy(a)
    b["coa"]["port"] = 3799
    b["reply"]["admin_full"].append({"attr": "Service-Type", "op": ":=", "value": "Administrative-User"})
    d = dict((k, (x, y)) for k, x, y in pc.field_diff(a, b))
    assert d["coa.port"] == (1700, 3799)
    assert d["reply.admin_full[1].attr"] == (None, "Service-Type")
    assert pc.field_diff(a, copy.deepcopy(a)) == []


def test_load_pubkey(tmp_path):
    p = tmp_path / "k.pem"
    p.write_bytes(PUB.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    assert pc.load_pubkey(str(p)).public_numbers() == PUB.public_numbers()
    with pytest.raises(CatalogError, match="no update signing key"):
        pc.load_pubkey(str(tmp_path / "missing.pem"))
    p256 = ec.generate_private_key(ec.SECP256R1()).public_key()
    p.write_bytes(p256.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    with pytest.raises(CatalogError, match="P-384"):
        pc.load_pubkey(str(p))


# ------------------------------------------------------------------ with the database
@pytest.fixture
def conn(clean_db):
    c = psycopg2.connect(APP_DSN)
    yield c
    c.rollback()
    c.close()


def receive(conn, *entries, **kw):
    b, s = signed(*entries, **kw)
    return pc.receive(b, s, PUB, "download", conn=conn)


def test_receive_keeps_only_a_newer_serial(conn):
    cat, kept, msg = receive(conn, entry())
    assert kept and pc.state(conn)["serial"] == SHIPPED + 1
    # the same catalog again: nothing to do
    assert receive(conn, entry())[1] is False
    # a different catalog with the same serial is refused (it should have had a new serial)
    with pytest.raises(CatalogError, match="different catalog"):
        receive(conn, entry(revision=3))
    # an older serial is ignored: the newer one stays
    _, kept, msg = receive(conn, entry(revision=1), serial=SHIPPED)
    assert not kept and "not newer" in msg and pc.state(conn)["serial"] == SHIPPED + 1


def test_a_catalog_no_newer_than_the_shipped_one_brings_nothing(conn):
    if SHIPPED < 1:
        pytest.skip("no shipped index")
    _, kept, msg = receive(conn, entry(revision=9), serial=SHIPPED)
    assert not kept and "not newer" in msg and pc.state(conn)["serial"] is None
    assert pc.pending(PUB, conn) == (None, [])


def test_changes_and_accept(conn):
    changed = profile()
    changed["coa"]["port"] = 3799
    receive(conn, entry(doc=changed, revision=vendors.shipped_revision("cisco-c1300") + 1),
            entry("cisco-iosxe", revision=vendors.shipped_revision("cisco-iosxe")),     # same revision
            entry("new-ap", revision=1),
            entry("generic-rfc", revision=vendors.shipped_revision("generic-rfc") + 1, withdrawn=True))
    cat, items = pc.pending(PUB, conn, usage={"cisco-c1300": 4})
    kinds = {i["id"]: i["kind"] for i in items}
    assert kinds == {"cisco-c1300": "changed", "cisco-iosxe": "unchanged", "new-ap": "new", "generic-rfc": "withdrawn"}
    c1300 = next(i for i in items if i["id"] == "cisco-c1300")
    assert c1300["clients"] == 4 and ("coa.port", 1700, 3799) in c1300["diff"]

    # nothing is used before an admin accepts
    assert vendors.catalog(conn)["cisco-c1300"]["coa"]["port"] == 1700
    assert "new-ap" not in vendors.catalog(conn)

    with pytest.raises(CatalogError, match="changed since"):
        pc.accept(PUB, cat["serial"] + 1, "admin", conn=conn)
    applied = pc.accept(PUB, cat["serial"], "admin", conn=conn)
    assert sorted(i["id"] for i in applied) == ["cisco-c1300", "generic-rfc", "new-ap"]
    st = pc.state(conn)
    assert st["accepted_serial"] == cat["serial"] and st["accepted_by"] == "admin"

    cat2 = vendors.catalog(conn)
    assert cat2["cisco-c1300"]["coa"]["port"] == 3799
    assert vendors.is_builtin("new-ap", cat2) and not vendors.is_builtin("new-ap")
    assert cat2.withdrawn == {"generic-rfc"}
    ids = [c[0] for c in vendors.choices(cat2)]
    assert "generic-rfc" not in ids and "new-ap" in ids
    assert "generic-rfc" in [c[0] for c in vendors.choices(cat2, keep="generic-rfc")]
    assert ("new-ap", "New-Ap", "unverified") in vendors.choices(cat2)   # built in: no "(custom)"
    # accepted: nothing pending any more, and accepting again is refused
    assert pc.pending(PUB, conn) == (None, [])
    with pytest.raises(CatalogError, match="no newer"):
        pc.accept(PUB, cat["serial"], "admin", conn=conn)


def test_a_custom_profile_with_the_same_id_is_not_replaced(conn):
    with conn.cursor() as cur:
        cur.execute("INSERT INTO ui.vendor_profile (id, doc) VALUES ('lab-ap', %s)",
                    (json.dumps(dict(profile("lab-ap"), status="unverified")),))
    receive(conn, entry("lab-ap", revision=1))
    cat, items = pc.pending(PUB, conn)
    assert items[0]["kind"] == "conflict"
    assert pc.accept(PUB, cat["serial"], "admin", conn=conn) == []
    assert not vendors.is_builtin("lab-ap", vendors.catalog(conn))


def test_min_radius_admin_skips_a_profile_on_older_releases(conn):
    receive(conn, entry("new-ap", revision=1, min_radius_admin="9.0.0"))
    _, items = pc.pending(PUB, conn, installed_version="0.3.2")
    assert items[0]["kind"] == "skipped" and "9.0.0" in items[0]["reason"]
    _, items = pc.pending(PUB, conn, installed_version="9.1.0")
    assert items[0]["kind"] == "new"


def test_a_shipped_higher_revision_wins_over_a_stored_copy(conn, monkeypatch):
    changed = profile()
    changed["coa"]["port"] = 3799
    receive(conn, entry(doc=changed, revision=vendors.shipped_revision("cisco-c1300") + 1))
    pc.accept(PUB, SHIPPED + 1, "admin", conn=conn)
    assert vendors.catalog(conn)["cisco-c1300"]["coa"]["port"] == 3799
    # a package upgrade ships revision +5 of the file: the shipped file is used again
    rev = vendors.shipped_revision("cisco-c1300")
    monkeypatch.setattr(vendors, "shipped_revision", lambda pid: rev + 5)
    assert vendors.catalog(conn)["cisco-c1300"]["coa"]["port"] == 1700


def test_a_stored_row_that_no_longer_validates_is_ignored(conn):
    with conn.cursor() as cur:
        cur.execute("INSERT INTO ui.vendor_profile_builtin (id, revision, doc, catalog_serial)"
                    " VALUES ('cisco-c1300', 99, %s, 1)", (json.dumps({"id": "cisco-c1300", "format": 1}),))
    assert vendors.catalog(conn)["cisco-c1300"] == vendors.builtin("cisco-c1300")


def test_the_kept_catalog_is_verified_again(conn):
    receive(conn, entry())
    with pytest.raises(CatalogError, match="signature"):
        pc.pending(ec.generate_private_key(ec.SECP384R1()).public_key(), conn)


# ------------------------------------------------------------------ withdrawn profiles in the portal
def _withdraw_generic(superconn):
    doc = json.dumps(vendors.builtin("generic-rfc"), sort_keys=True)
    with superconn.cursor() as cur:
        cur.execute("INSERT INTO ui.vendor_profile_builtin (id, revision, withdrawn, doc, catalog_serial)"
                    " VALUES ('generic-rfc', %s, true, %s, 99)", (vendors.shipped_revision("generic-rfc") + 1, doc))


def test_a_withdrawn_profile_stays_only_where_it_is_used(app, browser, superconn, logged_in):
    import re
    from test_operations import q
    logged_in("operator")
    r = browser.post("/clients/new", {"name": "ap-1", "ipaddr": "192.0.2.31", "secret_mode": "set",
                                      "secret": "Plaintext-Key-0031-abcdef", "vendor_profile": "generic-rfc",
                                      "enabled": "1"}, csrf_page="/clients/new")
    assert r.status_code in (200, 302)
    cid = q(superconn, "SELECT id FROM ui.radius_client WHERE name = 'ap-1'")[0][0]
    _withdraw_generic(superconn)
    # not offered for a new client, and refused when posted anyway
    assert 'value="generic-rfc"' not in browser.text(browser.get("/clients/new"))
    r = browser.post("/clients/new", {"name": "ap-2", "ipaddr": "192.0.2.32", "secret_mode": "generate",
                                      "vendor_profile": "generic-rfc", "enabled": "1"}, csrf_page="/clients/new")
    assert "Choose a device profile from the list." in browser.text(r)
    # the client that uses it keeps it, and can be saved unchanged
    t = browser.text(browser.get("/clients/%d/edit" % cid))
    assert re.search(r'<option value="generic-rfc" selected', t)
    r = browser.post("/clients/%d/edit" % cid, {"name": "ap-1", "ipaddr": "192.0.2.31", "secret_mode": "keep",
                                                 "vendor_profile": "generic-rfc", "enabled": "1",
                                                 "description": "still here"}, csrf_page="/clients/%d/edit" % cid)
    assert r.status_code == 302, browser.text(r)[:2000]
    # the profile list still shows it
    assert "Generic (RFC standard attributes)" in browser.text(browser.get("/profiles/"))


def test_a_withdrawn_profile_cannot_become_the_default(app, browser, superconn, logged_in):
    logged_in("admin")
    assert 'value="generic-rfc"' in browser.text(browser.get("/settings"))
    _withdraw_generic(superconn)
    assert 'value="generic-rfc"' not in browser.text(browser.get("/settings"))
    r = browser.post("/settings", {"admin_subnet": "192.0.2.0/24", "default_vendor_profile": "generic-rfc",
                                   "banner_text": "This system is for authorized use only. Testing."})
    assert r.status_code == 400 and "Choose a device profile from the list." in browser.text(r)


# ------------------------------------------------------------------ download (update check service)
@pytest.fixture
def fetch(conn, tmp_path, monkeypatch):
    """check_profiles with GitHub replaced: returns (run, served, urls)."""
    import datetime
    from radius_admin import updater
    pub = tmp_path / "update-signing.pem"
    pub.write_bytes(PUB.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    cfg = {"update_repo": "example/radius-admin", "update_pubkey": str(pub)}
    served, urls = {}, []

    def http_get(url, limit, accept="application/json", dest=None, digest=None):
        urls.append(url)
        if url not in served:
            raise updater.UpdateError("GitHub answered 404 Not Found")
        assert len(served[url]) <= limit
        return served[url]
    monkeypatch.setattr(updater, "http_get", http_get)

    def serve(*entries, key=KEY, **kw):
        b = body_of(*entries, **kw)
        s = sign(b, key)
        base = "https://github.com/example/radius-admin/releases/download/profiles-catalog/"
        served.update({base + "vendor-profiles-catalog.json": b, base + "vendor-profiles-catalog.json.sig": s})

    t0 = datetime.datetime(2026, 12, 1, 12, tzinfo=datetime.timezone.utc)

    def run(hours=0):
        return updater.check_profiles(cfg, conn, utcnow=t0 + datetime.timedelta(hours=hours))
    return run, serve, urls


def _mode(conn, mode):
    with conn.cursor() as cur:
        cur.execute("INSERT INTO ui.setting (key, value) VALUES ('update_mode', %s)"
                    " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", (mode,))


def _audit(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT success, detail FROM ui.audit_log WHERE action = 'profile.catalog_check' ORDER BY id")
        return cur.fetchall()


def test_download_once_a_day_while_update_checks_are_on(fetch, conn):
    run, serve, urls = fetch
    _mode(conn, "notify")
    serve(entry())
    assert "received" in run() and pc.state(conn)["serial"] == SHIPPED + 1
    assert pc.state(conn)["source"] == "download" and pc.state(conn)["check_ok"] is True
    assert _audit(conn)[-1] == (True, {"serial": SHIPPED + 1, "issued": "2026-12-01T00:00:00Z", "requested": False})
    n = len(urls)
    assert "less than a day" in run(hours=5) and len(urls) == n
    assert "already on this server" in run(hours=24) and len(urls) == n + 2
    # nothing is used before an admin accepts
    assert vendors.catalog(conn)["cisco-c1300"] == vendors.builtin("cisco-c1300")


def test_off_means_no_download_unless_an_admin_asks(fetch, conn):
    run, serve, urls = fetch
    _mode(conn, "off")
    serve(entry())
    assert "off" in run() and urls == []
    import datetime
    pc.request_check(conn=conn, now=datetime.datetime(2026, 12, 1, 12, 30, tzinfo=datetime.timezone.utc))
    assert "received" in run(hours=1) and urls
    assert _audit(conn)[-1][1]["requested"] is True
    # the request was answered: no second download
    n = len(urls)
    assert "off" in run(hours=2) and len(urls) == n


def test_a_failed_download_is_recorded(fetch, conn):
    run, serve, urls = fetch
    _mode(conn, "notify")
    assert "check failed" in run()
    st = pc.state(conn)
    assert st["check_ok"] is False and "404" in st["check_error"] and st["serial"] is None
    assert _audit(conn)[-1][0] is False
    # a catalog signed with another key is refused and not kept
    serve(entry(), key=ec.generate_private_key(ec.SECP384R1()))
    assert "signature" in run(hours=25)
    assert pc.state(conn)["serial"] is None and "signature" in pc.state(conn)["check_error"]


# ------------------------------------------------------------------ Device profiles page (admins)
@pytest.fixture
def portal(app, tmp_path, superconn):
    pub = tmp_path / "update-signing.pem"
    pub.write_bytes(PUB.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    app.config["RA"]["update_pubkey"] = str(pub)

    def keep(*entries, **kw):
        """A catalog as if the update check had downloaded it."""
        b, s = signed(*entries, **kw)
        c = psycopg2.connect(APP_DSN)
        try:
            pc.receive(b, s, PUB, "download", conn=c)
            c.commit()
        finally:
            c.close()
    return keep


def _changed_c1300(port=3799):
    p = profile()
    p["coa"]["port"] = port
    return entry(doc=p, revision=vendors.shipped_revision("cisco-c1300") + 1)


def _acts(superconn, action):
    with superconn.cursor() as cur:
        cur.execute("SELECT success, object_id, detail FROM ui.audit_log WHERE action = %s ORDER BY id", (action,))
        return cur.fetchall()


def test_profile_list_shows_the_catalog_panel_to_admins_only(app, browser, superconn, logged_in, portal):
    logged_in("viewer", username="v1")
    assert "Profile updates" not in browser.text(browser.get("/profiles/"))
    assert browser.get("/profiles/catalog").status_code == 403
    browser.post("/logout", {}, csrf_page="/profiles/")
    logged_in("admin")
    t = browser.text(browser.get("/profiles/"))
    assert "Built-in profiles are up to date (catalog %d)" % SHIPPED in t and "Not checked yet" in t
    portal(_changed_c1300(), entry("new-ap", revision=1))
    t = browser.text(browser.get("/profiles/"))
    assert "Catalog %d updates 2 built-in profiles" % (SHIPPED + 1) in t and "Review and accept" in t


def test_check_now_starts_the_update_check(app, browser, superconn, logged_in, portal):
    logged_in("admin")
    r = browser.post("/profiles/catalog/check", {}, csrf_page="/profiles/")
    assert r.status_code == 302
    assert any(c.get("action") == "update_check" for c in app.fake_helper.requests)
    assert _acts(superconn, "profile.catalog_request")[-1][0] is True
    with superconn.cursor() as cur:
        cur.execute("SELECT requested_at IS NOT NULL FROM ui.profile_catalog")
        assert cur.fetchone() == (True,)
    # the page shows a spinner and asks the status URL instead of telling the admin to reload
    t = browser.text(browser.get("/profiles/"))
    assert 'data-live="/profiles/catalog/status"' in t and "Checking…" in t and "Reload this page" not in t.split("data-live-timeout")[0]
    assert re.search(r'class="live-status [^"]*live-silent[^"]*" role="status" data-live="/profiles/catalog/status"', t)
    assert browser.get("/profiles/catalog/status").get_json() == {"done": False,
                                                                   "message": "Checking for profile updates…"}
    # the update check records its result: done, and the page shows it
    with superconn.cursor() as cur:
        cur.execute("UPDATE ui.profile_catalog SET checked_at = now(), check_ok = true")
    assert browser.get("/profiles/catalog/status").get_json()["done"] is True
    t = browser.text(browser.get("/profiles/"))
    assert "data-live=" not in t and "Last checked" in t
    # a request that got no answer within five minutes is reported, not spun forever
    with superconn.cursor() as cur:
        cur.execute("UPDATE ui.profile_catalog SET requested_at = now() - interval '6 minutes', checked_at = NULL")
    assert browser.get("/profiles/catalog/status").get_json()["done"] is True
    assert "did not finish within five minutes" in browser.text(browser.get("/profiles/"))


def test_review_and_accept(app, browser, superconn, logged_in, portal):
    from test_operations import _client
    cid = _client(superconn, "sw1", "192.0.2.10")
    portal(_changed_c1300(), entry("new-ap", revision=1),
           entry("generic-rfc", revision=vendors.shipped_revision("generic-rfc") + 1, withdrawn=True))
    logged_in("admin")
    t = browser.text(browser.get("/profiles/catalog"))
    assert "Catalog %d" % (SHIPPED + 1) in t and ">New<" in t and ">Changed<" in t and ">Withdrawn<" in t
    assert "coa.port" in t and "3799" in t and "Accepting updates 3 profiles" in t
    assert "1 client" in t          # sw1 uses the default, cisco-c1300
    # nothing changed yet
    assert "new-ap" not in browser.text(browser.get("/clients/%d/edit" % cid))
    r = browser.post("/profiles/catalog/accept", {"serial": str(SHIPPED + 1)}, csrf_page="/profiles/catalog")
    assert r.status_code == 302, browser.text(r)[:2000]
    t = browser.text(browser.get("/profiles/"))
    assert "Apply changes" in t and "up to date (catalog %d)" % (SHIPPED + 1) in t
    assert "Withdrawn" in t and "New-Ap" in t
    ok, oid, detail = _acts(superconn, "profile.catalog_accept")[-1]
    assert ok and oid == str(SHIPPED + 1)
    assert detail["profiles"]["cisco-c1300"]["kind"] == "changed" and detail["profiles"]["new-ap"]["kind"] == "new"
    # the new profile is a built-in one: offered to clients, read-only, not deletable
    assert 'value="new-ap"' in browser.text(browser.get("/clients/%d/edit" % cid))
    t = browser.text(browser.get("/profiles/new-ap"))
    assert "Built-in" in t or "built-in" in t
    assert browser.post("/profiles/new-ap/delete", {}, csrf_page="/profiles/").status_code == 404
    # a second accept of the same serial is refused
    r = browser.post("/profiles/catalog/accept", {"serial": str(SHIPPED + 1)}, csrf_page="/profiles/catalog")
    assert r.status_code == 302 and _acts(superconn, "profile.catalog_accept")[-1][0] is False


def test_accept_needs_a_current_stepup(app, browser, superconn, logged_in, portal):
    portal(_changed_c1300())
    logged_in("admin")
    with superconn.cursor() as cur:
        cur.execute("UPDATE ui.session SET stepup_at = now() - interval '1 day'")
    r = browser.post("/profiles/catalog/accept", {"serial": str(SHIPPED + 1)}, csrf_page="/profiles/catalog")
    assert r.status_code == 401 and "Confirm it" in browser.text(r)
    assert vendors.catalog(psycopg2.connect(APP_DSN))["cisco-c1300"]["coa"]["port"] == 1700


def test_import_a_signed_catalog(app, browser, superconn, logged_in, portal):
    import io
    from conftest import BASE_URL, ORIGIN
    logged_in("admin")
    b, s = signed(entry("new-ap", revision=1))

    def up(body, sig):
        tok = browser.csrf_from("/profiles/catalog/import")
        return browser.c.post("/profiles/catalog/import", base_url=BASE_URL, content_type="multipart/form-data",
                              headers={"Origin": ORIGIN, "X-Real-IP": browser.ip},
                              data={"csrf_token": tok, "catalog": (io.BytesIO(body), "c.json"),
                                    "signature": (io.BytesIO(sig), "c.json.sig")})
    r = up(b, sign(b, ec.generate_private_key(ec.SECP384R1())))
    assert r.status_code == 400 and "signature is not valid" in r.get_data(as_text=True)
    assert _acts(superconn, "profile.catalog_import")[-1][0] is False
    r = up(b, s)
    assert r.status_code == 302
    assert pc.state(psycopg2.connect(APP_DSN))["source"] == "import"
    assert "New-Ap" in browser.text(browser.get("/profiles/catalog"))
    assert _acts(superconn, "profile.catalog_import")[-1][2]["kept"] is True


def test_check_progress():
    import datetime
    t = datetime.datetime(2026, 12, 2, 9, tzinfo=datetime.timezone.utc)
    m = datetime.timedelta(minutes=1)
    assert pc.check_progress({"requested_at": None, "checked_at": None}, t) == ""
    assert pc.check_progress({"requested_at": t, "checked_at": None}, t + m) == "running"
    assert pc.check_progress({"requested_at": t, "checked_at": t - m}, t + m) == "running"
    assert pc.check_progress({"requested_at": t, "checked_at": t + m}, t + 2 * m) == ""
    assert pc.check_progress({"requested_at": t, "checked_at": None}, t + 6 * m) == "stalled"
    assert pc.check_progress({"requested_at": t, "checked_at": None}, t + 61 * m) == ""
