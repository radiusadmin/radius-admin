"""Directory page (SPEC section 33): the LDAP connection managed in the portal. Form checks,
storage (password encrypted), the staged `directory` file, the Apply diff (never the password),
the connection test, turning the directory off, audit and roles."""
import io
import json
import os

import pytest

from conftest import stepup
from test_certificates import Pki, pem

IDENTITY = "CN=RADIUS LDAP Bind,OU=Service Accounts,DC=example,DC=net"


@pytest.fixture
def admin(browser, superconn, logged_in):
    u = logged_in("admin")
    stepup(browser, superconn, u)
    return u


def form(**kw):
    f = {"enabled": "1", "transport": "ldaps", "servers": "dc01.example.net\ndc02.example.net:3269",
         "identity": IDENTITY, "password": "Bind-Pass word'1", "base_dn": "dc=example,dc=net",
         "ca_mode": "client_ca", "net_timeout": "2", "res_timeout": "10"}
    f.update(kw)
    return {k: v for k, v in f.items() if v is not None}


def save(browser, data, **kw):
    return browser.post("/directory/save", data, csrf_page="/directory/", **kw)


def row(superconn):
    with superconn.cursor() as cur:
        cur.execute("SELECT enabled, transport, servers, identity, password_enc, base_dn, ca_mode, ca_pem,"
                    " net_timeout, res_timeout, updated_by FROM ui.directory")
        return cur.fetchone()


def audit(superconn, action):
    with superconn.cursor() as cur:
        cur.execute("SELECT success, detail::text FROM ui.audit_log WHERE action = %s ORDER BY id", (action,))
        return cur.fetchall()


def staged(app, browser):
    r = browser.post("/apply/validate", {}, csrf_page="/apply/")
    assert r.status_code == 200
    text, mode = app.fake_helper.staged["directory"]
    assert mode == 0o600
    return json.loads(text)


def test_page_shows_installed_settings_to_every_role(app, browser, logged_in):
    logged_in("viewer")
    t = browser.text(browser.get("/directory/"))
    assert "ldaps://dc01.example.net" in t and IDENTITY in t and "dc=example,dc=net" in t
    assert "does not manage the directory connection yet" in t
    assert "Only admins can change" in t and 'name="servers"' not in t


def test_settings_overview_links_directory(app, browser, logged_in):
    logged_in("admin")
    assert "/directory/" in browser.text(browser.get("/settings/overview"))


def test_form_prefilled_from_installed_file(app, browser, admin):
    t = browser.text(browser.get("/directory/"))
    assert ">dc01.example.net</textarea>" in t
    assert "Bind password:</span> set" in t        # the installed one; never shown


def test_save_needs_admin(app, browser, superconn, logged_in):
    logged_in("operator")
    r = save(browser, form())
    assert r.status_code == 403 and row(superconn) is None


def test_save_needs_stepup(app, browser, superconn, logged_in):
    logged_in("admin")
    with superconn.cursor() as cur:
        cur.execute("UPDATE ui.session SET stepup_at = now() - interval '1 day'")
    for path in ("/directory/save", "/directory/test", "/directory/forget"):
        r = browser.post(path, form(), csrf_page="/directory/")
        assert r.status_code == 302 and "/stepup" in r.headers["Location"]
    assert row(superconn) is None


def test_save_stores_password_encrypted_and_audits_without_it(app, browser, superconn, admin):
    r = save(browser, form())
    assert r.status_code == 302
    enabled, transport, servers, identity, pw_enc, base_dn, ca_mode, ca_pem, nt, rt, by = row(superconn)
    assert enabled and transport == "ldaps" and identity == IDENTITY and base_dn == "dc=example,dc=net"
    assert servers == [{"host": "dc01.example.net", "port": 636}, {"host": "dc02.example.net", "port": 3269}]
    assert ca_mode == "client_ca" and ca_pem is None and (nt, rt) == (2, 10)
    assert b"Bind-Pass" not in bytes(pw_enc)
    ((ok, detail),) = audit(superconn, "directory.save")
    d = json.loads(detail)
    assert ok and d["bind_login_key_updated"] is True and d["servers"] == ["dc01.example.net", "dc02.example.net:3269"]
    assert "Bind-Pass" not in detail
    # an empty password keeps the stored one
    r = save(browser, form(password=""))
    assert r.status_code == 302 and bytes(row(superconn)[4]) == bytes(pw_enc)
    assert json.loads(audit(superconn, "directory.save")[-1][1])["bind_login_key_updated"] is False


def test_staged_file_and_apply_diff_never_show_password(app, browser, superconn, admin):
    save(browser, form(transport="starttls", servers="dc01.example.net\n[2001:db8::5]:3268\n192.0.2.10"))
    t = browser.text(browser.get("/apply/"))
    assert "Directory connection (the bind password is never shown)" in t
    assert "connection: StartTLS" in t and "server 2: 2001:db8::5 port 3268" in t
    assert "server 3: 192.0.2.10 port 389" in t and "bind password: set in the portal" in t
    assert "Bind-Pass" not in t
    doc = staged(app, browser)
    assert doc == {"format": 1, "enabled": True, "transport": "starttls",
                   "servers": [{"host": "dc01.example.net", "port": 389}, {"host": "2001:db8::5", "port": 3268},
                               {"host": "192.0.2.10", "port": 389}],
                   "identity": IDENTITY, "password": "Bind-Pass word'1", "base_dn": "dc=example,dc=net",
                   "ca": {"mode": "client_ca"}, "net_timeout": 2, "res_timeout": 10}
    assert not os.path.exists(os.path.join(app.config["RA"]["staging_dir"], "directory"))
    # applied: the page says so, and a new password alone shows as such on the Apply page
    assert browser.post("/apply/apply", {}, csrf_page="/apply/").status_code == 200
    assert "Managed here" in browser.text(browser.get("/directory/"))
    save(browser, form(transport="starttls", servers="dc01.example.net\n[2001:db8::5]:3268\n192.0.2.10",
                       password="Other-Pass-2"))
    t = browser.text(browser.get("/apply/"))
    assert "(only the bind password changed)" in t and "Other-Pass" not in t
    assert "Waiting for Apply" in browser.text(browser.get("/directory/"))


def test_password_kept_as_installed_when_never_given(app, browser, superconn, admin):
    save(browser, form(password=""))
    assert row(superconn)[4] is None
    doc = staged(app, browser)
    assert "password" not in doc
    assert "bind password: kept as installed" in browser.text(browser.get("/apply/"))


def test_password_required_when_none_is_installed(app, browser, superconn, admin):
    app.fake_helper.ldap_status = dict(app.fake_helper.ldap_status, password_set=False, enabled=False)
    r = save(browser, form(password=""))
    assert r.status_code == 400 and "give the bind password" in browser.text(r) and row(superconn) is None


@pytest.mark.parametrize("field,value,msg", [
    ("servers", "", "at least one directory server"),
    ("servers", "dc01.example.net/x", "not a host name"),
    ("servers", "dc01.example.net:99999", "port must be 1-65535"),
    ("servers", "dc01.example.net\nDC01.example.net", "listed twice"),
    ("servers", "\n".join("dc%02d.example.net" % i for i in range(9)), "at most 8"),
    ("identity", "", "give the bind account"),
    ("identity", "CN=Doe\\, John,DC=example,DC=net", "may not contain"),
    ("identity", "radius bind", "as an account name"),
    ("identity", "EXAMPLE\\radius-bind", "may not contain"),
    ("base_dn", "example.net", "as a DN"),
    ("base_dn", "dc=${x}", "may not contain"),
    ("password", "back\\slash", "backslash"),
    ("transport", "ldap", "choose LDAPS or StartTLS"),
    ("net_timeout", "0", "1-30 seconds"),
    ("res_timeout", "x", "number of seconds"),
    ("ca_mode", "upload", "choose the CA certificate file"),
])
def test_form_checks(app, browser, superconn, admin, field, value, msg):
    r = save(browser, form(**{field: value}))
    assert r.status_code == 400 and msg in browser.text(r), browser.text(r)
    assert row(superconn) is None
    assert audit(superconn, "directory.save")[-1][0] is False


@pytest.mark.parametrize("identity,base_dn,saved", [
    ("radius-bind", "dc=example,dc=net", "radius-bind@example.net"),
    ("radius-bind", "OU=Corp, DC=Example ,DC=net", "radius-bind@example.net"),
    ("radius-bind@corp.example.org", "dc=example,dc=net", "radius-bind@corp.example.org"),
    (IDENTITY, "dc=example,dc=net", IDENTITY),
])
def test_bind_account_forms(app, browser, superconn, admin, identity, base_dn, saved):
    r = save(browser, form(identity=identity, base_dn=base_dn))
    assert r.status_code == 302
    assert row(superconn)[3] == saved
    t = browser.text(browser.get("/directory/"))
    if identity != saved:
        assert "The bind account radius-bind was saved as %s" % saved in t
        assert json.loads(audit(superconn, "directory.save")[-1][1])["identity"] == saved
    else:
        assert "was saved as" not in t


def test_bare_account_needs_dc_parts(app, browser, superconn, admin):
    r = save(browser, form(identity="radius-bind", base_dn="o=example"))
    assert r.status_code == 400 and "needs a search base with DC= parts" in browser.text(r)
    assert row(superconn) is None


def test_connection_test_fills_in_bare_account(app, browser, admin):
    t = browser.text(browser.post("/directory/test", form(identity="radius-bind"), csrf_page="/directory/"))
    req = [q for q in app.fake_helper.requests if q.get("action") == "ldap_test"][-1]
    assert req["directory"]["identity"] == "radius-bind@example.net"
    assert "was tested as" in t and "radius-bind@example.net" in t


def test_hints_name_the_accepted_forms(app, browser, admin):
    t = browser.text(browser.get("/directory/"))
    for s in ("the account name alone", "user@domain", "the full DN", "EXAMPLE\\radius-bind",
              "[2001:db8::10]:636", "Base-64 encoded X.509", "up to 256", "1 to 30 seconds"):
        assert s in t, s


def test_no_unencrypted_option(app, browser, admin):
    t = browser.text(browser.get("/directory/"))
    assert 'value="ldaps"' in t and 'value="starttls"' in t and 'name="transport" value="ldap"' not in t


def test_installed_plain_ldap_is_flagged_and_offered_as_starttls(app, browser, admin):
    app.fake_helper.ldap_status = dict(app.fake_helper.ldap_status, port=389, servers=[
        {"uri": "ldap://dc01.example.net", "scheme": "ldap", "host": "dc01.example.net", "port": 389}])
    t = browser.text(browser.get("/directory/"))
    assert "not encrypted" in t and "StartTLS is preselected" in t
    assert 'name="transport" value="starttls" checked' in t


def test_installed_mixed_schemes_get_one_transport(app, browser, admin):
    app.fake_helper.ldap_status = dict(app.fake_helper.ldap_status, servers=[
        {"uri": "ldaps://dc01.example.net", "scheme": "ldaps", "host": "dc01.example.net", "port": 636},
        {"uri": "ldap://dc02.example.net", "scheme": "ldap", "host": "dc02.example.net", "port": 389}])
    t = browser.text(browser.get("/directory/"))
    assert ">dc01.example.net\ndc02.example.net</textarea>" in t      # both on StartTLS's port 389
    assert 'name="transport" value="starttls" checked' in t


def test_uploaded_ca(app, browser, superconn, admin):
    pki = Pki()
    data = form(ca_mode="upload")
    data["ca_file"] = (io.BytesIO(pem(pki.cert)), "ca.pem")
    r = save(browser, data, content_type="multipart/form-data")
    assert r.status_code == 302
    assert "BEGIN CERTIFICATE" in row(superconn)[7]
    doc = staged(app, browser)
    assert doc["ca"]["mode"] == "upload" and doc["ca"]["pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert "CN=Example Test CA" in browser.text(browser.get("/apply/"))
    # saving again without a file keeps the uploaded CA
    r = save(browser, form(ca_mode="upload"), content_type="multipart/form-data")
    assert r.status_code == 302 and "BEGIN CERTIFICATE" in row(superconn)[7]
    # a leaf certificate is not a CA
    from cryptography.hazmat.primitives.asymmetric import ec
    leaf = pki.issue(ec.generate_private_key(ec.SECP384R1()).public_key())
    data = form(ca_mode="upload")
    data["ca_file"] = (io.BytesIO(pem(leaf)), "leaf.pem")
    r = save(browser, data, content_type="multipart/form-data")
    assert r.status_code == 400 and "not a CA certificate" in browser.text(r)


def test_connection_test_sends_form_and_saves_nothing(app, browser, superconn, admin):
    r = browser.post("/directory/test", form(transport="starttls", servers="dc01.example.net"),
                     csrf_page="/directory/")
    assert r.status_code == 200
    t = browser.text(r)
    assert "directory login OK on 1 of 1 servers" in t and "ldap://dc01.example.net:389" in t
    assert "Nothing was saved or installed" in t
    req = [q for q in app.fake_helper.requests if q.get("action") == "ldap_test"][-1]
    assert req["directory"]["password"] == "Bind-Pass word'1" and req["directory"]["transport"] == "starttls"
    assert row(superconn) is None
    ((ok, detail),) = audit(superconn, "directory.test")
    assert ok and "Bind-Pass" not in detail


def test_connection_test_without_password_uses_stored_or_installed(app, browser, superconn, admin):
    browser.post("/directory/test", form(password=""), csrf_page="/directory/")
    req = [q for q in app.fake_helper.requests if q.get("action") == "ldap_test"][-1]
    assert "password" not in req["directory"]                 # the helper uses the installed one
    save(browser, form())
    browser.post("/directory/test", form(password=""), csrf_page="/directory/")
    req = [q for q in app.fake_helper.requests if q.get("action") == "ldap_test"][-1]
    assert req["directory"]["password"] == "Bind-Pass word'1"


def test_connection_test_shows_refusal(app, browser, admin):
    app.fake_helper.ldap_test = {"ok": False, "message": "the directory refused the bind account or password",
                                 "results": [{"server": "ldaps://dc01.example.net:636", "ok": False, "badcred": True,
                                              "message": "ldap_bind: Invalid credentials (49)"}]}
    t = browser.text(browser.post("/directory/test", form(), csrf_page="/directory/"))
    assert "account or password refused" in t and "Invalid credentials" in t


def test_turn_off_keeps_settings(app, browser, superconn, admin):
    save(browser, form())
    r = save(browser, {"transport": "ldaps"})              # switch off: no other field needed
    assert r.status_code == 302
    enabled, _, servers, identity, pw_enc, *_ = row(superconn)
    assert enabled is False and identity == IDENTITY and pw_enc is not None and len(servers) == 2
    assert staged(app, browser) == {"format": 1, "enabled": False}
    assert "off: directory lookups fail" in browser.text(browser.get("/apply/"))


def test_turn_off_when_never_managed(app, browser, superconn, admin):
    r = save(browser, {"transport": "ldaps"})
    assert r.status_code == 302
    assert row(superconn)[0] is False and row(superconn)[3] == IDENTITY


def test_forget_drops_the_staged_file(app, browser, superconn, admin):
    save(browser, form())
    r = browser.post("/directory/forget", {}, csrf_page="/directory/")
    assert r.status_code == 302 and row(superconn) is None
    browser.post("/apply/validate", {}, csrf_page="/apply/")
    assert "directory" not in app.fake_helper.staged
    assert audit(superconn, "directory.forget")


def test_rollback_before_portal_managed_directory_drops_applied_copy(app, browser, superconn, admin):
    save(browser, form())
    assert browser.post("/apply/apply", {}, csrf_page="/apply/").status_code == 200
    from radius_admin import services
    with app.app_context():
        assert "directory" in services.read_applied(app.config["RA"]["staging_dir"])["providers"]
    bid = app.fake_helper.backups[-1]
    app.fake_helper.fail_next["rollback"] = {"ok": True, "message": "rolled back", "backup_id": "20261023T999999Z",
                                            "certificates_changed": ["ldap_conf"]}
    assert browser.post("/apply/rollback", {"backup_id": bid}, csrf_page="/apply/").status_code == 200
    with app.app_context():
        assert "directory" not in services.read_applied(app.config["RA"]["staging_dir"])["providers"]
