"""Directory (LDAP) settings managed in the portal (SPEC section 33): the staged `directory` file,
its checks, the rewrite of the live mods-available/ldap, the directory login test before anything
is installed, apply with backup and rollback, and the read-only ldap_status and ldap_test actions.
Uses the fake services of test_helper.py and a fake ldapwhoami; certificates are throwaway ones.
Run as root."""
import json
import os
import shutil

import pytest

from test_helper import _write, env  # noqa: F401  (fixture)
from test_helper_certs import Pki

HERE = os.path.dirname(os.path.abspath(__file__))
SHIPPED_LDAP = os.path.normpath(os.path.join(HERE, "..", "..", "freeradius", "mods-available", "ldap"))

IDENTITY = "CN=RADIUS LDAP Bind,OU=Service Accounts,DC=example,DC=net"

# fake ldapwhoami: logs its arguments and TLS environment; the password file decides the answer,
# a host named down*.example.net cannot be reached
FAKE_LDAPWHOAMI = r"""#!/bin/sh
log="__ROOT__/ldapwhoami.log"
pwf=""; uri=""; prev=""
for a in "$@"; do
  case "$prev" in -y) pwf="$a";; -H) uri="$a";; esac
  prev="$a"
done
echo "args: $* | CACERT=$LDAPTLS_CACERT CACERTDIR=$LDAPTLS_CACERTDIR REQCERT=$LDAPTLS_REQCERT" >> "$log"
[ -n "$LDAPTLS_CACERT" ] && cat "$LDAPTLS_CACERT" > "__ROOT__/ldap-test-ca.pem"
case "$uri" in *down*) echo "ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)"; exit 255;; esac
pw=$(cat "$pwf")
if [ "$pw" = "Good'Pass word" ] || [ "$pw" = "live-pass" ]; then echo "u:EXAMPLE\\radius-bind"; exit 0; fi
echo "ldap_bind: Invalid credentials (49)"; echo "        additional info: 80090308: LdapErr: data 52e"; exit 49
"""

FAKE_SYSTEMCTL_DIR = r"""#!/bin/sh
st="__ROOT__/svc"
echo "systemctl $*" >> "__ROOT__/systemctl.log"
case "$1" in
  restart)
    if grep -q "failstart.example.net" "__RADDB__/mods-available/ldap" 2>/dev/null; then
      echo inactive > "$st"; exit 1
    fi
    echo active > "$st"; exit 0;;
  is-active) [ "$(cat "$st" 2>/dev/null)" = active ]; exit $?;;
esac
exit 1
"""

# fake radiusd -XC: the candidate CA must be in the copy, and the copy's mods-available/ldap is
# saved so a test can see that validation used the candidate
FAKE_RADIUSD_DIR = r"""#!/bin/sh
if [ "$1" = "-v" ]; then echo "radiusd: FreeRADIUS Version 3.2.10 (fake)"; exit 0; fi
dir=""
while [ $# -gt 0 ]; do case "$1" in -d) dir="$2"; shift;; esac; shift; done
cp "$dir/mods-available/ldap" "__ROOT__/checked-ldap"
if grep -q "site/ldap-ca.pem" "$dir/mods-available/ldap" && [ ! -f "$dir/certs/site/ldap-ca.pem" ]; then
  echo "Unable to check file ldap-ca.pem"; exit 1
fi
echo "Configuration appears to be OK"
exit 0
"""


@pytest.fixture
def denv(env):  # noqa: F811
    root = env.root
    bindir = os.path.join(root, "bin")
    for name, text in (("ldapwhoami", FAKE_LDAPWHOAMI), ("systemctl", FAKE_SYSTEMCTL_DIR),
                       ("radiusd", FAKE_RADIUSD_DIR)):
        _write(os.path.join(bindir, name), text.replace("__ROOT__", root).replace("__RADDB__", env.raddb))
    live = open(SHIPPED_LDAP).read().replace("password = 'REDACTED'", "password = 'live-pass'")
    env.ldap = os.path.join(env.raddb, "mods-available", "ldap")
    _write(env.ldap, live, 0o640)
    os.chown(env.ldap, 0, env.freerad.pw_gid)
    site = os.path.join(env.raddb, "certs", "site")
    os.makedirs(site, 0o750)
    env.pki = Pki(os.path.join(root, "pki"))
    _write(os.path.join(site, "ca.pem"), env.pki.ca, 0o640)
    with open(env.conf, "a") as fh:
        fh.write("ldapwhoami_bundled = %s/none\nldapwhoami = %s/ldapwhoami\nldap_system_ca_dir = %s/ssl-certs\n"
                 % (bindir, bindir, root))
    env.stage()
    return env


def doc(**kw):
    d = {"format": 1, "enabled": True, "transport": "ldaps",
         "servers": [{"host": "dc01.example.net", "port": 636}, {"host": "dc02.example.net", "port": 636}],
         "identity": IDENTITY, "password": "Good'Pass word", "base_dn": "dc=example,dc=net",
         "ca": {"mode": "client_ca"}, "net_timeout": 2, "res_timeout": 10}
    d.update(kw)
    return {k: v for k, v in d.items() if v is not None}


def stage_dir(env, d):
    p = os.path.join(env.staging, "directory")
    if os.path.lexists(p):
        os.unlink(p)
    with open(p, "w") as fh:
        fh.write(json.dumps(d))
    os.chown(p, env.stager.pw_uid, env.stager.pw_gid)
    os.chmod(p, 0o600)


def read(p):
    with open(p) as fh:
        return fh.read()


def section(text, header):
    """The lines of a top-level section, for checks that must not see the other one."""
    out, on = [], False
    for ln in text.split("\n"):
        if ln.rstrip() == header + " {":
            on = True
        elif on and ln == "}":
            break
        elif on:
            out.append(ln)
    return "\n".join(out)


def whoami_log(env):
    p = os.path.join(env.root, "ldapwhoami.log")
    return read(p) if os.path.exists(p) else ""


# ------------------------------------------------------------------------------ status / test

def test_ldap_status_reads_live_file_without_password(denv):
    r = denv.call({"action": "ldap_status"})
    assert r["ok"] and r["configured"] and r["enabled"] and r["tool"]
    assert r["servers"] == [{"uri": "ldaps://dc01.example.net", "scheme": "ldaps", "host": "dc01.example.net",
                             "port": 636}]
    assert r["identity"] == IDENTITY and r["base_dn"] == "dc=example,dc=net" and r["password_set"] is True
    assert r["start_tls"] is False and r["ca"]["mode"] == "client_ca"
    assert r["ca"]["certs"][0]["subject"] == "CN=Example Test CA"
    assert r["net_timeout"] == 1 and r["res_timeout"] == 10
    assert "live-pass" not in json.dumps(r)


def test_ldap_status_directory_off(denv):
    stage_dir(denv, {"format": 1, "enabled": False})
    assert denv.call({"action": "apply"})["ok"]
    r = denv.call({"action": "ldap_status"})
    assert r["enabled"] is False and r["servers"] == [] and r["password_set"] is False


def test_ldap_test_reports_each_server(denv):
    d = doc(servers=[{"host": "down1.example.net", "port": 636}, {"host": "dc01.example.net", "port": 3269}])
    r = denv.call({"action": "ldap_test", "directory": d})
    assert r["ok"], r
    assert [x["ok"] for x in r["results"]] == [False, True]
    assert r["results"][1]["server"] == "ldaps://dc01.example.net:3269"
    assert "1 of 2 servers" in r["message"] and "Can't contact" in r["message"]
    log = whoami_log(denv)
    assert "-H ldaps://dc01.example.net:3269 -D %s" % IDENTITY in log and "REQCERT=demand" in log
    assert "CACERT=%s/certs/site/ca.pem" % denv.raddb in log
    assert "-ZZ" not in log and "Good'Pass" not in log        # the password goes in a file
    assert not [n for n in os.listdir(os.path.join(denv.work)) if n.startswith("ldap-test-")]


def test_ldap_test_starttls_and_system_ca(denv):
    d = doc(transport="starttls", servers=[{"host": "192.0.2.10", "port": 389}], ca={"mode": "system"})
    r = denv.call({"action": "ldap_test", "directory": d})
    assert r["ok"], r
    log = whoami_log(denv)
    assert "-ZZ" in log and "-H ldap://192.0.2.10:389" in log and "CACERTDIR=%s/ssl-certs" % denv.root in log


def test_ldap_test_wrong_password(denv):
    r = denv.call({"action": "ldap_test", "directory": doc(password="wrong")})
    assert r["ok"] is False and "refused the bind account or password" in r["message"]
    assert all(x["badcred"] for x in r["results"])


def test_ldap_test_keeps_live_password(denv):
    r = denv.call({"action": "ldap_test", "directory": doc(password=None)})
    assert r["ok"], r


def test_ldap_test_uploaded_ca(denv):
    r = denv.call({"action": "ldap_test", "directory": doc(ca={"mode": "upload", "pem": denv.pki.ca})})
    assert r["ok"], r
    assert read(os.path.join(denv.root, "ldap-test-ca.pem")).strip() == denv.pki.ca.strip()


def test_ldap_test_needs_tool(denv):
    os.unlink(os.path.join(denv.root, "bin", "ldapwhoami"))
    r = denv.call({"action": "ldap_test", "directory": doc()})
    assert r["ok"] is False and "ldapwhoami is not installed" in r["message"]


@pytest.mark.parametrize("change,why", [
    ({"transport": "ldap"}, "transport must be ldaps or starttls"),
    ({"servers": []}, "1 to 8 servers"),
    ({"servers": [{"host": "dc01.example.net/x", "port": 636}]}, "not a host name"),
    ({"servers": [{"host": "dc01.example.net", "port": 0}]}, "port 1-65535"),
    ({"servers": [{"host": "dc01.example.net", "port": "636"}]}, "port 1-65535"),
    ({"servers": [{"host": "a.example.net", "port": 636}, {"host": "A.example.net", "port": 636}]}, "listed twice"),
    ({"identity": "CN=x${y}"}, "identity may not contain"),
    ({"identity": "CN=Doe\\, John,DC=example,DC=net"}, "identity may not contain"),
    ({"base_dn": "example.net"}, "must be a DN"),
    ({"password": "back\\slash"}, "without backslashes"),
    ({"password": "new\nline"}, "without backslashes"),
    ({"ca": {"mode": "upload"}}, "ca must be"),
    ({"ca": {"mode": "file", "path": "/etc/shadow"}}, "ca must be"),
    ({"net_timeout": 0}, "net_timeout must be"),
    ({"res_timeout": 500}, "res_timeout must be"),
    ({"extra": 1}, "unknown key"),
])
def test_ldap_test_strict_document(denv, change, why):
    r = denv.call({"action": "ldap_test", "directory": doc(**change)})
    assert r["ok"] is False and why in r["message"], r
    assert whoami_log(denv) == ""


def test_ldap_test_refuses_non_ca_upload(denv):
    _, leaf = denv.pki.make("leaf", "/CN=dc01.example.net", san="DNS:dc01.example.net")
    r = denv.call({"action": "ldap_test", "directory": doc(ca={"mode": "upload", "pem": leaf})})
    assert r["ok"] is False and "not a CA certificate" in r["message"]


# ------------------------------------------------------------------------------ validate / apply

def test_validate_uses_candidate_and_changes_nothing(denv):
    before = read(denv.ldap)
    stage_dir(denv, doc())
    r = denv.call({"action": "validate"})
    assert r["ok"], r
    assert r["certificates_changed"] == ["ldap_conf"]
    assert "directory login OK on 2 of 2 servers" in r["message"] and r["directory_sha256"]
    checked = read(os.path.join(denv.root, "checked-ldap"))
    assert "server = 'ldaps://dc02.example.net:636'" in checked
    assert read(denv.ldap) == before


def test_apply_rewrites_both_sections_and_rollback_restores(denv):
    before = read(denv.ldap)
    stage_dir(denv, doc(transport="starttls", servers=[{"host": "dc01.example.net", "port": 389},
                                                       {"host": "2001:db8::5", "port": 389}],
                        ca={"mode": "upload", "pem": denv.pki.ca}, net_timeout=3, res_timeout=20))
    r = denv.call({"action": "apply"})
    assert r["ok"], r
    assert sorted(r["certificates_changed"]) == ["ldap_ca", "ldap_conf"]
    assert "directory login OK" in r["message"]
    text = read(denv.ldap)
    st = os.stat(denv.ldap)
    assert (st.st_uid, st.st_gid, st.st_mode & 0o777) == (0, denv.freerad.pw_gid, 0o640)
    main, user = section(text, "ldap"), section(text, "ldap ldap_user")
    for s in (main, user):
        assert "\tserver = 'ldap://dc01.example.net:389'\n\tserver = 'ldap://[2001:db8::5]:389'" in s
        assert "net_timeout = 3" in s and "res_timeout = 20" in s and "srv_timelimit = 3" in s
    assert "password = 'Good\\'Pass word'" in main and "port = 389" in main
    assert "start_tls = yes" in main and "ca_file = ${certdir}/site/ldap-ca.pem" in main
    assert "start_tls = ${modules.ldap.tls.start_tls}" in user
    assert "ca_file = ${modules.ldap.tls.ca_file}" in user
    assert "password = ${modules.ldap.password}" in user     # everything else still by reference
    ca = os.path.join(denv.raddb, "certs", "site", "ldap-ca.pem")
    assert read(ca).strip() == denv.pki.ca.strip()
    st = denv.call({"action": "ldap_status"})
    assert st["start_tls"] and st["ca"]["mode"] == "upload" and len(st["servers"]) == 2
    # the same staged file again changes nothing and needs no login test
    open(os.path.join(denv.root, "ldapwhoami.log"), "w").close()
    r2 = denv.call({"action": "validate"})
    assert r2["ok"] and "directory_results" not in r2 and whoami_log(denv) == ""
    rb = denv.call({"action": "rollback", "backup_id": r["backup_id"]})
    assert rb["ok"], rb
    assert read(denv.ldap) == before and not os.path.exists(ca)


def test_apply_refused_when_directory_rejects_password(denv):
    before = read(denv.ldap)
    stage_dir(denv, doc(password="wrong-pass"))
    r = denv.call({"action": "apply"})
    assert r["ok"] is False and r["rolled_back"] is False
    assert "refused the bind account or password" in r["message"] and "nothing changed" in r["message"]
    assert read(denv.ldap) == before
    assert not os.path.exists(os.path.join(denv.root, "systemctl.log"))


def test_apply_refused_when_no_server_answers(denv):
    stage_dir(denv, doc(servers=[{"host": "down1.example.net", "port": 636}]))
    r = denv.call({"action": "apply"})
    assert r["ok"] is False and "no directory server accepted the login" in r["message"]


def test_apply_restart_failure_restores_ldap(denv):
    before = read(denv.ldap)
    stage_dir(denv, doc(servers=[{"host": "dc01.example.net", "port": 636},
                                 {"host": "failstart.example.net", "port": 636}]))
    r = denv.call({"action": "apply"})
    assert r["ok"] is False and r["rolled_back"] is True, r
    assert read(denv.ldap) == before


def test_apply_keeps_password_when_none_given(denv):
    stage_dir(denv, doc(password=None, identity="radius-bind@example.net"))
    r = denv.call({"action": "apply"})
    assert r["ok"], r
    main = section(read(denv.ldap), "ldap")
    assert "password = 'live-pass'" in main and "identity = 'radius-bind@example.net'" in main


def test_directory_off_and_on_again(denv):
    stage_dir(denv, {"format": 1, "enabled": False})
    r = denv.call({"action": "apply"})
    assert r["ok"], r
    assert "directory_results" not in r            # nothing to log in to
    text = read(denv.ldap)
    main = section(text, "ldap")
    assert "radius-admin: directory not configured" in main and "password = ''" in main
    assert "server = 'ldaps://directory.invalid'" in main
    assert "\t\tstart = 0\n" in main and "\t\tmin = 0\n" in main
    assert "server = ${modules.ldap.server}" in section(text, "ldap ldap_user")
    # on again without a password: there is none to keep
    stage_dir(denv, doc(password=None))
    r = denv.call({"action": "apply"})
    assert r["ok"] is False and "no bind password" in r["message"]
    stage_dir(denv, doc())
    r = denv.call({"action": "apply"})
    assert r["ok"], r
    main = section(read(denv.ldap), "ldap")
    assert "directory not configured" not in main and "start = ${thread[pool].start_servers}" in main
    assert "min = ${thread[pool].min_spare_servers}" in main


def test_client_ca_change_tests_login_with_candidate_ca(denv):
    """The directory trusts the client CA (ca mode client_ca): a new client CA in the same apply is
    what the login test uses."""
    stage_dir(denv, doc())
    assert denv.call({"action": "apply"})["ok"]
    other = Pki(os.path.join(denv.root, "pki2"))
    p = os.path.join(denv.staging, "certificates")
    with open(p, "w") as fh:
        fh.write(json.dumps({"format": 1, "client_ca": other.ca}))
    os.chown(p, denv.stager.pw_uid, denv.stager.pw_gid)
    os.chmod(p, 0o600)
    r = denv.call({"action": "validate"})
    assert r["ok"] and r["directory_results"], r
    assert read(os.path.join(denv.root, "ldap-test-ca.pem")).strip() == other.ca.strip()


def test_render_is_stable_on_shipped_file(denv):
    """Applying the same settings twice gives the same file (no drift, no duplicate lines)."""
    stage_dir(denv, doc(ca={"mode": "system"}))
    assert denv.call({"action": "apply"})["ok"]
    first = read(denv.ldap)
    assert first.count("ca_path = ") == 2 and "ca_file" not in section(first, "ldap").split("\ttls {")[1]
    shutil.copy(denv.ldap, os.path.join(denv.root, "first"))
    r = denv.call({"action": "validate"})
    assert r["ok"] and "ldap_conf" not in r.get("certificates_changed", [])
    assert read(denv.ldap) == first
