#!/usr/bin/env python3
"""Functional test bench for the radius-admin FreeRADIUS configuration.

Runs as root in a sandbox (NOT on the production server). See README.md.

  run-tests.py --prefix <freeradius install prefix> --bench <workdir>
               [--eapol-test <path to eapol_test>]

Steps: build test PKI (if missing) -> start slapd (AD emulation) and an OCSP responder
-> build raddb from freeradius/ deliverables + unlang.py output -> seed PostgreSQL
test rows -> radiusd -XC -> radiusd -X -> radclient / eapol_test cases -> check
radpostauth rows. Exit status 0 only if every case passed.
"""
import argparse
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BIND_PW = "Test-Bind-Pw-1234"
SW_IN = ("192.0.2.10", "TestSwitchInSecret012345678")      # switch in admin subnet
SW_OUT = ("198.51.100.10", "TestSwitchOutSecret01234567")      # switch outside admin subnet
WIFI = ("203.0.113.201", "TestWifiApsSecret0123456789")     # wifi-aps (require_ma yes)
GENERIC = ("127.0.0.2", "TestGenericSecret0123456789")       # sw-generic: vendor profile generic-rfc
CUSTOM = ("127.0.0.3", "TestCustomSecret01234567890")        # sw-custom: custom profile test-vsa (Aruba VSAs)
ADMIN_PW = "Correct-Horse-Battery-1"
LEGACY_PW = "Legacy-Crypt-Pass-1"
TEST_USERS = ("t-admin1", "t-admin2", "t-notgroup", "t-legacy")
MACS = {"AA-BB-CC-00-00-01": (120, True), "AA-BB-CC-00-00-02": (130, False)}
DOT1X_PW = "Dot1x-User-Pass-2026"   # local 802.1X users (EAP-TTLS/PAP)
DIR_PW = "Directory-User-Pass-2026"  # people in the emulated directory (start-slapd.sh)

results = []


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, **kw)


def psql(sql):
    r = subprocess.run(["runuser", "-u", "postgres", "--", "psql", "-X", "-q", "-t", "-A",
                        "-v", "ON_ERROR_STOP=1", "-d", "radius", "-c", sql],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("psql failed: " + r.stderr)
    return r.stdout.strip()


def q(s):
    return "'" + s.replace("'", "''") + "'"


def record(name, ok, detail=""):
    results.append((name, ok, detail))
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, ("  -- " + detail) if detail and not ok else ""))


# ----------------------------------------------------------------------------- setup
def sandbox_prereqs():
    """Idempotent sandbox setup: hosts entries for the emulated DC/OCSP host and the
    loopback addresses used as RADIUS client sources."""
    with open("/etc/hosts") as fh:
        hosts = fh.read()
    if "dc01.example.net" not in hosts:
        with open("/etc/hosts", "a") as fh:
            fh.write("127.0.0.1 dc01.example.net pki.example.net\n")
    if "radius.example.net" not in hosts:   # RadSec clients check the server certificate name
        with open("/etc/hosts", "a") as fh:
            fh.write("127.0.0.1 radius.example.net\n")
    have = sh(["ip", "-4", "addr", "show", "dev", "lo"]).stdout
    for ip in (SW_IN[0], SW_OUT[0], WIFI[0]):
        if " %s/" % ip not in have:
            subprocess.run(["ip", "addr", "add", ip + "/32", "dev", "lo"], check=True)


def seed_db():
    pbkdf2 = sh([sys.executable, os.path.join(HERE, "pbkdf2_hash.py"), ADMIN_PW, "600000"]).stdout.strip()
    assert pbkdf2.startswith("{X-PBKDF2}HMACSHA2+256:"), pbkdf2
    legacy = sh(["openssl", "passwd", "-6", "-stdin"], input=LEGACY_PW).stdout.strip()  # sha512crypt
    assert legacy.startswith("$6$"), legacy
    users = ",".join(q(u) for u in TEST_USERS)
    psql("BEGIN;"
         "DELETE FROM radcheck WHERE username IN (%s);"
         "DELETE FROM radusergroup WHERE username IN (%s);"
         "DELETE FROM mab_device WHERE mac LIKE 'AA-BB-CC-00-00-%%';"
         "DELETE FROM mab_pending;"
         "DELETE FROM radpostauth;"
         "INSERT INTO radcheck (username, attribute, op, value) VALUES"
         " ('t-admin1','Password-With-Header',':=',%s),"
         " ('t-admin2','Password-With-Header',':=',%s),"
         " ('t-notgroup','Password-With-Header',':=',%s),"
         " ('t-legacy','Crypt-Password',':=',%s);"
         "INSERT INTO radusergroup (username, groupname, priority) VALUES"
         " ('t-admin1','net-admins',1),('t-admin2','net-admins',1),('t-legacy','net-admins',1),"
         " ('t-notgroup','helpdesk',1);"
         "INSERT INTO mab_device (mac, vlan, description, enabled) VALUES"
         " ('AA-BB-CC-00-00-01',120,'printer',true),('AA-BB-CC-00-00-02',130,'disabled cam',false);"
         "INSERT INTO mab_device (mac, vlan, description, enabled, expires_at) VALUES"
         " ('AA-BB-CC-00-00-03',140,'expired guest',true,now() - interval '1 hour'),"
         " ('AA-BB-CC-00-00-04',150,'temporary',true,now() + interval '1 day');"
         "COMMIT;" % (users, users, q(pbkdf2), q(pbkdf2), q(pbkdf2), q(legacy)))
    dot1x = sh([sys.executable, os.path.join(HERE, "pbkdf2_hash.py"), DOT1X_PW, "600000"]).stdout.strip()
    psql("BEGIN;"
         "DELETE FROM ui.dot1x_user;"
         "INSERT INTO ui.dot1x_user (username, password_hash, groups, enabled, expires_at) VALUES"
         " ('j.doe', %s, '{Wired-Office,WIRELESS-OFFICE}', true, NULL),"
         " ('k.smith', %s, '{Lab-Only}', true, NULL),"
         " ('d.off', %s, '{Wired-Office}', false, NULL),"
         " ('e.old', %s, '{Wired-Office}', true, now() - interval '1 hour');"
         "INSERT INTO ui.setting (key, value) VALUES ('dot1x_ttls', 'true'), ('dot1x_ttls_directory', 'false'),"
         " ('dot1x_peap', 'true'), ('dot1x_peap_directory', 'false'), ('admin_directory', 'false'),"
         " ('admin_directory_groups', '')"
         " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;"
         # PEAP allowed for j.doe and d.off (NT hash of the same password), not for k.smith
         "UPDATE ui.dot1x_user SET nt_hash = %s WHERE username IN ('j.doe', 'd.off');"
         "COMMIT;" % (q(dot1x), q(dot1x), q(dot1x), q(dot1x), q(nt_hash(DOT1X_PW))))
    seed_live_policy()


def nt_hash(password):
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.join(HERE, "..", "..", "app"))
    from radius_admin.crypto import nt_hash as h
    return h(password)


def set_dot1x_ttls(on, key="dot1x_ttls"):
    psql("UPDATE ui.setting SET value = %s WHERE key = %s" % (q("true" if on else "false"), q(key)))


def seed_live_policy(priv15=False):
    """ui.access_rule = SPEC section 8 seed rules; ui.setting defaults.
    The bench owns these tables in the sandbox database."""
    sys.dont_write_bytecode = True
    sys.path.insert(0, HERE)
    from render import SEED_RULES
    rows = ",".join("(%d,%d,%s,%s,%s,%d,true)" % (i, p, q(c), "NULL" if s is None else q(s), q(g), v)
                    for i, p, c, s, g, v in SEED_RULES)
    psql("BEGIN;"
         "DELETE FROM ui.access_rule;"
         "INSERT INTO ui.access_rule (id, priority, connection, ssid, ad_group, vlan, enabled) VALUES %s;"
         "INSERT INTO ui.access_rule (id, priority, connection, ssid, ad_group, vlan, enabled) VALUES"
         " (50, 50, 'wired', NULL, 'Zz Many 300', 88, true),"
         " (51, 50, 'wired', NULL, 'O''Brien Lab', 89, true);"
         "SELECT setval('ui.access_rule_id_seq', 100);"
         "UPDATE ui.setting SET value = '192.0.2.0/24' WHERE key = 'admin_subnet';"
         "UPDATE ui.setting SET value = %s WHERE key = 'admin_priv15';"
         "COMMIT;" % (rows, q("true" if priv15 else "false")))


def set_priv15(on):
    psql("UPDATE ui.setting SET value = %s WHERE key = 'admin_priv15'" % q("true" if on else "false"))


def start_ocsp(bench):
    pki = os.path.join(bench, "pki")
    log = open(os.path.join(bench, "ocsp.log"), "w")
    p = subprocess.Popen(["openssl", "ocsp", "-index", "index.txt", "-port", "8080",
                          "-rsigner", "ocsp.pem", "-rkey", "ocsp.key", "-CA", "issuing.pem",
                          "-ignore_err"], cwd=pki, stdout=log, stderr=subprocess.STDOUT)
    time.sleep(1.0)
    if p.poll() is not None:
        raise RuntimeError("OCSP responder failed to start, see ocsp.log")
    return p


def traverse_ok(*paths):
    """radiusd drops to user freerad: it must be able to traverse to the prefix and bench
    (sandbox scratch directories are often 0700 and may be reset)."""
    for top in paths:
        d = os.path.abspath(top)
        while d != "/":
            st = os.stat(d)
            if not st.st_mode & 0o001:
                os.chmod(d, st.st_mode | 0o001)
            d = os.path.dirname(d)


def keep_traversable(paths, stop_evt):
    """Some sandboxes reset scratch directory modes while we run; keep re-applying o+x."""
    while not stop_evt.is_set():
        try:
            traverse_ok(*paths)
        except OSError:
            pass
        stop_evt.wait(0.1)


def start_radiusd(prefix, raddb, logname, env=None):
    traverse_ok(prefix, raddb)
    log = open(logname, "w")
    # -X is "-sfxx -l stdout"; drop -s: TLS (RadSec) listeners need the thread pool,
    # which is also how production runs.
    p = subprocess.Popen([os.path.join(prefix, "sbin", "radiusd"), "-fxx", "-l", "stdout", "-d", raddb],
                         stdout=log, stderr=subprocess.STDOUT, env=env)
    for _ in range(100):
        time.sleep(0.2)
        with open(logname) as fh:
            txt = fh.read()
        if "Ready to process requests" in txt:
            return p
        if p.poll() is not None:
            break
    raise RuntimeError("radiusd did not start, see " + logname)


def stop(p):
    if p and p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()


# ----------------------------------------------------------------------------- clients
def radclient(prefix, client, attrs, server="127.0.0.1:1812", timeout=5, retries=1):
    src, secret = client
    lines = list(attrs) + ["Packet-Src-IP-Address = %s" % src, "Message-Authenticator = 0x00"]
    r = subprocess.run([os.path.join(prefix, "bin", "radclient"), "-x", "-r", str(retries), "-t", str(timeout),
                        "-D", os.path.join(prefix, "share", "freeradius"),
                        server, "auth", secret],
                       input=",\n".join(lines) + "\n", capture_output=True, text=True)
    out = r.stdout + r.stderr
    if "Received Access-Accept" in out:
        code = "accept"
    elif "Received Access-Reject" in out:
        code = "reject"
    else:
        code = "none"
    return code, out


def eapol(eapol_test, bench, client, method, cert=None, extra=(), identity=None, port=1812, mac=None,
          password=None, phase2=None, anon=None):
    src, secret = client
    pki = os.path.join(bench, "pki")
    conf = ["network={", "\tkey_mgmt=IEEE8021X", "\teapol_flags=0", "\teap=%s" % method]
    if method == "TLS":
        conf += ['\tidentity="host/%s.example.net"' % (identity or cert.replace("-chain", "")),
                 '\tca_cert="%s/ca.pem"' % pki,
                 '\tclient_cert="%s/%s.pem"' % (pki, cert),
                 '\tprivate_key="%s/%s.key"' % (pki, cert.replace("-chain", ""))]
    elif method in ("PEAP", "TTLS"):
        # identity as hex: any bytes (quotes, backslashes) reach the inner User-Name as is
        conf += ['\tidentity=%s' % (identity or "t-admin1").encode().hex(),
                 '\tpassword="%s"' % (password or ADMIN_PW),
                 '\tca_cert="%s/ca.pem"' % pki,
                 '\tphase2="%s"' % (phase2 or ("auth=MSCHAPV2" if method == "PEAP" else "auth=PAP"))]
        if anon:
            conf.append('\tanonymous_identity="%s"' % anon)
    elif method == "MD5":
        conf += ['\tidentity="t-admin1"', '\tpassword="%s"' % ADMIN_PW]
    conf.append("}")
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False, dir=bench) as fh:
        fh.write("\n".join(conf) + "\n")
        path = fh.name
    try:
        cmd = [eapol_test, "-c", path, "-a", "127.0.0.1", "-p", str(port), "-s", secret, "-A", src,
               "-t", "10", "-r", "0"]
        if mac:
            cmd += ["-M", mac]                 # own MAC, sent as Calling-Station-Id
        for e in extra:
            cmd += ["-N", e]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    finally:
        os.unlink(path)
    out = r.stdout + r.stderr
    code = "accept" if "Access-Accept" in out and r.returncode == 0 else (
        "reject" if "Access-Reject" in out else "none")
    return code, out


def vlan_of(out):
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Tunnel-Private-Group-Id"):
            return line.split("=", 1)[1].strip().strip('"').split(":")[-1].strip('"')
        if "Attribute 81 (Tunnel-Private-Group-Id)" in line or "Tunnel-Private-Group-ID" in line:
            pass
    # eapol_test prints raw attributes: "Attribute 81 (Tunnel-Private-Group-Id) length=5" followed by
    # "Value: 3230" style hex on the next line in some versions; fall back to scanning.
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if "Attribute 81 " in line and i + 1 < len(lines) and "Value:" in lines[i + 1]:
            hexv = lines[i + 1].split("Value:")[1].strip().replace(" ", "")
            try:
                raw = bytes.fromhex(hexv)
            except ValueError:
                return None
            if raw and raw[0] < 0x20:  # tag octet
                raw = raw[1:]
            return raw.decode("ascii", "replace")
    return None


def attr_length(out, number):
    """Length of RADIUS attribute `number` in the last Access-Accept eapol_test printed, or None.
    eapol_test prints no value for attributes it has no name for (Filter-Id among them)."""
    m = re.findall(r"Attribute %d \([^)]*\) length=(\d+)" % number, out[out.rfind("Access-Accept"):])
    return int(m[0]) if m else None


def has_priv15(out):
    return "shell:priv-lvl=15" in out


# ----------------------------------------------------------------------------- cases
def pap_cases(prefix, priv15):
    sfx = " [priv15=%s]" % ("on" if priv15 else "off")
    base = ['NAS-IP-Address = %s' % SW_IN[0], 'Service-Type = Login-User']
    code, out = radclient(prefix, SW_IN, base + ['User-Name = "t-admin1"', 'User-Password = "%s"' % ADMIN_PW])
    record("PAP admin, PBKDF2, from 192.0.2.0/24 -> Accept" + sfx, code == "accept", out[-600:])
    record("PAP admin reply has Cisco-AVPair priv-lvl=15 iff setting on" + sfx, has_priv15(out) == priv15, out[-600:])
    code, out = radclient(prefix, SW_IN, base + ['User-Name = "t-admin1"', 'User-Password = "wrong-password"'])
    record("PAP admin wrong password -> Reject" + sfx, code == "reject", out[-400:])
    code, out = radclient(prefix, SW_IN, base + ['User-Name = "t-notgroup"', 'User-Password = "%s"' % ADMIN_PW])
    record("PAP user not in net-admins -> Reject" + sfx, code == "reject", out[-400:])
    code, out = radclient(prefix, SW_OUT, ['NAS-IP-Address = %s' % SW_OUT[0], 'User-Name = "t-admin1"',
                                         'User-Password = "%s"' % ADMIN_PW])
    record("PAP admin from switch outside admin subnet -> Reject" + sfx, code == "reject", out[-400:])
    code, out = radclient(prefix, SW_IN, base + ['User-Name = "t-legacy"', 'User-Password = "%s"' % LEGACY_PW])
    record("PAP legacy Crypt-Password ($6$) -> Accept" + sfx, code == "accept", out[-400:])
    code, out = radclient(prefix, SW_IN, base + ['User-Name = "nosuchuser"', 'User-Password = "%s"' % ADMIN_PW])
    record("PAP unknown user -> Reject" + sfx, code == "reject", out[-400:])
    code, out = radclient(prefix, SW_IN, base + ['User-Name = "t-admin1"', 'CHAP-Password = "%s"' % ADMIN_PW])
    record("CHAP (removed) -> Reject" + sfx, code == "reject", out[-400:])


def set_admin_directory(on, groups="Network-Admins"):
    psql("INSERT INTO ui.setting (key, value) VALUES ('admin_directory', %s), ('admin_directory_groups', %s)"
         " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value" % (q("true" if on else "false"), q(groups)))


def admin_directory_cases(prefix):
    """Device admin logins with a directory account (SPEC section 28): radius_admin_admin_authorize
    (ldap_user bind as the user) and the group check in radius_admin_postauth. Live settings."""
    base = ['NAS-IP-Address = %s' % SW_IN[0], 'Service-Type = Login-User']

    def login(user, pw, client=SW_IN, extra=()):
        attrs = ['NAS-IP-Address = %s' % client[0], 'Service-Type = Login-User'] + list(extra)
        return radclient(prefix, client, attrs + ['User-Name = "%s"' % user, 'User-Password = "%s"' % pw])

    def last(user=None):
        where = "" if user is None else " WHERE username = %s" % q(user)
        return psql("SELECT authmethod||'|'||reply||'|'||coalesce(reason,'') FROM radpostauth%s"
                    " ORDER BY id DESC LIMIT 1" % where)

    set_admin_directory(False)
    code, out = login("netadmin", DIR_PW)
    record("DEVICE ADMIN directory account while directory accounts are off -> Reject",
           code == "reject" and not last("netadmin").startswith("admin-ldap"), last("netadmin"))
    set_admin_directory(True, "")
    code, out = login("netadmin", DIR_PW)
    record("DEVICE ADMIN directory accounts on but no group configured -> Reject (no bind)",
           code == "reject" and not last("netadmin").startswith("admin-ldap"), last("netadmin"))
    set_admin_directory(True)       # live setting, no restart
    for priv15 in (False, True):
        set_priv15(priv15)
        code, out = login("netadmin", DIR_PW)
        record("DEVICE ADMIN directory netadmin (Network-Admins) -> Accept [priv15=%s]" % priv15,
               code == "accept" and has_priv15(out) == priv15, out[-500:])
    set_priv15(False)
    for name, user, pw, client, want, why in (
        ("DEVICE ADMIN directory by userPrincipalName -> Accept", "netadmin@example.net", DIR_PW, SW_IN,
         "accept", ""),
        ("DEVICE ADMIN directory name in another case (NETADMIN) -> Accept", "NETADMIN", DIR_PW, SW_IN,
         "accept", ""),
        ("DEVICE ADMIN directory wrong password -> Reject", "netadmin", "wrong-password", SW_IN, "reject",
         "the directory refused the password"),
        ("DEVICE ADMIN directory account in no device admin group (jroe) -> Reject", "jroe", DIR_PW, SW_IN,
         "reject", "not in a device admin group"),
        ("DEVICE ADMIN directory group 'Guests,Network-Admins' is not Network-Admins -> Reject", "commaguy",
         DIR_PW, SW_IN, "reject", "not in a device admin group"),
        ("DEVICE ADMIN directory unknown user -> Reject", "nosuchadmin", DIR_PW, SW_IN, "reject",
         "no such device admin"),
        ("DEVICE ADMIN directory from outside the management subnet -> Reject before any bind", "netadmin", DIR_PW,
         SW_OUT, "reject", "outside the management subnet"),
        ("DEVICE ADMIN t-admin2 is local and in the directory: the directory password fails", "t-admin2", DIR_PW,
         SW_IN, "reject", ""),
        ("DEVICE ADMIN t-admin2 is local and in the directory: the local password works", "t-admin2", ADMIN_PW,
         SW_IN, "accept", ""),
    ):
        code, out = login(user, pw, client)
        got = last()
        record(name, code == want and why in got, "%s %r" % (code, got))
    got = last("t-admin2")
    record("DEVICE ADMIN a local account is logged as pap-admin, never admin-ldap", got.startswith("pap-admin|"), got)
    # nested groups count: labtech is in "R&D Lab (Bldg-2)", a member of Wired-Utility
    set_admin_directory(True, "Some-Other-Group\nwired-utility")
    code, out = login("labtech", DIR_PW)
    record("DEVICE ADMIN directory NESTED group (Wired-Utility, case-insensitive) -> Accept", code == "accept", last())
    code, out = login("netadmin", DIR_PW)
    record("DEVICE ADMIN group list changed live: netadmin no longer allowed -> Reject",
           code == "reject" and "not in a device admin group" in last(), last())
    set_admin_directory(True)
    # an 802.1X-shaped request never takes the device admin path
    code, out = radclient(prefix, SW_IN, ['NAS-IP-Address = %s' % SW_IN[0], 'NAS-Port-Type = Ethernet',
                                          'User-Name = "netadmin"', 'User-Password = "%s"' % DIR_PW])
    record("DEVICE ADMIN directory password on an Ethernet port (not a management login) -> Reject",
           code == "reject" and not last().startswith("admin-ldap"), last())
    # LDAP filter and SQL injection through the user name: escaped by rlm_ldap, hex to SQL
    for pl in ("*", "net*", "netadmin)(objectClass=*", "*)(|(sAMAccountName=*", "netadmin\\2a",
               "x' OR '1'='1", "x'); DELETE FROM radcheck; --", "\\047 OR 1=1 --"):
        code, out = login(pl, DIR_PW)
        record("DEVICE ADMIN INJECTION %r in the user name -> Reject" % pl, code == "reject", "%s %r" % (code, last()))
    record("DEVICE ADMIN injection left radcheck intact",
           psql("SELECT count(*) FROM radcheck WHERE username IN ('t-admin1','t-admin2','t-notgroup','t-legacy')")
           == "4")
    row = psql("SELECT username||'|'||coalesce(ad_groups_hex,'') FROM radpostauth WHERE reply='Access-Accept'"
               " AND authmethod='admin-ldap' AND username='netadmin' ORDER BY id LIMIT 1").split("|")
    groups = [bytes.fromhex(x).decode() for x in row[1].split(",")[1:]] if len(row) == 2 and row[1] else []
    record("radpostauth: directory device admin Accept logs admin-ldap and the directory groups once",
           "Network-Admins" in groups and len(groups) == len(set(groups)), str(row[:1] + groups))
    set_admin_directory(False)
    code, out = login("netadmin", DIR_PW)
    record("DEVICE ADMIN directory accounts turned off again (no restart) -> Reject", code == "reject", last())


# ----------------------------------------------------------------------------- second factor
MFA_LOG = "/var/tmp/ra-bench-mfa.log"
MFA_DECISIONS = "/var/tmp/ra-bench-mfa-decisions.json"


def start_mfa_fakes():
    """The Duo proxy and remote MFA server stand-ins (fake-mfa-proxy.py), with the secrets
    render.py put into the clients file."""
    sys.dont_write_bytecode = True
    sys.path.insert(0, HERE)
    from render import MFA_DUO, MFA_REMOTE, MFA_REMOTE_PASSWORD
    for f in (MFA_LOG, MFA_DECISIONS):
        if os.path.exists(f):
            os.unlink(f)
    fake = os.path.join(HERE, "fake-mfa-proxy.py")
    common = ["--decisions", MFA_DECISIONS, "--log", MFA_LOG]
    procs = [subprocess.Popen([sys.executable, fake, "--mode", "duo", "--listen", "127.0.0.1:18120",
                               "--secret", MFA_DUO["secret"], "--primary", "127.0.0.1:18121",
                               "--primary-secret", MFA_DUO["primary_secret"]] + common),
             subprocess.Popen([sys.executable, fake, "--mode", "remote", "--listen", "127.0.0.1:18130",
                               "--secret", MFA_REMOTE["secret"], "--password", MFA_REMOTE_PASSWORD] + common)]
    time.sleep(0.5)
    return procs


def mfa_prompts(user=None):
    try:
        with open(MFA_LOG) as fh:
            lines = [ln.split() for ln in fh if ln.strip()]
    except OSError:
        return []
    # "primary-reject" / "password-reject": refused before any second factor was asked
    return [ln for ln in lines if (user is None or ln[0] == user) and ln[1:2] not in (["primary-reject"],
                                                                                     ["password-reject"])]


def set_mfa(local=None, directory=None, scope="all", clients=(), exempt=(), providers=None):
    """Live MFA policy (sql/101-mfa.sql). local/directory: provider id or None (off)."""
    if providers is None:
        providers = {"duo": ("duo", True), "remote-mfa": ("radius-mfa", True), "ghost": ("duo", True)}
    sql = ["BEGIN;",
           # the bench's clients come from render.py; the rules name clients of ui.radius_client
           "INSERT INTO ui.radius_client (name, ipaddr, secret) VALUES"
           " ('sw-192-0-2-10', '192.0.2.10', 'TestSwitchInSecret012345678'),"
           " ('sw-generic', '127.0.0.2', 'TestGenericSecret0123456789') ON CONFLICT (name) DO NOTHING;",
           "UPDATE ui.mfa_policy SET enabled=false, provider_id=NULL, client_scope='all';",
           "DELETE FROM ui.mfa_policy_client;", "DELETE FROM ui.mfa_exempt;", "DELETE FROM ui.mfa_provider;"]
    for pid, (ptype, on) in sorted(providers.items()):
        sql.append("INSERT INTO ui.mfa_provider (id, type, enabled) VALUES (%s, %s, %s);"
                   % (q(pid), q(ptype), "true" if on else "false"))
    for kind, pid in (("local", local), ("directory", directory)):
        if pid:
            sql.append("UPDATE ui.mfa_policy SET enabled=true, provider_id=%s, client_scope=%s WHERE account_kind=%s;"
                       % (q(pid), q(scope), q(kind)))
            for c in clients:
                sql.append("INSERT INTO ui.mfa_policy_client (account_kind, client_id)"
                           " SELECT %s, id FROM ui.radius_client WHERE name=%s;" % (q(kind), q(c)))
    for u in exempt:
        sql.append("INSERT INTO ui.mfa_exempt (username) VALUES (%s);" % q(u))
    sql.append("COMMIT;")
    psql("".join(sql))


def set_mfa_decisions(d):
    import json
    with open(MFA_DECISIONS, "w") as fh:
        json.dump(d, fh)


def mfa_cases(prefix):
    """Second factor for device admin logins (SPEC section 29): live policy, the Duo chain
    through radius-admin-mfa-primary, a remote RADIUS MFA server, fail-closed cases."""
    from render import MFA_REMOTE_PASSWORD

    def login(user, pw, client=SW_IN, **kw):
        attrs = ['NAS-IP-Address = %s' % client[0], 'Service-Type = Login-User',
                 'User-Name = "%s"' % user, 'User-Password = "%s"' % pw]
        return radclient(prefix, client, attrs, timeout=kw.pop("timeout", 12), **kw)

    def last(user):
        return psql("SELECT authmethod||'|'||reply||'|'||coalesce(reason,'') FROM radpostauth"
                    " WHERE username = %s ORDER BY id DESC LIMIT 1" % q(user))

    def case(name, user, pw, want, method=None, why="", prompts=None, client=SW_IN, check=None, **kw):
        before = len(mfa_prompts(user))
        code, out = login(user, pw, client, **kw)
        got = last(user)
        n = len(mfa_prompts(user)) - before
        ok = code == want and why in got and (method is None or got.startswith(method + "|"))
        ok = ok and (prompts is None or n == prompts) and (check is None or check(out))
        record("MFA " + name, ok, "%s %r prompts=%d" % (code, got, n))
        return out

    # the tables exist and nothing is required by default
    record("MFA policy rows exist and are off by default",
           psql("SELECT string_agg(account_kind||':'||enabled, ',' ORDER BY account_kind) FROM ui.mfa_policy")
           == "directory:false,local:false")
    set_mfa_decisions({})
    set_mfa()
    case("policy off: local admin logs in without a second factor", "t-admin1", ADMIN_PW, "accept",
         "pap-admin", prompts=0)

    set_mfa(local="duo")
    for priv15 in (False, True):
        set_priv15(priv15)
        case("Duo: local admin, password and second factor accepted [priv15=%s]" % priv15, "t-admin1", ADMIN_PW,
             "accept", "pap-admin+mfa", prompts=1, check=lambda out, p=priv15: has_priv15(out) == p)
    set_priv15(False)
    case("Duo: wrong password -> Reject, no second-factor prompt", "t-admin1", "wrong-password", "reject",
         "pap-admin+mfa", "refused in the second-factor chain", prompts=0)
    set_mfa_decisions({"t-admin1": "deny"})
    case("Duo: second factor denied -> Reject", "t-admin1", ADMIN_PW, "reject", "pap-admin+mfa",
         "refused in the second-factor chain", prompts=1)
    set_mfa_decisions({"t-admin1": "noclass"})
    case("Duo: an Accept without the password check's Class -> Reject", "t-admin1", ADMIN_PW, "reject",
         "pap-admin+mfa", "did not carry the password check", prompts=1)
    set_mfa_decisions({"t-admin1": "slow"})
    case("Duo: the device retransmits while the user answers -> one prompt, Accept", "t-admin1", ADMIN_PW,
         "accept", "pap-admin+mfa", prompts=1, timeout=2, retries=4)
    # FreeRADIUS clamps a home server's response_window to max_request_time (stock 30 s): the
    # installer raises it so that the Duo realm's 60 s window holds (a person approving after
    # 30 s was rejected with "the second-factor provider did not answer")
    set_mfa_decisions({"t-admin1": "slow40"})
    case("Duo: the person approves after 40 s -> Accept (max_request_time above the 60 s window)",
         "t-admin1", ADMIN_PW, "accept", "pap-admin+mfa", prompts=1, timeout=55, retries=1)
    set_mfa_decisions({})
    case("Duo: not in group net-admins -> Reject, no prompt", "t-notgroup", ADMIN_PW, "reject",
         "pap-admin+mfa", "refused in the second-factor chain", prompts=0)
    case("Duo: unknown user -> Reject, no prompt", "nosuchuser", ADMIN_PW, "reject", None, "", prompts=0)
    case("Duo: from outside the management subnet -> Reject before proxying", "t-admin1", ADMIN_PW, "reject",
         "pap-admin+mfa", "outside the management subnet", prompts=0, client=SW_OUT)
    case("Duo: legacy Crypt-Password checked by radius-admin-mfa-primary -> Accept", "t-legacy", LEGACY_PW,
         "accept", "pap-admin+mfa", prompts=1)

    set_mfa(local="duo", exempt=["T-ADMIN2"])
    case("exempt local account (case-insensitive) -> Accept without a prompt", "t-admin2", ADMIN_PW, "accept",
         "pap-admin", prompts=0)
    case("not exempt -> still needs the second factor", "t-admin1", ADMIN_PW, "accept", "pap-admin+mfa", prompts=1)

    set_mfa(local="duo", scope="selected", clients=["sw-generic"])
    case("selected clients: a login on another client needs no second factor", "t-admin1", ADMIN_PW, "accept",
         "pap-admin", prompts=0)
    set_mfa(local="duo", scope="selected", clients=["sw-192-0-2-10"])
    case("selected clients: a login on a selected client needs it", "t-admin1", ADMIN_PW, "accept",
         "pap-admin+mfa", prompts=1)

    set_mfa(local="duo", providers={"duo": ("duo", False)})
    case("provider turned off -> Reject (fail closed)", "t-admin1", ADMIN_PW, "reject", None,
         "its provider is turned off", prompts=0)
    set_mfa(local="ghost")
    case("provider enabled but not applied (no realm) -> Reject (fail closed)", "t-admin1", ADMIN_PW, "reject",
         "pap-admin+mfa", "did not reach its provider", prompts=0)
    set_mfa(local="remote-mfa")
    case("remote server for a local account -> Reject", "t-admin1", ADMIN_PW, "reject", "pap-admin+mfa",
         "checks directory accounts only", prompts=0)

    # injection through the user name while the policy is on: hex to SQL, never a prompt
    set_mfa(local="duo")
    for pl in ("x' OR '1'='1", "x'); DELETE FROM ui.mfa_policy; --", "\\047 OR 1=1 --"):
        code, out = login(pl, ADMIN_PW)
        record("MFA INJECTION %r in the user name -> Reject" % pl, code == "reject", code)
    record("MFA injection left ui.mfa_policy intact", psql("SELECT count(*) FROM ui.mfa_policy") == "2")

    # directory accounts through the remote MFA server: password and second factor there,
    # the device admin group checked here
    set_admin_directory(True)
    set_mfa(directory="remote-mfa")
    case("remote: directory admin, remote password and second factor -> Accept", "netadmin", MFA_REMOTE_PASSWORD,
         "accept", "admin-ldap+mfa", prompts=1,
         check=lambda out: "Session-Timeout" not in out and "remote says hello" not in out)
    case("remote: the remote server's reply attributes never reach the device", "netadmin", MFA_REMOTE_PASSWORD,
         "accept", "admin-ldap+mfa", prompts=1, check=lambda out: "Class" not in out.split("Received Access")[-1])
    case("remote: directory account not in a device admin group -> Reject although the server accepted",
         "jroe", MFA_REMOTE_PASSWORD, "reject", "admin-ldap+mfa", "not in a device admin group", prompts=1)
    case("remote: wrong password at the remote server -> Reject", "netadmin", "wrong-password", "reject",
         "admin-ldap+mfa", "the second-factor server refused", prompts=0)
    case("remote: unknown directory user -> Reject before proxying", "nosuchadmin", MFA_REMOTE_PASSWORD, "reject",
         None, "no such device admin", prompts=0)
    set_mfa_decisions({"netadmin": "silent"})
    case("remote: no answer -> Reject after the timeout", "netadmin", MFA_REMOTE_PASSWORD, "reject",
         "admin-ldap+mfa", "did not answer", prompts=1, timeout=15)
    set_mfa_decisions({})
    set_mfa(local="duo", directory="duo")
    case("Duo: directory admin, LDAP bind in radius-admin-mfa-primary -> Accept", "netadmin", DIR_PW, "accept",
         "admin-ldap+mfa", prompts=1)
    case("Duo: directory admin wrong password -> Reject, no prompt", "netadmin", "wrong-password", "reject",
         "admin-ldap+mfa", "refused in the second-factor chain", prompts=0)
    case("Duo: directory account outside the device admin groups -> Reject, no prompt", "jroe", DIR_PW, "reject",
         "admin-ldap+mfa", "refused in the second-factor chain", prompts=0)
    set_admin_directory(False)
    set_mfa()
    psql("DELETE FROM ui.radius_client WHERE name IN ('sw-192-0-2-10', 'sw-generic')")
    # leave the last t-notgroup row as the plain group refusal that postauth_checks expects
    login("t-notgroup", ADMIN_PW)


def mab_cases(prefix):
    eth = ['NAS-IP-Address = %s' % SW_IN[0], 'NAS-Port-Type = Ethernet', 'Service-Type = Call-Check',
           'NAS-Port-Id = "gi1/0/7"']
    for fmt in ("aabbcc000001", "AA-BB-CC-00-00-01", "aabb.cc00.0001", "aa:bb:cc:00:00:01", "AABBCC000001"):
        code, out = radclient(prefix, SW_IN, eth + ['User-Name = "%s"' % fmt, 'User-Password = "%s"' % fmt,
                                                   'Calling-Station-Id = "AA-BB-CC-00-00-01"'])
        record("MAB registered MAC as %s -> Accept VLAN 120" % fmt,
               code == "accept" and 'Tunnel-Private-Group-Id:0 = "120"' in out
               and "Tunnel-Type:0 = VLAN" in out and "Tunnel-Medium-Type:0 = IEEE-802" in out, out[-600:])
    code, out = radclient(prefix, SW_IN, eth + ['User-Name = "aabbcc000001"', 'User-Password = "aabbcc000001"'])
    record("MAB registered MAC without Calling-Station-Id -> Accept", code == "accept", out[-400:])
    code, out = radclient(prefix, SW_IN, eth + ['User-Name = "aabbcc0000ff"', 'User-Password = "aabbcc0000ff"',
                                               'Calling-Station-Id = "AA-BB-CC-00-00-FF"'])
    record("MAB unknown MAC -> Reject", code == "reject", out[-400:])
    pend = psql("SELECT attempts||'|'||coalesce(host(nas_ip),'')||'|'||coalesce(nas_port_id,'') FROM mab_pending"
                " WHERE mac='AA-BB-CC-00-00-FF'")
    record("MAB unknown MAC -> queued in mab_pending with switch address and port",
           pend.startswith("1|%s|gi1/0/7" % SW_IN[0]), pend)
    radclient(prefix, SW_IN, eth + ['User-Name = "aabbcc0000ff"', 'User-Password = "aabbcc0000ff"',
                                   'Calling-Station-Id = "AA-BB-CC-00-00-FF"'])
    pend = psql("SELECT attempts FROM mab_pending WHERE mac='AA-BB-CC-00-00-FF'")
    record("MAB unknown MAC again -> attempts counted, one queue row", pend.strip() == "2", pend)
    code, out = radclient(prefix, SW_IN, eth + ['User-Name = "aabbcc000003"', 'User-Password = "aabbcc000003"',
                                               'Calling-Station-Id = "AA-BB-CC-00-00-03"'])
    record("MAB expired registration -> Reject", code == "reject", out[-400:])
    code, out = radclient(prefix, SW_IN, eth + ['User-Name = "aabbcc000004"', 'User-Password = "aabbcc000004"',
                                               'Calling-Station-Id = "AA-BB-CC-00-00-04"'])
    record("MAB registration expiring tomorrow -> Accept VLAN 150",
           code == "accept" and 'Tunnel-Private-Group-Id:0 = "150"' in out, out[-400:])
    queued = psql("SELECT string_agg(mac, ',' ORDER BY mac) FROM mab_pending")
    record("MAB known devices (disabled/expired) are never queued", queued.strip() == "AA-BB-CC-00-00-FF", queued)
    code, out = radclient(prefix, SW_IN, eth + ['User-Name = "aabbcc000002"', 'User-Password = "aabbcc000002"',
                                               'Calling-Station-Id = "AA-BB-CC-00-00-02"'])
    record("MAB disabled device -> Reject", code == "reject", out[-400:])
    code, out = radclient(prefix, SW_IN, eth + ['User-Name = "aabbcc000001"', 'User-Password = "aabbcc000001"',
                                               'Calling-Station-Id = "AA-BB-CC-00-00-09"'])
    record("MAB Calling-Station-Id mismatch -> Reject", code == "reject", out[-400:])
    code, out = radclient(prefix, SW_IN, eth + ['User-Name = "aabbcc000001"', 'User-Password = "aabbcc000001"',
                                               'Calling-Station-Id = "garbage"'])
    record("MAB Calling-Station-Id not a MAC -> Reject", code == "reject", out[-400:])
    code, out = radclient(prefix, SW_IN, ['NAS-IP-Address = %s' % SW_IN[0], 'User-Name = "aabbcc000001"',
                                         'User-Password = "aabbcc000001"'])
    record("MAC-shaped user without NAS-Port-Type=Ethernet is not MAB -> Reject", code == "reject", out[-400:])
    code, out = radclient(prefix, SW_IN, eth + ['User-Name = "aabbcc0000011"', 'User-Password = "x"'])
    record("13-hex-digit user name is not MAB -> Reject", code == "reject", out[-400:])
    mab_lock_cases(prefix, eth)


def mab_lock_cases(prefix, eth):
    """SPEC section 34: a device locked to a switch port is accepted only there."""
    psql("INSERT INTO mab_device (mac, vlan, description) VALUES ('AA-BB-CC-00-00-05', 160, 'locked printer');"
         "INSERT INTO mab_device_lock (device_id, nas, port) SELECT id, '%s', 'Gi1/0/7' FROM mab_device"
         " WHERE mac='AA-BB-CC-00-00-05'" % SW_IN[0])
    dev = ['User-Name = "aabbcc000005"', 'User-Password = "aabbcc000005"', 'Calling-Station-Id = "AA-BB-CC-00-00-05"']
    code, out = radclient(prefix, SW_IN, eth + dev)
    record("MAB LOCK: device on its locked port (case ignored) -> Accept VLAN 160",
           code == "accept" and 'Tunnel-Private-Group-Id:0 = "160"' in out, out[-400:])
    other = [a for a in eth if not a.startswith("NAS-Port-Id")]
    def last_reason():
        return psql("SELECT reason FROM radpostauth WHERE authmethod='mab' AND callingstationid='AA-BB-CC-00-00-05'"
                    " ORDER BY id DESC LIMIT 1")
    code, out = radclient(prefix, SW_IN, other + ['NAS-Port-Id = "gi1/0/8"'] + dev)
    reason = last_reason()
    seen = psql("SELECT attempts||'|'||host(nas_ip)||'|'||nas_port_id FROM mab_lock_violation v"
                " JOIN mab_device d ON d.id = v.device_id WHERE d.mac='AA-BB-CC-00-00-05'")
    queued = psql("SELECT count(*) FROM mab_pending WHERE mac='AA-BB-CC-00-00-05'")
    record("MAB LOCK: same switch, other port -> Reject, reason logged, attempt recorded, not queued",
           code == "reject" and "locked to other switch ports" in reason
           and seen == "1|%s|gi1/0/8" % SW_IN[0] and queued == "0", "%s %r %r %r" % (code, reason, seen, queued))
    code, out = radclient(prefix, SW_IN, other + dev)
    record("MAB LOCK: no NAS-Port-Id -> Reject (fail closed)",
           code == "reject" and "locked to other switch ports" in last_reason(), out[-400:])
    code, out = radclient(prefix, SW_IN, ['NAS-IP-Address = 198.51.100.99'] + eth[1:] + dev)
    record("MAB LOCK: same port name from another switch address -> Reject",
           code == "reject" and "locked to other switch ports" in last_reason(), out[-400:])
    before = tables_fingerprint()
    for pl in ("Gi1/0/7' OR '1'='1", "Gi1/0/7\\047 OR 1=1 --", "x'); DELETE FROM mab_device_lock; --"):
        code, out = radclient(prefix, SW_IN, other + ['NAS-Port-Id = "%s"' % pl] + dev)
        locks = psql("SELECT count(*) FROM mab_device_lock")
        record("INJECTION in NAS-Port-Id %r for a locked MAB device -> Reject, tables intact" % pl,
               code == "reject" and tables_fingerprint() == before and locks == "1", "%s locks=%s" % (code, locks))
    psql("DELETE FROM mab_device WHERE mac='AA-BB-CC-00-00-05'")


def log_tail_since(logname, mark):
    with open(logname) as fh:
        fh.seek(mark)
        return fh.read()


def eap_cases(eapol_test, bench, logname):
    wired = ["61:d:15"]  # NAS-Port-Type = Ethernet
    ssid = lambda s: ["30:s:AA-BB-CC-DD-EE-FF:%s" % s, "61:d:19"]  # noqa: E731
    cases = [
        ("EAP-TLS wired pc1 (Wired-Office) -> VLAN 500", SW_IN, "pc1", wired, "accept", "500"),
        ("EAP-TLS wired pc2 (Wired-Support + Wired-Office, priority) -> VLAN 510", SW_IN, "pc2", wired, "accept", "510"),
        ("EAP-TLS wired pc3 (Wired-Utility) -> VLAN 520", SW_IN, "pc3", wired, "accept", "520"),
        ("EAP-TLS wired pc4 (no group) -> Reject", SW_IN, "pc4", wired, "reject", None),
        ("EAP-TLS wired from switch outside admin subnet pc1 -> VLAN 500", SW_OUT, "pc1", wired, "accept", "500"),
        ("EAP-TLS SSID Example_Main_Test pc1 -> VLAN 530", WIFI, "pc1", ssid("Example_Main_Test"), "accept", "530"),
        ("EAP-TLS SSID Example_Main pc1 -> VLAN 530", WIFI, "pc1", ssid("Example_Main"), "accept", "530"),
        ("EAP-TLS SSID Example_Admin pc2 -> VLAN 510", WIFI, "pc2", ssid("Example_Admin"), "accept", "510"),
        ("EAP-TLS SSID Example_Admin pc1 (not in WIRELESS-SUPPORT) -> Reject", WIFI, "pc1", ssid("Example_Admin"), "reject", None),
        ("EAP-TLS SSID Example_Main pc2 (not in WIRELESS-OFFICE) -> Reject", WIFI, "pc2", ssid("Example_Main"), "reject", None),
        ("EAP-TLS unknown SSID -> Reject", WIFI, "pc1", ssid("Guest"), "reject", None),
        ("EAP-TLS SSID suffix trick 'XExample_Admin' -> Reject", WIFI, "pc2", ssid("XExample_Admin"), "reject", None),
        ("EAP-TLS no port type and no SSID (admin branch) -> Reject", WIFI, "pc1", ["61:d:0"], "reject", None),
        ("EAP-TLS wired pc1 sending Issuing CA in chain -> VLAN 500", SW_IN, "pc1-chain", wired, "accept", "500"),
        ("EAP-TLS wired pc6 NESTED group 'R&D Lab (Bldg-2)' in Wired-Utility -> VLAN 520", SW_IN, "pc6", wired,
         "accept", "520"),
        ("EAP-TLS wired pc7 group named 'Guests,Wired-Support' (comma injection) -> Reject", SW_IN, "pc7", wired,
         "reject", None),
        ("EAP-TLS wired pc8 in 300 groups, matching one is LAST -> VLAN 88", SW_IN, "pc8", wired, "accept", "88"),
        ("EAP-TLS wired pc9 groups \"Evil\\047,NULL) UNION..\" + \"O'Brien Lab\" -> literal match VLAN 89",
         SW_IN, "pc9", wired, "accept", "89"),
        ("EAP-TLS wired pc9 with rule for \"Evil'...\" (de-escaped form) only -> Reject (no \\047 decoding)",
         SW_IN, "pc9-noobrien", wired, "reject", None),
        ("EAP-TLS cert without DNS SAN -> Reject", SW_IN, "nosan", wired, "reject", None),
        ("EAP-TLS cert from unknown CA -> Reject", SW_IN, "rogue", wired, "reject", None),
        ("EAP-TLS revoked cert (OCSP) -> Reject", SW_IN, "pc5", wired, "reject", None),
    ]
    for name, client, cert, extra, want, want_vlan in cases:
        if cert == "pc9-noobrien":
            # A rule naming the DE-ESCAPED form of pc9's evil group must not match:
            # proves directory values reach SQL byte-for-byte (no \047 -> ' decoding).
            psql("UPDATE ui.access_rule SET enabled = false WHERE id = 51;"
                 "INSERT INTO ui.access_rule (id, priority, connection, ad_group, vlan) VALUES "
                 "(52, 1, 'wired', 'evil'',null) union all select ''999'' --', 77)")
            cert = "pc9"
        elif name.startswith("EAP-TLS wired pc9 groups"):
            pass
        if "no port type" in name:
            # eapol_test always adds NAS-Port-Type; strip by overriding with an unused value is not
            # equivalent, so send Virtual(5) which is "!= Ethernet" and no Called-Station-Id.
            extra = ["61:d:5"]
        mark = os.path.getsize(logname)
        code, out = eapol(eapol_test, bench, client, "TLS", cert=cert, extra=extra)
        log = log_tail_since(logname, mark)
        ok = code == want
        if ok and want_vlan is not None:
            ok = vlan_of(out) == want_vlan
        if "OCSP" in name:
            ok = ok and "Cert status: revoked" in log
        elif cert != "rogue":
            # every other case must have had a successful OCSP check (responder reachable)
            ok = ok and "Cert status: good" in log
        record(name, ok, "got %s vlan=%s" % (code, vlan_of(out)))
        if "(no \\047 decoding)" in name:
            psql("DELETE FROM ui.access_rule WHERE id = 52; UPDATE ui.access_rule SET enabled = true WHERE id = 51")
    code, out = eapol(eapol_test, bench, SW_IN, "MD5", extra=wired)
    record("EAP-MD5 (removed) -> Reject / not accepted", code != "accept", "got " + code)


def peap_cases(eapol_test, bench, prefix):
    """PEAP with EAP-MSCHAPv2 inside, local users that allow it (NT hash), VLAN from the
    access rules by the user's groups (SPEC section 20)."""
    wired = ["61:d:15"]

    def peap(user, pw=DOT1X_PW, extra=wired, **kw):
        kw.setdefault("anon", "anonymous")
        return eapol(eapol_test, bench, SW_IN if extra == wired else WIFI, "PEAP", extra=extra,
                     identity=user, password=pw, **kw)

    def last_reason():
        return psql("SELECT coalesce(reason,'') FROM radpostauth ORDER BY id DESC LIMIT 1")

    for name, user, pw, extra, want, want_vlan, why in (
        ("PEAP-MSCHAPv2 j.doe wired (Wired-Office) -> VLAN 500", "j.doe", DOT1X_PW, wired, "accept", "500", ""),
        ("PEAP-MSCHAPv2 j.doe SSID Example_Main -> VLAN 530", "j.doe", DOT1X_PW,
         ["30:s:AA-BB-CC-DD-EE-FF:Example_Main", "61:d:19"], "accept", "530", ""),
        ("PEAP-MSCHAPv2 user name in another case (J.DOE) -> VLAN 500", "J.DOE", DOT1X_PW, wired, "accept", "500", ""),
        ("PEAP-MSCHAPv2 j.doe wrong password -> Reject", "j.doe", "wrong-password", wired, "reject", None,
         "wrong password"),
        ("PEAP-MSCHAPv2 k.smith (PEAP not allowed, no NT hash) -> Reject", "k.smith", DOT1X_PW, wired, "reject",
         None, "PEAP is not allowed"),
        ("PEAP-MSCHAPv2 disabled user -> Reject", "d.off", DOT1X_PW, wired, "reject", None, "disabled"),
        ("PEAP-MSCHAPv2 unknown user -> Reject", "nosuch", DOT1X_PW, wired, "reject", None, "no such 802.1X user"),
        ("PEAP-MSCHAPv2 with a switch admin's password (radcheck is never read) -> Reject", "t-admin1", ADMIN_PW,
         wired, "reject", None, "no such 802.1X user"),
    ):
        code, out = peap(user, pw, extra)
        reason = last_reason()
        ok = code == want and (want_vlan is None or vlan_of(out) == want_vlan) and why in reason
        record(name, ok, "got %s vlan=%s reason=%r" % (code, vlan_of(out), reason))
    code, out = peap("j.doe", phase2="auth=GTC")
    record("PEAP with EAP-GTC inside -> Reject (EAP-MSCHAPv2 only)", code == "reject", code)
    set_dot1x_ttls(False, "dot1x_peap")   # live setting, no restart
    code, out = peap("j.doe")
    record("PEAP while it is turned off -> Reject", code == "reject" and "PEAP is turned off" in last_reason(),
           "%s %r" % (code, last_reason()))
    set_dot1x_ttls(True, "dot1x_peap")
    row = psql("SELECT username||'|'||authmethod||'|'||coalesce(vlan,'')||'|'||coalesce(rule_id::text,'') FROM radpostauth"
               " WHERE reply='Access-Accept' AND authmethod='peap' ORDER BY id LIMIT 1")
    rule = psql("SELECT id FROM ui.access_rule WHERE ad_group='Wired-Office'")
    record("radpostauth: PEAP Accept logs the inner user, method, VLAN and rule", row == "j.doe|peap|500|%s" % rule, row)
    record("radpostauth: PEAP wrong password logs the inner user and method",
           psql("SELECT username||'|'||authmethod FROM radpostauth WHERE reply='Access-Reject' AND authmethod='peap'"
                " AND reason LIKE '%%wrong password%%' ORDER BY id LIMIT 1") == "j.doe|peap")
    before = tables_fingerprint()
    for i, pl in enumerate(INJECTION_PAYLOADS + ["j.doe' OR '1'='1"]):
        code, out = peap(pl)
        record("INJECTION #%d in the PEAP inner User-Name -> Reject, no side effect" % i,
               code == "reject" and tables_fingerprint() == before, "%s %r" % (code, pl))
    # ---- directory accounts over PEAP: the domain controller checks MSCHAPv2 (ntlm_auth;
    # a stand-in here), the groups come from the directory (ldap_user)
    calls = "/var/tmp/ra-bench-ntlm-auth.log"
    with open(calls, "w"):
        pass
    os.chmod(calls, 0o666)
    code, out = peap("jroe", DIR_PW)
    record("PEAP directory user while directory accounts over PEAP are off -> Reject (local only)",
           code == "reject" and last_reason().endswith("no such 802.1X user"), "%s %r" % (code, last_reason()))
    set_dot1x_ttls(True, "dot1x_peap_directory")   # live setting, no restart
    for name, user, pw, want, want_vlan, why in (
        ("PEAP directory jroe (Wired-Office) -> VLAN 500", "jroe", DIR_PW, "accept", "500", ""),
        ("PEAP directory EXAMPLE\\jroe (domain prefix) -> VLAN 500", "EXAMPLE\\jroe", DIR_PW, "accept", "500", ""),
        ("PEAP directory labtech NESTED group -> VLAN 520", "labtech", DIR_PW, "accept", "520", ""),
        ("PEAP directory nogroup -> Reject", "nogroup", DIR_PW, "reject", None,
         "no enabled access rule matches the user's groups"),
        ("PEAP directory jroe wrong password -> Reject", "jroe", "wrong-password", "reject", None,
         "the directory refused the password"),
        ("PEAP directory unknown user -> Reject (never asks the domain controller)", "nosuch", DIR_PW, "reject",
         None, "not found in the directory"),
        ("PEAP j.doe is a local user: the directory password fails", "j.doe", DIR_PW, "reject", None,
         "wrong password for 802.1X user"),
    ):
        code, out = peap(user, pw)
        reason = last_reason()
        record(name, code == want and (want_vlan is None or vlan_of(out) == want_vlan) and why in reason,
               "got %s vlan=%s reason=%r" % (code, vlan_of(out), reason))
    asked = open(calls).read().split()
    record("PEAP: only directory users reach the domain controller (never local users or unknown names)",
           "jroe" in asked and "labtech" in asked and "j.doe" not in asked and "nosuch" not in asked
           and "k.smith" not in asked, str(sorted(set(asked))))
    row = psql("SELECT username||'|'||authmethod||'|'||coalesce(vlan,'')||'|'||coalesce(ad_groups_hex,'') FROM radpostauth"
               " WHERE reply='Access-Accept' AND authmethod='peap-ldap' ORDER BY id LIMIT 1").split("|")
    groups = [bytes.fromhex(h).decode() for h in row[3].split(",")[1:]] if len(row) == 4 else []
    record("radpostauth: directory PEAP Accept logs the inner user, peap-ldap, VLAN and the directory groups",
           row[:3] == ["jroe", "peap-ldap", "500"] and "Wired-Office" in groups, str(row[:3] + groups))
    record("radpostauth: directory PEAP Accept logs each directory group once",
           bool(groups) and len(groups) == len(set(groups)), str(groups))
    record("radpostauth: directory PEAP wrong password logs the inner user and peap-ldap",
           psql("SELECT username||'|'||authmethod FROM radpostauth WHERE reply='Access-Reject'"
                " AND reason LIKE '%%directory refused%%' AND authmethod='peap-ldap' ORDER BY id LIMIT 1")
           == "jroe|peap-ldap")
    set_dot1x_ttls(False, "dot1x_peap_directory")

    code, out = peap("j.doe", mac="aa:bb:cc:00:00:79")
    eth = ['NAS-IP-Address = %s' % SW_IN[0], 'NAS-Port-Type = Ethernet', 'Service-Type = Call-Check',
           'User-Name = "aabbcc000079"', 'User-Password = "aabbcc000079"', 'Calling-Station-Id = "AA-BB-CC-00-00-79"']
    mcode, _ = radclient(prefix, SW_IN, eth)
    queued = psql("SELECT count(*) FROM mab_pending WHERE mac='AA-BB-CC-00-00-79'")
    record("MAB for a MAC that used PEAP -> Reject, not queued",
           code == "accept" and mcode == "reject" and queued == "0", "%s %s queued=%s" % (code, mcode, queued))


def ttls_cases(eapol_test, bench, prefix, logname):
    """802.1X with a username and password: EAP-TTLS with PAP inside, local accounts
    (ui.dot1x_user), VLAN from the access rules by the user's groups (SPEC section 18)."""
    wired = ["61:d:15"]
    ssid = lambda s: ["30:s:AA-BB-CC-DD-EE-FF:%s" % s, "61:d:19"]  # noqa: E731

    def ttls(user, pw=DOT1X_PW, extra=wired, **kw):
        kw.setdefault("anon", "anonymous")
        return eapol(eapol_test, bench, SW_IN if extra == wired else WIFI, "TTLS", extra=extra,
                     identity=user, password=pw, **kw)

    def last_reason():
        return psql("SELECT coalesce(reason,'') FROM radpostauth ORDER BY id DESC LIMIT 1")

    for name, user, pw, extra, want, want_vlan, why in (
        ("EAP-TTLS/PAP j.doe wired (Wired-Office) -> VLAN 500", "j.doe", DOT1X_PW, wired, "accept", "500", ""),
        ("EAP-TTLS/PAP j.doe SSID Example_Main (WIRELESS-OFFICE) -> VLAN 530", "j.doe", DOT1X_PW,
         ssid("Example_Main"), "accept", "530", ""),
        ("EAP-TTLS/PAP user name in another case (J.DOE) -> VLAN 500", "J.DOE", DOT1X_PW, wired, "accept", "500", ""),
        ("EAP-TTLS/PAP j.doe SSID Example_Admin (no rule for its groups) -> Reject", "j.doe", DOT1X_PW,
         ssid("Example_Admin"), "reject", None, "no enabled access rule matches the user's groups"),
        ("EAP-TTLS/PAP j.doe wrong password -> Reject", "j.doe", "wrong-password", wired, "reject", None,
         "wrong password"),
        ("EAP-TTLS/PAP k.smith (groups without a rule) -> Reject", "k.smith", DOT1X_PW, wired, "reject", None,
         "no enabled access rule matches the user's groups"),
        ("EAP-TTLS/PAP disabled user -> Reject", "d.off", DOT1X_PW, wired, "reject", None, "disabled"),
        ("EAP-TTLS/PAP expired user -> Reject", "e.old", DOT1X_PW, wired, "reject", None, "expired"),
        ("EAP-TTLS/PAP unknown user -> Reject", "nosuch", DOT1X_PW, wired, "reject", None, "no such 802.1X user"),
        ("EAP-TTLS/PAP with a switch admin's password (radcheck is never read) -> Reject", "t-admin1", ADMIN_PW,
         wired, "reject", None, "no such 802.1X user"),
    ):
        code, out = ttls(user, pw, extra)
        reason = last_reason()
        ok = code == want and (want_vlan is None or vlan_of(out) == want_vlan) and why in reason
        record(name, ok, "got %s vlan=%s reason=%r" % (code, vlan_of(out), reason))

    code, out = ttls("j.doe", phase2="auth=MSCHAPV2")
    record("EAP-TTLS with MSCHAPv2 inside -> Reject (PAP only)",
           code == "reject" and "only PAP" in last_reason(), "%s %r" % (code, last_reason()))
    code, out = ttls("j.doe", phase2="autheap=MD5")
    record("EAP-TTLS with EAP-MD5 inside -> Reject", code == "reject", code)
    set_dot1x_ttls(False)   # live setting, no restart
    code, out = ttls("j.doe")
    record("EAP-TTLS while username/password 802.1X is turned off -> Reject",
           code == "reject" and "turned off" in last_reason(), "%s %r" % (code, last_reason()))
    set_dot1x_ttls(True)
    code, out = ttls("j.doe")
    record("EAP-TTLS turned on again (no restart) -> VLAN 500", code == "accept" and vlan_of(out) == "500", code)

    # the log names the user inside the tunnel, never the outer anonymous identity
    row = psql("SELECT username||'|'||authmethod||'|'||coalesce(vlan,'')||'|'||coalesce(rule_id::text,'') FROM radpostauth"
               " WHERE reply='Access-Accept' AND authmethod='ttls-pap' ORDER BY id LIMIT 1")
    rule = psql("SELECT id FROM ui.access_rule WHERE ad_group='Wired-Office'")
    record("radpostauth: EAP-TTLS Accept logs the inner user, method, VLAN and rule",
           row == "j.doe|ttls-pap|500|%s" % rule, row)
    # (device admin logins with a directory account, earlier in the run, have their own method)
    row = psql("SELECT username||'|'||authmethod FROM radpostauth WHERE reply='Access-Reject'"
               " AND reason LIKE '%%wrong password%%' AND authmethod <> 'admin-ldap' ORDER BY id LIMIT 1")
    record("radpostauth: EAP-TTLS wrong password logs the inner user and method", row == "j.doe|ttls-pap", row)
    record("radpostauth: the outer anonymous identity is never the logged user",
           psql("SELECT count(*) FROM radpostauth WHERE authmethod='ttls-pap' AND username='anonymous'") == "0")

    # ---- directory accounts (ldap_user: LDAP bind as the user, groups from the directory)
    code, out = ttls("jroe", DIR_PW)
    record("EAP-TTLS directory user while directory accounts are off -> Reject (local only)",
           code == "reject" and last_reason().endswith("no such 802.1X user"), "%s %r" % (code, last_reason()))
    set_dot1x_ttls(True, "dot1x_ttls_directory")   # live setting, no restart
    for name, user, pw, extra, want, want_vlan, why in (
        ("EAP-TTLS directory jroe wired (Wired-Office) -> VLAN 500", "jroe", DIR_PW, wired, "accept", "500", ""),
        ("EAP-TTLS directory jroe by userPrincipalName -> VLAN 500", "jroe@example.net", DIR_PW, wired, "accept",
         "500", ""),
        ("EAP-TTLS directory labtech NESTED group (R&D Lab in Wired-Utility) -> VLAN 520", "labtech", DIR_PW, wired,
         "accept", "520", ""),
        ("EAP-TTLS directory jroe SSID Example_Main (not in WIRELESS-OFFICE) -> Reject", "jroe", DIR_PW,
         ssid("Example_Main"), "reject", None, "no enabled access rule matches the user's groups"),
        ("EAP-TTLS directory nogroup -> Reject", "nogroup", DIR_PW, wired, "reject", None,
         "no enabled access rule matches the user's groups"),
        ("EAP-TTLS directory jroe wrong password -> Reject", "jroe", "wrong-password", wired, "reject", None,
         "the directory refused the password"),
        ("EAP-TTLS directory unknown user -> Reject", "nosuch", DIR_PW, wired, "reject", None,
         "not found in the directory"),
        ("EAP-TTLS j.doe exists locally and in the directory: the directory password fails", "j.doe", DIR_PW, wired,
         "reject", None, "wrong password for 802.1X user"),
        ("EAP-TTLS j.doe exists locally and in the directory: the local password works -> VLAN 500", "j.doe",
         DOT1X_PW, wired, "accept", "500", ""),
        ("EAP-TTLS a switch admin is not a directory user either -> Reject", "t-admin1", ADMIN_PW, wired, "reject",
         None, "not found in the directory"),
    ):
        code, out = ttls(user, pw, extra)
        reason = last_reason()
        ok = code == want and (want_vlan is None or vlan_of(out) == want_vlan) and why in reason
        record(name, ok, "got %s vlan=%s reason=%r" % (code, vlan_of(out), reason))
    row = psql("SELECT username||'|'||authmethod||'|'||coalesce(vlan,'')||'|'||coalesce(ad_groups_hex,'') FROM radpostauth"
               " WHERE reply='Access-Accept' AND authmethod='ttls-ldap' ORDER BY id LIMIT 1").split("|")
    groups = [bytes.fromhex(h).decode() for h in row[3].split(",")[1:]] if len(row) == 4 else []
    record("radpostauth: directory EAP-TTLS Accept logs the inner user, ttls-ldap, VLAN and the directory groups",
           row[:3] == ["jroe", "ttls-ldap", "500"] and "Wired-Office" in groups, str(row[:3] + groups))
    record("radpostauth: directory EAP-TTLS Accept logs each directory group once",
           bool(groups) and len(groups) == len(set(groups)), str(groups))
    row = psql("SELECT username||'|'||authmethod FROM radpostauth WHERE reply='Access-Reject'"
               " AND reason LIKE '%%directory refused%%' AND authmethod <> 'admin-ldap' ORDER BY id LIMIT 1")
    record("radpostauth: directory wrong password logs the inner user and ttls-ldap", row == "jroe|ttls-ldap", row)
    for pl in ("*", "j*", "jroe)(objectClass=*", "*)(|(sAMAccountName=*", "jroe\\2a", "jroe)(userPassword=*"):
        code, out = ttls(pl, DIR_PW)
        record("LDAP INJECTION %r in the EAP-TTLS user name -> Reject (escaped, matches nothing)" % pl,
               code == "reject" and "not found in the directory" in last_reason(), "%s %r" % (code, last_reason()))

    # inner User-Name payloads reach SQL only as hex and match nothing (directory accounts on:
    # they also reach the LDAP filter, escaped)
    before = tables_fingerprint()
    for i, pl in enumerate(INJECTION_PAYLOADS + ["j.doe' OR '1'='1", "j.doe\\047 OR 1=1 --"]):
        code, out = ttls(pl)
        record("INJECTION #%d in the EAP-TTLS inner User-Name -> Reject, no side effect" % i,
               code == "reject" and tables_fingerprint() == before, "%s %r" % (code, pl))

    # a MAC that signed in with a password is never offered for MAB approval
    code, out = ttls("j.doe", mac="aa:bb:cc:00:00:78")
    eth = ['NAS-IP-Address = %s' % SW_IN[0], 'NAS-Port-Type = Ethernet', 'Service-Type = Call-Check',
           'User-Name = "aabbcc000078"', 'User-Password = "aabbcc000078"', 'Calling-Station-Id = "AA-BB-CC-00-00-78"']
    mcode, _ = radclient(prefix, SW_IN, eth)
    queued = psql("SELECT count(*) FROM mab_pending WHERE mac='AA-BB-CC-00-00-78'")
    record("MAB for a MAC that used EAP-TTLS -> Reject, not queued",
           code == "accept" and mcode == "reject" and queued == "0" and "authenticates with 802.1X" in last_reason(),
           "%s %s queued=%s %r" % (code, mcode, queued, last_reason()))


INJECTION_PAYLOADS = [
    "x\\047,NULL) UNION ALL SELECT \\047999\\047 ORDER BY 1 NULLS LAST --",
    "x\\x27) UNION ALL SELECT \\x27999\\x27 --",
    "x\\\\'); SELECT pg_sleep(5); --",
    "x'); DELETE FROM ui.access_rule; --",
    "Example_Admin' OR '1'='1",
    "x%{exec:/bin/id}",
    "x\\n'); DELETE FROM radcheck; --",
    "x\\000') UNION SELECT '999' --",
]


def tables_fingerprint():
    return psql("SELECT (SELECT count(*)||':'||coalesce(max(id),0)||':'||coalesce(sum(vlan),0) FROM ui.access_rule)"
                "||'/'||(SELECT count(*) FROM radcheck)||'/'||(SELECT count(*) FROM mab_device)")


def cert_mab_cases(eapol_test, bench, prefix):
    """A MAC that authenticated with a certificate is never offered for MAB approval."""
    eth = ['NAS-IP-Address = %s' % SW_IN[0], 'NAS-Port-Type = Ethernet', 'Service-Type = Call-Check',
           'NAS-Port-Id = "gi1/0/9"']
    mab = eth + ['User-Name = "aabbcc000077"', 'User-Password = "aabbcc000077"',
                 'Calling-Station-Id = "AA-BB-CC-00-00-77"']
    code, _ = radclient(prefix, SW_IN, mab)
    queued = psql("SELECT count(*) FROM mab_pending WHERE mac='AA-BB-CC-00-00-77'")
    record("MAB first (802.1X not answered yet) -> Reject, queued", code == "reject" and queued == "1", queued)
    code, out = eapol(eapol_test, bench, SW_IN, "TLS", cert="pc1", extra=["61:d:15"], mac="aa:bb:cc:00:00:77")
    shown = psql("SELECT count(*) FROM mab_pending_open WHERE mac='AA-BB-CC-00-00-77'")
    record("Same MAC then EAP-TLS -> VLAN 500, no longer shown as unknown",
           code == "accept" and vlan_of(out) == "500" and shown == "0", "%s vlan=%s shown=%s" % (code, vlan_of(out), shown))
    code, out = radclient(prefix, SW_IN, mab)
    queued = psql("SELECT count(*) FROM mab_pending WHERE mac='AA-BB-CC-00-00-77'")
    reason = psql("SELECT reason FROM radpostauth WHERE authmethod='mab' AND callingstationid='AA-BB-CC-00-00-77'"
                  " ORDER BY id DESC LIMIT 1")
    record("MAB again for the certificate device -> Reject, queue row removed, reason says certificate",
           code == "reject" and queued == "0" and "authenticates with 802.1X" in reason, reason)


def injection_cases(eapol_test, bench, prefix, logname):
    """Request/directory data must reach SQL only as hex: payloads are rejected or
    matched literally, never executed (FreeRADIUS un-escapes %{sql:} arguments)."""
    before = tables_fingerprint()
    wifi_pc2 = lambda csi: eapol(eapol_test, bench, WIFI, "TLS", cert="pc2",  # noqa: E731
                                 extra=["30:s:" + csi, "61:d:19"])
    for i, pl in enumerate(INJECTION_PAYLOADS):
        mark = os.path.getsize(logname)
        t0 = time.time()
        code, out = wifi_pc2("AA-BB-CC-DD-EE-FF:" + pl)
        log = log_tail_since(logname, mark)
        sqls = [ln for ln in log.splitlines() if re.search(r"Executing select query: SELECT radius_admin_vlan(_rule)?_hex\(", ln)]
        hex_only = bool(sqls) and all(re.search(r"radius_admin_vlan(_rule)?_hex\((true|false), '([0-9a-f]*)', '(,[0-9a-f]+)*'\)$",
                                                ln.split("Executing select query: ")[1]) for ln in sqls)
        record("INJECTION #%d in Called-Station-Id -> Reject, SQL args hex-only, no side effect" % i,
               code == "reject" and hex_only and vlan_of(out) is None and time.time() - t0 < 5
               and tables_fingerprint() == before, "%s hex_only=%s %r" % (code, hex_only, pl))
    code, out = wifi_pc2("AA-BB-CC-DD-EE-FF:Example_Admin")
    record("INJECTION control: plain SSID Example_Admin for pc2 still -> 510", code == "accept" and vlan_of(out) == "510")
    # NAS-Port-Type is an integer attribute: arbitrary text cannot be sent; numeric
    # values other than Ethernet(15) go the wireless way and need an SSID.
    code, out = eapol(eapol_test, bench, SW_IN, "TLS", cert="pc1", extra=["61:d:4294967295"])
    record("INJECTION: NAS-Port-Type unknown value 0xffffffff -> Reject", code == "reject", code)
    for pl in ("t-admin1'; DELETE FROM radcheck; --", "t-admin1\\047; DELETE FROM radcheck; --",
               "t-admin1\\' OR \\'1\\'=\\'1"):
        code, out = radclient(prefix, SW_IN, ['NAS-IP-Address = %s' % SW_IN[0],
                                             'User-Name = "%s"' % pl.replace('"', '\\"'),
                                             'User-Password = "%s"' % ADMIN_PW])
        record("INJECTION in PAP User-Name %r -> Reject, tables intact" % pl,
               code == "reject" and tables_fingerprint() == before, out[-300:])
    for pl in ("aabbcc000001' OR '1'='1", "aabbcc000001\\047 OR 1=1 --"):
        code, out = radclient(prefix, SW_IN, ['NAS-IP-Address = %s' % SW_IN[0], 'NAS-Port-Type = Ethernet',
                                             'User-Name = "%s"' % pl, 'User-Password = "x"'])
        record("INJECTION in MAB User-Name %r -> Reject" % pl, code == "reject" and tables_fingerprint() == before,
               out[-300:])


def live_cases(eapol_test, bench, prefix, logname):
    """With radiusd RUNNING: edit ui.* and check the NEXT request reflects it."""
    pid_before = sh(["pgrep", "-f", "sbin/radiusd -fxx"]).stdout.split()
    wired = ["61:d:15"]

    def eap(cert, extra=wired):
        code, out = eapol(eapol_test, bench, SW_IN, "TLS", cert=cert, extra=extra)
        return code, vlan_of(out)

    psql("UPDATE ui.access_rule SET vlan = 222 WHERE ad_group = 'Wired-Office'")
    record("LIVE: change Wired-Office VLAN 500 -> 222, next pc1 auth -> 222", eap("pc1") == ("accept", "222"))
    psql("UPDATE ui.access_rule SET enabled = false WHERE ad_group = 'Wired-Office'")
    record("LIVE: disable Wired-Office rule, next pc1 auth -> Reject", eap("pc1")[0] == "reject")
    psql("INSERT INTO ui.access_rule (priority, connection, ssid, ad_group, vlan) "
         "VALUES (5, 'wired', NULL, 'WIRELESS-OFFICE', 333)")
    record("LIVE: add wired rule for WIRELESS-OFFICE (prio 5), next pc1 auth -> 333", eap("pc1") == ("accept", "333"))
    psql("UPDATE ui.access_rule SET priority = 1 WHERE ad_group = 'Wired-Support'")
    record("LIVE: pc2 still Wired-Support 510 (priority order kept)", eap("pc2") == ("accept", "510"))
    psql("INSERT INTO ui.access_rule (priority, connection, ssid, ad_group, vlan) "
         "VALUES (1, 'wireless', 'Guest Net-2.4', 'wired-office', 444)")
    record("LIVE: new SSID 'Guest Net-2.4' (space/dot/dash, case-insensitive group) -> 444",
           eap("pc1", ["30:s:AA-BB-CC-DD-EE-FF:Guest Net-2.4", "61:d:19"]) == ("accept", "444"))
    record("LIVE: SSID 'GuestXNet-2.4' does not match -> Reject",
           eap("pc1", ["30:s:AA-BB-CC-DD-EE-FF:GuestXNet-2.4", "61:d:19"])[0] == "reject")
    seed_live_policy()
    record("LIVE: rules restored, pc1 -> 500", eap("pc1") == ("accept", "500"))

    admin = ['NAS-IP-Address = %s' % SW_IN[0], 'User-Name = "t-admin1"', 'User-Password = "%s"' % ADMIN_PW]
    psql("UPDATE ui.setting SET value = '198.51.100.0/24' WHERE key = 'admin_subnet'")
    record("LIVE: admin_subnet -> 198.51.100.0/24, admin from the inside switch -> Reject", radclient(prefix, SW_IN, admin)[0] == "reject")
    code, _ = radclient(prefix, SW_OUT, ['NAS-IP-Address = %s' % SW_OUT[0]] + admin[1:])
    record("LIVE: admin_subnet -> 198.51.100.0/24, admin from the outside switch -> Accept", code == "accept")
    psql("UPDATE ui.setting SET value = '192.0.2.10/32' WHERE key = 'admin_subnet'")
    record("LIVE: admin_subnet /32 of the switch -> Accept", radclient(prefix, SW_IN, admin)[0] == "accept")
    psql("UPDATE ui.setting SET value = '192.0.2.0/24' WHERE key = 'admin_subnet'")
    set_priv15(True)
    code, out = radclient(prefix, SW_IN, admin)
    record("LIVE: priv15 on -> Accept with shell:priv-lvl=15", code == "accept" and has_priv15(out))
    set_priv15(False)
    code, out = radclient(prefix, SW_IN, admin)
    record("LIVE: priv15 off -> Accept without priv-lvl", code == "accept" and not has_priv15(out))

    # Vendor profiles (SPEC section 26): the reply attributes follow the client's profile.
    def reply(out):
        return out.split("Received Access-", 1)[-1] if "Received Access-" in out else ""
    gadmin = ['NAS-IP-Address = %s' % GENERIC[0]] + admin[1:]
    psql("UPDATE ui.setting SET value = '127.0.0.2/32' WHERE key = 'admin_subnet'")
    set_priv15(True)
    code, out = radclient(prefix, GENERIC, gadmin)
    record("PROFILE: generic-rfc client, priv15 on -> Accept with Service-Type = Administrative-User, no Cisco-AVPair",
           code == "accept" and "Service-Type = Administrative-User" in reply(out) and not has_priv15(out), out[-600:])
    set_priv15(False)
    code, out = radclient(prefix, GENERIC, gadmin)
    record("PROFILE: generic-rfc client, priv15 off -> Accept without the admin attribute",
           code == "accept" and "Administrative-User" not in reply(out), out[-600:])
    psql("UPDATE ui.setting SET value = '192.0.2.0/24' WHERE key = 'admin_subnet'")
    set_priv15(True)
    code, out = radclient(prefix, SW_IN, admin)
    record("PROFILE: default-profile client in the same policy keeps Cisco-AVPair, no Service-Type",
           code == "accept" and has_priv15(out) and "Administrative-User" not in reply(out), out[-600:])
    set_priv15(False)
    code, out = radclient(prefix, GENERIC, ['NAS-IP-Address = %s' % GENERIC[0], 'NAS-Port-Type = Ethernet',
                                           'Service-Type = Call-Check', 'User-Name = "aabbcc000001"',
                                           'User-Password = "aabbcc000001"', 'Calling-Station-Id = "AA-BB-CC-00-00-01"'])
    record("PROFILE: MAB from the generic-rfc client gets the tunnel attributes",
           code == "accept" and "Tunnel-Type:0 = VLAN" in out and "Tunnel-Private-Group-Id:0 = " in out, out[-600:])

    # MAB from access points (NAS-Port-Type Wireless-802.11): only for profiles that accept it
    wmab = ['NAS-Port-Type = Wireless-802.11', 'Service-Type = Call-Check',
            'Called-Station-Id = "AA-BB-CC-00-10-01:Example_Main"', 'User-Name = "aabbcc000001"',
            'User-Password = "aabbcc000001"', 'Calling-Station-Id = "AA-BB-CC-00-00-01"']
    code, out = radclient(prefix, GENERIC, ['NAS-IP-Address = %s' % GENERIC[0]] + wmab)
    record("PROFILE: wireless MAB from the generic-rfc client -> Accept with the device's VLAN",
           code == "accept" and "Tunnel-Private-Group-Id:0 = " in out and "Tunnel-Type:0 = VLAN" in out, out[-600:])
    code, out = radclient(prefix, SW_IN, ['NAS-IP-Address = %s' % SW_IN[0]] + wmab)
    record("PROFILE: wireless MAB from a Catalyst client is not MAB -> Reject", code == "reject", out[-600:])

    # A role per access rule, sent with the profile's role attributes (generic-rfc: Filter-Id)
    wired = ["61:d:15"]
    psql("UPDATE ui.access_rule SET role = 'office-staff' WHERE ad_group = 'Wired-Office'")
    code, out = eapol(eapol_test, bench, GENERIC, "TLS", cert="pc1", extra=wired)
    record("PROFILE: EAP-TLS from the generic-rfc client -> VLAN 500 and the rule's role as Filter-Id",
           code == "accept" and vlan_of(out) == "500" and attr_length(out, 11) == 2 + len("office-staff"),
           "\n".join(ln for ln in out[out.rfind("Access-Accept"):].splitlines() if "Attribute" in ln or "Value" in ln)[:1500])
    code, out = eapol(eapol_test, bench, SW_IN, "TLS", cert="pc1", extra=wired)
    record("PROFILE: the same rule from a Catalyst client -> VLAN 500, no Filter-Id",
           code == "accept" and vlan_of(out) == "500" and attr_length(out, 11) is None, out[-900:])
    # a custom profile with vendor-specific attributes (Aruba, vendor 14823 = 0x39e7)
    code, out = eapol(eapol_test, bench, CUSTOM, "TLS", cert="pc1", extra=wired)
    vsa = "".join(ln.split("Value:", 1)[1].strip() for ln in out[out.rfind("Access-Accept"):].splitlines()
                  if "Value:" in ln)
    record("PROFILE: custom profile -> VLAN 500 and the role as Aruba-User-Role (VSA 14823/1)",
           code == "accept" and vlan_of(out) == "500" and ("000039e701%02x" % (2 + len("office-staff"))
                                                           + "office-staff".encode().hex()) in vsa, out[-900:])
    psql("UPDATE ui.access_rule SET role = NULL WHERE ad_group = 'Wired-Office'")
    psql("UPDATE ui.setting SET value = '127.0.0.3/32' WHERE key = 'admin_subnet'")
    set_priv15(True)
    code, out = radclient(prefix, CUSTOM, ['NAS-IP-Address = %s' % CUSTOM[0]] + admin[1:])
    record("PROFILE: custom profile admin login -> Aruba-Admin-Role = root, no Cisco-AVPair",
           code == "accept" and 'Aruba-Admin-Role = "root"' in reply(out) and not has_priv15(out), out[-600:])
    set_priv15(False)
    psql("UPDATE ui.setting SET value = '192.0.2.0/24' WHERE key = 'admin_subnet'")
    code, out = eapol(eapol_test, bench, GENERIC, "TLS", cert="pc1", extra=wired)
    record("PROFILE: a rule without a role -> generic-rfc client gets VLAN 500, no Filter-Id",
           code == "accept" and vlan_of(out) == "500" and attr_length(out, 11) is None, out[-900:])
    pid_after = sh(["pgrep", "-f", "sbin/radiusd -fxx"]).stdout.split()
    record("LIVE: radiusd was not restarted during live changes", pid_before and pid_before == pid_after,
           "%s %s" % (pid_before, pid_after))


def db_down_cases(eapol_test, bench, prefix):
    """PostgreSQL stopped -> everything that needs a live decision is rejected."""
    subprocess.run(["pg_ctlcluster", "16", "main", "stop", "-m", "fast"], check=True)
    try:
        code, out = eapol(eapol_test, bench, SW_IN, "TLS", cert="pc1", extra=["61:d:15"])
        record("DB DOWN: EAP-TLS wired pc1 -> Reject (fail closed)", code == "reject", code)
        code, out = radclient(prefix, SW_IN, ['NAS-IP-Address = %s' % SW_IN[0], 'User-Name = "t-admin1"',
                                             'User-Password = "%s"' % ADMIN_PW])
        record("DB DOWN: PAP admin -> Reject (fail closed)", code == "reject", out[-300:])
        code, out = radclient(prefix, SW_IN, ['NAS-IP-Address = %s' % SW_IN[0], 'NAS-Port-Type = Ethernet',
                                             'User-Name = "aabbcc000001"', 'User-Password = "aabbcc000001"'])
        record("DB DOWN: MAB -> Reject (fail closed)", code == "reject", out[-300:])
    finally:
        subprocess.run(["pg_ctlcluster", "16", "main", "start"], check=True)
        for _ in range(50):
            if sh(["pg_isready", "-q"]).returncode == 0:
                break
            time.sleep(0.2)


# ----------------------------------------------------------------------------- LDAPS library
SLAPD_URL = "ldaps://127.0.0.1:636/"


def restart_slapd(bench, extra=(), urls=SLAPD_URL):
    """slapd with the bench config plus `extra` lines after TLSProtocolMin (as a daemon)."""
    conf = os.path.join(bench, "slapd", "slapd.conf")
    base = conf + ".base"
    if not os.path.exists(base):
        with open(conf) as fh, open(base, "w") as out:
            out.write(fh.read())
    with open(base) as fh:
        lines = fh.read().splitlines(True)
    with open(conf, "w") as out:
        for ln in lines:
            out.write(ln)
            if ln.startswith("TLSProtocolMin"):
                out.writelines(x + "\n" for x in extra)
    subprocess.run(["pkill", "-f", "slapd -f %s/slapd" % bench])
    for _ in range(50):
        if sh(["pgrep", "-f", "slapd -f %s/slapd" % bench]).returncode != 0:
            break
        time.sleep(0.1)
    subprocess.run(["slapd", "-f", conf, "-h", urls], check=True)
    for _ in range(50):
        if ":636 " in sh(["ss", "-Hltn"]).stdout:
            return
        time.sleep(0.1)
    raise RuntimeError("slapd did not listen on 636")


def ldap_tls_cases(prefix, bench, raddb):
    """rlm_ldap's LDAPS runs in the system OpenSSL (the private OpenLDAP build of
    tools/lib/openldap-build.sh, SPEC section 15), and tls_min_version is enforced."""
    # 1. at run time, rlm_ldap's TLS functions bind to libssl, nothing to GnuTLS or the system libldap
    d = tempfile.mkdtemp(prefix="ld-bind-", dir=bench)
    logname = os.path.join(bench, "radiusd-ldap-bindings.log")
    p = start_radiusd(prefix, raddb, logname, env=dict(os.environ, LD_DEBUG="bindings",
                                                       LD_DEBUG_OUTPUT=os.path.join(d, "b")))
    try:
        time.sleep(2)
    finally:
        stop(p)
    binds = []
    for f in os.listdir(d):
        with open(os.path.join(d, f), errors="replace") as fh:
            binds += [ln for ln in fh if re.search(r"binding file \S*/rlm_ldap\.so ", ln)]
    to_ssl = sorted({m.group(1) for ln in binds
                     for m in [re.search(r" to \S*/libssl\.so\.3 .*`(SSL_\w+)'", ln)] if m})
    other = [ln.strip() for ln in binds if re.search(r" to \S*(gnutls|/libldap[.-]|/liblber[.-])", ln)]
    with open(logname) as fh:
        bound = "Bind successful" in fh.read()
    record("LDAPS: rlm_ldap binds to the directory with its TLS in the system libssl (SSL_CTX_new, SSL_connect)",
           bound and "SSL_CTX_new" in to_ssl and "SSL_connect" in to_ssl, "bind ok %s, libssl: %s" % (bound, to_ssl[:8]))
    record("LDAPS: nothing in rlm_ldap binds to GnuTLS or the system libldap/liblber", not other and bool(binds),
           "%d bindings; %s" % (len(binds), other[:3]))
    subprocess.run(["rm", "-rf", d])

    # 2. tls_min_version: against a TLS 1.2-only directory "1.2" binds and "1.3" does not
    ldap = os.path.join(raddb, "mods-available", "ldap")
    with open(ldap) as fh:
        orig = fh.read()
    st = os.stat(ldap)

    def attempt(minv):
        t = orig.replace('tls_min_version = "1.2"', 'tls_min_version = "%s"' % minv, 1)
        with open(ldap, "w") as fh:
            fh.write(t)
        os.chown(ldap, st.st_uid, st.st_gid)
        os.chmod(ldap, st.st_mode & 0o7777)
        lg = os.path.join(bench, "radiusd-ldap-min%s.log" % minv)
        with open(lg, "w") as log:
            rp = subprocess.Popen([os.path.join(prefix, "sbin", "radiusd"), "-fxx", "-l", "stdout", "-d", raddb],
                                  stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(40):
                time.sleep(0.25)
                with open(lg) as fh:
                    txt = fh.read()
                if "Bind successful" in txt or rp.poll() is not None or "Ready to process requests" in txt:
                    break
            time.sleep(1)
        finally:
            stop(rp)
        with open(lg) as fh:
            return "Bind successful" in fh.read()

    try:
        restart_slapd(bench, ["TLSCipherSuite NORMAL:-VERS-ALL:+VERS-TLS1.2"])
        ok12 = attempt("1.2")
        ok13 = attempt("1.3")
        record("LDAPS: tls_min_version \"1.2\" binds to a TLS 1.2-only directory", ok12)
        record("LDAPS: tls_min_version \"1.3\" refuses a TLS 1.2-only directory (the setting is enforced)",
               ok12 and not ok13, "1.2 bound %s, 1.3 bound %s" % (ok12, ok13))
    finally:
        with open(ldap, "w") as fh:
            fh.write(orig)
        os.chown(ldap, st.st_uid, st.st_gid)
        os.chmod(ldap, st.st_mode & 0o7777)
        restart_slapd(bench)


# ----------------------------------------------------------------------------- directory
BIND_DN = "CN=RADIUS LDAP Bind,OU=Service Accounts,DC=example,DC=net"
QUOTE_PW = "Test-Bind'Pw with quote-1"     # the portal writes it as 'Test-Bind\'Pw ...'
# plain-LDAP port of the bench slapd for StartTLS: not 389, where a runner's own slapd (the
# Ubuntu package starts one) may already listen
STARTTLS_PORT = 3389


def helper_module():
    from importlib.machinery import SourceFileLoader
    from importlib.util import module_from_spec, spec_from_loader
    path = os.path.join(HERE, "..", "..", "helper", "radius-admin-helper")
    loader = SourceFileLoader("radius_admin_helper", path)
    mod = module_from_spec(spec_from_loader("radius_admin_helper", loader))
    loader.exec_module(mod)
    return mod


def set_bind_password(bench, pw):
    """The bind account's password in the emulated directory (as its rootdn)."""
    ldif = "dn: %s\nchangetype: modify\nreplace: userPassword\nuserPassword: %s\n" % (BIND_DN, pw)
    r = subprocess.run(["ldapmodify", "-x", "-H", "ldaps://dc01.example.net:636", "-D", "cn=admin,dc=example,dc=net",
                        "-w", BIND_PW], input=ldif, capture_output=True, text=True,
                       env=dict(os.environ, LDAPTLS_CACERT=os.path.join(bench, "pki", "ca.pem"),
                                LDAPTLS_REQCERT="demand"))
    if r.returncode != 0:
        raise RuntimeError("ldapmodify: %s" % (r.stdout + r.stderr))


def directory_cases(eapol_test, bench, prefix, raddb):
    """The directory connection as the portal writes it (SPEC section 33): the helper's rewrite of
    mods-available/ldap with StartTLS on port 3389 (slapd refuses binds without TLS), a first server
    that is down (rlm_ldap moves on to the second), and a bind password with a quote. FreeRADIUS
    must start, bind and look up groups; the helper's own login test must agree."""
    h = helper_module()
    ldap = os.path.join(raddb, "mods-available", "ldap")
    with open(ldap) as fh:
        orig = fh.read()
    st = os.stat(ldap)
    cl = h.ConfLines(orig)
    main_ = cl.section("ldap")
    d = h.check_directory_doc({
        "format": 1, "enabled": True, "transport": "starttls",
        "servers": [{"host": "127.0.0.1", "port": 1}, {"host": "dc01.example.net", "port": STARTTLS_PORT}],
        "identity": BIND_DN, "password": QUOTE_PW, "base_dn": cl.value(main_, "base_dn"),
        "ca": {"mode": "keep"}, "net_timeout": 2, "res_timeout": 10})
    rad = None
    try:
        set_bind_password(bench, QUOTE_PW)
        # "security tls=1": binds and searches only over TLS, so a missing StartTLS fails
        try:
            restart_slapd(bench, ["security tls=1"], urls=SLAPD_URL + " ldap://127.0.0.1:%d/" % STARTTLS_PORT)
        except (subprocess.CalledProcessError, RuntimeError) as e:
            record("DIRECTORY (portal): slapd with a StartTLS listener on %d starts" % STARTTLS_PORT, False, str(e))
            return
        with open(ldap, "w") as fh:
            fh.write(h.render_ldap(orig, d, "/etc/ssl/certs"))
        os.chown(ldap, st.st_uid, st.st_gid)
        os.chmod(ldap, st.st_mode & 0o7777)
        r = sh([os.path.join(prefix, "sbin", "radiusd"), "-XC", "-d", raddb])
        record("DIRECTORY (portal): rewritten mods-available/ldap passes radiusd -XC",
               "Configuration appears to be OK" in r.stdout + r.stderr, (r.stdout + r.stderr)[-600:])
        # the helper's login test against the real directory, with the system ldapwhoami
        work = tempfile.mkdtemp(prefix="dir-test-", dir=bench)
        cfg = {"ldapwhoami_bundled": os.path.join(prefix, "libexec", "ra-ldapwhoami"),
               "ldapwhoami": "/usr/bin/ldapwhoami", "work_dir": work, "raddb": raddb,
               "ldap_system_ca_dir": "/etc/ssl/certs"}
        with open(ldap) as fh:
            res = h.ldap_bind_test(cfg, d, fh.read())
        ok, why = h.ldap_verdict(res)
        record("DIRECTORY (portal): helper login test over StartTLS, first server down, quoted password",
               ok and [x["ok"] for x in res] == [False, True], why)
        bad = h.ldap_bind_test(cfg, dict(d, password="Wrong-Bind-Pw-1"), h.render_ldap(orig, d, "/etc/ssl/certs"))
        record("DIRECTORY (portal): helper login test with a wrong password -> refused (no apply)",
               not h.ldap_verdict(bad)[0] and bad[1]["badcred"], h.ldap_verdict(bad)[1])
        logname = os.path.join(bench, "radiusd-directory.log")
        rad = start_radiusd(prefix, raddb, logname)
        if eapol_test:
            code, out = eapol(eapol_test, bench, SW_IN, "TLS", cert="pc1", extra=["61:d:15"])
            record("DIRECTORY (portal): EAP-TLS pc1 -> VLAN 500 via StartTLS on the second server",
                   code == "accept" and vlan_of(out) == "500", code)
        set_admin_directory(True)
        code, out = radclient(prefix, SW_IN, ['NAS-IP-Address = %s' % SW_IN[0], 'Service-Type = Login-User',
                                              'User-Name = "netadmin"', 'User-Password = "%s"' % DIR_PW])
        record("DIRECTORY (portal): directory account netadmin (ldap_user, same servers) -> Accept",
               code == "accept", out[-400:])
        set_admin_directory(False)
    finally:
        stop(rad)
        with open(ldap, "w") as fh:
            fh.write(orig)
        os.chown(ldap, st.st_uid, st.st_gid)
        os.chmod(ldap, st.st_mode & 0o7777)
        restart_slapd(bench)
        set_bind_password(bench, BIND_PW)


# ----------------------------------------------------------------------------- RadSec
# radsecproxy (Ubuntu package, bench only) plays the access point: radclient/eapol_test
# talk UDP to it and it forwards over RadSec (TLS, TCP 2083) to radiusd with the given
# client certificate. render.py configures client ap-radsec at 127.0.0.1 expecting the
# certificate name pc1.example.net.
RADSEC_PORT = 2083
PROXY_SECRET = "TestRadsecProxySecret0123"     # UDP leg inside the bench only
PROXIES = {"pc1": 18141, "pc2": 18142, "rogue": 18143, "pc5": 18144}   # 18120/18121: second factor


def start_radsecproxy(bench, cert, port):
    pki = os.path.join(bench, "pki")
    d = os.path.join(bench, "radsecproxy")
    os.makedirs(d, exist_ok=True)
    conf = os.path.join(d, cert + ".conf")
    with open(conf, "w") as fh:
        fh.write("ListenUDP 127.0.0.1:%d\nLogLevel 3\nLogDestination file://%s/%s.log\n"
                 "tls bench {\n\tCACertificateFile %s/ca.pem\n\tCertificateFile %s/%s.pem\n"
                 "\tCertificateKeyFile %s/%s.key\n}\n"
                 "client bench-udp {\n\thost 127.0.0.1\n\ttype udp\n\tsecret %s\n}\n"
                 "server radius-admin {\n\thost radius.example.net\n\tport %d\n\ttype tls\n\ttls bench\n"
                 "\tsecret radsec\n\tStatusServer off\n}\n"
                 "realm * {\n\tserver radius-admin\n}\n"
                 % (port, d, cert, pki, pki, cert, pki, cert, PROXY_SECRET, RADSEC_PORT))
    out = open(os.path.join(d, cert + ".out"), "w")
    p = subprocess.Popen(["radsecproxy", "-f", "-c", conf], stdout=out, stderr=subprocess.STDOUT)
    for _ in range(50):
        time.sleep(0.1)
        if ":%d " % port in sh(["ss", "-lun"]).stdout:
            return p
        if p.poll() is not None:
            break
    raise RuntimeError("radsecproxy (%s) did not start, see %s/%s.out" % (cert, d, cert))


def tls_probe(bench, cert="pc1", source=None, version=None):
    """Raw TLS handshake to the RadSec port. Returns (negotiated version or None, error text)."""
    import socket
    import ssl
    pki = os.path.join(bench, "pki")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE            # the server is what is being tested
    ctx.load_cert_chain(os.path.join(pki, cert + ".pem"), os.path.join(pki, cert + ".key"))
    if version is not None:
        ctx.set_ciphers("DEFAULT@SECLEVEL=0")
        ctx.minimum_version = ctx.maximum_version = version
    try:
        raw = socket.create_connection(("127.0.0.1", RADSEC_PORT), timeout=5,
                                       source_address=(source, 0) if source else None)
        with ctx.wrap_socket(raw) as s:
            s.settimeout(3)
            ver = s.version()
            try:
                closed = s.recv(1) == b""          # the server hangs up on refused clients
            except (socket.timeout, ssl.SSLError, OSError):
                closed = False
            return (None, "closed after handshake") if closed else (ver, "")
    except (OSError, ssl.SSLError) as e:
        return None, str(e)


def radsec_cases(eapol_test, bench, prefix):
    import ssl

    def via(cert):
        """(radclient client tuple, UDP address of the radsecproxy using this certificate)"""
        return ("127.0.0.1", PROXY_SECRET), "127.0.0.1:%d" % PROXIES[cert]
    eth =['NAS-IP-Address = 127.0.0.1', 'NAS-Port-Type = Ethernet', 'Service-Type = Call-Check',
           'User-Name = "aabbcc000001"', 'User-Password = "aabbcc000001"',
           'Calling-Station-Id = "AA-BB-CC-00-00-01"']
    procs = []
    try:
        for cert, port in PROXIES.items():
            procs.append(start_radsecproxy(bench, cert, port))
        client, server = via("pc1")
        code, out = radclient(prefix, client, eth, server=server)
        record("RADSEC: MAB over RadSec with the expected certificate -> Accept VLAN 120",
               code == "accept" and 'Tunnel-Private-Group-Id:0 = "120"' in out, out[-500:])
        code, out = eapol(eapol_test, bench, client, "TLS", cert="pc2", extra=["61:d:15"], port=PROXIES["pc1"])
        record("RADSEC: EAP-TLS pc2 inside the pc1 RadSec connection -> pc2's VLAN 510",
               code == "accept" and vlan_of(out) == "510", code + " " + str(vlan_of(out)))
        cn = psql("SELECT coalesce(cert_cn,'') FROM radpostauth WHERE username='host/pc2.example.net'"
                  " AND reply='Access-Accept' ORDER BY id DESC LIMIT 1").strip()
        record("RADSEC: the logged client certificate is the EAP-TLS one (pc2), not the connection's (pc1)",
               "pc2" in cn and "pc1" not in cn, cn)
        client, server = via("pc2")
        code, out = radclient(prefix, client, eth, server=server)
        reason = psql("SELECT coalesce(reason,'') FROM radpostauth WHERE username='aabbcc000001'"
                      " ORDER BY id DESC LIMIT 1").strip()
        record("RADSEC: certificate name other than the client's expected name -> Reject",
               code == "reject" and "RadSec certificate does not match" in reason, code + " " + reason)
        for cert, why in (("rogue", "certificate from an untrusted CA"), ("pc5", "revoked certificate (OCSP)")):
            client, server = via(cert)
            code, out = radclient(prefix, client, eth, server=server)
            record("RADSEC: %s -> no answer (TLS refused)" % why, code == "none", code)
        ver, err = tls_probe(bench, version=ssl.TLSVersion.TLSv1_2)
        record("RADSEC: TLS 1.2 handshake accepted", ver == "TLSv1.2", err)
        ver, err = tls_probe(bench, version=ssl.TLSVersion.TLSv1_3)
        record("RADSEC: TLS 1.3 handshake accepted", ver == "TLSv1.3", err)
        ver, err = tls_probe(bench, version=ssl.TLSVersion.TLSv1_1)
        record("RADSEC: TLS 1.1 refused by the server", ver is None and "NO_PROTOCOLS_AVAILABLE" not in err, err)
        ver, err = tls_probe(bench, source=SW_IN[0])
        record("RADSEC: connection from an address that is not a RadSec client -> refused", ver is None, err)
    finally:
        for p in procs:
            stop(p)


def sql_args_audit(logname):
    """Every radius_admin_*_hex() call in the debug log must carry hex-only arguments
    (the MAB MAC argument is the policy-built AA-BB-CC-DD-EE-FF form)."""
    pat_src = re.compile(r"radius_admin_admin_source_ok_hex\('([0-9a-f]*)'\)$")
    pat_mab = re.compile(r"SELECT radius_admin_mab_hex\('[0-9A-F]{2}(-[0-9A-F]{2}){5}', '([0-9a-f]{8})?', '([0-9a-f]{2})*'\)$")
    bad, n, kinds = [], 0, set()
    with open(logname, errors="replace") as fh:
        for ln in fh:
            if "Executing select query:" not in ln:
                continue
            q_ = ln.split("Executing select query: ", 1)[1].rstrip("\n")
            m = re.search(r"radius_admin_vlan(_rule)?_hex\(", q_)
            if m:
                n += 1
                kinds.add(m.group(0))
                fn = m.group(0)[:-1]
                if not q_.startswith("SELECT %s(" % fn):
                    bad.append(q_[:160])
                    continue
                full = re.fullmatch(r"SELECT %s\((true|false), '[0-9a-f]*', '(,[0-9a-f]+)*'\)" % fn, q_)
                # the debug log cuts very long lines (~10 KB); the visible part must
                # still be a hex-only prefix of the same shape
                cut = re.fullmatch(r"SELECT %s\((true|false), '[0-9a-f]*', '(,[0-9a-f]+)*,?[0-9a-f]*" % fn, q_)
                if not (full or (len(q_) > 8000 and cut)):
                    bad.append(q_[:160])
            elif "radius_admin_admin_source_ok_hex(" in q_:
                n += 1
                if not pat_src.search(q_):
                    bad.append(q_[:160])
            elif "radius_admin_mfa_hex(" in q_:
                n += 1
                kinds.add("mfa")
                if not re.fullmatch(r"SELECT radius_admin_mfa_hex\('[0-9a-f]*', '[0-9a-f]*', '(local|directory)'\)", q_):
                    bad.append(q_[:160])
            elif "radius_admin_dot1x_user_hex(" in q_:
                n += 1
                kinds.add("dot1x_user")
                if not re.fullmatch(r"SELECT radius_admin_dot1x_user_hex\('[0-9a-f]*'\)", q_):
                    bad.append(q_[:160])
            elif "radius_admin_dot1x_nt_hex(" in q_:
                n += 1
                kinds.add("dot1x_nt")
                if not re.fullmatch(r"SELECT radius_admin_dot1x_nt_hex\('[0-9a-f]*'\)", q_):
                    bad.append(q_[:160])
            elif "radius_admin_dot1x_vlan_rule_hex(" in q_:
                n += 1
                kinds.add("dot1x_vlan")
                if not re.fullmatch(r"SELECT radius_admin_dot1x_vlan_rule_hex\('[0-9a-f]*', (true|false), '[0-9a-f]*'\)", q_):
                    bad.append(q_[:160])
            elif "radius_admin_mab_hex(" in q_:
                n += 1
                kinds.add("mab")
                if not pat_mab.search(q_):
                    bad.append(q_[:160])
            elif ("radius_admin_vlan(" in q_ or "radius_admin_admin_source_ok(" in q_
                  or "FROM mab_device" in q_):
                bad.append("non-hex function or direct table query used: " + q_[:120])
    record("AUDIT: all %d live-policy SQL calls in the log carry hex-only arguments" % n, n > 20 and not bad,
           str(bad[:3]))
    record("AUDIT: the policy uses radius_admin_vlan_rule_hex and radius_admin_mab_hex",
           "radius_admin_vlan_rule_hex(" in kinds and "mab" in kinds and "radius_admin_vlan_hex(" not in kinds
           and {"dot1x_user", "dot1x_vlan", "dot1x_nt", "mfa"} <= kinds,
           str(sorted(kinds)))


def postauth_checks():
    # unit separator (0x1f) between columns: user names from injection cases contain '|'
    rows = psql("SELECT concat_ws(chr(31), username, coalesce(reply,''), coalesce(authmethod,''), "
                "coalesce(vlan,''), coalesce(certsan,''), coalesce(host(nasipaddress),''), "
                "coalesce(nasporttype,'')) FROM radpostauth ORDER BY id")
    rows = [r.split(chr(31)) for r in rows.splitlines() if r]
    record("radpostauth has rows", len(rows) > 10, str(len(rows)))
    cols = psql("SELECT string_agg(column_name, ',') FROM information_schema.columns "
                "WHERE table_name='radpostauth'")
    record("radpostauth has no password column", "pass" not in cols.split(","), cols)
    dump = psql("SELECT coalesce(string_agg(t::text, E'\\n'), '') FROM radpostauth t")
    from render import MFA_REMOTE_PASSWORD
    leaked = [p for p in (ADMIN_PW, LEGACY_PW, DOT1X_PW, DIR_PW, "wrong-password", MFA_REMOTE_PASSWORD) if p in dump]
    record("no password text anywhere in radpostauth", not leaked, str(leaked))

    def find(user, reply, method, vlan=None):
        for r in rows:
            if r[0] == user and r[1] == reply and r[2] == method and (vlan is None or r[3] == vlan):
                return r
        return None
    record("radpostauth: pap-admin Accept logged", find("t-admin1", "Access-Accept", "pap-admin") is not None)
    record("radpostauth: pap-admin Reject logged (REJECT path)", find("t-admin1", "Access-Reject", "pap-admin") is not None)
    record("radpostauth: mab Accept with vlan 120", find("aabbcc000001", "Access-Accept", "mab", "120") is not None)
    record("radpostauth: mab Reject logged", find("aabbcc0000ff", "Access-Reject", "mab") is not None)
    r = find("host/pc1.example.net", "Access-Accept", "eap-tls", "500")
    record("radpostauth: eap-tls Accept with vlan 500 and certsan", r is not None and r[4] == "pc1.example.net",
           str(r))
    record("radpostauth: eap-tls Reject logged", find("host/pc4.example.net", "Access-Reject", "eap-tls") is not None)
    record("radpostauth: nasipaddress recorded", all(r[5] for r in rows), str([r for r in rows if not r[5]][:2]))
    detail = psql("SELECT coalesce(rule_id::text,'')||'|'||coalesce(cert_cn,'')||'|'||coalesce(cert_issuer,'')||'|'||"
                  "coalesce(cert_serial,'')||'|'||coalesce(cert_expiry,'')||'|'||coalesce(ad_groups_hex,'')||'|'||"
                  "coalesce(cert_subject,'') FROM radpostauth WHERE username='host/pc1.example.net'"
                  " AND reply='Access-Accept' AND vlan='500' ORDER BY id LIMIT 1").split("|")
    rule_vlan = psql("SELECT id FROM ui.access_rule WHERE vlan=500 AND connection='wired' AND enabled"
                  " ORDER BY priority, id LIMIT 1").strip()
    record("radpostauth detail: eap-tls Accept records the access rule that assigned the VLAN",
           len(detail) == 7 and detail[0] == rule_vlan, str(detail[:1]) + " rule " + rule_vlan)
    record("radpostauth detail: client certificate CN, issuer, serial, expiry and subject recorded",
           len(detail) == 7 and all(detail[1:5]) and detail[6], str(detail))
    groups = []
    if len(detail) == 7 and detail[5]:
        try:
            groups = [bytes.fromhex(h).decode() for h in detail[5].split(",")[1:]]
        except ValueError:
            groups = ["<bad hex>"]
    record("radpostauth detail: AD groups recorded (hex list decodes to group names)",
           any(g.lower() == "wired-office" or g.lower().startswith("wired") for g in groups), str(groups[:5]))
    record("radpostauth detail: each AD group recorded once (memberOf + membership_filter)",
           bool(groups) and len(groups) == len(set(groups)), str(groups))

    def reason(user, reply="Access-Reject"):
        return psql("SELECT coalesce(reason,'') FROM radpostauth WHERE username=%s AND reply=%s ORDER BY id DESC"
                    " LIMIT 1" % (q(user), q(reply))).strip()
    for user, want in (("aabbcc0000ff", "not registered"), ("aabbcc000002", "disabled"),
                       ("aabbcc000003", "expired"), ("t-notgroup", "not in group net-admins"),
                       ("host/pc4.example.net", "no enabled access rule")):
        got = reason(user)
        record("radpostauth reason for %s contains %r" % (user, want), want in got, got)
    got = psql("SELECT coalesce(reason,'') FROM radpostauth WHERE authmethod='pap-admin' AND reply='Access-Reject'"
               " AND reason LIKE '%%management subnet%%' LIMIT 1").strip()
    record("radpostauth reason: admin login from outside the management subnet", bool(got), got)
    got = psql("SELECT count(*) FROM radpostauth WHERE nasportid = 'gi1/0/7'").strip()
    record("radpostauth detail: NAS-Port-Id recorded", got not in ("", "0"), got)
    record("radpostauth: 'other' fallback used for unknown user",
           find("nosuchuser", "Access-Reject", "pap-admin") is not None or
           any(r[2] == "other" for r in rows), "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--bench", required=True)
    ap.add_argument("--eapol-test")
    a = ap.parse_args()
    bench = os.path.abspath(a.bench)
    os.makedirs(bench, exist_ok=True)
    keeper_stop = threading.Event()
    threading.Thread(target=keep_traversable, args=((a.prefix, bench), keeper_stop), daemon=True).start()
    if not os.path.exists(os.path.join(bench, "pki", "ca.pem")):
        subprocess.run([os.path.join(HERE, "make-test-pki.sh"), os.path.join(bench, "pki")], check=True)
    sandbox_prereqs()
    subprocess.run(["pkill", "-f", "slapd -f %s/slapd" % bench])
    subprocess.run([os.path.join(HERE, "start-slapd.sh"), bench, BIND_PW], check=True)
    ocsp = start_ocsp(bench)
    raddb = os.path.join(bench, "raddb")
    rad = None
    fakes = []
    try:
        seed_db()
        subprocess.run([os.path.join(HERE, "build-raddb.sh"), a.prefix, bench, BIND_PW], check=True,
                       stdout=subprocess.DEVNULL)
        traverse_ok(a.prefix, raddb)
        r = sh([os.path.join(a.prefix, "sbin", "radiusd"), "-XC", "-d", raddb])
        record("radiusd -XC", "Configuration appears to be OK" in r.stdout + r.stderr, (r.stdout + r.stderr)[-800:])
        # every example on the custom policy help page loads (then the bench policy again)
        policy = os.path.join(raddb, "policy.d", "radius-admin")
        os.replace(policy, policy + ".bench")
        try:
            subprocess.run([sys.executable, os.path.join(HERE, "render.py"), "--help-recipes", policy], check=True)
            os.chmod(policy, os.stat(policy + ".bench").st_mode & 0o777)
            r = sh([os.path.join(a.prefix, "sbin", "radiusd"), "-XC", "-d", raddb])
            record("HELP: the custom policy examples of the help page load (radiusd -XC)",
                   "Configuration appears to be OK" in r.stdout + r.stderr, (r.stdout + r.stderr)[-800:])
        finally:
            os.replace(policy + ".bench", policy)
        logname = os.path.join(bench, "radiusd-base.log")
        rad = start_radiusd(a.prefix, raddb, logname)
        with open(logname) as fh:
            forced = [ln.strip() for ln in fh if 'forcing to "response_window' in ln]
        record("no home server's response_window is cut by max_request_time", not forced, " | ".join(forced))
        for priv15 in (False, True):
            set_priv15(priv15)  # live setting, no restart
            pap_cases(a.prefix, priv15)
        set_priv15(False)
        admin_directory_cases(a.prefix)
        fakes = start_mfa_fakes()
        mfa_cases(a.prefix)
        mab_cases(a.prefix)
        if a.eapol_test:
            eap_cases(a.eapol_test, bench, logname)
            ttls_cases(a.eapol_test, bench, a.prefix, logname)
            peap_cases(a.eapol_test, bench, a.prefix)
            cert_mab_cases(a.eapol_test, bench, a.prefix)
            injection_cases(a.eapol_test, bench, a.prefix, logname)
            live_cases(a.eapol_test, bench, a.prefix, logname)
            radsec_cases(a.eapol_test, bench, a.prefix)
            db_down_cases(a.eapol_test, bench, a.prefix)
            # Recovery without restart: the sql pool retries after pool.retry_delay
            # (30 s, unchanged from the original config).
            time.sleep(31)
            code, out = eapol(a.eapol_test, bench, SW_IN, "TLS", cert="pc1", extra=["61:d:15"])
            record("DB back (after pool retry_delay 30 s): EAP-TLS pc1 -> VLAN 500, no restart",
                   code == "accept" and vlan_of(out) == "500", code)
        else:
            record("EAP-TLS cases (eapol_test not given) - NOT RUN", False)
        stop(rad)
        rad = None
        ldap_tls_cases(a.prefix, bench, raddb)
        directory_cases(a.eapol_test, bench, a.prefix, raddb)
        sql_args_audit(os.path.join(bench, "radiusd-base.log"))
        postauth_checks()
    finally:
        keeper_stop.set()
        stop(rad)
        stop(ocsp)
        for f in fakes:
            stop(f)
        subprocess.run(["pkill", "-f", "slapd -f %s/slapd" % bench])
    failed = [r for r in results if not r[1]]
    print("\n%d passed, %d failed" % (len(results) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
