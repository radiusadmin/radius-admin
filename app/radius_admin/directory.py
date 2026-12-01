"""The directory (LDAP) connection managed in the portal (SPEC section 33): servers, LDAPS or
StartTLS (never unencrypted), the bind account and password, the search base, how the
directory's certificate is verified, and two timeouts. Stored in ui.directory (one row; no row:
mods-available/ldap stays as installed) and staged for the helper as the `directory` file, which
rewrites only those lines of the live module and logs in to the directory before installing it."""
import ipaddress
import json
import re

from . import certs, db

TRANSPORTS = {"ldaps": ("LDAPS", 636), "starttls": ("StartTLS", 389)}
CA_MODES = {"keep": "Keep the CA setting that is installed",
            "client_ca": "The client certificate CA (Certificates page)",
            "system": "The operating system's trusted CAs",
            "upload": "A CA certificate uploaded here"}
MAX_SERVERS = 8
HOST_RE = re.compile(r"(?=.{1,253}\Z)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
                     r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
DN_RE = re.compile(r"[^'\"\\$`{}\x00-\x1f\x7f]{1,512}\Z")
PASSWORD_BAD = re.compile(r"[\x00-\x1f\x7f\\]")
AAD = b"radius-admin:directory:password"
COLS = ("enabled, transport, servers, identity, password_enc, base_dn, ca_mode, ca_pem, net_timeout, res_timeout,"
        " updated_at, updated_by")


class DirectoryError(ValueError):
    """A setting the form or the stored row cannot use; the message names the field."""

    def __init__(self, field, message):
        super().__init__(message)
        self.field = field


# ------------------------------------------------------------------ parsing and checks
def parse_servers(text, transport):
    """The servers field: one per line, `host`, `host:port`, `[IPv6]:port` or a bare IPv6 address.
    Returns [{host, port}] in order."""
    default = TRANSPORTS[transport][1]
    out = []
    for raw in (text or "").replace(",", "\n").splitlines():
        s = raw.strip()
        if not s:
            continue
        s = re.sub(r"^ldaps?://", "", s, flags=re.I).rstrip("/")
        host, port = s, default
        m = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::([0-9]{1,5}))?", s)
        if m:
            host, port = m.group(1), int(m.group(2)) if m.group(2) else default
        elif s.count(":") == 1:
            host, p = s.split(":")
            if not p.isdigit():
                raise DirectoryError("servers", "%s: the port must be a number" % s)
            port = int(p)
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            if not HOST_RE.match(host):
                raise DirectoryError("servers", "%s is not a host name or IP address" % raw.strip()[:80])
            host = host.lower()
        if not 1 <= port <= 65535:
            raise DirectoryError("servers", "%s: the port must be 1-65535" % raw.strip()[:80])
        if {"host": host, "port": port} in out:
            raise DirectoryError("servers", "%s is listed twice" % raw.strip()[:80])
        out.append({"host": host, "port": port})
    if not out:
        raise DirectoryError("servers", "give at least one directory server")
    if len(out) > MAX_SERVERS:
        raise DirectoryError("servers", "at most %d servers" % MAX_SERVERS)
    return out


def format_server(s, transport):
    host = "[%s]" % s["host"] if ":" in s["host"] else s["host"]
    return host if s["port"] == TRANSPORTS[transport][1] else "%s:%d" % (host, s["port"])


def servers_text(servers, transport):
    return "\n".join(format_server(s, transport) for s in servers)


def check_dn(field, value, label):
    if not value:
        raise DirectoryError(field, "give the %s" % label)
    if not DN_RE.match(value):
        raise DirectoryError(field, "the %s may not contain quotes, backslashes, $, braces or control characters"
                             % label)
    return value


ACCOUNT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
DC_RE = re.compile(r"\s*dc\s*=\s*([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)\s*\Z", re.I)


def domain_of(base_dn):
    """example.net from dc=example,dc=net (the DC= parts of a DN, in order), or None."""
    parts = [DC_RE.match(p) for p in (base_dn or "").split(",")]
    dcs = [m.group(1).lower() for m in parts if m]
    return ".".join(dcs) if dcs else None


def complete_identity(identity, base_dn):
    """The bind account as FreeRADIUS needs it. A full DN (CN=…) and user@domain stay as they are;
    a bare account name (radius-bind) becomes name@domain, the domain from the search base's DC=
    parts. Returns (identity, filled_in)."""
    if "=" in identity or "@" in identity:
        return identity, False
    if not ACCOUNT_RE.match(identity):
        raise DirectoryError("identity", "give the bind account as an account name (radius-bind), user@domain "
                             "(radius-bind@example.net) or a full DN (CN=RADIUS LDAP Bind,OU=…,DC=example,DC=net)")
    domain = domain_of(base_dn)
    if not domain:
        raise DirectoryError("identity", "an account name alone needs a search base with DC= parts "
                             "(dc=example,dc=net) to add the domain; or give user@domain or the full DN")
    return "%s@%s" % (identity, domain), True


def check_password(pw):
    if len(pw) > 256:
        raise DirectoryError("password", "the bind password is longer than 256 characters")
    if PASSWORD_BAD.search(pw):
        raise DirectoryError("password", "the bind password may not contain a backslash or control characters"
                             " (FreeRADIUS cannot hold one in its configuration): change it in the directory first")
    return pw


def check_timeout(field, value, lo, hi, label):
    try:
        v = int(value)
    except (TypeError, ValueError):
        raise DirectoryError(field, "the %s must be a number of seconds" % label)
    if not lo <= v <= hi:
        raise DirectoryError(field, "the %s must be %d-%d seconds" % (label, lo, hi))
    return v


# ------------------------------------------------------------------ storage
def load(conn=None):
    r = db.query_one("SELECT " + COLS + " FROM ui.directory WHERE id = 1", conn=conn)
    if r is None:
        return None
    r = dict(r)
    if isinstance(r["servers"], str):
        r["servers"] = json.loads(r["servers"])
    r["password_set"] = r["password_enc"] is not None
    return r


def password(row, datakey):
    if row is None or row["password_enc"] is None:
        return None
    return datakey.decrypt(bytes(row["password_enc"]), AAD).decode("utf-8")


def save(values, new_password, datakey, actor):
    """values: enabled, transport, servers, identity, base_dn, ca_mode, ca_pem, net_timeout,
    res_timeout. new_password: str to set, None to keep the stored one (or the installed one)."""
    enc = datakey.encrypt(new_password.encode("utf-8"), AAD) if new_password is not None else None
    db.execute(
        "INSERT INTO ui.directory (id, enabled, transport, servers, identity, password_enc, base_dn, ca_mode, ca_pem,"
        " net_timeout, res_timeout, updated_at, updated_by)"
        " VALUES (1, %(enabled)s, %(transport)s, %(servers)s::jsonb, %(identity)s, %(enc)s, %(base_dn)s, %(ca_mode)s,"
        " %(ca_pem)s, %(net_timeout)s, %(res_timeout)s, now(), %(actor)s)"
        " ON CONFLICT (id) DO UPDATE SET enabled = EXCLUDED.enabled, transport = EXCLUDED.transport,"
        " servers = EXCLUDED.servers, identity = EXCLUDED.identity,"
        " password_enc = COALESCE(EXCLUDED.password_enc, ui.directory.password_enc), base_dn = EXCLUDED.base_dn,"
        " ca_mode = EXCLUDED.ca_mode, ca_pem = EXCLUDED.ca_pem, net_timeout = EXCLUDED.net_timeout,"
        " res_timeout = EXCLUDED.res_timeout, updated_at = now(), updated_by = EXCLUDED.updated_by",
        dict(values, servers=json.dumps(values["servers"]), enc=enc, actor=actor))


def set_enabled(enabled, actor):
    db.execute("UPDATE ui.directory SET enabled = %s, updated_at = now(), updated_by = %s WHERE id = 1",
               (enabled, actor))


def forget():
    db.execute("DELETE FROM ui.directory WHERE id = 1")


# ------------------------------------------------------------------ helper documents
def document(row, datakey, password_override=None):
    """The helper's directory document (staged file and ldap_test) for a row (or the same keys)."""
    if not row["enabled"]:
        return {"format": 1, "enabled": False}
    d = {"format": 1, "enabled": True, "transport": row["transport"], "servers": list(row["servers"]),
         "identity": row["identity"], "base_dn": row["base_dn"],
         "ca": {"mode": row["ca_mode"]} if row["ca_mode"] != "upload" else {"mode": "upload", "pem": row["ca_pem"]},
         "net_timeout": row["net_timeout"], "res_timeout": row["res_timeout"]}
    pw = password_override if password_override is not None else password(row, datakey)
    if pw is not None:
        d["password"] = pw
    return d


def render(conn, datakey):
    """The staged `directory` file, or None while the portal does not manage the directory."""
    row = load(conn)
    if row is None:
        return None
    return json.dumps(document(row, datakey), sort_keys=True, indent=1) + "\n"


def summary(text):
    """The staged file as lines an admin can review: never the password."""
    if not text:
        return ""
    try:
        d = json.loads(text)
    except ValueError:
        return "(unreadable)"
    if not d.get("enabled"):
        return "[Directory]\n  off: directory lookups fail (EAP-TLS and directory accounts are rejected)\n"
    t = d.get("transport", "ldaps")
    out = ["[Directory]", "  connection: %s" % TRANSPORTS.get(t, (t,))[0]]
    for i, s in enumerate(d.get("servers") or []):
        out.append("  server %d: %s port %s" % (i + 1, s.get("host"), s.get("port")))
    out.append("  bind account: %s" % d.get("identity", ""))
    out.append("  bind password: %s" % ("set in the portal" if "password" in d else "kept as installed"))
    out.append("  search base: %s" % d.get("base_dn", ""))
    ca = d.get("ca") or {}
    out.append("  CA: %s" % CA_MODES.get(ca.get("mode"), ca.get("mode")))
    if ca.get("mode") == "upload":
        try:
            for c in certs.load_certs(ca.get("pem", "")):
                desc = certs.describe(c)
                out.append("    %s, valid until %s, SHA-256 %s" % (desc["subject"],
                                                                 desc["not_after"].strftime("%Y-%m-%d"),
                                                                 desc["sha256"][:23]))
        except certs.CertError as e:
            out.append("    %s" % e)
    out.append("  timeouts: connect %ss, search %ss" % (d.get("net_timeout"), d.get("res_timeout")))
    return "\n".join(out) + "\n"


def password_changed(old_text, new_text):
    """True when only the staged bind password differs (the summary never shows it)."""
    def pw(t):
        try:
            return json.loads(t).get("password") if t else None
        except ValueError:
            return None
    return pw(old_text) != pw(new_text)


# ------------------------------------------------------------------ the installed file
def from_status(st):
    """Form values prefilled from the helper's ldap_status (a directory not managed here yet)."""
    v = {"enabled": True, "transport": "ldaps", "servers": [], "identity": "", "base_dn": "",
         "ca_mode": "keep", "ca_pem": None, "net_timeout": 1, "res_timeout": 10, "plain": False}
    if not st or not st.get("ok") or not st.get("configured"):
        return v
    v["enabled"] = bool(st.get("enabled"))
    servers = [s for s in st.get("servers") or [] if s.get("host")]
    if st.get("start_tls"):
        v["transport"] = "starttls"
    elif any(s.get("scheme") == "ldap" for s in servers):
        v["transport"] = "starttls"     # installed without encryption: offered as StartTLS, flagged
        v["plain"] = True
    # one transport for all servers: a server on the other scheme's default port moves to this one's
    other = {"ldaps": 389, "starttls": 636}[v["transport"]]
    v["servers"] = [{"host": s["host"], "port": TRANSPORTS[v["transport"]][1] if s["port"] == other else s["port"]}
                    for s in servers if s.get("port")]
    v["identity"] = st.get("identity") or ""
    v["base_dn"] = st.get("base_dn") or ""
    mode = (st.get("ca") or {}).get("mode")
    v["ca_mode"] = mode if mode in ("client_ca", "system") else "keep"
    for k, lo, hi in (("net_timeout", 1, 30), ("res_timeout", 2, 120)):
        x = st.get(k)
        if isinstance(x, int) and lo <= x <= hi:
            v[k] = x
    return v
