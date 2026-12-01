"""Domain services shared by views and the CLI: settings, rendering, pending state,
staging files, user/account operations."""
import base64
import datetime
import functools
import os
import re
import shutil
import tempfile
import zoneinfo

from cryptography.exceptions import InvalidTag
from flask import current_app, g

from . import db, vendors
from .crypto import sha256_hex

SETTING_KEYS = ("admin_subnet", "admin_priv15", "custom_policy", "banner_text", "mab_default_vlan",
                "radsec_enabled", "radsec_listen", "radsec_port", "radsec_max_connections",
                "radsec_idle_timeout", "radsec_ocsp", "radsec_ocsp_url",
                "saml_enabled", "saml_idp_metadata", "saml_entity_id", "saml_group_attribute",
                "saml_name_attribute", "saml_local_login", "setup_skipped", "setup_finished",
                "session_idle_minutes", "session_absolute_hours", "stepup_minutes",
                "update_channel", "update_mode", "update_window_day", "update_window_hour",
                "update_check_requested", "display_timezone", "dot1x_ttls",
                "dot1x_ttls_directory", "dot1x_peap", "dot1x_peap_directory", "default_vendor_profile",
                "admin_directory", "admin_directory_groups", "eap_ocsp", "eap_ocsp_url")
RADSEC_KEYS = ("enabled", "listen", "port", "max_connections", "idle_timeout", "ocsp", "ocsp_url")
SAML_KEYS = ("enabled", "idp_metadata", "entity_id", "group_attribute", "name_attribute", "local_login")
DEFAULT_BANNER = ("This system is for authorized use only. Activity on this system is "
                  "monitored and recorded.")


def unlang():
    # Imported lazily so the app still starts (and shows a clear error) if the
    # FR engineer's module is broken.
    from . import unlang as mod
    return mod


# ---------------------------------------------------------------- settings
def directory_groups(text):
    """Group names from a one-per-line setting: trimmed, blanks dropped, each name once
    (case-insensitively, first spelling kept)."""
    out, seen = [], set()
    for line in (text or "").splitlines():
        name = line.strip()
        if name and name.lower() not in seen:
            seen.add(name.lower())
            out.append(name)
    return out


def get_settings(conn=None):
    rows = db.query("SELECT key, value FROM ui.setting", conn=conn)
    raw = {r["key"]: r["value"] for r in rows}
    default_profile = raw.get("default_vendor_profile", "")
    if default_profile not in vendors.builtin_ids() and default_profile not in vendors.custom_profiles(conn):
        default_profile = vendors.DEFAULT_ID
    return {
        # vendor profile of clients that do not name one (SPEC section 26)
        "default_vendor_profile": default_profile,
        "admin_subnet": raw.get("admin_subnet", "192.0.2.0/24"),
        "admin_priv15": raw.get("admin_priv15", "false").lower() == "true",
        # device admin logins with directory accounts in these groups (SPEC section 28)
        "admin_directory": raw.get("admin_directory", "false") == "true",
        "admin_directory_groups": directory_groups(raw.get("admin_directory_groups", "")),
        "custom_policy": raw.get("custom_policy", ""),
        "banner_text": raw.get("banner_text") or DEFAULT_BANNER,
        "mab_default_vlan": raw.get("mab_default_vlan", ""),
        # 802.1X with a username and password (EAP-TTLS/PAP, local users; SPEC section 18)
        "dot1x_ttls": raw.get("dot1x_ttls", "false") == "true",
        # ... also for directory accounts (LDAP bind as the user; SPEC section 19)
        "dot1x_ttls_directory": raw.get("dot1x_ttls_directory", "false") == "true",
        # PEAP-MSCHAPv2 for local users that allow it (SPEC section 20; never with require_fips)
        "dot1x_peap": raw.get("dot1x_peap", "false") == "true",
        # ... also for directory accounts, through ntlm_auth (joined server; SPEC section 21)
        "dot1x_peap_directory": raw.get("dot1x_peap_directory", "false") == "true",
        # RadSec listener, as stored (strings); validated by unlang.validate_radsec_settings
        "radsec": {k: raw["radsec_" + k] for k in RADSEC_KEYS if "radsec_" + k in raw},
        # portal single sign-on (sso.settings normalizes)
        "saml": {k: raw["saml_" + k] for k in SAML_KEYS if "saml_" + k in raw},
        # first-run setup checklist (views/setup.py)
        "setup_skipped": [k for k in raw.get("setup_skipped", "").split(",") if k],
        "setup_finished": raw.get("setup_finished", "false") == "true",
        # console session limits as stored ('' = the config file's value; see session_limits())
        "session": {k: raw.get(k, "") for k in ("session_idle_minutes", "session_absolute_hours", "stepup_minutes")},
        # updates (SPEC section 16; views/updates.py validates)
        "update": {"channel": raw.get("update_channel", "main"), "mode": raw.get("update_mode", "notify"),
                   "window_day": raw.get("update_window_day", "sun"),
                   "window_hour": raw.get("update_window_hour", "3"),
                   "requested": raw.get("update_check_requested", "")},
        # IANA zone for times shown in the console (display_zone() validates)
        "display_timezone": raw.get("display_timezone") or "UTC",
        # OCSP for EAP-TLS managed in the portal (SPEC section 30): keep | off | on, and the responder
        "eap_ocsp": raw.get("eap_ocsp") or "keep",
        "eap_ocsp_url": raw.get("eap_ocsp_url", ""),
    }


@functools.cache
def timezones():
    """IANA zone names known to the system (tzdata), UTC first. Scanned once per process."""
    return ["UTC"] + sorted(z for z in zoneinfo.available_timezones() if z != "UTC")


def valid_timezone(name):
    """The IANA zone for name, or None. Only names from the system zone list, so a crafted
    value cannot point ZoneInfo at a file path. UTC works without tzdata."""
    if name == "UTC":
        return datetime.timezone.utc
    if name not in timezones():
        return None
    try:
        return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        return None


def display_zone():
    """The zone console pages show times in: the display_timezone setting, read once per
    request; UTC outside a request or when the stored name is not a known zone."""
    from flask import has_app_context
    if not has_app_context():
        return datetime.timezone.utc
    if "display_zone" not in g:
        try:
            row = db.query_one_optional("SELECT value FROM ui.setting WHERE key = 'display_timezone'")
        except Exception:                       # no database (error pages): still render times
            row = None
        g.display_zone = (row and valid_timezone(row["value"])) or datetime.timezone.utc
    return g.display_zone


def session_limits(settings=None):
    """Effective console session limits: Settings value if valid, else the config file's."""
    from .security import SESSION_LIMITS, cfg
    stored = (settings or get_settings())["session"]
    out = {}
    for k, (lo, hi, _unit) in SESSION_LIMITS.items():
        v = stored.get(k, "")
        out[k] = min(max(int(v), lo), hi) if v.isdigit() else cfg()[k]
    return out



def fips_peap_off(dsn):
    """FIPS mode never runs PEAP-MSCHAPv2 (MD4/DES): switch an earlier dot1x_peap off at
    start-up. FreeRADIUS reads the setting from the database, so this is what stops it."""
    from . import audit
    conn = db.connect(dsn)
    try:
        rows = db.query("UPDATE ui.setting SET value = 'false', updated_at = now()"
                        " WHERE key IN ('dot1x_peap', 'dot1x_peap_directory') AND value <> 'false' RETURNING key",
                        conn=conn)
        if rows:
            audit.write("settings.update", actor="system:fips", object_type="setting",
                        detail={r["key"]: {"from": True, "to": False} for r in rows}, conn=conn)
        conn.commit()
    finally:
        conn.close()

def set_setting(key, value, conn=None):
    if key not in SETTING_KEYS:
        raise ValueError("unknown setting " + key)
    db.execute(
        "INSERT INTO ui.setting (key, value, updated_at) VALUES (%s, %s, now())"
        " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
        (key, value), conn=conn)


# --------------------------------------------------------------- rendering
RULE_COLS = "id, priority, connection, ssid, ad_group, vlan, enabled, description, role"
CLIENT_COLS = ("id, name, ipaddr, secret, secret_enc, require_ma, limit_proxy_state, nas_type, enabled, description,"
               " key_status, transport, radsec_peer_name, vendor_profile")

# RADIUS client shared secrets at rest (SPEC section 3.2): ui.radius_client.secret_enc holds the
# secret sealed with the data key; `secret` stays '' once sealed. A non-empty `secret` is a plain
# value (written before this release, by a rolled-back release, or by a script) and wins: readers
# use it, and `cli seal-client-secrets` (run by the app phase of every install and update) seals it.
_CLIENT_SECRET_AAD = b"radius-admin:radius_client:secret"


class ClientSecretUnreadable(ValueError):
    pass


def seal_client_secret(secret, datakey=None):
    """(secret, secret_enc) column values for a shared secret: ('', sealed) or ('', None)."""
    if not secret:
        return "", None
    return "", _datakey(datakey).encrypt(secret.encode("utf-8"), _CLIENT_SECRET_AAD)


def client_secret(row, datakey=None, strict=False):
    """The plain shared secret of a ui.radius_client row ('' when it has none). A sealed secret that
    cannot be opened (no or another data key) raises ClientSecretUnreadable when strict, else ''."""
    if row.get("secret"):
        return row["secret"]
    blob = row.get("secret_enc")
    if blob is None:
        return ""
    try:
        return _datakey(datakey).decrypt(bytes(blob), _CLIENT_SECRET_AAD).decode("utf-8")
    except (RuntimeError, KeyError, ValueError, InvalidTag):
        if strict:
            raise ClientSecretUnreadable(
                "The shared secret of client %s cannot be read (was the data key replaced?). Set it again."
                % row.get("name", row.get("id")))
        return ""


def client_secret_readable(row, datakey=None):
    try:
        client_secret(row, datakey, strict=True)
        return True
    except ClientSecretUnreadable:
        return False


def seal_client_secrets(conn, datakey):
    """Seal every plain shared secret (install and update). Returns how many were sealed."""
    n = 0
    for r in db.query("SELECT id, secret FROM ui.radius_client WHERE secret <> '' ORDER BY id", conn=conn):
        plain, enc = seal_client_secret(r["secret"], datakey)
        db.execute("UPDATE ui.radius_client SET secret = %s, secret_enc = %s WHERE id = %s",
                   (plain, enc, r["id"]), conn=conn)
        n += 1
    return n


def unseal_client_secrets(conn, datakey):
    """Write every sealed shared secret back in plain (update.sh, before a release that does not
    read secret_enc starts). Refuses, changing nothing, when one cannot be opened."""
    rows = db.query("SELECT id, name, secret, secret_enc FROM ui.radius_client"
                    " WHERE secret = '' AND secret_enc IS NOT NULL ORDER BY id", conn=conn)
    plain = [(client_secret(r, datakey, strict=True), r["id"]) for r in rows]
    for secret, cid in plain:
        db.execute("UPDATE ui.radius_client SET secret = %s, secret_enc = NULL WHERE id = %s", (secret, cid),
                   conn=conn)
    return len(plain)


def load_rules(conn=None):
    return db.query("SELECT " + RULE_COLS + " FROM ui.access_rule ORDER BY priority, id", conn=conn)


def load_clients(conn=None):
    return db.query("SELECT " + CLIENT_COLS + " FROM ui.radius_client ORDER BY name", conn=conn)


def render_all(conn=None, datakey=None):
    """Return (policy_text, clients_text) rendered from the current DB state.

    SPEC section 10: access rules and settings are evaluated live by FreeRADIUS through
    SQL functions, so the policy file depends only on the custom policy body and on the
    vendor profiles in use (SPEC section 26). The clients file also carries the enabled
    second-factor providers (SPEC section 29), whose secrets need the data key: the
    running app's, or `datakey` (the command line).
    """
    from . import integrations
    u = unlang()
    settings = get_settings(conn)
    default_id = settings["default_vendor_profile"]
    cat = vendors.catalog(conn)
    clients = [dict(c) for c in load_clients(conn)]
    others = {}
    for c in clients:
        # SPEC section 11: a client without a usable plaintext key is never rendered
        # (the DB CHECK already forbids enabling it; this is belt and braces).
        if c.get("key_status", "ok") != "ok":
            c["enabled"] = False
        c.pop("key_status", None)
        try:    # sealed secrets need the data key; a disabled client's is not rendered
            c["secret"] = client_secret(c, datakey, strict=bool(c["enabled"]))
        except ClientSecretUnreadable as e:
            raise u.PolicyInputError(str(e))
        c.pop("secret_enc", None)
        pid = c.get("vendor_profile")
        if c["enabled"] and pid and pid != default_id and pid not in others:
            if pid not in cat:
                raise u.PolicyInputError("Client %s uses vendor profile %s, which this server does not have."
                                         % (c["name"], pid))
            others[pid] = cat[pid]
    return (u.render_policy(settings["custom_policy"], cat[default_id], list(others.values())),
            u.render_clients(clients, settings["radsec"], default_id,
                             integrations.render_inputs(conn, datakey)))


def _require_fips():
    try:
        return bool(current_app.config["RA"]["require_fips"])
    except (RuntimeError, KeyError):
        return False


PROVIDER_FILES = ("provider-duo", "certificates", "directory")


def _datakey(datakey):
    if datakey is not None:
        return datakey
    return current_app.config["RA_DATA_KEY"]


def render_provider_files(conn=None, datakey=None):
    """{staged name: text} of the files an apply installs besides policy and clients: the Duo
    Authentication Proxy's configuration while a Duo provider is enabled (SPEC section 29.2),
    the certificates the portal manages (SPEC section 30) and the directory connection (SPEC
    section 33)."""
    from . import certs, directory, integrations
    u = unlang()
    out = {}
    for p in integrations.render_inputs(conn, datakey):
        if p["type"] == "duo":
            out["provider-duo"] = u.render_duo_config(p, fips=_require_fips())
    try:
        dk = _datakey(datakey)
    except (RuntimeError, KeyError):   # no app context and no key (command line render)
        dk = None
    if dk is not None:
        bundle = certs.render_bundle(conn, dk, get_settings(conn))
        if bundle:
            out["certificates"] = bundle
        dir_file = directory.render(conn, dk)
        if dir_file:
            out["directory"] = dir_file
    return out


def providers_sha256(files):
    """One hash over the provider files ('' when there are none), for ui.apply_log."""
    if not files:
        return ""
    return sha256_hex("".join("%s\0%s\0" % (k, files[k]) for k in sorted(files)))


LIVE_POLICY_MARKERS = ("radius_admin_vlan_hex(", "radius_admin_vlan_rule_hex(")
OPS_POLICY_MARKER = "radius_admin_mab_hex("


def _has_live(text):
    return any(m in text for m in LIVE_POLICY_MARKERS)


def policy_format_upgrade(applied_policy, new_policy):
    """True when the live policy file predates the current format: either rules were
    still rendered into unlang (before SPEC section 10), or it lacks the section 13
    functions (MAB expiry/approval queue, reject reasons, matched rule)."""
    if applied_policy is None or new_policy is None:
        return False
    if not _has_live(applied_policy) and _has_live(new_policy):
        return True
    return OPS_POLICY_MARKER not in applied_policy and OPS_POLICY_MARKER in new_policy


def last_applied(conn=None):
    return db.query_one(
        "SELECT id, at, actor, action, policy_sha256, clients_sha256, providers_sha256, backup_id, message"
        " FROM ui.apply_log WHERE success AND action IN ('apply','rollback')"
        " ORDER BY id DESC LIMIT 1", conn=conn)


def pending_state(conn=None):
    """Compare render(current DB) with the last successful apply. Cached per request."""
    if conn is None and "pending_state" in g:
        return g.pending_state
    try:
        policy, clients = render_all(conn)
        xh = providers_sha256(render_provider_files(conn))
    except Exception as e:  # validation error in stored data or broken unlang module
        state = {"pending": True, "error": str(e), "policy": True, "clients": True}
    else:
        last = last_applied(conn)
        ph, ch = sha256_hex(policy), sha256_hex(clients)
        if last is None:
            state = {"pending": True, "never_applied": True, "policy": True, "clients": True,
                     "providers": bool(xh), "policy_sha256": ph, "clients_sha256": ch, "providers_sha256": xh}
        else:
            lx = last.get("providers_sha256") or ""
            state = {"pending": ph != last["policy_sha256"] or ch != last["clients_sha256"] or xh != lx,
                     "policy": ph != last["policy_sha256"], "clients": ch != last["clients_sha256"],
                     "providers": xh != lx, "policy_sha256": ph, "clients_sha256": ch, "providers_sha256": xh,
                     "last": last, "format_upgrade": False}
            if state["policy"]:
                try:
                    state["format_upgrade"] = policy_format_upgrade(read_applied()["policy"], policy)
                except RuntimeError:  # no app context (CLI)
                    pass
    if conn is None:
        g.pending_state = state
    return state


# ------------------------------------------------------------ staging files
def _write_0600(path, text):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def staging_dir():
    return current_app.config["RA"]["staging_dir"]


# The app's own copies of applied files (applied/ and applied/history/) hold the RADIUS shared
# secrets, Duo's secret key and the private keys of managed certificates, and the policy shows how
# access is decided: all of them are sealed with the data key (AES-256-GCM, additional data names
# the file). Only the staged copies the helper reads stay plain.
_SEALED_PREFIX = "ra-sealed-v1:"
_SEALED_AAD = b"radius-admin:applied:"
SEALED_FILES = ("policy", "clients") + PROVIDER_FILES


def _seal(name, text, datakey=None):
    blob = _datakey(datakey).encrypt(text.encode("utf-8"), _SEALED_AAD + name.encode("ascii"))
    return _SEALED_PREFIX + base64.b64encode(blob).decode("ascii") + "\n"


def _unseal(name, raw, datakey=None):
    """The text of a sealed copy; a plain one (written before sealing) as it is; None when it
    cannot be opened (the data key was replaced): then it counts as missing."""
    if not raw.startswith(_SEALED_PREFIX):
        return raw
    try:
        blob = base64.b64decode(raw[len(_SEALED_PREFIX):].strip(), validate=True)
        return _datakey(datakey).decrypt(blob, _SEALED_AAD + name.encode("ascii")).decode("utf-8")
    except (ValueError, InvalidTag):
        return None


def _put_provider_files(d, providers, sealed=False, datakey=None):
    """Write the provider files into d and remove those not given (SPEC section 29.2); sealed
    for the app's own copies."""
    for name in PROVIDER_FILES:
        path = os.path.join(d, name)
        if name in providers:
            _write_0600(path, _seal(name, providers[name], datakey) if sealed else providers[name])
        else:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass


def _get_provider_files(d, sealed=False, datakey=None):
    out = {}
    for name in PROVIDER_FILES:
        try:
            with open(os.path.join(d, name), encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            continue
        if sealed:
            text = _unseal(name, text, datakey)
        if text is not None:
            out[name] = text
    return out


def _read_text(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def _read_sealed(d, name, datakey=None):
    """A sealed copy's text, or None when it is missing or cannot be opened."""
    raw = _read_text(os.path.join(d, name))
    return None if raw is None else _unseal(name, raw, datakey)


def _seal_plain_copies(d, datakey=None):
    """Seal files that an earlier version left plain in applied/ and its history; returns how many."""
    dirs = [d]
    h = os.path.join(d, "history")
    try:
        dirs += [os.path.join(h, n) for n in os.listdir(h) if _HISTORY_ID_RE.fullmatch(n)]
    except FileNotFoundError:
        pass
    n = 0
    for x in dirs:
        for name in SEALED_FILES:
            path = os.path.join(x, name)
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
            except OSError:
                continue
            if not text.startswith(_SEALED_PREFIX):
                _write_0600(path, _seal(name, text, datakey))
                n += 1
    return n


def write_staging(policy, clients, base=None, providers=None):
    """Stage the files for the helper. `providers` (render_provider_files) replaces the staged
    provider files; None leaves them as they are (the command line render)."""
    base = base or staging_dir()
    os.makedirs(base, mode=0o700, exist_ok=True)
    _write_0600(os.path.join(base, "policy"), policy)
    _write_0600(os.path.join(base, "clients"), clients)
    if providers is not None:
        _put_provider_files(base, providers)


def clear_staging(policy, clients, providers, base=None):
    """After the helper read the staged files: remove them (they hold every shared secret, Duo's
    secret key and private keys in plain). A file another apply staged since is left alone."""
    base = base or staging_dir()
    files = dict(providers or {}, policy=policy, clients=clients)
    for name, text in files.items():
        path = os.path.join(base, name)
        try:
            with open(path, encoding="utf-8") as fh:
                same = fh.read() == text
            if same:
                os.unlink(path)
        except OSError:
            pass


def clean_staging_after_upgrade(base, datakey):
    """The installer's app phase (cli seal-staging): remove the staged files an older release left
    (it kept the last ones, in plain) and seal its plain applied copies. Returns (removed, sealed)."""
    removed = 0
    for name in ("policy", "clients") + PROVIDER_FILES:
        path = os.path.join(base, name)
        if os.path.isfile(path) and not os.path.islink(path):
            os.unlink(path)
            removed += 1
    d = applied_dir(base)
    return removed, (_seal_plain_copies(d, datakey) if os.path.isdir(d) else 0)


def read_staging(base=None):
    base = base or staging_dir()
    out = {}
    for name in ("policy", "clients"):
        try:
            with open(os.path.join(base, name), encoding="utf-8") as fh:
                out[name] = fh.read()
        except OSError:
            out[name] = None
    return out


def applied_dir(base=None):
    return os.path.join(base or staging_dir(), "applied")


def read_applied(base=None, datakey=None):
    """Copy of the last successfully applied files, kept by the app (see apply view)."""
    d = applied_dir(base)
    out = {}
    out["policy"] = _read_sealed(d, "policy", datakey)
    out["clients"] = _read_sealed(d, "clients", datakey)
    out["providers"] = _get_provider_files(d, sealed=True, datakey=datakey)
    return out


# applied/history keeps as many sets as the helper keeps backups (helper.conf keep_backups,
# default 50); older sets can no longer be rolled back to and hold old provider secrets.
APPLIED_HISTORY_KEEP = 50
_HISTORY_ID_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z")


def _prune_history(d):
    h = os.path.join(d, "history")
    try:
        names = sorted((n for n in os.listdir(h) if _HISTORY_ID_RE.fullmatch(n)), reverse=True)
    except FileNotFoundError:
        return
    for n in names[APPLIED_HISTORY_KEEP:]:
        shutil.rmtree(os.path.join(h, n), ignore_errors=True)


def save_applied(policy, clients, base=None, backup_id=None, providers=None, datakey=None):
    """Record what is now live. The helper's backup <backup_id> holds the files that
    were live BEFORE this apply, so the previous applied copy is archived under
    applied/history/<backup_id>/ for a later rollback to that backup."""
    d = applied_dir(base)
    os.makedirs(d, mode=0o700, exist_ok=True)
    prev = read_applied(base, datakey)
    if backup_id and prev["policy"] is not None and prev["clients"] is not None:
        h = os.path.join(d, "history", backup_id)
        os.makedirs(h, mode=0o700, exist_ok=True)
        _write_0600(os.path.join(h, "policy"), _seal("policy", prev["policy"], datakey))
        _write_0600(os.path.join(h, "clients"), _seal("clients", prev["clients"], datakey))
        _put_provider_files(h, prev["providers"], sealed=True, datakey=datakey)
    _write_0600(os.path.join(d, "policy"), _seal("policy", policy, datakey))
    _write_0600(os.path.join(d, "clients"), _seal("clients", clients, datakey))
    if providers is not None:
        _put_provider_files(d, providers, sealed=True, datakey=datakey)
    _prune_history(d)
    _seal_plain_copies(d, datakey)


def restore_applied_from_history(backup_id, base=None, new_backup_id=None, certs_restored=False, datakey=None):
    """After a successful rollback: the archived copy becomes the applied copy.
    Returns (policy, clients) or None when no archived copy exists (then the
    applied copy is removed because it no longer reflects what is live)."""
    d = applied_dir(base)
    # The helper backs up the files it replaces during a rollback too; keep the
    # matching applied copy so that backup can itself be rolled back to later.
    prev = read_applied(base, datakey)
    if new_backup_id and prev["policy"] is not None and prev["clients"] is not None:
        nh = os.path.join(d, "history", new_backup_id)
        os.makedirs(nh, mode=0o700, exist_ok=True)
        _write_0600(os.path.join(nh, "policy"), _seal("policy", prev["policy"], datakey))
        _write_0600(os.path.join(nh, "clients"), _seal("clients", prev["clients"], datakey))
        _put_provider_files(nh, prev["providers"], sealed=True, datakey=datakey)
        _prune_history(d)
    h = os.path.join(d, "history", backup_id)
    policy, clients = _read_sealed(h, "policy", datakey), _read_sealed(h, "clients", datakey)
    if policy is None or clients is None:
        names = ("policy", "clients") + (("certificates", "directory") if certs_restored else ())
        for name in names:
            try:
                os.unlink(os.path.join(d, name))
            except OSError:
                pass
        return None
    _write_0600(os.path.join(d, "policy"), _seal("policy", policy, datakey))
    _write_0600(os.path.join(d, "clients"), _seal("clients", clients, datakey))
    # The helper does not put Duo's own sample back on a rollback (SPEC section 29.2): an
    # archived set without a Duo file leaves the applied Duo copy as it is.
    old = _get_provider_files(h, sealed=True, datakey=datakey)
    cur = _get_provider_files(d, sealed=True, datakey=datakey)
    if certs_restored:
        # the helper put back certificate (SPEC 30) or directory (SPEC 33) files from before the
        # portal managed them
        for name in ("certificates", "directory"):
            if name not in old:
                cur.pop(name, None)
    _put_provider_files(d, dict(cur, **old), sealed=True, datakey=datakey)
    _seal_plain_copies(d, datakey)
    return policy, clients


# ----------------------------------------------------------- device admins (switch admins)
SWITCH_GROUP = "net-admins"
PW_ATTRS = ("Password-With-Header", "Crypt-Password", "Cleartext-Password", "SSHA2-256-Password",
            "PBKDF2-Password", "SHA2-Password", "NT-Password", "MD5-Password", "SMD5-Password",
            "SHA-Password", "SSHA-Password")


def switch_admins(conn=None):
    """Users in group net-admins, with credential / disabled state."""
    rows = db.query(
        "SELECT g.username,"
        " bool_or(c.attribute = 'Password-With-Header' AND c.value LIKE '{X-PBKDF2}%%') AS pbkdf2,"
        " bool_or(c.attribute IN ('Crypt-Password','Cleartext-Password','MD5-Password','SHA-Password',"
        "  'SSHA-Password','SMD5-Password','NT-Password','SHA2-Password','SSHA2-256-Password')"
        "  OR (c.attribute = 'Password-With-Header' AND c.value NOT LIKE '{X-PBKDF2}%%')) AS legacy,"
        " bool_or(c.attribute = 'Auth-Type' AND c.value = 'Reject') AS disabled"
        " FROM radusergroup g LEFT JOIN radcheck c ON c.username = g.username"
        " WHERE g.groupname = %s GROUP BY g.username ORDER BY g.username",
        (SWITCH_GROUP,), conn=conn)
    return rows


# ------------------------------------------------------------ pending changes by part, apply
MFA_TAIL_MARK = "\n#\n#  Second-factor providers (SPEC section 29)"
_TOP_BLOCK = re.compile(r"(?ms)^(\w+)(?: ([^\s{]+))? \{\n.*?^\}\n")


def _split_clients(text):
    """(base, {(kind, name): block}) of a clients file: the part render_clients writes, and
    the top-level blocks of the second-factor tail (unlang.render_mfa)."""
    if text is None:
        return None, {}
    i = text.find(MFA_TAIL_MARK)
    if i < 0:
        return text, {}
    return text[:i], {(m.group(1), m.group(2) or ""): m.group(0) for m in _TOP_BLOCK.finditer(text[i:])}


def _block_provider(key):
    """The provider id a second-factor block belongs to: the listener and its clients section
    are Duo's (they exist only with Duo on), home_server/pool/realm name their provider."""
    u = unlang()
    kind, name = key
    if kind == "listen" or name == u.MFA_CLIENTS_SECTION:
        return "duo"
    return name[len(u.MFA_REALM_PREFIX):] if name.startswith(u.MFA_REALM_PREFIX) else name


def pending_breakdown(conn=None):
    """What an apply would change, by part (SPEC section 29.3): policy, certificates, the clients
    file without its second-factor tail ("clients"), the second-factor blocks of providers other
    than Duo ("mfa", their ids), and Duo ("duo": its blocks or its file; "duo_file": the Duo
    proxy's configuration). "others" names every part besides Duo; "only_duo" is true when Duo
    is all that is pending. A pending state this comparison cannot explain (no applied copy, a
    copy that cannot be opened) counts as another change, so it never looks like "only Duo"."""
    from . import integrations
    if conn is None:
        g.pop("pending_state", None)     # the caller may just have saved something
    state = pending_state(conn)
    out = {"pending": bool(state.get("pending")), "policy": False, "certificates": False, "clients": False,
           "mfa": [], "duo": False, "duo_file": False, "others": [], "only_duo": False}
    if state.get("error"):
        out["others"] = ["The configuration cannot be rendered: %s" % state["error"]]
        return out
    policy, clients = render_all(conn)
    providers = render_provider_files(conn)
    applied = read_applied()
    out["policy"] = policy != applied["policy"]
    out["certificates"] = providers.get("certificates") != applied["providers"].get("certificates")
    base, blocks = _split_clients(clients)
    old_base, old_blocks = _split_clients(applied["clients"])
    out["clients"] = base != old_base
    changed = {_block_provider(k) for k in set(blocks) | set(old_blocks) if blocks.get(k) != old_blocks.get(k)}
    duo_id = integrations.DUO_ID
    staged_duo = providers.get("provider-duo")
    out["duo_file"] = staged_duo is not None and staged_duo != applied["providers"].get("provider-duo")
    out["duo"] = out["duo_file"] or duo_id in changed
    out["mfa"] = sorted(changed - {duo_id})
    labels = []
    if out["policy"]:
        labels.append("Policy")
    if out["certificates"]:
        labels.append("Certificates")
    if out["clients"]:
        labels.append("RADIUS clients")
    labels += ["Second-factor provider %s" % pid for pid in out["mfa"]]
    if out["pending"] and not labels and not out["duo"]:
        labels.append("Changes not in the last applied copy")
    out["others"] = labels
    out["only_duo"] = out["pending"] and out["duo"] and not labels
    return out


def helper_wait(duo_change):
    """Seconds to wait for the helper: helper_timeout, or helper_duo_timeout when the call may also
    restart the Duo Authentication Proxy (its worst case, both services failing and being restored,
    is about 180 s with the helper's defaults; SPEC section 29.4)."""
    c = current_app.config["RA"]
    return max(c["helper_timeout"], c.get("helper_duo_timeout", 210)) if duo_change else c["helper_timeout"]


def call_helper(action, duo_change=False, **kw):
    from . import helper_client
    try:
        return helper_client.call(current_app.config["RA"]["helper_socket"], action,
                                  timeout=helper_wait(duo_change), **kw)
    except helper_client.HelperError as e:
        return {"ok": False, "action": action, "message": str(e)}


def log_apply(action, ok, message, policy_sha=None, clients_sha=None, backup_id=None, providers_sha=None):
    db.execute("INSERT INTO ui.apply_log (actor, action, policy_sha256, clients_sha256, success, message, backup_id,"
               " providers_sha256) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
               (g.user["username"], action, policy_sha, clients_sha, ok, (message or "")[:2000], backup_id,
                providers_sha))


class ApplyChanged(Exception):
    """The configuration changed after the admin reviewed it (the 'expected' token differs)."""


class ApplyRenderError(Exception):
    """The configuration cannot be rendered (stored data the renderer refuses)."""


def apply_now(source, expected=None):
    """Render, stage and apply everything pending through the helper, then log it, keep the
    applied copy and audit config.apply (detail 'source': the page that asked, 'apply' or 'duo').
    Shared by the Apply page and the Duo page (SPEC section 29.3). Raises ApplyRenderError when
    the configuration cannot be rendered, ApplyChanged when `expected` no longer matches.
    Returns (ok, helper response, radiusd output)."""
    from .audit import write as audit_write
    from .security import client_ip
    try:
        policy, clients = render_all()
        providers = render_provider_files()
    except Exception as e:
        raise ApplyRenderError(str(e)) from e
    ph, ch, xh = sha256_hex(policy), sha256_hex(clients), providers_sha256(providers)
    if expected and expected != ph + ":" + ch + ":" + xh:
        raise ApplyChanged()
    write_staging(policy, clients, providers=providers)
    prev = read_applied()["providers"]
    # a certificate change may also reload the portal, a directory change first logs in to the
    # directory: give the helper the longer time
    try:
        resp = call_helper("apply", duo_change=any(
            providers.get(n) is not None and providers.get(n) != prev.get(n)
            for n in ("provider-duo", "certificates", "directory")))
    finally:
        clear_staging(policy, clients, providers)
    ok = bool(resp.get("ok"))
    # Trust the hashes we staged; flag a mismatch reported by the helper.
    hp, hc = resp.get("policy_sha256"), resp.get("clients_sha256")
    if ok and ((hp and hp != ph) or (hc and hc != ch)):
        resp["message"] = (resp.get("message") or "") + " (warning: helper hash differs from staged hash)"
    backup_id = resp.get("backup_id") if isinstance(resp.get("backup_id"), str) else None
    log_apply("apply", ok, resp.get("message"), ph, ch, backup_id, providers_sha=xh)
    if ok:
        save_applied(policy, clients, backup_id=backup_id, providers=providers)
    g.pop("pending_state", None)
    audit_write("config.apply", success=ok, actor=g.user["username"], actor_ip=client_ip(), object_type="config",
                detail={"policy_sha256": ph, "clients_sha256": ch, "providers_sha256": xh, "backup_id": backup_id,
                        "rolled_back": bool(resp.get("rolled_back")), "source": source,
                        "message": (resp.get("message") or "")[:500]})
    output = resp.get("output")
    if isinstance(output, list):
        output = "\n".join(str(x) for x in output)
    return ok, resp, output or ""
