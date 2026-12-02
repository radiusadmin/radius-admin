"""The signed profiles catalog (SPEC section 32): built-in vendor profiles published by the
project between releases.

The catalog is one JSON file and its signature (ECDSA P-384 / SHA-384, DER, made with the key
that signs releases; `openssl dgst -sha384 -sign`). It is checked here, in the app, against the
public key the installer pins (config update_pubkey): the result is only data in the database,
and FreeRADIUS sees a profile only through Apply, which the root helper still validates with
`radiusd -XC`.

    {"format": 1, "serial": N, "issued": "YYYY-MM-DDTHH:MM:SSZ",
     "profiles": [{"id", "revision", "withdrawn", "min_radius_admin"?, "doc"}]}

Order of checks: size, signature over the bytes as received, JSON, then every field; a document
that vendors.validate() refuses makes the whole catalog invalid. Nothing is used automatically:
a verified catalog is kept in ui.profile_catalog (only with a higher serial than the one kept,
accepted or shipped), the Device profiles page shows what would change, and an admin accepts it
(accept()), which stores the new and changed profiles in ui.vendor_profile_builtin.
"""
import datetime
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import db, vendors, versions

FORMAT = 1
MAX_BODY = 512 * 1024
MAX_SIGNATURE = 1024
MAX_PROFILES = 200
_ISSUED_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_MIN_RE = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")
_ENTRY_KEYS = {"id", "revision", "withdrawn", "min_radius_admin", "doc"}


class CatalogError(ValueError):
    """A catalog that cannot be used; the message says why, for the page and the audit log."""


def load_pubkey(path):
    try:
        with open(path, "rb") as fh:
            key = serialization.load_pem_public_key(fh.read())
    except OSError:
        raise CatalogError("This server has no update signing key (%s), so it cannot check a"
                           " profiles catalog." % path) from None
    except ValueError:
        raise CatalogError("The update signing key %s cannot be read." % path) from None
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp384r1":
        raise CatalogError("The update signing key %s is not an ECDSA P-384 key." % path)
    return key


def _int(v, low):
    return isinstance(v, int) and not isinstance(v, bool) and v >= low


def parse(body, signature, pubkey):
    """The verified catalog {"serial", "issued", "profiles": {id: entry}}, or CatalogError.
    Each entry: id, revision, withdrawn, min_radius_admin ("" when none) and the validated doc."""
    if isinstance(body, str):
        body = body.encode("utf-8")
    if not isinstance(body, bytes) or not body:
        raise CatalogError("The catalog is empty.")
    if len(body) > MAX_BODY:
        raise CatalogError("The catalog is larger than %d KiB." % (MAX_BODY // 1024))
    if not isinstance(signature, bytes) or not signature or len(signature) > MAX_SIGNATURE:
        raise CatalogError("The catalog has no signature.")
    try:
        pubkey.verify(signature, body, ec.ECDSA(hashes.SHA384()))
    except (InvalidSignature, ValueError):
        raise CatalogError("The catalog's signature is not valid: it was changed, or it was not"
                           " published by this project.") from None
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise CatalogError("The catalog is not valid JSON.") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or isinstance(doc.get("format"), bool):
        raise CatalogError("This server reads profiles catalog format %d." % FORMAT)
    if set(doc) != {"format", "serial", "issued", "profiles"}:
        raise CatalogError("The catalog has unknown or missing fields.")
    if not _int(doc["serial"], 1):
        raise CatalogError("The catalog has no valid serial number.")
    if not isinstance(doc["issued"], str) or not _ISSUED_RE.fullmatch(doc["issued"]):
        raise CatalogError("The catalog has no valid issue time.")
    if not isinstance(doc["profiles"], list) or len(doc["profiles"]) > MAX_PROFILES:
        raise CatalogError("The catalog's profile list is not valid.")
    out = {}
    for i, e in enumerate(doc["profiles"]):
        where = "profile %d" % (i + 1)
        if not isinstance(e, dict) or not {"id", "revision", "withdrawn", "doc"} <= set(e) <= _ENTRY_KEYS:
            raise CatalogError("%s: unknown or missing fields." % where)
        pid = e["id"]
        if not vendors.valid_id(pid):
            raise CatalogError("%s: not a valid profile id." % where)
        where = "profile %s" % pid
        if pid in out:
            raise CatalogError("%s is listed twice." % where)
        if not _int(e["revision"], 1) or not isinstance(e["withdrawn"], bool):
            raise CatalogError("%s: revision or withdrawn is not valid." % where)
        mra = e.get("min_radius_admin", "")
        if mra and (not isinstance(mra, str) or not _MIN_RE.fullmatch(mra)):
            raise CatalogError("%s: min_radius_admin is not X.Y.Z." % where)
        try:
            p = vendors.validate(e["doc"])
        except vendors.ProfileError as err:
            raise CatalogError("%s: %s" % (where, err)) from None
        if p["id"] != pid:
            raise CatalogError("%s: the document names another id." % where)
        out[pid] = {"id": pid, "revision": e["revision"], "withdrawn": e["withdrawn"],
                    "min_radius_admin": mra or "", "doc": p}
    return {"serial": doc["serial"], "issued": doc["issued"], "profiles": out}


# ---------------------------------------------------------------- what would change

def _flatten(value, path=""):
    """{dotted path: leaf value} of a profile document, for the field-by-field diff."""
    if isinstance(value, dict):
        out = {}
        for k in sorted(value):
            out.update(_flatten(value[k], "%s.%s" % (path, k) if path else k))
        return out
    if isinstance(value, list) and value and all(isinstance(x, dict) for x in value):
        out = {}
        for i, x in enumerate(value):
            out.update(_flatten(x, "%s[%d]" % (path, i)))
        return out
    return {path: value}


def field_diff(before, after):
    """[(field, before, after)] of the leaves that differ; None where a side has no such field."""
    a, b = _flatten(before or {}), _flatten(after or {})
    return [(k, a.get(k), b.get(k)) for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)]


def current_state(conn=None):
    """{id: {"revision", "withdrawn", "profile"}} of every built-in profile as this server uses
    it now (shipped file or accepted copy, whichever has the higher revision)."""
    stored = vendors.stored_builtins(conn)
    out = {}
    for pid in vendors.builtin_ids():
        out[pid] = {"revision": vendors.shipped_revision(pid), "withdrawn": False, "profile": vendors.builtin(pid)}
    for pid, s in stored.items():
        if pid not in out or s["revision"] > out[pid]["revision"]:
            out[pid] = s
    return out


def changes(cat, conn=None, installed_version="", usage=None):
    """What accepting `cat` would do, one item per catalog entry:
    {id, label, kind, revision, current_revision, clients, diff, reason}, kind one of
    new | changed | withdrawn | unchanged | skipped (needs a newer radius-admin) |
    conflict (a custom profile has the id)."""
    current = current_state(conn)
    custom = vendors.custom_profiles(conn, builtin_set=set(current))
    usage = usage or {}
    out = []
    for pid in sorted(cat["profiles"]):
        e = cat["profiles"][pid]
        cur = current.get(pid)
        item = {"id": pid, "label": e["doc"]["label"], "revision": e["revision"],
                "current_revision": cur["revision"] if cur else 0, "clients": usage.get(pid, 0),
                "diff": [], "reason": ""}
        if cur is None and pid in custom:
            item.update(kind="conflict", reason="A custom profile uses this id; rename it to receive this one.")
        elif e["min_radius_admin"] and versions.parse(installed_version) is not None \
                and versions.newer(e["min_radius_admin"], installed_version):
            item.update(kind="skipped", reason="Needs radius-admin %s or newer." % e["min_radius_admin"])
        elif cur is not None and e["revision"] <= cur["revision"]:
            item.update(kind="unchanged")
        elif cur is None:
            item.update(kind="withdrawn" if e["withdrawn"] else "new",
                        diff=field_diff(None, e["doc"]) if not e["withdrawn"] else [])
        else:
            item.update(kind="withdrawn" if e["withdrawn"] and not cur["withdrawn"] else "changed",
                        diff=field_diff(cur["profile"], e["doc"]))
        out.append(item)
    return out


# ---------------------------------------------------------------- storage

def state(conn=None):
    """The ui.profile_catalog row (a dict; defaults when there is none or the table is missing)."""
    row = db.query_one_optional("SELECT * FROM ui.profile_catalog WHERE id = 1", conn=conn)
    if row is None:
        return {"serial": None, "body": None, "signature": None, "source": "", "fetched_at": None,
                "requested_at": None, "checked_at": None, "check_ok": None, "check_error": "", "accepted_serial": 0,
                "accepted_at": None, "accepted_by": ""}
    row = dict(row)
    if row["signature"] is not None:
        row["signature"] = bytes(row["signature"])
    return row


def floor_serial(conn=None, st=None):
    """The serial a catalog must exceed to bring anything: the one accepted last, the one this
    release ships (vendor_profiles/_catalog.json), and the one already kept."""
    st = st or state(conn)
    return max(st["accepted_serial"] or 0, vendors.shipped_index()["serial"], st["serial"] or 0)


def receive(body, signature, pubkey, source, conn=None, now=None):
    """Verify a downloaded or imported catalog and keep it when its serial is new.
    Returns (catalog, kept, message). CatalogError when it does not verify."""
    if source not in ("download", "import"):
        raise ValueError(source)
    if isinstance(body, str):
        body = body.encode("utf-8")
    cat = parse(body, signature, pubkey)
    st = state(conn)
    if st["serial"] == cat["serial"]:
        if st["body"] is not None and st["body"].encode("utf-8") != body:
            raise CatalogError("A different catalog with serial %d was received before; this one is"
                               " refused." % cat["serial"])
        return cat, False, "Catalog %d is already on this server." % cat["serial"]
    floor = floor_serial(conn, st)
    if cat["serial"] <= floor:
        return cat, False, ("Catalog %d is not newer than the one this server has (%d); nothing changed."
                            % (cat["serial"], floor))
    now = now or datetime.datetime.now(datetime.timezone.utc)
    db.execute("""INSERT INTO ui.profile_catalog (id, serial, body, signature, source, fetched_at)
                  VALUES (1, %s, %s, %s, %s, %s)
                  ON CONFLICT (id) DO UPDATE SET serial = EXCLUDED.serial, body = EXCLUDED.body,
                      signature = EXCLUDED.signature, source = EXCLUDED.source,
                      fetched_at = EXCLUDED.fetched_at""",
               (cat["serial"], body.decode("utf-8"), signature, source, now), conn=conn)
    return cat, True, "Catalog %d received." % cat["serial"]


def record_check(ok, error="", conn=None, now=None):
    """The result of a download attempt, for the page."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    db.execute("""INSERT INTO ui.profile_catalog (id, checked_at, check_ok, check_error) VALUES (1, %s, %s, %s)
                  ON CONFLICT (id) DO UPDATE SET checked_at = EXCLUDED.checked_at,
                      check_ok = EXCLUDED.check_ok, check_error = EXCLUDED.check_error""",
               (now, bool(ok), (error or "")[:2000]), conn=conn)


def pending(pubkey, conn=None, installed_version="", usage=None):
    """(catalog, changes) of the kept catalog when it is newer than what was accepted and
    shipped, else (None, []). The kept text is verified again; CatalogError if it no longer
    verifies (for example after the signing key changed)."""
    st = state(conn)
    if st["serial"] is None or st["serial"] <= max(st["accepted_serial"] or 0, vendors.shipped_index()["serial"]):
        return None, []
    cat = parse(st["body"].encode("utf-8"), st["signature"], pubkey)
    return cat, changes(cat, conn, installed_version, usage)


def accept(pubkey, serial, actor, conn=None, installed_version="", now=None):
    """Accept the kept catalog, which must still have `serial` (the one the admin reviewed):
    store its new, changed and withdrawn profiles and record the serial. Returns the changes
    applied. CatalogError when there is nothing to accept or it no longer verifies."""
    st = state(conn)
    cat, items = pending(pubkey, conn, installed_version)
    if cat is None:
        raise CatalogError("There is no newer profiles catalog to accept.")
    if cat["serial"] != serial:
        raise CatalogError("The catalog changed since the page was loaded; review it again.")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    applied = [i for i in items if i["kind"] in ("new", "changed", "withdrawn")]
    for i in applied:
        e = cat["profiles"][i["id"]]
        db.execute("""INSERT INTO ui.vendor_profile_builtin
                          (id, revision, withdrawn, doc, catalog_serial, accepted_at, accepted_by)
                      VALUES (%s, %s, %s, %s, %s, %s, %s)
                      ON CONFLICT (id) DO UPDATE SET revision = EXCLUDED.revision,
                          withdrawn = EXCLUDED.withdrawn, doc = EXCLUDED.doc,
                          catalog_serial = EXCLUDED.catalog_serial, accepted_at = EXCLUDED.accepted_at,
                          accepted_by = EXCLUDED.accepted_by""",
                   (e["id"], e["revision"], e["withdrawn"], json.dumps(e["doc"], sort_keys=True),
                    cat["serial"], now, actor[:200]), conn=conn)
    n = db.execute("""UPDATE ui.profile_catalog SET accepted_serial = %s, accepted_at = %s, accepted_by = %s
                      WHERE id = 1 AND accepted_serial = %s""",
                   (cat["serial"], now, actor[:200], st["accepted_serial"]), conn=conn)
    if n != 1:                          # another admin accepted in the meantime: the caller rolls back
        raise CatalogError("The catalog was accepted by someone else in the meantime.")
    return applied


def request_check(conn=None, now=None):
    """Record that an admin asked for a download now (the caller starts the update check unit)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    db.execute("""INSERT INTO ui.profile_catalog (id, requested_at) VALUES (1, %s)
                  ON CONFLICT (id) DO UPDATE SET requested_at = EXCLUDED.requested_at""", (now,), conn=conn)


CHECK_WAIT = datetime.timedelta(minutes=5)       # a requested download that takes longer has stalled
CHECK_STALE = datetime.timedelta(hours=1)        # after this the stalled note is forgotten


def check_progress(st, now=None):
    """'running' while an admin's request has no recorded result yet (for CHECK_WAIT),
    'stalled' when it got none within that time (until CHECK_STALE), otherwise ''."""
    req = st.get("requested_at")
    if req is None or (st.get("checked_at") is not None and st["checked_at"] >= req):
        return ""
    age = (now or datetime.datetime.now(datetime.timezone.utc)) - req
    return "running" if age < CHECK_WAIT else ("stalled" if age < CHECK_STALE else "")
