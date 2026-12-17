"""Directory (SPEC section 33): the LDAP connection FreeRADIUS uses for directory groups and
directory accounts. Servers (in failover order), LDAPS or StartTLS, the bind account and password,
the search base, how the directory's certificate is verified and two timeouts. Saved here,
installed with Review and apply; the helper logs in to the directory with the new settings first."""
import hashlib

from flask import Blueprint, current_app, g, redirect, render_template, request, url_for

from .. import certs, directory, helper_client
from ..flashing import flash
from ..security import cfg, login_required, role_required, stepup_required
from ..services import read_applied
from . import ev, form_bool, form_str

bp = Blueprint("directory", __name__, url_prefix="/directory")

MAX_UPLOAD = 128 * 1024


def _helper(action, timeout=None, **kw):
    try:
        r = helper_client.call(cfg()["helper_socket"], action, timeout=timeout or cfg()["helper_timeout"], **kw)
    except helper_client.HelperError as e:
        return {"ok": False, "message": str(e)}
    return r if isinstance(r, dict) else {"ok": False, "message": "bad answer"}


def _form_values(row, status):
    """What the form shows: the stored row, else the installed file."""
    if row is not None:
        v = {k: row[k] for k in ("enabled", "transport", "servers", "identity", "base_dn", "ca_mode", "ca_pem",
                                 "net_timeout", "res_timeout")}
        v["plain"] = False
    else:
        v = directory.from_status(status)
    v["servers_text"] = directory.servers_text(v["servers"], v["transport"])
    return v


def _ca_view(pem):
    try:
        return [certs.describe(c) for c in certs.load_certs(pem)] if pem else []
    except certs.CertError:
        return []


def _page(status=None, row=None, values=None, errors=None, results=None, code=200):
    status = status if status is not None else _helper("ldap_status")
    row = row if row is not None else directory.load()
    if values is None:
        values = _form_values(row, status)
    applied = read_applied()["providers"].get("directory")
    rendered = directory.render(None, current_app.config["RA_DATA_KEY"]) if row is not None else None
    return render_template("directory/index.html", status=status, row=row, v=values, errors=errors or {},
                           results=results, transports=directory.TRANSPORTS, ca_modes=directory.CA_MODES,
                           waiting=row is not None and rendered != applied,
                           ca_certs=_ca_view(values.get("ca_pem")),
                           password_known=bool(row and row["password_set"]) or bool(status.get("password_set"))), code


def _upload():
    f = request.files.get("ca_file")
    if f is not None and f.filename:
        data = f.stream.read(MAX_UPLOAD + 1)
    else:
        data = request.form.get("ca_text", "").encode()
    if len(data) > MAX_UPLOAD:
        raise directory.DirectoryError("ca_file", "the CA file is too large")
    return data if data.strip() else None


def _parse(row, status):
    """The submitted form as (values, new password or None, errors)."""
    errors = {}
    v = {"enabled": form_bool("enabled"), "plain": False}
    v["transport"] = form_str("transport", maxlen=10)
    if v["transport"] not in directory.TRANSPORTS:
        v["transport"] = "ldaps"
        errors["transport"] = "choose LDAPS or StartTLS"
    v["servers_text"] = form_str("servers", maxlen=4000)
    v["identity"] = form_str("identity", maxlen=600)
    v["base_dn"] = form_str("base_dn", maxlen=600)
    v["ca_mode"] = form_str("ca_mode", maxlen=20)
    v["ca_pem"] = None
    pw = request.form.get("password", "")
    checks = [
        ("servers", lambda: v.__setitem__("servers", directory.parse_servers(v["servers_text"], v["transport"]))),
        ("identity", lambda: directory.check_dn("identity", v["identity"], "bind account")),
        ("base_dn", lambda: directory.check_dn("base_dn", v["base_dn"], "search base")),
        ("net_timeout", lambda: v.__setitem__("net_timeout", directory.check_timeout(
            "net_timeout", request.form.get("net_timeout"), 1, 30, "connect timeout"))),
        ("res_timeout", lambda: v.__setitem__("res_timeout", directory.check_timeout(
            "res_timeout", request.form.get("res_timeout"), 2, 120, "search timeout"))),
    ]
    v.setdefault("servers", [])
    for field, fn in checks:
        try:
            fn()
        except directory.DirectoryError as e:
            errors[e.field] = str(e)
    for k, dflt in (("net_timeout", 1), ("res_timeout", 10)):
        v.setdefault(k, dflt)
    if v["base_dn"] and "=" not in v["base_dn"] and "base_dn" not in errors:
        errors["base_dn"] = "give the search base as a DN, for example dc=example,dc=net"
    if v["identity"] and "identity" not in errors:
        try:
            full, filled = directory.complete_identity(v["identity"], "" if "base_dn" in errors else v["base_dn"])
        except directory.DirectoryError as e:
            errors[e.field] = str(e)
        else:
            if filled:
                v["filled_from"], v["identity"] = v["identity"], full
    if v["ca_mode"] not in directory.CA_MODES:
        v["ca_mode"] = "keep"
        errors["ca_mode"] = "choose how the directory's certificate is checked"
    if v["ca_mode"] == "upload":
        try:
            data = _upload()
            if data:
                v["ca_pem"] = certs.check_ca_bundle(certs.load_certs(data, "CA certificate"))
            elif row is not None and row["ca_pem"]:
                v["ca_pem"] = row["ca_pem"]
            else:
                errors["ca_file"] = "choose the CA certificate file or paste it"
        except (certs.CertError, directory.DirectoryError) as e:
            errors["ca_file"] = str(e)
    new_pw = None
    if pw:
        try:
            new_pw = directory.check_password(pw)
        except directory.DirectoryError as e:
            errors["password"] = str(e)
    elif v["enabled"] and not (row and row["password_set"]) and not (status.get("password_set")):
        errors["password"] = "give the bind password"
    return v, new_pw, errors


def _summary_detail(v):
    d = {"enabled": v["enabled"]}
    if v["enabled"]:
        d.update({"transport": v["transport"], "servers": directory.servers_text(v["servers"], v["transport"])
                  .split("\n"), "identity": v["identity"], "base_dn": v["base_dn"], "ca_mode": v["ca_mode"],
                  "net_timeout": v["net_timeout"], "res_timeout": v["res_timeout"]})
        if v.get("ca_pem"):
            d["ca_sha256"] = hashlib.sha256(v["ca_pem"].encode()).hexdigest()[:16]
    return d


@bp.route("/")
@login_required
def index():
    body, code = _page()
    return body, code


@bp.route("/save", methods=["POST"])
@role_required("admin")
@stepup_required
def save():
    status = _helper("ldap_status")
    row = directory.load()
    if not form_bool("enabled"):
        # off: only the switch changes; the other settings stay for when it is turned on again
        if row is None:
            base = directory.from_status(status)
            directory.save(dict(base, enabled=False), None, current_app.config["RA_DATA_KEY"], g.user["username"])
        else:
            directory.set_enabled(False, g.user["username"])
        ev("directory.save", object_type="setting", object_id="directory", detail={"enabled": False})
        flash("Directory turned off. Review and apply to install it: directory lookups then fail, so EAP-TLS and "
              "directory accounts are rejected.", "success")
        return redirect(url_for("directory.index"))
    v, new_pw, errors = _parse(row, status)
    if errors:
        ev("directory.save", success=False, object_type="setting", object_id="directory",
           detail={"fields": sorted(errors)})
        flash("Directory settings not saved: check the fields marked below.", "error")
        body, _ = _page(status=status, row=row, values=v, errors=errors)
        return body, 400
    directory.save(v, new_pw, current_app.config["RA_DATA_KEY"], g.user["username"])
    detail = _summary_detail(v)
    detail["bind_login_key_updated"] = new_pw is not None
    detail["first_time"] = row is None
    ev("directory.save", object_type="setting", object_id="directory", detail=detail)
    filled = (" The bind account %s was saved as %s (domain from the search base); if your domain's sign-in "
              "suffix is different, enter user@domain instead. Test connection shows whether it works."
              % (v["filled_from"], v["identity"])) if v.get("filled_from") else ""
    flash("Directory settings saved. Review and apply to install them; the server logs in to the directory with "
          "them first and changes nothing if that fails.%s" % filled, "success")
    return redirect(url_for("directory.index"))


@bp.route("/test", methods=["POST"])
@role_required("admin")
@stepup_required
def test():
    """Log in to each server with the settings in the form (nothing is saved or installed)."""
    status = _helper("ldap_status")
    row = directory.load()
    v, new_pw, errors = _parse(row, status)
    errors.pop("password", None)      # no password typed: the stored or installed one is tested
    if errors:
        body, _ = _page(status=status, row=row, values=v, errors=errors)
        return body, 400
    v["enabled"] = True
    stored = directory.password(row, current_app.config["RA_DATA_KEY"])
    doc = directory.document(v, None, password_override=new_pw if new_pw is not None else (stored or ""))
    if not doc.get("password"):
        doc.pop("password", None)
    r = _helper("ldap_test", timeout=max(cfg()["helper_timeout"], 90), directory=doc)
    results = r.get("results") if isinstance(r.get("results"), list) else []
    ev("directory.test", success=bool(r.get("ok")), object_type="setting", object_id="directory",
       detail={"servers": [x.get("server") for x in results if isinstance(x, dict)],
               "message": (r.get("message") or "")[:300]})
    return _page(status=status, row=row, values=v, results={"ok": bool(r.get("ok")),
                                                             "message": r.get("message") or "",
                                                             "items": results,
                                                             "filled_from": v.get("filled_from"),
                                                             "identity": v["identity"]})[0]


@bp.route("/forget", methods=["POST"])
@role_required("admin")
@stepup_required
def forget():
    directory.forget()
    ev("directory.forget", object_type="setting", object_id="directory")
    flash("The portal no longer manages the directory connection; the installed settings stay as they are.",
          "success")
    return redirect(url_for("directory.index"))
