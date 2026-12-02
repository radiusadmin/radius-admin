"""Device (vendor) profiles: the built-in ones, read-only, and custom ones created here, by
copying another profile, or imported from JSON; every profile can be exported as JSON
(SPEC section 26). Custom profiles are stored validated in ui.vendor_profile; the reply
attributes reach FreeRADIUS at the next Apply, CoA and SNMP port names use them at once."""
import json

from flask import Blueprint, Response, abort, g, jsonify, redirect, render_template, request, url_for

from .. import coa, db, helper_client, profile_catalog, vendors, versions
from ..crypto import sha256_hex
from ..flashing import flash
from ..security import cfg, has_role, login_required, role_required
from ..services import get_settings
from . import ev, form_bool, form_str
from .auth import inline_stepup

bp = Blueprint("profiles", __name__, url_prefix="/profiles")

MAX_IMPORT = 64 * 1024
TEXT_FIELDS = ("id", "label", "description", "reply_vlan", "reply_admin", "reply_role", "coa_port", "coa_identify",
               "port_rules", "setup_accounting", "setup_coa", "setup_mfa_timeout") + tuple(
    "coa_%s_%s" % (a, k) for a in vendors.COA_ACTIONS for k in ("packet", "attrs"))
BOOL_FIELDS = ("mab_ethernet", "mab_wireless", "coa_send_port")


def _usage():
    """{profile id: number of clients using it}, and the default profile's id. A client that
    names no profile uses the default one, so it counts for the default."""
    default_id = get_settings()["default_vendor_profile"]
    rows = db.query("SELECT coalesce(vendor_profile, %s) AS id, count(*) AS n FROM ui.radius_client"
                    " GROUP BY 1", (default_id,))
    return {r["id"]: r["n"] for r in rows}, default_id


def _get(pid, cat=None):
    p = (cat if cat is not None else vendors.catalog()).get(pid)
    if p is None:
        abort(404)
    return p


def _form():
    f = {k: form_str(k, maxlen=4000) for k in TEXT_FIELDS}
    f.update({k: form_bool(k) for k in BOOL_FIELDS})
    return f


def _dictionary():
    """Attribute names of the FreeRADIUS dictionary this server uses, or None if not found."""
    try:
        rc = coa.find_radclient(cfg().get("radclient", ""))
        return vendors.dictionary_attributes(coa.find_dict_dir(rc, cfg().get("radius_dict_dir", "")))
    except coa.CoaError:
        return None


def _check(profile, errors):
    """Built-in id and dictionary checks shared by the form and the import."""
    if vendors.is_builtin(profile["id"], vendors.catalog()):
        errors["id"] = "%s is the id of a built-in profile; choose another." % profile["id"]
    names = _dictionary()
    for field, attr in vendors.unknown_attributes(profile, names) if names else ():
        errors.setdefault(field, "%s is not an attribute in this server's FreeRADIUS dictionary." % attr)


def _stepup(form_page, **ctx):
    """None when the step-up is current (or was just given with the form); else the page
    again with the step-up fields (401)."""
    if g.session.get("stepup_ok"):
        return None
    ok, attempted = inline_stepup(request.form)
    if ok:
        return None
    if g.get("user") is None:
        return redirect(url_for("auth.login"))
    ctx["error"] = ("Verification failed. Check your password and second factor." if attempted else
                    "Your confirmation expired. Confirm your identity to save; your entries are kept below.")
    return render_template(form_page, need_stepup=True, **ctx), 401


def _save(profile, replace):
    doc = json.dumps(profile, sort_keys=True)
    if replace:
        db.execute("UPDATE ui.vendor_profile SET doc = %s::jsonb, updated_at = now(), updated_by = %s WHERE id = %s",
                   (doc, g.user["username"], profile["id"]))
    else:
        db.execute("INSERT INTO ui.vendor_profile (id, doc, updated_by) VALUES (%s, %s::jsonb, %s)",
                   (profile["id"], doc, g.user["username"]))


def _saved_message(pid):
    used, default_id = _usage()
    if used.get(pid) or pid == default_id:
        return ("Profile %s saved. Apply changes to send its attributes to FreeRADIUS; session actions and port "
                "names use it right away." % pid)
    return "Profile %s saved. Choose it for a client (Clients → edit) to use it." % pid


def _report_url(profile, cat):
    """Where to report a problem with a built-in profile (GitHub issue form)."""
    if not vendors.is_builtin(profile["id"], cat):
        return None
    try:
        version = versions.installed(cfg()["build_file"])["version"]
    except Exception:                   # no build file (a checkout): the reporter fills it in
        version = ""
    return vendors.report_url(profile, cfg().get("update_repo", ""), version)


def _audit_detail(profile, **extra):
    return dict({"label": profile["label"], "sha256": sha256_hex(vendors.export_json(profile))}, **extra)


@bp.route("/")
@login_required
def index():
    cat = vendors.catalog()
    used, default_id = _usage()
    rows = [{"p": cat[pid], "builtin": vendors.is_builtin(pid, cat), "used": used.get(pid, 0),
             "default": pid == default_id, "withdrawn": pid in cat.withdrawn, "report_url": _report_url(cat[pid], cat)}
            for pid, _, _ in vendors.choices(cat, all_profiles=True)]
    return render_template("profiles/index.html", rows=rows,
                           catalog=_catalog_summary() if has_role("admin") else None)


@bp.route("/new", methods=["GET", "POST"])
@role_required("admin")
def new():
    if request.method == "GET":
        if not g.session.get("stepup_ok"):
            return redirect(url_for("auth.stepup", next=request.full_path))
        base = _get(request.args.get("from") or vendors.DEFAULT_ID)
        f = vendors.profile_to_form(base)
        f.update(id="", label=(base["label"] + " (copy)")[:64])
        return render_template("profiles/form.html", f=f, is_new=True, editable=True, errors={}, base=base)
    f = _form()
    resp = _stepup("profiles/form.html", f=f, is_new=True, editable=True, errors={})
    if resp:
        return resp
    profile, errors = vendors.form_to_profile(f)
    if profile:
        _check(profile, errors)
        if not errors and profile["id"] in vendors.custom_profiles():
            errors["id"] = "A custom profile %s already exists; choose another id." % profile["id"]
    if errors:
        ev("profile.create", success=False, object_type="vendor_profile", object_id=f["id"][:32],
           detail={"error": next(iter(errors.values()))[:300]})
        return render_template("profiles/form.html", f=f, is_new=True, editable=True, errors=errors), 400
    _save(profile, False)
    ev("profile.create", object_type="vendor_profile", object_id=profile["id"], detail=_audit_detail(profile))
    flash(_saved_message(profile["id"]), "success")
    return redirect(url_for("profiles.view", pid=profile["id"]))


@bp.route("/<pid>", methods=["GET", "POST"])
@login_required
def view(pid):
    cat = vendors.catalog()
    profile = _get(pid, cat)
    builtin = vendors.is_builtin(pid, cat)
    editable = not builtin and has_role("admin")
    used, default_id = _usage()
    ctx = {"is_new": False, "editable": editable, "builtin": builtin, "profile": profile,
           "used": used.get(pid, 0), "is_default": pid == default_id, "report_url": _report_url(profile, cat)}
    if request.method == "GET":
        if editable and not g.session.get("stepup_ok"):
            return redirect(url_for("auth.stepup", next=request.path))
        return render_template("profiles/form.html", f=vendors.profile_to_form(profile), errors={}, **ctx)
    if not editable:
        abort(403)
    f = _form()
    f["id"] = pid                       # the id names the profile in clients and settings: not renamed
    resp = _stepup("profiles/form.html", f=f, errors={}, **ctx)
    if resp:
        return resp
    new_profile, errors = vendors.form_to_profile(f)
    if new_profile:
        _check(new_profile, errors)
    if errors:
        ev("profile.update", success=False, object_type="vendor_profile", object_id=pid,
           detail={"error": next(iter(errors.values()))[:300]})
        return render_template("profiles/form.html", f=f, errors=errors, **ctx), 400
    if new_profile == profile:
        flash("No changes.", "info")
        return redirect(url_for("profiles.view", pid=pid))
    _save(new_profile, True)
    ev("profile.update", object_type="vendor_profile", object_id=pid,
       detail=_audit_detail(new_profile, sha256_before=sha256_hex(vendors.export_json(profile)),
                            clients=used.get(pid, 0), default=pid == default_id))
    flash(_saved_message(pid), "success")
    return redirect(url_for("profiles.view", pid=pid))


@bp.route("/<pid>/delete", methods=["POST"])
@role_required("admin")
def delete(pid):
    cat = vendors.catalog()
    if pid not in cat or vendors.is_builtin(pid, cat):
        abort(404)
    if not g.session.get("stepup_ok"):
        flash("Confirm your identity, then delete the profile again.", "info")
        return redirect(url_for("auth.stepup", next=url_for("profiles.index")))
    used, default_id = _usage()
    if used.get(pid) or pid == default_id:
        why = []
        if used.get(pid):
            why.append("%d client%s use%s it" % (used[pid], "" if used[pid] == 1 else "s", "s" if used[pid] == 1 else ""))
        if pid == default_id:
            why.append("it is the default profile (Settings → Devices)")
        flash("Profile %s was not deleted: %s. Choose another profile there first." % (pid, " and ".join(why)), "error")
        ev("profile.delete", success=False, object_type="vendor_profile", object_id=pid,
           detail={"clients": used.get(pid, 0), "default": pid == default_id})
        return redirect(url_for("profiles.index"))
    db.execute("DELETE FROM ui.vendor_profile WHERE id = %s", (pid,))
    ev("profile.delete", object_type="vendor_profile", object_id=pid)
    flash("Profile %s deleted." % pid, "success")
    return redirect(url_for("profiles.index"))


@bp.route("/<pid>/export")
@login_required
def export(pid):
    profile = _get(pid)
    ev("profile.export", object_type="vendor_profile", object_id=pid, detail=_audit_detail(profile))
    return Response(vendors.export_json(profile), mimetype="application/json",
                    headers={"Content-Disposition": 'attachment; filename="%s.radius-admin-profile.json"' % pid})


@bp.route("/import", methods=["GET", "POST"])
@role_required("admin")
def import_profile():
    if request.method == "GET":
        if not g.session.get("stepup_ok"):
            return redirect(url_for("auth.stepup", next=request.path))
        return render_template("profiles/import.html", text="", replace=False, errors=[])
    text = request.form.get("json", "")
    up = request.files.get("file")
    if up and up.filename:
        raw = up.read(MAX_IMPORT + 1)
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return render_template("profiles/import.html", text="", replace=False,
                                   errors=["The file is not UTF-8 text."]), 400
    replace = form_bool("replace")
    resp = _stepup("profiles/import.html", text=text[:MAX_IMPORT], replace=replace, errors=[])
    if resp:
        return resp
    errors = []
    if len(text.encode("utf-8")) > MAX_IMPORT:
        errors.append("The profile is larger than 64 KiB.")
    profile = None
    if not errors:
        try:
            doc = json.loads(text)
            if isinstance(doc, dict):
                doc["status"] = "unverified"        # only built-in profiles are marked tested
            profile = vendors.validate(doc)
        except ValueError as e:                     # json.JSONDecodeError and ProfileError
            errors.append("Not a usable profile: %s" % e)
    if profile:
        problems = {}
        _check(profile, problems)
        errors += list(problems.values())
        exists = profile["id"] in vendors.custom_profiles()
        if not errors and exists and not replace:
            errors.append("A custom profile %s already exists. Tick “Replace” to overwrite it, or change "
                          "\"id\" in the file." % profile["id"])
    if errors:
        ev("profile.import", success=False, object_type="vendor_profile",
           object_id=(profile or {}).get("id", "")[:32] or None, detail={"error": errors[0][:300]})
        return render_template("profiles/import.html", text=text, replace=replace, errors=errors), 400
    _save(profile, exists)
    ev("profile.import", object_type="vendor_profile", object_id=profile["id"],
       detail=_audit_detail(profile, replaced=exists))
    flash(_saved_message(profile["id"]), "success")
    return redirect(url_for("profiles.view", pid=profile["id"]))


# ---------------------------------------------------------------- signed profiles catalog (SPEC section 32)
MAX_CATALOG_SIG = profile_catalog.MAX_SIGNATURE
KIND_ORDER = ("new", "changed", "withdrawn", "conflict", "skipped", "unchanged")


def _installed_version():
    try:
        return versions.installed(cfg()["build_file"])["version"]
    except Exception:                   # a checkout: no build file
        return ""


def _pubkey():
    return profile_catalog.load_pubkey(cfg()["update_pubkey"])


def _pending():
    """(catalog, changes, error) of the kept catalog when it brings something to review."""
    try:
        cat, items = profile_catalog.pending(_pubkey(), installed_version=_installed_version(), usage=_usage()[0])
    except profile_catalog.CatalogError as e:
        return None, [], str(e)
    return cat, items, ""


def _catalog_summary():
    """The catalog panel on the profile list (admins)."""
    st = profile_catalog.state()
    cat, items, error = _pending()
    actionable = [i for i in items if i["kind"] in ("new", "changed", "withdrawn")]
    return {"state": st, "in_use": max(st["accepted_serial"] or 0, vendors.shipped_index()["serial"]),
            "pending": cat, "actionable": len(actionable), "error": error,
            "checking": profile_catalog.check_progress(st)}


@bp.route("/catalog")
@role_required("admin")
def catalog_review():
    cat, items, error = _pending()
    items.sort(key=lambda i: (KIND_ORDER.index(i["kind"]), i["id"]))
    return render_template("profiles/catalog.html", catalog=cat, items=items, error=error,
                           summary=_catalog_summary())


@bp.route("/catalog/check", methods=["POST"])
@role_required("admin")
def catalog_check():
    """Ask the update check service to download the catalog now (also when update checks are off)."""
    profile_catalog.request_check()
    db.commit()
    try:
        r = helper_client.call(cfg()["helper_socket"], "update_check", timeout=30)
    except helper_client.HelperError as e:
        r = {"ok": False, "message": str(e)}
    ev("profile.catalog_request", success=bool(r.get("ok")), object_type="profile_catalog",
       detail={"message": str(r.get("message", ""))[:300]})
    if not r.get("ok"):
        flash("The check could not be started: %s" % r.get("message", "helper unavailable"), "error")
    return redirect(url_for("profiles.index"))


@bp.route("/catalog/status")
@role_required("admin")
def catalog_status():
    """For the spinner of Check for profile updates (SPEC section 23): done once the requested
    download has recorded its result, or after it stalled."""
    checking = profile_catalog.check_progress(profile_catalog.state()) == "running"
    return jsonify(done=not checking, message="Checking for profile updates…" if checking else "")


@bp.route("/catalog/accept", methods=["POST"])
@role_required("admin")
def catalog_accept():
    try:
        serial = int(request.form.get("serial", ""))
    except ValueError:
        abort(400)
    cat, items, error = _pending()
    resp = _stepup("profiles/catalog.html", catalog=cat, items=items, error=error, summary=_catalog_summary())
    if resp:
        return resp
    try:
        applied = profile_catalog.accept(_pubkey(), serial, g.user["username"],
                                         installed_version=_installed_version())
    except profile_catalog.CatalogError as e:
        db.get_db().rollback()
        ev("profile.catalog_accept", success=False, object_type="profile_catalog", object_id=str(serial),
           detail={"error": str(e)[:300]})
        flash(str(e), "error")
        return redirect(url_for("profiles.catalog_review"))
    in_use = sum(i["clients"] for i in items if i["kind"] in ("changed", "withdrawn"))
    ev("profile.catalog_accept", object_type="profile_catalog", object_id=str(serial),
       detail={"serial": serial, "profiles": {i["id"]: {"kind": i["kind"], "revision": i["revision"]}
                                              for i in applied}})
    if not applied:
        flash("Catalog %d accepted; it changes no profile on this server." % serial, "success")
    elif in_use:
        flash("Catalog %d accepted: %d profile%s updated. Apply changes to send the new attributes to FreeRADIUS;"
              " session actions and port names use them right away."
              % (serial, len(applied), "" if len(applied) == 1 else "s"), "success")
    else:
        flash("Catalog %d accepted: %d profile%s updated." % (serial, len(applied), "" if len(applied) == 1 else "s"),
              "success")
    return redirect(url_for("profiles.index"))


@bp.route("/catalog/import", methods=["GET", "POST"])
@role_required("admin")
def catalog_import():
    """A signed catalog (.json and .sig) for a server without access to GitHub."""
    if request.method == "GET":
        if not g.session.get("stepup_ok"):
            return redirect(url_for("auth.stepup", next=request.path))
        return render_template("profiles/catalog_import.html", errors=[])
    body = sig = b""
    up, up_sig = request.files.get("catalog"), request.files.get("signature")
    if up and up.filename:
        body = up.read(profile_catalog.MAX_BODY + 1)
    if up_sig and up_sig.filename:
        sig = up_sig.read(MAX_CATALOG_SIG + 1)
    resp = _stepup("profiles/catalog_import.html", errors=[])
    if resp:
        return resp
    errors = []
    if not body or not sig:
        errors.append("Choose the catalog file and its signature file (.sig).")
    else:
        try:
            cat, kept, msg = profile_catalog.receive(body, sig, _pubkey(), "import")
        except profile_catalog.CatalogError as e:
            errors.append(str(e))
    if errors:
        ev("profile.catalog_import", success=False, object_type="profile_catalog", detail={"error": errors[0][:300]})
        return render_template("profiles/catalog_import.html", errors=errors), 400
    ev("profile.catalog_import", object_type="profile_catalog", object_id=str(cat["serial"]),
       detail={"serial": cat["serial"], "issued": cat["issued"], "kept": kept})
    flash(msg if not kept else "Catalog %d imported. Review it below." % cat["serial"], "success" if kept else "info")
    return redirect(url_for("profiles.catalog_review"))
