"""Admin-only: Settings -> License (SPEC section 31). Records the license case and an optional
signed license file. Never locks anything and never contacts a server."""
from flask import Blueprint, g, redirect, render_template, request, url_for

from .. import db, license
from ..flashing import flash
from ..security import role_required, stepup_required
from . import ev

bp = Blueprint("license", __name__)


def _read_upload():
    """(text, error) from the uploaded file or the pasted text."""
    up = request.files.get("file")
    if up and up.filename:
        raw = up.read(license.MAX_FILE + 1)
        try:
            return raw.decode("utf-8-sig"), None
        except UnicodeDecodeError:
            return "", "The license file is not text."
    return request.form.get("text", "")[:license.MAX_FILE + 1], None


def _page(errors=None, code=200, choice=None):
    today = license.today()
    st = license.load_state()
    status = license.status(st, today)
    if choice is None:
        choice = "free" if status["case"] == "free" else ("commercial" if status["case"] else "")
    return render_template("settings/license.html", st=status, state=st, choices=license.CHOICES, choice=choice,
                           trial=license.trial_info(st, today), periods=license.PERIODS, errors=errors or [],
                           history=_history(), licensing_url=license.LICENSING_URL), code


def _history(limit=20):
    """Earlier answers, newest first, from the audit log (license.declare)."""
    rows = db.query("SELECT at, actor, detail->>'from' AS old, detail->>'case' AS new FROM ui.audit_log"
                    " WHERE action IN ('license.declare', 'licence.declare') AND success"   # + earlier releases
                    " ORDER BY id DESC LIMIT %s", (limit,))
    for r in rows:
        r["old_label"] = license.CASES.get(r["old"] or "", "Not answered")
        r["new_label"] = license.CASES.get(r["new"] or "", r["new"] or "")
    return rows


def _confirm(target, errors=None):
    """Changing an earlier answer: show the license definitions and ask for an acknowledgement.
    target is the case being chosen: free or trial (a license file needs no extra step)."""
    st = license.load_state()
    return render_template("settings/license_confirm.html", target=target, new=license.CASES[target],
                           choice="free" if target == "free" else "commercial",
                           op="trial" if target == "trial" else "", old=license.CASES.get(st["license_case"], ""),
                           errors=errors or [], periods=license.PERIODS,
                           licensing_url=license.LICENSING_URL), 400 if errors else 200


def _declare(case, before, today, acknowledged=False):
    license.declare(case, g.user["username"], today)
    detail = {"case": case, "from": before["license_case"] or None}
    if acknowledged:
        detail["acknowledged"] = True
    if case in license.PERIODS:
        detail["period_started"] = license.load_state()[license.PERIODS[case][1]]
    ev("license.declare", object_type="setting", object_id="license_case", detail=detail)


def _set_case(target, before, today):
    """Free use or the trial: confirm first when it changes an earlier answer."""
    changing = before["license_case"] in license.CASES and before["license_case"] != target
    if changing and request.form.get("confirmed") != "1":
        return _confirm(target)
    if changing and request.form.get("acknowledge") != "1":
        return _confirm(target, ["Tick the box to confirm that this case applies."])
    if before["license_case"] != target:
        _declare(target, before, today, acknowledged=changing)
    flash("Saved: %s." % license.CASES[target], "success")
    return redirect(url_for("license.index"))


def _install(before, today):
    """Commercial: install the license file given, else keep a valid one already installed."""
    text, err = _read_upload()
    if not err and not text.strip():
        current = license.status(before, today)["license"]
        if current is None and before["license_case"] == "trial" and not license.trial_info(before, today)["ended"]:
            flash("The trial continues. Install your license file when you have it.", "info")
            return redirect(url_for("license.index"))
        if current is None:
            return _page(["Upload the license file you received, or paste its contents. No license yet? "
                          "Start the trial instead."], 400, "commercial")
        if before["license_case"] != current["type"]:
            _declare(current["type"], before, today)
        flash("Saved: %s." % license.CASES[current["type"]], "success")
        return redirect(url_for("license.index"))
    lic = None
    if not err:
        try:
            lic = license.parse(text)
        except license.LicenseError as e:
            err = str(e)
    if err:
        ev("license.file_upload", success=False, object_type="setting", object_id="license_file",
           detail={"error": err[:300]})
        return _page([err], 400, "commercial")
    license.store_file(text.strip() + "\n")
    if before["license_case"] != lic["type"]:       # the file's type is the case
        _declare(lic["type"], before, today)
    ev("license.file_upload", object_type="setting", object_id="license_file",
       detail={"license_id": lic["license_id"], "type": lic["type"], "licensee": lic["licensee"],
               "expires": lic["expires"].isoformat() if lic["expires"] else None,
               "replaced": bool(before["license_file"])})
    flash("License %s for %s installed." % (lic["license_id"], lic["licensee"]), "success")
    return redirect(url_for("license.index"))


@bp.route("/settings/license", methods=["GET", "POST"])
@role_required("admin")
@stepup_required
def index():
    if request.method == "GET":
        return _page()
    action = request.form.get("action", "")
    today = license.today()
    before = license.load_state()
    if action == "save":
        choice = request.form.get("choice", "")
        if choice not in license.CHOICES:
            return _page(["Choose how this server is licensed."], 400)
        if choice == "free":
            return _set_case("free", before, today)
        if request.form.get("op") == "trial":
            trial = license.trial_info(before, today)
            if trial["ended"]:
                return _page(["The trial ended on %s and does not restart. Upload a license file."
                              % trial["last"].isoformat()], 400, "commercial")
            return _set_case("trial", before, today)
        return _install(before, today)
    if action == "remove":
        if before["license_file"]:
            license.remove_file()
            ev("license.file_remove", object_type="setting", object_id="license_file")
            flash("License file removed.", "success")
        return redirect(url_for("license.index"))
    return _page(["Unknown action."], 400)


@bp.route("/settings/licence")
def legacy_url():
    """The page's address in earlier releases (bookmarks, links in old mail)."""
    return redirect(url_for("license.index"), 301)


@bp.route("/license/notice/hide", methods=["POST"])
@role_required("admin")
def hide_notice():
    """Hide the dashboard reminder for SNOOZE_DAYS. A different reminder still shows."""
    today = license.today()
    text, key = license.dashboard_notice(today)
    if key and key == request.form.get("key", ""):
        license.snooze(key, today)
        ev("license.notice_hide", object_type="setting", object_id="license_notice", detail={"notice": key})
    return redirect(url_for("dashboard.index"))
