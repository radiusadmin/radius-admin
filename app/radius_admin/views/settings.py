"""Admin-only: settings (live, SPEC section 10) and custom policy (needs Apply)."""
import ipaddress

from flask import Blueprint, g, redirect, render_template, request, url_for

from .. import vendors
from ..crypto import sha256_hex
from ..flashing import flash
from ..security import SESSION_LIMITS, cfg, role_required, stepup_required
from ..services import (directory_groups, get_settings, render_all, session_limits, set_setting, timezones,
                        unlang, valid_timezone)
from . import ev, form_bool
from .auth import inline_stepup

bp = Blueprint("settings", __name__)

MAX_ADMIN_GROUPS = 50


def _admin_groups(text, enabled):
    """(groups, error) for the device admin directory groups textarea, one name per line."""
    groups = directory_groups(text.replace("\r\n", "\n"))
    if len(groups) > MAX_ADMIN_GROUPS:
        return groups, "Enter at most %d groups." % MAX_ADMIN_GROUPS
    for name in groups:
        try:
            unlang().validate_ad_group(name)
        except ValueError as e:
            return groups, "%s (%s)" % (e, name[:64])
    if enabled and not groups:
        return groups, "Enter at least one directory group, or turn directory accounts off."
    return groups, None


@bp.route("/settings", methods=["GET", "POST"])
@role_required("admin")
@stepup_required
def index():
    s = get_settings()
    s["limits"] = session_limits(s)
    errors = {}
    if request.method == "POST":
        limits = {}
        for k, (lo, hi, unit) in SESSION_LIMITS.items():
            v = request.form.get(k, "").strip()
            if k not in request.form:          # not on the submitted form: keep the current value
                continue
            if not (v.isdigit() and lo <= int(v) <= hi):
                errors[k] = "Enter a whole number of %s from %d to %d." % (unit, lo, hi)
            else:
                limits[k] = int(v)
        subnet = request.form.get("admin_subnet", "").strip()
        default_profile = request.form.get("default_vendor_profile", s["default_vendor_profile"])
        cat = vendors.catalog()
        if default_profile not in cat or (default_profile in cat.withdrawn
                                          and default_profile != s["default_vendor_profile"]):
            errors["default_vendor_profile"] = "Choose a device profile from the list."
        priv15 = form_bool("admin_priv15")
        admin_dir = form_bool("admin_directory")
        admin_groups, groups_error = _admin_groups(request.form.get("admin_directory_groups", ""), admin_dir)
        if groups_error:
            errors["admin_directory_groups"] = groups_error
        ttls = form_bool("dot1x_ttls")
        ttls_dir = form_bool("dot1x_ttls_directory")
        peap = form_bool("dot1x_peap") and not cfg()["require_fips"]    # MD4/DES: standard mode only
        peap_dir = form_bool("dot1x_peap_directory") and not cfg()["require_fips"]
        banner = request.form.get("banner_text", "").strip().replace("\r\n", "\n")
        zone = request.form.get("display_timezone", s["display_timezone"])
        if valid_timezone(zone) is None:
            errors["display_timezone"] = "Choose a time zone from the list."
        try:
            check = getattr(unlang(), "validate_admin_subnet", None)
            net = check(subnet) if check else ipaddress.ip_network(subnet, strict=True)
            if not check and net.prefixlen == 0:
                raise ValueError("A /0 network is not allowed.")
            subnet = str(net)
        except ValueError as e:
            errors["admin_subnet"] = (str(e) if check else
                                      "Enter a network in CIDR form, for example 192.0.2.0/24.")
        if not 20 <= len(banner) <= 4000:
            errors["banner_text"] = "The notice must be 20 to 4000 characters."
        if not errors:
            changed = {}
            if subnet != s["admin_subnet"]:
                set_setting("admin_subnet", subnet)
                changed["admin_subnet"] = {"from": s["admin_subnet"], "to": subnet}
            if default_profile != s["default_vendor_profile"]:
                # rendered into the policy and the clients file: takes effect at the next Apply
                set_setting("default_vendor_profile", default_profile)
                changed["default_vendor_profile"] = {"from": s["default_vendor_profile"], "to": default_profile}
            if priv15 != s["admin_priv15"]:
                set_setting("admin_priv15", "true" if priv15 else "false")
                changed["admin_priv15"] = {"from": s["admin_priv15"], "to": priv15}
            if admin_dir != s["admin_directory"]:
                set_setting("admin_directory", "true" if admin_dir else "false")
                changed["admin_directory"] = {"from": s["admin_directory"], "to": admin_dir}
            if admin_groups != s["admin_directory_groups"]:
                set_setting("admin_directory_groups", "\n".join(admin_groups))
                changed["admin_directory_groups"] = {"from": s["admin_directory_groups"], "to": admin_groups}
            if ttls != s["dot1x_ttls"]:
                set_setting("dot1x_ttls", "true" if ttls else "false")
                changed["dot1x_ttls"] = {"from": s["dot1x_ttls"], "to": ttls}
            if peap != s["dot1x_peap"]:
                set_setting("dot1x_peap", "true" if peap else "false")
                changed["dot1x_peap"] = {"from": s["dot1x_peap"], "to": peap}
            if peap_dir != s["dot1x_peap_directory"]:
                set_setting("dot1x_peap_directory", "true" if peap_dir else "false")
                changed["dot1x_peap_directory"] = {"from": s["dot1x_peap_directory"], "to": peap_dir}
            if ttls_dir != s["dot1x_ttls_directory"]:
                set_setting("dot1x_ttls_directory", "true" if ttls_dir else "false")
                changed["dot1x_ttls_directory"] = {"from": s["dot1x_ttls_directory"], "to": ttls_dir}
            if banner != s["banner_text"]:
                set_setting("banner_text", banner)
                changed["banner_text"] = {"sha256": sha256_hex(banner)}
            if zone != s["display_timezone"]:
                set_setting("display_timezone", zone)
                changed["display_timezone"] = {"from": s["display_timezone"], "to": zone}
            for k, v in limits.items():
                if v != s["limits"][k]:
                    set_setting(k, str(v))
                    changed[k] = {"from": s["limits"][k], "to": v}
            ev("settings.update", object_type="setting", detail=changed)
            flash("Settings saved." if changed else "No changes.", "success" if changed else "info")
            return redirect(url_for("settings.index"))
        s = dict(s, admin_subnet=subnet, admin_priv15=priv15, admin_directory=admin_dir,
                 admin_directory_groups=admin_groups, dot1x_ttls=ttls, default_vendor_profile=default_profile,
                 dot1x_ttls_directory=ttls_dir, dot1x_peap=peap,
                 dot1x_peap_directory=peap_dir, banner_text=banner, display_timezone=zone,
                 limits=dict(s["limits"], **{k: request.form.get(k, "") for k in SESSION_LIMITS}))
    return render_template("settings/index.html", s=s, errors=errors, zones=timezones(),
                           vendor_choices=vendors.choices(vendors.catalog(), keep=s["default_vendor_profile"])), \
        (400 if errors else 200)


@bp.route("/custom-policy", methods=["GET", "POST"])
@role_required("admin")
def custom_policy():
    s = get_settings()
    text = s["custom_policy"]
    error = None
    need_stepup = False
    if request.method == "GET" and not g.session.get("stepup_ok"):
        return redirect(url_for("auth.stepup", next=request.path))
    if request.method == "POST":
        text = request.form.get("custom_policy", "").replace("\r\n", "\n")
        if not g.session.get("stepup_ok"):
            ok, attempted = inline_stepup(request.form)
            if not ok:
                if g.get("user") is None:
                    return redirect(url_for("auth.login"))
                need_stepup = True
                error = ("Verification failed. Check your password and second factor." if attempted else
                         "Your confirmation expired. Confirm your identity to save; your edits are kept below.")
                return render_template("settings/custom_policy.html", text=text, error=error,
                                       need_stepup=True), 401
        try:
            unlang().validate_custom_policy(text)
        except ValueError as e:
            error = str(e)
        if error is None:
            if text != s["custom_policy"]:
                set_setting("custom_policy", text)
                ev("settings.custom_policy", object_type="setting", object_id="custom_policy",
                   detail={"sha256_before": sha256_hex(s["custom_policy"]), "sha256_after": sha256_hex(text),
                           "length": len(text)})
                flash("Custom policy saved. Validate and apply to make it live.", "success")
            else:
                flash("No changes.", "info")
            return redirect(url_for("settings.custom_policy"))
        ev("settings.custom_policy", success=False, object_type="setting", object_id="custom_policy",
           detail={"error": error[:300]})
    return render_template("settings/custom_policy.html", text=text, error=error,
                           need_stepup=need_stepup), (400 if error else 200)


@bp.route("/custom-policy/preview")
@role_required("admin")
def policy_preview():
    try:
        policy, _ = render_all()
        error = None
    except Exception as e:
        policy, error = None, str(e)
    return render_template("settings/preview.html", policy=policy, error=error)


@bp.route("/settings/overview")
@role_required("admin")
def overview():
    """The page behind the Settings button: every admin settings page, by category."""
    return render_template("settings/overview.html")
