"""An action that needed the admin to confirm their identity continues afterwards (SPEC section 4):
a POST bounced to step-up, or sent just after its session expired, is kept sealed, and the page
after a successful step-up (or after the same user signs in again) sends it again with a fresh
CSRF token, so the admin presses Apply (or any other button) once."""
import html
import io
import re
from urllib.parse import parse_qs, urlsplit

from conftest import BASE_URL, fresh_code

FORM_RE = re.compile(r'<form method="post" action="([^"]+)" data-resume[^>]*>(.*?)</form>', re.S)
INPUT_RE = re.compile(r'<input type="hidden" name="([^"]+)" value="([^"]*)">')


def lapse(superconn):
    with superconn.cursor() as cur:
        cur.execute("UPDATE ui.session SET stepup_at = now() - interval '1 day'")


def bounce(browser, path, data, csrf_page, **kw):
    """POST with a lapsed step-up -> (next, resume id) of the step-up page it was sent to."""
    headers = dict({"Referer": BASE_URL + "/apply/"}, **kw.pop("headers", {}))   # the Apply page
    r = browser.post(path, data, csrf_page=csrf_page, headers=headers, **kw)
    assert r.status_code == 302, browser.text(r)
    loc = urlsplit(r.headers["Location"])
    assert loc.path == "/stepup"
    qs = parse_qs(loc.query)
    return qs.get("next", [None])[0], qs.get("resume", [None])[0]


def confirm(browser, superconn, user, nxt, resume):
    data = {"password": user.password, "code": fresh_code(superconn, user), "next": nxt or ""}
    if resume:
        data["resume"] = resume
    r = browser.post("/stepup", data, csrf_page="/stepup?next=%s&resume=%s" % (nxt or "", resume or ""))
    assert r.status_code == 302, browser.text(r)
    return r.headers["Location"]


def resume_form(browser, location):
    r = browser.get(location)
    assert r.status_code == 200, (r.status_code, r.headers.get("Location"))
    m = FORM_RE.search(browser.text(r))
    assert m, browser.text(r)
    return html.unescape(m.group(1)), [(k, html.unescape(v)) for k, v in INPUT_RE.findall(m.group(2))]


def send(browser, action, fields):
    from werkzeug.datastructures import MultiDict
    return browser.c.post(action, base_url=BASE_URL, data=MultiDict(fields),
                          headers={"X-Real-IP": browser.ip, "Origin": BASE_URL,
                                   "Referer": BASE_URL + "/stepup/resume"})


def applies(superconn):
    with superconn.cursor() as cur:
        cur.execute("SELECT count(*) FROM ui.apply_log WHERE action = 'apply' AND success")
        return cur.fetchone()[0]


def test_apply_runs_after_stepup_without_pressing_it_again(browser, superconn, logged_in):
    u = logged_in("admin")
    lapse(superconn)
    nxt, rid = bounce(browser, "/apply/apply", {"expected": ""}, csrf_page="/apply/")
    assert nxt == "/apply/" and rid
    assert "continues once you confirm" in browser.text(browser.get("/stepup?next=/apply/&resume=" + rid))
    assert applies(superconn) == 0
    loc = confirm(browser, superconn, u, nxt, rid)
    assert urlsplit(loc).path == "/stepup/resume"
    action, fields = resume_form(browser, loc)
    assert action == "/apply/apply"
    names = [k for k, _ in fields]
    assert names.count("csrf_token") == 1 and ("expected", "") in fields
    r = send(browser, action, fields)
    assert r.status_code == 200 and "applied" in browser.text(r)
    assert applies(superconn) == 1
    # sent once: the resume page does not send it a second time
    r = browser.get(loc)
    assert r.status_code == 302 and r.headers["Location"].endswith("/apply/")


def test_fields_are_kept_sealed_and_in_order(browser, superconn, logged_in):
    u = logged_in("admin")
    lapse(superconn)
    data = {"expected": "x", "note": "Kept-Value-Plain-7731"}
    nxt, rid = bounce(browser, "/apply/apply", data, csrf_page="/apply/")
    with superconn.cursor() as cur:
        cur.execute("SELECT sealed FROM ui.resume_post")
        blob = bytes(cur.fetchone()[0])
    assert b"Kept-Value-Plain-7731" not in blob and b"/apply" not in blob
    action, fields = resume_form(browser, confirm(browser, superconn, u, nxt, rid))
    assert ("note", "Kept-Value-Plain-7731") in fields and ("expected", "x") in fields
    # the old CSRF token is not carried over: the form has the session's new one
    assert [v for k, v in fields if k == "csrf_token"] == [browser.csrf_from("/apply/")]


def test_a_kept_post_is_sent_only_by_its_own_stepup(browser, superconn, logged_in):
    """An abandoned step-up must not fire later, when the admin steps up for something else."""
    u = logged_in("admin")
    lapse(superconn)
    bounce(browser, "/apply/apply", {"expected": ""}, csrf_page="/apply/")
    loc = confirm(browser, superconn, u, "/apply/", None)          # a plain step-up (a GET page)
    assert urlsplit(loc).path == "/apply/"
    r = browser.get("/stepup/resume?id=" + "A" * 32 + "&next=/apply/")   # someone else's id
    assert r.status_code == 302 and r.headers["Location"].endswith("/apply/")
    assert applies(superconn) == 0


def test_newer_bounce_replaces_older(browser, superconn, logged_in):
    u = logged_in("admin")
    lapse(superconn)
    _, old = bounce(browser, "/apply/apply", {"expected": "first"}, csrf_page="/apply/")
    nxt, new = bounce(browser, "/apply/apply", {"expected": "second"}, csrf_page="/apply/")
    assert old != new
    r = browser.get("/stepup/resume?id=%s&next=/apply/" % old)
    assert r.status_code == 302 and "/stepup" in r.headers["Location"]   # step-up still lapsed
    _, fields = resume_form(browser, confirm(browser, superconn, u, nxt, new))
    assert ("expected", "second") in fields


def test_expired_kept_post_is_not_sent(browser, superconn, logged_in, monkeypatch):
    from radius_admin import security
    u = logged_in("admin")
    lapse(superconn)
    nxt, rid = bounce(browser, "/apply/apply", {"expected": ""}, csrf_page="/apply/")
    monkeypatch.setattr(security, "RESUME_TTL_SECONDS", -1)
    r = browser.get(confirm(browser, superconn, u, nxt, rid))
    assert r.status_code == 302 and r.headers["Location"].endswith("/apply/")
    assert "Submit the form again" in browser.text(browser.get("/apply/"))
    with superconn.cursor() as cur:
        cur.execute("SELECT count(*) FROM ui.resume_post")
        assert cur.fetchone()[0] == 0
    assert applies(superconn) == 0


def test_resume_page_needs_a_fresh_stepup(browser, superconn, logged_in):
    logged_in("admin")
    lapse(superconn)
    nxt, rid = bounce(browser, "/apply/apply", {"expected": ""}, csrf_page="/apply/")
    r = browser.get("/stepup/resume?id=%s&next=%s" % (rid, nxt))
    loc = urlsplit(r.headers["Location"])
    assert r.status_code == 302 and loc.path == "/stepup"
    assert parse_qs(loc.query)["resume"] == [rid]


def test_kept_post_belongs_to_its_user_and_session(app, browser, superconn, logged_in, make_user):
    """Another admin cannot send it, even holding the id; moved to them in the database it does
    not open (sealed with the user and id as associated data)."""
    from conftest import Browser, login
    logged_in("admin")
    lapse(superconn)
    nxt, rid = bounce(browser, "/apply/apply", {"expected": ""}, csrf_page="/apply/")
    other = make_user(username="admin2", role="admin")
    b2 = Browser(app)
    login(b2, superconn, other)
    r = b2.get("/stepup/resume?id=%s&next=/apply/" % rid)
    assert r.status_code == 302 and r.headers["Location"].endswith("/apply/")
    with superconn.cursor() as cur:
        cur.execute("UPDATE ui.resume_post SET user_id = %s,"
                    " session_id = (SELECT id FROM ui.session WHERE user_id = %s)", (other.id, other.id))
    r = b2.get("/stepup/resume?id=%s&next=/apply/" % rid)
    assert r.status_code == 302 and r.headers["Location"].endswith("/apply/")
    assert applies(superconn) == 0


def test_uploads_and_fetch_calls_are_not_kept(browser, superconn, logged_in):
    logged_in("admin")
    lapse(superconn)
    nxt, rid = bounce(browser, "/apply/apply", {"expected": "", "f": (io.BytesIO(b"x"), "a.txt")}, csrf_page="/apply/")
    assert rid is None
    nxt, rid = bounce(browser, "/apply/apply", {"expected": ""}, csrf_page="/apply/",
                      headers={"Accept": "application/json"})
    assert rid is None
    assert "submit the form again" in browser.text(browser.get("/apply/"))



# ------------------------------------------------------------ session expired
def expire(superconn):
    with superconn.cursor() as cur:
        cur.execute("UPDATE ui.session SET last_seen_at = now() - interval '1 day'")


def test_form_sent_after_the_session_expired_continues_after_sign_in(browser, superconn, logged_in):
    from conftest import login
    u = logged_in("admin")
    csrf = browser.csrf_from("/apply/")
    expire(superconn)
    r = browser.post("/apply/apply", {"expected": ""}, csrf=csrf, headers={"Referer": BASE_URL + "/apply/"})
    assert r.status_code == 302 and urlsplit(r.headers["Location"]).path == "/login"   # not a 403
    assert "your action continues" in browser.text(browser.get("/login"))
    with superconn.cursor() as cur:
        cur.execute("SELECT count(*) FROM ui.session")
        assert cur.fetchone()[0] == 0
        cur.execute("SELECT user_id, session_id FROM ui.resume_post")
        assert cur.fetchall() == [(u.id, None)]
    loc = login(browser, superconn, u).headers["Location"]
    assert urlsplit(loc).path == "/stepup/resume"
    action, fields = resume_form(browser, loc)
    assert action == "/apply/apply"
    r = send(browser, action, fields)
    assert r.status_code == 200 and "applied" in browser.text(r)
    assert applies(superconn) == 1
    # the cookie is used once: the next sign-in goes to the dashboard
    browser.post("/logout", csrf_page="/apply/")
    assert urlsplit(login(browser, superconn, u).headers["Location"]).path in ("/", "/dashboard")


def test_another_user_signing_in_does_not_get_it(app, browser, superconn, logged_in, make_user):
    from conftest import login
    logged_in("admin")
    csrf = browser.csrf_from("/apply/")
    expire(superconn)
    browser.post("/apply/apply", {"expected": ""}, csrf=csrf)
    other = make_user(username="admin2", role="admin")
    loc = login(browser, superconn, other).headers["Location"]
    r = browser.get(loc)
    assert r.status_code == 302 and urlsplit(r.headers["Location"]).path in ("/", "/dashboard")
    assert applies(superconn) == 0


def test_expired_session_keeps_only_its_own_forms(browser, superconn, logged_in):
    """Without the expired session's own CSRF token the request is refused as before; nothing kept."""
    logged_in("admin")
    expire(superconn)
    r = browser.post("/apply/apply", {"expected": ""}, csrf="not-the-session-token")
    assert r.status_code == 403
    with superconn.cursor() as cur:
        cur.execute("SELECT count(*) FROM ui.resume_post")
        assert cur.fetchone()[0] == 0
