"""tools/profiles/catalog.py: the index of shipped profile revisions, the published catalog,
and that the app (radius_admin.profile_catalog) accepts exactly what the tool builds and
openssl signs. Throwaway directories and keys only."""
import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOL = os.path.join(ROOT, "tools", "profiles", "catalog.py")
sys.path.insert(0, os.path.join(ROOT, "app"))
from radius_admin import profile_catalog, vendors  # noqa: E402


def run(d, *args, ok=True):
    r = subprocess.run([sys.executable, "-I", TOOL, "--dir", str(d)] + list(args), capture_output=True, text=True)
    if ok and r.returncode != 0:
        raise AssertionError(r.stderr)
    if not ok:
        assert r.returncode != 0, r.stdout
    return r


@pytest.fixture
def d(tmp_path):
    """A copy of the shipped profiles with their index."""
    out = tmp_path / "profiles"
    shutil.copytree(vendors.BUILTIN_DIR, out)
    return out


def index(d):
    return json.loads((d / vendors.INDEX_FILE).read_text())


def test_the_shipped_index_matches_the_profile_files():
    r = subprocess.run([sys.executable, "-I", TOOL, "check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert sorted(index(pathlib.Path(vendors.BUILTIN_DIR))["profiles"]) == vendors.builtin_ids()


def test_the_tool_runs_without_flask():
    """The release workflow runs the tool on a plain runner without the app's dependencies."""
    code = ("import runpy, sys; sys.modules['flask'] = None; sys.argv = [sys.argv[1], 'check']; "
            "runpy.run_path(sys.argv[0], run_name='__main__')")
    r = subprocess.run([sys.executable, "-I", "-c", code, TOOL], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_a_changed_profile_needs_update(d):
    serial = index(d)["serial"]
    p = json.loads((d / "generic-rfc.json").read_text())
    p["coa"]["port"] = 1700
    (d / "generic-rfc.json").write_text(json.dumps(p))
    assert "generic-rfc changed" in run(d, "check", ok=False).stderr
    run(d, "update")
    idx = index(d)
    assert idx["serial"] == serial + 1 and idx["profiles"]["generic-rfc"]["revision"] == 2
    assert idx["profiles"]["cisco-c1300"]["revision"] == 1
    run(d, "check")
    # reformatting the file is not a change (the hash is over the validated document)
    (d / "generic-rfc.json").write_text(json.dumps(p, indent=4))
    assert "nothing changed" in run(d, "update").stdout and index(d)["serial"] == serial + 1


def test_a_new_profile_and_a_removed_one(d):
    p = dict(json.loads((d / "generic-rfc.json").read_text()), id="lab-ap", label="Lab AP")
    (d / "lab-ap.json").write_text(json.dumps(p))
    assert "lab-ap is not in the index" in run(d, "check", ok=False).stderr
    run(d, "update")
    assert index(d)["profiles"]["lab-ap"]["revision"] == 1
    os.unlink(d / "lab-ap.json")
    assert "withdraw a profile" in run(d, "check", ok=False).stderr
    assert "withdraw a profile" in run(d, "update", ok=False).stderr


def test_withdraw_and_min_version(d):
    serial = index(d)["serial"]
    run(d, "withdraw", "generic-rfc")
    run(d, "min-version", "cisco-iosxe", "0.3.2")
    idx = index(d)
    assert idx["serial"] == serial + 2
    assert idx["profiles"]["generic-rfc"] == dict(idx["profiles"]["generic-rfc"], withdrawn=True, revision=2)
    assert idx["profiles"]["cisco-iosxe"]["min_radius_admin"] == "0.3.2"
    run(d, "withdraw", "generic-rfc", ok=False)
    run(d, "min-version", "cisco-iosxe", "0.3", ok=False)
    run(d, "withdraw", "missing", ok=False)


def test_build_sign_and_the_app_accepts_it(d, tmp_path):
    run(d, "withdraw", "generic-rfc")
    out = tmp_path / "vendor-profiles-catalog.json"
    run(d, "build", str(out), "--issued", "2026-12-01T00:00:00Z")
    key, pub = tmp_path / "key.pem", tmp_path / "pub.pem"
    subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(key)], check=True)
    subprocess.run(["openssl", "ec", "-in", str(key), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    run(d, "sign", str(key), str(out))
    assert "Verified OK" in run(d, "verify", str(pub), str(out)).stdout

    cat = profile_catalog.parse(out.read_bytes(), (tmp_path / "vendor-profiles-catalog.json.sig").read_bytes(),
                                profile_catalog.load_pubkey(str(pub)))
    assert cat["serial"] == index(d)["serial"] and cat["issued"] == "2026-12-01T00:00:00Z"
    assert sorted(cat["profiles"]) == vendors.builtin_ids()
    assert cat["profiles"]["generic-rfc"]["withdrawn"] is True
    assert cat["profiles"]["cisco-c1300"]["doc"] == vendors.builtin("cisco-c1300")

    # the build is reproducible for the same issue time
    again = tmp_path / "again.json"
    run(d, "build", str(again), "--issued", "2026-12-01T00:00:00Z")
    assert again.read_bytes() == out.read_bytes()
    # a changed file after signing: the signature no longer verifies
    out.write_bytes(out.read_bytes().replace(b'"serial"', b'"serial" '))
    run(d, "verify", str(pub), str(out), ok=False)


def test_build_refuses_an_index_out_of_step(d, tmp_path):
    p = json.loads((d / "generic-rfc.json").read_text())
    p["label"] = "Changed"
    (d / "generic-rfc.json").write_text(json.dumps(p))
    run(d, "build", str(tmp_path / "x.json"), ok=False)


MAKE = os.path.join(ROOT, "tools", "profiles", "make-catalog.sh")


def _key(tmp_path, name):
    key, pub = tmp_path / (name + ".pem"), tmp_path / (name + ".pub.pem")
    subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(key)], check=True)
    subprocess.run(["openssl", "ec", "-in", str(key), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    return key, pub


def test_make_catalog_signs_with_the_pinned_key_only(tmp_path):
    key, pub = _key(tmp_path, "release")
    env = dict(os.environ, UPDATE_SIGNING_KEY=key.read_text(), PINNED_KEY=str(pub))
    r = subprocess.run(["bash", MAKE, str(tmp_path / "out")], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == str(vendors.shipped_index()["serial"])
    out = tmp_path / "out" / "vendor-profiles-catalog.json"
    cat = profile_catalog.parse(out.read_bytes(), (tmp_path / "out" / "vendor-profiles-catalog.json.sig").read_bytes(),
                                profile_catalog.load_pubkey(str(pub)))
    assert sorted(cat["profiles"]) == vendors.builtin_ids()
    # another key, a P-256 key, or no key: nothing is written
    other, _ = _key(tmp_path, "other")
    p256 = tmp_path / "p256.pem"
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(p256)], check=True)
    for k, msg in ((other.read_text(), "does not match"), (p256.read_text(), "not an ECDSA P-384"), ("", "empty")):
        r = subprocess.run(["bash", MAKE, str(tmp_path / "bad")], capture_output=True, text=True,
                           env=dict(env, UPDATE_SIGNING_KEY=k))
        assert r.returncode != 0 and msg in r.stderr and not (tmp_path / "bad").exists()
