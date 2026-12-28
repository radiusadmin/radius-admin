#!/usr/bin/env python3
"""Maintain the profiles catalog (SPEC section 32): the revisions of the built-in vendor
profiles, kept in app/radius_admin/vendor_profiles/_catalog.json, and the signed file built
from it that servers download between releases.

    catalog.py check                     # CI: the index matches the profile files
    catalog.py update                    # after changing or adding a profile file
    catalog.py withdraw ID               # a profile that should no longer be chosen
    catalog.py min-version ID X.Y.Z      # a profile older releases must skip
    catalog.py build OUT.json            # the published catalog (deterministic but for "issued")
    catalog.py sign KEY.pem OUT.json [OUT.json.sig]
    catalog.py verify PUBKEY.pem OUT.json [OUT.json.sig]

Every change of a profile's document, withdrawn flag or minimum version raises its revision,
and every change raises the catalog serial: a server takes a catalog only with a higher serial,
and a profile only with a higher revision than the one it has. A profile file is never removed:
withdraw it instead (removing one makes `check` fail).
"""
import argparse
import datetime
import importlib.util
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.normpath(os.path.join(HERE, "..", "..", "app"))


def _load_vendors():
    """vendors.py by its path: importing the radius_admin package needs Flask, which the release
    workflow's runner does not have. The parts used here need only the standard library."""
    spec = importlib.util.spec_from_file_location(
        "radius_admin_vendors", os.path.join(APP, "radius_admin", "vendors.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vendors = _load_vendors()

VERSION_RE = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")


def die(msg):
    print("catalog: " + msg, file=sys.stderr)
    sys.exit(1)


def read_profile(pid):
    path = os.path.join(vendors.BUILTIN_DIR, pid + ".json")
    try:
        with open(path, encoding="utf-8") as fh:
            p = vendors.validate(json.load(fh))
    except (OSError, ValueError) as e:
        die("%s: %s" % (path, e))
    if p["id"] != pid:
        die("%s declares id %r" % (path, p["id"]))
    return p


def load_index(path):
    try:
        with open(path, encoding="utf-8") as fh:
            idx = json.load(fh)
    except OSError:
        return {"format": 1, "serial": 0, "profiles": {}}
    except ValueError as e:
        die("%s is not JSON (%s)" % (path, e))
    if not (isinstance(idx, dict) and idx.get("format") == 1 and isinstance(idx.get("serial"), int)
            and isinstance(idx.get("profiles"), dict)):
        die("%s: unknown format" % path)
    for pid, e in idx["profiles"].items():
        if (not vendors.valid_id(pid) or not isinstance(e, dict)
                or not set(e) <= {"revision", "sha256", "withdrawn", "min_radius_admin"}
                or not isinstance(e.get("revision"), int) or e["revision"] < 1
                or not re.fullmatch(r"[0-9a-f]{64}", str(e.get("sha256")))
                or not isinstance(e.get("withdrawn", False), bool)
                or ("min_radius_admin" in e and not VERSION_RE.fullmatch(str(e["min_radius_admin"])))):
            die("%s: invalid entry for %s" % (path, pid))
    return idx


def save_index(idx, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(idx, fh, indent=1, sort_keys=True)
        fh.write("\n")


def problems(idx):
    """What differs between the index and the profile files ([] when in step)."""
    out = []
    files = set(vendors.builtin_ids())
    for pid in sorted(files - set(idx["profiles"])):
        out.append("%s is not in the index (run catalog.py update)" % pid)
    for pid in sorted(set(idx["profiles"]) - files):
        out.append("%s is in the index but its file is gone (withdraw a profile, do not remove it)" % pid)
    for pid in sorted(files & set(idx["profiles"])):
        if vendors.doc_sha256(read_profile(pid)) != idx["profiles"][pid]["sha256"]:
            out.append("%s changed since its revision %d (run catalog.py update)"
                       % (pid, idx["profiles"][pid]["revision"]))
    if idx["profiles"] and idx["serial"] < 1:
        out.append("the serial must be at least 1")
    return out


def cmd_check(a):
    idx = load_index(a.index)
    p = problems(idx)
    if p:
        die("; ".join(p))
    print("profiles catalog serial %d, %d profiles: ok" % (idx["serial"], len(idx["profiles"])))


def cmd_update(a):
    idx = load_index(a.index)
    for line in problems(idx):
        if "file is gone" in line:
            die(line)
    changed = []
    for pid in vendors.builtin_ids():
        digest = vendors.doc_sha256(read_profile(pid))
        e = idx["profiles"].get(pid)
        if e is None:
            idx["profiles"][pid] = {"revision": 1, "sha256": digest}
            changed.append("%s added (revision 1)" % pid)
        elif e["sha256"] != digest:
            e.update(revision=e["revision"] + 1, sha256=digest)
            changed.append("%s revision %d" % (pid, e["revision"]))
    if not changed:
        print("nothing changed; serial %d" % idx["serial"])
        return
    idx["serial"] += 1
    save_index(idx, a.index)
    print("%s; serial %d" % (", ".join(changed), idx["serial"]))


def _entry(idx, pid):
    if p := problems(idx):
        die("; ".join(p))
    e = idx["profiles"].get(pid)
    if e is None:
        die("no profile %s" % pid)
    return e


def cmd_withdraw(a):
    idx = load_index(a.index)
    e = _entry(idx, a.id)
    if e.get("withdrawn"):
        die("%s is already withdrawn" % a.id)
    e.update(withdrawn=True, revision=e["revision"] + 1)
    idx["serial"] += 1
    save_index(idx, a.index)
    print("%s withdrawn (revision %d); serial %d" % (a.id, e["revision"], idx["serial"]))


def cmd_min_version(a):
    if not VERSION_RE.fullmatch(a.version):
        die("the version must be X.Y.Z")
    idx = load_index(a.index)
    e = _entry(idx, a.id)
    e.update(min_radius_admin=a.version, revision=e["revision"] + 1)
    idx["serial"] += 1
    save_index(idx, a.index)
    print("%s needs radius-admin %s (revision %d); serial %d" % (a.id, a.version, e["revision"], idx["serial"]))


def build(idx, issued):
    """The published catalog as bytes."""
    if p := problems(idx):
        die("; ".join(p))
    if idx["serial"] < 1:
        die("the index has no serial yet (run catalog.py update)")
    profiles = []
    for pid in sorted(idx["profiles"]):
        e = idx["profiles"][pid]
        item = {"id": pid, "revision": e["revision"], "withdrawn": bool(e.get("withdrawn")), "doc": read_profile(pid)}
        if e.get("min_radius_admin"):
            item["min_radius_admin"] = e["min_radius_admin"]
        profiles.append(item)
    cat = {"format": 1, "serial": idx["serial"], "issued": issued, "profiles": profiles}
    return (json.dumps(cat, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def cmd_build(a):
    issued = a.issued or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", issued):
        die("--issued must be YYYY-MM-DDTHH:MM:SSZ")
    body = build(load_index(a.index), issued)
    with open(a.out, "wb") as fh:
        fh.write(body)
    print("wrote %s (serial %d)" % (a.out, load_index(a.index)["serial"]))


def cmd_sign(a):
    out = a.sig or a.catalog + ".sig"
    subprocess.run(["openssl", "dgst", "-sha384", "-sign", a.key, "-out", out, a.catalog], check=True)
    print("signed %s -> %s" % (a.catalog, out))


def cmd_verify(a):
    sig = a.sig or a.catalog + ".sig"
    r = subprocess.run(["openssl", "dgst", "-sha384", "-verify", a.pubkey, "-signature", sig, a.catalog],
                       capture_output=True, text=True)
    if r.returncode != 0 or "Verified OK" not in r.stdout:
        die("the signature does not verify")
    print("Verified OK")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dir", help=argparse.SUPPRESS)       # tests: another profile directory
    ap.add_argument("--index", help=argparse.SUPPRESS)
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("check")
    sp.add_parser("update")
    p = sp.add_parser("withdraw")
    p.add_argument("id")
    p = sp.add_parser("min-version")
    p.add_argument("id")
    p.add_argument("version")
    p = sp.add_parser("build")
    p.add_argument("out")
    p.add_argument("--issued")
    p = sp.add_parser("sign")
    p.add_argument("key")
    p.add_argument("catalog")
    p.add_argument("sig", nargs="?")
    p = sp.add_parser("verify")
    p.add_argument("pubkey")
    p.add_argument("catalog")
    p.add_argument("sig", nargs="?")
    a = ap.parse_args(argv)
    if a.dir:
        vendors.BUILTIN_DIR = a.dir
        vendors._builtin_cache.clear()
    a.index = a.index or os.path.join(vendors.BUILTIN_DIR, vendors.INDEX_FILE)
    {"check": cmd_check, "update": cmd_update, "withdraw": cmd_withdraw, "min-version": cmd_min_version,
     "build": cmd_build, "sign": cmd_sign, "verify": cmd_verify}[a.cmd](a)


if __name__ == "__main__":
    main()
