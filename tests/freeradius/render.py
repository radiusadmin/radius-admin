#!/usr/bin/env python3
"""Render policy.d/radius-admin and radius-admin-clients.conf for the test bench with
app/radius_admin/unlang.py. Since SPEC section 10 the policy does not contain rules or
settings (they are read live from ui.* by SQL functions); SEED_RULES is used by
run-tests.py to fill ui.access_rule.
Usage: render.py <policy-out> <clients-out>"""
import html
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "app"))
from radius_admin import unlang, vendors  # noqa: E402

SEED_RULES = [  # (id, priority, connection, ssid, ad_group, vlan) - SPEC section 8
    (1, 10, "wired", None, "Wired-Support", 510),
    (2, 20, "wired", None, "Wired-Office", 500),
    (3, 30, "wired", None, "Wired-Utility", 520),
    (4, 10, "wireless", "Example_Main_Test", "Wireless-Office-Test", 530),
    (5, 10, "wireless", "Example_Admin", "WIRELESS-SUPPORT", 510),
    (6, 10, "wireless", "Example_Main", "WIRELESS-OFFICE", 530),
]
TEST_CLIENTS = [
    # name, ipaddr, secret, require_ma
    ("wifi-aps", "203.0.113.201", "TestWifiApsSecret0123456789", "yes"),
    ("sw-192-0-2-10", "192.0.2.10", "TestSwitchInSecret012345678", "auto"),
    # A switch registered OUTSIDE the admin subnet, to prove the subnet check.
    ("sw-outside-10", "198.51.100.10", "TestSwitchOutSecret01234567", "auto"),
]
# A device with the Generic RFC vendor profile (SPEC section 26): the clients file names it
# with radius_admin_profile and the policy branches on %{client:radius_admin_profile}.
# Any 127/8 address works on loopback without an alias.
GENERIC_CLIENT = dict(name="sw-generic", ipaddr="127.0.0.2", secret="TestGenericSecret0123456789",
                      require_ma="auto", limit_proxy_state="auto", nas_type="other", enabled=True,
                      vendor_profile="generic-rfc")
# A custom profile as the portal stores it (SPEC section 26), with vendor-specific attributes:
# they must pass radiusd -XC and reach the reply. Bench-only test data, not a supported profile.
CUSTOM_PROFILE = dict(vendors.builtin("generic-rfc"), id="test-vsa", label="Bench VSA profile", status="unverified",
                      reply={"vlan": vendors.builtin("generic-rfc")["reply"]["vlan"],
                             "admin_full": [{"attr": "Aruba-Admin-Role", "op": ":=", "value": "root"}],
                             "role": [{"attr": "Aruba-User-Role", "op": ":=", "value": "{role}"}]})
CUSTOM_CLIENT = dict(GENERIC_CLIENT, name="sw-custom", ipaddr="127.0.0.3", secret="TestCustomSecret01234567890",
                     vendor_profile="test-vsa")
# RadSec: an access point at 127.0.0.1 (radsecproxy in the bench) that must present the
# certificate named pc1.example.net; revocation checked against the bench OCSP responder.
RADSEC_CLIENT = dict(name="ap-radsec", ipaddr="127.0.0.1", transport="radsec",
                     radsec_peer_name="pc1.example.net", nas_type="other", secret="", enabled=True)
RADSEC = {"enabled": True, "port": 2083, "ocsp": True, "ocsp_url": "http://pki.example.net:8080/ocsp"}
# Second-factor providers (SPEC section 29), served by fake-mfa-proxy.py: the Duo proxy
# stand-in on 127.0.0.1:18120 (password check back to radius-admin-mfa-primary on :18121) and
# a remote RADIUS MFA server on 127.0.0.1:18130 with a short timeout (the "no answer" case).
# "ghost" is enabled in the database by the bench but never rendered (not applied).
MFA_DUO = dict(id="duo", type="duo", enabled=True, secret="TestDuoProxySecret0123456",
               primary_secret="TestMfaPrimarySecret01234")
MFA_REMOTE = dict(id="remote-mfa", type="radius-mfa", enabled=True, address="127.0.0.1", port=18130,
                  secret="TestRemoteMfaSecret012345", timeout=5, require_ma="yes")
MFA_REMOTE_PASSWORD = "Remote-Mfa-Pass-2026"


HELP_TEMPLATE = os.path.join(HERE, "..", "..", "app", "radius_admin", "templates", "settings", "_policy_help.html")


def help_recipes():
    """The unlang examples of the custom policy help page, joined into one policy body."""
    with open(HELP_TEMPLATE) as fh:
        blocks = re.findall(r'<pre class="code help-code"[^>]*>\n?(.*?)</pre>', fh.read(), re.S)
    return "\n".join(html.unescape(b) for b in blocks)


def main():
    pos = [a for a in sys.argv[1:] if not a.startswith("--")]
    if "--help-recipes" in sys.argv:
        # the policy file with every example of the help page as the custom policy
        with open(pos[0], "w") as fh:
            fh.write(unlang.render_policy(unlang.validate_custom_policy(help_recipes()), vendors.default(),
                                          [vendors.builtin("generic-rfc"), CUSTOM_PROFILE]))
        return
    clients = [dict(name=n, ipaddr=a, secret=s, require_ma=m, limit_proxy_state="auto",
                    nas_type="other", enabled=True) for n, a, s, m in TEST_CLIENTS]
    with open(pos[0], "w") as fh:
        fh.write(unlang.render_policy("", vendors.default(), [vendors.builtin("generic-rfc"), CUSTOM_PROFILE]))
    with open(pos[1], "w") as fh:
        fh.write(unlang.render_clients(clients + [GENERIC_CLIENT, CUSTOM_CLIENT, RADSEC_CLIENT], RADSEC, None,
                                       [MFA_DUO, MFA_REMOTE]))


if __name__ == "__main__":
    main()
