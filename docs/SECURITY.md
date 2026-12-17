# radius-admin — Security notes

Scope: the radius-admin web UI, its root helper, the local PostgreSQL database and
the FreeRADIUS configuration changes delivered with it, on `radius01`. This
document describes what the system does; it is input to the SSP, not a substitute for
it. Statements of the form "supports control X" mean the feature *contributes* to the
control — organisational procedures are still required.

## 1. FIPS 140 cryptographic boundary

The host runs Ubuntu 24.04 with kernel FIPS mode on and the Ubuntu Pro FIPS packages.
The cryptographic modules in play are the **Ubuntu 24.04 OpenSSL 3 FIPS provider**
(libssl / libcrypto, "OpenSSL 3.0.13" line) and the **Ubuntu 24.04 kernel crypto API**.
They count as *FIPS 140-validated* only when the exact certified package versions of the
`fips` stream are installed; on `fips-updates` they are the same FIPS provider code with
later security fixes, not the certified binaries (F-1). Throughout this document, "OpenSSL
FIPS provider" means: approved algorithms enforced by the FIPS provider; validated only
when running the `fips` stream's certified packages — see F-1. Check the CMVP certificate
numbers that match your installed package versions in the Ubuntu FIPS documentation and
record them in the SSP.

> **Finding F-1: `fips-updates` vs `fips`.** If the server is on the `fips-updates`
> stream: those packages contain security fixes applied *after* the CMVP validation,
> so the installed module versions are not the exact validated binaries. Many
> organisations accept this (security fixes over certificate equality) but it must be
> a documented decision. For strict "FIPS 140-validated" claims (e.g. DFARS/CMMC
> assessors who check versions), switch to the `fips` stream
> (`pro disable fips-updates && pro enable fips` — needs a reboot) and accept slower
> security fixes. preflight.sh reports the stream.

| Function | Component | Implementation | Module |
|---|---|---|---|
| HTTPS to admins (TLS 1.2/1.3, ECDHE + AES-GCM, P-384/P-256) | nginx | libssl | OpenSSL FIPS provider |
| Client-certificate verification + OCSP | nginx | libssl | OpenSSL FIPS provider |
| UI password hashing (PBKDF2-HMAC-SHA256, 600 000 it., 16-byte salt) | app | `hashlib.pbkdf2_hmac` → libcrypto | OpenSSL FIPS provider |
| Device admin password hashes (`{X-PBKDF2}HMACSHA2+256`) — created | app | `hashlib.pbkdf2_hmac` | OpenSSL FIPS provider |
| — verified | FreeRADIUS rlm_pap | `PKCS5_PBKDF2_HMAC` | OpenSSL FIPS provider |
| Session tokens, CSRF tokens, salts, TOTP secrets, generated RADIUS secrets | app | `ssl.RAND_bytes` (DRBG) | OpenSSL FIPS provider |
| Data key (`data.key`, 256-bit) | install.sh | `openssl rand 32` | OpenSSL FIPS provider |
| TOTP secret encryption at rest (AES-256-GCM, 96-bit nonce); likewise RADIUS client shared secrets, the app's copies of applied files and a form kept across step-up | app | `python3-cryptography` (apt, links system libcrypto) | OpenSSL FIPS provider |
| TOTP (RFC 6238, HMAC-SHA1) | app | `hmac` → libcrypto | OpenSSL FIPS provider (HMAC-SHA1 is approved) |
| Session token storage (SHA-256), audit hash chain (SHA-256) | app | `hashlib` | OpenSSL FIPS provider |
| EAP-TLS (TLS 1.2, FIPS cipher list) | FreeRADIUS rlm_eap_tls | libssl | OpenSSL FIPS provider |
| EAP-TTLS tunnel (same TLS settings as EAP-TLS) | FreeRADIUS rlm_eap_ttls | libssl | OpenSSL FIPS provider |
| 802.1X user password hashes (`{X-PBKDF2}HMACSHA2+256`) — created / verified | app / FreeRADIUS rlm_pap | `hashlib.pbkdf2_hmac` / `PKCS5_PBKDF2_HMAC` | OpenSSL FIPS provider |
| LDAPS to AD (bundled `radius-admin-freeradius` package) | FreeRADIUS rlm_ldap → private static libldap (`--with-tls=openssl`, SPEC §15) | libssl | OpenSSL FIPS provider |
| LDAPS to AD (distribution `freeradius` package or own build) | FreeRADIUS rlm_ldap → libldap | **GnuTLS** — Ubuntu's libldap is built against GnuTLS, so this connection does **not** use the OpenSSL FIPS provider | **Outside the OpenSSL boundary — see exception 5.** Verify whether the GnuTLS in use is a FIPS-validated module in your Ubuntu Pro FIPS stream |
| Package signatures | apt | gpgv | not a FIPS function (integrity of software supply, outside the boundary) |
| Update signatures (ECDSA P-384, SHA-384) | root helper (`update_install`), release job | `openssl dgst -sha384 -verify` / `-sign` | OpenSSL FIPS provider (approved); verified the same way in both modes |
| Bundled FreeRADIUS package integrity | installer (`fr-package`) | `sha384sum`; the upstream source signature is checked with `gpg` at build time | not a FIPS function (supply-chain integrity). The `.sha384` travels in the same bundle, so it detects damage, not tampering: that comes from the bundle's SHA-256 checked by `update.sh --sha256` (the push script passes it) until releases carry a signed manifest |

**FreeRADIUS and the FIPS provider.** The rows above that name FreeRADIUS (EAP-TLS/TTLS, rlm_pap
PBKDF2, LDAPS, and RadSec) hold for the bundled `radius-admin-freeradius` package from 3.2.10-3 only
(LDAPS and EAP-TTLS were checked on the lab VM; PBKDF2 and RadSec use the same OpenSSL library
context in radiusd and were not tested separately).
Upstream FreeRADIUS 3.2.10 (`tls_global_init` in `src/main/tls.c`, unchanged on `v3.2.x`) always sets
the default property `-fips` and loads OpenSSL's *default* provider, so on a FIPS kernel radiusd
still takes every algorithm from the non-validated default provider. This was seen on an Ubuntu
24.04 Pro `fips-updates` lab VM: no `fips.so` in the process, and rlm_ldap completed handshakes
using ChaCha20-Poly1305 and X25519. The bundled package carries a patch
(`tools/package/freeradius/patches/0001-tls-fips-provider-in-fips-mode.patch`, SPEC §15). In FIPS
mode (kernel `fips_enabled = 1`, or OpenSSL already configured for FIPS) radiusd loads only the
`fips` and `base` providers, sets `fips=yes`, refuses to start without the FIPS provider, and logs
`(TLS) FIPS mode: OpenSSL providers base, fips, default property fips=yes`. On the same lab VM,
radiusd then maps `fips.so`; LDAPS and EAP-TTLS/PAP work (64-byte MSK); and servers or clients
offering only ChaCha20-Poly1305 or only X25519 are refused (`no shared cipher` / no handshake).
Standard mode is unchanged. The only non-FIPS code left is EAP-FAST's TLS 1.0 PRF
(`mppe_keys.c`, its own context), which radius-admin does not enable. MD4, MD5 and DES come from
`--enable-fips-workaround`'s own code (exceptions 1, 2 and 8). A side effect: in FIPS mode
radiusd refuses a password-protected private key whose encryption uses parameters the FIPS
provider rejects (for example the stock `certs/bootstrap` test key: "invalid salt length").
radius-admin writes unencrypted EC P-384 keys, so only a carried-over `private_key_password`
setup can be affected. With the distribution's `freeradius` package or an own build, radiusd does
**not** use the FIPS provider at all.

The app refuses to start (and the CLI refuses to run) when `require_fips = true` unless
`/proc/sys/crypto/fips_enabled == 1` and `_hashlib.get_fips_mode() == 1`. The dashboard
and the helper's `status` show FIPS state. No pip packages and no non-OpenSSL crypto
libraries are used (`random`, `secrets`, `os.urandom`, `uuid4` are not used for
security values). The root helper does no cryptography except SHA-256 file
fingerprints (`hashlib`).

### 1.1 Documented exceptions (for the SSP)

1. **RADIUS protocol (RFC 2865) uses MD5** for the Response Authenticator, User-Password
   hiding and (HMAC-MD5) Message-Authenticator. MD5 is not FIPS-approved. The custom
   build's `--enable-fips-workaround` makes FreeRADIUS use its *internal* MD5/MD4
   implementation instead of OpenSSL so it runs on a FIPS kernel/OpenSSL. This is **not
   FIPS-validated cryptography** and must not be relied on for confidentiality. The
   compensating controls are: RADIUS traffic is confined to the management VLAN
   (192.0.2.0/24) and the AP subnet; per-client unique 32-character random shared
   secrets; Message-Authenticator enforced per client as soon as each switch supports
   it (§4, F-9). RADIUS/TLS (RadSec) would remove the exception but is not assumed to
   be supported by the Catalyst 1300.
2. **Device admin logins use PAP inside RADIUS** (local and directory accounts): the password crosses the network
   protected only by the MD5-based User-Password hiding (exception 1). Stored hashes are
   PBKDF2 (approved). Compensating: management VLAN only, source-address check in the
   policy (`Packet-Src-IP-Address` in the admin subnet), SSH (FIPS) from admin to switch.
3. **MAB is identification, not authentication.** A MAC address is trivially spoofed.
   MAB devices are restricted to a pre-registered list, the `Calling-Station-Id` must
   match, and each device is placed in a dedicated VLAN; they should get only the access
   they need (printers/IoT VLAN with ACLs). The User-Password in MAB requests is the MAC
   and is not a secret. A device can also be locked to switches and ports (SPEC section 34):
   a copied MAC then works only there. That narrows spoofing but does not prevent it: whoever
   unplugs the device can use its port. The lock trusts the NAS-IP-Address and NAS-Port-Id a
   switch reports, i.e. any RADIUS client holding a valid shared secret; a request without them
   is rejected for a locked device.
4. **TOTP uses HMAC-SHA1** — HMAC-SHA1 remains approved (SP 800-131A Rev. 2) and is
   computed by the FIPS provider; SHA-1 is not used for anything else.
5. **LDAPS to Active Directory does not go through the OpenSSL FIPS provider — only with the
   distribution's FreeRADIUS (or an own build).** The bundled `radius-admin-freeradius`
   package (from 3.2.10-2) links rlm_ldap statically against OpenLDAP built from the
   distribution's own source package with `--with-tls=openssl` (SPEC §15): its LDAPS session runs
   in the system libssl (checked at run time: rlm_ldap binds `SSL_CTX_new`, `SSL_connect`, … to
   libssl and nothing to GnuTLS), so this exception does not apply to it. radiusd still maps
   `libgnutls` because the system `libldap.so.2` comes in through libpq, which uses it for nothing
   radius-admin configures. Fixes for that libldap arrive as distribution updates; the package is
   rebuilt and released within 14 days of a high or critical one. The FreeRADIUS bench checks this at
   run time on every CI run (`LD_DEBUG=bindings`). With the bundled package,
   `tls_min_version` is enforced (a TLS 1.2-only server is refused with `"1.3"`), but
   `cipher_list` has no effect either: FreeRADIUS 3.2.10 sets it after creating the TLS context
   (`ldap.c`), so the suites come from the system OpenSSL policy (in FIPS mode, approved suites
   only). For the distribution's FreeRADIUS, Ubuntu's `libldap` links GnuTLS, so rlm_ldap's TLS
   session to `dc01` uses GnuTLS. Consequences found in testing (sandbox, FreeRADIUS 3.2):
   * `cipher_list` is therefore **left unset** in `mods-available/ldap` (commented out):
     an OpenSSL-syntax list is not meaningful to GnuTLS (in testing rlm_ldap still
     connected with garbage values and to a server offering only AES128-SHA with RSA key
     exchange; stand-alone `ldapsearch` rejects it with `TLS: could not set cipher list`).
     The LDAPS cipher suites are therefore GnuTLS defaults, negotiated with whatever the
     DC offers — see mitigations (a) and (b).
   * `tls_min_version = "1.2"` is set and enforced (the bench refuses a TLS 1.2-only directory
     with `"1.3"`, with GnuTLS as with OpenSSL).
   * radiusd warns that mixing GnuTLS (libldap) and OpenSSL in one process may cause
     crashes.
   Mitigations (recommended a + b):
   (a) restrict the domain controller(s) to TLS 1.2+ with ECDHE + AES-GCM suites only
   (Schannel protocol/cipher-suite policy via GPO) — this constrains the session
   regardless of the client library;
   (b) verify whether the GnuTLS in use is a FIPS-validated module in your Ubuntu Pro
   FIPS stream, and record the result in the SSP (do not assume it);
   (c) optional, test first in a lab: set a GnuTLS priority string as `cipher_list`,
   e.g. `NONE:+VERS-TLS1.3:+VERS-TLS1.2:+AES-256-GCM:+AES-128-GCM:+ECDHE-ECDSA:+ECDHE-RSA:+AEAD:+SIGN-ALL:-SIGN-RSA-SHA1:-SIGN-ECDSA-SHA1:+GROUP-SECP384R1:+GROUP-SECP256R1:+COMP-NULL`,
   and confirm with a packet capture that the DC session uses it;
   (d) for a clean OpenSSL boundary, use the bundled `radius-admin-freeradius` package (above).
   `preflight.sh` reports which TLS library rlm_ldap/libldap link.
6. **EAP-TLS stays TLS 1.2 max** (unchanged from current production; TLS 1.3 for EAP
   has known supplicant interop issues). Cipher list restricted to the FIPS list below.
7. **CoA / Disconnect requests (RFC 5176) use the same RADIUS MD5** as exception 1. They are
   built and signed by `radclient` from the same `--enable-fips-workaround` FreeRADIUS build
   (no new MD5 implementation in radius-admin), carry Message-Authenticator and
   Event-Timestamp, and go only to switches in the management subnet. The shared secret is
   passed in a private 0600 file, never on a command line.
8. **PEAP-MSCHAPv2 (optional, standard mode only) uses MD4, DES and SHA-1.** MSCHAPv2
   checks a password against its NT hash (MD4 of the UTF-16LE password) and DES-encrypts
   the challenge response. Not approved; therefore never available with `require_fips`: the
   console hides and refuses the setting and the per-user option, and on start-up in FIPS
   mode the app switches an earlier setting off (audited as `system:fips`), which is what
   FreeRADIUS reads. The NT hash is unsalted and works like the password itself if stolen:
   it is stored only for users whose "Allow PEAP" is ticked, only when a password is
   entered, readable by FreeRADIUS only through `radius_admin_dot1x_nt_hex()` (hex argument,
   SECURITY DEFINER), never shown, logged or audited. The MD4 for it is a small Python
   implementation (OpenSSL 3 no longer offers MD4) used for nothing else; FreeRADIUS uses its
   own. Prefer EAP-TLS, then EAP-TTLS/PAP (both FIPS-approved).
9. **Duo second factor in FIPS mode: RADIUS MD5 on loopback, and Duo's own FIPS module.**
   The Duo chain adds two RADIUS hops on 127.0.0.1 (FreeRADIUS → Duo proxy on 18120, Duo →
   `radius-admin-mfa-primary` on 18121). They use the same RADIUS MD5 as exception 1 and carry
   the device admin's password with the same User-Password hiding as exception 2. Duo computes
   that MD5 with its bundled Python's built-in MD5 (its RADIUS library asks for it with
   `used_for_security=Depends`), outside its FIPS module, exactly as FreeRADIUS uses its internal
   MD5 under exception 1. Duo's documentation says the same: a `radius_client` without PEAP "is
   not FIPS-compliant due to RADIUS's use of the md5 hash", and "LDAPS is the only FIPS-compliant
   authentication method". Everything else Duo does in FIPS mode (`fips_mode=true`) goes through
   the OpenSSL FIPS Provider 3.1.2 that Duo ships prebuilt (`pkgs/fips_modules/<arch>/fips.so`):
   TLS 1.2+ to Duo's API (ECDHE, AES-GCM, Extended Master Secret), hashes, HMAC and its random
   numbers; MD5, ChaCha20, Ed25519 and X25519 are refused. That module version is CMVP
   certificate #4985 (FIPS 140-3, active, sunset 2030-03-10). Caveats for the SSP: the binary is
   built and shipped by Duo (radius-admin checks its integrity: module MAC, catalog SHA-256, not
   its build provenance); Ubuntu 24.04 is not one of the certificate's tested operational
   environments (FIPS 140-3 IG 2.3.B: the validation holds, CMVP makes no statement about
   correct operation there); Duo's `cryptography` wheel links its own OpenSSL 3.3.2, which hands
   every approved operation to that provider. Checked for Duo 6.8.1 on Ubuntu 24.04 Pro
   `fips-updates`, amd64 (RUNBOOK §6.9b; aarch64 not checked, and the release bundle is amd64
   only). Compensating controls: §1.3. Remote RADIUS MFA servers are not offered in FIPS mode,
   because their RADIUS crosses the network.

### 1.2 TLS parameters

TLS 1.2 ciphers (nginx, EAP; not LDAP — see exception 5):
`ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256`;
TLS 1.3 (nginx): `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256`; groups
`secp384r1:prime256v1`; session tickets off; HSTS. UI server key: ECDSA P-384 (or
RSA-3072) generated on the host by `make-csr.sh`, 0600, never exported.
Verified in the sandbox: TLS 1.1 refused; ChaCha20 refused; negotiated
`ECDHE-ECDSA-AES256-GCM-SHA384` over secp384r1 on TLS 1.2, `TLS_AES_256_GCM_SHA384` on 1.3.

### 1.3 Duo in FIPS mode: controls to put in place

Duo is available in FIPS mode for builds the signed catalog marks FIPS-capable (Duo 6.8.1 on
Ubuntu 24.04 Pro `fips-updates`, amd64). The product enforces some of the controls below; the
others are the operator's. Record exceptions 1, 2 and 9 in the SSP, with these controls.

Enforced by radius-admin:
- Only a catalog-verified, FIPS-capable build installs, turns on or applies in FIPS mode, and only
  if it was installed while FIPS mode was on (helper `check_duo_fips`); a withdrawn build alerts
  daily and is refused at the next apply.
- Duo runs with `fips_mode=true` and fail mode `secure` (no login without Duo's answer); its
  configuration is written only by the helper from a fixed grammar.
- Both Duo hops listen and talk on 127.0.0.1 only, each with its own random 32-character secret
  and Message-Authenticator required in both directions; the internal listener accepts the Duo
  proxy as its only client.
- The management-subnet check runs before anything is sent to Duo; unknown and non-admin accounts
  are refused before the push.
- Remote RADIUS MFA servers are hidden and refused in FIPS mode.
- Every change is admin + step-up and audited; Duo's secret key is write-only.

Operator controls:
1. **Host:** Ubuntu 24.04 LTS amd64 with Ubuntu Pro, booted in FIPS mode
   (`/proc/sys/crypto/fips_enabled` = 1), `require_fips = true`. The kernel's SP 800-90B entropy
   source is what Duo's FIPS 140-3 guidance requires. `fips-updates` gives validated modules with
   security fixes; an assessment that requires the exact certified binaries needs the `fips`
   stream (F-1).
2. **Network for the device leg (exceptions 1, 2):** RADIUS from devices only from an isolated
   management network that nothing else can reach (VLAN plus firewall policy); the policy's
   management-subnet check on; RADIUS that crosses sites or untrusted segments inside IPsec with
   approved algorithms between the sites' firewalls; RadSec for every device that supports it (it
   removes the MD5 exception for that device).
3. **RADIUS clients:** a unique random 32-character shared secret per device, stored in the
   database encrypted with the data key (AES-256-GCM) and in clear only in the FreeRADIUS clients
   file and, while an apply runs, the app's staging directory;
   Message-Authenticator required for every device that sends it (F-9, BlastRADIUS).
4. **Host firewall:** inbound RADIUS only from the management network; nothing may reach
   127.0.0.1:18120/18121 from outside the host; outbound from the Duo proxy, and from the root
   helper for an admin's test push, only to `api-*.duosecurity.com:443` (`deploy/firewall`).
5. **Duo account:** a Duo edition that fits the framework (for FedRAMP-style requirements Duo's
   Federal editions); factors limited to push or passcode (hardware token) rather than phone
   call (SP 800-63B treats telephone authenticators as restricted); Duo's lockout and fraud
   reporting on, against push fatigue.
6. **Break-glass:** at least one exempt local account, with a long random password kept offline,
   used only when Duo is unreachable; its logins show in the auth log and should alert in the
   SIEM.
7. **Monitoring:** the alerts `mfa_provider_down`, `mfa_timeouts`, `mfa_unverified` and
   `mfa_withdrawn` forwarded to syslog/SIEM with a response procedure; the audit log reviewed for
   `integration.*` changes.
8. **Updates:** install a newer Duo build when a release's catalog lists one; a build is marked
   FIPS-capable only after the maintainers' FIPS check (RUNBOOK §6.9b). Keep the evidence:
   `sudo python3 tools/integrations/duo-fips-check.py installed --running --json duo-fips.json`
   from the release bundle, on the server, after each install or update (R3i–R6 must pass; R1/R2
   are checked with `host`).
9. **SSP / POA&M:** list exception 9 with its caveats (Duo-built module, untested operational
   environment, Duo's own statement) and, where the framework scores non-validated cryptography
   (for example NIST SP 800-171 3.13.11), the RADIUS legs as a documented deviation with these
   controls.

## 2. Security architecture (summary)

* **Network**: nginx binds only to the management address on 443 (no port 80); `allow
  192.0.2.0/24; deny all;` in nginx *and* an nftables table that drops 443 from
  anywhere else (independent of ufw). PostgreSQL has no TCP listener. gunicorn listens
  on a unix socket only reachable by group `radius-admin-web` (www-data).
* **Privilege separation**: app (`radius-admin`, no capabilities, `ProtectSystem=strict`,
  `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`, `MemoryDenyWriteExecute`,
  seccomp `@system-service`, cannot read `/etc/freeradius` or the helper's work dir)
  ↔ root helper (socket-activated per request; accepts only `status|validate|apply|rollback`
  and a regex-checked backup id; settings only from root-owned `helper.conf`; peer UID
  checked with SO_PEERCRED; staged files opened with `O_NOFOLLOW`, must be regular,
  single-link, owned by `radius-admin`, ≤ 1 MiB UTF-8; clients file must match a strict
  whitelist grammar; policy file must not contain `$INCLUDE`, `$ENV`, `$TEMPLATE`,
  `%{exec:`, `Exec-Program`, backticks, interpreter xlats or numeric attribute aliases
  (`Attr-<n>`, `Vendor-*-Attr-<n>`) — a blocklist, i.e. defence in depth, not a sandbox
  for admin-authored unlang (see below); validation with
  `radiusd -XC` as `freerad` on a private copy; atomic install; automatic rollback).
  The helper never executes anything derived from request or file content; all program
  paths come from `helper.conf`, subprocesses get a fixed environment and timeouts.
* **Database**: peer authentication only, per-component roles with least privilege
  (FreeRADIUS cannot read `ui.*`; the app cannot UPDATE/DELETE the audit log; a trigger
  blocks UPDATE/DELETE/TRUNCATE on `ui.audit_log`).
* **The UI `admin` role is effectively `freerad`-equivalent.** An admin can author the
  custom unlang policy, which runs inside FreeRADIUS on every request. The forbidden-token
  checks (app and helper) block file inclusion, environment expansion, program execution
  (`%{exec:}`, `Exec-Program`, backticks, interpreter xlats) and numeric attribute aliases
  (`Attr-<n>`, `Vendor-*-Attr-<n>`, which could otherwise name Exec-Program as `Attr-502`).
  Even so, custom unlang can still run `%{sql:…}` with the `radius_fr` role's rights,
  query LDAP, and **change any authentication or authorization decision** (accept,
  reject, VLAN). That is why custom policy is admin-only, requires step-up
  re-authentication, is shown as a diff, validated, applied with a backup and fully
  audited. Keep the number of admin accounts minimal and review custom-policy changes.
* **Custom device profiles (SPEC section 26)** are admin-supplied data that becomes reply
  attributes in the generated policy, so they get the same controls as custom policy
  (admin-only, step-up, Apply with validation, backup and audit), but they are not free text:
  every field is checked on save, on import and again on every read. Attribute names follow a
  strict pattern and may not be server-internal, secret or raw (`Auth-Type`, `Exec-Program*`,
  `Tmp-*`, `*-Password`, `Attr-<n>`, `Vendor-*`, packet framing, CoA session attributes); values
  are printable ASCII without `" \ % $ ` { }` (no string escape, xlat or config reference);
  placeholders are whole values (`{vlan}`, `{role}`) that render as attribute references.
  Names must exist in the FreeRADIUS dictionary when it is available, and `radiusd -XC` checks
  the result before anything is installed. A custom profile can still send any ordinary
  attribute to the devices that use it (for example a different VLAN attribute or an
  `Filter-Id` the device refuses), so treat profile changes like policy changes and test them
  on one device first. Imported files are untrusted input: they are validated like the form,
  always saved as "not tested", and cannot replace a built-in profile.
* **`exec` module removed.** `rlm_exec` is disabled (in `modules-to-disable.txt`) and no
  longer called from post-auth or accounting, so `Exec-Program` / `Exec-Program-Wait`
  attributes have no effect even if they appear in a reply.
* **Apply history and audit chain.** `ui.apply_log` is append-only for the app role
  (SELECT, INSERT only), so the apply history and the "pending changes" state cannot be
  rewritten by the application. `ui.audit_log` is append-only (grants + trigger) and
  hash-chained, but the chain is **unkeyed**: it detects modification or deletion of
  existing rows, not wholesale forgery — a DB superuser (or a compromised app appending
  well-formed rows) can produce a consistent chain. Ship the `radius-admin` and
  `radius-admin-helper` syslog streams to the SIEM as the independent record (§5).
* **Residual risk — helper as root**: the helper runs as root with a reduced
  capability bounding set and `ProtectSystem=strict` (writable: `/etc/freeradius`,
  its work dir, the portal's TLS files, and, with Duo installed, only `conf/` of
  `/opt/duoauthproxy`; Duo's programs and log stay read-only to it). Duo's connectivity tool runs as a
  transient unit of its own with `CAP_SYS_PTRACE` (to recognise the running proxy on its port),
  write access to Duo's `log/` only and the usual protections; the helper itself never gets ptrace. It cannot drop to an unprivileged user entirely because it must
  restart FreeRADIUS and install files owned by root.

### 2.x Live access rules and settings (database on the authentication path)

Access rules and the switch-admin settings are evaluated by PostgreSQL on every
request (`sql/40-live-policy.sql`), so UI edits apply to the next authentication
without a FreeRADIUS restart. Security properties:

* **Injection-proof argument passing.** FreeRADIUS 3.2 un-escapes backslash sequences in
  the assembled argument of `%{sql:...}` *after* rlm_sql has escaped the values, so
  `auto_escape` alone does not make string interpolation safe. Every request- or
  directory-derived value (Called-Station-Id, the computer's AD group names, the packet
  source address) is therefore passed **only as hex** (`[0-9a-f]`) and decoded inside
  PostgreSQL; malformed input yields NULL/false = reject. Covered by bench tests with
  `\047`, `\x27`, `\\`, quotes, newlines, NUL and xlat payloads in request attributes
  and in AD group names.
* **Least privilege.** The functions are `SECURITY DEFINER` with a pinned `search_path`
  and no dynamic SQL. `radius_fr` can execute only `radius_admin_vlan_hex`,
  `radius_admin_admin_source_ok_hex` and `radius_admin_priv15`, and still has no
  rights on schema `ui`. The web app gets the text-argument matcher for its
  parameterized "Test a match" tool; both use the same core matcher.
  The monitoring service closes accounting records that never got an Accounting-Stop only
  through `radius_admin_close_stale_sessions` and `radius_admin_close_after_coa` (SPEC §25);
  `radius_admin` still has no write access to `radacct`, and neither function takes session
  data from the caller.
* **Fail closed.** If PostgreSQL is unavailable, EAP-TLS, EAP-TTLS, switch-admin and MAB requests
  are rejected; service recovers by itself once the database returns (sql pool
  `retry_delay`, 30 s). PostgreSQL is now a hard dependency of every 802.1X login.
* **Behaviour change.** AD group names now match case-insensitively (the original
  `LDAP-Group ==` compare was case-sensitive). Group membership is read once per login
  (`cacheable_name = yes`, nested groups via the AD in-chain filter — verify against the
  real domain once, RUNBOOK §9.1).

### 2.y Read-only SNMPv3 switch monitoring

* **Separate, network-restricted service.** Only `radius-admin-snmp.service` may send
  network traffic, and systemd limits it to the switch networks (`IPAddressAllow`, installer
  answer `switch_nets`, default the management subnet);
  the web app and the root helper still have no network access.
* **Read-only by design.** The switch-side user should have a read-only view limited to
  the four subtrees in RUNBOOK §6.3. Nothing is ever written to a switch; no running
  configuration is fetched.
* **Crypto.** SNMPv3 authPriv with HMAC-SHA-256 (or SHA-384/512) and AES-128 through
  Net-SNMP, which uses the system OpenSSL (FIPS provider). **SSP note:** SNMPv3's
  password-to-key localisation (RFC 3414/7860) is its own SHA-based scheme, not a NIST
  approved KDF — record it as an exception next to the RADIUS MD5 one, as with other
  FIPS-mode SNMP implementations.
* **Credentials.** Passphrases are write-only in the UI (admin + step-up), stored
  AES-256-GCM encrypted with the app data key, never logged or audited in clear, and
  handed to Net-SNMP in a private 0600 file that is wiped after each run (never on a
  command line or in the environment). Compromise of the server exposes read-only SNMP
  access to the switches, not management access.

### 2.z Monitoring, session actions, MAB queue and reports (2026-10-29)

* **Network.** CoA to switches (UDP 1700) and SNMP are sent only by `radius-admin-snmp`,
  still limited by `IPAddressAllow` to the switch networks. Email alerts to a relay outside
  it need an explicit drop-in (RUNBOOK §6.5). The web app gained no network access.
* **Session actions** are operator/admin only, queued in the database, executed by the
  monitor, and audited twice (request with the user who asked, result with the switch's
  answer). Attribute values come from accounting records and are checked against strict
  patterns (session id, MAC, port) before use; a request for an ended session is refused.
* **Unknown-device queue.** FreeRADIUS writes it only through `radius_admin_mab_hex()`
  (SECURITY DEFINER; radius_fr has no table rights), arguments hex-encoded or regex-built,
  bounded to 2000 rows so random-MAC floods cannot exhaust the database. Approval is an
  operator action and is audited with the attempt count, switch and port. MAB remains
  identification, not authentication (exception 3): approve only devices you can account
  for, prefer an expiry for temporary devices.
* **Authentication detail** stores certificate subject/issuer/serial/expiry, the reject
  reason and the AD group names seen. No passwords or keys are stored; the AD group names
  are directory data visible to viewers (as the auth log already was).
* **Alerts.** Syslog lines carry no secrets. The SMTP password is write-only in the UI,
  AES-256-GCM encrypted at rest, sent only over STARTTLS/TLS (TLS 1.2+, certificate
  verified); a login over plain SMTP is refused.
* **Reports** never include shared secrets or password hashes; CSV cells that a spreadsheet
  would evaluate are prefixed with `'` (formula injection); each view or download is in the
  audit log; the privileged-access report is admin-only.

### 2.u Updates from signed GitHub builds (SPEC section 16)

An update is code that runs as root, so the trust decision is made by root, from root-owned
material, and never by the component that talks to the network.

- **Who can publish.** Builds are signed in the `release` job with an ECDSA P-384 key held
  only as the `UPDATE_SIGNING_KEY` secret (offline copy with the maintainer). The job refuses a
  key that does not match the public key committed in `deploy/keys/update-signing.pem`.
  Requiring a reviewer on the `release` environment adds a second person to every release;
  only the signing build job runs in that environment, and only for a new version.
- **Workflow inputs are data.** Tag and branch names are chosen by whoever can push them, so the
  release workflow never expands `${{ }}` expressions inside a `run:` script (a crafted tag name
  would run as shell next to the signing key). The version and the previous tag pass between
  jobs as outputs checked against exact patterns (`vX.Y.Z`, `-rc.N`, `-dev.N`), are re-checked in
  the signing job and read there only from environment variables; tags that do not match are
  ignored when the previous release is chosen. CI and Pages follow the same rule.
- **What a server trusts.** Only the public key installed with the release it runs
  (`/usr/local/share/radius-admin/update-signing.pem`, root 0644). Nothing downloaded can
  change it; a new key arrives only inside a release signed with the current one, and takes
  effect after that release is installed.
- **Separation.** The check service (radius-admin, the only component with outbound HTTPS,
  only while it runs) downloads into `/var/lib/radius-admin/updates` and trusts nothing it
  fetched. The web app has no network access and only asks the helper. The helper copies the
  files into its root-only directory before checking them, so a compromised radius-admin
  account cannot swap them after the check; it then verifies the signature and the bundle's
  SHA-384 and starts the install unit, which reads only that copy.
- **Downgrades.** The helper refuses a build that is not newer than the installed one unless
  the request says `allow_downgrade: true`; the portal sends that only for a build offered as
  a downgrade (another channel) and after an explicit confirmation with step-up. Note that an
  attacker who can make the portal send it can still install an *older signed* build; every
  install is audited with the admin's name.
- **Failure handling.** Database dump before every install, health checks after, automatic
  rollback of the web UI, and no automatic retry of a failed build.
- **Not covered.** A compromised signing key or a malicious commit that passes review and CI
  is installed like any other build (mitigations: the reviewer on `release`, protected
  branches, notify mode as the default). The bundle's FreeRADIUS package is checked by the
  signed manifest (it is inside the bundle) in addition to its own `.sha384`.

### 2.v nginx security floor (SPEC section 27)

The portal is served by the distribution's nginx, so its security fixes arrive from Ubuntu.
`RA_NGINX_MIN_VERSION` in `deploy/lib.sh` is the oldest nginx package with the fixes the
portal's site needs; preflight warns below it, and the installer's `nginx-update` phase (also
chosen by `update.sh`) upgrades nginx from the configured mirror and restarts it.

| Advisory | Affects the site because | Fixed in (Ubuntu 24.04) |
|---|---|---|
| 2026-11-18, CVE-2026-123007 (HTTP/2 flow control, worker code execution) | `listen … ssl http2` | `1.24.0-2ubuntu7.20` (USN-9159-1) |
| 2026-11-18, CVE-2026-123633 (HTTP/2 use-after-free) | HTTP/2 and `proxy_pass` to gunicorn | `1.24.0-2ubuntu7.20` |
| 2026-11-18, CVE-2026-118899 (TLS 1.3 request body, worker stalls) | TLS 1.3 enabled | `1.24.0-2ubuntu7.20` |

Not applicable to the shipped site (keep it that way, or raise the floor when Ubuntu fixes
them): CVE-2026-121810 (HTTP/3: no QUIC listener), CVE-2026-123634 (`resolver` is used only for
OCSP; `proxy_pass` names a fixed `upstream`, no `mirror` or SSI), CVE-2026-113425 (no mail
proxy), CVE-2026-120967, CVE-2026-123640 and CVE-2026-120993 (no `stream` block),
CVE-2026-125283 (no `try_files` with `alias` and `map` captures; not yet fixed by Ubuntu).
Exposure is limited further by the network ACL in nginx and nftables (admin subnet only).
Until a server is upgraded, removing `http2` from the `listen` line closes the two HTTP/2 bugs.

## 3. NIST SP 800-171 Rev. 2 — how the UI supports the requirements

"Supports" = technical mechanism provided; the organisation still owns policy,
procedures, reviews, and evidence. Requirements not listed are out of scope for this
component or fully organisational.

| Req. | Requirement (short) | How radius-admin supports it | Not covered / org. responsibility |
|---|---|---|---|
| 3.1.1 | Limit system access to authorized users | Individual named accounts only, created by an admin; disable/enable; no self-registration; DB roles via peer auth only; RADIUS clients explicitly listed | Account approval process, periodic account review |
| 3.1.2 | Limit to permitted transactions/functions | RBAC viewer/operator/admin enforced server-side on every route; operators cannot change custom policy, settings, UI admins or reveal secrets | Role assignment policy |
| 3.1.5 | Least privilege | Three roles; app runs unprivileged, root work isolated in a 4-action helper; DB roles least-privilege; FreeRADIUS role cannot read UI tables | Keeping admin count minimal |
| 3.1.7 | Prevent non-privileged users from executing privileged functions; audit them | Privileged functions require admin role + step-up re-auth; all of them audited (actor, IP, object, result) | — |
| 3.1.8 | Limit unsuccessful logon attempts | Lockout after 5 failures (password or MFA) for 15 min; per-IP limit (20/15 min); nginx rate-limits `/login` | Thresholds per org policy |
| 3.1.9 | Privacy and security notices | Configurable consent banner, must be acknowledged before login (`banner_text`) | Banner wording approved by legal/security |
| 3.1.10 | Session lock after inactivity | Server-side idle timeout 15 min (session invalid, re-login required) | Workstation screen lock (endpoint control) |
| 3.1.11 | Terminate session after defined condition | Absolute session lifetime 8 h; logout; admins can revoke own sessions; sessions invalidated on password change/disable | — |
| 3.1.12 | Monitor and control remote access | UI reachable only from management VLAN; all access logged (nginx + audit log) | VPN/jump-host policy for remote admins |
| 3.1.13 | Cryptographic protection of remote access sessions | TLS 1.2/1.3 with FIPS-approved suites via the OpenSSL FIPS provider (validated only on the `fips` stream's certified packages — see F-1) | — |
| 3.3.1 | Create and retain audit logs | Hash-chained `ui.audit_log` in PostgreSQL; syslog (authpriv) for app and helper; helper/state log; nginx logs; `radpostauth` for RADIUS auths; `radacct` sessions; exportable audit reports (CSV / PDF), each export itself audited | Retention period, central log server (rsyslog forwarding snippet provided, disabled by default) |
| 3.3.2 | Actions traceable to individual users | Every audit record has the named actor, source IP, action, object and result; helper logs peer and action | — |
| 3.3.8 | Protect audit information | Audit table and `ui.apply_log` append-only for the app role (no UPDATE/DELETE grants; trigger on audit_log); SHA-256 hash chain verifiable in UI/CLI (detects edits/deletions of existing rows); log files root:adm 0640 | Chain is unkeyed: a DB superuser can rewrite it consistently — forward syslog to the SIEM as the independent record |
| 3.4.2 / 3.4.6 | Security configuration / least functionality | Unused EAP methods and FreeRADIUS modules removed, inner-tunnel removed, PostgreSQL local only, nginx port 80 disabled, systemd sandboxing | Baseline documentation (CM plan) |
| 3.4.3 | Track, review, approve, log changes | Pending-change diff, validate, apply with backup id and hashes in `ui.apply_log` + audit log; rollback | Change approval (CAB) is organisational; the UI does not enforce two-person approval |
| 3.5.1 / 3.5.2 | Identify and authenticate users | Unique usernames; password + MFA for every login | — |
| 3.5.3 | MFA for privileged and network access | All UI accounts require a second factor (TOTP or site client certificate checked against OCSP); enrolment forced at first login | Device admin logins to the network devices are password-only via RADIUS (see §1.1 exc. 2) unless a second factor is required for them (Integrations: a remote RADIUS MFA server, or Duo, which is available in FIPS mode with the controls of §1.3); otherwise cover 3.5.3 for device administration another way (e.g. jump host with MFA) |
| 3.5.4 | Replay-resistant authentication | TLS for the UI; TOTP step replay protection (`totp_last_step`); EAP-TLS for 802.1X | RADIUS PAP admin logins are not replay-resistant beyond the RADIUS authenticator |
| 3.5.7 | Password complexity / change of characters | Minimum length 15 (configurable, cannot go below 15); length-based policy per SP 800-63B | Org policy may require more; no composition rules by design |
| 3.5.8 | Prohibit password reuse | Last 5 passwords (PBKDF2 hashes) rejected | Generations number per policy |
| 3.5.9 | Temporary passwords with immediate change | Admin-created and reset passwords are random one-time temporary passwords; change forced at next login | — |
| 3.5.10 | Store and transmit only cryptographically protected passwords | UI and device admin passwords stored as PBKDF2-HMAC-SHA256 (600 000 it.); never logged; `radpostauth` no longer has a password column; transmitted only over TLS (UI) | Legacy `Crypt-Password` rows remain until reset (flagged in UI); RADIUS PAP transmission is exception 2 |
| 3.5.11 | Obscure feedback of authentication information | Password fields masked; generic login errors; secrets masked unless revealed by admin with step-up (audited) | — |
| 3.13.1 | Monitor/control communications at boundaries | nginx ACL + host firewall restrict the UI to the management network | Network firewalls/VLAN ACLs |
| 3.13.8 | Cryptographic protection of CUI in transit | TLS (UI), LDAPS (AD), EAP-TLS | RADIUS/UDP itself (exception 1); LDAPS cipher policy not enforced client-side (exception 5) |
| 3.13.10 | Establish and manage cryptographic keys | UI TLS key generated on host (make-csr.sh), cert from internal PKI; data key 0400 radius-admin; RADIUS secrets generated from DRBG | Key/cert lifecycle, backup of data.key, secret rotation schedule |
| 3.13.11 | FIPS-validated cryptography for CUI | All app/nginx/EAP crypto via the OpenSSL FIPS provider (validated only on the `fips` stream's certified packages — see F-1); app refuses non-FIPS start; LDAPS too with the bundled FreeRADIUS package | Exceptions §1.1 (RADIUS MD5; LDAPS via GnuTLS with the distribution's FreeRADIUS only; Duo second factor, exception 9 with the controls of §1.3); F-1 stream choice |
| 3.13.15 | Protect authenticity of communications sessions | TLS; server-side sessions with 256-bit random tokens, rotated at login and MFA, `__Host-` Secure HttpOnly SameSite=Strict cookie; CSRF token + Origin/Referer checks; HSTS, CSP, frame-ancestors none | — |
| 3.14.6 / 3.14.7 | Monitor systems / identify unauthorized use | Auth log (radpostauth) with reject reasons and per-record detail, live sessions (accounting), unknown-device queue, alerts (reject spikes, unresponsive switches, FreeRADIUS down, portal down) to syslog/email, audit log, failed-login records | Forward alerts to the SIEM and define response procedures |

## 4. Hardening checklist when taking over an existing FreeRADIUS server

Generic issues commonly found on hand-maintained FreeRADIUS servers, and what this
package does about each. Check every one on the server you migrate.

| # | Issue | Severity | Action |
|---|---|---|---|
| F-1 | Ubuntu Pro **`fips-updates`** stream instead of `fips` (see §1) | Medium (compliance) | Decide and document; switch to `fips` if validated-version equality is required |
| F-2 | Ordinary endpoints placed on the management VLAN by an access rule | High | Keep the management VLAN for infrastructure only; tighten `admin_subnet` / the nginx ACL to admin hosts |
| F-3 | Test accounts with `Cleartext-Password` in `mods-config/files/authorize` | High | Removed by the new `authorize` file |
| F-4 | FreeRADIUS bootstrap test CA and test certificates with private keys left in `certs/`; `ca_path = ${cadir}` makes EAP trust that test CA | High | `ca_path` removed and `reject_unknown_intermediate_ca = yes`; delete/shred the test material after cut-over (RUNBOOK §12) |
| F-5 | `radpostauth.pass` contains switch-admin passwords in cleartext (the stock post-auth query logs User-Password) | High | Not migrated; the new query never stores passwords; shred the old database; rotate every switch-admin password |
| F-6 | Unused EAP methods and modules enabled; inner-tunnel enabled | Medium | Removed (EAP-TLS only); less attack surface and fewer non-FIPS code paths (MD4/DES in MS-CHAP) |
| F-7 | TLS cipher lists `DEFAULT` for LDAP/EAP | Medium | EAP: FIPS list (OpenSSL). LDAP: `tls_min_version = 1.2` (enforced); `cipher_list` left unset: FreeRADIUS 3.2.10 ignores it with either TLS library (set after the TLS context is created); with the bundled package the system OpenSSL policy applies (§1.1 exception 5) |
| F-8 | Verbose `ldap_debug` | Low | Set to `0x0000` |
| F-9 | **Message-Authenticator** not required for switches (BlastRADIUS, CVE-2024-3596) | High | Migrated as `auto`; per switch, after confirming it sends Message-Authenticator, set `yes` in the UI (RUNBOOK §5); set `limit_proxy_state = yes` |
| F-10 | Shared secrets generated by a script, stored in cleartext files, unknown age | Medium | Rotate to UI-generated 32-character random secrets, one switch at a time; protect database backups |
| F-11 | RadSec would remove the MD5 exception, but switch support is not assumed | Info | Re-evaluate per vendor; until then keep RADIUS on management networks |
| F-12 | Device admin logins are single-factor PAP | Medium | Require a second factor for device admin logins (Integrations, SPEC section 29; in FIPS mode with the controls of §1.3), or an MFA-protected jump host (800-171 3.5.3); keep the source-subnet restriction |
| F-13 | Single RADIUS server, no redundancy | Medium (availability) | Keep local emergency accounts on switches; consider a second server |
| F-14 | All device admins get priv 15 | Info | Consider read-only roles (priv-lvl per group) |
| F-15 | `data.key` loss makes all TOTP enrolments unusable; compromise exposes TOTP secrets | Medium | Back it up encrypted offline; restrict root access |

## 5. Logging

Syslog identifiers: `radius-admin` (web app and CLI) and `radius-admin-helper`
(root helper), both facility **authpriv**. rsyslog snippet
(`/etc/rsyslog.d/30-radius-admin.conf`) writes them to `/var/log/radius-admin/audit.log`
and contains a disabled forwarding block for the SIEM. Passwords, TOTP codes, session
tokens and RADIUS secrets are never logged; the helper redacts `secret = …` and
`password = …` lines from radiusd output it returns.

## Second factor for device admin logins (SPEC section 29)

- **Fail closed.** A login whose rule names a provider is accepted only on that provider's
  Access-Accept: provider turned off, not applied (no realm), no answer, a database error while
  deciding, or (Duo) an answer without the Class of the local password check all reject. The
  post-auth test is written so that a condition that cannot be evaluated lands in a reject branch.
- **Order.** The management-subnet check runs before anything is proxied; for a remote server the
  directory lookup runs first, so unknown names never leave the server. After a remote accept the
  device admin group is still checked here. The provider's own reply attributes are removed before
  the device's are added.
- **Duo chain.** The Duo proxy reaches the password check only on 127.0.0.1:18121, as the single
  client of the listener `radius-admin-mfa-primary`, with its own random secret
  (`require_message_authenticator = yes`). Both secrets are stored encrypted with the data key
  (AES-256-GCM, bound to the provider id) and written only into the clients file (root:freerad 0640;
  the app's copies of applied clients files are sealed with the data key).
- **Remote servers** receive the device admin's password protected only by RADIUS's MD5-based
  User-Password hiding (exception 1.1-1); use them on a trusted network. They are not offered in
  FIPS mode.
- **Break-glass.** Exempt local accounts (at most 10) never need a second factor. The local rule
  cannot be turned on without one unless the admin confirms it (audited as `no_exempt_confirmed`):
  an unreachable provider makes FreeRADIUS reject these logins, so devices do not fall back to
  their own accounts. Exemptions and rule changes are audited (`integration.*`).
- **Live decision.** `radius_admin_mfa_hex` gets the user name and the client shortname as hex only
  (rule 2); the bench injection cases cover it.
- **Provider builds** (section 29.1). A build is installed only when its SHA-256 matches an entry of
  the integrations catalog signed with the update key (ECDSA P-384), or, in standard mode only, the
  SHA-256 the admin entered after comparing it with the vendor's published value (recorded as
  `pasted-hash`). An entered SHA-256 means a portal admin (with step-up) decides alone that a vendor
  installer runs as root; set `integration_allow_unlisted = false` in `helper.conf` to refuse such
  builds on this server (only catalog-listed builds install). In FIPS mode only catalog entries
  marked FIPS-capable are accepted, by the helper, whatever the portal sends. The helper keeps the newest catalog (serial) it has verified, so an
  older release cannot reinstate a withdrawn build. The download unit is unprivileged, reaches only
  the vendor's fixed host, and its output is never trusted: the helper copies the file into its own
  root-only directory (O_NOFOLLOW, single link, owner and size checked) and hashes that copy; the
  install unit checks it again and runs only the release's root-owned installer. The provider id is
  the only thing the request chooses; file names, URLs, services and ports are fixed in the helper.
- **Duo pages** (section 29.3). Every change needs an admin with step-up and is audited; the
  secret key is write-only and never shown or logged; the apply page masks Duo's secrets. The
  rendered configuration is plain only in the staging directory the helper reads (0700, files
  0600); the app's copies of applied files (`applied/` and the last 50 sets in `applied/history/`)
  seal it with the data key (AES-256-GCM, bound to the file name). Only the
  upload path accepts large requests (129 MiB in the app, 130 MiB in nginx); the uploaded file is
  only stored, and the root helper decides whether it may be installed.
- **Duo install** (section 29.2). Duo's source is unpacked with Python's tarfile `data` filter and
  built by a dedicated unprivileged user; the tree is made root-owned and read-only before Duo's
  installer runs as root, so nothing the build user can change afterwards runs with privileges.
  A proxy the install stopped is started again when the install fails. Removal keeps a copy of the
  configuration with every secret replaced by `REDACTED`.
  The proxy runs as `duo_authproxy_svc` under a radius-admin systemd drop-in (ProtectSystem=strict,
  write access only to its log, run and conf directories and its secret store). Its configuration
  holds the Duo secret key (owner: the service user, 0640) and is written only by the helper from a
  whitelist grammar; it listens and talks only on 127.0.0.1. New outbound traffic: the proxy to
  `api-*.duosecurity.com:443`, and the root helper to the same API host for an admin's test push
  (`integration_push_test`: keys read from the applied configuration and never returned, HMAC-SHA512
  request signatures (Duo signature version 5), TLS 1.2+ checked against the system CAs, a
  username pattern, one push per user per 30 s and 10 an hour, admin + step-up and audited). Duo bundles its own Python and an OpenSSL FIPS module
  (`pkgs/fips_modules`); a build is marked FIPS-capable only after the maintainers' check of that
  build on a FIPS lab machine (exception 9).
- **FIPS mode** (section 29.4). Duo is installed, turned on and applied only for a build the signed
  catalog marks FIPS-capable and that was installed in FIPS mode; the helper refuses to apply a Duo
  configuration otherwise, so a Duo installed before FIPS mode was turned on never gets a new
  configuration. Duo 6.8.1 ships OpenSSL FIPS Provider 3.1.2 as a prebuilt binary, and its
  `cryptography` wheel links its own OpenSSL 3.3.2; with `fips_mode` only the FIPS provider serves
  its cryptography (MD5 refused); its RADIUS MD5 stays outside the module (exception 9). Each build
  is checked with `tools/integrations/duo-fips-check.py` on a FIPS lab machine before the catalog
  marks it FIPS-capable: Duo 6.8.1 passed on Ubuntu 24.04 Pro `fips-updates`, amd64, and is
  FIPS-capable, accepted on CMVP #4985 for the bundled provider version and with Duo's prebuilt
  binaries. The controls an operator puts in place are in §1.3.
- **Monitoring** (section 29.4). Alerts when the applied Duo proxy is down, when logins get no
  answer from the provider, daily while an unverified or withdrawn build is in use. The audit trail
  of rule changes shows which provider a past login was sent to.

## Universal edition additions (SPEC section 14)

**Portal single sign-on (SAML).**
- Service provider only: the portal holds no SAML private key. It accepts only responses with a
  signed assertion or signed response (RSA/ECDSA with SHA-2; any SHA-1 signature or digest is
  refused before parsing), checks audience, destination, validity window (±2 min) and
  InResponseTo (pysaml2 with `xmlsec1`), and refuses DOCTYPE/entity declarations.
- Login CSRF and replay: every AuthnRequest id is stored with the SHA-256 of a one-time nonce
  kept in a `SameSite=None` cookie; the response must come back in the same browser within
  10 minutes, once. Assertion ids are kept in `ui.saml_replay` until they expire.
- `/saml/acs` is the only POST endpoint without the CSRF token check (the IdP's POST is
  cross-site by design); the checks above replace it.
- Authorization comes from group claims mapped in the portal; no mapping, a disabled account or an
  Entra group-overage claim means no access. Roles are recomputed at every sign-in; removing a
  group takes effect at the next sign-in (sessions stay capped by the idle and absolute limits).
  The portal never calls Microsoft Graph (no outbound traffic besides updates).
- SSO accounts have no usable password. MFA is the identity provider's (Conditional Access);
  step-up re-authenticates at the IdP with `ForceAuthn`. With "local passwords for administrators
  only", local non-admin accounts cannot sign in while SSO is on (break-glass admins stay).
- Logout ends the portal session only (no single logout to the IdP).

**RadSec.** TLS 1.2/1.3 with the FIPS cipher list; client certificates must chain to the site CA
(the 802.1X CA) and pass OCSP when enabled (`softfail = no`); a per-client expected certificate
name narrows that further. Connections from addresses that are not RadSec clients are dropped by
FreeRADIUS before any request is read. The connection certificate is only visible through
`%{listen:…}`, so it cannot be mistaken for the EAP-TLS certificate of a device behind an access
point. The RadSec listener reuses the EAP-TLS server certificate and key: the web app never
handles a private key.

**Root helper grammar.** The clients file may now contain one RadSec `listen` section and one
`clients radius_admin_radsec` section; every key and value is pinned (type, protocol, virtual
server, TLS versions, certificate paths limited to `<raddb>/certs/site/{radius.key,radius.pem,ca.pem}`,
secret exactly "radsec"). Anything else is refused before `radiusd -XC`.

**Other fixes.** Database sessions run in UTC (timestamps labelled UTC were in the host's zone);
a request no longer holds a lock on its own session row (removed a deadlock between two admins
changing each other's accounts). The colour-theme cookie is a display hint only. So is the cookie
that remembers each list's filters (`__Host-radius_admin_lists`, deleted at sign-out): only known
argument names are read from it, and only to build the URL of that same list, where they are
validated like any query string.

**802.1X with a username and password (EAP-TTLS/PAP, local users).** Off by default
(Settings, admin + step-up, audited).
- The password travels inside the EAP-TTLS TLS tunnel (TLS 1.2, the EAP-TLS cipher list and
  server certificate), never in the clear on the wire. It is only as safe as the device's server
  check: a device that does not verify the RADIUS server certificate and name can hand the
  password to a fake access point. RUNBOOK §6.9 makes the CA and server name mandatory in
  device profiles. EAP-TLS remains the recommended method.
- Stored as PBKDF2-HMAC-SHA256 (`pbkdf2_iterations`, 600,000 by default), verified by rlm_pap
  through OpenSSL; never logged, audited or shown again. Same password rules as switch admins.
- Separate from switch admins: the inner tunnel reads only `ui.dot1x_user` through
  `radius_admin_dot1x_user_hex()` (hex argument, SECURITY DEFINER, `radius_fr` has no table
  rights) and never `radcheck`, so neither account type can be used for the other. Only PAP is
  accepted inside the tunnel (no inner EAP, no MS-CHAP).
- The VLAN comes from the same access rules as EAP-TLS, by the user's groups; the account is
  checked again in post-auth. The session marker that selects this branch is set only after the
  password was accepted inside the tunnel, so an EAP-TLS or MAB request cannot reach it.
- Logged under the name typed inside the tunnel (the outer identity may be anonymous); the
  bench proves every request value reaches SQL as hex, including injection payloads in the inner
  User-Name.
- No new cryptographic algorithm: everything above is FIPS-approved, so the method is available
  in both modes.

**Directory passwords (EAP-TTLS, `ttls-ldap`).** Off by default (Settings, admin + step-up).
- The password is checked by an LDAP simple bind as the user over the same LDAPS connection
  settings as the computer lookup (TLS 1.2+, `require_cert = demand`, the site CA). It is never
  stored, logged or audited; the outer TLS tunnel protects it on the wire, the LDAPS session on
  the way to the domain controller. The LDAPS caveat of exception 5 (GnuTLS, distribution FreeRADIUS only) applies to it too.
- The second rlm_ldap section reuses the main one's server, bind account and TLS settings by
  reference: no second copy of the bind password, one place to change it, and the installer's bind
  test and kept live settings cover both.
- User names reach the LDAP filter escaped by rlm_ldap; the bench sends wildcard and filter
  injection names (`*`, `jroe)(objectClass=*`, …) and requires a reject. Computers are excluded
  from the search, so a machine account cannot sign in this way.
- A local 802.1X user of the same name takes precedence, so a local account cannot be bypassed
  through the directory. Account state (disabled, locked out, expired, password expired) is the
  directory's decision at bind time.
- Groups come from the directory search (nested groups included), are passed to the rule matcher
  hex-encoded and logged, as for EAP-TLS computers.

**Device admin logins with directory accounts (`admin-ldap`).** Off by default (Settings, admin +
step-up, audited), and off while no directory group is configured.
- The password is checked by an LDAP simple bind as the user through the `ldap_user` section (same
  LDAPS server, bind account and TLS settings as above). It travels from the device protected only
  by RADIUS User-Password hiding (§1.1 exception 2, as for local device admins) and is never stored,
  logged or audited.
- The management-subnet check runs before the directory is asked, so a device outside the subnet
  cannot make the server bind (no lockout of directory accounts from there). Inside the subnet,
  wrong passwords count against the directory's lockout policy.
- Only members of the configured groups get in (nested groups count); the user's groups reach SQL
  hex-encoded (`radius_admin_admin_group_hex`), a group named with a comma (`Guests,Network-Admins`)
  never matches another group, and the user name reaches SQL as hex and the LDAP filter escaped by
  rlm_ldap; the bench sends SQL and LDAP-filter injection names and requires a reject.
- A local device admin (any `radcheck`/`radusergroup` row) of the same name, in any case, takes
  precedence, so a disabled local account cannot be bypassed through the directory.
- The same `admin_priv15` setting applies to both kinds of account (F-14 still applies).
- No new cryptographic algorithm: available in both modes.

**PEAP-MSCHAPv2 (`peap`, local users).** Off by default, standard mode only (§1.1
exception 8).
- MSCHAPv2 runs inside the PEAP TLS tunnel (same TLS settings and server certificate as
  EAP-TLS); as for EAP-TTLS, it is only as safe as the device's check of the server certificate
  and name. MSCHAPv2 captured from a fake access point can be cracked offline.
- Only EAP-MSCHAPv2 is offered inside the tunnel (a separate inner EAP instance), so EAP-TLS,
  TTLS or PEAP cannot be nested, and the inner tunnel reads only `ui.dot1x_user` (never
  `radcheck`, never the directory).
- A user's NT hash exists only while "Allow PEAP" is ticked; unticking deletes it, and editing
  a user in FIPS mode deletes it too.
- PEAP rejects finish one round after the inner tunnel refused the login; the method, user and
  reason are carried in the outer session-state and restored before the log row is written
  (`radius_admin_reject`), so the auth log is as precise as for EAP-TTLS.

**PEAP with directory accounts (`peap-ldap`, domain join).** Off by default, standard mode only
(§1.1 exception 8; `deploy/ad-join.sh` refuses with `require_fips`).
- MSCHAPv2 cannot be checked with an LDAP bind, so the domain controller checks it: the server
  is joined to the domain (Samba winbind) and rlm_mschap runs `ntlm_auth`, without a shell, with
  the challenge and response only; the user's password and NT hash never reach this server.
- The join creates a computer account whose secret Samba keeps in `/var/lib/samba/private`
  (root only). `freerad` joins group `winbindd_priv` to talk to winbind; it gets no other rights.
  The administrator password for the join is typed into `net ads join` on the console and never
  passes through radius-admin.
- `smb.conf` is member-only (no shares, smbd not needed). `ntlm auth = mschapv2-and-ntlmv2-only`
  lets winbind accept MSCHAPv2 and nothing older (no NTLMv1).
- Local users never reach the domain controller (`MS-CHAP-Use-NTLM-Auth := No` with their NT
  hash); unknown names are rejected by the directory search before any password check. The
  bench proves both with a stand-in ntlm_auth that records every call.

## Actions that continue after confirming identity (SPEC section 4)

When an admin presses a button whose step-up has lapsed (Apply, a Settings save, a Duo change…),
or whose session expired a moment before, the request is kept so it runs after the
re-authentication or the new sign-in without being submitted twice.

* **Stored sealed, briefly.** The form fields (which may hold a secret the admin typed, such as
  an SMTP password or a shared secret) are sealed with the data key (AES-256-GCM, bound to the
  user and a random id) in `ui.resume_post`, never in a cookie or URL; the database holds only the
  SHA-256 of the id. Cleared when sent, after 10 minutes, and with its session or user.
* **Nothing is skipped.** The resume page needs a current step-up (a fresh sign-in is one) and
  only renders the kept form with the session's new CSRF token; the browser submits it like any
  other POST, so role, CSRF, Origin and step-up are checked again and the action is audited as
  usual.
* **Only its own confirmation sends it.** After step-up, only the step-up started for that id
  leads to it; a step-up started anywhere else, or after the admin walked away from the prompt,
  never sends it. After an expired session, the form is kept only when it carries that session's
  own CSRF token (so it was made by that session, not by another site), and it is sent only if the
  **same user** signs in again in that browser (the id travels in a SameSite=Strict, HttpOnly
  cookie). Anyone else signing in on that browser gets the dashboard, and the form is not sent.
* **Not kept:** file uploads, `fetch()` calls and forms over 256 KiB. The admin submits those again
  after confirming, as before.

## Certificates managed in the portal (SPEC section 30)

- Private keys of the 802.1X server certificate and the portal certificate, uploaded or made on
  the server, are stored in PostgreSQL encrypted with the data key (AES-256-GCM), like TOTP seeds.
  They are written in clear only to the app's staging directory (radius-admin 0700, files 0600;
  the app's copies of applied files are sealed with the data key) and
  by the root helper to their targets (`certs/site/radius.key` root:freerad 0640,
  `/etc/radius-admin/tls/server.key` root 0600). Audit records, the Apply diff and `cert_status`
  never contain key material; the diff shows a key fingerprint.
- Allowed keys: RSA ≥ 3072, ECDSA P-256 / P-384; certificates signed with anything but SHA-256, SHA-384 or SHA-512 are refused
  (PKCS#1 v1.5 or RSASSA-PSS; for PSS the MGF1 hash must be SHA-256/384/512 as well)
  (SPEC section 7). Keys made on the server use `python3-cryptography` on the system OpenSSL.
- The helper checks every staged certificate and key again (it does not trust the app), installs
  them only through Apply with a backup, and restores everything when FreeRADIUS does not restart or
  the portal does not reload and serve the new certificate. A wrong portal certificate therefore
  cannot lock admins out; the previous one is back within the same apply.

## Directory connection managed in the portal (SPEC section 33)

- The connection to the directory is always encrypted (LDAPS or StartTLS) and the directory's
  certificate is always verified (`require_cert = 'demand'`); the portal has no option for
  unencrypted LDAP, since the bind password and the passwords of directory accounts would cross
  the network in clear. An installed unencrypted configuration is flagged on the page.
- The bind password is stored in PostgreSQL encrypted with the data key (AES-256-GCM); it is
  written in clear only to the app's staging directory (0600, removed once the helper answered;
  the applied copies are sealed) and by the root helper into `mods-available/ldap` (root:freerad
  0640, as before). Audit records, the Apply diff and `ldap_status` never contain it. The login
  test hands it to `ldapwhoami` in a root-only 0600 file (`-y`), never on the command line.
- The helper checks the staged document again (keys, types, host names, DNs, password
  characters, CA certificates) and writes only the lines it manages, so a request cannot add
  other configuration to the module. It logs in to the directory before installing anything, and
  restores the previous file when FreeRADIUS does not restart.
- `ldap_test` lets an admin (with step-up) make the server log in to hosts named in the request
  (LDAPS/StartTLS, at most 8, 45 s in all); each test is audited.

## License page and license files (SPEC section 31)

- **No technical enforcement.** The license status never changes what the portal or FreeRADIUS
  does; an expired or missing license changes wording on the License page, an admin-only dashboard
  line and, after a trial, an admin-only banner. The one interaction is the required first setup
  step: until the license question is answered, admins' page loads go to the License page (POSTs,
  operators, viewers and RADIUS are unaffected, and a failing check redirects nobody). The server
  never contacts anyone about licensing.
- **Crypto.** License files are signed with ECDSA P-384 / SHA-384 (rule 6), with a key separate from
  the update-signing key. The app holds only public keys (`app/radius_admin/license_keys/`). The
  signature is checked before any field of the file is used; the file is limited to 16 KiB and its
  fields are length-checked and shown escaped.
- **Signing key.** The private key lives only on the maintainer's machine (0600, directory 0700),
  backed up offline; it is never in the repository or CI. A lost or exposed key is replaced with a
  new one whose public half ships in the next release; files signed with the old key keep working
  while its public key stays in the directory, so remove it in that release if it was exposed.
- **Issuing page.** `license-tool.py serve` listens on 127.0.0.1 only and requires the one-time
  token it prints, a form token and a same-host Origin on every change.
