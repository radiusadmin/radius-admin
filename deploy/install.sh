#!/bin/bash
# radius-admin installer (idempotent). Run from the repository checkout as root.
#
#   sudo ./deploy/install.sh [options]                  run all phases in order
#   sudo ./deploy/install.sh --phase nginx [--phase …]  run selected phase(s)
#
# Phases (in order):
#   preflight  read-only checks (deploy/preflight.sh); aborts on blocking failures
#   packages   apt install from the configured mirror
#   nginx-update  upgrade nginx when it is older than RA_NGINX_MIN_VERSION (lib.sh: the oldest
#              build with the security fixes the portal needs) and the mirror has a fixed build
#              (runs apt-get update first if needed); restarts a running nginx
#   fr-package install the bundled FreeRADIUS package (packages/radius-admin-freeradius_*.deb)
#              when no FreeRADIUS is installed, or upgrade it when the bundled one is newer.
#              A FreeRADIUS installed some other way is kept. Restarts radiusd only with
#              --restart-freeradius.
#   users      OS users/groups, directories, AES key (openssl rand 32)
#   postgres   pg_hba/pg_ident/listen_addresses, roles, schema (sql/*.sql)
#   migrate    SQLite -> PostgreSQL (deploy/migrate_sqlite_to_pg.py); needs --confirm-migrate
#   freeradius backup /etc/freeradius, install freeradius/ files, disable modules,
#              remove inner-tunnel, render+install policy/clients, radiusd -XC.
#              Does NOT restart FreeRADIUS unless --restart-freeradius.
#   app        code to /opt/radius-admin, configs, helper, systemd units (enabled, started),
#              update check timer, BUILD.json and the pinned update-signing key
#   site       with answers: /etc/radius-admin/site.yaml and the portal certificate
#              (self-signed, CSR for your CA, or existing files)
#   nginx      TLS site on <management IP>:443 (needs /etc/radius-admin/tls/server.{key,crt})
#   firewall   nftables table: 443 only from the admin subnet (+ ufw rule if ufw is active)
#   bootstrap  create the first UI administrator (with answers) or print how to
#
# Run with no options on a terminal to be asked the set-up questions.
#
# Options:
#   -i, --interactive       ask the set-up questions (server name, subnet, certificate, first admin,
#                           crypto mode)
#   --answers FILE          take the answers from FILE (format: deploy/answers.sh; site.yaml works)
#   --print-answers         with --answers/--interactive: check and print the answers, install nothing
#   --print-settings        print the portal settings this run would use and where each comes from
#   --phase NAME            run only this phase (repeatable, or comma-separated)
#   --from NAME             run this phase and all following ones
#   --confirm-migrate       allow the migrate phase to run
#   --restart-freeradius    restart FreeRADIUS at the end of the fr-package and freeradius phases
#   --freeradius-deb FILE   FreeRADIUS package for fr-package (default: the bundled one in packages/)
#   --skip-ldap-check       fr-package: install the bundled FreeRADIUS package even when its
#                           directory login test fails (default: refuse; see RUNBOOK)
#   --from-checkout         install this git checkout as it is. Without it, a full install from a
#                           checkout (no BUILD.json) downloads the signed release of its VERSION
#                           from GitHub, verifies it and runs that release's installer instead
#   --listen-ip IP          nginx bind address (default: detected address in admin net)
#   --admin-net CIDR        management subnet allowed to reach the portal
#   --server-name NAME      FQDN of the portal
#   --resolver "IP [IP]"    DNS for nginx OCSP lookups (default: resolvectl/resolv.conf)
#                           These four override the answers. Without answers they default to
#                           this host's settings: /etc/radius-admin/site.yaml, else the installed
#                           nginx site, else the firewall table (an update keeps them that way).
#   --switch-nets "CIDR …"  networks the monitor may reach for SNMP and CoA (default: kept
#                           from the installed monitor unit, else site.yaml, else the admin net)
#   --standard-mode         first install in standard mode (the default; answers "fips: off")
#   --fips                  first install in FIPS mode (answers "fips: on"): refused unless this
#                           host's kernel runs in FIPS mode. Both override the answers; neither
#                           changes an installed server, which keeps its require_fips setting.
#   --sqlite PATH           default /var/lib/freeradius/sqlite/freeradius.db
#   --skip-preflight        do not abort on preflight failures (not recommended)
#   -y, --yes               do not ask for confirmation
#
# License: source available under the Business Source License 1.1 (LICENSE, LICENSING.md).
# Free for personal use and organizations with fewer than 50 people; larger organizations get
# a 60-day trial, then need a commercial license. Nothing is locked either way.
set -euo pipefail
umask 022
export LC_ALL=C

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SRC=$(cd "$HERE/.." && pwd)
OPT_OCSP_URL=${RA_OCSP_URL:-}   # set in the environment: wins over the installed nginx site
# shellcheck source=lib.sh
. "$HERE/lib.sh"
# shellcheck source=answers.sh
. "$HERE/answers.sh"

# yes/no question (-y answers yes). Defined before the answers block below, which asks it.
confirm() {
    (( ASSUME_YES )) && return 0
    local a
    read -r -p "$1 [y/N] " a || true
    [[ $a == y || $a == Y || $a == yes ]]
}

ALL_PHASES=(preflight packages nginx-update fr-package users postgres migrate freeradius app site nginx firewall bootstrap)
PHASES=()
FROM=""
CONFIRM_MIGRATE=0
RESTART_FR=0
FR_DEB=""
SKIP_LDAP_CHECK=0
LISTEN_IP=""
RESOLVER=""
SWITCH_NETS=""
OPT_LISTEN_IP="" OPT_ADMIN_NET="" OPT_SERVER_NAME="" OPT_RESOLVER=""
OPT_FIPS=""
FIPS_MODE=off
SKIP_PREFLIGHT=0
ASSUME_YES=0
INTERACTIVE=0
ANSWERS=""
PRINT_ANSWERS=0
PRINT_SETTINGS=0
USE_ANSWERS=0
CSR_PENDING=0
[[ $# -eq 0 && -t 0 ]] && INTERACTIVE=1
ORIG_ARGS=("$@")
FROM_CHECKOUT=0

OPT=/opt/radius-admin
ETC=/etc/radius-admin
LIB=/var/lib/radius-admin
STAGING=$LIB/staging
HELPER_DIR=/var/lib/radius-admin-helper
HELPER_BIN=/usr/local/libexec/radius-admin/radius-admin-helper
UPDATE_BIN=/usr/local/libexec/radius-admin/radius-admin-update-install
INTEGRATION_BIN=/usr/local/libexec/radius-admin/radius-admin-integration-install
UPDATE_KEY=/usr/local/share/radius-admin/update-signing.pem
TS=$(date -u +%Y%m%dT%H%M%SZ)

usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit "${1:-0}"; }

while [[ $# -gt 0 ]]; do
    case $1 in
        --phase) IFS=, read -r -a _p <<<"$2"; PHASES+=("${_p[@]}"); shift 2 ;;
        --from) FROM=$2; shift 2 ;;
        --confirm-migrate) CONFIRM_MIGRATE=1; shift ;;
        --restart-freeradius) RESTART_FR=1; shift ;;
        --skip-ldap-check) SKIP_LDAP_CHECK=1; shift ;;
        --freeradius-deb) FR_DEB=$2; shift 2 ;;
        --listen-ip) OPT_LISTEN_IP=$2; shift 2 ;;
        --admin-net) OPT_ADMIN_NET=$2; shift 2 ;;
        --switch-nets) SWITCH_NETS=$2; shift 2 ;;
        --server-name) OPT_SERVER_NAME=$2; shift 2 ;;
        --resolver) OPT_RESOLVER=$2; shift 2 ;;
        --standard-mode|--fips)
            m=off; [[ $1 == --fips ]] && m=on
            [[ -z $OPT_FIPS || $OPT_FIPS == "$m" ]] || die "--fips and --standard-mode exclude each other"
            OPT_FIPS=$m; shift ;;
        --sqlite) RA_SQLITE_DB=$2; shift 2 ;;
        --skip-preflight) SKIP_PREFLIGHT=1; shift ;;
        --from-checkout) FROM_CHECKOUT=1; shift ;;
        -y|--yes) ASSUME_YES=1; shift ;;
        -i|--interactive) INTERACTIVE=1; shift ;;
        --answers) ANSWERS=$2; shift 2 ;;
        --print-answers) PRINT_ANSWERS=1; shift ;;
        --print-settings) PRINT_SETTINGS=1; shift ;;
        -h|--help) usage 0 ;;
        *) printf 'unknown option: %s\n\n' "$1" >&2; usage 2 ;;
    esac
done
require_root

# A git checkout (or a source archive) has no FreeRADIUS package, no signed integrations catalog
# and no BUILD.json. A full install from one downloads the signed release of the same version
# and continues with that release's installer, so the result is the same as from a bundle.
if [[ ! -s $SRC/BUILD.json ]] && (( ! FROM_CHECKOUT && ! PRINT_ANSWERS && ! PRINT_SETTINGS )) \
        && [[ ${#PHASES[@]} -eq 0 && -z $FROM ]]; then
    hdr "Release"
    info "$SRC is a source checkout, not a release bundle"
    rel=$(fetch_release "$SRC") || exit 1
    [[ -s $rel/BUILD.json && -x $rel/deploy/install.sh ]] || die "$rel is not a release bundle"
    ok "continuing with $rel/deploy/install.sh"
    exec "$rel/deploy/install.sh" "${ORIG_ARGS[@]}"
fi

# A first install that stopped before the site phase saved its answers: on a terminal, ask the
# set-up questions even when options were given (--skip-preflight, -y, --phase …). Only when the
# phases need answers, nothing records them yet (site.yaml, the portal's nginx site) and none
# were given; updates and scripts have no terminal and are never asked.
_needs_answers=0
if [[ ${#PHASES[@]} -eq 0 ]] || (( PRINT_ANSWERS )); then _needs_answers=1; fi
for _p in "${PHASES[@]}"; do
    case $_p in site|nginx|firewall|freeradius|bootstrap) _needs_answers=1 ;; esac
done
if (( ! INTERACTIVE && _needs_answers && ! PRINT_SETTINGS )) && [[ -z $ANSWERS && -t 0 ]] \
    && [[ ! -e $RA_SITE_YAML && ! -e $RA_NGINX_SITE ]]; then
    INTERACTIVE=1
fi

# Where each portal setting comes from: option, answers, site.yaml, nginx site, firewall
# table or (nothing known) default. nginx and firewall refuse a default management subnet.
declare -A SETTING_SRC=()
declare -A SITE=()
live_pick() { # live_pick VAR KEY OPTION: OPTION, else this host's value (rule 10), else VAR as is
    local var=$1 key=$2 opt=$3 v
    if [[ -n $opt ]]; then printf -v "$var" '%s' "$opt"; SETTING_SRC[$key]=option; return 0; fi
    if [[ -n ${SITE[$key]:-} ]]; then v=${SITE[$key]}; SETTING_SRC[$key]=$RA_SITE_YAML
    elif v=$(live_nginx "$key"); then SETTING_SRC[$key]=$RA_NGINX_SITE
    elif v=$(live_nft "$key"); then SETTING_SRC[$key]=$RA_FIREWALL_NFT
    else SETTING_SRC[$key]=default; return 0; fi
    printf -v "$var" '%s' "$v"
}

# resolve_fips CHOICE CHOICE_SOURCE: FIPS_MODE and SETTING_SRC[fips]. The installed
# radius-admin.conf wins (rule 10: an update never changes a live require_fips); otherwise the
# choice (option, answers), else standard mode. FIPS mode needs a kernel in FIPS mode.
resolve_fips() {
    local choice=$1 src=$2 live
    if live=$(live_fips); then
        FIPS_MODE=$live; SETTING_SRC[fips]=$RA_APP_CONF
        if [[ -n $choice && $choice != "$live" ]]; then
            warn "fips: $choice ($src) ignored: this server is installed with fips: $live (require_fips in $RA_APP_CONF), which an install or update never changes"
        fi
        return 0
    fi
    [[ ! -e $RA_APP_CONF ]] || die "cannot read require_fips in $RA_APP_CONF (expected true or false in [app])"
    FIPS_MODE=${choice:-off}; SETTING_SRC[fips]=${choice:+$src}; : "${SETTING_SRC[fips]:=default}"
    if [[ $FIPS_MODE == on ]] && ! kernel_fips; then
        die "FIPS mode was chosen (${SETTING_SRC[fips]}) but this host's kernel is not in FIPS mode ($RA_FIPS_ENABLED_FILE = $(cat "$RA_FIPS_ENABLED_FILE" 2>/dev/null || echo missing)). Enable FIPS on the host first (Ubuntu Pro: pro enable fips-updates, then reboot; see docs/SECURITY.md), or install in standard mode (fips: off, --standard-mode)."
    fi
}

if (( INTERACTIVE )) || [[ -n $ANSWERS ]]; then
    USE_ANSWERS=1
    if [[ -n $ANSWERS ]]; then ans_load "$ANSWERS"; fi
    fips_src=answers
    [[ -n $OPT_FIPS ]] && ANS[fips]=$OPT_FIPS && fips_src=option
    fips_choice=${ANS[fips]:-}
    for k in server_name admin_net listen_ip resolver; do [[ -n ${ANS[$k]:-} ]] && SETTING_SRC[$k]=answers; done
    [[ -n $OPT_SERVER_NAME ]] && ANS[server_name]=$OPT_SERVER_NAME && SETTING_SRC[server_name]=option
    [[ -n $OPT_ADMIN_NET ]] && ANS[admin_net]=$OPT_ADMIN_NET && SETTING_SRC[admin_net]=option
    [[ -n $OPT_LISTEN_IP ]] && ANS[listen_ip]=$OPT_LISTEN_IP && SETTING_SRC[listen_ip]=option
    [[ -n $OPT_RESOLVER ]] && ANS[resolver]=$OPT_RESOLVER && SETTING_SRC[resolver]=option
    if [[ -n $SWITCH_NETS ]]; then ANS[switch_nets]=$SWITCH_NETS; fi
    ans_defaults
    # questions, help lines, warnings: stderr. stdout carries only answers (--print-answers > file)
    if (( INTERACTIVE )); then ans_interactive >&2; fips_choice=${ANS[fips]}; fi
    ans_validate >&2
    resolve_fips "$fips_choice" "$fips_src" >&2
    ANS[fips]=$FIPS_MODE   # site.yaml records the mode the server runs
    for k in server_name admin_net listen_ip resolver; do : "${SETTING_SRC[$k]:=answers}"; done
    RA_SERVER_NAME=${ANS[server_name]}; RA_ADMIN_NET=${ANS[admin_net]}
    LISTEN_IP=${ANS[listen_ip]}; RESOLVER=${ANS[resolver]}; SWITCH_NETS=${ANS[switch_nets]}
    if [[ -z $OPT_OCSP_URL && -n ${ANS[ocsp_url]:-} ]]; then OPT_OCSP_URL=${ANS[ocsp_url]}; OCSP_FROM_ANSWERS=1; fi
    if (( PRINT_ANSWERS )); then ans_print; exit 0; fi
    if (( INTERACTIVE )); then
        say ""; ans_print | sed '1d; s/^/    /'
        confirm "Install with these settings?" || die "aborted"
    fi
elif (( PRINT_ANSWERS )); then
    die "--print-answers needs --answers FILE or --interactive"
else
    # No answers (an update, or a phase run by hand): keep what this host runs rather than
    # the example defaults, which could lock the administrators out of the portal.
    if [[ -r $RA_SITE_YAML ]]; then ans_load "$RA_SITE_YAML" SITE; fi
    live_pick RA_SERVER_NAME server_name "$OPT_SERVER_NAME"
    live_pick RA_ADMIN_NET admin_net "$OPT_ADMIN_NET"
    live_pick LISTEN_IP listen_ip "$OPT_LISTEN_IP"
    live_pick RESOLVER resolver "$OPT_RESOLVER"
    _ans_py fqdn "$RA_SERVER_NAME" \
        || die "server name '$RA_SERVER_NAME' (${SETTING_SRC[server_name]}) is not a fully qualified host name"
    _ans_py net "$RA_ADMIN_NET" \
        || die "management subnet '$RA_ADMIN_NET' (${SETTING_SRC[admin_net]}) is not a network in CIDR form (no host bits, not /0)"
    [[ -z $LISTEN_IP ]] || _ans_py ip "$LISTEN_IP" \
        || die "listen address '$LISTEN_IP' (${SETTING_SRC[listen_ip]}) is not an IP address"
    for r in $RESOLVER; do _ans_py ip "$r" || die "resolver '$r' (${SETTING_SRC[resolver]}) is not an IP address"; done
    resolve_fips "$OPT_FIPS" option
fi
live_pick RA_OCSP_URL ocsp_url "$OPT_OCSP_URL"
if (( ${OCSP_FROM_ANSWERS:-0} )); then SETTING_SRC[ocsp_url]=answers; fi
_ans_py url "$RA_OCSP_URL" || die "OCSP responder '$RA_OCSP_URL' (${SETTING_SRC[ocsp_url]}) is not an http(s) URL"
# OCSP for portal client certificates (nginx) and, on a new server, EAP-TLS: only with a
# responder from an option, the answers, site.yaml or the installed nginx site; none otherwise
OCSP_ON=0
if [[ ${SETTING_SRC[ocsp_url]} != default ]]; then
    OCSP_ON=1; RA_OCSP_HOST=$(sed -E 's#^[a-z]+://([^/:]+).*#\1#' <<<"$RA_OCSP_URL")
fi

if (( PRINT_SETTINGS )); then
    for k in server_name admin_net listen_ip resolver ocsp_url fips; do
        case $k in
            server_name) v=$RA_SERVER_NAME ;; admin_net) v=$RA_ADMIN_NET ;;
            ocsp_url) v=""; (( OCSP_ON )) && v=$RA_OCSP_URL ;;
            fips) v=$FIPS_MODE ;;
            listen_ip) v=${LISTEN_IP:-$(detect_vlan_ip "$RA_ADMIN_NET" || true)} ;;
            resolver) v=${RESOLVER:-$(detect_resolvers || true)} ;;
        esac
        s=${SETTING_SRC[$k]:-default}
        if [[ $s == default && $k =~ ^(listen_ip|resolver)$ ]]; then s=detected; fi
        printf '%s: %s (%s)\n' "$k" "${v:-none}" "$s"
    done
    exit 0
fi

valid_phase() { local p; for p in "${ALL_PHASES[@]}"; do [[ $p == "$1" ]] && return 0; done; return 1; }
if [[ -n $FROM ]]; then
    valid_phase "$FROM" || die "unknown phase $FROM"
    on=0
    for p in "${ALL_PHASES[@]}"; do [[ $p == "$FROM" ]] && on=1; (( on )) && PHASES+=("$p"); done
fi
if [[ ${#PHASES[@]} -eq 0 ]]; then PHASES=("${ALL_PHASES[@]}"); fi
for p in "${PHASES[@]}"; do valid_phase "$p" || die "unknown phase '$p' (valid: ${ALL_PHASES[*]})"; done
want() { local p; for p in "${PHASES[@]}"; do [[ $p == "$1" ]] && return 0; done; return 1; }

# install FILE with owner/mode only if content differs (prints what changed)
put() { # put SRC DST OWNER:GROUP MODE
    local src=$1 dst=$2 og=$3 mode=$4
    if [[ -e $dst ]] && cmp -s "$src" "$dst"; then
        chown "$og" "$dst"; chmod "$mode" "$dst"
        return 1
    fi
    install -o "${og%%:*}" -g "${og##*:}" -m "$mode" "$src" "$dst"
    info "installed $dst"
    return 0
}

FR_SVC=""
RADIUSD=""
detect_fr() {
    [[ -n $FR_SVC && -n $RADIUSD ]] && return 0
    FR_SVC=$(detect_fr_service || true)
    [[ -n $FR_SVC ]] || die "FreeRADIUS systemd unit not found (freeradius.service / radiusd.service)"
    RADIUSD=$(detect_radiusd "$FR_SVC" || true)
    [[ -n $RADIUSD ]] || die "radiusd binary not found"
}

fr_check() { # fr_check RADDB -> runs radiusd -XC as root (radiusd parses config as root and
             # drops to "user = freerad" itself, like the service does), prints tail on failure
    local d=$1 out
    if out=$(timeout 90 "$RADIUSD" -XC -d "$d" 2>&1) \
        && grep -q 'Configuration appears to be OK' <<<"$out"; then
        return 0
    fi
    printf '%s\n' "$out" | tail -n 40 | sed 's/^/    | /' >&2
    return 1
}

fr_restart() { # fr_restart -> restart FreeRADIUS and wait until it listens on UDP 1812
    systemctl restart "$FR_SVC.service" || true
    for _ in $(seq 1 15); do
        systemctl is-active --quiet "$FR_SVC.service" && ss -H -lun | awk '{print $4}' | grep -q ':1812$' && return 0
        sleep 1
    done
    return 1
}

app_env() { # run a command as radius-admin with the app environment
    runuser -u radius-admin -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 \
        "RADIUS_ADMIN_CONFIG=$ETC/radius-admin.conf" "PYTHONPATH=$OPT/app" \
        PYTHONDONTWRITEBYTECODE=1 "$@"
}

# ------------------------------------------------------------------------------ phases

phase_preflight() {
    hdr "Phase preflight (read-only)"
    local ocsp=""; (( OCSP_ON )) && ocsp=$RA_OCSP_URL
    if ! "$HERE/preflight.sh" --sqlite "$RA_SQLITE_DB" --admin-net "$RA_ADMIN_NET" ${LISTEN_IP:+--listen-ip "$LISTEN_IP"} --fips-mode "$FIPS_MODE" --ocsp-url "$ocsp"; then
        if (( SKIP_PREFLIGHT )); then
            warn "preflight reported blocking failures; continuing because of --skip-preflight"
        else
            die "preflight reported blocking failures (fix them, or re-run with --skip-preflight)"
        fi
    fi
}

phase_packages() {
    hdr "Phase packages"
    # python3-pysaml2 + xmlsec1: portal single sign-on (SAML signature checks)
    # tzdata: the zones offered for the console's display time zone
    local pkgs=(postgresql nginx python3-flask python3-psycopg2 gunicorn python3-cryptography
                python3-qrcode python3-pysaml2 xmlsec1 nftables libpq5 sqlite3 snmp ieee-data ldap-utils
                tzdata)
    # NEEDRESTART_SUSPEND: Ubuntu's needrestart would otherwise restart FreeRADIUS (and other
    # services) after apt; the installer restarts radiusd only with --restart-freeradius.
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y --no-install-recommends "${pkgs[@]}"
    ok "packages installed: ${pkgs[*]}"
    # Debian's nginx package enables a port-80 default site; we never want it on this host.
    if [[ -L /etc/nginx/sites-enabled/default ]]; then
        rm -f /etc/nginx/sites-enabled/default
        info "disabled nginx default site (port 80)"
        systemctl reload nginx 2>/dev/null || true
    fi
}

# nginx security fixes (RA_NGINX_MIN_VERSION, lib.sh): upgrade nginx when it is older and the
# mirror has a fixed build. A running nginx is restarted, not reloaded: a reload keeps the old
# binary in memory. Nothing to do (and no apt call) when nginx is current or not installed.
phase_nginx_update() {
    hdr "Phase nginx-update"
    local v c
    v=$(nginx_installed_version || true)
    if [[ -z $v ]]; then info "nginx is not installed; nothing to update"; return 0; fi
    if nginx_version_ok "$v"; then ok "nginx $v has the required security fixes ($RA_NGINX_MIN_VERSION or later)"; return 0; fi
    c=$(nginx_candidate_version || true)
    if ! nginx_version_ok "$c"; then
        info "nginx $v is older than $RA_NGINX_MIN_VERSION; refreshing the package lists"
        DEBIAN_FRONTEND=noninteractive apt-get update -qq || warn "apt-get update failed"
        c=$(nginx_candidate_version || true)
    fi
    if ! nginx_version_ok "$c"; then
        warn "nginx $v lacks security fixes (needs $RA_NGINX_MIN_VERSION or later) and the package mirror has no fixed build (candidate ${c:-none}); enable the noble-security updates, then run: install.sh --phase nginx-update"
        return 0
    fi
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y -q --only-upgrade --no-install-recommends nginx
    v=$(nginx_installed_version || true)
    nginx_version_ok "$v" || die "nginx upgrade to $c did not take effect (installed: ${v:-none})"
    if systemctl is-active --quiet nginx; then
        nginx -t >/dev/null 2>&1 || die "nginx upgraded to $v but nginx -t fails; it was not restarted (the old version keeps running until it is): check nginx -t"
        systemctl restart nginx
        ok "nginx upgraded to $v and restarted"
    else
        ok "nginx upgraded to $v (not running)"
    fi
}

phase_fr_package() {
    hdr "Phase fr-package"
    local deb=$FR_DEB
    [[ -n $deb ]] || deb=$(detect_bundled_fr "$SRC/packages" || true)
    if [[ -z $deb ]]; then
        if detect_fr_service >/dev/null; then
            info "no bundled FreeRADIUS package for this system; using the installed FreeRADIUS"
            return 0
        fi
        die "FreeRADIUS is not installed and this release has no radius-admin-freeradius package for this system (build one with tools/package/build-freeradius-deb.sh, or pass --freeradius-deb FILE)"
    fi
    deb=$(realpath "$deb")
    [[ -f $deb ]] || die "FreeRADIUS package not found: $deb"
    [[ -f $deb.sha384 ]] || die "checksum file missing: $deb.sha384"
    (cd "$(dirname "$deb")" && sha384sum --quiet --strict -c "$(basename "$deb").sha384") \
        || die "$deb does not match $deb.sha384 (damaged or replaced package)"
    local name ver have svc
    name=$(dpkg-deb -f "$deb" Package); ver=$(dpkg-deb -f "$deb" Version)
    [[ $name == radius-admin-freeradius ]] || die "$deb is not the radius-admin-freeradius package ($name)"
    ok "bundled package $name $ver (SHA-384 verified)"
    have=$(dpkg-query -W -f '${Status} ${Version}\n' radius-admin-freeradius 2>/dev/null \
           | awk '$1 == "install" && $3 == "installed" {print $4}' || true)
    if [[ -n $have ]] && dpkg --compare-versions "$have" ge "$ver"; then
        ok "radius-admin-freeradius $have is installed"
        return 0
    fi
    if [[ -z $have ]]; then
        # Never replace a FreeRADIUS installed some other way: its configuration and
        # binaries are live. Moving such a server onto the package is a separate step.
        if dpkg-query -W -f '${Status}' freeradius 2>/dev/null | grep -q 'install ok installed'; then
            warn "the distribution's freeradius package is installed; keeping it (the bundled package is not installed)"
            return 0
        fi
        svc=$(detect_fr_service || true)
        if [[ -n $svc ]]; then
            warn "FreeRADIUS is already installed ($svc.service, $(detect_radiusd "$svc" || echo 'radiusd not found')); keeping it (the bundled package is not installed)"
            return 0
        fi
    fi
    fr_package_ldap_check "$deb"
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y -q --no-install-recommends "$deb"
    ok "installed radius-admin-freeradius $ver${have:+ (was $have)}"
    FR_SVC=""; RADIUSD=""
    detect_fr
    if [[ -n $have ]] && systemctl is-active --quiet "$FR_SVC.service"; then
        if (( RESTART_FR )); then
            fr_restart || die "$FR_SVC did not come up after the upgrade to $ver: see /var/log/freeradius/radius.log and journalctl -u $FR_SVC"
            ok "$FR_SVC restarted on $ver and listening on UDP 1812"
        else
            warn "FreeRADIUS still runs $have. Restart it in the maintenance window: systemctl restart $FR_SVC  (or re-run with --restart-freeradius)"
        fi
    fi
}

phase_users() {
    hdr "Phase users/dirs/keys"
    getent group radius-admin >/dev/null || { groupadd --system radius-admin; info "group radius-admin created"; }
    getent group radius-admin-web >/dev/null || { groupadd --system radius-admin-web; info "group radius-admin-web created"; }
    if ! id radius-admin >/dev/null 2>&1; then
        useradd --system --gid radius-admin --home-dir "$LIB" --no-create-home \
            --shell /usr/sbin/nologin --comment "radius-admin web UI" radius-admin
        info "user radius-admin created"
    fi
    if id www-data >/dev/null 2>&1; then
        if ! id -nG www-data | tr ' ' '\n' | grep -qx radius-admin-web; then
            usermod -a -G radius-admin-web www-data; info "www-data added to radius-admin-web"
        fi
    else
        warn "www-data does not exist yet (install nginx, then re-run --phase users)"
    fi
    id freerad >/dev/null 2>&1 || die "OS user freerad missing"

    install -d -o root -g root -m 0755 "$OPT" "$OPT/app" /usr/local/libexec/radius-admin
    install -d -o root -g radius-admin -m 0750 "$ETC"
    install -d -o root -g radius-admin -m 0750 "$ETC/keys"
    install -d -o root -g root -m 0700 "$ETC/tls"
    install -d -o radius-admin -g radius-admin -m 0750 "$LIB"
    install -d -o radius-admin -g radius-admin -m 0700 "$STAGING"
    install -d -o radius-admin -g radius-admin -m 0750 "$LIB/updates"
    # second-factor provider builds: downloads (fetch unit) and uploads (portal); SPEC section 29
    install -d -o radius-admin -g radius-admin -m 0750 "$LIB/integrations"
    install -d -o root -g root -m 0711 "$HELPER_DIR"
    install -d -o root -g root -m 0700 "$HELPER_DIR/backups" "$RA_BACKUP_DIR"
    install -d -o root -g adm -m 0750 /var/log/radius-admin
    ok "directories"

    local key=$ETC/keys/data.key
    if [[ -s $key ]]; then
        [[ $(stat -c %s "$key") -eq 32 ]] || die "$key exists but is not 32 bytes; refusing to touch it"
        chown radius-admin:radius-admin "$key"; chmod 0400 "$key"
        ok "data key present (kept)"
    else
        local tmp
        tmp=$(mktemp "$ETC/keys/.data.key.XXXXXX")
        ( umask 077; openssl rand -out "$tmp" 32 )
        [[ $(stat -c %s "$tmp") -eq 32 ]] || { rm -f "$tmp"; die "openssl rand failed"; }
        chown radius-admin:radius-admin "$tmp"; chmod 0400 "$tmp"
        mv -n "$tmp" "$key"
        ok "generated 256-bit data key $key with OpenSSL DRBG (back it up offline: losing it invalidates all TOTP enrolments)"
    fi
}

edit_pg_file() { # edit_pg_file FILE SNIPPET MODE(prepend|append)
    python3 - "$1" "$2" "$3" <<'PY'
import os, re, sys
path, snip_path, mode = sys.argv[1:4]
snip = open(snip_path).read().rstrip("\n") + "\n"
text = open(path).read()
begin, end = "# BEGIN radius-admin", "# END radius-admin"
norm = lambda l: " ".join(l.split())
ours = {norm(l) for l in snip.splitlines() if l.strip() and not l.lstrip().startswith("#")}
# drop an existing managed block and any loose duplicates of our lines
text = re.sub(r"(?ms)^# BEGIN radius-admin.*?^# END radius-admin[^\n]*\n?(\n(?=\S))?", "", text)
lines = [l for l in text.splitlines(True) if norm(l) not in ours]
if mode == "prepend":
    # insert before the first non-comment, non-blank line (i.e. before any generic rule)
    for i, l in enumerate(lines):
        if l.strip() and not l.lstrip().startswith("#"):
            break
    else:
        i = len(lines)
    lines[i:i] = [snip, "\n"]
else:
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    lines.append(snip)
new = "".join(lines)
if new != open(path).read():
    st = os.stat(path)
    tmp = path + ".radius-admin.tmp"
    with open(tmp, "w") as fh:
        fh.write(new)
    os.chown(tmp, st.st_uid, st.st_gid); os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, path)
    print("changed")
PY
}

# pg_port_check CONFDIR : radius-admin connects on the default socket (.s.PGSQL.5432). A cluster
# created while something else held TCP 5432 (another PostgreSQL; on WSL another distribution)
# gets 5433 from postgresql-common, and nothing would connect to it.
pg_port_check() {
    local port; port=$(pg_cluster_port "$1")
    [[ $port == 5432 ]] || die "PostgreSQL cluster $RA_PG_VERSION/$RA_PG_CLUSTER is set to port $port; radius-admin needs 5432 (postgresql-common picks another port when 5432 was in use while the cluster was created). radius-admin uses the Unix socket only (listen_addresses = ''), so set it back and re-run: sudo pg_conftool $RA_PG_VERSION $RA_PG_CLUSTER set port 5432 && sudo systemctl restart postgresql@$RA_PG_VERSION-$RA_PG_CLUSTER"
}

# pg_log_tail : the last lines of the cluster's log, for an error message
pg_log_tail() {
    local f=/var/log/postgresql/postgresql-$RA_PG_VERSION-$RA_PG_CLUSTER.log
    if [[ -r $f ]]; then printf 'last lines of %s:\n%s' "$f" "$(tail -n 15 "$f")"; else printf 'no log at %s' "$f"; fi
}

phase_postgres() {
    hdr "Phase postgres"
    local cdir; cdir=$(pg_conf_dir)
    [[ -d $cdir ]] || die "PostgreSQL $RA_PG_VERSION cluster $RA_PG_CLUSTER not found ($cdir); install package postgresql"
    pg_port_check "$cdir"
    local unit="postgresql@$RA_PG_VERSION-$RA_PG_CLUSTER.service"
    systemctl enable --now "$unit" >/dev/null 2>&1 || systemctl start postgresql
    local changed=0 restart=0
    install -d -o postgres -g postgres -m 0755 "$cdir/conf.d"
    if put "$HERE/postgres/radius-admin.conf" "$cdir/conf.d/radius-admin.conf" postgres:postgres 0644; then restart=1; fi
    for f in pg_hba pg_ident; do
        cp -n "$cdir/$f.conf" "$cdir/$f.conf.pre-radius-admin" 2>/dev/null || true
    done
    if [[ $(edit_pg_file "$cdir/pg_hba.conf" "$HERE/postgres/pg_hba.conf.snippet" prepend) == changed ]]; then changed=1; info "pg_hba.conf updated"; fi
    if [[ $(edit_pg_file "$cdir/pg_ident.conf" "$HERE/postgres/pg_ident.conf.snippet" append) == changed ]]; then changed=1; info "pg_ident.conf updated"; fi
    if (( restart )); then
        info "restarting PostgreSQL (listen_addresses changed; FreeRADIUS is not yet using it)"
        systemctl restart "$unit"
    elif (( changed )); then
        systemctl reload "$unit"
    fi
    for _ in $(seq 1 30); do runuser -u postgres -- pg_isready -q -h /var/run/postgresql && break; sleep 1; done
    runuser -u postgres -- pg_isready -q -h /var/run/postgresql || die "PostgreSQL not ready after 30 s; $(pg_log_tail)"
    local la; la=$(psql_su -At -c 'SHOW listen_addresses')
    if [[ -z $la ]]; then ok "PostgreSQL listens on the unix socket only"; else warn "listen_addresses = '$la' (expected '')"; fi

    # The SQL files are fed on stdin (opened by root here), not passed with -f: psql runs
    # as the postgres user, which usually cannot read the unpacked package directory
    # (e.g. under a 0750 home directory).
    # Numeric order (00-, 10-, ..., 99-, 100-): a plain glob would sort 100- before 20-.
    local f
    while IFS= read -r f; do
        if [[ $(basename "$f") == 00-* ]]; then
            psql_su -d postgres <"$f" >/dev/null
        else
            psql_su -d radius <"$f" >/dev/null
        fi
        ok "loaded $(basename "$f")"
    done < <(printf '%s\n' "$SRC"/sql/[0-9]*-*.sql | sort -V)
    local u r
    for u in freerad:radius_fr radius-admin:radius_admin; do
        r=$(runuser -u "${u%%:*}" -- psql -XAtq "dbname=radius host=/var/run/postgresql user=${u##*:}" -c 'SELECT current_user' 2>&1 || true)
        if [[ $r == "${u##*:}" ]]; then ok "peer auth ${u%%:*} -> ${u##*:}"; else bad "peer auth ${u%%:*} -> ${u##*:} failed: $r"; fi
    done
    if runuser -u nobody -- psql -XAtq "dbname=radius host=/var/run/postgresql user=radius_admin" -c 'SELECT 1' >/dev/null 2>&1; then
        bad "user nobody could log in as radius_admin -- check pg_hba.conf"
    else
        ok "other OS users cannot use the radius roles"
    fi
    (( FAILURES == 0 )) || die "postgres phase failed"
}

phase_migrate() {
    hdr "Phase migrate (SQLite -> PostgreSQL)"
    if (( ! CONFIRM_MIGRATE )); then
        warn "skipped: re-run with --phase migrate --confirm-migrate inside the maintenance window"
        return 0
    fi
    local mig=$HERE/migrate_sqlite_to_pg.py
    [[ -f $mig ]] || die "$mig not found"
    [[ -r $RA_SQLITE_DB ]] || die "SQLite DB $RA_SQLITE_DB not readable"
    # consistent snapshot of the SQLite DB first (sqlite3 .backup, root-only)
    local snap=$RA_BACKUP_DIR/freeradius-sqlite-$TS.db
    sqlite3 "file:$RA_SQLITE_DB?mode=ro" ".backup '$snap'"
    chmod 0600 "$snap"
    info "SQLite snapshot $snap (contains cleartext passwords in radpostauth.pass: shred it with the original after verification)"
    # migrate_sqlite_to_pg.py (FR engineer) runs as root: it reads the SQLite snapshot and
    # clients.conf (+ $INCLUDE switches.conf), then drops to the postgres user itself and
    # writes everything in ONE transaction. Dry run first (rolls back), then for real.
    local args=(--sqlite "$snap" --raddb "$RA_RADDB")
    info "dry run: migrate_sqlite_to_pg.py ${args[*]} --dry-run"
    "$RA_PYTHON" -I "$mig" "${args[@]}" --dry-run || die "migration dry run failed (nothing changed)"
    info "migrating: migrate_sqlite_to_pg.py ${args[*]}"
    "$RA_PYTHON" -I "$mig" "${args[@]}" || die "migration failed (transaction rolled back; FreeRADIUS configuration not changed)"
    ok "migration finished"
}

raise_max_request_time() { # raise_max_request_time RADIUSD_CONF : at least RA_FR_MAX_REQUEST_TIME
    # FreeRADIUS cuts each home server's response_window to max_request_time; the Duo realm and
    # remote MFA servers wait up to 60 s (SPEC section 29). A higher live value is kept.
    local f=$1 cur
    if [[ ! -f $f ]]; then warn "$f not found: max_request_time not checked"; return 0; fi
    cur=$(fr_max_request_time "$f")
    if [[ -n $cur ]] && (( cur >= RA_FR_MAX_REQUEST_TIME )); then
        info "max_request_time = $cur kept (at least $RA_FR_MAX_REQUEST_TIME)"
        return 0
    fi
    if [[ -n $cur ]]; then
        sed -i -E "s/^max_request_time[[:space:]]*=[[:space:]]*[0-9]+/max_request_time = $RA_FR_MAX_REQUEST_TIME/" "$f"
    else
        printf '\n# radius-admin: second-factor providers wait up to 60 s (SPEC section 29)\nmax_request_time = %s\n' \
            "$RA_FR_MAX_REQUEST_TIME" >> "$f"
    fi
    [[ $(fr_max_request_time "$f") == "$RA_FR_MAX_REQUEST_TIME" ]] || die "could not set max_request_time in $f"
    ok "max_request_time ${cur:-unset} -> $RA_FR_MAX_REQUEST_TIME in radiusd.conf (second-factor waits of up to 60 s)"
}

carry_over_secrets() { # carry_over_secrets STAGED_DIR : copy live secrets over 'REDACTED' placeholders
    python3 - "$1" "$RA_RADDB" <<'PY'
import os, re, sys
staged, live = sys.argv[1:3]
def sub_line(rel, pattern):
    s_path, l_path = os.path.join(staged, rel), os.path.join(live, rel)
    if not os.path.exists(s_path):
        return
    text = open(s_path).read()
    if "REDACTED" not in text:
        return
    ltext = open(l_path).read() if os.path.exists(l_path) else ""
    m = re.search(pattern, ltext, re.M)
    if not m or "REDACTED" in m.group(0):
        sys.exit("cannot carry over secret for %s: not found in live %s" % (rel, l_path))
    new, n = re.subn(pattern, lambda _: m.group(0), text, count=1, flags=re.M)
    if n != 1:
        sys.exit("placeholder pattern not found in %s" % s_path)
    open(s_path, "w").write(new)
    print("  [INFO] kept existing secret in %s" % rel)
sub_line("mods-available/ldap", r"^[ \t]*password[ \t]*=.*$")

# Site-specific LDAP connection settings are kept from the live file too: the bind
# account (identity), the search base and the server line(s) may have been changed on the
# server after the first install (e.g. a renamed service account). Installing the
# package's values would make FreeRADIUS fail to start (AD bind error 52e).
def keep_ldap_settings():
    rel = "mods-available/ldap"
    s_path, l_path = os.path.join(staged, rel), os.path.join(live, rel)
    if not (os.path.exists(s_path) and os.path.exists(l_path)):
        return
    text, ltext = open(s_path).read(), open(l_path).read()
    if "radius-admin: directory not configured" in text:   # install.sh ldap_directory_off
        return
    for key in ("identity", "base_dn", "port"):
        rx = r"^[ \t]*%s[ \t]*=(?![ \t]*\$\{).*$" % key
        lm, sm = re.search(rx, ltext, re.M), re.search(rx, text, re.M)
        if lm and sm and lm.group(0) != sm.group(0):
            text = text[:sm.start()] + lm.group(0) + text[sm.end():]
            print("  [INFO] kept the live %s in %s" % (key, rel))
    # The server lines of each section: the ldap module's, and ldap_user's, which the template
    # writes as a reference ("server = ${modules.ldap.server}") but the portal (SPEC section 33)
    # writes out one by one (a reference to a list names only its first entry).
    for name, srx in (("ldap", r"^[ \t]*server[ \t]*=(?![ \t]*\$\{).*$"),
                      ("ldap_user", r"^[ \t]*server[ \t]*=.*$")):
        live_servers = re.findall(srx, ldap_section(ltext, name), re.M)
        staged_servers = re.findall(srx, ldap_section(text, name), re.M)
        if live_servers and staged_servers and live_servers != staged_servers:
            text = in_ldap_section(text, name, lambda blk: replace_lines(blk, srx, live_servers))
            print("  [INFO] kept the live server line(s) of %s in %s" % (name, rel))
    # the timeouts of each section's options { } (the portal sets them, SPEC section 33)
    for name in ("ldap", "ldap_user"):
        lopt = OPTIONS_BLOCK.search(ldap_section(ltext, name))
        if not lopt:
            continue
        def keep_options(blk, lopt=lopt):
            def one(m):
                body = m.group(0)
                for key in ("net_timeout", "res_timeout", "srv_timelimit"):
                    krx = r"^[ \t]*%s[ \t]*=.*$" % key
                    lm, sm = re.search(krx, lopt.group(0), re.M), re.search(krx, body, re.M)
                    if lm and sm and lm.group(0) != sm.group(0):
                        body = body[:sm.start()] + lm.group(0) + body[sm.end():]
                return body
            return OPTIONS_BLOCK.sub(one, blk, count=1)
        new = in_ldap_section(text, name, keep_options)
        if new != text:
            text = new
            print("  [INFO] kept the live LDAP timeouts of %s in %s" % (name, rel))
    text = keep_ldap_tls(text, ltext, rel)
    open(s_path, "w").write(text)

LDAP_SECTIONS = {"ldap": re.compile(r"^ldap[ \t]*\{[^\n]*\n.*?^\}", re.M | re.S),
                 "ldap_user": re.compile(r"^ldap[ \t]+ldap_user[ \t]*\{[^\n]*\n.*?^\}", re.M | re.S)}
OPTIONS_BLOCK = re.compile(r"^[ \t]*options[ \t]*\{[^\n]*\n.*?^[ \t]*\}", re.M | re.S)
def ldap_section(text, name):
    m = LDAP_SECTIONS[name].search(text)
    return m.group(0) if m else ""
def in_ldap_section(text, name, fn):
    m = LDAP_SECTIONS[name].search(text)
    return text if not m else text[:m.start()] + fn(m.group(0)) + text[m.end():]
def replace_lines(blk, rx, new_lines):
    """blk with every line matching rx removed and new_lines at the first one's place."""
    ms = list(re.finditer(rx, blk, re.M))
    out, pos = [], 0
    for i, m in enumerate(ms):
        out.append(blk[pos:m.start()])
        if i == 0:
            out.append("\n".join(new_lines))
            pos = m.end()
        else:
            pos = m.end() + (1 if blk[m.end():m.end() + 1] == "\n" else 0)
    out.append(blk[pos:])
    return "".join(out)

# How this server trusts the directory is a site setting as well: the CA file or directory,
# a client certificate, STARTTLS. A template path that does not exist here (the package
# ships ${certdir}/site/ca.pem) makes radiusd -XC fail with "Unable to check file". The
# staged tls { } of the ldap module (the first one; ldap_user only references it) gets
# exactly the live values: changed, added, or commented out where the live file has none.
# tls_min_version and the cipher list stay as shipped (FIPS-safe minimum).
TLS_KEYS = ("start_tls", "ca_file", "ca_path", "certificate_file", "private_key_file",
            "require_cert", "check_crl")
TLS_BLOCK = re.compile(r"^[ \t]*tls[ \t]*\{[^\n]*\n(.*?)^[ \t]*\}", re.M | re.S)
def keep_ldap_tls(text, ltext, rel):
    sb = TLS_BLOCK.search(text)
    if not sb:
        return text
    lb = TLS_BLOCK.search(ltext)
    live = lb.group(1) if lb else ""
    body, kept = sb.group(1), []
    for key in TLS_KEYS:
        rx = re.compile(r"^([ \t]*)%s[ \t]*=.*$" % key, re.M)
        lm, sm = rx.search(live), rx.search(body)
        if lm and sm and lm.group(0).strip() != sm.group(0).strip():
            body = body[:sm.start()] + sm.group(1) + lm.group(0).strip() + body[sm.end():]
        elif lm and not sm:
            body = "\t\t" + lm.group(0).strip() + "\n" + body
        elif sm and not lm:
            body = (body[:sm.start()] + sm.group(1) + "# " + sm.group(0).strip()
                    + "    # not set on this server" + body[sm.end():])
        else:
            continue
        kept.append(key)
    if not kept:
        return text
    print("  [INFO] kept the live LDAP TLS setting(s) %s in %s" % (", ".join(kept), rel))
    head, tail = text[:sb.start(1)] + body, text[sb.end(1):]
    # Other modules (ldap_user) take these from the ldap module by reference: drop a reference
    # to a value that is gone, add one for a value that is new.
    for key in kept:
        ref = "${modules.ldap.tls.%s}" % key
        live_has = re.search(r"^[ \t]*%s[ \t]*=" % key, live, re.M)
        if not live_has:
            tail = re.sub(r"^([ \t]*)(%s[ \t]*=[ \t]*%s.*)$" % (key, re.escape(ref)),
                          r"\1# \2    # not set on this server", tail, flags=re.M)
            continue
        def add_ref(m):
            blk = m.group(0)
            if "${modules.ldap.tls." not in blk or re.search(r"^[ \t]*%s[ \t]*=" % key, blk, re.M):
                return blk
            nl = blk.index("\n") + 1
            return blk[:nl] + "\t\t%s = %s\n" % (key, ref) + blk[nl:]
        tail = TLS_BLOCK.sub(add_ref, tail)
    return head + tail
keep_ldap_settings()

# The EAP server certificate, the CA that issues client certificates and how revocation is
# checked are site settings too: the package ships certs/site/... and a placeholder OCSP
# responder. Installing those over a working server rejects every EAP-TLS login ("Couldn't
# connect to OCSP responder"). In tls-config tls-common (outside its sub-sections) and in its
# ocsp { }, the staged file gets exactly the live values: changed, added, or commented out
# where the live file has none. Ciphers, TLS versions and the rest stay as shipped. Only a
# live file radius-admin installed is merged; a stock FreeRADIUS eap (first install) is not.
EAP_TLS_KEYS = ("private_key_password", "private_key_file", "certificate_file", "ca_file",
                "ca_path", "check_crl", "check_all_crl", "check_cert_issuer", "check_cert_cn")
EAP_OCSP_KEYS = ("enable", "override_cert_url", "url", "use_nonce", "timeout", "softfail")
def _code(ln):
    s = ln.strip()
    return "" if s.startswith("#") else re.sub(r"[ \t]+#.*$", "", s)
def _block(lines, lo, hi, rx):
    """(open, close) line indexes of the first `name {` matching rx at depth 0 in lines[lo:hi]"""
    depth = 0
    for i in range(lo, hi):
        c = _code(lines[i])
        if c.endswith("{"):
            if depth == 0 and re.match(rx, c):
                d = 0
                for j in range(i, hi):
                    cj = _code(lines[j])
                    d += cj.endswith("{")
                    d -= cj.startswith("}")
                    if d == 0:
                        return i, j
                return None
            depth += 1
        elif c.startswith("}"):
            depth -= 1
    return None
def _top(lines, span):
    """indexes of the lines directly inside span (not in a sub-section)"""
    if not span:
        return []
    out, depth = [], 0
    for i in range(span[0] + 1, span[1]):
        c = _code(lines[i])
        if depth == 0 and not c.endswith("{"):
            out.append(i)
        if c.endswith("{"):
            depth += 1
        elif c.startswith("}"):
            depth -= 1
    return out
def _merge_keys(st, sspan, lv, lspan, keys):
    """set the keys inside staged span sspan() to the live lines in lspan; returns keys changed"""
    kept = []
    for key in keys:
        act = re.compile(r"^([ \t]*)%s[ \t]*=" % key)
        com = re.compile(r"^([ \t]*)#[ \t]*%s[ \t]*=" % key)
        span = sspan()
        lm = next((lv[i].strip() for i in _top(lv, lspan) if act.match(lv[i])), None)
        si = next((i for i in _top(st, span) if act.match(st[i])), None)
        if si is not None and lm is not None:
            if st[si].strip() == lm:
                continue
            st[si] = act.match(st[si]).group(1) + lm + "\n"
        elif lm is not None:
            ci = next((i for i in _top(st, span) if com.match(st[i])), None)
            indent = re.match(r"[ \t]*", st[span[0]]).group(0) + "\t"
            at = ci + 1 if ci is not None else span[0] + 1
            st.insert(at, indent + lm + "\n")
        elif si is not None:
            st[si] = (act.match(st[si]).group(1) + "# " + st[si].strip()
                      + "    # not set on this server\n")
        else:
            continue
        kept.append(key)
    return kept
def keep_eap_settings():
    rel = "mods-available/eap"
    s_path, l_path = os.path.join(staged, rel), os.path.join(live, rel)
    if not (os.path.exists(s_path) and os.path.exists(l_path)):
        return
    ltext = open(l_path).read()
    if not re.search(r"^[ \t]*#.*radius-admin:", ltext, re.M):
        return
    st, lv = open(s_path).read().splitlines(True), ltext.splitlines(True)
    if st and not st[-1].endswith("\n"):
        st[-1] += "\n"
    common = r"tls-config[ \t]+tls-common[ \t]*\{"
    ltls = _block(lv, 0, len(lv), r"eap[ \t]*\{")
    ltls = ltls and _block(lv, ltls[0] + 1, ltls[1], common)
    if not ltls:
        print("  [WARN] no tls-config tls-common in the live %s: installing the shipped one" % rel)
        return
    def stls():
        e = _block(st, 0, len(st), r"eap[ \t]*\{")
        return e and _block(st, e[0] + 1, e[1], common)
    if not stls():
        sys.exit("tls-config tls-common not found in the staged %s" % rel)
    kept = _merge_keys(st, stls, lv, ltls, EAP_TLS_KEYS)
    if kept:
        print("  [INFO] kept the live EAP TLS setting(s) %s in %s" % (", ".join(kept), rel))
    locsp = _block(lv, ltls[0] + 1, ltls[1], r"ocsp[ \t]*\{")
    def socsp():
        t = stls()
        return _block(st, t[0] + 1, t[1], r"ocsp[ \t]*\{")
    if socsp():
        # no ocsp { } on this server means no OCSP: every staged key is commented out
        kept = _merge_keys(st, socsp, lv, locsp, EAP_OCSP_KEYS)
        if kept:
            print("  [INFO] kept the live OCSP setting(s) %s in %s" % (", ".join(kept), rel))
    open(s_path, "w").write("".join(st))
keep_eap_settings()
# clients.conf: the secret inside `client localhost { ... }`
s_path = os.path.join(staged, "clients.conf")
if os.path.exists(s_path) and re.search(r"^[ \t]*secret[ \t]*=[ \t]*REDACTED[ \t]*$", open(s_path).read(), re.M):
    rx = r"(client[ \t]+localhost[ \t]*\{[^}]*?^[ \t]*secret[ \t]*=)([^\n]*)$"
    lt = open(os.path.join(live, "clients.conf")).read()
    m = re.search(rx, lt, re.M | re.S)
    if not m or "REDACTED" in m.group(2) or not m.group(2).strip():
        sys.exit("cannot find the secret of `client localhost` in the live clients.conf; "
                 "refusing to install clients.conf (fix by hand, nothing changed)")
    t = re.sub(rx, lambda x: x.group(1) + m.group(2), open(s_path).read(), count=1, flags=re.M | re.S)
    open(s_path, "w").write(t)
    print("  [INFO] kept existing localhost client secret in clients.conf")
for root, _, files in os.walk(staged):
    for f in files:
        for ln in open(os.path.join(root, f), errors="replace"):
            if "REDACTED" in ln and not ln.lstrip().startswith("#"):
                sys.exit("placeholder REDACTED left in %s" % os.path.join(root, f))
PY
}

# The directory login test uses the LDAP library rlm_ldap uses: the bundled package's
# ra-ldapwhoami (OpenSSL, SPEC section 15) when that package is installed, else ldap-utils'.
RA_BUNDLED_LDAPWHOAMI=${RA_BUNDLED_LDAPWHOAMI:-/opt/radius-admin-freeradius/libexec/ra-ldapwhoami}
ldap_bind_tool() {
    if [[ -x $RA_BUNDLED_LDAPWHOAMI ]]; then printf '%s\n' "$RA_BUNDLED_LDAPWHOAMI"; else command -v ldapwhoami; fi
}

ldap_bind_try() { # ldap_bind_try FILE TOOL : one bind with FILE's server/identity/password/CA; prints OK|BADCRED|FAIL|SKIP message
    python3 - "$1" "$RA_RADDB" "$2" <<'PY'
import re, subprocess, sys, os, tempfile
f, raddb, tool = sys.argv[1:4]
t = open(f).read()
def val(key):
    # FreeRADIUS strings: \' inside '...' is a quote (the portal writes passwords that way)
    m = re.search(r"^[ \t]*%s[ \t]*=[ \t]*(?:'((?:\\'|[^'])*)'|\"((?:\\\"|[^\"])*)\"|(\S+))" % key, t, re.M)
    if not m:
        return None
    if m.group(1) is not None:
        return m.group(1).replace("\\'", "'")
    if m.group(2) is not None:
        return m.group(2).replace('\\"', '"')
    return m.group(3)
def path(p):
    return p.replace("${certdir}", os.path.join(raddb, "certs")).replace("${confdir}", raddb)
server, ident, pw = val("server"), val("identity"), val("password")
ca, cadir = val("ca_file"), val("ca_path")
if not (server and ident and pw is not None):
    print("SKIP could not read server/identity/password"); sys.exit(0)
uri = server if "://" in server else "ldaps://" + server
# StartTLS (tls { start_tls = yes }, SPEC section 33): the login must not go out unencrypted
stls = ["-ZZ"] if (val("start_tls") or "").lower() in ("yes", "true", "1") else []
env = dict(os.environ, LDAPTLS_REQCERT="demand")
if ca:
    ca = path(ca)
    if not os.path.exists(ca):
        print("FAIL ca_file %s does not exist" % ca); sys.exit(0)
    env["LDAPTLS_CACERT"] = ca
elif cadir:
    env["LDAPTLS_CACERTDIR"] = path(cadir)
fd, pf = tempfile.mkstemp(); os.write(fd, pw.encode()); os.close(fd)
try:
    r = subprocess.run([tool] + stls + ["-x", "-H", uri, "-D", ident, "-y", pf], capture_output=True, text=True,
                       timeout=20, env=env)
    msg = (r.stdout + r.stderr).strip().replace("\n", " ")[:300]
    if r.returncode != 0 and "Can't contact" in msg:
        # libldap hides the TLS reason; its debug output names it (e.g. "ee key too small")
        d = subprocess.run([tool, "-d", "1"] + stls + ["-x", "-H", uri, "-D", ident, "-y", pf], capture_output=True,
                           text=True, timeout=20, env=env)
        tls = [ln.strip() for ln in (d.stdout + d.stderr).splitlines() if ln.lstrip().startswith("TLS:")]
        if tls:
            msg = (msg + " (" + "; ".join(tls[-2:]) + ")")[:400]
    print(("OK " if r.returncode == 0 else ("BADCRED " if "Invalid credentials" in msg else "FAIL ")) + msg)
except Exception as e:
    print("FAIL %s" % e)
finally:
    os.unlink(pf)
PY
}

ldap_bind_check() { # ldap_bind_check FILE : log in to AD with the identity/password FreeRADIUS will use
    # radiusd -XC never contacts AD, so a wrong bind account or password only shows when
    # FreeRADIUS restarts (rlm_ldap "Invalid credentials", data 52e) -- and then it will not
    # start at all. Test the login before anything is installed.
    local f=$1 tool out rc
    tool=$(ldap_bind_tool || true)
    if [[ -z $tool ]]; then
        warn "ldapwhoami not installed (apt install ldap-utils): AD bind account NOT tested before install"
        return 0
    fi
    out=$(ldap_bind_try "$f" "$tool")
    rc=$?
    case $out in
        OK*) ok "AD bind with the LDAP service account works" ;;
        BADCRED*) die "AD rejects the LDAP bind account/password in mods-available/ldap ($out). FreeRADIUS would not start with it; nothing was changed. Fix identity/password in $RA_RADDB/mods-available/ldap first." ;;
        SKIP*) warn "AD bind not tested: ${out#SKIP }" ;;
        *) warn "AD bind test inconclusive (rc $rc): ${out#FAIL } -- check that FreeRADIUS starts after the next Apply" ;;
    esac
}

fr_package_ldap_check() { # fr_package_ldap_check DEB : before installing the bundled FreeRADIUS package
    # Its rlm_ldap uses OpenSSL, which refuses some directory setups the distribution's GnuTLS
    # libldap accepted (SHA-1-signed or small-key certificates, TLS below 1.2). FreeRADIUS does
    # not start when the LDAP bind fails, so log in with the package's own ra-ldapwhoami first and
    # stop when only the new library fails (SPEC section 15; lesson "LDAP identity overwrite").
    local deb=$1 live=$RA_RADDB/mods-available/ldap x tool new ref reftool
    [[ -r $live ]] || return 0
    ldap_is_off "$live" && return 0
    if (( SKIP_LDAP_CHECK )); then
        warn "directory login with the new FreeRADIUS package NOT tested (--skip-ldap-check)"
        return 0
    fi
    x=$(mktemp -d)
    dpkg-deb --fsys-tarfile "$deb" | tar -x -C "$x" ./opt/radius-admin-freeradius/libexec/ra-ldapwhoami 2>/dev/null || true
    tool=$x/opt/radius-admin-freeradius/libexec/ra-ldapwhoami
    if [[ ! -x $tool ]]; then
        rm -rf "$x"
        return 0
    fi
    new=$(ldap_bind_try "$live" "$tool")
    case $new in
        OK*) ok "the new FreeRADIUS package logs in to the directory (LDAPS through OpenSSL)" ;;
        BADCRED*) rm -rf "$x"
                  die "AD rejects the LDAP bind account/password in mods-available/ldap (${new#BADCRED }). FreeRADIUS would not start with it; nothing was changed. Fix identity/password in $live first." ;;
        SKIP*) warn "directory login with the new FreeRADIUS package not tested: ${new#SKIP }" ;;
        *)
            reftool=$(ldap_bind_tool || true)
            ref=""
            [[ -n $reftool ]] && ref=$(ldap_bind_try "$live" "$reftool")
            if [[ $ref == OK* ]]; then
                rm -rf "$x"
                die "the directory login works with the FreeRADIUS installed now but not with the new package, whose LDAP uses OpenSSL: ${new#FAIL }. Nothing was changed. Usually the domain controller's certificate (SHA-1 signature, RSA below 2048 bits, name not in the certificate) or TLS version (below 1.2) is the cause: check it with openssl s_client (RUNBOOK) and fix the directory side, or run again with --skip-ldap-check to install anyway (FreeRADIUS would then fail its LDAP bind after the next restart)."
            fi
            warn "directory login test inconclusive (new package: ${new#FAIL }; current: ${ref:-no ldapwhoami}) -- check that FreeRADIUS starts after the next restart" ;;
    esac
    rm -rf "$x"
}

# ------------------------------------------------------------------ a new (blank) server
# A new server: FreeRADIUS has never been configured by radius-admin (no policy.d/radius-admin)
# and there is no SQLite database to migrate. The freeradius phase then installs a working,
# default-deny configuration without the site settings an existing server carries over: no
# directory yet, the EAP certificates from the answers or self-signed ones, a new localhost
# secret instead of the stock one, and OCSP only when a responder is configured.
fr_blank() { [[ ! -e $RA_RADDB/policy.d/radius-admin && ! -e $RA_SQLITE_DB ]]; }

access_rules_check() { # access_rules_check COUNT : refuse an empty rule set only while a migration is pending
    (( $1 > 0 )) && return 0
    if [[ -e $RA_SQLITE_DB ]]; then
        die "ui.access_rule is empty and $RA_SQLITE_DB exists -- run the migrate phase first (--phase migrate --confirm-migrate); refusing to install a policy that rejects every EAP user"
    fi
    warn "no access rules yet: every 802.1X user is rejected until you add rules in the portal (Access rules)"
}

# The LDAP module of a server without a directory: no connection at start (pool start = 0, as
# ldap_user), a server name that never resolves, an empty password, and a marker line. Directory
# lookups fail, so EAP-TLS and directory accounts are rejected; local accounts and MAB work.
# Updates keep this state while the live file has the marker (RUNBOOK §13.4).
RA_LDAP_OFF_MARK='radius-admin: directory not configured'
ldap_is_off() { [[ -r $1 ]] && grep -q "^[[:space:]]*#.*$RA_LDAP_OFF_MARK" "$1"; }
ldap_directory_off() { # ldap_directory_off STAGED_LDAP
    python3 - "$1" "$RA_LDAP_OFF_MARK" <<'PY'
import re, sys
p, mark = sys.argv[1:3]
t = open(p).read()
def one(rx, new, what):
    global t
    t, n = re.subn(rx, new, t, count=1, flags=re.M)
    if n != 1:
        sys.exit("%s: %s not found" % (p, what))
one(r"^(ldap[ \t]*\{[^\n]*\n)",
    lambda m: m.group(1) + "\t#  %s. Directory lookups fail (EAP-TLS and\n"
    "\t#  directory accounts are rejected) until server, port, identity, password, base_dn and\n"
    "\t#  tls { ca_file } below are this site's. Then delete the line above and run\n"
    "\t#  install.sh --phase freeradius --restart-freeradius (RUNBOOK section 13.4).\n" % mark,
    "the ldap { section")
one(r"^([ \t]*)password[ \t]*=.*$", r"\1password = ''", "password")
one(r"^([ \t]*)server[ \t]*=(?![ \t]*\$\{).*$", r"\1server = 'ldaps://directory.invalid'", "server")
one(r"^([ \t]*)start[ \t]*=[ \t]*\$\{thread\[pool\]\.start_servers\}[ \t]*$", r"\1start = 0", "pool start")
one(r"^([ \t]*)min[ \t]*=[ \t]*\$\{thread\[pool\]\.min_spare_servers\}[ \t]*$", r"\1min = 0", "pool min")
open(p, "w").write(t)
PY
}

fr_localhost_secret() { # fr_localhost_secret STAGED : a new server does not keep the stock testing123
    local live s
    live=$(python3 - "$RA_RADDB/clients.conf" <<'PY'
import re, sys
try:
    t = open(sys.argv[1]).read()
except OSError:
    sys.exit(0)
m = re.search(r"client[ \t]+localhost[ \t]*\{[^}]*?^[ \t]*secret[ \t]*=[ \t]*([^\n#]*)", t, re.M | re.S)
print(m.group(1).strip().strip("'\"") if m else "")
PY
)
    if [[ -n $live && $live != testing123 && $live != REDACTED ]]; then return 0; fi   # carried over
    s=$(openssl rand -hex 24)
    sed -i "s/^\([[:space:]]*secret[[:space:]]*=[[:space:]]*\)REDACTED[[:space:]]*$/\1$s/" "$1/clients.conf"
    grep -q "$s" "$1/clients.conf" || die "could not set the localhost secret in clients.conf"
    info "new localhost client secret in clients.conf (the stock one is not kept)"
}

fr_eap_ocsp() { # fr_eap_ocsp STAGED_EAP URL|"" : OCSP of a new server (on with a responder URL, else off)
    python3 - "$1" "$2" <<'PY'
import re, sys
p, url = sys.argv[1:3]
t = open(p).read()
m = re.search(r"^([ \t]*)ocsp[ \t]*\{[^\n]*\n(.*?)^\1\}", t, re.M | re.S)
if not m:
    sys.exit("%s: ocsp { } not found" % p)
body = m.group(2)
body, n = re.subn(r"^([ \t]*)enable[ \t]*=.*$", r"\g<1>enable = " + ("yes" if url else "no"), body, count=1, flags=re.M)
if url:
    body, k = re.subn(r"^([ \t]*)url[ \t]*=.*$", lambda x: x.group(1) + 'url = "%s"' % url, body, count=1, flags=re.M)
    n += k - 1
if n != 1:
    sys.exit("%s: enable/url not found in ocsp { }" % p)
open(p, "w").write(t[:m.start(2)] + body + t[m.end(2):])
PY
}

# eap_certs MODE CERT KEY CA NAME : EAP certificates of a new server in certs/site (the paths
# mods-available/eap uses). Kept when all three files exist; "existing" installs the given
# files; "self-signed" makes a throwaway ECDSA P-384 CA and server certificate and destroys the
# CA key, so no client certificate can be issued from it: replace them (RUNBOOK section 13.4).
eap_certs() {
    local mode=$1 cert=$2 key=$3 ca=$4 name=$5 d=$RA_RADDB/certs/site n=0 f tmp
    for f in ca.pem radius.pem radius.key; do [[ -s $d/$f ]] && n=$((n + 1)); done
    if (( n == 3 )); then info "EAP certificates in $d: kept"; return 0; fi
    (( n == 0 )) || { bad "$d has only some of ca.pem, radius.pem and radius.key: complete or remove them"; return 1; }
    install -d -o root -g freerad -m 0750 "$d"
    case $mode in
        existing)
            [[ -r $cert && -r $key && -r $ca ]] || { bad "EAP certificate files not readable: eap_cert '$cert', eap_key '$key', eap_ca '$ca'"; return 1; }
            [[ $(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null | openssl sha256) == "$(openssl pkey -in "$key" -pubout 2>/dev/null | openssl sha256)" ]] \
                || { bad "EAP certificate $cert does not match the key $key"; return 1; }
            openssl x509 -in "$ca" -noout 2>/dev/null || { bad "eap_ca $ca is not a PEM certificate"; return 1; }
            install -o root -g freerad -m 0640 "$cert" "$d/radius.pem"
            install -o root -g freerad -m 0640 "$key" "$d/radius.key"
            install -o root -g freerad -m 0640 "$ca" "$d/ca.pem"
            ok "EAP certificates installed in $d from $cert, $key and $ca" ;;
        self-signed)
            tmp=$(mktemp -d)
            printf 'basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:%s\n' \
                "$name" > "$tmp/ext"
            if ! { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -days 825 \
                       -subj "/CN=radius-admin EAP CA $name" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
                       -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$tmp/ca.key" -out "$tmp/ca.pem" \
                   && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes \
                       -subj "/CN=$name" -keyout "$tmp/radius.key" -out "$tmp/radius.csr" \
                   && openssl x509 -req -in "$tmp/radius.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
                       -sha384 -days 825 -extfile "$tmp/ext" -out "$tmp/radius.pem"; } >/dev/null 2>&1; then
                rm -rf "$tmp"; bad "could not create self-signed EAP certificates"; return 1
            fi
            install -o root -g freerad -m 0640 "$tmp/ca.pem" "$d/ca.pem"
            install -o root -g freerad -m 0640 "$tmp/radius.pem" "$d/radius.pem"
            install -o root -g freerad -m 0640 "$tmp/radius.key" "$d/radius.key"
            shred -u "$tmp/ca.key" 2>/dev/null || rm -f "$tmp/ca.key"
            rm -rf "$tmp"
            warn "self-signed EAP certificates created in $d for $name: EAP-TLS clients cannot sign in until you replace them with your CA's (RUNBOOK section 13.4)" ;;
        *) bad "eap_tls must be self-signed or existing (got '$mode')"; return 1 ;;
    esac
}

install_app_code() {
    local tmp
    tmp=$(mktemp -d "$OPT/.app.XXXXXX")
    cp -r "$SRC/app/radius_admin" "$tmp/radius_admin"
    find "$tmp" -name '__pycache__' -type d -prune -exec rm -rf {} +
    find "$tmp" -type d -exec chmod 0755 {} +
    find "$tmp" -type f -exec chmod 0644 {} +
    chown -R root:root "$tmp"
    "$RA_PYTHON" -m compileall -q "$tmp/radius_admin" >/dev/null || true
    if [[ -d $OPT/app/radius_admin ]] && diff -rq -x __pycache__ "$tmp/radius_admin" "$OPT/app/radius_admin" >/dev/null; then
        rm -rf "$tmp"
        return 1
    fi
    rm -rf "$OPT/app/radius_admin.old"
    if [[ -d $OPT/app/radius_admin ]]; then mv "$OPT/app/radius_admin" "$OPT/app/radius_admin.old"; fi
    mv "$tmp/radius_admin" "$OPT/app/radius_admin"
    rm -rf "$tmp" "$OPT/app/radius_admin.old"
    info "application code installed in $OPT/app"
    return 0
}

install_app_config() {
    if [[ ! -e $ETC/radius-admin.conf ]]; then
        local tmp; tmp=$(mktemp)
        render_app_conf "$HERE/etc/radius-admin.conf.example" "$tmp" "$RA_SERVER_NAME" "$FIPS_MODE" \
            || { rm -f "$tmp"; die "could not render $ETC/radius-admin.conf"; }
        install -o root -g radius-admin -m 0640 "$tmp" "$ETC/radius-admin.conf"
        rm -f "$tmp"
        if [[ $FIPS_MODE == on ]]; then info "created $ETC/radius-admin.conf (FIPS mode)"; else info "created $ETC/radius-admin.conf"; fi
    else
        # an update keeps every live setting, require_fips included (rule 10)
        chown root:radius-admin "$ETC/radius-admin.conf"; chmod 0640 "$ETC/radius-admin.conf"
    fi
}

# fr_install_staged WORK : install the staged FreeRADIUS files into $RA_RADDB and set the enabled
# modules and virtual servers (freeradius phase, step 4)
fr_install_staged() {
    local work=$1 f rel dst m
    while IFS= read -r -d '' f; do
        rel=${f#"$work"/}
        dst=$RA_RADDB/$rel
        install -d -o root -g freerad -m 0750 "$(dirname "$dst")"
        if [[ -e $dst ]]; then
            # keep existing ownership/mode of files we replace
            install -o "$(stat -c %u "$dst")" -g "$(stat -c %g "$dst")" -m "$(stat -c %a "$dst")" "$f" "$dst"
        else
            install -o root -g freerad -m 0640 "$f" "$dst"
        fi
    done < <(find "$work" -type f -print0)
    for rel in policy.d/radius-admin radius-admin-clients.conf; do
        chown root:freerad "$RA_RADDB/$rel"; chmod 0640 "$RA_RADDB/$rel"
    done
    ok "installed FreeRADIUS configuration files"

    while read -r m; do
        m=${m%%#*}; m=${m//[[:space:]]/}
        [[ -z $m ]] && continue
        [[ $m =~ ^[A-Za-z0-9_.-]+$ ]] || { warn "ignoring odd module name '$m'"; continue; }
        if [[ -L $RA_RADDB/mods-enabled/$m ]]; then rm -f "$RA_RADDB/mods-enabled/$m"; info "disabled module $m"; fi
    done < "$SRC/freeradius/modules-to-disable.txt"
    if [[ -L $RA_RADDB/sites-enabled/inner-tunnel ]]; then
        rm -f "$RA_RADDB/sites-enabled/inner-tunnel"; info "removed sites-enabled/inner-tunnel"
    fi
    [[ -L $RA_RADDB/mods-enabled/sql ]] || ln -s ../mods-available/sql "$RA_RADDB/mods-enabled/sql"
    # the policy looks up directory groups with ldap and ldap_user (a stock raddb leaves it off)
    [[ -L $RA_RADDB/mods-enabled/ldap ]] || ln -s ../mods-available/ldap "$RA_RADDB/mods-enabled/ldap"
    # the virtual servers behind EAP-TTLS and PEAP (802.1X with a username and password);
    # PEAP's EAP-MSCHAPv2 needs the mschap module (earlier releases disabled it)
    [[ -L $RA_RADDB/sites-enabled/radius-admin-inner ]] \
        || ln -s ../sites-available/radius-admin-inner "$RA_RADDB/sites-enabled/radius-admin-inner"
    [[ -L $RA_RADDB/sites-enabled/radius-admin-peap ]] \
        || ln -s ../sites-available/radius-admin-peap "$RA_RADDB/sites-enabled/radius-admin-peap"
    # the password check of device admin logins that need a second factor (SPEC section 29);
    # it only receives requests while a Duo provider is enabled (listener in the clients file)
    [[ -L $RA_RADDB/sites-enabled/radius-admin-mfa-primary ]] \
        || ln -s ../sites-available/radius-admin-mfa-primary "$RA_RADDB/sites-enabled/radius-admin-mfa-primary"
    [[ -L $RA_RADDB/mods-enabled/mschap ]] || ln -s ../mods-available/mschap "$RA_RADDB/mods-enabled/mschap"
    if [[ -d $RA_RADDB/policy.d ]]; then chmod o-w "$RA_RADDB/policy.d"; fi
    raise_max_request_time "$RA_RADDB/radiusd.conf"
}

phase_freeradius() {
    hdr "Phase freeradius"
    detect_fr
    info "service $FR_SVC, binary $RADIUSD"
    local lib; lib=$(detect_fr_libdir "$RADIUSD" || true)
    [[ -n $lib && -e $lib/rlm_sql_postgresql.so ]] || die "rlm_sql_postgresql.so not found in ${lib:-<unknown libdir>}; rebuild FreeRADIUS with libpq-dev (RUNBOOK 'Prerequisites')"
    psql_su -d radius -At -c 'SELECT 1 FROM ui.access_rule LIMIT 1' >/dev/null 2>&1 \
        || die "database radius not initialised (run --phase postgres)"
    local nrules; nrules=$(psql_su -d radius -At -c 'SELECT count(*) FROM ui.access_rule')
    access_rules_check "$nrules"
    local blank=0
    if fr_blank; then
        blank=1
        info "new server: FreeRADIUS is configured from scratch (no directory yet; EAP certificates from the answers or self-signed)"
    fi

    # 1. full backup of the current configuration (this tarball IS the rollback)
    local tarball=$RA_BACKUP_DIR/freeradius-$TS.tar.gz
    tar -C / --numeric-owner -czpf "$tarball" "${RA_RADDB#/}"
    chmod 0600 "$tarball"
    ok "backup $tarball ($(du -h "$tarball" | cut -f1))"

    # 2. build the candidate files in a staging copy and carry over live secrets
    local work; work=$(mktemp -d /tmp/radius-admin-fr.XXXXXX)
    trap 'rm -rf "$work"' RETURN
    (cd "$SRC/freeradius" && find . -type f ! -path './diffs/*' ! -name 'modules-to-disable.txt' -print0 \
        | xargs -0 -I{} install -D -m 0600 {} "$work/{}")
    if (( blank )) || ldap_is_off "$RA_RADDB/mods-available/ldap"; then
        ldap_directory_off "$work/mods-available/ldap" || die "could not prepare mods-available/ldap; nothing changed"
    fi
    if (( blank )); then
        fr_localhost_secret "$work"
        fr_eap_ocsp "$work/mods-available/eap" "$( (( OCSP_ON )) && printf '%s' "$RA_OCSP_URL")" \
            || die "could not set OCSP in mods-available/eap; nothing changed"
    fi
    carry_over_secrets "$work" || die "could not carry over secrets; nothing changed"
    if ldap_is_off "$work/mods-available/ldap"; then
        warn "no directory configured: EAP-TLS and directory accounts are rejected until mods-available/ldap is set up (RUNBOOK section 13.4)"
    else
        ldap_bind_check "$work/mods-available/ldap"
    fi

    # 3. render policy + clients from the database (as the app would)
    install_app_code || true
    install_app_config
    local rdir; rdir=$(mktemp -d "$STAGING/.render.XXXXXX")
    chown radius-admin:radius-admin "$rdir"
    if ! app_env "$RA_PYTHON" -m radius_admin.cli render --out-dir "$rdir"; then
        rm -rf "$rdir"
        die "radius_admin.cli render failed; nothing in $RA_RADDB changed"
    fi
    [[ -s $rdir/policy && -s $rdir/clients ]] || { rm -rf "$rdir"; die "render produced no files"; }
    install -D -m 0600 "$rdir/policy" "$work/policy.d/radius-admin"
    install -D -m 0600 "$rdir/clients" "$work/radius-admin-clients.conf"
    # keep them as the app's staged state so the UI starts with "nothing pending" diffs
    install -o radius-admin -g radius-admin -m 0600 "$rdir/policy" "$STAGING/policy"
    install -o radius-admin -g radius-admin -m 0600 "$rdir/clients" "$STAGING/clients"
    rm -rf "$rdir"

    # 4. install (a new server first gets its EAP certificates; the tarball above removes them again)
    if (( blank )); then
        eap_certs "${ANS[eap_tls]:-${SITE[eap_tls]:-self-signed}}" "${ANS[eap_cert]:-${SITE[eap_cert]:-}}" \
            "${ANS[eap_key]:-${SITE[eap_key]:-}}" "${ANS[eap_ca]:-${SITE[eap_ca]:-}}" "$RA_SERVER_NAME" \
            || die "EAP certificates not installed; nothing else in $RA_RADDB changed"
    fi
    fr_install_staged "$work"

    # 5. validate; on failure restore the tarball (the running daemon is untouched)
    if fr_check "$RA_RADDB"; then
        ok "radiusd -XC: configuration appears to be OK"
    else
        bad "radiusd -XC failed; restoring $tarball"
        restore_raddb "$tarball"
        die "freeradius phase failed; previous configuration restored (service was not restarted)"
    fi
    if ! systemctl is-enabled --quiet "$FR_SVC.service"; then
        systemctl enable --quiet "$FR_SVC.service"; info "enabled $FR_SVC.service"
    fi
    if (( RESTART_FR )); then
        if fr_restart; then
            ok "$FR_SVC restarted and listening on UDP 1812"
        else
            bad "$FR_SVC did not come up; restoring $tarball"
            restore_raddb "$tarball"
            systemctl restart "$FR_SVC.service" || true
            die "restart failed; previous configuration restored and restarted"
        fi
    else
        warn "FreeRADIUS NOT restarted (running daemon still uses the old config). Restart in the maintenance window: systemctl restart $FR_SVC  (or re-run with --restart-freeradius)"
    fi
    say "  Rollback for this change: sudo $HERE/rollback.sh --tarball $tarball"
}

restore_raddb() {
    local tarball=$1 keep
    keep="$RA_RADDB.failed-$TS"
    mv "$RA_RADDB" "$keep"; chmod 0700 "$keep"
    tar -C / --numeric-owner -xzpf "$tarball"
    info "restored $RA_RADDB (failed tree kept at $keep, mode 0700)"
}

phase_app() {
    hdr "Phase app"
    detect_fr
    install_app_code || ok "application code unchanged"
    install -d -o root -g root -m 0755 "$OPT/docs"
    for f in README.md LICENSE LICENSING.md docs/RUNBOOK.md docs/SECURITY.md; do
        if [[ -f $SRC/$f ]]; then install -m 0644 "$SRC/$f" "$OPT/docs/$(basename "$f")"; fi
    done
    install_app_config
    put "$SRC/helper/radius-admin-helper" "$HELPER_BIN" root:root 0755 || true
    put "$HERE/update-install.sh" "$UPDATE_BIN" root:root 0755 || true
    put "$HERE/integration-install.sh" "$INTEGRATION_BIN" root:root 0755 || true
    # second-factor providers (SPEC section 29): the catalog (signed in release bundles) and
    # the provider installers, root-owned; the root helper reads nothing else about them
    install -d -o root -g root -m 0755 "$OPT/integrations"
    local f rel
    while IFS= read -r -d '' f; do
        rel=${f#"$SRC"/integrations/}
        install -d -o root -g root -m 0755 "$OPT/integrations/$(dirname "$rel")"
        if [[ $f == *.sh ]]; then put "$f" "$OPT/integrations/$rel" root:root 0755 || true
        else put "$f" "$OPT/integrations/$rel" root:root 0644 || true; fi
    done < <(find "$SRC/integrations" -type f -print0 2>/dev/null)
    if [[ ! -s $SRC/integrations/catalog.json.sig ]]; then
        rm -f "$OPT/integrations/catalog.json.sig"
        info "no signed integrations catalog (not a release bundle): provider builds need an entered SHA-256"
    fi
    # updates (SPEC section 16): the public key every downloaded build must be signed with,
    # and which build this is
    if [[ -s $SRC/deploy/keys/update-signing.pem ]]; then
        install -d -o root -g root -m 0755 "$(dirname "$UPDATE_KEY")"
        put "$SRC/deploy/keys/update-signing.pem" "$UPDATE_KEY" root:root 0644 || true
    else
        warn "this release has no deploy/keys/update-signing.pem: updates from the portal stay off"
    fi
    local build; build=$(mktemp)
    if [[ -s $SRC/BUILD.json ]]; then
        cp "$SRC/BUILD.json" "$build"
    else   # a checkout, not a release bundle
        printf '{"version": "%s", "channel": "local", "commit": "%s", "built": ""}\n' \
            "$(tr -d '[:space:]' < "$SRC/VERSION" 2>/dev/null)" \
            "$(git -C "$SRC" rev-parse HEAD 2>/dev/null || true)" > "$build"
    fi
    put "$build" "$OPT/BUILD.json" root:root 0644 || true
    rm -f "$build"

    # helper.conf (root:root 0644): detected service name / radiusd path
    local hc=$ETC/helper.conf tmp
    tmp=$(mktemp)
    sed -e "s#^service = .*#service = $FR_SVC#" -e "s#^radiusd = .*#radiusd = $RADIUSD#" \
        -e "s#^raddb = .*#raddb = $RA_RADDB#" "$HERE/etc/helper.conf.example" > "$tmp"
    if [[ -e $hc ]]; then
        if ! cmp -s "$tmp" "$hc"; then
            local cur_s cur_r
            cur_s=$(sed -n 's/^service *= *//p' "$hc"); cur_r=$(sed -n 's/^radiusd *= *//p' "$hc")
            if [[ $cur_s != "$FR_SVC" || $cur_r != "$RADIUSD" ]]; then
                warn "$hc has service=$cur_s radiusd=$cur_r but detection found $FR_SVC / $RADIUSD (kept; edit by hand if wrong)"
            else
                info "$hc differs from the template (kept; local edits)"
            fi
        fi
        chown root:root "$hc"; chmod 0644 "$hc"
    else
        install -o root -g root -m 0644 "$tmp" "$hc"; info "created $hc"
    fi
    rm -f "$tmp"

    local u reload=0
    for u in radius-admin.service radius-admin-helper.socket radius-admin-helper@.service \
             radius-admin-update-check.service radius-admin-update-check.timer \
             radius-admin-update-install@.service radius-admin-integration-install@.service \
             radius-admin-integration-fetch@.service radius-admin-integration-remove@.service; do
        if put "$HERE/systemd/$u" "/etc/systemd/system/$u" root:root 0644; then reload=1; fi
    done
    if put "$HERE/firewall/radius-admin-firewall.service" /etc/systemd/system/radius-admin-firewall.service root:root 0644; then reload=1; fi
    # SNMP monitor: network access only to the switch networks. Without answers (updates)
    # keep what the installed unit allows; the admin net is only the first-install default.
    local snmpu nets; snmpu=$(mktemp)
    nets=${SWITCH_NETS:-$(live_switch_nets || true)}
    nets=${nets:-${SITE[switch_nets]:-}}
    nets=${nets:-$RA_ADMIN_NET}
    render_snmp_unit "$HERE/systemd/radius-admin-snmp.service" "$snmpu" "$nets" \
        || { rm -f "$snmpu"; die "cannot render radius-admin-snmp.service"; }
    info "monitor (SNMP, CoA) may reach: $nets"
    if grep -v '^[[:space:]]*#' "$snmpu" | grep -qE '@[A-Z_]+@'; then rm -f "$snmpu"; die "unrendered placeholder in radius-admin-snmp.service"; fi
    if put "$snmpu" /etc/systemd/system/radius-admin-snmp.service root:root 0644; then reload=1; fi
    rm -f "$snmpu"
    if (( reload )); then systemctl daemon-reload; fi
    if command -v rsyslogd >/dev/null 2>&1; then
        if put "$HERE/rsyslog/30-radius-admin.conf" /etc/rsyslog.d/30-radius-admin.conf root:root 0644; then
            systemctl restart rsyslog
        fi
        put "$HERE/logrotate/radius-admin" /etc/logrotate.d/radius-admin root:root 0644 || true
    else
        warn "rsyslog not installed: logs remain in the journal only (journalctl -t radius-admin -t radius-admin-helper)"
    fi

    systemctl enable --now radius-admin-helper.socket >/dev/null
    systemctl enable --now radius-admin-update-check.timer >/dev/null
    if ! command -v snmpget >/dev/null 2>&1; then
        warn "Net-SNMP tools missing (apt install snmp): switch monitoring will report errors"
    fi
    # Disconnect / re-authenticate use radclient from the FreeRADIUS build (SPEC section 13)
    local rc_found="" d
    for d in /opt/radius-admin-freeradius/bin /usr/local/bin /usr/bin /usr/local/sbin /usr/sbin /opt/freeradius/bin "$(dirname "$RADIUSD")" \
             "$(dirname "$(dirname "$RADIUSD")")/bin"; do
        if [[ -x $d/radclient ]]; then rc_found=$d/radclient; break; fi
    done
    if [[ -n $rc_found ]]; then
        ok "radclient found: $rc_found (disconnect / re-authenticate available)"
        if [[ $rc_found != /opt/radius-admin-freeradius/bin/radclient && $rc_found != /usr/local/bin/radclient && $rc_found != /usr/bin/radclient && \
              $rc_found != /usr/local/sbin/radclient && $rc_found != /usr/sbin/radclient && \
              $rc_found != /opt/freeradius/bin/radclient ]] && ! grep -q '^radclient *=' "$ETC/radius-admin.conf"; then
            warn "radclient is not in a standard path: add 'radclient = $rc_found' to $ETC/radius-admin.conf [app]"
        fi
    else
        warn "radclient not found: session disconnect / re-authenticate will be unavailable (install it with the FreeRADIUS build)"
    fi
    if [[ ! -s /usr/share/ieee-data/oui.csv ]]; then
        warn "ieee-data missing (apt install ieee-data): MAC vendor names will not be shown"
    fi
    systemctl enable radius-admin-snmp.service >/dev/null
    systemctl restart radius-admin-snmp.service
    if systemctl is-active --quiet radius-admin-snmp.service; then
        ok "radius-admin-snmp.service running (alerts, session actions; switch polling once enabled in the UI)"
    else
        journalctl -u radius-admin-snmp.service -n 20 --no-pager >&2 || true
        warn "radius-admin-snmp.service is not running (the web UI is unaffected)"
    fi
    systemctl enable radius-admin.service >/dev/null
    systemctl restart radius-admin.service
    for _ in $(seq 1 20); do [[ -S /run/radius-admin/app.sock ]] && break; sleep 1; done
    if systemctl is-active --quiet radius-admin.service && [[ -S /run/radius-admin/app.sock ]]; then
        ok "radius-admin.service running ($(stat -c '%A %U:%G' /run/radius-admin/app.sock) app.sock)"
    else
        journalctl -u radius-admin.service -n 30 --no-pager >&2 || true
        die "radius-admin.service failed to start"
    fi
    local code
    # Test as www-data: that is who nginx connects as, so this proves the socket
    # permissions as well as the app.
    code=$(runuser -u www-data -- curl -s -o /dev/null -w '%{http_code}' --unix-socket /run/radius-admin/app.sock \
        -H "Host: $RA_SERVER_NAME" -H 'X-Real-IP: 127.0.0.1' "http://$RA_SERVER_NAME/login" || true)
    if [[ $code =~ ^(200|302|303)$ ]]; then
        ok "app answers /login for www-data (HTTP $code)"
    else
        die "www-data (nginx) cannot reach the app: HTTP $code -- check: ls -ld /run/radius-admin; sudo ls -l /run/radius-admin; id www-data"
    fi
    local st
    st=$(printf '{"action":"status"}\n' | runuser -u radius-admin -- "$RA_PYTHON" -c '
import socket,sys
s=socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect("/run/radius-admin-helper.sock")
s.sendall(sys.stdin.buffer.read()); print(s.recv(65536).decode().strip())' 2>&1 || true)
    if [[ $st == *'"ok":true'* ]]; then ok "helper reachable by radius-admin: $st"; else warn "helper status failed: $st"; fi
    # RADIUS client shared secrets are sealed with the data key at rest (SPEC section 3.2): seal the
    # plain ones (an upgrade, a rollback that wrote them back, a migration from SQLite)
    local sealed
    sealed=$(app_env "$RA_PYTHON" -m radius_admin.cli seal-client-secrets 2>&1) \
        || die "sealing the RADIUS client shared secrets failed: $sealed"
    ok "$sealed"
    # what an older release left in the staging directory: its last staged files (plain) and its
    # applied copies (plain until this release seals them)
    sealed=$(app_env "$RA_PYTHON" -m radius_admin.cli seal-staging 2>&1) \
        || die "cleaning the staging directory failed: $sealed"
    ok "staging directory: $sealed"
}

need_admin_net() {
    [[ ${SETTING_SRC[admin_net]} != default ]] \
        || die "management subnet unknown (no answers, no $RA_SITE_YAML, no installed nginx site): run install.sh --interactive (on a terminal), or give --answers FILE or --admin-net CIDR"
    info "management subnet $RA_ADMIN_NET (${SETTING_SRC[admin_net]})"
}

phase_nginx() {
    hdr "Phase nginx"
    need_admin_net
    local ip=${LISTEN_IP:-$(detect_vlan_ip "$RA_ADMIN_NET" || true)}
    [[ -n $ip ]] || die "no address in $RA_ADMIN_NET found; pass --listen-ip"
    local res=${RESOLVER:-$(detect_resolvers || true)}
    [[ -n $res ]] || die "no DNS resolver detected; pass --resolver \"IP [IP]\""
    local key=$ETC/tls/server.key crt=$ETC/tls/server.crt
    [[ -s $key ]] || die "$key missing: run deploy/make-csr.sh, have pki.example.net issue the certificate"
    [[ -s $crt ]] || die "$crt missing: install the issued certificate (leaf first, then the site intermediate) at $crt"
    chown root:root "$key" "$crt"; chmod 0600 "$key"; chmod 0644 "$crt"
    [[ $(openssl x509 -in "$crt" -noout -pubkey | openssl sha256) == "$(openssl pkey -in "$key" -pubout | openssl sha256)" ]] \
        || die "$crt does not match $key"
    openssl x509 -in "$crt" -noout -ext subjectAltName 2>/dev/null | grep -q "DNS:$RA_SERVER_NAME" \
        || die "$crt has no subjectAltName DNS:$RA_SERVER_NAME"
    openssl x509 -in "$crt" -noout -checkend 2592000 >/dev/null || warn "$crt expires within 30 days"
    local ca=$RA_RADDB/certs/site/ca.pem
    [[ -s $ca ]] || die "$ca missing (site CA bundle for client certificates)"
    put "$ca" "$ETC/tls/client-ca.pem" root:root 0644 || true
    if [[ $(openssl x509 -in "$crt" -noout -subject) == "subject=$(openssl x509 -in "$crt" -noout -issuer | sed 's/^issuer=//')" ]]; then
        info "the portal certificate is self-signed: replace it in the console (Certificates) or as $crt"
    elif ! openssl verify -CAfile "$ETC/tls/client-ca.pem" -untrusted "$crt" "$crt" >/dev/null 2>&1; then
        warn "server certificate does not verify against the site CA bundle (wrong issuer or missing intermediate in server.crt?)"
    fi
    if (( OCSP_ON )); then
        getent hosts "$RA_OCSP_HOST" >/dev/null || die "$RA_OCSP_HOST does not resolve; nginx would refuse ssl_ocsp_responder"
    else
        info "no OCSP responder configured: portal client certificates are not checked for revocation"
    fi

    # nginx resolves the OCSP responder when it starts; start after the network and retry
    # on failure, so a short DNS outage at boot or during an apt upgrade does not leave it down
    install -d -m 0755 /etc/systemd/system/nginx.service.d
    if put "$HERE/systemd/nginx.service.d/radius-admin.conf" /etc/systemd/system/nginx.service.d/radius-admin.conf root:root 0644; then
        systemctl daemon-reload
    fi

    local tmp ocsp=""; tmp=$(mktemp)
    (( OCSP_ON )) && ocsp=$RA_OCSP_URL
    render_nginx_site "$HERE/nginx/radius-admin.conf" "$tmp" "$ip" "$RA_SERVER_NAME" "$RA_ADMIN_NET" "$res" "$ocsp"
    if grep -v '^[[:space:]]*#' "$tmp" | grep -qE '@[A-Z_]+@'; then
        die "unrendered placeholder in nginx config: $(grep -v '^[[:space:]]*#' "$tmp" | grep -oE '@[A-Z_]+@' | sort -u | tr '\n' ' ')"
    fi
    local site=/etc/nginx/sites-available/radius-admin old=""
    if [[ -e $site ]]; then old=$(mktemp); cp -p "$site" "$old"; fi
    put "$tmp" "$site" root:root 0644 || true
    rm -f "$tmp"
    ln -sfn "$site" /etc/nginx/sites-enabled/radius-admin
    if [[ -L /etc/nginx/sites-enabled/default ]]; then rm -f /etc/nginx/sites-enabled/default; info "disabled nginx default site (port 80)"; fi
    if ! nginx -t 2>&1 | sed 's/^/    | /'; then :; fi
    if nginx -t >/dev/null 2>&1; then
        systemctl enable nginx >/dev/null 2>&1 || true
        systemctl reload-or-restart nginx
        ok "nginx serving https://$RA_SERVER_NAME on $ip:443 (resolver $res)"
        ans_record "$RA_SITE_YAML" server_name "$RA_SERVER_NAME" admin_net "$RA_ADMIN_NET" listen_ip "$ip" resolver "$res"
        if [[ -n $old ]]; then rm -f "$old"; fi
    else
        if [[ -n $old ]]; then cp -p "$old" "$site"; rm -f "$old"; else rm -f /etc/nginx/sites-enabled/radius-admin; fi
        die "nginx -t failed; previous site restored"
    fi
    if ss -H -ltn | awk '{print $4}' | grep -qE '(^|[^0-9])(0\.0\.0\.0|\*|\[::\]):80$'; then
        warn "something still listens on TCP port 80 (another nginx site?)"
    fi
}

phase_firewall() {
    hdr "Phase firewall"
    need_admin_net
    local ip=${LISTEN_IP:-$(detect_vlan_ip "$RA_ADMIN_NET" || true)}
    [[ -n $ip ]] || die "no address in $RA_ADMIN_NET found; pass --listen-ip"
    local fw; fw=$(detect_firewall)
    info "active host firewall: $fw"
    local tmp; tmp=$(mktemp)
    sed -e "s#@LISTEN_IP@#$ip#g" -e "s#@ADMIN_NET@#$RA_ADMIN_NET#g" "$HERE/firewall/radius-admin.nft" > "$tmp"
    nft -c -f "$tmp" || die "nft rejected the generated rules"
    put "$tmp" "$ETC/firewall.nft" root:root 0644 || true
    rm -f "$tmp"
    if put "$HERE/firewall/radius-admin-firewall.service" /etc/systemd/system/radius-admin-firewall.service root:root 0644; then
        systemctl daemon-reload
    fi
    systemctl enable radius-admin-firewall.service >/dev/null
    systemctl restart radius-admin-firewall.service
    ok "nftables table inet radius_admin: TCP 443 on $ip only from $RA_ADMIN_NET"
    ans_record "$RA_SITE_YAML" admin_net "$RA_ADMIN_NET" listen_ip "$ip"
    case $fw in
        ufw)
            if ! ufw status | grep -qE "^$ip 443/tcp +ALLOW +$RA_ADMIN_NET"; then
                ufw allow proto tcp from "$RA_ADMIN_NET" to "$ip" port 443 comment 'radius-admin UI' >/dev/null
                info "ufw: allowed 443/tcp from $RA_ADMIN_NET to $ip"
            fi
            if ufw status | grep -qE '^(80|80/tcp) +ALLOW'; then warn "ufw allows port 80 -- not needed by radius-admin"; fi
            ;;
        nftables)
            if nft list ruleset | grep -A3 'hook input' | grep -q 'policy drop' ; then
                warn "an nftables input chain with policy drop exists (/etc/nftables.conf). Add there: tcp dport 443 ip saddr $RA_ADMIN_NET ip daddr $ip accept"
            fi
            ;;
        iptables)
            warn "legacy iptables rules present; make sure they allow tcp/443 from $RA_ADMIN_NET (the radius_admin nft table enforces the restriction)"
            ;;
        none)
            info "no other firewall active: radius_admin table is the only filter (RADIUS/SSH unaffected)"
            ;;
    esac
}

phase_site() {
    hdr "Phase site"
    if (( ! USE_ANSWERS )); then
        info "no answers given (--answers / --interactive): site.yaml and certificate unchanged"
        return 0
    fi
    install -d -o root -g root -m 0755 "$ETC"
    install -d -o root -g root -m 0700 "$ETC/tls"
    local tmp; tmp=$(mktemp)
    ans_print > "$tmp"
    put "$tmp" "$ETC/site.yaml" root:root 0640 || true
    rm -f "$tmp"
    local key=$ETC/tls/server.key crt=$ETC/tls/server.crt
    case ${ANS[tls]} in
        self-signed)
            if [[ -s $key && -s $crt ]]; then
                info "portal certificate exists ($crt): kept"
            else
                # ECDSA P-384 / SHA-384: FIPS-approved; replace it later with one from your CA
                openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -days 825 \
                    -subj "/CN=$RA_SERVER_NAME" -addext "subjectAltName=DNS:$RA_SERVER_NAME,IP:$LISTEN_IP" \
                    -addext "extendedKeyUsage=serverAuth" -keyout "$key" -out "$crt" 2>/dev/null \
                    || die "could not create a self-signed certificate"
                chmod 0600 "$key"; chmod 0644 "$crt"
                warn "self-signed portal certificate created for $RA_SERVER_NAME: browsers will warn until you replace it"
            fi ;;
        csr)
            if [[ -s $crt ]]; then
                info "portal certificate exists ($crt): kept"
            else
                "$HERE/make-csr.sh" --name "$RA_SERVER_NAME" --ip "$LISTEN_IP" --dir "$ETC/tls"
                CSR_PENDING=1
            fi ;;
        existing)
            put "${ANS[tls_cert]}" "$crt" root:root 0644 || true
            put "${ANS[tls_key]}" "$key" root:root 0600 || true ;;
    esac
    ok "site settings in $ETC/site.yaml"
}

phase_bootstrap() {
    hdr "Bootstrap: first administrator"
    if (( USE_ANSWERS )) && [[ -n ${ANS[admin_username]:-} ]]; then
        local out
        if out=$(app_env python3 -m radius_admin.cli create-admin --username "${ANS[admin_username]}" --role admin 2>&1); then
            printf '%s\n' "$out" | sed 's/^/    /'
            say "  Browse from a host in $RA_ADMIN_NET to https://$RA_SERVER_NAME/ , sign in with this"
            say "  one-time password, choose your own and set up two-factor authentication."
            say "  The setup checklist on the dashboard lists what to configure next."
            return 0
        elif grep -q "already exists" <<<"$out"; then
            info "administrator ${ANS[admin_username]} already exists: unchanged"
            return 0
        fi
        printf '%s\n' "$out" | sed 's/^/    | /' >&2
        die "could not create administrator ${ANS[admin_username]}"
    fi
    cat <<EOF
  Create the first UI administrator (prints a one-time temporary password):

    sudo -u radius-admin env RADIUS_ADMIN_CONFIG=$ETC/radius-admin.conf PYTHONPATH=$OPT/app \\
        python3 -m radius_admin.cli create-admin --username <name> --role admin

  Then browse from a host in $RA_ADMIN_NET to https://$RA_SERVER_NAME/ , acknowledge the
  banner, sign in, change the password and enrol TOTP (or a client certificate).

  Other checks:
EOF
    if [[ $FIPS_MODE == on ]]; then
        say "    sudo -u radius-admin env RADIUS_ADMIN_CONFIG=$ETC/radius-admin.conf PYTHONPATH=$OPT/app python3 -m radius_admin.cli check-fips"
    fi
    say "    sudo -u radius-admin env RADIUS_ADMIN_CONFIG=$ETC/radius-admin.conf PYTHONPATH=$OPT/app python3 -m radius_admin.cli verify-audit"
}

# ------------------------------------------------------------------------------ main

say "${C_BLD}radius-admin installer${C_OFF} -- phases: ${PHASES[*]}"
if want freeradius || want migrate; then
    say "This changes the FreeRADIUS configuration/database. Use a maintenance window."
    confirm "Continue?" || die "aborted"
fi
for p in "${ALL_PHASES[@]}"; do
    want "$p" || continue
    case $p in
        preflight) phase_preflight ;;
        packages) phase_packages ;;
        nginx-update) phase_nginx_update ;;
        fr-package) phase_fr_package ;;
        users) phase_users ;;
        postgres) phase_postgres ;;
        migrate) phase_migrate ;;
        freeradius) phase_freeradius ;;
        app) phase_app ;;
        site) phase_site
              if (( CSR_PENDING )); then
                  hdr "Waiting for the portal certificate"
                  say "  Submit $ETC/tls/server.csr to your CA, install the issued certificate (leaf first,"
                  say "  then intermediates) as $ETC/tls/server.crt, then continue with:"
                  say "    sudo $0 --answers $ETC/site.yaml --from nginx"
                  exit 0
              fi ;;
        nginx) phase_nginx ;;
        firewall) phase_firewall ;;
        bootstrap) phase_bootstrap ;;
    esac
done
hdr "Done"
if (( WARNINGS > 0 )); then say "  $WARNINGS warning(s) above -- review them."; fi
say "  radius-admin is source available under the Business Source License 1.1 ($OPT/docs/LICENSING.md)."
say "  Free for personal use and organizations with fewer than 50 people; record your case under"
say "  Settings -> License. Nothing is locked either way."
exit 0
