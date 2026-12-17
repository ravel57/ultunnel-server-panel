#!/usr/bin/env bash
# Installs (or upgrades) this panel on a Debian/Ubuntu server from the archive
# build-debian.sh produced, as an INDEPENDENT instance that runs beside an
# existing 3x-ui / x-ui panel without touching it:
#
#   what         this instance            an existing x-ui
#   command      ul-ui                    x-ui
#   service      ul-ui.service            x-ui.service
#   files        /usr/local/ul-ui         /usr/local/x-ui
#   database     /etc/ul-ui               /etc/x-ui
#   logs         /var/log/ul-ui           /var/log/x-ui
#   Xray API     62790 (loopback)         62789
#   Xray metrics 11112 (loopback)         11111
#   subscription own random port          2096
#
#   sudo ./install-debian.sh                          # uses x-ui-linux-<arch>.tar.gz next to this script, in ../release or in the current dir
#   sudo ./install-debian.sh /path/to/x-ui-linux-amd64.tar.gz
#
# Optional environment (unattended installs, fresh instance only):
#   XUI_USERNAME, XUI_PASSWORD, XUI_PORT, XUI_WEB_BASE_PATH   panel login and address (random if unset)
#   XUI_API_PORT, XUI_METRICS_PORT, XUI_SUB_PORT              loopback Xray ports / subscription port
#   UL_NAME                                                   instance name (default ul-ui)
#   XUI_ENABLE_FAIL2BAN=true                                  see the note at the end; off by default
# Upgrading keeps the database, credentials, ports and path.
set -Eeuo pipefail

red=$'\033[0;31m'
green=$'\033[0;32m'
yellow=$'\033[0;33m'
plain=$'\033[0m'

die() {
    echo "${red}error:${plain} $*" >&2
    exit 1
}
info() { echo "${green}==>${plain} $*"; }
warn() { echo "${yellow}warning:${plain} $*" >&2; }

INST="${UL_NAME:-ul-ui}"
[[ "$INST" =~ ^[a-z][a-z0-9-]*$ ]] || die "UL_NAME must be lowercase letters, digits and '-'"
[[ "$INST" != "x-ui" && "$INST" != "3x-ui" ]] || die "'$INST' is the name of the original panel; choose another UL_NAME"

xui_folder="/usr/local/$INST"
db_folder="/etc/$INST"
log_folder="/var/log/$INST"
env_file="/etc/default/$INST"
xui_service="/etc/systemd/system"
cli="/usr/bin/$INST"

[[ $EUID -eq 0 ]] || die "run this script as root (sudo ./install-debian.sh)"

# --- platform checks --------------------------------------------------------
[[ -r /etc/os-release ]] || die "cannot read /etc/os-release"
# shellcheck disable=SC1091
. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in
    *" debian "* | *" ubuntu "*) ;;
    *) die "this installer is for Debian/Ubuntu; found '${PRETTY_NAME:-unknown}'" ;;
esac
[[ -d /run/systemd/system ]] || die "systemd is required but is not running on this host"

case "$(uname -m)" in
    x86_64 | amd64) ARCH="amd64" ;;
    aarch64 | arm64) ARCH="arm64" ;;
    *) die "unsupported CPU architecture: $(uname -m) (amd64 and arm64 only)" ;;
esac

if [[ -d /usr/local/x-ui || -f /etc/systemd/system/x-ui.service ]]; then
    info "An existing x-ui panel was found; it will not be touched"
fi

# --- locate and verify the archive -----------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARCHIVE="${1:-}"
if [[ -z "$ARCHIVE" ]]; then
    for candidate in "$SCRIPT_DIR/x-ui-linux-${ARCH}.tar.gz" "$SCRIPT_DIR/../release/x-ui-linux-${ARCH}.tar.gz" "$PWD/x-ui-linux-${ARCH}.tar.gz"; do
        if [[ -f "$candidate" ]]; then
            ARCHIVE="$candidate"
            break
        fi
    done
fi
[[ -n "$ARCHIVE" && -f "$ARCHIVE" ]] || die "archive x-ui-linux-${ARCH}.tar.gz not found; pass its path as the first argument"
ARCHIVE="$(cd "$(dirname "$ARCHIVE")" && pwd)/$(basename "$ARCHIVE")"
if [[ -f "$ARCHIVE.sha256" ]]; then
    info "Verifying checksum"
    (cd "$(dirname "$ARCHIVE")" && sha256sum -c "$(basename "$ARCHIVE").sha256" > /dev/null) || die "checksum mismatch for $ARCHIVE"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
tar -xzf "$ARCHIVE" -C "$TMP" || die "cannot extract $ARCHIVE"
[[ -s "$TMP/x-ui/x-ui" && -s "$TMP/x-ui/x-ui.sh" && -s "$TMP/x-ui/x-ui.service.debian" ]] || die "$ARCHIVE is not a panel archive (x-ui, x-ui.sh or x-ui.service.debian is missing)"
[[ -f "$TMP/x-ui/bin/xray-linux-${ARCH}" ]] || die "$ARCHIVE was built for another CPU (no bin/xray-linux-${ARCH})"

# --- base packages ----------------------------------------------------------
info "Installing base packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq cron curl tar tzdata socat ca-certificates openssl sqlite3 iproute2 jq iperf3 > /dev/null

# --- stop this instance only, keep files the admin added to bin/ ------------
custom_bin=""
if [[ -d "$xui_folder" ]]; then
    info "Stopping the running $INST"
    systemctl stop "$INST" 2> /dev/null || true
    # Sidecars outlive the panel and hold inbound ports; match this instance's path only.
    pkill -f -- "^$xui_folder/bin/mtg-linux" > /dev/null 2>&1 || true
    if [[ -d "$xui_folder/bin" ]]; then
        custom_bin="${xui_folder%/*}/$INST-bin-backup.$$"
        mv "$xui_folder/bin" "$custom_bin"
    fi
    rm -rf "$xui_folder"
fi

# --- files ------------------------------------------------------------------
info "Installing to $xui_folder"
mkdir -p "$(dirname "$xui_folder")" "$db_folder" "$log_folder"
mv "$TMP/x-ui" "$xui_folder"
chmod +x "$xui_folder/x-ui" "$xui_folder/bin/xray-linux-${ARCH}"
[[ -f "$xui_folder/bin/mtg-linux-${ARCH}" ]] && chmod +x "$xui_folder/bin/mtg-linux-${ARCH}"

if [[ -n "$custom_bin" ]]; then
    # Custom geo files and the like; never overwrite what this build ships, and
    # skip what the panel regenerates itself.
    restored=()
    while IFS= read -r -d '' f; do
        rel="${f#"$custom_bin"/}"
        case "$rel" in
            config.json | mtproto | mtproto/* | tuic | tuic/*) continue ;;
        esac
        if [[ ! -e "$xui_folder/bin/$rel" ]]; then
            mkdir -p "$xui_folder/bin/$(dirname "$rel")"
            cp -a "$f" "$xui_folder/bin/$rel"
            restored+=("$rel")
        fi
    done < <(find "$custom_bin" \( -type f -o -type l \) -print0)
    rm -rf "$custom_bin"
    [[ ${#restored[@]} -eq 0 ]] || info "Kept custom files in bin/: ${restored[*]}"
fi

# --- environment: this is what keeps the two panels apart -------------------
# Without these the panel falls back to /etc/x-ui and would share (and corrupt)
# the original panel's database.
set_env() { # KEY VALUE: add the line, or replace it, leaving other lines alone
    touch "$env_file"
    chmod 600 "$env_file"
    if grep -q "^$1=" "$env_file"; then
        sed -i "s|^$1=.*|$1=$2|" "$env_file"
    else
        echo "$1=$2" >> "$env_file"
    fi
}
set_env XUI_MAIN_FOLDER "$xui_folder"
set_env XUI_DB_FOLDER "$db_folder"
set_env XUI_LOG_FOLDER "$log_folder"
set_env XUI_BIN_FOLDER "$xui_folder/bin"
set_env XUI_NODE_TOKEN_KEY_FILE "$db_folder/node_token_key.json"
set -a
# shellcheck disable=SC1090
. "$env_file"
set +a

# --- the ul-ui command: x-ui.sh retargeted at this instance -----------------
# x-ui.sh hard-codes the original's folders and service name; leaving them would
# make 'ul-ui restart' restart the original panel.
write_cli() {
    local out="$cli.tmp.$$"
    sed -E \
        -e "s#/usr/local/x-ui#$xui_folder#g" \
        -e "s#/etc/x-ui#$db_folder#g" \
        -e "s#/var/log/x-ui#$log_folder#g" \
        -e "s#/etc/default/x-ui#$env_file#g" \
        -e "s#/usr/bin/x-ui#$cli#g" \
        -e "s#/etc/init\.d/x-ui#/etc/init.d/$INST#g" \
        -e "s#x-ui\.service#$INST.service#g" \
        -e "s#(systemctl [a-z-]+( -[a-z-]+)*) x-ui\b#\1 $INST#g" \
        -e "s#(rc-(service|update) [a-z]+) x-ui\b#\1 $INST#g" \
        -e "s#(journalctl -u) x-ui\b#\1 $INST#g" \
        -e "s#\\$\\{(blue|green|yellow)\\}x-ui#\${\1}$INST#g" \
        -e "s#; x-ui restart#; $INST restart#g" \
        "$xui_folder/x-ui.sh" > "$out"
    # Every original path or service reference must be gone, or the command would reach the other panel.
    if grep -nE '/usr/local/x-ui|/etc/x-ui|/var/log/x-ui|/etc/default/x-ui|/usr/bin/x-ui|systemctl [a-z-]+ x-ui|journalctl -u x-ui' "$out" > /dev/null; then
        rm -f "$out"
        die "could not retarget x-ui.sh at $INST (the script layout changed)"
    fi
    # The panel binary reads these from the environment; the original script never sets them.
    sed -i "0,/^xui_service=/s##set -a; [[ -r $env_file ]] \&\& . $env_file; set +a\nxui_service=#" "$out"
    install -m 755 "$out" "$cli"
    rm -f "$out"
}
write_cli
bash -n "$cli" || die "the generated $cli has a syntax error"
rm -f "$xui_folder/x-ui.sh"

# --- systemd unit and sandbox drop-in --------------------------------------
systemd_major() {
    local v
    v="$(systemctl --version 2> /dev/null | awk 'NR == 1 {print $2}')"
    [[ "$v" =~ ^[0-9]+$ ]] && echo "$v" || echo 0
}

write_unit() {
    local unit="$xui_service/$INST.service"
    sed -E \
        -e "s#/etc/default/x-ui#$env_file#g" \
        -e "s#/usr/local/x-ui#$xui_folder#g" \
        -e "s#/etc/x-ui#$db_folder#g" \
        -e "s#/var/log/x-ui#$log_folder#g" \
        -e "s#^Description=.*#Description=$INST Service#" \
        "$xui_folder/x-ui.service.debian" > "$unit.tmp.$$"
    if grep -qE '/usr/local/x-ui|/etc/x-ui|/var/log/x-ui|/etc/default/x-ui' "$unit.tmp.$$"; then
        rm -f "$unit.tmp.$$"
        die "could not retarget the service unit at $INST"
    fi
    chmod 644 "$unit.tmp.$$"
    mv -f "$unit.tmp.$$" "$unit"
    rm -f "$xui_folder/x-ui.service.debian"
}

write_sandbox_dropin() {
    # ProtectSystem=full makes /etc and /usr read-only, so every store must be listed.
    local path line="" seen=" "
    for path in "$db_folder" "$log_folder" "$xui_folder/bin" "$xui_folder"; do
        [[ "$seen" == *" $path "* ]] && continue
        seen+="$path "
        line+=" -$path"
    done
    line="${line# }"
    mkdir -p "$xui_service/$INST.service.d"
    {
        echo "# Regenerated by install-debian.sh on every install; put local additions in another drop-in."
        echo "[Service]"
        echo "ReadWritePaths=$line"
        echo "ReadWriteDirectories=$line"
        if [[ "$(systemd_major)" -ge 239 ]]; then
            echo "SystemCallFilter=@system-service"
            echo "SystemCallErrorNumber=EPERM"
        fi
    } > "$xui_service/$INST.service.d/10-xui-sandbox.conf"
    chmod 644 "$xui_service/$INST.service.d/10-xui-sandbox.conf"
}

info "Installing the systemd unit $INST.service"
write_unit
write_sandbox_dropin
systemctl daemon-reload

# --- panel settings ---------------------------------------------------------
random_string() { LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c "$1" || true; }

port_in_use() { ss -lnt 2> /dev/null | awk -v p=":$1\$" '$4 ~ p {f = 1} END {exit !f}'; }

# First free port at or above $1 (loopback ports must also avoid the original's).
free_port_from() {
    local p="$1"
    while port_in_use "$p"; do p=$((p + 1)); done
    echo "$p"
}

random_port() {
    local p
    for _ in $(seq 1 50); do
        p=$((RANDOM % 50000 + 10000))
        port_in_use "$p" || {
            echo "$p"
            return
        }
    done
    die "could not find a free port"
}

valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (($1 >= 1 && $1 <= 65535)); }

"$xui_folder/x-ui" migrate > /dev/null 2>&1 || warn "'x-ui migrate' did not finish cleanly"

settings="$("$xui_folder/x-ui" setting -show true)" || die "cannot read the panel settings"
has_default="$(awk '/^hasDefaultCredential: / {print $2}' <<< "$settings")"
cur_port="$(awk '/^port: / {print $2}' <<< "$settings")"
cur_path="$(awk '/^webBasePath:/ {sub(/^webBasePath: ?/, ""); print}' <<< "$settings")"
cur_path="${cur_path#/}"
cur_path="${cur_path%/}"

new_user="" new_pass=""
if [[ "$has_default" == "true" ]]; then
    new_user="${XUI_USERNAME:-$(random_string 10)}"
    new_pass="${XUI_PASSWORD:-$(random_string 14)}"
    port="${XUI_PORT:-$(random_port)}"
    valid_port "$port" || die "invalid XUI_PORT '$port'"
    if [[ -n "${XUI_PORT:-}" ]] && port_in_use "$port"; then die "port $port is already in use"; fi
    path="${XUI_WEB_BASE_PATH:-${cur_path:-$(random_string 18)}}"
    "$xui_folder/x-ui" setting -username "$new_user" -password "$new_pass" -port "$port" -webBasePath "$path" > /dev/null \
        || die "could not apply the panel settings"
    cur_port="$port"
    cur_path="${path#/}"
    cur_path="${cur_path%/}"
elif [[ -z "$cur_path" ]]; then
    cur_path="${XUI_WEB_BASE_PATH:-$(random_string 18)}"
    "$xui_folder/x-ui" setting -webBasePath "$cur_path" > /dev/null || die "could not set the panel path"
fi

# Ports Xray, its metrics endpoint and the subscription server take by default
# would collide with the original panel. They live in this instance's database,
# so they are moved once and an upgrade keeps them.
db="$db_folder/x-ui.db"
[[ -f "$db" ]] || die "the panel database was not created at $db"
sql() { sqlite3 "$db" "$@"; }

# The subscription server's default port is taken by the original panel, and the
# panel exits if it cannot bind it, so this is set before the first start.
sub_port="$(sql "SELECT value FROM settings WHERE key='subPort'")"
if [[ -z "$sub_port" ]]; then
    sub_port="${XUI_SUB_PORT:-$(random_port)}"
    valid_port "$sub_port" || die "invalid XUI_SUB_PORT '$sub_port'"
    sql "INSERT INTO settings(key, value) VALUES('subPort', '$sub_port')"
fi

# Auto-configure tunnel-only loopback speedtest (127.0.0.2) unless explicitly customized.
iperf_pub="$(sql "SELECT value FROM settings WHERE key='iperfPublicEnable'")"
if [[ -z "$iperf_pub" ]]; then
    sql "INSERT INTO settings(key, value) VALUES('iperfPublicEnable', 'true')"
fi
iperf_host="$(sql "SELECT value FROM settings WHERE key='iperfPublicHost'")"
if [[ -z "$iperf_host" ]]; then
    sql "DELETE FROM settings WHERE key='iperfPublicHost'"
    sql "INSERT INTO settings(key, value) VALUES('iperfPublicHost', '127.0.0.2')"
fi

api_port="${XUI_API_PORT:-$(free_port_from 62790)}"
metrics_port="${XUI_METRICS_PORT:-$(free_port_from 11112)}"
valid_port "$api_port" && valid_port "$metrics_port" || die "invalid XUI_API_PORT or XUI_METRICS_PORT"
# Until the template is first saved the panel serves its built-in default, so it is read
# and written back through the panel's API rather than the database.
template="$(sql "SELECT value FROM settings WHERE key='xrayTemplateConfig'")"
if [[ -z "$template" || "$template" == *'62789'* || "$template" == *'127.0.0.1:11111'* ]]; then
    info "Moving this instance's Xray API to 127.0.0.1:$api_port and metrics to 127.0.0.1:$metrics_port"
    had_tokens="$(sql "SELECT count(*) FROM api_tokens")"
    api_token="$("$xui_folder/x-ui" setting -getApiToken 2> /dev/null | awk '/^apiToken:/ {print $2}')"
    [[ -n "$api_token" ]] || die "could not get an API token to configure Xray"
    base="http://127.0.0.1:${cur_port}/${cur_path}"
    systemctl start "$INST"
    ready=false
    for _ in $(seq 1 30); do
        if curl -s -o /dev/null --max-time 2 "$base/csrf-token"; then
            ready=true
            break
        fi
        sleep 1
    done
    $ready || { systemctl stop "$INST"; die "the panel did not answer on $base; see: journalctl -u $INST -n 50 --no-pager"; }
    api() { curl -s --max-time 30 -H "Authorization: Bearer $api_token" "$@"; }
    patched="$(api -X POST "$base/panel/api/xray/" | jq -c --argjson a "$api_port" --argjson m "$metrics_port" '
        .obj | (if type == "string" then fromjson else . end) | .xraySetting
        | (if type == "string" then fromjson else . end)
        | .inbounds |= map(if .tag == "api" then .port = $a else . end)
        | .metrics.listen = "127.0.0.1:\($m)"')" || patched=""
    result=""
    if [[ -n "$patched" ]]; then
        result="$(api -X POST "$base/panel/api/xray/update" --data-urlencode "xraySetting=$patched" | jq -r '.success' 2> /dev/null || true)"
    fi
    systemctl stop "$INST"
    # The token existed only for this step; remove it unless the admin already had tokens.
    [[ "$had_tokens" == "0" ]] && sql "DELETE FROM api_tokens"
    [[ "$result" == "true" ]] || die "could not move the Xray API/metrics ports; set them in the panel's Xray settings before use"
fi

# --- start ------------------------------------------------------------------
info "Starting the panel"
systemctl enable "$INST" > /dev/null 2>&1
systemctl restart "$INST"
active=false
for _ in $(seq 1 20); do
    if systemctl is-active --quiet "$INST"; then
        active=true
        break
    fi
    sleep 1
done
$active || die "the panel did not start; see: journalctl -u $INST -n 50 --no-pager"

# Fail2ban's jail and filter are shared system files named after the panel, so a
# second panel would overwrite the original's. Off unless asked for.
if [[ "${XUI_ENABLE_FAIL2BAN:-false}" == "true" ]]; then
    warn "Fail2ban setup rewrites the jail/filter the original panel uses; its IP-limit rules will be replaced"
    "$cli" setup-fail2ban || warn "Fail2ban setup did not finish"
fi

# --- summary ----------------------------------------------------------------
server_ip="$(curl -s --max-time 4 https://api4.ipify.org 2> /dev/null || true)"
[[ "$server_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || server_ip="$(hostname -I 2> /dev/null | awk '{print $1}')"
echo
echo "${green}$INST is installed and running.${plain}"
if [[ -n "$new_user" ]]; then
    echo "  Username: $new_user"
    echo "  Password: $new_pass"
    echo "  (save these now; they are not shown again)"
fi
echo "  URL:      http://${server_ip:-<server-ip>}:${cur_port}/${cur_path}/"
echo "  Command:  $INST   (service: $INST.service, files: $xui_folder, data: $db_folder)"
echo "  Ports:    panel ${cur_port}, subscription ${sub_port}, Xray API 127.0.0.1:${api_port}, metrics 127.0.0.1:${metrics_port}"
echo
echo "It speaks plain HTTP until you add a certificate: run '$INST' and open the SSL menu."
echo "Open ${cur_port}/tcp in the firewall, plus the ports of the inbounds you create."
echo
echo "Notes:"
echo " - Two panels cannot listen on the same inbound port; pick distinct ports for inbounds."
echo " - '$INST update' fetches the upstream project, not this build; upgrade by running this installer"
echo "   again with a newer archive."
echo " - The IP limit (Fail2ban) is not enabled for this instance, to keep the original panel's rules intact."
echo " - The original panel's own 'x-ui' menu may report Xray/sidecar processes of both panels."
echo " - The in-panel system log viewer reads the original's 'x-ui' journal; use: journalctl -u $INST"
