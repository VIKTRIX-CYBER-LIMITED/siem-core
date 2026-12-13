#!/bin/bash
# Copyright (C) 2015, Wazuh Inc.
# Vindex extensions (vindex-agent* package discovery, N-1 rollback, 60s health gate,
# HKDF-SHA256 authenticated update receipts) Copyright (C) Viktrix Cyber Limited.

set -u

LOCK=./var/upgrade/upgrade_in_progress_pid
LOG=./logs/upgrade.log
RESULT_FILE=./var/upgrade/upgrade_result
ROLLBACK_DIR=./vindex/rollback
RECEIPT_LOG=./logs/active-responses.log
RECONNECT_TIMEOUT=60

log() {
    echo "$(date +"%Y/%m/%d %H:%M:%S") - $*" >> "$LOG"
}

cat /dev/null >> "$LOCK"
read -r UPGRADE_PID < "$LOCK" || true

# Check if there is an upgrade in progress
if [ -n "${UPGRADE_PID:-}" ] && [ -d "/proc/$UPGRADE_PID" ]; then
    log "There is an upgrade in progress. Aborting..."
    exit 1
fi

echo $$ > "$LOCK"
log "Upgrade started."

OS=$(uname)
WAZUH_HOME=$(pwd)

# Resolve a single non-symlink package matching vindex-agent* first, then wazuh-agent*.
find_upgrade_pkg() {
    local ext="$1"
    local prefix candidate found="" count=0
    for prefix in vindex-agent wazuh-agent; do
        count=0
        found=""
        for candidate in ./var/upgrade/"${prefix}"*."${ext}"; do
            [ -e "$candidate" ] || continue
            if [ -L "$candidate" ] || [ ! -f "$candidate" ]; then
                log "Refusing non-regular or symlink package candidate: $candidate"
                return 2
            fi
            found="$candidate"
            count=$((count + 1))
        done
        if [ "$count" -eq 1 ]; then
            printf '%s\n' "$found"
            return 0
        elif [ "$count" -gt 1 ]; then
            log "Ambiguous upgrade packages (${count} matches for ${prefix}*.${ext}); refusing."
            return 2
        fi
    done
    return 1
}

read_agent_version() {
    if [ -f ./VERSION.json ]; then
        sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' ./VERSION.json | head -n 1
    elif [ -f ./etc/ossec-init.conf ]; then
        sed -n 's/^VERSION="v*\([^"]*\)"/\1/p' ./etc/ossec-init.conf | head -n 1
    else
        echo "unknown"
    fi
}

read_pkg_version() {
    local kind="$1"
    if [ "$kind" = "deb" ] && command -v dpkg-query >/dev/null 2>&1; then
        dpkg-query -W -f='${Version}\n' vindex-agent 2>/dev/null || dpkg-query -W -f='${Version}\n' wazuh-agent 2>/dev/null || read_agent_version
    elif [ "$kind" = "rpm" ] && command -v rpm >/dev/null 2>&1; then
        rpm -q --qf '%{VERSION}-%{RELEASE}\n' vindex-agent 2>/dev/null || rpm -q --qf '%{VERSION}-%{RELEASE}\n' wazuh-agent 2>/dev/null || read_agent_version
    else
        read_agent_version
    fi
}

restart_agent() {
    if [ -f "./bin/wazuh-control" ]; then
        log "Restarting Vindex/Wazuh Agent."
        rm -f ./var/run/wazuh-agentd.state
        ./bin/wazuh-control restart >> "$LOG" 2>&1
        return $?
    elif [ -f "./bin/ossec-control" ]; then
        log "Upgrade failed: wazuh-control not found. Attempting ossec-control restart."
        ./bin/ossec-control restart >> "$LOG" 2>&1 || true
        return 2
    else
        log "Upgrade failed: Neither wazuh-control nor ossec-control were found."
        return 2
    fi
}

wait_connected() {
    local timeout="$1"
    local status="pending"
    local remaining="$timeout"
    while [ "$status" != "connected" ] && [ "$remaining" -gt 0 ]; do
        status="pending"
        if [ -f ./var/run/wazuh-agentd.state ]; then
            status=$(sed -n "s/^status='\([^']*\)'.*/\1/p" ./var/run/wazuh-agentd.state 2>/dev/null | head -n 1)
            [ -n "$status" ] || status="pending"
        fi
        if [ "$status" = "connected" ]; then
            log "Status = connected."
            return 0
        fi
        sleep 2
        remaining=$((remaining - 2))
    done
    log "Timed out waiting for agent connection after ${timeout}s (last status=${status})."
    return 1
}

save_last_good_pkg() {
    local kind="$1" pkg="$2"
    if [ "$kind" != "deb" ] && [ "$kind" != "rpm" ]; then
        return 0
    fi
    if [ -L "$ROLLBACK_DIR" ]; then
        log "Warning: $ROLLBACK_DIR is a symlink; skipping rollback cache update."
        return 0
    fi
    mkdir -p "$ROLLBACK_DIR"
    chmod 0700 "$ROLLBACK_DIR"
    local dst="${ROLLBACK_DIR}/last-good.${kind}"
    if [ -L "$dst" ]; then
        log "Warning: $dst is a symlink; refusing to overwrite."
        return 0
    fi
    cp -f "$pkg" "${dst}.tmp" && chmod 0600 "${dst}.tmp" && mv -f "${dst}.tmp" "$dst"
    log "Saved last-good package for future rollback: $dst"
}

json_escape() {
    printf '%s' "$1" | tr -d '\000-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

compute_receipt_hmac() {
    local body="$1" agent_id="$2" raw_key="$3"
    command -v openssl >/dev/null 2>&1 || return 1
    local salt_hex prk_hex okm_hex
    salt_hex=$(printf '%s' "$agent_id" | od -An -tx1 | tr -d ' \n')
    prk_hex=$(printf '%s' "$raw_key" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:${salt_hex}" 2>/dev/null | awk '{print $NF}')
    [ -n "$prk_hex" ] || return 1
    okm_hex=$(printf 'vindex-update-receipt-v1\001' | openssl dgst -sha256 -mac HMAC -macopt "hexkey:${prk_hex}" 2>/dev/null | awk '{print $NF}')
    [ -n "$okm_hex" ] || return 1
    printf '%s' "$body" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:${okm_hex}" 2>/dev/null | awk '{print $NF}'
}

emit_update_receipt() {
    local outcome="$1" from_ver="$2" target_ver="$3" final_ver="$4" pkg_rc="$5" rb_rc="$6" reconnected="$7" reasons="$8"
    local agent_id="unknown" raw_key="" line_ck ts body hmac final_json
    if [ -f ./etc/client.keys ]; then
        line_ck=$(awk '!/^[[:space:]]*$/ && $1 !~ /^#/ && $2 !~ /^[#!]/ && NF == 4 {print $1, $4; exit}' ./etc/client.keys 2>/dev/null || true)
        if [ -n "$line_ck" ]; then
            agent_id=$(printf '%s' "$line_ck" | awk '{print $1}')
            raw_key=$(printf '%s' "$line_ck" | awk '{print $2}')
        fi
    fi
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    body=$(printf '{"agent_id":"%s","channel":"wpk","final_version":"%s","from_version":"%s","health_reasons":"%s","msi_exit_code":%d,"os":"%s","outcome":"%s","reconnected":%s,"rollback_exit_code":%d,"sysmon_ok":true,"target_version":"%s","timestamp_utc":"%s","vindex_update_v":1}' \
        "$(json_escape "$agent_id")" \
        "$(json_escape "$final_ver")" \
        "$(json_escape "$from_ver")" \
        "$(json_escape "$reasons")" \
        "$pkg_rc" \
        "$(printf '%s' "$OS" | tr '[:upper:]' '[:lower:]')" \
        "$(json_escape "$outcome")" \
        "$reconnected" \
        "$rb_rc" \
        "$(json_escape "$target_ver")" \
        "$ts")
    hmac=""
    if [ -n "$raw_key" ]; then
        hmac=$(compute_receipt_hmac "$body" "$agent_id" "$raw_key" || true)
    fi
    if [ -n "$hmac" ]; then
        final_json="${body%\}},\"receipt_hmac\":\"${hmac}\"}"
    else
        final_json="$body"
    fi
    mkdir -p ./logs
    printf '%s\n' "$final_json" >> "$RECEIPT_LOG"
    log "Emitted vindex_update_v=1 receipt (outcome=${outcome}, from=${from_ver}, final=${final_ver})."
}

log "Checking execution path."
if [ "$OS" = "Darwin" ]; then
    if [ "${WAZUH_HOME}" != "/Library/Ossec" ]; then
        log "Execution path is wrong (expected /Library/Ossec), interrupting upgrade."
        printf '2' > "$RESULT_FILE"
        rm -f "$LOCK"
        exit 1
    fi
elif [ "$OS" = "Linux" ]; then
    if [ "${WAZUH_HOME}" != "/var/ossec" ]; then
        log "Execution path is wrong (expected /var/ossec), interrupting upgrade."
        printf '2' > "$RESULT_FILE"
        rm -f "$LOCK"
        exit 1
    fi
else
    log "Upgrade failed. Unsupported OS: $OS."
    printf '2' > "$RESULT_FILE"
    rm -f "$LOCK"
    exit 1
fi

PKG_KIND="none"
PKG_FILE=""
RESULT=1

if [ "$OS" = "Darwin" ]; then
    if PKG_FILE=$(find_upgrade_pkg pkg); then
        PKG_KIND="pkg"
    else
        log "Upgrade failed. No valid vindex-agent/wazuh-agent .pkg found."
        printf '2' > "$RESULT_FILE"
        rm -f "$LOCK"
        exit 1
    fi
elif [ "$OS" = "Linux" ]; then
    if PKG_FILE=$(find_upgrade_pkg rpm); then
        PKG_KIND="rpm"
    elif PKG_FILE=$(find_upgrade_pkg deb); then
        PKG_KIND="deb"
    elif PKG_FILE=$(find_upgrade_pkg apk); then
        PKG_KIND="apk"
    elif [ -f ./var/upgrade/install.sh ] && [ ! -L ./var/upgrade/install.sh ]; then
        PKG_KIND="script"
        PKG_FILE="./var/upgrade/install.sh"
    else
        log "Upgrade failed. No valid vindex-agent/wazuh-agent package or install.sh found."
        printf '2' > "$RESULT_FILE"
        rm -f "$LOCK"
        exit 1
    fi
fi

FROM_VER=$(read_pkg_version "$PKG_KIND")
TARGET_VER=$(basename "$PKG_FILE")
log "Selected package: kind=${PKG_KIND}, file=${PKG_FILE}, from_version=${FROM_VER}"

case "$PKG_KIND" in
    pkg)
        installer -pkg "$PKG_FILE" -target / >> "$LOG" 2>&1
        RESULT=$?
        ;;
    rpm)
        if command -v rpm >/dev/null 2>&1; then
            rpm -UFvh "$PKG_FILE" >> "$LOG" 2>&1
            RESULT=$?
        else
            log "Upgrade failed. RPM package found but rpm command not found."
            printf '2' > "$RESULT_FILE"; rm -f "$LOCK"; exit 1
        fi
        ;;
    deb)
        if command -v dpkg >/dev/null 2>&1; then
            dpkg -i --force-confdef "$PKG_FILE" >> "$LOG" 2>&1
            RESULT=$?
        else
            log "Upgrade failed. DEB package found but dpkg command not found."
            printf '2' > "$RESULT_FILE"; rm -f "$LOCK"; exit 1
        fi
        ;;
    apk)
        if command -v apk >/dev/null 2>&1; then
            apk add --allow-untrusted --force "$PKG_FILE" >> "$LOG" 2>&1
            RESULT=$?
        else
            log "Upgrade failed. APK package found but apk command not found."
            printf '2' > "$RESULT_FILE"; rm -f "$LOCK"; exit 1
        fi
        ;;
    script)
        chmod 0750 "$PKG_FILE"
        "$PKG_FILE" >> "$LOG" 2>&1
        RESULT=$?
        ;;
esac

log "Installation result = ${RESULT}"
RESTART_RC=1
CONNECTED=0
if [ "$RESULT" -eq 0 ]; then
    restart_agent
    RESTART_RC=$?
    if [ "$RESTART_RC" -eq 0 ] && wait_connected "$RECONNECT_TIMEOUT"; then
        CONNECTED=1
    fi
fi

if [ "$RESULT" -eq 0 ] && [ "$CONNECTED" -eq 1 ]; then
    save_last_good_pkg "$PKG_KIND" "$PKG_FILE"
    FINAL_VER=$(read_pkg_version "$PKG_KIND")
    printf '0' > "$RESULT_FILE"
    sleep 2
    emit_update_receipt "succeeded" "$FROM_VER" "$TARGET_VER" "$FINAL_VER" "$RESULT" -1 "true" "ok"
    log "Upgrade finished successfully (${FROM_VER} -> ${FINAL_VER})."
else
    FAIL_REASON="pkg_exit_${RESULT}"
    [ "$RESULT" -eq 0 ] && FAIL_REASON="agent_disconnected"
    log "Upgrade failed (${FAIL_REASON}); checking N-1 rollback package..."
    RB_RC=-1
    RB_CONNECTED="false"
    OUTCOME="rollback_failed"
    RB_PKG="${ROLLBACK_DIR}/last-good.${PKG_KIND}"
    if { [ "$PKG_KIND" = "deb" ] || [ "$PKG_KIND" = "rpm" ]; } && [ -f "$RB_PKG" ] && [ ! -L "$RB_PKG" ]; then
        if [ "$PKG_KIND" = "deb" ]; then
            dpkg -i --force-confdef --force-downgrade "$RB_PKG" >> "$LOG" 2>&1
            RB_RC=$?
        else
            rpm -Uvh --oldpackage "$RB_PKG" >> "$LOG" 2>&1
            RB_RC=$?
        fi
        log "Rollback install exit code = ${RB_RC}"
        printf '2' > "$RESULT_FILE"
        restart_agent || true
        if [ "$RB_RC" -eq 0 ] && wait_connected "$RECONNECT_TIMEOUT"; then
            RB_CONNECTED="true"
            OUTCOME="rolled_back"
        fi
    else
        log "No rollback package at ${RB_PKG}; restarting agent and reporting failure."
        printf '2' > "$RESULT_FILE"
        restart_agent || true
    fi
    FINAL_VER=$(read_pkg_version "$PKG_KIND")
    sleep 2
    emit_update_receipt "$OUTCOME" "$FROM_VER" "$TARGET_VER" "$FINAL_VER" "$RESULT" "$RB_RC" "$RB_CONNECTED" "$FAIL_REASON"
fi

rm -f "$LOCK"
exit 0
