#!/usr/bin/env bash
# Checks that two signed macOS bundles of ggshield use the token in the login
# keychain without a Keychain dialog: after a login, from Rust and Python
# commands, from a moved copy and after an upgrade to the second bundle. An
# ad-hoc signed copy of the second bundle must not show a dialog either. It
# changes the login keychain of the user who runs it.
# Usage: matrix.sh FIRST_BUNDLE_DIR SECOND_BUNDLE_DIR
set -euo pipefail

usage="usage: $0 FIRST_BUNDLE_DIR SECOND_BUNDLE_DIR"
first=$(cd "${1:?$usage}" && pwd)
second=$(cd "${2:?$usage}" && pwd)
root=$(cd "$(dirname "$0")/../.." && pwd)
token=keychain-matrix-fake-token
case_timeout=60
failures=0

die() {
    echo "FAIL: $*" >&2
    exit 1
}

check_bundle() {
    local dir=$1 name details
    for name in ggshield ggshield-py; do
        [ -x "$dir/$name" ] || die "$dir/$name is not an executable"
        codesign --verify --strict "$dir/$name" || die "$dir/$name has no valid signature"
        details=$(codesign --display --verbose "$dir/$name" 2>&1)
        grep -qxF "Identifier=com.gitguardian.$name" <<<"$details" ||
            die "$dir/$name is not signed as com.gitguardian.$name"
        if ! grep -q '^TeamIdentifier=' <<<"$details" ||
            grep -qxF 'TeamIdentifier=not set' <<<"$details"; then
            die "$dir/$name is not signed with a Developer ID"
        fi
    done
}

check_bundle "$first"
check_bundle "$second"
if cmp -s "$first/ggshield" "$second/ggshield"; then
    die "the second bundle is identical to the first"
fi

work=$(mktemp -d)
mock=
instance=
cleanup() {
    if [ -n "$mock" ]; then
        kill "$mock" 2>/dev/null || true
    fi
    if [ -n "$instance" ]; then
        security delete-generic-password -s ggshield -a "$instance" >/dev/null 2>&1 || true
        security delete-generic-password -s ggshield -a "$instance/" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

relocated=$work/relocated
adhoc=$work/adhoc
cp -R "$first" "$relocated"
cp -R "$second" "$adhoc"
for name in ggshield ggshield-py; do
    codesign --force --sign - --identifier "com.gitguardian.$name.adhoc" "$adhoc/$name" 2>/dev/null
done

port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
instance=http://127.0.0.1:$port
REQUEST_LOG=$work/requests.jsonl python3 "$root/rust/tests/mock_api.py" "$port" 2>"$work/mock.log" &
mock=$!
disown "$mock"
for _ in $(seq 50); do
    if curl -sf -o /dev/null "$instance/exposed/v1/metadata"; then
        break
    fi
    sleep 0.2
done
curl -sf -o /dev/null "$instance/exposed/v1/metadata" || die "the mock API did not start"

export GG_CONFIG_DIR=$work/config GG_CACHE_DIR=$work/cache GG_DATA_DIR=$work/data
export GG_USER_HOME_DIR=$work/home GITGUARDIAN_INSTANCE=$instance
export GGSHIELD_NO_ENDPOINT_REGISTRATION=1 GGSHIELD_NO_NOTIFICATION=1
unset GITGUARDIAN_API_KEY GITGUARDIAN_API_URL GGSHIELD_NO_KEYRING
mkdir "$work/home" "$work/cwd"
cd "$work/cwd"
echo 'keychain matrix' >clean.txt

# The hook answers a payload it has already seen from its cache, without a
# scan, so each case sends its own.
hook_event() {
    printf '{"session_id": "keychain-matrix-%s", "transcript_path": "/tmp/keychain-matrix.jsonl", ' "$1"
    printf '"hook_event_name": "PreToolUse", "tool_name": "Bash", '
    printf '"tool_input": {"command": "echo keychain matrix %s"}}' "$1"
}

request_count() {
    if [ -f "$work/requests.jsonl" ]; then
        wc -l <"$work/requests.jsonl" | tr -d ' '
    else
        echo 0
    fi
}

report() {
    local label=$1 expected=$2 actual=$3 verdict=$4
    echo "$label: expected $expected, got $actual, $verdict"
    if [ "$verdict" != pass ]; then
        failures=$((failures + 1))
        if [ -f "$work/$label.out" ]; then
            sed 's/^/    /' "$work/$label.out" >&2
        fi
    fi
}

# check LABEL EXPECTED INPUT COMMAND...
# EXPECTED is `ok` for exit 0, `scan` for exit 0 and a scan sent with the
# token, or `any` when only the absence of a dialog counts.
check() {
    local label=$1 expected=$2 input=$3
    shift 3
    local agents pid status=0 requests actual verdict dialog=no
    agents=$(pgrep -x SecurityAgent || true)
    requests=$(request_count)
    printf '%s' "$input" | perl -e 'alarm shift @ARGV; exec @ARGV' "$case_timeout" "$@" \
        >"$work/$label.out" 2>&1 &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        if { pgrep -x SecurityAgent || true; } | grep -qvxF -e "${agents:-none}"; then
            dialog=yes
        fi
        sleep 0.2
    done
    wait "$pid" || status=$?
    case "$status" in
    0) actual=ok ;;
    142) actual=timeout ;;
    *) actual="exit $status" ;;
    esac
    if [ "$expected" = scan ] && [ "$actual" = ok ]; then
        if tail -n +"$((requests + 1))" "$work/requests.jsonl" 2>/dev/null |
            grep -qF "\"token\": \"Token $token\""; then
            actual=scan
        else
            actual="ok without a scan"
        fi
    fi
    verdict=fail
    if [ "$dialog" = yes ]; then
        verdict=dialog
    elif [ "$expected" = any ] || [ "$actual" = "$expected" ]; then
        verdict=pass
    fi
    report "$label" "$expected" "$actual" "$verdict"
}

# verify LABEL EXPECTED COMMAND...: EXPECTED is yes when COMMAND must succeed.
verify() {
    local label=$1 expected=$2 actual=no
    shift 2
    if "$@"; then
        actual=yes
    fi
    if [ "$actual" = "$expected" ]; then
        report "$label" "$expected" "$actual" pass
    else
        report "$label" "$expected" "$actual" fail
    fi
}

keychain_item() {
    security find-generic-password -s ggshield -a "$instance" >/dev/null 2>&1 ||
        security find-generic-password -s ggshield -a "$instance/" >/dev/null 2>&1
}

token_only_in_keychain() {
    local file=$GG_CONFIG_DIR/auth_config.yaml
    [ -f "$file" ] && grep -qF "127.0.0.1:$port" "$file" && ! grep -qF "$token" "$file"
}

check login ok "$token"$'\n' "$first/ggshield" auth login --method token
verify login-keychain-item yes keychain_item
verify login-config-without-token yes token_only_in_keychain

check first-api-status ok "" "$first/ggshield" api-status
check first-scan-path scan "" "$first/ggshield" secret scan path clean.txt
check first-hook scan "$(hook_event first-hook)" "$first/ggshield" secret scan ai-hook

check relocated-api-status ok "" "$relocated/ggshield" api-status
check relocated-scan-path scan "" "$relocated/ggshield" secret scan path clean.txt
check relocated-hook scan "$(hook_event relocated-hook)" "$relocated/ggshield" secret scan ai-hook

check second-api-status ok "" "$second/ggshield" api-status
check second-scan-path scan "" "$second/ggshield" secret scan path clean.txt
check second-hook scan "$(hook_event second-hook)" "$second/ggshield" secret scan ai-hook

check adhoc-api-status any "" "$adhoc/ggshield" api-status
check adhoc-hook any "$(hook_event adhoc-hook)" "$adhoc/ggshield" secret scan ai-hook

check logout ok "" "$first/ggshield" auth logout --no-revoke
verify logout-keychain-item no keychain_item

if [ "$failures" != 0 ]; then
    echo "keychain matrix: $failures failed" >&2
    exit 1
fi
echo "keychain matrix: passed"
