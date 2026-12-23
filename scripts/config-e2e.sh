#!/usr/bin/env bash
# Requires python3 and perl in addition to the project toolchain.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
DRIVER_PID=
cleanup() {
	if [[ -n "$DRIVER_PID" ]]; then
		kill "$DRIVER_PID" 2>/dev/null || true
		wait "$DRIVER_PID" 2>/dev/null || true
	fi
	if [[ -n "${COMMAND_FD:-}" ]]; then
		exec 3>&-
	fi
	rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

passed=0
failed=0
report() {
	if [[ "$2" == true ]]; then
		printf 'PASS %s\n' "$1"
		passed=$((passed + 1))
	else
		printf 'FAIL %s\n' "$1"
		failed=$((failed + 1))
	fi
}

timeout() {
	local seconds=$1
	shift
	perl -e 'alarm shift; exec @ARGV' "$seconds" "$@"
}

has_json() {
	local predicate=$1
	python3 - "$TMP/events.jsonl" "$predicate" <<'PY'
import json
import sys

path, predicate = sys.argv[1:]
with open(path, encoding="utf-8") as stream:
    for line in stream:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if eval(predicate, {"__builtins__": {"any": any}}, {"x": item}):
            raise SystemExit(0)
raise SystemExit(1)
PY
}

wait_json() {
	local predicate=$1
	local start_line=${2:-0}
	timeout 8 python3 - "$TMP/events.jsonl" "$predicate" "$start_line" <<'PY'
import json
import sys
import time

path, predicate, start_line = sys.argv[1:]
start_line = int(start_line)
deadline = time.monotonic() + 7
while time.monotonic() < deadline:
    try:
        with open(path, encoding="utf-8") as stream:
            for index, line in enumerate(stream):
                if index < start_line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if eval(predicate, {"__builtins__": {"any": any}}, {"x": item}):
                    raise SystemExit(0)
    except FileNotFoundError:
        pass
    time.sleep(0.05)
raise SystemExit(1)
PY
}

event_line_count() {
	python3 - "$TMP/events.jsonl" <<'PY'
import sys
try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        print(sum(1 for _ in stream))
except FileNotFoundError:
    print(0)
PY
}

json_count() {
	python3 - "$TMP/events.jsonl" "$1" <<'PY'
import json
import sys

path, predicate = sys.argv[1:]
with open(path, encoding="utf-8") as stream:
    print(sum(1 for line in stream if (lambda x: eval(predicate, {"__builtins__": {}}, {"x": x}))(json.loads(line))))
PY
}

changed_lines() {
	python3 - "$1" "$2" <<'PY'
import difflib
import sys

before, after = sys.argv[1:]
a = open(before, encoding="utf-8").read().splitlines()
b = open(after, encoding="utf-8").read().splitlines()
matcher = difflib.SequenceMatcher(a=a, b=b)
print(sum(max(i2 - i1, j2 - j1) for tag, i1, i2, j1, j2 in matcher.get_opcodes() if tag != "equal"))
PY
}

file="$TMP/threattracker.yaml"
cp "$ROOT/config/threattracker.example.yaml" "$file"
cp "$file" "$TMP/original.yaml"
mkfifo "$TMP/commands.fifo"
: >"$TMP/events.jsonl"
cd "$ROOT"
timeout 180 go run -race ./cmd/config-e2e "$file" <"$TMP/commands.fifo" >"$TMP/events.jsonl" 2>"$TMP/driver.err" &
DRIVER_PID=$!
exec 3>"$TMP/commands.fifo"
COMMAND_FD=1
wait_json 'x.get("type") == "ready"' 0

before_event_count=$(json_count 'x.get("type") == "event"')
before_blank=$(python3 -c 'import sys; print(sum(1 for x in open(sys.argv[1]) if not x.strip()))' "$file")
before_hash=$(python3 -c 'import sys; print(sum(x.count("#") for x in open(sys.argv[1])))' "$file")
action_line=$(event_line_count)
printf 'set retention.items 90d\n' >&3
case_ok=true
wait_json 'x.get("type") == "result" and x.get("status") == "ok"' "$action_line" || case_ok=false
wait_json 'x.get("type") == "event" and x.get("origin") == "ui" and x.get("current_retention_items") == "90d"' "$action_line" || case_ok=false
[[ "$(changed_lines "$TMP/original.yaml" "$file")" == 1 ]] || case_ok=false
[[ "$(python3 -c 'import sys; print(sum(1 for x in open(sys.argv[1]) if not x.strip()))' "$file")" == "$before_blank" ]] || case_ok=false
[[ "$(python3 -c 'import sys; print(sum(x.count("#") for x in open(sys.argv[1])))' "$file")" == "$before_hash" ]] || case_ok=false
[[ "$(find "$TMP/.history" -maxdepth 1 -type f -name 'threattracker.*.yaml' | wc -l | tr -d ' ')" == 1 ]] || case_ok=false
[[ "$(json_count 'x.get("type") == "event" and x.get("origin") == "ui"')" == "$((before_event_count + 1))" ]] || case_ok=false
report 'UI save changes one YAML line, preserves blank lines/comments, archives once, and emits ui origin' "$case_ok"

hand_edit_start=$(perl -MTime::HiRes=time -e 'printf "%.6f", time')
action_line=$(event_line_count)
perl -pi -e 's/^  items: .*/  items: 45d/' "$file"
case_ok=true
wait_json 'x.get("type") == "event" and x.get("origin") == "disk" and x.get("current_retention_items") == "45d"' "$action_line" || case_ok=false
hand_edit_elapsed=$(python3 -c 'import sys; print("%.3f" % (float(sys.argv[1]) - float(sys.argv[2])))' "$(perl -MTime::HiRes=time -e 'printf "%.6f", time')" "$hand_edit_start")
python3 -c 'import sys; raise SystemExit(float(sys.argv[1]) >= 5.0)' "$hand_edit_elapsed" || case_ok=false
report "hand edit is detected as disk origin within five seconds (${hand_edit_elapsed}s)" "$case_ok"

cp "$file" "$TMP/last-valid.yaml"
action_line=$(event_line_count)
perl -pi -e 's/^  items: .*/  items: 30x/' "$file"
case_ok=true
wait_json 'x.get("type") == "event" and not x.get("valid") and any(i.startswith("retention.items:") for i in x.get("issues", [])) and x.get("current_retention_items") == "45d"' "$action_line" || case_ok=false
hash_line=$(event_line_count)
printf 'hash %s\n' "$TMP/last-valid.yaml" >&3
wait_json 'x.get("type") == "result" and x.get("status") == "ok" and x.get("hash", "") != ""' "$hash_line" || case_ok=false
last_valid_hash=$(python3 - "$TMP/events.jsonl" "$hash_line" <<'PY'
import json, sys
lines = open(sys.argv[1], encoding="utf-8").readlines()
for line in lines[int(sys.argv[2]):]:
    x = json.loads(line)
    if x.get("type") == "result" and len(x.get("hash", "")) == 64:
        print(x["hash"])
        break
PY
)
invalid_line=$(python3 - "$TMP/events.jsonl" "$action_line" <<'PY'
import json, sys
for line in open(sys.argv[1], encoding="utf-8").readlines()[int(sys.argv[2]):]:
    x = json.loads(line)
    if x.get("type") == "event" and not x.get("valid"):
        print(x.get("current_hash", ""))
        break
PY
)
[[ "$invalid_line" == "$last_valid_hash" ]] || case_ok=false
cli_rc=0
timeout 120 go run ./cmd/threattracker config validate --file "$file" >"$TMP/validate-invalid.out" 2>&1 || cli_rc=$?
[[ "$cli_rc" == 1 ]] || case_ok=false
action_line=$(event_line_count)
perl -pi -e 's/^  items: .*/  items: 45d/' "$file"
wait_json 'x.get("type") == "event" and x.get("origin") == "disk" and x.get("valid") and x.get("current_retention_items") == "45d"' "$action_line" || case_ok=false
report 'invalid hand edit reports path and keeps last good config; CLI exits 1; restore is valid' "$case_ok"

cp "$file" "$TMP/pre-stale.yaml"
action_line=$(event_line_count)
printf 'save-stale\n' >&3
case_ok=true
wait_json 'x.get("type") == "result" and x.get("status") == "conflict"' "$action_line" || case_ok=false
cmp -s "$TMP/pre-stale.yaml" "$file" || case_ok=false
report 'stale save conflicts without changing file bytes' "$case_ok"

cp "$file" "$TMP/before-layout.yaml"
action_line=$(event_line_count)
printf 'set dashboards[0].widgets[1].layout.lg.x 7\n' >&3
case_ok=true
wait_json 'x.get("type") == "result" and x.get("status") == "ok"' "$action_line" || case_ok=false
wait_json 'x.get("type") == "event" and x.get("origin") == "ui"' "$action_line" || case_ok=false
[[ "$(changed_lines "$TMP/before-layout.yaml" "$file")" == 1 ]] || case_ok=false
report 'layout drag changes exactly one YAML line' "$case_ok"

cp "$file" "$TMP/before-rename.yaml"
action_line=$(event_line_count)
printf 'set sources[0].name Renamed source\n' >&3
case_ok=true
wait_json 'x.get("type") == "result" and x.get("status") == "ok"' "$action_line" || case_ok=false
wait_json 'x.get("type") == "event" and x.get("origin") == "ui"' "$action_line" || case_ok=false
[[ "$(changed_lines "$TMP/before-rename.yaml" "$file")" == 1 ]] || case_ok=false
report 'source rename changes exactly one YAML line' "$case_ok"

case_ok=true
timeout 120 go run ./cmd/threattracker config validate --file "$ROOT/config/threattracker.example.yaml" >"$TMP/validate-example.out" 2>&1 || case_ok=false
timeout 120 go run ./cmd/gen-config-schema | diff - "$ROOT/config/threattracker.schema.json" || case_ok=false
report 'example config validates and generated schema matches committed schema' "$case_ok"

# AWS Secrets Manager was removed: a provider, a reference or an old aws_sm block
# that names it fails validation with one clear message (not a crash), and the
# keychain provider's reference rules hold. Each case has a twin that must pass,
# so the failures above are the message and not a broken validator.
aws_message='AWS Secrets Manager is not supported'
validate_cfg() { # name content...: writes $TMP/NAME.yaml, validates it; sets $validate_out and $validate_rc
	local name=$1
	shift
	printf '%s\n' "$@" >"$TMP/$name.yaml"
	validate_rc=0
	validate_out=$(timeout 120 go run ./cmd/threattracker config validate --file "$TMP/$name.yaml" 2>&1) || validate_rc=$?
}
case_ok=true
validate_cfg aws-provider 'version: 1' 'secrets:' '  provider: aws-sm'
[[ "$validate_rc" -eq 1 && "$validate_out" == *"$aws_message"* ]] || case_ok=false
validate_cfg aws-block 'version: 1' 'secrets:' '  provider: keychain' '  aws_sm:' '    region: us-east-1'
[[ "$validate_rc" -eq 1 && "$validate_out" == *"secrets.aws_sm"*"$aws_message"* ]] || case_ok=false
validate_cfg aws-ref 'version: 1' 'integrations:' '  x:' '    bearer_token: aws-sm://threattracker/x#key'
[[ "$validate_rc" -eq 1 && "$validate_out" == *"$aws_message"* ]] || case_ok=false
validate_cfg aws-twin 'version: 1' 'secrets:' '  provider: keychain' 'integrations:' '  x:' '    bearer_token: keychain://threattracker/x-token'
[[ "$validate_rc" -eq 0 && "$validate_out" != *"$aws_message"* ]] || case_ok=false
report 'AWS Secrets Manager (provider, aws-sm:// reference, old aws_sm block) is refused with a clear message; keychain is accepted' "$case_ok"

case_ok=true
validate_cfg kc-other-service 'version: 1' 'integrations:' '  x:' '    bearer_token: keychain://elsewhere/x-token'
[[ "$validate_rc" -eq 1 && "$validate_out" == *'must use the configured service'* ]] || case_ok=false
validate_cfg kc-startup-secret 'version: 1' 'integrations:' '  x:' '    bearer_token: keychain://threattracker/db_postgres_password'
[[ "$validate_rc" -eq 1 && "$validate_out" == *'belongs to another service'* ]] || case_ok=false
validate_cfg kc-file-name 'version: 1' 'integrations:' '  x:' '    bearer_token: file:///run/secrets/keychain.x-token'
[[ "$validate_rc" -eq 1 && "$validate_out" == *'reserved for macOS Keychain'* ]] || case_ok=false
validate_cfg kc-prefix 'version: 1' 'secrets:' '  keychain:' '    service_prefix: "bad prefix"' 'integrations:' '  x:' '    bearer_token: keychain://threattracker/x-token'
[[ "$validate_rc" -eq 1 && "$validate_out" == *'service_prefix must be'* ]] || case_ok=false
validate_cfg kc-custom-prefix 'version: 1' 'secrets:' '  keychain:' '    service_prefix: my.tt' 'integrations:' '  x:' '    bearer_token: keychain://my.tt/x-token'
[[ "$validate_rc" -eq 0 ]] || case_ok=false
report 'keychain:// references must use the configured service, a plain item name, and no startup secret' "$case_ok"

# A file with a second YAML document is refused by validation and by every edit:
# only the first document is checked, and an edit re-encodes only the first, so
# `config set` must not silently drop the rest. The single-document twin edits.
case_ok=true
validate_cfg multi-doc 'version: 1' 'retention:' '  items: |-' '    30d' '---' 'integrations:' '  x:' '    bearer_token: file:///run/secrets/multi_doc_probe'
[[ "$validate_rc" -eq 1 && "$validate_out" == *'single YAML document'* ]] || case_ok=false
cp "$TMP/multi-doc.yaml" "$TMP/multi-doc.before"
set_rc=0
set_out=$(timeout 120 go run ./cmd/threattracker config set --file "$TMP/multi-doc.yaml" retention.items 60d 2>&1) || set_rc=$?
[[ "$set_rc" -ne 0 && "$set_out" == *'single YAML document'* ]] && cmp -s "$TMP/multi-doc.yaml" "$TMP/multi-doc.before" || case_ok=false
validate_cfg trailing-doc 'version: 1' 'retention:' '  items: 30d' '---'
[[ "$validate_rc" -eq 1 && "$validate_out" == *'single YAML document'* ]] || case_ok=false
validate_cfg single-doc '---' 'version: 1' 'retention:' '  items: |-' '    30d'
set_rc=0
timeout 120 go run ./cmd/threattracker config set --file "$TMP/single-doc.yaml" retention.items 60d >/dev/null 2>&1 || set_rc=$?
[[ "$validate_rc" -eq 0 && "$set_rc" -eq 0 ]] && grep -q '60d' "$TMP/single-doc.yaml" || case_ok=false
report 'a second YAML document makes the file invalid and config set refuses it, leaving the file unchanged; a single document edits' "$case_ok"

printf 'quit\n' >&3
exec 3>&-
unset COMMAND_FD
wait "$DRIVER_PID"
DRIVER_PID=
printf '%s passed, %s failed\n' "$passed" "$failed"
cat "$TMP/events.jsonl"
if [[ "$failed" -ne 0 ]]; then
	exit 1
fi
