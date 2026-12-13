#!/usr/bin/env bash
# End-to-end proof for the macOS Keychain provider (design §4.7): `make init`
# stores the startup secrets as Keychain items without a secret ever on a command
# line, `make unlock` reads them on the host and delivers them, the worker
# resolves keychain:// references, the sealing key rotates inside the Keychain
# (also when interrupted), the web API gives the add-generic-password command
# without any value, and AWS Secrets Manager is refused.
#
# It never touches the login keychain: it creates throwaway keychain files in a
# scratch directory (random passwords) and points the scripts and the CLI at them
# with TT_KEYCHAIN_FILE, a test-only variable (see scripts/secrets-common.sh; it
# is honoured only with TT_E2E_HARNESS=1, which this suite sets, and the Go code
# reads it only in a build with the e2e tag, so it uses the e2e-tagged CLI through
# TT_CLI, and the suite checks a default build does not know the variable). That
# is not trusted to hold: a `security` shim first on PATH REFUSES (exit 97, logged)
# every item operation, `security -i` line or keychain-setting change that does not
# name a keychain file in the scratch directory, and the suite FAILS if it ever had
# to refuse one. Every suite command, injected second commands included, names the
# throwaway keychain file. The suite also counts (names only, never a value) the
# login-keychain items whose service is one the suite uses, before and after, and
# fails if they differ. The shim records every argument the tool is started with,
# so "no secret on a command line" is checked against the real arguments, and a
# `ps` sampler runs during the writes as a second witness. The user's keychain
# search list is compared before and after. Every key check has a negative twin
# that fails against a deliberately broken variant. No secret value is printed:
# the worker reports a SHA-256 of what it holds (only in the image built with the
# e2e tag), and every log shown on a failure goes through redact().
#
# macOS only (the Keychain). Elsewhere it runs the checks that need no Keychain
# (AWS removal, the refusal of the Keychain choice) and says what it skipped.
# Needs bash, Docker with Compose, Python 3, OpenSSL, curl and Go.
#
# It uses a unique Compose project, image names, scratch directory and a free
# host port, so it can run beside another suite and never touches a stack it did
# not start.

set -uo pipefail

# The marker that lets the shell scripts honour TT_KEYCHAIN_FILE, TT_KEYCHAIN_TEST_OS
# and TT_CLI (scripts/secrets-common.sh); without it they are ignored with a warning.
caller_harness=${TT_E2E_HARNESS:-} # what the caller set, for the one test-only stop switch below
export TT_E2E_HARNESS=1

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-kc-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-kc-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
passed=0
failed=0
stack_up=0
keychains=()
sampler_pid=
real_security=$(command -v security || true)
true_security=$real_security # the Apple tool itself; once the guard shim exists real_security is the shim
on_macos=0
[ "$(uname -s)" = Darwin ] && [ -n "$real_security" ] && on_macos=1
# The services (never values) the suite creates items under. The login keychain
# is searched for exactly these before and after the run.
suite_services=(threattracker ttquote negsvc)
parse_login_dump() { # a `security dump-keychain` listing on stdin: "service<TAB>account" of the suite services' items
  python3 -I -c '
import re, sys
services = set(sys.argv[1:])
acct = svce = None
rows = []
def flush():
    global acct, svce
    if svce in services:
        rows.append("%s\t%s" % (svce, acct))
    acct = svce = None
for line in sys.stdin:
    if line.startswith("keychain:"):
        flush()
        continue
    m = re.match(r"\s+\"(acct|svce)\"<blob>=\"(.*)\"", line)
    if m:
        if m.group(1) == "acct":
            acct = m.group(2)
        else:
            svce = m.group(2)
flush()
print("\n".join(sorted(rows)))' "${suite_services[@]}"
}
searchlist_failed=0
searchlist_unchanged() { # TOOL: both queries succeed now AND succeeded before, and the answers equal the earlier ones
  local now_list now_default
  [ "$searchlist_failed" -eq 0 ] || return 1
  now_list=$("$1" list-keychains -d user 2>/dev/null) || return 1
  now_default=$("$1" default-keychain -d user 2>/dev/null) || return 1
  [ "$now_list" = "$list_before" ] && [ "$now_default" = "$default_before" ]
}
login_items_failed=0
login_items() { # attributes only (no -d, no -g): never a value. A failed dump is a failure, not an empty list.
  local dump
  if ! dump=$("$true_security" dump-keychain 2>/dev/null); then
    login_items_failed=1
    return 1
  fi
  printf '%s\n' "$dump" | parse_login_dump
}
if [ "$on_macos" -eq 1 ]; then
  searchlist_failed=0 # a failed query is a failure of the suite, never "unchanged"
  list_before=$("$real_security" list-keychains -d user 2>/dev/null) || searchlist_failed=1
  default_before=$("$real_security" default-keychain -d user 2>/dev/null) || searchlist_failed=1
  login_before=$(login_items) || login_items_failed=1
fi
shim_violations=

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() { failed=$((failed + 1)); printf 'FAIL %s\n' "$1"; }
check() {
  label=$1
  shift
  if "$@"; then pass "$label"; else fail "$label"; fi
}
# expect_fail LABEL CMD...: a check is only worth anything if it can fail.
expect_fail() {
  label=$1
  shift
  if "$@"; then fail "negative: $label (check passed but should have failed)"; else pass "negative: $label"; fi
}
not() { ! "$@"; }
contains() { grep -qF -- "$2" "$1"; } # FILE TEXT
show_log() { redact <"$1"; }
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
sha256_of_text() { printf '%s' "$1" | openssl dgst -sha256 -r | cut -d' ' -f1; }
sha256_of_file() { openssl dgst -sha256 -r <"$1" | cut -d' ' -f1; }
poll() {
  local n=$1
  shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done
  return 1
}
jget() { python3 -c 'import sys, json; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"; }

compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.keychain.yaml")

cleanup() {
  status=$?
  trap - EXIT
  [ -z "$sampler_pid" ] || kill "$sampler_pid" 2>/dev/null
  chmod -R u+rwx "$scratch" >/dev/null 2>&1
  if [ "$stack_up" -eq 1 ]; then
    if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  fi
  docker image rm "$project:local" "$project-postgres:local" "$project-smokescreen:local" >/dev/null 2>&1 || true
  if [ "$on_macos" -eq 1 ]; then
    for kc in ${keychains[@]+"${keychains[@]}"}; do
      "$real_security" delete-keychain "$kc" >/dev/null 2>&1 || true
    done
    left=0
    for kc in ${keychains[@]+"${keychains[@]}"}; do [ ! -e "$kc" ] || left=$((left + 1)); done
    if [ "$left" -eq 0 ]; then pass 'throwaway keychain files deleted'; else fail 'throwaway keychain files deleted'; fi
    if [ -n "$shim_violations" ]; then
      if [ ! -s "$shim_violations" ]; then pass 'the security guard never had to refuse a command (every command named the throwaway keychain)'; else fail 'the security guard had to refuse a command: some command did not name the throwaway keychain'; sed 's/^/  refused: /' "$shim_violations"; fi
    fi
    login_after=$(login_items) || login_items_failed=1
    if [ "$login_items_failed" -eq 1 ]; then
      fail 'the login keychain item listing (security dump-keychain) failed, so nothing can be said about it'
    elif [ "$login_after" = "$login_before" ]; then
      pass "the login keychain has exactly the items it had before, for every service the suite uses ($(printf '%s ' "${suite_services[@]}"): $(printf '%s' "$login_before" | grep -c .) item(s) before, $(printf '%s' "$login_after" | grep -c .) after)"
    else
      fail 'the login keychain changed: items of a suite service were added or removed'
      printf 'login keychain items (service, account; no values) before:\n%s\nafter:\n%s\n' "$login_before" "$login_after"
    fi
    if searchlist_unchanged "$real_security"; then
      pass "the user's keychain search list and default keychain are exactly as before"
    else
      fail "the user's keychain search list and default keychain are exactly as before (or a query failed, so nothing can be said)"
    fi
  fi
  rm -rf "$scratch"
  printf '%s passed, %s failed\n' "$passed" "$failed"
  if [ "$failed" -ne 0 ]; then status=1; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ── Build the CLI, the e2e-tagged CLI and a small probe ─────────────────────

# The probe's source lives in the scratch directory; `go build -overlay` presents
# it to the module as cmd/.keychain-probe/main.go without creating anything in
# the repository.
mkdir -p "$scratch/probe-src"
cat >"$scratch/probe-src/main.go" <<'GO'
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/argon2"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/secrets"
)

func main() {
	switch os.Args[1] {
	case "phc":
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		key := argon2.IDKey([]byte(os.Getenv("PROBE_PASSWORD")), salt, 3, 64*1024, 4, 32)
		fmt.Printf("$argon2id$v=19$m=65536,t=3,p=4$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
	case "pubof": // KEYFILE: the public key of a private key file
		content, err := secrets.Read(os.Args[2])
		must(err)
		priv, err := secrets.ParsePrivateKey(content)
		must(err)
		pub, err := secrets.PublicFrom(priv)
		must(err)
		fmt.Println(secrets.FormatPublicKey(pub))
	case "kcround": // SERVICE NAME [keep]: store stdin as the item, read it back, print its SHA-256 (or the error)
		value, err := io.ReadAll(os.Stdin)
		must(err)
		got, err := secrets.E2EKeychainRoundTrip(os.Args[2], os.Args[3], string(value), len(os.Args) > 4)
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		sum := sha256.Sum256([]byte(got))
		fmt.Println("ok", hex.EncodeToString(sum[:]))
	case "kcrm": // SERVICE NAME
		must(secrets.E2EKeychainRemove(os.Args[2], os.Args[3]))
	case "open": // CONFIG PATH KEYFILE: SHA-256 of the sealed value at PATH, opened with the key
		raw, err := os.ReadFile(os.Args[2])
		must(err)
		cfg, _ := config.CheckRaw(raw)
		var ref string
		for _, use := range config.Refs(cfg) {
			if use.Path == os.Args[3] {
				ref = string(use.Ref)
			}
		}
		content, err := secrets.Read(os.Args[4])
		must(err)
		priv, err := secrets.ParsePrivateKey(content)
		must(err)
		pub, err := secrets.PublicFrom(priv)
		must(err)
		plain, err := secrets.Open(pub, priv, ref)
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		sum := sha256.Sum256(plain)
		fmt.Println("ok", hex.EncodeToString(sum[:]))
	}
}

func must(err error) {
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(2)
	}
}
GO
printf '{"Replace":{"%s":"%s"}}' "$repo_root/cmd/.keychain-probe/main.go" "$scratch/probe-src/main.go" >"$scratch/overlay.json"
if (cd "$repo_root" && go build -tags e2e -overlay "$scratch/overlay.json" -o "$scratch/probe" ./cmd/.keychain-probe && CGO_ENABLED=0 go build -o "$scratch/tt" ./cmd/threattracker && CGO_ENABLED=0 go build -tags e2e -o "$scratch/tt-e2e" ./cmd/threattracker) >"$scratch/build.log" 2>&1; then
  pass 'build the CLI, the e2e-tagged CLI and the probe'
else
  fail 'build the CLI, the e2e-tagged CLI and the probe'
  show_log "$scratch/build.log"
  exit 1
fi
tt() { "$scratch/tt" "$@"; }
probe() { "$scratch/probe" "$@"; }

# ── f. AWS Secrets Manager is refused (needs no Keychain) ───────────────────

aws_message='AWS Secrets Manager is not supported'
mkdir -p "$scratch/aws"
printf 'version: 1\nsecrets:\n  provider: aws-sm\n' >"$scratch/aws/provider.yaml"
printf 'version: 1\nsecrets:\n  provider: keychain\n  aws_sm:\n    region: us-east-1\n' >"$scratch/aws/block.yaml"
printf 'version: 1\nintegrations:\n  x:\n    bearer_token: aws-sm://threattracker/x#key\n' >"$scratch/aws/ref.yaml"
printf 'version: 1\nsecrets:\n  provider: keychain\nintegrations:\n  x:\n    bearer_token: keychain://threattracker/x-token\n' >"$scratch/aws/twin.yaml"
refused_with_message() { # FILE: validation fails, and says why
  local out rc=0
  out=$(tt config validate --file "$1" 2>&1) || rc=$?
  [ "$rc" -eq 1 ] && [[ $out == *"$aws_message"* ]]
}
check 'f: provider: aws-sm is refused with the clear message' refused_with_message "$scratch/aws/provider.yaml"
check 'f: an old aws_sm: block is refused with the clear message (no crash)' refused_with_message "$scratch/aws/block.yaml"
check 'f: an aws-sm:// reference is refused with the clear message' refused_with_message "$scratch/aws/ref.yaml"
expect_fail 'f: a config that names no AWS Secrets Manager is not refused with that message' refused_with_message "$scratch/aws/twin.yaml"
rc=0
tt config set integrations.x.bearer_token 'aws-sm://threattracker/x#key' --file "$scratch/aws/twin.yaml" >"$scratch/aws/set.out" 2>&1 || rc=$?
check 'f: config set refuses an aws-sm:// reference' [ "$rc" -ne 0 ]
rc=0
TT_SECRETS_PROVIDER=aws-sm "$repo_root/scripts/init.sh" >"$scratch/aws/init.out" 2>&1 || rc=$?
check 'f: make init with TT_SECRETS_PROVIDER=aws-sm exits 2 with the message' bash -c "[ '$rc' -eq 2 ] && grep -q '$aws_message' '$scratch/aws/init.out'"
rc=0
TT_CONFIG="$scratch/aws/provider.yaml" TT_SECRETS_STAGE="$scratch/aws/stage" "$repo_root/scripts/unlock.sh" >"$scratch/aws/unlock.out" 2>&1 || rc=$?
check 'f: make unlock with provider aws-sm exits 2 with the message' bash -c "[ '$rc' -eq 2 ] && grep -q '$aws_message' '$scratch/aws/unlock.out'"

# ── Reserved names and letter case (needs no Keychain) ──────────────────────

mkdir -p "$scratch/rs"
rs_config() { # FILE PROVIDER REF1 [REF2]: a config with those references in two fields
  printf 'version: 1\nsecrets:\n  provider: %s\nintegrations:\n    x:\n      bearer_token: %s\n' "$2" "$3" >"$1"
  [ -z "${4:-}" ] || printf '    bluesky:\n      app_password: %s\n' "$4" >>"$1"
}
rs_config "$scratch/rs/ok.yaml" keychain keychain://threattracker/token file:///run/secrets/other
validates() { tt config validate --file "$1" >"$scratch/rs/out" 2>&1; }
refused_saying() { # FILE TEXT: validation fails (exit 1) and says TEXT
  local rc=0
  tt config validate --file "$1" >"$scratch/rs/out" 2>&1 || rc=$?
  [ "$rc" -eq 1 ] && grep -qF -- "$2" "$scratch/rs/out"
}
check 'reserved: a plain keychain item and a plain file reference validate' validates "$scratch/rs/ok.yaml"
rs_config "$scratch/rs/kc-next.yaml" keychain keychain://threattracker/worker_x25519.key.next
rs_config "$scratch/rs/file-next.yaml" keychain file:///run/secrets/worker_x25519.key.next
rs_config "$scratch/rs/file-next-case.yaml" keychain file:///run/secrets/Worker_X25519.Key.Next
rs_config "$scratch/rs/kc-key.yaml" keychain keychain://threattracker/worker_x25519.key
check 'reserved: keychain://<prefix>/worker_x25519.key.next is refused' refused_saying "$scratch/rs/kc-next.yaml" 'startup secret'
check 'reserved: file:///run/secrets/worker_x25519.key.next is refused' refused_saying "$scratch/rs/file-next.yaml" 'startup secret'
check 'reserved: the same in other letter case is refused' refused_saying "$scratch/rs/file-next-case.yaml" 'startup secret'
check 'reserved: the current key stays refused' refused_saying "$scratch/rs/kc-key.yaml" 'startup secret'
expect_fail 'reserved: the refusal check fails for a config that is fine' refused_saying "$scratch/rs/ok.yaml" 'startup secret'
rs_config "$scratch/rs/upper-item.yaml" keychain keychain://threattracker/Token
check 'case: a keychain item with an upper-case letter is refused (items are lower case only)' refused_saying "$scratch/rs/upper-item.yaml" 'lower case only'
rs_config "$scratch/rs/kc-file.yaml" keychain file:///run/secrets/Keychain.token keychain://threattracker/token
check 'case: file:///run/secrets/Keychain.token (the keychain. prefix in any case) is refused' refused_saying "$scratch/rs/kc-file.yaml" 'reserved for macOS Keychain values'
rs_config "$scratch/rs/two-case.yaml" file file:///run/secrets/Token file:///run/secrets/token
check 'case: two file references that differ only in letter case are refused' refused_saying "$scratch/rs/two-case.yaml" 'case-insensitive'
rs_config "$scratch/rs/two-names.yaml" file file:///run/secrets/token file:///run/secrets/token2
check 'case: two different names are fine' validates "$scratch/rs/two-names.yaml"
expect_fail 'case: the collision check fails for two different names' refused_saying "$scratch/rs/two-names.yaml" 'case-insensitive'
# The worker's own staged startup files take part in the case check.
rs_config "$scratch/rs/own-upper.yaml" file file:///run/secrets/DB_TT_WORKER_PASSWORD
rs_config "$scratch/rs/own-canonical.yaml" file file:///run/secrets/db_tt_worker_password
rs_config "$scratch/rs/own-upper-kc.yaml" keychain file:///run/secrets/Db_Tt_Worker_Password
check 'startup: file:///run/secrets/DB_TT_WORKER_PASSWORD (the staged startup file in other letter case) is refused' refused_saying "$scratch/rs/own-upper.yaml" 'case-insensitive'
check 'startup: the same with the keychain provider' refused_saying "$scratch/rs/own-upper-kc.yaml" 'case-insensitive'
check 'startup: the worker password in its canonical spelling stays allowed' validates "$scratch/rs/own-canonical.yaml"
expect_fail 'startup: the refusal check fails for the canonical spelling' refused_saying "$scratch/rs/own-canonical.yaml" 'case-insensitive'
# unlock, with the file provider (no Keychain or Docker needed to refuse).
unlock_with() { # CONFIG: runs unlock against it; output in $scratch/rs/unlock.out
  rc=0
  TT_CONFIG="$1" TT_SECRETS_STORE="$scratch/rs/store" TT_SECRETS_STAGE="$scratch/rs/stage" TT_BIND_ADDR=127.0.0.1 TT_PORT=1 TT_UNLOCK_TIMEOUT=5 \
    "$repo_root/scripts/unlock.sh" >"$scratch/rs/unlock.out" 2>&1 || rc=$?
}
unlock_refuses() { # CONFIG TEXT
  unlock_with "$1"
  [ "$rc" -eq 1 ] && grep -qF -- "$2" "$scratch/rs/unlock.out"
}
check 'reserved: unlock (file provider) refuses a file:// reference to the staged key' unlock_refuses "$scratch/rs/file-next.yaml" 'belongs to another service'
sed 's/provider: keychain/provider: file/' "$scratch/rs/file-next-case.yaml" >"$scratch/rs/file-next-case-file.yaml"
check 'reserved: and in other letter case' unlock_refuses "$scratch/rs/file-next-case-file.yaml" 'belongs to another service'
sed 's/provider: keychain/provider: file/' "$scratch/rs/file-next.yaml" >"$scratch/rs/file-next-file.yaml"
check 'reserved: and with provider file' unlock_refuses "$scratch/rs/file-next-file.yaml" 'belongs to another service'
mkdir -p "$scratch/rs/store"
: >"$scratch/rs/store/worker_x25519.key.next"
rs_config "$scratch/rs/plain.yaml" file file:///run/secrets/other
check 'reserved: unlock refuses to deliver a staged key left in the file store' unlock_refuses "$scratch/rs/plain.yaml" 'interrupted rotation'
rm -f "$scratch/rs/store/worker_x25519.key.next"
check 'case: unlock refuses two references that differ only in letter case' unlock_refuses "$scratch/rs/two-case.yaml" 'case-insensitive'
rs_config "$scratch/rs/kc-file-only.yaml" file file:///run/secrets/Keychain.token
check 'case: and the keychain. prefix in other letter case' unlock_refuses "$scratch/rs/kc-file-only.yaml" 'reserved for macOS Keychain values'
expect_fail 'case: the unlock refusal check fails on output that holds no refusal' bash -c "printf 'unlock: all services loaded' >'$scratch/rs/none.out'; grep -qF 'case-insensitive' '$scratch/rs/none.out'"
check 'startup: unlock refuses DB_TT_WORKER_PASSWORD too (it would overwrite the staged db_tt_worker_password)' unlock_refuses "$scratch/rs/own-upper.yaml" 'case-insensitive'

# ── g. Not macOS: the Keychain choice fails clearly ─────────────────────────

mkdir -p "$scratch/nm"
cp "$repo_root/config/threattracker.example.yaml" "$scratch/nm/config.yaml"
sed '/^  provider:/d' "$scratch/nm/config.yaml" >"$scratch/nm/noprovider.yaml"
fake_linux() { TT_KEYCHAIN_TEST_OS=Linux TT_CONFIG="$scratch/nm/config.yaml" TT_SECRETS_STORE="$scratch/nm/store" TT_SECRETS_STAGE="$scratch/nm/stage" "$@"; }
rc=0
fake_linux env TT_SECRETS_PROVIDER=keychain "$repo_root/scripts/init.sh" >"$scratch/nm/init.out" 2>&1 || rc=$?
check 'g: choosing the Keychain where it does not exist exits 2 and says why' bash -c "[ '$rc' -eq 2 ] && grep -q 'needs macOS' '$scratch/nm/init.out'"
check 'g: and leaves the config as it was' cmp -s "$scratch/nm/config.yaml" "$repo_root/config/threattracker.example.yaml"
check 'g: and creates no secrets store' not test -e "$scratch/nm/store"
rc=0
TT_KEYCHAIN_TEST_OS=Linux TT_CONFIG="$scratch/nm/noprovider.yaml" TT_SECRETS_STAGE="$scratch/nm/stage" "$repo_root/scripts/unlock.sh" >"$scratch/nm/unlock.out" 2>&1 || rc=$?
check 'g: make unlock with no provider set (the default, keychain) fails clearly there too' bash -c "[ '$rc' -eq 2 ] && grep -q 'needs macOS' '$scratch/nm/unlock.out' && grep -q 'encrypted-in-config' '$scratch/nm/unlock.out'"
rc=0
TT_KEYCHAIN_TEST_OS=Linux TT_SECRETS_PROVIDER=sealed TT_CONFIG="$scratch/nm/config.yaml" TT_SECRETS_STORE="$scratch/nm/store" TT_SECRETS_STAGE="$scratch/nm/stage" "$repo_root/scripts/init.sh" >"$scratch/nm/init2.out" 2>&1 || rc=$?
check 'g: the encrypted-in-config choice still works there' [ "$rc" -eq 0 ]
expect_fail 'g: the refusal check fails for an init that succeeded' bash -c "[ '$rc' -eq 2 ]"

# The interactive menu: numbering, and the default for the platform.
cat >"$scratch/pty_run.py" <<'PY'
import os, pty, sys, select, time
text, argv = sys.argv[1], sys.argv[2:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(argv[0], argv)
time.sleep(0.5)
os.write(fd, text.encode())
out = b""
while True:
    r, _, _ = select.select([fd], [], [], 90)
    if not r:
        break
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    out += chunk
os.waitpid(pid, 0)
sys.stdout.write(out.decode(errors="replace"))
PY
pty_run() { python3 "$scratch/pty_run.py" "$@"; } # INPUT CMD...: runs CMD on a terminal, typing INPUT
rm -rf "$scratch/nm/store" "$scratch/nm/stage"
cp "$repo_root/config/threattracker.example.yaml" "$scratch/nm/menu.yaml"
fake_linux env TT_CONFIG="$scratch/nm/menu.yaml" TT_SECRETS_STORE="$scratch/nm/mstore" python3 "$scratch/pty_run.py" $'\n' "$repo_root/scripts/init.sh" >"$scratch/nm/menu.out" 2>&1
check 'g: the menu lists the four choices, Keychain first' bash -c "grep -q '1) macOS Keychain' '$scratch/nm/menu.out' && grep -q '2) 1Password' '$scratch/nm/menu.out' && grep -q '3) Encrypted in the config file' '$scratch/nm/menu.out' && grep -q '4) Plain files' '$scratch/nm/menu.out' && ! grep -q 'AWS' '$scratch/nm/menu.out'"
check 'g: where there is no Keychain the default is 3 (encrypted in the config file)' bash -c "grep -q 'Choice \[3\]' '$scratch/nm/menu.out' && grep -q 'Selected: Encrypted in the config file' '$scratch/nm/menu.out'"
expect_fail 'g: the default check rejects a menu whose default is Keychain' bash -c "grep -q 'Choice \[1\]' '$scratch/nm/menu.out'"

if [ "$on_macos" -ne 1 ]; then
  printf 'NOTE skipped the Keychain suite: it needs macOS and the security tool (this is %s)\n' "$(uname -s)"
  exit 0
fi

# ── Throwaway keychains, and a `security` shim that records every argument ──

mkdir -p "$scratch/shim" "$scratch/kc"
shim_violations="$scratch/shim.violations"
: >"$shim_violations"
# The guard's allowlist: the full path of every scratch keychain file the suite
# created, one per line. A command is accepted only when it matches one of the
# exact command shapes below AND its keychain operand (always the LAST token) is
# exactly one of these lines.
kc_allow="$scratch/kc.allowlist"
: >"$kc_allow"
kc_dir="$scratch/kc"
# The guard. It does NOT imitate Apple's parser (that differs in details: a cap of
# 32 arguments, NUL ends the input, adjacent quoted words split another way). It
# accepts only the exact command shapes the product (internal/secrets/keychain.go,
# scripts/secrets-common.sh) and this suite emit, each one fully anchored regular
# expression, and refuses everything else. Rules:
#   - bytes: only 0x20-0x7e (and the newline between `security -i` lines); any other
#     byte (NUL, tab, CR, 0x7f, 0x80 and up) refuses the whole input; at most 20
#     lines, each at most 3500 bytes, no empty line (one trailing newline is fine);
#   - an argv command has at most 20 arguments, each of a plain character set;
#   - a `security -i` line is one of the five shapes in INPUT_SHAPES: fixed command
#     word and option order; names are 1-128 characters of [A-Za-z0-9._-] (bare or
#     in double quotes); a value is bare ([A-Za-z0-9+/=._-]) or one double-quoted
#     string whose only escapes are \" and \\ (so no adjacent quoted words and no
#     text touching a quote); the LAST token is the keychain path in double quotes;
#   - the keychain path must be an allowlisted line (whole-string match), its
#     directory exactly the suite's scratch keychain directory, and, when it
#     exists, a regular file that is not a symlink (lstat, at use time). It may be
#     missing only for create-keychain, for the later lines of the same input that
#     use a path an earlier line created, and for delete-keychain.
# On a refusal it prints the command word only (never a value or a path).
cat >"$scratch/shim/guard.py" <<'PY'
import os
import re
import stat
import sys

allow_file, kc_dir, mode = sys.argv[1], sys.argv[2], sys.argv[3]
allow = set(line.rstrip("\n") for line in open(allow_file) if line.strip())

MAX_LINE = 3500
MAX_LINES = 20
MAX_ARGS = 20

NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
SQ = r'(?:%s|"%s")' % (NAME, NAME)  # a service or account: bare or quoted
BARE = r"[A-Za-z0-9+/=._-]{1,3000}"  # an unquoted value
QUOTED = r'"(?:[ !#-\[\]-~]|\\["\\])*"'  # one double-quoted string; only \" and \\ escape
PW = r"[A-Za-z0-9]{1,64}"
PATHCH = r"[A-Za-z0-9._/+=@-]+"
QPATH = r'"(?P<p>%s)"' % PATHCH

# `security -i` lines: (command word, pattern). The path is the last token.
INPUT_SHAPES = [
    ("add-generic-password", r"add-generic-password(?: -U)? -s %s -a %s -w (?:%s|%s) %s" % (SQ, SQ, BARE, QUOTED, QPATH)),
    ("delete-generic-password", r"delete-generic-password -s %s -a %s %s" % (SQ, SQ, QPATH)),
    ("create-keychain", r"create-keychain -p %s %s" % (PW, QPATH)),
    ("set-keychain-settings", r"set-keychain-settings -t [0-9]{1,6} %s" % QPATH),
    ("unlock-keychain", r"unlock-keychain -p %s %s" % (PW, QPATH)),
]
# Commands started with arguments (a secret is never in one, so no add here). The
# arguments are joined with single spaces after each was checked to hold no space.
ARGV_SHAPES = [
    ("find-generic-password", r"find-generic-password -s (?:%s) -a (?:%s)(?: -w)? (?P<p>%s)" % (NAME, NAME, PATHCH)),
    ("delete-generic-password", r"delete-generic-password -s (?:%s) -a (?:%s) (?P<p>%s)" % (NAME, NAME, PATHCH)),
    ("delete-keychain", r"delete-keychain (?P<p>%s)" % PATHCH),
    # The one deliberate exception: the suite's own negative twin ("the checks notice a
    # secret on a command line") writes a made-up value, with this fixed service and
    # account, to a scratch keychain on purpose.
    ("add-generic-password", r"add-generic-password -s negsvc -a neg -w neg-[0-9a-f]{24} (?P<p>%s)" % PATHCH),
]
INPUT_RE = [(w, re.compile(p, re.ASCII)) for w, p in INPUT_SHAPES]
ARGV_RE = [(w, re.compile(p, re.ASCII)) for w, p in ARGV_SHAPES]
ARG_RE = re.compile(r"[A-Za-z0-9._/+=@-]+", re.ASCII)


def word(s):
    """The command word for a message, only when it is a plain word."""
    w = s.split(" ", 1)[0]
    return w if re.fullmatch(r"[a-z-]{1,40}", w) else "?"


def path_refusal(cmd, p, created):
    if p not in allow:
        return "a keychain that is not a scratch keychain the suite created (%s)" % cmd
    if os.path.dirname(p) != kc_dir or os.path.islink(kc_dir):
        return "a keychain outside the scratch keychain directory (%s)" % cmd
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        if cmd == "create-keychain" or cmd == "delete-keychain" or p in created:
            return None
        return "a keychain file that is not there (%s)" % cmd
    except OSError:
        return "a keychain file that cannot be inspected (%s)" % cmd
    if not stat.S_ISREG(st.st_mode):  # a symlink, a directory, a device: not a throwaway file
        return "a keychain path that is not a regular file (%s)" % cmd
    return None


def match(shapes, text):
    for cmd, rx in shapes:
        m = rx.fullmatch(text)
        if m:
            return cmd, m.group("p")
    return None


def check_argv(args):
    if not args:
        return "an empty command"
    if len(args) > MAX_ARGS:
        return "more than %d arguments (%s)" % (MAX_ARGS, word(args[0]))
    for a in args:
        if not ARG_RE.fullmatch(a):
            return "an argument outside the plain character set (%s)" % word(args[0])
    m = match(ARGV_RE, " ".join(args))
    if not m:
        return "a command that is none of the allowed shapes (%s)" % word(args[0])
    return path_refusal(m[0], m[1], set())


def check_input(data):
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return "input with a byte above 0x7f"
    for ch in text:
        if (ord(ch) < 0x20 and ch != "\n") or ord(ch) == 0x7F:
            return "input with a control character (NUL, tab, CR, ...)"
    if text.endswith("\n"):
        text = text[:-1]
    if not text:
        return "empty input"
    lines = text.split("\n")
    if len(lines) > MAX_LINES:
        return "more than %d lines" % MAX_LINES
    created = set()
    for line in lines:
        if not line:
            return "an empty line"
        if len(line) > MAX_LINE:
            return "a line over %d bytes" % MAX_LINE
        m = match(INPUT_RE, line)
        if not m:
            return "a line that is none of the allowed shapes (%s)" % word(line)
        why = path_refusal(m[0], m[1], created)
        if why:
            return why
        if m[0] == "create-keychain":
            created.add(m[1])
    return None


if mode == "argv":
    why = check_argv(sys.argv[4:])
else:  # "input": stdin is the `security -i` input
    why = check_input(sys.stdin.buffer.read())
if why:
    print(why)
    sys.exit(1)
PY
write_shim() { # DEST TRUE_SECURITY ARGV_LOG VIOLATIONS: the guard around TRUE_SECURITY
  {
    printf '#!/usr/bin/env bash\n'
    printf 'true_security=%q\nargv_log=%q\nguard=%q\nallow=%q\nkcdir=%q\n' "$2" "$3" "$scratch/shim/guard.py" "$kc_allow" "$kc_dir"
    # shellcheck disable=SC2016 # the shim, not this script, expands the variable
    printf 'violations=${TT_SHIM_VIOLATIONS:-%q}\n' "$4"
    cat <<'SHIM'
# The suite's `security` guard. It records every argument the tool is started
# with, and REFUSES (exit 97, logged by command name only, never a value) anything
# it cannot prove is aimed at a throwaway keychain. It does not parse the way
# Apple's tool does: a command (each line of `security -i` input too) passes only
# when it matches one of a few exact command shapes (see guard.py) whose last token
# is an allowlisted scratch keychain file that is a regular file, not a symlink.
# Everything else is refused. Only the two read-only search-list queries the suite
# uses to compare "before" and "after" pass without a path, in exactly this form.
printf '%s\n' "$*" >>"$argv_log"
refuse() { # REASON: log and stop
  printf 'security shim: refused (%s)\n' "$1" >&2
  printf '%s\n' "$1" >>"$violations"
  exit 97
}
[ "$#" -gt 0 ] || refuse 'no arguments (interactive mode)'
if [ "$#" -eq 3 ] && [ "$2" = -d ] && [ "$3" = user ] && { [ "$1" = list-keychains ] || [ "$1" = default-keychain ]; }; then
  exec "$true_security" "$@"
fi
if [ "$1" = -i ]; then
  [ "$#" -eq 1 ] || refuse 'security -i with extra arguments'
  tmp=$(mktemp "${TMPDIR:-/tmp}/tt-shim.XXXXXX") || refuse 'mktemp failed'
  trap 'rm -f "$tmp"' EXIT
  cat >"$tmp"
  why=$(python3 -I "$guard" "$allow" "$kcdir" input <"$tmp") || refuse "security -i input: ${why:-unparsable}"
  # A write is held for a moment before it runs, so the ps sampler can be shown
  # to have seen it. Its input is not read here beyond the check, only passed on.
  sleep 0.3
  "$true_security" "$@" <"$tmp"
  exit $?
fi
why=$(python3 -I "$guard" "$allow" "$kcdir" argv "$@") || refuse "${why:-unparsable}"
exec "$true_security" "$@"
SHIM
  } >"$1"
  chmod 0755 "$1"
}
write_shim "$scratch/shim/security" "$true_security" "$scratch/security.argv" "$shim_violations"
export PATH="$scratch/shim:$PATH"
real_security="$scratch/shim/security" # from here on every suite command, not only the scripts', goes through the guard
: >"$scratch/security.argv"

new_keychain() { # PATH: a keychain file with a random password, unlocked, not on any search list
  local pw
  pw=$(openssl rand -hex 12)
  printf '%s\n' "$1" >>"$kc_allow" # allowlisted before it exists: the suite chose this file
  printf 'create-keychain -p %s "%s"\nset-keychain-settings -t 7200 "%s"\nunlock-keychain -p %s "%s"\n' "$pw" "$1" "$1" "$pw" "$1" | "$real_security" -i >/dev/null 2>&1 || return 1
  keychains+=("$1")
}
kc_main="$scratch/kc/main.keychain-db"
if new_keychain "$kc_main"; then pass 'create a throwaway keychain (random password, not on the search list)'; else fail 'create a throwaway keychain'; exit 1; fi
check 'creating it did not change the user keychain search list or default keychain (both queries succeeded)' searchlist_unchanged "$real_security"

mkdir -p "$scratch/config" "$scratch/certs"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_KEYCHAIN_FILE="$kc_main"
# The Go code reads TT_KEYCHAIN_FILE only in a build with the e2e tag, so the
# scripts run the e2e-tagged CLI (TT_CLI); a default build does not know it.
export TT_CLI="$scratch/tt-e2e"
check 'the e2e-tagged CLI reads TT_KEYCHAIN_FILE' grep -qF TT_KEYCHAIN_FILE "$scratch/tt-e2e"
check 'a default build does not contain the TT_KEYCHAIN_FILE override at all' not grep -qF TT_KEYCHAIN_FILE "$scratch/tt"
expect_fail 'the default-build check sees the variable in the e2e build' not grep -qF TT_KEYCHAIN_FILE "$scratch/tt-e2e"
check 'reserved: unlock (keychain provider) refuses a keychain:// reference to the staged key' unlock_refuses "$scratch/rs/kc-next.yaml" 'belongs to another service'
check 'reserved: unlock (keychain provider) refuses an upper-case keychain item' unlock_refuses "$scratch/rs/upper-item.yaml" 'lower-case'
TT_PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || exit 1
export TT_BIND_ADDR=127.0.0.1 TT_PORT
cat >"$scratch/compose.keychain.yaml" <<YAML
services:
  web:
    image: $project:local
    build:
      args:
        GO_TAGS: e2e
  worker:
    image: $project:local
    build:
      args:
        GO_TAGS: e2e
    environment:
      TT_E2E_LOG_SEALED_DIGESTS: "1"
  migrate:
    image: $project:local
    build:
      args:
        GO_TAGS: e2e
  postgres:
    image: $project-postgres:local
  egress-proxy:
    image: $project-smokescreen:local
YAML
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.keychain.yaml"

# The helpers the scripts use, to seed and read test items.
# shellcheck source=secrets-common.sh
. "$repo_root/scripts/secrets-common.sh"
kc_item_sha() { kc_read "$1" | tr -d '\n' | openssl dgst -sha256 -r | cut -d' ' -f1; }
kc_has() { kc_exists "$1"; }
kc_value_to() { kc_read "$1" >"$2" && chmod 0600 "$2"; } # ITEM FILE (a test-only copy of a key, in the scratch directory)
argv_has() { grep -qF -- "$1" "$scratch/security.argv"; }
sync_port() { sed "s/^  port: 8443.*/  port: $TT_PORT/" "$TT_CONFIG" >"$scratch/config.new" && cat "$scratch/config.new" >"$TT_CONFIG"; }

# ── a. make init with the Keychain: items, idempotent, nothing on argv ──────

ps_log="$scratch/ps.log"
: >"$ps_log"
( while :; do ps -axww -o args= >>"$ps_log"; sleep 0.02; done ) &
sampler_pid=$!
if env TT_SECRETS_PROVIDER=keychain "$repo_root/scripts/init.sh" >"$scratch/init1.log" 2>&1; then pass 'make init (keychain provider) succeeds'; else fail 'make init (keychain provider) succeeds'; show_log "$scratch/init1.log"; exit 1; fi
kill "$sampler_pid" 2>/dev/null
sampler_pid=
sync_port
kc_setup
startup_items="db_postgres_password db_tt_migrate_password db_tt_web_password db_tt_worker_password worker_x25519.key"
all_present() { local n; for n in $startup_items; do kc_has "$n" || return 1; done; }
check 'init stored every startup secret as a Keychain item' all_present
check 'init reported 4 created' contains "$scratch/init1.log" '4 created, 0 kept'
check 'init wrote nothing to the file store' not test -e "$TT_SECRETS_STORE"
check 'init recorded secrets.provider: keychain' grep -Eq '^  provider: keychain' "$TT_CONFIG"
pub_before=$(sed -n 's/^  sealing_public_key: "\(x25519:[^"]*\)".*/\1/p' "$TT_CONFIG")
check 'init recorded the sealing public key' test -n "$pub_before"
snap_items() { local n; for n in $startup_items; do printf '%s %s\n' "$n" "$(kc_item_sha "$n")"; done >"$1"; }
snap_items "$scratch/before.sha"
secret_values=()
for n in $startup_items; do secret_values+=("$(kc_read "$n")"); done
# Nothing on a command line: the real arguments of every security call, and a ps sampler.
any_value_on_argv() { local v; for v in "${secret_values[@]}"; do grep -qF -- "$v" "$1" && return 0; done; return 1; }
check 'the security shim recorded the calls init made' test "$(wc -l <"$scratch/security.argv")" -gt 8
check 'no startup secret appears in any security command line' not any_value_on_argv "$scratch/security.argv"
check 'the ps sampler took samples during the writes' test "$(wc -l <"$ps_log")" -gt 100
ps_writes() { grep -c 'shim/security -i$' "$1" || true; } # samples that caught a write (security -i) running
check 'the ps sampler observed at least one write (security -i) in progress' test "$(ps_writes "$ps_log")" -ge 1
check 'and the shim saw writes (-i calls) go through' test "$(grep -c '^-i$' "$scratch/security.argv")" -ge 5
check 'no startup secret appears in the process list during the writes' not any_value_on_argv "$ps_log"
check 'init printed no secret' not any_value_on_argv "$scratch/init1.log"
# Negative twins: the same checks catch a secret that is on a command line.
neg_value="neg-$(openssl rand -hex 12)"
secret_values+=("$neg_value")
: >"$scratch/ps.neg"
( while :; do ps -axww -o args= >>"$scratch/ps.neg"; sleep 0.02; done ) &
sampler_pid=$!
sh -c 'sleep 1; :' "$neg_value"
kill "$sampler_pid" 2>/dev/null
sampler_pid=
"$scratch/shim/security" add-generic-password -s negsvc -a neg -w "$neg_value" "$kc_main" >/dev/null 2>&1
expect_fail 'the ps check sees a secret that is on a command line' not any_value_on_argv "$scratch/ps.neg"
expect_fail 'the "observed a write" check fails for a sample taken while no write ran' test "$(ps_writes "$scratch/ps.neg")" -ge 1
expect_fail 'the argv check sees a secret that is on a command line (the broken write: -w VALUE)' not any_value_on_argv "$scratch/security.argv"
secret_values=("${secret_values[@]:0:5}")
# Idempotent.
if env TT_SECRETS_PROVIDER=keychain "$repo_root/scripts/init.sh" >"$scratch/init2.log" 2>&1; then pass 'a second make init succeeds'; else fail 'a second make init succeeds'; show_log "$scratch/init2.log"; fi
check 'the second init reported 0 created, 4 kept' contains "$scratch/init2.log" '0 created, 4 kept'
unchanged() { snap_items "$scratch/now.sha" && cmp -s "$scratch/before.sha" "$scratch/now.sha"; }
check 'every item is byte for byte what it was' unchanged
check 'the public key in the config is unchanged' [ "$(sed -n 's/^  sealing_public_key: "\(x25519:[^"]*\)".*/\1/p' "$TT_CONFIG")" = "$pub_before" ]
# Negative twin: an item deleted and regenerated is caught by the same comparison.
printf 'delete-generic-password -s %s -a db_tt_web_password "%s"\n' "$kc_service" "$kc_main" | "$real_security" -i >/dev/null 2>&1
env TT_SECRETS_PROVIDER=keychain "$repo_root/scripts/init.sh" >"$scratch/init3.log" 2>&1
check 'init regenerates only the item that was missing' contains "$scratch/init3.log" '1 created, 3 kept'
expect_fail 'the unchanged check notices a regenerated item' unchanged
secret_values[2]=$(kc_read db_tt_web_password)
check 'the regenerated item also went to security on stdin only (not on a command line)' not any_value_on_argv "$scratch/security.argv"
# The key is private to the Keychain: copy it out only to open values below.
kc_value_to worker_x25519.key "$scratch/key.current"
check 'the private key in the Keychain matches the public key in the config' [ "$(probe pubof "$scratch/key.current")" = "$(sed -n 's/^  sealing_public_key: "\(x25519:[^"]*\)".*/\1/p' "$TT_CONFIG")" ]

# ── Quoting and control characters in what reaches `security -i` ────────────

# The Go write path takes any value; every one must come back exactly, and a
# newline, carriage return or NUL must be refused before anything is written.
rt_service=ttquote
round_trip() { # NAME: stdin is the value; prints "ok <sha256 of what came back>" or "error: ..."
  probe kcround "$rt_service" "$1"
}
value_roundtrips() { # TEXT: a value with those exact bytes goes in and comes out
  [ "$(printf '%s' "$1" | round_trip rt-item)" = "ok $(sha256_of_text "$1")" ]
}
# shellcheck disable=SC2016 # the dollar signs and backticks are the point: they must stay literal
fixtures=('with "double" quotes' 'back\slash and \\ two' 'a b  c   spaces' "it's single" $'mix "\\" end\\' '$HOME `id` $(id)' '# not a comment' 'trailing space ' ';|&<>*?[]{}~!%^=,:')
n=0
for fx in "${fixtures[@]}"; do
  n=$((n + 1))
  check "quoting: fixture $n (quotes, backslashes, spaces, shell and comment characters) round-trips exactly through security -i" value_roundtrips "$fx"
done
roundtrip_claims_other() { [ "$(printf 'a b' | round_trip rt-item)" = "ok $(sha256_of_text 'a  b')" ]; }
expect_fail 'quoting: the round-trip check notices a value that changed on the way' roundtrip_claims_other
injected='kc-injected'
refused_and_not_written() { # PROBE-ARGS...: the probe refuses (exit 1, "unsafe"), and the injected item does not exist
  local out
  out=$(printf '%s' "$1" | probe kcround "$rt_service" "${2:-rt-item}" 2>&1) && return 1
  [[ $out == *'control character'* ]] || return 1
  ! "$real_security" find-generic-password -s "$rt_service" -a "$injected" "$kc_main" >/dev/null 2>&1 &&
    ! "$real_security" find-generic-password -s "$rt_service" -a "${2:-rt-item}" "$kc_main" >/dev/null 2>&1
}
nl_value=$'val"\nadd-generic-password -s '"$rt_service"' -a '"$injected"' -w injected'
check 'newline: a value with a newline (and a second command in it) is refused and nothing is written' refused_and_not_written "$nl_value"
check 'newline: a value with a carriage return is refused and nothing is written' refused_and_not_written $'x\ry'
check 'newline: a value with a tab or other control character is refused and nothing is written' refused_and_not_written $'x\ty'
nul_refused() {
  local out
  out=$(printf 'a\0b' | probe kcround "$rt_service" rt-item 2>&1) && return 1
  [[ $out == *'control character'* ]] && ! "$real_security" find-generic-password -s "$rt_service" -a rt-item "$kc_main" >/dev/null 2>&1
}
check 'newline: a value with a NUL is refused and nothing is written' nul_refused
name_refused() { # an item name with a newline
  local out
  out=$(printf 'v' | probe kcround "$rt_service" $'nm\nadd-generic-password -s '"$rt_service"' -a '"$injected"' -w x' 2>&1) && return 1
  [[ $out == *'control character'* ]] && ! "$real_security" find-generic-password -s "$rt_service" -a "$injected" "$kc_main" >/dev/null 2>&1
}
check 'newline: an item name with a newline is refused and nothing is written' name_refused
# Negative twin: the same two-line input sent to security -i without the refusal does create the injected item.
# Both commands name the throwaway keychain (the guard would refuse the input otherwise).
printf 'add-generic-password -s %s -a rt-broken -w "x" "%s"\nadd-generic-password -s %s -a %s -w y "%s"\n' "$rt_service" "$kc_main" "$rt_service" "$injected" "$kc_main" | "$real_security" -i >/dev/null 2>&1
expect_fail 'newline: the not-written check sees an injected item when the input is not refused' bash -c "! '$real_security' find-generic-password -s '$rt_service' -a '$injected' '$kc_main' >/dev/null 2>&1"
"$real_security" delete-generic-password -s "$rt_service" -a "$injected" "$kc_main" >/dev/null 2>&1
"$real_security" delete-generic-password -s "$rt_service" -a rt-broken "$kc_main" >/dev/null 2>&1
# The shell write path accepts only a safe character set, and refuses a newline in any argument.
kc_setup
sh_refused() { # ITEM VALUE: kc_write refuses before security is started (the guard saw nothing) and the item does not exist
  local before after
  before=$(wc -l <"$scratch/security.argv")
  kc_write "$1" "$2" >"$scratch/kcw.out" 2>&1 && return 1
  after=$(wc -l <"$scratch/security.argv")
  [ "$before" = "$after" ] || return 1
  # An item name with a control character is not looked up (the guard would refuse that query too).
  { [[ ! $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || ! kc_exists "$1"; } && ! kc_exists "$injected"
}
check 'shell: a value with a newline is refused, nothing written' sh_refused kc-nl $'v\nadd-generic-password -s threattracker -a kc-injected -w y'
check 'shell: an item name with a newline is refused, nothing written' sh_refused $'kc-nl\nadd-generic-password -s threattracker -a kc-injected -w y' value
check 'shell: a value with a carriage return is refused, nothing written' sh_refused kc-cr $'v\rw'
check 'shell: a value with a double quote is refused (the shell path accepts a fixed character set), nothing written' sh_refused kc-q 'a"b'
check 'shell: a value with a backslash is refused, nothing written' sh_refused kc-bs 'a\b'
check 'shell: a value with a space is refused, nothing written' sh_refused kc-sp 'a b'
expect_fail 'shell: the refusal check fails for a value that is accepted' sh_refused kc-ok-item fine-value
"$real_security" delete-generic-password -s threattracker -a kc-ok-item "$kc_main" >/dev/null 2>&1
check 'the refused writes left no item behind' not kc_has kc-nl

# ── Oversized input: refused before `security` runs, nothing written ────────

# Apple's `security -i` reads fixed 4096-byte lines and reads what does not fit
# as another command, so a command over 3072 bytes is refused (Go and shell).
big_value=$(printf 'a%.0s' $(seq 1 3200))
ok_value=$(printf 'b%.0s' $(seq 1 2800))
big_refused() { # PROBE-ARGS...: stdin is the value; refused with "longer than 3072", exit 1, nothing written
  local out
  out=$(printf '%s' "$1" | probe kcround "${2:-$rt_service}" "${3:-rt-big}" 2>&1) && return 1
  [[ $out == *'longer than 3072'* ]] || return 1
  [[ $out != *"${1:0:20}"* ]] || return 1 # no fragment of the value in the message
  ! "$real_security" find-generic-password -s "${2:-$rt_service}" -a "${3:-rt-big}" "$kc_main" >/dev/null 2>&1
}
check 'size: a 3200-byte value is refused before security runs, nothing written, no fragment in the message' big_refused "$big_value"
check 'size: a value just under the bound (2800 bytes) still round-trips exactly' value_roundtrips "$ok_value"
expect_fail 'size: the refusal check fails for a value that is accepted' big_refused "$ok_value"
long_name=$(printf 'n%.0s' $(seq 1 200))
name_too_long() { # the probe refuses a 200-character item name (exit 1, "longer than 3072"), and security was never started
  local out before after
  before=$(wc -l <"$scratch/security.argv")
  out=$(printf 'v' | probe kcround "$rt_service" "$long_name" 2>&1) && return 1
  after=$(wc -l <"$scratch/security.argv")
  [[ $out == *'longer than 3072'* ]] && [ "$before" = "$after" ]
}
check 'size: a 200-character item name is refused, nothing written' name_too_long
long_service=$(printf 's%.0s' $(seq 1 5000))
service_refused() { # a 5000-byte service prefix is not a valid name
  local out
  out=$(printf 'v' | probe kcround "$long_service" rt-big 2>&1) && return 1
  [[ $out == *'not a valid name'* ]]
}
check 'size: a 5000-byte service prefix is refused by the Go backend' service_refused
mkdir -p "$scratch/size"
printf 'version: 1\nsecrets:\n  provider: keychain\n  keychain:\n    service_prefix: %s\n' "$long_service" >"$scratch/size/prefix.yaml"
rc=0
tt config validate --file "$scratch/size/prefix.yaml" >"$scratch/size/prefix.out" 2>&1 || rc=$?
check 'size: config validate refuses a 5000-byte service_prefix' bash -c "[ '$rc' -eq 1 ] && grep -qF 'at most 64 characters' '$scratch/size/prefix.out'"
printf 'version: 1\nsecrets:\n  provider: keychain\n  keychain:\n    service_prefix: %s\nintegrations:\n  x:\n    bearer_token: keychain://%s/%s\n' "$(printf 'p%.0s' $(seq 1 64))" "$(printf 'p%.0s' $(seq 1 64))" "$long_name" >"$scratch/size/item.yaml"
rc=0
tt config validate --file "$scratch/size/item.yaml" >"$scratch/size/item.out" 2>&1 || rc=$?
check 'size: config validate refuses a keychain:// item name of 200 characters' bash -c "[ '$rc' -eq 1 ] && grep -qF 'keychain://<service>/<item>' '$scratch/size/item.out'"
sed 's/service_prefix: .*/service_prefix: threattracker/; s|keychain://[^/]*/.*|keychain://threattracker/okname|' "$scratch/size/item.yaml" >"$scratch/size/fine.yaml"
check 'size: the same config with short names validates' validates "$scratch/size/fine.yaml"
refused_for_size() { ! tt config validate --file "$1" >/dev/null 2>&1; }
check 'size: the long-name config is refused by the same check' refused_for_size "$scratch/size/item.yaml"
expect_fail 'size: the size-refusal check fails for a config with short names' refused_for_size "$scratch/size/fine.yaml"
sh_big_refused() { # the shell path: refused, and the guard saw nothing (the command was never sent)
  local before after
  before=$(wc -l <"$scratch/security.argv")
  kc_write rt-big "$big_value" >"$scratch/kcw.out" 2>&1 && return 1
  after=$(wc -l <"$scratch/security.argv")
  grep -qF 'longer than 3072' "$scratch/kcw.out" && [ "$before" = "$after" ] && ! kc_exists rt-big
}
kc_setup
check 'size: the shell write refuses an oversized command before security is started' sh_big_refused
kc_service_save=$kc_service
kc_service=$long_service
check 'size: the shell refuses a 5000-byte service prefix' not keychain_name_ok "$long_service"
kc_service=$kc_service_save
check 'size: the shell refuses a 200-character item name' not keychain_item_ok "$long_name"
expect_fail 'size: the shell name check fails for a short, valid name' not keychain_item_ok okname
unlock_prefix_config="$scratch/size/unlock.yaml"
printf 'version: 1\nsecrets:\n  provider: keychain\n  keychain:\n    service_prefix: %s\n' "$long_service" >"$unlock_prefix_config"
unlock_with "$unlock_prefix_config"
check 'size: unlock stops on a 5000-byte service prefix before running security' bash -c "[ '$rc' -ne 0 ] && grep -qF 'not a valid name' '$scratch/rs/unlock.out'"

# ── Override variables are test-only ────────────────────────────────────────

harness_probe() { # ENV... : prints keychain_file=<..> cli=<..> after sourcing the common script with that environment
  env -u TT_E2E_HARNESS "$@" bash -c '. "$1/scripts/secrets-common.sh"; printf "kc=%s cli=%s\n" "$keychain_file" "$tt_cli_override"' _ "$repo_root" 2>"$scratch/harness.err"
}
check 'override: without TT_E2E_HARNESS the shell ignores TT_KEYCHAIN_FILE and TT_CLI' bash -c "[ \"\$(env -u TT_E2E_HARNESS TT_KEYCHAIN_FILE=/x TT_CLI=/y bash -c '. \"$repo_root/scripts/secrets-common.sh\"; printf \"kc=%s cli=%s\" \"\$keychain_file\" \"\$tt_cli_override\"' 2>/dev/null)\" = 'kc= cli=' ]"
harness_probe TT_KEYCHAIN_FILE=/x TT_CLI=/y >/dev/null
check 'override: and says so on standard error, once per variable' bash -c "[ \"\$(grep -c 'ignoring TT_' '$scratch/harness.err')\" = 2 ]"
check 'override: with TT_E2E_HARNESS=1 it honours them' bash -c "[ \"\$(TT_E2E_HARNESS=1 TT_KEYCHAIN_FILE=/x TT_CLI=/y bash -c '. \"$repo_root/scripts/secrets-common.sh\"; printf \"kc=%s cli=%s\" \"\$keychain_file\" \"\$tt_cli_override\"' 2>\"$scratch/harness.err2\")\" = 'kc=/x cli=/y' ]"
check 'override: and warns that a test-only override is active' bash -c "[ \"\$(grep -c 'test-only override TT_' '$scratch/harness.err2')\" = 2 ]"
expect_fail 'override: the "ignored" check fails when the marker is set' bash -c "[ \"\$(TT_E2E_HARNESS=1 TT_KEYCHAIN_FILE=/x bash -c '. \"$repo_root/scripts/secrets-common.sh\"; printf \"%s\" \"\$keychain_file\"' 2>/dev/null)\" = '' ]"

# ── The guard itself, and the login-keychain accounting ─────────────────────

# The guard is tested ONLY against a fake executable that records that it was
# started and does nothing else: the real `security` tool is never involved.
fake_tool="$scratch/shim/fake-security"
printf '#!/bin/sh\ntouch "%s"\nexit 0\n' "$scratch/fake.invoked" >"$fake_tool"
chmod 0755 "$fake_tool"
shim="$scratch/shim/guard-under-test"
write_shim "$shim" "$fake_tool" "$scratch/fake.argv" "$scratch/shim.test.violations"
: >"$scratch/shim.test.violations"
guard_run() { # STDIN-TEXT ARGS...: run the guarded fake; sets rc, and invoked=1 if the fake tool ran
  local in=$1
  shift
  rm -f "$scratch/fake.invoked"
  rc=0
  printf '%s' "$in" | "$shim" "$@" >/dev/null 2>&1 || rc=$?
  invoked=0
  [ ! -e "$scratch/fake.invoked" ] || invoked=1
}
guard_refuses() { # ARGS...: the guard refuses (exit 97), logs it, and never starts the tool
  guard_run '' "$@"
  [ "$rc" -eq 97 ] && [ "$invoked" -eq 0 ] && [ -s "$scratch/shim.test.violations" ]
}
guard_allows() { # ARGS...: the guard lets it through to the (fake) tool
  guard_run '' "$@"
  [ "$rc" -eq 0 ] && [ "$invoked" -eq 1 ]
}
guard_refuses_input() { # LINES: `security -i` input the guard must refuse, without starting the tool
  guard_run "$1"$'\n' -i
  [ "$rc" -eq 97 ] && [ "$invoked" -eq 0 ]
}
guard_allows_input() { # LINES: `security -i` input the guard passes on to the (fake) tool
  guard_run "$1"$'\n' -i
  [ "$rc" -eq 0 ] && [ "$invoked" -eq 1 ]
}
kcq="\"$kc_main\""
kc_new="$scratch/kc/guard-new.keychain-db" # allowlisted, never created: the setup lines name a file that is not there yet
printf '%s\n' "$kc_new" >>"$kc_allow"
canary="CANARYVALUE-$(openssl rand -hex 6)"
check 'guard: no arguments (interactive mode) is refused' guard_refuses
# Positive controls: the forms the product and the suite really use pass the guard.
check 'guard: an item write on security -i input, scratch keychain last (the shape the product emits), passes' guard_allows_input "add-generic-password -U -s \"ttquote\" -a \"x\" -w \"$canary\" $kcq"
check 'guard: the shell write shape (bare value, quoted names and path) passes' guard_allows_input "add-generic-password -s \"ttquote\" -a \"x\" -w abc123+/= $kcq"
check 'guard: a quoted value with escaped quote and backslash passes' guard_allows_input "add-generic-password -s ttquote -a x -w \"a \\\"b\\\" c\\\\d\" $kcq"
check 'guard: a delete on security -i input passes' guard_allows_input "delete-generic-password -s \"ttquote\" -a \"x\" $kcq"
check 'guard: the keychain setup lines (create, settings, unlock) of a not yet existing allowlisted file pass' guard_allows_input "$(printf 'create-keychain -p abc123 "%s"\nset-keychain-settings -t 7200 "%s"\nunlock-keychain -p abc123 "%s"' "$kc_new" "$kc_new" "$kc_new")"
check 'guard: an item write with a secret on the command line (argv) is refused: the product never does that' guard_refuses add-generic-password -U -s ttquote -a x -w "$canary" "$kc_main"
check 'guard: a delete-keychain of the scratch file passes' guard_allows delete-keychain "$kc_new"
check 'guard: a read (find-generic-password -w) with the scratch keychain last passes' guard_allows find-generic-password -s ttquote -a x -w "$kc_main"
check 'guard: security -i input with two commands, each naming the scratch keychain, passes' guard_allows_input "$(printf 'add-generic-password -s ttquote -a x -w "y" %s\ndelete-generic-password -s ttquote -a x %s' "$kcq" "$kcq")"
# Negative: the scratch path is somewhere, but not as the keychain operand.
check 'guard: an item lookup that names no keychain is refused' guard_refuses find-generic-password -s ttquote -a x
check 'guard: an item write that names no keychain is refused' guard_refuses add-generic-password -s ttquote -a x -w y
check 'guard: a delete that names no keychain is refused' guard_refuses delete-generic-password -s ttquote -a x
check 'guard: a dump of the default keychain is refused' guard_refuses dump-keychain
check 'guard: a keychain outside the scratch directory (the login keychain) is refused' guard_refuses find-generic-password -s ttquote -a x "$HOME/Library/Keychains/login.keychain-db"
check 'guard: the scratch path only in the VALUE is refused' guard_refuses add-generic-password -s ttquote -a x -w "$kc_main"
check 'guard: the scratch path only in the value (a prefix of it) is refused' guard_refuses add-generic-password -s ttquote -a x -w "$kc_main-and-more"
check 'guard: the scratch path only in the SERVICE is refused' guard_refuses find-generic-password -s "$kc_main" -a x
check 'guard: the scratch path only in the ACCOUNT is refused' guard_refuses find-generic-password -s ttquote -a "$kc_main"
check 'guard: the scratch path only in the value, in security -i input, is refused' guard_refuses_input "add-generic-password -s ttquote -a x -w $kcq"
check 'guard: the scratch path only in the service, in security -i input, is refused' guard_refuses_input "find-generic-password -s $kcq -a x"
check 'guard: the scratch path only in the account, in security -i input, is refused' guard_refuses_input "find-generic-password -s ttquote -a $kcq"
check 'guard: security -i input whose second command names no keychain is refused' guard_refuses_input "$(printf 'add-generic-password -s ttquote -a x -w y %s\nadd-generic-password -s ttquote -a z -w y' "$kcq")"
check 'guard: security -i input whose second command only has the path in its value is refused' guard_refuses_input "$(printf 'add-generic-password -s ttquote -a x -w y %s\nadd-generic-password -s ttquote -a z -w %s' "$kcq" "$kcq")"
check 'guard: a keychain operand that is a scratch-dir prefix, not an allowlisted file, is refused' guard_refuses find-generic-password -s ttquote -a x "$scratch/kc/other.keychain-db"
check 'guard: the scratch directory itself as operand is refused' guard_refuses find-generic-password -s ttquote -a x "$scratch/kc/"
check 'guard: an allowlisted path with a suffix is refused' guard_refuses find-generic-password -s ttquote -a x "$kc_main.x"
check 'guard: a scratch-dir-prefixed non-allowlisted file in security -i input is refused' guard_refuses_input "find-generic-password -s ttquote -a x \"$scratch/kc/other.keychain-db\""
check 'guard: a path that reaches the scratch file through .. is refused' guard_refuses find-generic-password -s ttquote -a x "$scratch/kc/../kc/main.keychain-db"
check 'guard: two keychain operands (one not allowlisted) are refused' guard_refuses find-generic-password -s ttquote -a x "$kc_main" "$HOME/Library/Keychains/login.keychain-db"
check 'guard: an unparsable line (unterminated quote) is refused' guard_refuses_input "add-generic-password -s ttquote -a \"x $kcq"
check 'guard: an unknown option is refused' guard_refuses find-generic-password -s ttquote -Z x "$kc_main"
check 'guard: a command the suite never uses is refused' guard_refuses import "$kc_main"
check 'guard: security -i input with a line over 3500 bytes is refused' guard_refuses_input "add-generic-password -s ttquote -a x -w $(printf 'a%.0s' $(seq 1 3600)) $kcq"
check 'guard: security -i input that sets the default keychain is refused' guard_refuses_input "default-keychain -s $kcq"
check 'guard: a search-list change is refused' guard_refuses list-keychains -d user -s "$kc_main"
# Round-4 bypasses (Apple's reader: 32 arguments, NUL ends input, adjacent quoted words) and the allowlist rules.
many_w=$(printf ' -w x%.0s' $(seq 1 35))
check 'guard: 33+ arguments in security -i input (pushing the path out of Apple'"'"'s 32) are refused' guard_refuses_input "add-generic-password -s ttquote -a x$many_w $kcq"
many_args=()
for _ in $(seq 1 34); do many_args+=(-w); done
check 'guard: 33+ arguments on the command line are refused' guard_refuses find-generic-password -s ttquote -a x "${many_args[@]}" "$kc_main"
some_args=()
for _ in $(seq 1 15); do some_args+=(zz); done
check 'guard: 21 arguments on the command line are refused even when every one is plain' guard_refuses find-generic-password -s ttquote -a x "${some_args[@]}" "$kc_main"
printf 'add-generic-password -s ttquote -a x -w y\0 "%s"\n' "$kc_main" >"$scratch/guard.nul.in"
printf 'add-generic-password -s ttquote -a x -w y "%s"\0\n' "$kc_main" >"$scratch/guard.nul2.in"
printf 'add-generic-password -s ttquote -a x -w y "%s"\n\n' "$kc_main" >"$scratch/guard.empty.in"
printf 'add-generic-password -s ttquote -a x -w y "%s"\n\ndelete-generic-password -s ttquote -a x "%s"\n' "$kc_main" "$kc_main" >"$scratch/guard.empty2.in"
printf 'add-generic-password -s ttquote -a x -w y "%s"\r\n' "$kc_main" >"$scratch/guard.cr.in"
printf 'add-generic-password -s ttquote -a x -w y\t"%s"\n' "$kc_main" >"$scratch/guard.tab.in"
printf 'add-generic-password -s ttquote -a x -w "y\177" "%s"\n' "$kc_main" >"$scratch/guard.del.in"
printf 'add-generic-password -s ttquote -a x -w "y\303\251" "%s"\n' "$kc_main" >"$scratch/guard.hi.in"
printf '' >"$scratch/guard.none.in"
printf 'delete-generic-password -s ttquote -a x "%s"\n' "$kc_main" >"$scratch/guard.good.in" # the same shape, valid: the negative twin
guard_refuses_file() { # FILE: that exact input (bytes a shell variable cannot hold) is refused and the tool never started
  rm -f "$scratch/fake.invoked"
  rc=0
  "$shim" -i <"$1" >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq 97 ] && [ ! -e "$scratch/fake.invoked" ]
}
check 'guard: a NUL before the path is refused' guard_refuses_file "$scratch/guard.nul.in"
check 'guard: a NUL after the path is refused' guard_refuses_file "$scratch/guard.nul2.in"
check 'guard: an empty line after a command is refused' guard_refuses_file "$scratch/guard.empty.in"
check 'guard: an empty line between two commands is refused' guard_refuses_file "$scratch/guard.empty2.in"
check 'guard: a carriage return is refused' guard_refuses_file "$scratch/guard.cr.in"
check 'guard: a tab is refused' guard_refuses_file "$scratch/guard.tab.in"
check 'guard: byte 0x7f is refused' guard_refuses_file "$scratch/guard.del.in"
check 'guard: a byte above 0x7f is refused' guard_refuses_file "$scratch/guard.hi.in"
check 'guard: empty input is refused' guard_refuses_file "$scratch/guard.none.in"
check 'guard: adjacent quoted words ("-U""-w" then the path) are refused' guard_refuses_input "add-generic-password -s ttquote -a x -w \"-U\"\"-w\" $kcq"
check 'guard: a quoted word touching an unquoted one is refused' guard_refuses_input "add-generic-password -s ttquote -a x -w y\"z\" $kcq"
check 'guard: a path touching the preceding word is refused' guard_refuses_input "add-generic-password -s ttquote -a x -w y$kcq"
check 'guard: two spaces between words are refused (the shape is exact)' guard_refuses_input "add-generic-password  -s ttquote -a x -w y $kcq"
check 'guard: a trailing space after the path is refused' guard_refuses_input "add-generic-password -s ttquote -a x -w y $kcq "
check 'guard: a second command after the path on the same line is refused' guard_refuses_input "add-generic-password -s ttquote -a x -w y $kcq; delete-generic-password -s ttquote -a x $kcq"
check 'guard: an unquoted path in security -i input is refused' guard_refuses_input "add-generic-password -s ttquote -a x -w y $kc_main"
check 'guard: options in a different order are refused' guard_refuses_input "add-generic-password -a x -s ttquote -w y $kcq"
check 'guard: an extra option (-T) is refused' guard_refuses_input "add-generic-password -s ttquote -a x -T /bin/sh -w y $kcq"
check 'guard: a bad escape in a quoted value (\\n) is refused' guard_refuses_input "add-generic-password -s ttquote -a x -w \"a\\nb\" $kcq"
check 'guard: an unescaped quote inside a quoted value is refused' guard_refuses_input "add-generic-password -s ttquote -a x -w \"a\"b\" $kcq"
check 'guard: a name that starts with a dash is refused' guard_refuses_input "delete-generic-password -s -w -a x $kcq"
check 'guard: a name over 128 characters is refused' guard_refuses_input "delete-generic-password -s ttquote -a $(printf 'n%.0s' $(seq 1 129)) $kcq"
check 'guard: a find on security -i input is refused (the suite never sends one)' guard_refuses_input "find-generic-password -s ttquote -a x $kcq"
check 'guard: a dump-keychain on security -i input is refused' guard_refuses_input "dump-keychain $kcq"
many_lines=''
for _ in $(seq 1 21); do many_lines+="delete-generic-password -s ttquote -a x $kcq"$'\n'; done
check 'guard: more than 20 lines are refused' guard_refuses_input "${many_lines%$'\n'}"
check 'guard: a setup line for a file that does not exist and was not created earlier in the input is refused' guard_refuses_input "unlock-keychain -p abc \"$kc_new\""
check 'guard: an item lookup in an allowlisted file that is not there is refused' guard_refuses find-generic-password -s ttquote -a x "$kc_new"
check 'guard: security -i with an extra argument is refused' guard_refuses -i "$kc_main"
# A symlink at an allowlisted path (it points at a scratch file here; only the link-ness matters).
kc_link="$scratch/kc/link.keychain-db"
ln -s "$kc_main" "$kc_link"
printf '%s\n' "$kc_link" >>"$kc_allow"
check 'guard: a symlink at an allowlisted path is refused (argv)' guard_refuses find-generic-password -s ttquote -a x "$kc_link"
check 'guard: a symlink at an allowlisted path is refused (security -i)' guard_refuses_input "delete-generic-password -s ttquote -a x \"$kc_link\""
check 'guard: a symlink at an allowlisted path is refused for create-keychain too' guard_refuses_input "create-keychain -p abc \"$kc_link\""
check 'guard: a symlink at an allowlisted path is refused for delete-keychain' guard_refuses delete-keychain "$kc_link"
rm -f "$kc_link"
check 'guard: a directory at an allowlisted path is refused' bash -c "mkdir '$scratch/kc/dir.keychain-db' && printf '%s\n' '$scratch/kc/dir.keychain-db' >>'$kc_allow' && '$shim' find-generic-password -s ttquote -a x '$scratch/kc/dir.keychain-db' >/dev/null 2>&1; [ \$? -eq 97 ]"
check 'guard: an allowlisted path outside the scratch keychain directory is refused' bash -c "printf '%s\n' '$scratch/shim/elsewhere.keychain-db' >>'$kc_allow' && : >'$scratch/shim/elsewhere.keychain-db' && '$shim' find-generic-password -s ttquote -a x '$scratch/shim/elsewhere.keychain-db' >/dev/null 2>&1; [ \$? -eq 97 ]"
expect_fail 'guard: the NUL refusal check fails for input without a NUL' guard_refuses_file "$scratch/guard.good.in"
expect_fail 'guard: the refusal check fails for a command that names the scratch keychain properly' guard_refuses find-generic-password -s ttquote -a nothing-here "$kc_main"
expect_fail 'guard: the pass check fails for a command the guard refuses' guard_allows add-generic-password -s ttquote -a x -w "$kc_main"
check 'guard: the refusals above were logged without any value or path' bash -c "[ \"\$(wc -l <'$scratch/shim.test.violations')\" -ge 20 ] && ! grep -qF -e '$canary' -e '$scratch' '$scratch/shim.test.violations'"
check "guard: the suite's own violation log is still empty" test ! -s "$shim_violations"
# The search-list comparison needs successful queries: a failing tool is never "unchanged".
printf '#!/bin/sh\nexit 1\n' >"$scratch/shim/fake-sl-fail"
cat >"$scratch/shim/fake-sl-ok" <<'FAKE'
#!/bin/sh
printf 'state-%s\n' "$1"
FAKE
chmod 0755 "$scratch/shim/fake-sl-fail" "$scratch/shim/fake-sl-ok"
sl_case() { # TOOL BEFORE-FAILED BEFORE-LIST BEFORE-DEFAULT: searchlist_unchanged under made-up "before" values
  ( searchlist_failed=$2 list_before=$3 default_before=$4 searchlist_unchanged "$1" )
}
check 'search list: queries that fail now are not "unchanged" (two empty answers must not compare equal)' not sl_case "$scratch/shim/fake-sl-fail" 0 '' ''
check 'search list: a before-query that failed is not "unchanged" even if the answers now agree' not sl_case "$scratch/shim/fake-sl-ok" 1 state-list-keychains state-default-keychain
check 'search list: matching answers from successful queries are "unchanged"' sl_case "$scratch/shim/fake-sl-ok" 0 state-list-keychains state-default-keychain
expect_fail 'search list: the unchanged check fails when the answer differs' sl_case "$scratch/shim/fake-sl-ok" 0 state-list-keychains other
# The login-keychain accounting: the comparison fails when an item appears.
printf 'ttquote\tstray\n' >"$scratch/login.after.fake"
printf '' >"$scratch/login.before.fake"
expect_fail 'login accounting: an added item of a suite service would be noticed' cmp -s "$scratch/login.before.fake" "$scratch/login.after.fake"
fake_dump=$'keychain: "x"\nattributes:\n    "acct"<blob>="nm"\n    "svce"<blob>="ttquote"\nkeychain: "y"\n    "acct"<blob>="a"\n    "svce"<blob>="someone-else"\n'
check 'login accounting: a failing dump-keychain makes the listing fail (it is not an empty inventory)' bash -c "$(declare -f login_items parse_login_dump); suite_services=(a); login_items_failed=0; true_security=/usr/bin/false; ! login_items >/dev/null && [ \$login_items_failed -eq 1 ]"
expect_fail 'login accounting: the failure check fails when the dump succeeds' bash -c "$(declare -f login_items parse_login_dump); suite_services=(a); login_items_failed=0; true_security=/usr/bin/true; ! login_items >/dev/null"
check 'login accounting: the parser finds the items of a suite service in a dump, and only those' [ "$(printf '%s' "$fake_dump" | parse_login_dump)" = $'ttquote\tnm' ]
expect_fail 'login accounting: the parser check fails for a dump that holds none of them' [ "$(printf 'keychain: "y"\n    "svce"<blob>="someone-else"\n' | parse_login_dump)" = $'ttquote\tnm' ]
if [ -n "${TT_E2E_STOP_AFTER:-}" ]; then
  if [ "$caller_harness" = 1 ] && [ "$TT_E2E_STOP_AFTER" = quoting ]; then
    printf 'PARTIAL RUN: TT_E2E_STOP_AFTER=quoting, so the delivery, endpoint and rotation sections were SKIPPED. This is NOT a pass (exit 3).\n'
    exit 3
  fi
  printf 'NOTE TT_E2E_STOP_AFTER is ignored (it needs TT_E2E_HARNESS=1 set by the caller, and the value "quoting")\n'
fi

# ── Values: a keychain reference, a sealed value ────────────────────────────

v1="kcval-$(openssl rand -hex 12)"
v2="sealval-$(openssl rand -hex 12)"
v3="kcnew-$(openssl rand -hex 12)"
v4="uiflow-$(openssl rand -hex 12)"
v5="pasted-$(openssl rand -hex 12)"
kc_write x-token "$v1" || fail 'store the test item x-token'
sealed2=$(printf '%s' "$v2" | tt secret seal)
tt config set integrations.x.bearer_token keychain://threattracker/x-token >/dev/null
tt config set integrations.bluesky.app_password "$sealed2" >/dev/null
check 'the config holds the keychain reference and the sealed value, never a plain value' bash -c "grep -q 'keychain://threattracker/x-token' '$TT_CONFIG' && ! grep -qF -e '$v1' -e '$v2' '$TT_CONFIG'"

# ── b. Unlock delivers them; the stack comes up healthy ─────────────────────

stack_up=1
: >"$scratch/security.argv"
if "${compose[@]}" build >"$scratch/start.log" 2>&1 && "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'build and unlock the stack with the Keychain provider'; else fail 'build and unlock the stack with the Keychain provider'; show_log "$scratch/start.log" | tail -n 40; show_log "$scratch/unlock.log" | tail -n 40; exit 1; fi
cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
health_of() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$(cid "$1")" 2>/dev/null; }
wait_healthy() { for _ in $(seq 1 "$2"); do [ "$(health_of "$1")" = healthy ] && return 0; sleep 1; done; return 1; }
locked_now() {
  local out
  out=$(docker exec "$(cid worker)" /threattracker healthcheck --worker 2>&1) && return 1
  [[ $out == *' returned 503 '*': locked'* ]]
}
psql_tt() { docker exec --user postgres "$(cid postgres)" psql -X -q -w -A -t -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>/dev/null; }
logs_of() { "${compose[@]}" logs --no-color "$1" 2>&1; } # raw logs are only grepped, never printed: a failure shows them through redact
check 'worker is healthy (unlocked)' wait_healthy worker 60
check 'web is healthy' wait_healthy web 60
check 'unlock delivered the worker its keychain value' contains "$scratch/unlock.log" 'keychain.x-token'
check './run/secrets is gone after the unlock' not test -e "$TT_SECRETS_STAGE"
check 'unlock printed no secret' not any_value_on_argv "$scratch/unlock.log"
check 'unlock put no secret on any security command line' not any_value_on_argv "$scratch/security.argv"
digest_lines() { logs_of worker | grep "\"worker $2 value digest\"" | grep "\"path\":\"$1\"" || true; }
digest_is() { [ "$(digest_lines "$1" "$3" | tail -n 1 | sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p')" = "$2" ]; } # PATH SHA KIND
check 'worker resolved the keychain:// reference to the exact value (SHA-256 match)' poll 30 digest_is integrations.x.bearer_token "$(sha256_of_text "$v1")" keychain
check 'worker resolved the sealed value to the exact plaintext (SHA-256 match)' poll 30 digest_is integrations.bluesky.app_password "$(sha256_of_text "$v2")" sealed
expect_fail 'the digest check rejects a different value' digest_is integrations.x.bearer_token "$(sha256_of_text "$v2")" keychain
logs_of worker >"$scratch/worker.log"
logs_of web >"$scratch/web.log"
check 'the worker and web logged no value, key or ciphertext' bash -c "! grep -qF -e '$v1' -e '$v2' -e '$sealed2' '$scratch/worker.log' '$scratch/web.log'"
printf '%s\n' "$v1" >"$scratch/leaky.log"
expect_fail 'the log check finds a value when one is there' bash -c "! grep -qF -e '$v1' '$scratch/leaky.log'"

# ── c. Web never holds the private key or a worker-only reference ───────────

key_text=$(tr -d '\n' <"$scratch/key.current")
tar_readable() { tar -tf "$1" >/dev/null 2>&1; }
lacks() { # TARFILE PATTERN...: readable, and none of the names/values is in it
  local f=$1 p
  shift
  tar -tf "$f" >"$scratch/listing.txt" 2>/dev/null || return 1
  for p in "$@"; do ! grep -q -e "$p" "$scratch/listing.txt" || return 1; done
}
lacks_text() { # TARFILE TEXT...: readable, and none of the texts is in the content of any file in it
  local f=$1 p
  shift
  tar -xOf "$f" >"$scratch/content.txt" 2>/dev/null || return 1
  for p in "$@"; do ! grep -aqF -- "$p" "$scratch/content.txt" || return 1; done
}
docker cp "$(cid web):/run/secrets/." - >"$scratch/web-volume.tar" 2>/dev/null
docker export "$(cid web)" >"$scratch/web-fs.tar" 2>/dev/null
docker cp "$(cid worker):/run/secrets/." - >"$scratch/worker-volume.tar" 2>/dev/null
check "web's secrets volume is readable and holds neither the key file nor a keychain value" lacks "$scratch/web-volume.tar" worker_x25519 'keychain\.'
check "web's container filesystem holds neither the key nor a keychain value file" lacks "$scratch/web-fs.tar" worker_x25519 'run/secrets/keychain\.'
check "web's volume and filesystem hold neither the private key text nor the keychain value" lacks_text "$scratch/web-volume.tar" "$key_text" "$v1"
check "web's filesystem holds neither the private key text nor the keychain value" lacks_text "$scratch/web-fs.tar" "$key_text" "$v1"
check "the worker's volume holds no file once it has loaded its secrets" bash -c "[ \"\$(tar -tf '$scratch/worker-volume.tar' | grep -vc '/\$')\" = 0 ]"
delivered_to() { grep "^unlock: delivered to $1:" "$scratch/unlock.log" >"$scratch/delivered.$1" || true; }
for service in web worker migrate postgres; do delivered_to "$service"; done
check 'the worker delivery line names the key' contains "$scratch/delivered.worker" worker_x25519.key
check 'the worker delivery line names the keychain value' contains "$scratch/delivered.worker" keychain.x-token
for service in web migrate postgres; do
  check "unlock delivered neither the key nor a keychain value to $service" bash -c "! grep -q -e worker_x25519 -e 'keychain[.]' '$scratch/delivered.$service'"
done
expect_fail 'the "web got no key" check fails for the worker delivery line that carries it' bash -c "! grep -q worker_x25519 '$scratch/delivered.worker'"
printf 'this is not a tar archive' >"$scratch/broken.tar"
expect_fail 'the isolation check rejects an unreadable archive instead of passing it' lacks "$scratch/broken.tar" worker_x25519

# A new keychain reference makes the worker ask for `make unlock`, once.
kc_write y-token "$v3" || fail 'store the test item y-token'
tt config set integrations.reddit.client_secret keychain://threattracker/y-token >/dev/null
check 'a new keychain:// reference in the config locks the worker (it cannot reach the Keychain)' poll 40 locked_now
newref_lines() { logs_of worker | grep -c 'new keychain references' || true; }
check 'the worker said once what to run' [ "$(newref_lines)" = 1 ]
logs_of worker >"$scratch/worker.relock.log"
grep 'new keychain references' "$scratch/worker.relock.log" >"$scratch/relock.line" || true
check "and the line names make unlock" contains "$scratch/relock.line" 'make unlock'
check 'the worker did not crash' bash -c "[ \"\$(docker inspect -f '{{.State.Running}}' '$(cid worker)')\" = true ]"
"$repo_root/scripts/unlock.sh" >"$scratch/unlock2.log" 2>&1
check 'make unlock delivers the new item' contains "$scratch/unlock2.log" 'keychain.y-token'
check 'the worker is healthy again' wait_healthy worker 60
check 'and resolves the new reference to the exact value' poll 30 digest_is integrations.reddit.client_secret "$(sha256_of_text "$v3")" keychain
check 'and still the first one' poll 30 digest_is integrations.x.bearer_token "$(sha256_of_text "$v1")" keychain
expect_fail 'the "locked" check fails on a worker that is unlocked' locked_now

# ── e. The paste endpoints ──────────────────────────────────────────────────

base="https://localhost:$TT_PORT"
status=
api() { # METHOD PATH BODYFILE COOKIE CSRF -> $status, body in $scratch/resp
  local args=(-sk --noproxy '*' --max-time 20 -o "$scratch/resp" -w '%{http_code}' -X "$1")
  [ -z "$3" ] || args+=(-H 'Content-Type: application/json' --data-binary "@$3")
  [ -z "$4" ] || args+=(-H "Cookie: $4")
  [ -z "$5" ] || args+=(-H "X-TT-CSRF: $5")
  status=$(curl "${args[@]}" "$base$2")
}
body() { python3 -c 'import json, sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' "$@" >"$scratch/body.json"; }
seed_password="Kc-$(openssl rand -hex 10)"
phc=$(PROBE_PASSWORD="$seed_password" probe phc)
token=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
token_hash=$(sha256_of_text "$token")
if psql_tt "INSERT INTO tt.users(username,password_hash,auth_mode) VALUES ('keychainer','$phc','password+passkey');
  INSERT INTO tt.webauthn_credentials(user_id,credential_id,public_key) SELECT id, decode('aa','hex'), decode('bb','hex') FROM tt.users WHERE username='keychainer';
  INSERT INTO tt.sessions(id_hash,user_id,expires_at,ip) SELECT decode('$token_hash','hex'), id, now() + interval '1 hour', '127.0.0.1' FROM tt.users WHERE username='keychainer';" >/dev/null; then
  pass 'seed a signed-in account in the isolated database'
else
  fail 'seed a signed-in account in the isolated database'
  exit 1
fi
cookie="__Host-tt_session=$token"
config_before=$(sha256_of_file "$TT_CONFIG") # before any request below: the GETs must not change it
api GET /api/session "" "$cookie" ""
csrf=$(jget csrf <"$scratch/resp")
check 'the seeded session is signed in and has a CSRF token' test -n "$csrf"
ui_path=integrations.mastodon.access_token
ui_item=integrations-mastodon-access_token
want_command="security add-generic-password -U -s threattracker -a $ui_item -w"
api GET "/api/secrets/keychain?path=$ui_path" "" "" ""
check 'e: the instructions endpoint requires sign-in (401)' [ "$status" = 401 ]
api GET "/api/secrets/keychain?path=$ui_path" "" "$cookie" ""
check 'e: signed in, it answers 200' [ "$status" = 200 ]
check 'e: with the exact security add-generic-password -U -s <prefix> -a <item> -w command (-w last)' [ "$(jget command <"$scratch/resp")" = "$want_command" ]
check 'e: and the keychain:// reference to put in the config' [ "$(jget reference <"$scratch/resp")" = "keychain://threattracker/$ui_item" ]
check 'e: and tells the operator to run make unlock' [ "$(jget "then" <"$scratch/resp")" = 'make unlock' ]
check 'e: and offers sealing as the fallback' bash -c "grep -q 'seal' '$scratch/resp'"
check 'e: the answer holds no secret, key or ciphertext' bash -c "! grep -qF -e '$v1' -e '$v2' -e '$v3' -e '$key_text' -e 'sealed:v1' '$scratch/resp'"
cp "$scratch/resp" "$scratch/resp.instructions"
printf '{"command":"%s","value":"%s"}' "$want_command" "$v1" >"$scratch/resp.bad"
expect_fail 'the no-secret check fails for an answer that carries a value' bash -c "! grep -qF -e '$v1' '$scratch/resp.bad'"
api GET "/api/secrets/keychain?path=not.a.field" "" "$cookie" ""
check 'e: a path that is not a secret field is refused (400)' [ "$status" = 400 ]
check 'e: asking for instructions (and every GET above) changed nothing in the config' [ "$(sha256_of_file "$TT_CONFIG")" = "$config_before" ]
cp "$TT_CONFIG" "$scratch/config.copy"
printf '# touched\n' >>"$scratch/config.copy"
expect_fail 'the config-unchanged check sees a config that a GET would have changed' [ "$(sha256_of_file "$scratch/config.copy")" = "$config_before" ]
body path "$ui_path"
api POST /api/secrets/keychain "$scratch/body.json" "" ""
check 'e: the reference endpoint refuses a request with no session (403: no CSRF token either)' [ "$status" = 403 ]
api POST /api/secrets/keychain "$scratch/body.json" "$cookie" ""
check 'e: and the CSRF header (403)' [ "$status" = 403 ]
api POST /api/secrets/keychain "$scratch/body.json" "$cookie" "$csrf"
check 'e: and a fresh re-authentication (403)' [ "$status" = 403 ]
check 'e: nothing was written without it' [ "$(sha256_of_file "$TT_CONFIG")" = "$config_before" ]
reauth() {
  api GET /api/session "" "$cookie" ""
  csrf=$(jget csrf <"$scratch/resp")
  printf '{"password":"%s"}' "$seed_password" >"$scratch/reauth.json"
  api POST /api/reauth "$scratch/reauth.json" "$cookie" "$csrf"
  rm -f "$scratch/reauth.json"
  [ "$status" = 200 ]
}
reauth || fail 'e: re-authenticate'
web_can_save=1
logs_of web >"$scratch/web.start.log"
if grep -qF 'configuration directory is not writable' "$scratch/web.start.log"; then web_can_save=0; printf 'NOTE web cannot write the config directory: the paste writes are skipped\n'; fi
if [ "$web_can_save" -eq 1 ]; then
  api POST /api/secrets/keychain "$scratch/body.json" "$cookie" "$csrf"
  check 'e: re-authenticated, the reference endpoint answers 200' [ "$status" = 200 ]
  check 'e: the config now holds the reference at that path' grep -q "keychain://threattracker/$ui_item" "$TT_CONFIG"
  check 'e: and the answer is the same command, with no value' [ "$(jget command <"$scratch/resp")" = "$want_command" ]
  check 'e: the change is in the audit log by field, with its method, never a value' [ "$(psql_tt "SELECT count(*) FROM tt.audit_log WHERE action='secret.set' AND target='$ui_path' AND detail_json->>'method'='keychain-reference'")" = 1 ]
  check 'e: the worker asks for make unlock' poll 40 locked_now
  # What the operator does next: run the command the UI showed (here through
  # security -i, so the test value stays off a command line), then make unlock.
  kc_write "$ui_item" "$v4" || fail 'store the item the UI named'
  "$repo_root/scripts/unlock.sh" >"$scratch/unlock3.log" 2>&1
  check 'e: after storing the item and make unlock, the worker resolves the pasted reference to the exact value' poll 40 digest_is "$ui_path" "$(sha256_of_text "$v4")" keychain
  # The seal fallback still works.
  sealed_path=integrations.websearch.brave.api_key
  body path "$sealed_path" value "$v5"
  reauth
  api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"
  check 'e: sealing stays available as the fallback (200)' [ "$status" = 200 ]
  check 'e: the sealed value opens with the Keychain key to the exact plaintext' bash -c "[ \"\$('$scratch/probe' open '$TT_CONFIG' '$sealed_path' '$scratch/key.current' 2>&1)\" = 'ok $(sha256_of_text "$v5")' ]"
  check 'e: the worker resolves the sealed fallback value' poll 40 digest_is "$sealed_path" "$(sha256_of_text "$v5")" sealed
  check 'e: neither endpoint ever returned a value or ciphertext' bash -c "! grep -qF -e '$v5' -e 'sealed:v1' '$scratch/resp'"
fi

# ── d. rotate-key with the Keychain ─────────────────────────────────────────

pre_pub=$(sed -n 's/^  sealing_public_key: "\(x25519:[^"]*\)".*/\1/p' "$TT_CONFIG")
pre_key_sha=$(kc_item_sha worker_x25519.key)
cp "$scratch/key.current" "$scratch/key.pre-rotate"
if [ "$web_can_save" -eq 1 ]; then rotated_sealed=2; else rotated_sealed=1; fi
if "$repo_root/scripts/rotate-key.sh" >"$scratch/rotate.log" 2>&1; then pass 'make rotate-key succeeds with the Keychain provider'; else fail 'make rotate-key succeeds with the Keychain provider'; show_log "$scratch/rotate.log" | tail -n 30; fi
check 'rotate-key re-sealed the sealed values' contains "$scratch/rotate.log" "re-sealed $rotated_sealed value"
post_pub=$(sed -n 's/^  sealing_public_key: "\(x25519:[^"]*\)".*/\1/p' "$TT_CONFIG")
check 'the config names a new public key' [ "$post_pub" != "$pre_pub" ]
check 'the Keychain item holds a new private key' [ "$(kc_item_sha worker_x25519.key)" != "$pre_key_sha" ]
kc_value_to worker_x25519.key "$scratch/key.current"
check 'and it is the private half of the config key' [ "$(probe pubof "$scratch/key.current")" = "$post_pub" ]
check 'no staged key item is left in the Keychain' not kc_has worker_x25519.key.next
check 'the new key opens the re-sealed value to the exact plaintext' bash -c "[ \"\$('$scratch/probe' open '$TT_CONFIG' integrations.bluesky.app_password '$scratch/key.current' 2>&1)\" = 'ok $(sha256_of_text "$v2")' ]"
expect_fail 'the old key no longer opens it' bash -c "[ \"\$('$scratch/probe' open '$TT_CONFIG' integrations.bluesky.app_password '$scratch/key.pre-rotate' 2>&1)\" = 'ok $(sha256_of_text "$v2")' ]"
check 'the worker is healthy again after the rotation and its unlock' wait_healthy worker 90
check 'the worker resolves the sealed value with the new key' poll 40 digest_is integrations.bluesky.app_password "$(sha256_of_text "$v2")" sealed
check 'and the keychain value still' poll 40 digest_is integrations.x.bearer_token "$(sha256_of_text "$v1")" keychain
check 'rotation printed no key and no secret' bash -c "! grep -qF -e '$key_text' -e '$v2' '$scratch/rotate.log'"
check 'the rotation put no secret on any security command line' not any_value_on_argv "$scratch/security.argv"

# Interrupted rotations on a separate keychain and config (no stack).
kc_two="$scratch/kc/two.keychain-db"
new_keychain "$kc_two" || fail 'create the second throwaway keychain'
two="$scratch/two"
mkdir -p "$two"
cp "$repo_root/config/threattracker.example.yaml" "$two/config.yaml"
two_env() { env TT_KEYCHAIN_FILE="$kc_two" TT_CONFIG="$two/config.yaml" TT_SECRETS_STORE="$two/store" TT_SECRETS_STAGE="$two/stage" TT_UNLOCK_LOCK_FILE="$scratch/lock.two" "$@"; }
two_tt() { two_env "${TT_BIN:-$scratch/tt-e2e}" "$@"; }
two_item_pub() { # KEYITEM: the public key of a Keychain item of the second keychain
  local f="$scratch/two.key.$$"
  two_env security find-generic-password -s threattracker -a "$1" -w "$kc_two" >"$f" 2>/dev/null && chmod 0600 "$f" && probe pubof "$f"
  rm -f "$f"
}
two_item_exists() { two_env security find-generic-password -s threattracker -a "$1" "$kc_two" >/dev/null 2>&1; }
two_open_ok() { # KEYITEM: the item's key opens every sealed value of the second config to the planted value
  local f="$scratch/two.key.$$" ok=1
  two_env security find-generic-password -s threattracker -a "$1" -w "$kc_two" >"$f" 2>/dev/null && chmod 0600 "$f" || return 1
  [ "$(probe open "$two/config.yaml" integrations.x.bearer_token "$f" 2>&1)" = "ok $(sha256_of_text "$v1")" ] || ok=0
  rm -f "$f"
  [ "$ok" -eq 1 ]
}
two_consistent() { # the current key is the config's key and opens the sealed value, no staged key
  [ "$(two_item_pub worker_x25519.key)" = "$(sed -n 's/^  sealing_public_key: "\(x25519:[^"]*\)".*/\1/p' "$two/config.yaml")" ] &&
    two_open_ok worker_x25519.key && ! two_item_exists worker_x25519.key.next
}
# Import conflict: a Keychain item and a ./secrets file that differ stop init, which says what to do.
mkdir -p "$two/store"
chmod 0700 "$two/store"
conflict_item=db_tt_web_password
keychain_file=$kc_two kc_write "$conflict_item" "item-$(openssl rand -hex 8)" || fail 'seed the conflicting item'
printf 'file-%s\n' "$(openssl rand -hex 8)" >"$two/store/$conflict_item"
chmod 0600 "$two/store/$conflict_item"
cp "$two/config.yaml" "$scratch/two.config.conflict"
item_sha_before=$(keychain_file=$kc_two kc_item_sha "$conflict_item")
rc=0
two_env env TT_SECRETS_PROVIDER=keychain "$repo_root/scripts/init.sh" >"$scratch/two.conflict.log" 2>&1 || rc=$?
check 'import conflict: init stops (exit 1) and names the item' bash -c "[ '$rc' -eq 1 ] && grep -qF 'hold different values for: $conflict_item' '$scratch/two.conflict.log'"
check 'import conflict: and says what to do (delete the file, or the item, then run make init)' bash -c "grep -qF 'delete that file from ./secrets' '$scratch/two.conflict.log' && grep -qF 'delete the Keychain item' '$scratch/two.conflict.log' && grep -qF 'make init' '$scratch/two.conflict.log'"
check 'import conflict: the Keychain item is unchanged' [ "$(keychain_file=$kc_two kc_item_sha "$conflict_item")" = "$item_sha_before" ]
check 'import conflict: nothing else was created (no other startup item)' bash -c "! '$real_security' find-generic-password -s threattracker -a db_postgres_password '$kc_two' >/dev/null 2>&1"
check 'import conflict: and the config was not changed' cmp -s "$two/config.yaml" "$scratch/two.config.conflict"
check 'import conflict: the output holds neither value' bash -c "! grep -qF -e 'item-' -e 'file-' '$scratch/two.conflict.log'"
# Same value in both: no conflict, the item is kept.
keychain_file=$kc_two kc_read "$conflict_item" >"$two/store/$conflict_item"
rc=0
two_env env TT_SECRETS_PROVIDER=keychain "$repo_root/scripts/init.sh" >"$scratch/two.init.log" 2>&1 || rc=$?
check 'import conflict: with the same value in the file and the item, init goes ahead and keeps the item' bash -c "[ '$rc' -eq 0 ] && grep -qF '1 kept' '$scratch/two.init.log'"
expect_fail 'import conflict: the conflict check fails when there is none' bash -c "grep -qF 'hold different values' '$scratch/two.init.log'"
if [ "$rc" -ne 0 ]; then fail 'init the second keychain'; show_log "$scratch/two.init.log"; fi
printf '%s' "$v1" | two_tt secret seal >"$scratch/two.sealed"
two_tt config set integrations.x.bearer_token "$(cat "$scratch/two.sealed")" >/dev/null
check 'two: a consistent starting point' two_consistent
snapshot_two() { cp "$two/config.yaml" "$scratch/two.config.$1"; }
# Y1: the promotion fails (injected): the config is put back, the old key stays.
snapshot_two start
pub_two0=$(two_item_pub worker_x25519.key)
rc=0
TT_BIN="$scratch/tt-e2e" TT_E2E_FAIL_KEY_PROMOTE=1 two_tt secret rotate-key --web-stopped >"$scratch/two.y1.log" 2>&1 || rc=$?
check 'interrupted (promotion fails): the rotation exits non-zero' [ "$rc" -ne 0 ]
check 'interrupted (promotion fails): the config is put back, byte for byte' cmp -s "$two/config.yaml" "$scratch/two.config.start"
check 'interrupted (promotion fails): the old key is still current and opens everything' [ "$(two_item_pub worker_x25519.key)" = "$pub_two0" ] && two_consistent
check 'interrupted (promotion fails): no staged key is left' not two_item_exists worker_x25519.key.next
# Z: the config directory sync fails after the save: both keys stay, the next init settles it.
rc=0
TT_BIN="$scratch/tt-e2e" TT_E2E_FAIL_CONFIG_DIR_SYNC=1 two_tt secret rotate-key --web-stopped >"$scratch/two.z.log" 2>&1 || rc=$?
check 'interrupted (config not known durable): exits non-zero and says so' bash -c "[ '$rc' -ne 0 ] && grep -q 'could not be confirmed on disk' '$scratch/two.z.log'"
check 'interrupted (config not known durable): the staged key is kept in the Keychain' two_item_exists worker_x25519.key.next
check 'interrupted (config not known durable): the old key is still current' [ "$(two_item_pub worker_x25519.key)" = "$pub_two0" ]
check 'interrupted (config not known durable): the config names the staged key' [ "$(two_item_pub worker_x25519.key.next)" = "$(sed -n 's/^  sealing_public_key: "\(x25519:[^"]*\)".*/\1/p' "$two/config.yaml")" ]
rc=0
two_env env TT_SECRETS_PROVIDER=keychain TT_UNLOCK_TIMEOUT=2 "$repo_root/scripts/unlock.sh" >"$scratch/two.unlock.log" 2>&1 || rc=$?
check 'unlock refuses while a staged key is left, and says to run make init' bash -c "[ '$rc' -ne 0 ] && grep -q 'interrupted rotation' '$scratch/two.unlock.log' && grep -q 'make init' '$scratch/two.unlock.log'"
expect_fail 'the consistency check rejects the half-finished state' two_consistent
two_tt secret init >"$scratch/two.settle.log" 2>&1
check 'the next init promotes the staged key: consistent, nothing staged' two_consistent
check 'the settled current key is the one the config names, not the old one' [ "$(two_item_pub worker_x25519.key)" != "$pub_two0" ]
# Z2: the new config did not survive the crash: the old config is back, the staged key is dropped.
two_env env TT_SECRETS_PROVIDER=keychain "$repo_root/scripts/init.sh" >/dev/null 2>&1
snapshot_two z2
pub_two1=$(two_item_pub worker_x25519.key)
TT_BIN="$scratch/tt-e2e" TT_E2E_FAIL_CONFIG_DIR_SYNC=1 two_tt secret rotate-key --web-stopped >/dev/null 2>&1
cp "$scratch/two.config.z2" "$two/config.yaml"
two_tt secret init >/dev/null 2>&1
check 'old config came back: init drops the staged key and the old key still opens everything' two_consistent
check 'and the old key is the current one' [ "$(two_item_pub worker_x25519.key)" = "$pub_two1" ]
# C: a crash after the current key was updated and before the staged one was deleted: both items hold the new key.
two_env env TT_SECRETS_PROVIDER=keychain "$repo_root/scripts/init.sh" >/dev/null 2>&1
pub_two2=$(two_item_pub worker_x25519.key)
# An earlier import left a copy of the old key in ./secrets: after the rotation it
# differs from the current key for good, and must not keep init from settling.
keychain_file=$kc_two kc_read worker_x25519.key >"$two/store/worker_x25519.key"
chmod 0600 "$two/store/worker_x25519.key"
old_key_file_sha=$(sha256_of_file "$two/store/worker_x25519.key")
rc=0
TT_BIN="$scratch/tt-e2e" TT_E2E_FAIL_KEY_PROMOTE_CLEANUP=1 two_tt secret rotate-key --web-stopped >"$scratch/two.c.log" 2>&1 || rc=$?
check 'interrupted (between updating the current key and deleting the staged one): the failpoint was hit and said so' bash -c "grep -q 'run .make init. to finish' '$scratch/two.c.log'"
check 'interrupted (between the two steps): the staged key is still there' two_item_exists worker_x25519.key.next
check 'interrupted (between the two steps): the current key already is the new one, the config names it' [ "$(two_item_pub worker_x25519.key)" != "$pub_two2" ] && [ "$(two_item_pub worker_x25519.key)" = "$(sed -n 's/^  sealing_public_key: "\(x25519:[^"]*\)".*/\1/p' "$two/config.yaml")" ]
check 'interrupted (between the two steps): the new key opens every sealed value' two_open_ok worker_x25519.key
expect_fail 'interrupted (between the two steps): the consistency check rejects it (a staged key is left)' two_consistent
rc=0
two_env env TT_SECRETS_PROVIDER=keychain TT_UNLOCK_TIMEOUT=2 "$repo_root/scripts/unlock.sh" >"$scratch/two.c.unlock.log" 2>&1 || rc=$?
check 'interrupted (between the two steps): unlock refuses and says to run make init' bash -c "[ '$rc' -ne 0 ] && grep -q 'interrupted rotation' '$scratch/two.c.unlock.log' && grep -q 'make init' '$scratch/two.c.unlock.log'"
check 'interrupted (between the two steps): the retained old key file in ./secrets now differs from the current key' [ "$(keychain_file=$kc_two kc_item_sha worker_x25519.key)" != "$old_key_file_sha" ]
rc=0
two_env env TT_SECRETS_PROVIDER=keychain "$repo_root/scripts/init.sh" >"$scratch/two.c.init.log" 2>&1 || rc=$?
check 'interrupted (between the two steps): make init exits 0 although the retained old key file differs' [ "$rc" -eq 0 ]
check 'interrupted (between the two steps): the next make init settles it: consistent, nothing staged' two_consistent
check 'interrupted (between the two steps): and the retained file was left alone' [ "$(sha256_of_file "$two/store/worker_x25519.key")" = "$old_key_file_sha" ]
# An unrelated genuine conflict (a password that differs) still stops init, and the key file is not named.
keychain_file=$kc_two kc_read db_tt_web_password >"$scratch/two.web.pw.good"
printf 'other-%s\n' "$(openssl rand -hex 8)" >"$two/store/db_tt_web_password"
rc=0
two_env env TT_SECRETS_PROVIDER=keychain "$repo_root/scripts/init.sh" >"$scratch/two.c.conflict.log" 2>&1 || rc=$?
check 'a genuine conflict (a password that differs) still stops init after the recovery, naming only that item' bash -c "[ '$rc' -eq 1 ] && grep -qF 'hold different values for: db_tt_web_password' '$scratch/two.c.conflict.log' && ! grep -qF 'worker_x25519.key' '$scratch/two.c.conflict.log'"
cp "$scratch/two.web.pw.good" "$two/store/db_tt_web_password"
rm -f "$scratch/two.web.pw.good"
check 'interrupted (between the two steps): and the key is the one the config names, not the old one' [ "$(two_item_pub worker_x25519.key)" != "$pub_two2" ]
# Without any injection the same rotation completes (so the checks above can fail).
two_tt secret rotate-key --web-stopped >"$scratch/two.ok.log" 2>&1
check 'without the injection the rotation completes and the state is consistent' two_consistent
check 'and the key changed' [ "$(two_item_pub worker_x25519.key)" != "$pub_two1" ]
check 'the rotation output holds no key and no value' bash -c "! grep -qF -e '$v1' -e 'sealed:v1' '$scratch/two.ok.log' '$scratch/two.z.log' '$scratch/two.y1.log'"
check 'none of the secret values of the second keychain were on a command line' bash -c "! grep -qF -e '$v1' '$scratch/security.argv'"
