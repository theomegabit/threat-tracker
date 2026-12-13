#!/usr/bin/env bash
# End-to-end proof for sealed values (design §4.7): the sealing keypair,
# `secret seal`, resolution in the worker, the re-authenticated web paste API,
# key rotation (also when interrupted), tampering, and that no plaintext ends up
# anywhere. Every key check has a negative twin that fails against a
# deliberately broken variant. Uses a unique project and scratch directories, so
# it cannot alter an operator's stack. No secret value is ever printed: the
# worker reports a SHA-256 of what it opened (only in the image the suite builds
# with the e2e tag, and only when the suite turns that on; a normal build has no
# such code),
# and every log shown on a failure goes through redact(). Needs bash, Docker with
# Compose, Python 3, OpenSSL, curl and Go.

set -uo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-sealed-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-sealed-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
probe_dir="$repo_root/cmd/.sealed-probe"
passed=0
failed=0
skipped=0
skipped_names=()
skip_noted=
skip_section=
stack_up=0

cat >"$scratch/compose.sealed.yaml" <<YAML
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
compose_files="$repo_root/compose.yaml:$scratch/compose.sealed.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.sealed.yaml")
# Test-harness only: TT_E2E_SIMULATE_NATIVE_LINUX=1 mounts the config directory
# read-only into web, which is what web sees on native Linux (it cannot write the
# host-user-owned directory), so the skip path can be proven on macOS.
if [ "${TT_E2E_SIMULATE_NATIVE_LINUX:-}" = 1 ]; then
  cat >"$scratch/compose.native-linux.yaml" <<'YAML'
services:
  web:
    volumes:
      - "${TT_CONFIG_DIR}:/config:ro"
YAML
  compose+=(-f "$scratch/compose.native-linux.yaml")
  compose_files="$compose_files:$scratch/compose.native-linux.yaml"
fi

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() { failed=$((failed + 1)); printf 'FAIL %s\n' "$1"; }
check() {
  label=$1
  shift
  if "$@"; then pass "$label"; else fail "$label"; fi
}
# Native Linux: web (uid 65532) cannot write the host-user-owned config directory
# the suite bind-mounts, so every web save fails (known limitation, config/README.md).
# Checks that need a successful web save are skipped, never counted as PASS; the
# detection is only web's own "configuration directory is not writable" start-up
# line. Remove these skips when the native-Linux config ownership card is done.
web_can_save=1
skip_label() {
  if [ "$skip_noted" != "$skip_section" ]; then
    skip_noted=$skip_section
    printf 'NOTE skipped %s (native Linux: web cannot write the host-owned config dir, known limitation, see config/README.md)\n' "$skip_section"
  fi
  skipped=$((skipped + 1))
  skipped_names+=("$1")
}
# pcheck / pexpect_fail: like check / expect_fail, for checks that need a successful web save.
pcheck() {
  if [ "$web_can_save" -eq 1 ]; then check "$@"; else skip_label "$1"; fi
}
pexpect_fail() {
  if [ "$web_can_save" -eq 1 ]; then expect_fail "$@"; else skip_label "negative: $1"; fi
}
# expect_fail LABEL CMD...: a check is only worth anything if it can fail.
expect_fail() {
  label=$1
  shift
  if "$@"; then fail "negative: $label (check passed but should have failed)"; else pass "negative: $label"; fi
}

cleanup() {
  status=$?
  trap - EXIT
  chmod -R u+rwx "$scratch" >/dev/null 2>&1
  if [ "$stack_up" -eq 1 ]; then
    if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  fi
  docker image rm "$project:local" "$project-postgres:local" "$project-smokescreen:local" >/dev/null 2>&1 || true
  rm -rf "$probe_dir" "$scratch"
  if [ "$skipped" -gt 0 ]; then
    printf 'SKIPPED %s\n' "${skipped_names[@]}"
    printf '%s checks skipped (native Linux config ownership)\n' "$skipped"
  fi
  printf '%s passed, %s failed\n' "$passed" "$failed"
  if [ "$failed" -ne 0 ]; then status=1; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
sha256_of_file() { openssl dgst -sha256 -r <"$1" | cut -d' ' -f1; }
sha256_of_text() { printf '%s' "$1" | openssl dgst -sha256 -r | cut -d' ' -f1; }
show_log() { redact <"$1"; }
poll() {
  local n=$1
  shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done
  return 1
}
cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
psql_tt() { docker exec --user postgres "$(cid postgres)" psql -X -q -w -A -t -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>/dev/null; }
health_of() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$(cid "$1")" 2>/dev/null; }
wait_healthy() {
  for _ in $(seq 1 "$2"); do [ "$(health_of "$1")" = healthy ] && return 0; sleep 1; done
  return 1
}
locked_now() {
  local out
  out=$(docker exec "$(cid worker)" /threattracker healthcheck --worker 2>&1) && return 1
  [[ $out == *' returned 503 '*': locked'* ]]
}
# not CMD...: negates a check, so `check LABEL not CMD...` works with functions.
not() { ! "$@"; }
contains() { grep -qF -- "$2" "$1"; } # FILE TEXT
jget() { python3 -c 'import sys, json; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"; }

# ── The probe: opens sealed values with a key the suite names, and prints only
# a SHA-256 of what it opened (never the value). It also makes the password
# hash for the account the suite seeds. Lives in a dot directory, so `./...`
# never builds it; removed on exit. ─────────────────────────────────────────

mkdir -p "$probe_dir"
cat >"$probe_dir/main.go" <<'GO'
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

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
	case "pubof": // KEYFILE
		content, err := secrets.Read(os.Args[2])
		must(err)
		priv, err := secrets.ParsePrivateKey(content)
		must(err)
		pub, err := secrets.PublicFrom(priv)
		must(err)
		fmt.Println(secrets.FormatPublicKey(pub))
	case "open": // CONFIG PATH KEYFILE|pub:   (pub: tries the public key as if it were the private one)
		raw, err := os.ReadFile(os.Args[2])
		must(err)
		cfg, _ := config.CheckRaw(raw)
		var ref string
		for _, use := range config.Refs(cfg) {
			if use.Path == os.Args[3] {
				ref = string(use.Ref)
			}
		}
		var priv *secrets.Key
		if os.Args[4] == "pub:" {
			priv, err = secrets.ParsePublicKey(cfg.Secrets.SealingPublicKey)
		} else {
			var content string
			if content, err = secrets.Read(os.Args[4]); err == nil {
				priv, err = secrets.ParsePrivateKey(content)
			}
		}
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
	case "refs": // CONFIG: path of every sealed value, one per line
		raw, err := os.ReadFile(os.Args[2])
		must(err)
		cfg, _ := config.CheckRaw(raw)
		for _, use := range config.Refs(cfg) {
			if strings.HasPrefix(string(use.Ref), secrets.SealedPrefix) {
				fmt.Println(use.Path)
			}
		}
	}
}

func must(err error) {
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(2)
	}
}
GO
if (cd "$repo_root" && go build -o "$scratch/probe" ./cmd/.sealed-probe) >"$scratch/probe-build.log" 2>&1 &&
  (cd "$repo_root" && CGO_ENABLED=0 go build -o "$scratch/tt" ./cmd/threattracker) >>"$scratch/probe-build.log" 2>&1; then
  pass 'build the CLI and the probe'
else
  fail 'build the CLI and the probe'
  show_log "$scratch/probe-build.log"
  exit 1
fi
tt() { "$scratch/tt" "$@"; }

# The digest logging is compiled in only with the e2e build tag: the default
# binary (what an image or a release holds) has no code that can read the switch.
has_digest_switch() { grep -aq TT_E2E_LOG_SEALED_DIGESTS "$1"; }
if (cd "$repo_root" && CGO_ENABLED=0 go build -tags e2e -o "$scratch/tt-e2e" ./cmd/threattracker) >>"$scratch/probe-build.log" 2>&1; then
  check 'the default binary has no digest logging (the env switch is not in it)' not has_digest_switch "$scratch/tt"
  expect_fail 'the digest-switch check finds it in a binary built with the e2e tag' not has_digest_switch "$scratch/tt-e2e"
  for marker in TT_E2E_FAIL_CONFIG_DIR_SYNC TT_E2E_FAIL_KEY_PROMOTE; do
    check "the default binary has no failpoint ($marker is not in it)" not grep -aq "$marker" "$scratch/tt"
    check "the binary built with the e2e tag has it ($marker)" grep -aq "$marker" "$scratch/tt-e2e"
  done
else
  fail 'build the e2e-tagged CLI'
  show_log "$scratch/probe-build.log"
  exit 1
fi
probe() { "$scratch/probe" "$@"; }
# open_ok CONFIG PATH KEYFILE EXPECTED_SHA: the key opens that value to exactly it.
open_ok() { [ "$(probe open "$1" "$2" "$3" 2>/dev/null)" = "ok $4" ]; }

# ── Setup: init creates the sealing keypair (a) ───────────────────────────

TT_PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || exit 1
mkdir -p "$scratch/config" "$scratch/certs"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$compose_files"
key_file="$scratch/secrets/worker_x25519.key"
config_pub_of() { sed -n 's/^  sealing_public_key: "\(x25519:[^"]*\)".*/\1/p' "$1"; }
key_mode_ok() { [ "$(mode_of "$1")" = 600 ] && [ -s "$1" ]; }
pub_form_ok() {
  python3 - "$1" <<'PY'
import base64, sys
s = sys.argv[1]
sys.exit(0 if s.startswith("x25519:") and len(base64.b64decode(s[7:], validate=True)) == 32 else 1)
PY
}

check 'a fresh clone has no sealing key before init' not test -e "$key_file"
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init1.log" 2>&1); then pass 'make init (file provider) succeeds'; else fail 'make init (file provider) succeeds'; show_log "$scratch/init1.log"; exit 1; fi
sed "s/^  port: 8443.*/  port: $TT_PORT/" "$TT_CONFIG" >"$scratch/config.new" && cat "$scratch/config.new" >"$TT_CONFIG"
check 'init created the private key with mode 0600' key_mode_ok "$key_file"
check 'init said the key was created' contains "$scratch/init1.log" 'sealing key: created'
check 'config secrets.sealing_public_key is x25519:<32 bytes of base64>' pub_form_ok "$(config_pub_of "$TT_CONFIG")"
check 'the config public key is the one derived from the private key' [ "$(config_pub_of "$TT_CONFIG")" = "$(probe pubof "$key_file")" ]
check 'the private key is git-ignored' git -C "$repo_root" check-ignore -q secrets/worker_x25519.key
pub_before=$(config_pub_of "$TT_CONFIG")
key_sum_before=$(sha256_of_file "$key_file")
env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init2.log" 2>&1
check 'a second init keeps the private key byte for byte' [ "$(sha256_of_file "$key_file")" = "$key_sum_before" ]
check 'a second init keeps the public key' [ "$(config_pub_of "$TT_CONFIG")" = "$pub_before" ]
check 'the second init said the key was kept' contains "$scratch/init2.log" 'sealing key: kept'
key_text=$(tr -d '\n' <"$key_file")
check 'init prints no key material' not contains "$scratch/init1.log" "$key_text"
# Negative twins: a loose mode, and a regenerated key, are caught.
cp "$key_file" "$scratch/loose.key" && chmod 0644 "$scratch/loose.key"
expect_fail 'the 0600 check rejects a key readable by others' key_mode_ok "$scratch/loose.key"
mkdir -p "$scratch/regen"
cp "$TT_CONFIG" "$scratch/regen/config.yaml"
# The lock file lives outside the scenario's directory (some scenarios make that read-only).
rot_env() { env TT_CONFIG="$1/config.yaml" TT_SECRETS_STORE="$1/store" TT_UNLOCK_LOCK_FILE="$scratch/lock.$(basename "$1")" "${TT_BIN:-$scratch/tt}" "${@:2}"; }
cp -R "$TT_SECRETS_STORE" "$scratch/regen/store"
rm -f "$scratch/regen/store/worker_x25519.key"
rot_env "$scratch/regen" secret init >/dev/null 2>&1
expect_fail 'the idempotency check notices a key that was regenerated' [ "$(sha256_of_file "$scratch/regen/store/worker_x25519.key")" = "$key_sum_before" ]
# A config that holds sealed values must not get a replacement key.
printf x | rot_env "$scratch/regen" secret seal >"$scratch/regen/sealed"
rot_env "$scratch/regen" config set integrations.x.bearer_token "$(cat "$scratch/regen/sealed")" >/dev/null
rm -f "$scratch/regen/store/worker_x25519.key"
rc=0
rot_env "$scratch/regen" secret init >"$scratch/regen/out" 2>&1 || rc=$?
check 'init refuses to replace a missing key while sealed values exist' [ "$rc" -eq 1 ]
check 'and says the private key is missing' contains "$scratch/regen/out" 'private key is missing'

# The `sealed` provider keeps the key in the same file store as `file`.
mkdir -p "$scratch/sp"
cp "$repo_root/config/threattracker.example.yaml" "$scratch/sp/config.yaml"
env TT_SECRETS_PROVIDER=sealed TT_SECRETS_STORE="$scratch/sp/store" TT_SECRETS_STAGE="$scratch/sp/stage" TT_CONFIG="$scratch/sp/config.yaml" "$repo_root/scripts/init.sh" >"$scratch/sp/init.log" 2>&1
check 'init with provider "sealed" creates the key in the file store' key_mode_ok "$scratch/sp/store/worker_x25519.key"
check 'and records secrets.provider: sealed' grep -Eq '^  provider: sealed' "$scratch/sp/config.yaml"
# The key's name is reserved: a file:// reference to it is refused, a neighbour is not.
rc=0
tt config set integrations.x.bearer_token file:///run/secrets/worker_x25519.key --file "$scratch/sp/config.yaml" >/dev/null 2>&1 || rc=$?
check 'a file:// reference to the sealing key is refused by validation' [ "$rc" -eq 1 ]
rc=0
tt config set integrations.x.bearer_token file:///run/secrets/other_x25519.key --file "$scratch/sp/config.yaml" >/dev/null 2>&1 || rc=$?
check 'a file:// reference to a differently named file is accepted (the refusal is the name)' [ "$rc" -eq 0 ]

# ── secret seal (b) ───────────────────────────────────────────────────────

v1="planted-one-$(openssl rand -hex 12)"
v2="planted-two-$(openssl rand -hex 12)"
v3="planted-three-$(openssl rand -hex 12)"
v4="planted-four-$(openssl rand -hex 12)"
seal() { printf '%s' "$1" | tt secret seal; }
s1=$(seal "$v1")
s1b=$(seal "$v1")
s2=$(seal "$v2")
placeholder=$(seal "placeholder-$(openssl rand -hex 6)")
sealed_shape() { [[ $1 =~ ^sealed:v1:[A-Za-z0-9+/]+=*$ ]]; }
check 'secret seal prints sealed:v1:<base64>' sealed_shape "$s1"
check 'the sealed value does not contain the plaintext' not test "${s1#*"$v1"}" != "$s1"
check 'sealing the same value twice gives different ciphertexts (fresh ephemeral key)' [ "$s1" != "$s1b" ]
rc=0
printf '' | tt secret seal >/dev/null 2>"$scratch/empty.err" || rc=$?
check 'secret seal refuses empty input' [ "$rc" -eq 2 ]
rc=0
tt secret seal "$v1" </dev/null >/dev/null 2>"$scratch/argv.err" || rc=$?
check 'secret seal takes no value on the command line' [ "$rc" -eq 2 ]
check 'and its error does not echo it' not contains "$scratch/argv.err" "$v1"
rc=0
head -c 5000 /dev/zero | tr '\0' a | tt secret seal >/dev/null 2>&1 || rc=$?
check 'secret seal refuses an oversized value' [ "$rc" -eq 2 ]
sed '/sealing_public_key/d' "$TT_CONFIG" >"$scratch/nokey.yaml"
rc=0
printf x | tt secret seal --file "$scratch/nokey.yaml" >/dev/null 2>&1 || rc=$?
check 'secret seal needs the public key in the config' [ "$rc" -eq 1 ]
if tt config set integrations.x.bearer_token "$s1" >/dev/null &&
  tt config set integrations.bluesky.app_password "$s2" >/dev/null &&
  tt config set integrations.reddit.client_secret "$placeholder" >/dev/null; then pass 'put three sealed values in the config'; else fail 'put three sealed values in the config'; exit 1; fi
check 'the private key opens a sealed value to the exact plaintext' open_ok "$TT_CONFIG" integrations.x.bearer_token "$key_file" "$(sha256_of_text "$v1")"
cp "$key_file" "$scratch/key.initial"

# The worker binary itself, run on the host against a config holding sealed
# values with the digest switch on: the default build logs no digest, the one
# built with the e2e tag does.
digest_lines_from() { # WORKER-BINARY: how many digest lines it logged in three seconds
  local d pid
  d=$(mktemp -d "$scratch/wk.XXXXXX") || return 1
  printf 'not-a-real-password\n' >"$d/pw" && cp "$key_file" "$d/key" && chmod 0600 "$d/pw" "$d/key" || return 1
  env TT_CONFIG="$TT_CONFIG" TT_SEALING_KEY_FILE="$d/key" TT_DB_PASSWORD_FILE="$d/pw" TT_DB_HOST=127.0.0.1 TT_DB_PORT=1 \
    TT_DB_USER=tt_worker TT_WORKER_HEALTH_LISTEN=127.0.0.1:0 TT_E2E_LOG_SEALED_DIGESTS=1 "$1" worker >"$d/out" 2>&1 &
  pid=$!
  sleep 3
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  grep -c 'worker sealed value digest' "$d/out"
}
check 'the default worker ignores TT_E2E_LOG_SEALED_DIGESTS: it logs no digest' [ "$(digest_lines_from "$scratch/tt")" = 0 ]
check 'the worker built with the e2e tag logs a digest for each sealed value' [ "$(digest_lines_from "$scratch/tt-e2e")" -ge 3 ]

# ── Start the stack (b, c) ────────────────────────────────────────────────

stack_up=1
if "${compose[@]}" build >"$scratch/start.log" 2>&1 && "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'build and unlock the stack with sealed values in the config'; else fail 'build and unlock the stack with sealed values in the config'; show_log "$scratch/start.log" | tail -n 40; show_log "$scratch/unlock.log" | tail -n 40; exit 1; fi
check 'worker is healthy (unlocked)' wait_healthy worker 60
wait_healthy web 60 || true
"${compose[@]}" logs --no-color web 2>&1 | redact >"$scratch/web.start.log"
if grep -qF 'configuration directory is not writable' "$scratch/web.start.log"; then
  web_can_save=0
  printf 'NOTE web cannot write the config directory: checks that need a web save are skipped\n'
fi
logs_of() { "${compose[@]}" logs --no-color "$1" 2>&1; } # raw logs are only grepped; a failure shows them through redact
digest_lines() { logs_of worker | grep '"worker sealed value digest"' | grep "\"path\":\"$1\"" || true; }
digest_of() { digest_lines "$1" | tail -n 1 | sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p'; }
digest_count() { digest_lines "$1" | wc -l | tr -d ' '; }
digest_is() { [ "$(digest_of "$1")" = "$2" ]; }
check 'worker resolved integrations.x.bearer_token to the exact plaintext (SHA-256 match)' poll 20 digest_is integrations.x.bearer_token "$(sha256_of_text "$v1")"
check 'worker resolved integrations.bluesky.app_password to the exact plaintext (SHA-256 match)' poll 20 digest_is integrations.bluesky.app_password "$(sha256_of_text "$v2")"
expect_fail 'the digest check rejects a different plaintext' digest_is integrations.x.bearer_token "$(sha256_of_text "$v2")"
logs_of worker >"$scratch/worker.log"
for text in "$v1" "$v2" "$s1" "$s2"; do
  check 'worker logged no plaintext and no ciphertext' not contains "$scratch/worker.log" "$text"
done

# (c) web has no way to decrypt.
check 'unlock delivered the sealing key to the worker' contains "$scratch/unlock.log" 'worker_x25519.key'
delivered_to() { grep "^unlock: delivered to $2:" "$1" || true; }
delivered_to "$scratch/unlock.log" worker >"$scratch/delivered.worker"
check 'the worker delivery line names the key' contains "$scratch/delivered.worker" worker_x25519.key
for service in web migrate postgres; do
  delivered_to "$scratch/unlock.log" "$service" >"$scratch/delivered.$service"
  check "unlock delivered the sealing key to $service: no" not contains "$scratch/delivered.$service" worker_x25519
done
expect_fail 'the "web got no key" check fails for the worker delivery line that carries it' not contains "$scratch/delivered.worker" worker_x25519
# An archive that cannot be read says nothing about what is in it, so every
# isolation check first needs the copy/export to succeed and the listing to be
# readable, and only then looks for the key.
tar_readable() { tar -tf "$1" >/dev/null 2>&1; }
lacks_key() { # TARFILE: readable, and the key is not in it
  tar -tf "$1" >"$scratch/listing.txt" 2>/dev/null || return 1
  ! grep -q worker_x25519 "$scratch/listing.txt"
}
holds_no_file() { # TARFILE: readable, and no regular file in it
  tar -tf "$1" >"$scratch/listing.txt" 2>/dev/null || return 1
  [ "$(grep -vc '/$' "$scratch/listing.txt")" = 0 ]
}
copy_out() { docker cp "$(cid "$1"):/run/secrets/." - >"$2" 2>/dev/null; } # SERVICE FILE
export_fs() { docker export "$(cid "$1")" >"$2" 2>/dev/null; }             # SERVICE FILE
check "docker cp of web's secrets volume succeeds" copy_out web "$scratch/web-volume.tar"
check "that archive is readable" tar_readable "$scratch/web-volume.tar"
check "the private key is not in web's secrets volume" lacks_key "$scratch/web-volume.tar"
check "docker export of web's container filesystem succeeds" export_fs web "$scratch/web-fs.tar"
check "that archive is readable" tar_readable "$scratch/web-fs.tar"
check "the private key is not in web's container filesystem" lacks_key "$scratch/web-fs.tar"
check "docker cp of the worker's secrets volume succeeds" copy_out worker "$scratch/worker-volume.tar"
check "the worker's volume holds no file after it loaded its secrets" holds_no_file "$scratch/worker-volume.tar"
printf 'this is not a tar archive' >"$scratch/broken.tar"
expect_fail 'the readable-archive check rejects a broken archive' tar_readable "$scratch/broken.tar"
expect_fail 'the "no key" check rejects a broken archive instead of passing it' lacks_key "$scratch/broken.tar"
expect_fail 'the "no file" check rejects a broken archive instead of passing it' holds_no_file "$scratch/broken.tar"
mkdir -p "$scratch/probe-key" && cp "$key_file" "$scratch/probe-key/worker_x25519.key" && tar -cf "$scratch/real-key.tar" -C "$scratch/probe-key" worker_x25519.key
expect_fail 'the "no key" check finds a key when one is there (the check can fail)' lacks_key "$scratch/real-key.tar"
rc=0
out=$(probe open "$TT_CONFIG" integrations.x.bearer_token pub: 2>&1) || rc=$?
check 'a web-side open attempt (only the public key, which is all web holds) fails' [ "$rc" -ne 0 ]
check 'with the generic error' [ "$out" = 'error: sealed value cannot be opened' ]

# ── The web paste API (d) ─────────────────────────────────────────────────

base="https://localhost:$TT_PORT"
status=
api() { # METHOD PATH BODYFILE COOKIE CSRF -> $status, body in $scratch/resp
  local args=(-sk --noproxy '*' --max-time 20 -o "$scratch/resp" -w '%{http_code}' -X "$1")
  [ -z "$3" ] || args+=(-H 'Content-Type: application/json' --data-binary "@$3")
  [ -z "$4" ] || args+=(-H "Cookie: $4")
  [ -z "$5" ] || args+=(-H "X-TT-CSRF: $5")
  status=$(curl "${args[@]}" "$base$2")
}
write_body() { python3 -c 'import json, sys; print(json.dumps({"path": sys.argv[1], "value": sys.argv[2]}))' "$1" "$2" >"$scratch/body.json"; }
seed_password="Sealed-$(openssl rand -hex 10)"
phc=$(PROBE_PASSWORD="$seed_password" probe phc)
token=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
token_hash=$(sha256_of_text "$token")
if psql_tt "INSERT INTO tt.users(username,password_hash,auth_mode) VALUES ('sealer','$phc','password+passkey');
  INSERT INTO tt.webauthn_credentials(user_id,credential_id,public_key) SELECT id, decode('aa','hex'), decode('bb','hex') FROM tt.users WHERE username='sealer';
  INSERT INTO tt.sessions(id_hash,user_id,expires_at,ip) SELECT decode('$token_hash','hex'), id, now() + interval '1 hour', '127.0.0.1' FROM tt.users WHERE username='sealer';" >/dev/null; then
  pass 'seed a signed-in account (password + passkey) in the isolated database'
else
  fail 'seed a signed-in account (password + passkey) in the isolated database'
  exit 1
fi
cookie="__Host-tt_session=$token"
api GET /api/session "" "$cookie" ""
csrf=$(jget csrf <"$scratch/resp")
check 'the seeded session is signed in and has a CSRF token' [ "$status" = 200 ] 
check 'the CSRF token is set' test -n "$csrf"
path3=integrations.reddit.client_secret
audit_rows() { psql_tt "SELECT count(*) FROM tt.audit_log WHERE action='secret.set' AND target='$1'"; }
audit_total() { psql_tt "SELECT count(*) FROM tt.audit_log WHERE action LIKE 'secret.set%'"; }
audit_n() { psql_tt "SELECT count(*) FROM tt.audit_log WHERE action='$1' AND target='$2'"; } # ACTION PATH
config_hash_is() { [ "$(sha256_of_file "$TT_CONFIG")" = "$1" ]; }
hash_before=$(sha256_of_file "$TT_CONFIG")

# No session at all: a pre-session CSRF token reaches the route, which refuses.
curl -sk --noproxy '*' --max-time 10 -D "$scratch/pre.headers" -o "$scratch/resp" "$base/api/session" >/dev/null
pre_cookie=$(sed -n 's/^[Ss]et-[Cc]ookie: \(__Host-tt_presession=[^;]*\).*/\1/p' "$scratch/pre.headers" | tr -d '\r')
pre_csrf=$(jget csrf <"$scratch/resp")
write_body "$path3" "$v3"
api POST /api/secrets/seal "$scratch/body.json" "$pre_cookie" "$pre_csrf"
check 'the seal endpoint requires sign-in (401 without a session)' [ "$status" = 401 ]
api POST /api/secrets/seal "$scratch/body.json" "" ""
check 'the seal endpoint refuses a request with no cookie and no CSRF token (403)' [ "$status" = 403 ]
api POST /api/secrets/seal "$scratch/body.json" "$cookie" ""
check 'the seal endpoint requires the CSRF header (403)' [ "$status" = 403 ]
api POST /api/secrets/seal "$scratch/body.json" "$cookie" "wrong-$csrf"
check 'the seal endpoint refuses a wrong CSRF token (403)' [ "$status" = 403 ]
api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"
check 'the seal endpoint requires a fresh re-authentication (403 before re-auth)' [ "$status" = 403 ]
check 'and says so' contains "$scratch/resp" 're-authentication required'
check 'the refused requests changed nothing' config_hash_is "$hash_before"
check 'the refused requests wrote no audit row' [ "$(audit_total)" = 0 ]
printf '{"password":"%s"}' "$seed_password" >"$scratch/reauth.json"
api POST /api/reauth "$scratch/reauth.json" "$cookie" "$csrf"
rm -f "$scratch/reauth.json"
check 're-authentication with the password succeeds' [ "$status" = 200 ]
skip_section='the web paste API (d)'
if [ "$web_can_save" -eq 1 ]; then
  api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"
else
  # No web save: seal the value with the CLI so every later section still has its three sealed values.
  tt config set "$path3" "$(printf '%s' "$v3" | tt secret seal)" >/dev/null || fail 'seed the third sealed value with the CLI'
fi
pcheck 'the seal endpoint accepts a signed-in, CSRF-protected, freshly re-authenticated request' [ "$status" = 200 ]
pcheck 'it answers exactly {"status":"set"}' [ "$(tr -d ' \n' <"$scratch/resp")" = '{"status":"set"}' ]
pcheck 'the response carries no plaintext' not contains "$scratch/resp" "$v3"
pcheck 'the response carries no ciphertext' not contains "$scratch/resp" 'sealed:v1'
pcheck 'the config now holds a sealed:v1: value at that path' open_ok "$TT_CONFIG" "$path3" "$key_file" "$(sha256_of_text "$v3")"
pcheck 'the config holds no plaintext of the pasted value' not contains "$TT_CONFIG" "$v3"
pcheck 'one audit row names the field' [ "$(audit_rows "$path3")" = 1 ]
pcheck 'and the intent row written before the save is there too' [ "$(audit_n secret.set.requested "$path3")" = 1 ]
pcheck 'no failure row was written' [ "$(audit_n secret.set.failed "$path3")" = 0 ]
psql_tt 'SELECT target, detail_json::text FROM tt.audit_log' >"$scratch/audit.txt"
pcheck 'the audit log holds no plaintext' not contains "$scratch/audit.txt" "$v3"
pcheck 'the audit log holds no ciphertext' not contains "$scratch/audit.txt" 'sealed:v1'
pexpect_fail 'the audit check fails for a field that was never changed' [ "$(audit_rows integrations.x.bearer_token)" = 1 ]
check 'the worker re-resolved the config change to the pasted plaintext (SHA-256 match)' poll 30 digest_is "$path3" "$(sha256_of_text "$v3")"

# Freshness is a window, not a flag: six minutes after re-authenticating the same request is refused again.
psql_tt "UPDATE tt.sessions SET reauth_at = now() - interval '6 minutes' WHERE id_hash = decode('$token_hash','hex')" >/dev/null
hash_before=$(sha256_of_file "$TT_CONFIG")
write_body "$path3" "$v4"
api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"
check 'the re-authentication expires: six minutes later the same request is refused (403)' [ "$status" = 403 ]
check 'and changed nothing' config_hash_is "$hash_before"
printf '{"password":"%s"}' "$seed_password" >"$scratch/reauth.json"
api POST /api/reauth "$scratch/reauth.json" "$cookie" "$csrf"
rm -f "$scratch/reauth.json"
check 're-authenticating again restores access' [ "$status" = 200 ]

# Refusals: each leaves the config untouched.
hash_before=$(sha256_of_file "$TT_CONFIG")
write_body not.a.field "$v4"
api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"
check 'an unknown path is refused (400)' [ "$status" = 400 ]
write_body server.port "$v4"
api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"
check 'a path that is not a secret field is refused (400)' [ "$status" = 400 ]
write_body "$(head -c 400 /dev/zero | tr '\0' a)" "$v4"
api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"
check 'an oversized path is refused (400)' [ "$status" = 400 ]
write_body "$path3" ""
api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"
check 'an empty value is refused (400)' [ "$status" = 400 ]
write_body "$path3" "$(head -c 5000 /dev/zero | tr '\0' a)"
api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"
check 'an oversized value is refused (413)' [ "$status" = 413 ]
write_body "$path3" "$(head -c 70000 /dev/zero | tr '\0' a)"
api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"
check 'a body over the API limit is refused (400)' [ "$status" = 400 ]
printf '{"path":"%s","value":"x","extra":1}' "$path3" >"$scratch/extra.json"
api POST /api/secrets/seal "$scratch/extra.json" "$cookie" "$csrf"
check 'unknown JSON fields are refused (400)' [ "$status" = 400 ]
write_body "$path3" "$v4"
status=$(curl -sk --noproxy '*' --max-time 10 -o "$scratch/resp" -w '%{http_code}' -X POST -H 'Content-Type: text/plain' -H "Cookie: $cookie" -H "X-TT-CSRF: $csrf" --data-binary "@$scratch/body.json" "$base/api/secrets/seal")
check 'a non-JSON body is refused (400)' [ "$status" = 400 ]
check 'every refusal left the config byte-identical' config_hash_is "$hash_before"
cp "$TT_CONFIG" "$scratch/c.copy" && echo '# touched' >>"$scratch/c.copy"
expect_fail 'the unchanged-config check fails once the config really changed' [ "$(sha256_of_file "$scratch/c.copy")" = "$hash_before" ]
api GET /api/secrets/seal "" "$cookie" ""
check 'no GET returns a secret: the seal route does not answer GET' [ "$status" = 404 ] || [ "$status" = 405 ]
for route in /api/session /api/home /api/passkeys; do
  api GET "$route" "" "$cookie" ""
  leak=0
  for text in "$v1" "$v2" "$v3" 'sealed:v1'; do contains "$scratch/resp" "$text" && leak=1; done
  check "GET $route returns no secret or ciphertext" [ "$leak" -eq 0 ]
done

# ── Rotation on the live stack (f) ────────────────────────────────────────

cp "$TT_CONFIG" "$scratch/config.pre-rotate.yaml"
cp "$key_file" "$scratch/key.pre-rotate"
old_pub=$(config_pub_of "$TT_CONFIG")
before_x=$(digest_count integrations.x.bearer_token)
rc=0
# These live-stack rotations run the CLI directly with the flag the wrapper
# passes, leaving web up on purpose: they prove the worker side (lock, unlock,
# resolve) and nothing pastes while they run. Rotation against web is section W.
tt secret rotate-key --web-stopped >"$scratch/rotate.log" 2>&1 || rc=$?
check 'secret rotate-key succeeds' [ "$rc" -eq 0 ]
check 'and re-sealed 3 values' contains "$scratch/rotate.log" 're-sealed 3 value'
for text in "$v1" "$v2" "$v3" 'sealed:v1'; do check 'the rotation printed no plaintext or ciphertext' not contains "$scratch/rotate.log" "$text"; done
check 'the public key in the config changed' [ "$(config_pub_of "$TT_CONFIG")" != "$old_pub" ]
check 'the new public key is the one derived from the new private key' [ "$(config_pub_of "$TT_CONFIG")" = "$(probe pubof "$key_file")" ]
check 'the new private key has mode 0600' key_mode_ok "$key_file"
check 'no staged key is left' not test -e "$key_file.next"
sealed_text_of() { grep -o 'sealed:v1:[A-Za-z0-9+/=]*' "$1" | sort | tr '\n' ' '; }
check 'every ciphertext in the config changed' [ "$(sealed_text_of "$scratch/config.pre-rotate.yaml")" != "$(sealed_text_of "$TT_CONFIG")" ]
all_resealed() { # old plaintext digests (from the old key) equal the new ones (from the new key), per path
  local p old new
  while IFS= read -r p; do
    old=$(probe open "$scratch/config.pre-rotate.yaml" "$p" "$scratch/key.pre-rotate") || return 1
    new=$(probe open "$TT_CONFIG" "$p" "$key_file") || return 1
    [ "$old" = "$new" ] || return 1
  done < <(probe refs "$TT_CONFIG")
}
check 'every sealed value was re-sealed: the new key opens each to the plaintext the old key gave' all_resealed
check 'there are exactly 3 sealed values' [ "$(probe refs "$TT_CONFIG" | wc -l | tr -d ' ')" = 3 ]
opens_all_with() { # CONFIG KEY: the key opens every sealed value
  local p
  while IFS= read -r p; do probe open "$1" "$p" "$2" >/dev/null 2>&1 || return 1; done < <(probe refs "$1")
}
opens_any_with() { # CONFIG KEY: the key opens at least one sealed value
  local p
  while IFS= read -r p; do probe open "$1" "$p" "$2" >/dev/null 2>&1 && return 0; done < <(probe refs "$1")
  return 1
}
check 'the new private key opens every sealed value' opens_all_with "$TT_CONFIG" "$key_file"
check 'the old private key can no longer open any of the new ciphertexts' not opens_any_with "$TT_CONFIG" "$scratch/key.pre-rotate"
expect_fail 'the "new key opens every value" check fails against a config that was not re-sealed' opens_all_with "$scratch/config.pre-rotate.yaml" "$key_file"
expect_fail 'the "old key cannot open" check fails against a config that was not re-sealed' not opens_any_with "$scratch/config.pre-rotate.yaml" "$scratch/key.pre-rotate"
check 'the old key still opens the old ciphertexts (the probe is not simply failing)' open_ok "$scratch/config.pre-rotate.yaml" integrations.x.bearer_token "$scratch/key.pre-rotate" "$(sha256_of_text "$v1")"
# The worker still holds the old key, so it locks itself and waits for `make unlock`.
check 'the worker notices the new key and goes back to locked' poll 40 locked_now
"$repo_root/scripts/unlock.sh" >"$scratch/unlock2.log" 2>&1
check 'make unlock delivers the new key to the worker' contains "$scratch/unlock2.log" 'worker_x25519.key'
check 'make unlock delivers it to no other service' not contains "$scratch/unlock2.log" 'delivered to web'
check 'the worker is healthy again' wait_healthy worker 60
more_digests() { [ "$(digest_count integrations.x.bearer_token)" -gt "$before_x" ]; }
check 'the worker resolved the values again after make unlock' poll 30 more_digests
check 'worker resolves integrations.x.bearer_token to the exact plaintext with the new key' poll 20 digest_is integrations.x.bearer_token "$(sha256_of_text "$v1")"
check 'worker resolves the pasted value to the exact plaintext with the new key' poll 20 digest_is "$path3" "$(sha256_of_text "$v3")"
check "docker cp of the worker's secrets volume succeeds again" copy_out worker "$scratch/worker-volume2.tar"
check "the worker's volume is empty again after the second load" holds_no_file "$scratch/worker-volume2.tar"
write_body "$path3" "$v4"
skip_section='the post-rotation paste'
if [ "$web_can_save" -eq 1 ]; then api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"; fi
pcheck 'web seals a new paste to the rotated public key (still re-authenticated)' [ "$status" = 200 ]
pcheck 'the new paste opens with the new key' open_ok "$TT_CONFIG" "$path3" "$key_file" "$(sha256_of_text "$v4")"
pcheck 'and not with the old one' not open_ok "$TT_CONFIG" "$path3" "$scratch/key.pre-rotate" "$(sha256_of_text "$v4")"
pcheck 'the worker resolves the paste made after the rotation' poll 30 digest_is "$path3" "$(sha256_of_text "$v4")"

# ── Round 2 on the live stack: paste while locked, interleavings, audit order ──

planted=("$v1") # every value pasted below, so the no-plaintext sweep at the end looks for it too
reauth() {
  # A restarted web has a new CSRF token for the same session: fetch it again.
  api GET /api/session "" "$cookie" ""
  csrf=$(jget csrf <"$scratch/resp")
  printf '{"password":"%s"}' "$seed_password" >"$scratch/reauth.json"
  api POST /api/reauth "$scratch/reauth.json" "$cookie" "$csrf"
  rm -f "$scratch/reauth.json"
  [ "$status" = 200 ]
}
seal_paste() { write_body "$1" "$2"; api POST /api/secrets/seal "$scratch/body.json" "$cookie" "$csrf"; } # PATH VALUE -> $status
seal_paste_ok() { [ "$web_can_save" -eq 0 ] || seal_paste "$@"; } # a paste that must succeed: not attempted when web cannot save
live_consistent() { # CONFIG: the current key is the CONFIG's key and opens every value in it
  [ "$(probe pubof "$key_file")" = "$(config_pub_of "$1")" ] && opens_all_with "$1" "$key_file"
}
expect_fail 'live: the consistency check rejects the config from before the rotation (new key, old config)' live_consistent "$scratch/config.pre-rotate.yaml"

# Q: a paste made while the worker is locked after a rotation is not lost: after
# `make unlock` the worker resolves it, with no further change to the config.
v5="planted-five-$(openssl rand -hex 12)"
planted+=("$v5")
tt secret rotate-key --web-stopped >"$scratch/q.rot.log" 2>&1
check 'Q: the second rotation succeeds' contains "$scratch/q.rot.log" 're-sealed 3 value'
check 'Q: the worker notices the new key and goes back to locked' poll 40 locked_now
skip_section='Q (paste while locked)'
reauth
seal_paste_ok "$path3" "$v5"
pcheck 'Q: web accepts a paste while the worker is locked (200)' [ "$status" = 200 ]
pcheck 'Q: the value is sealed to the new key' open_ok "$TT_CONFIG" "$path3" "$key_file" "$(sha256_of_text "$v5")"
pexpect_fail 'Q: before the unlock the worker does not hold the pasted value (the digest check can fail)' digest_is "$path3" "$(sha256_of_text "$v5")"
"$repo_root/scripts/unlock.sh" >"$scratch/q.unlock.log" 2>&1
check 'Q: make unlock delivers the new key' contains "$scratch/q.unlock.log" 'worker_x25519.key'
check 'Q: the worker is healthy again' wait_healthy worker 60
pcheck 'Q: and resolves the value pasted while it was locked, with no further config change' poll 30 digest_is "$path3" "$(sha256_of_text "$v5")"
check 'Q: and still resolves the other values' poll 20 digest_is integrations.x.bearer_token "$(sha256_of_text "$v1")"

paths_r=(integrations.x.bearer_token integrations.bluesky.app_password "$path3")
# docker shim for the W and R scenarios (first on PATH for those runs only).
mkdir -p "$scratch/shim"
cat >"$scratch/shim/docker" <<'SHIM'
#!/usr/bin/env bash
# e2e shim: SHIM_FAIL_PS=1 fails `compose ps`; SHIM_FAIL_INSPECT=1 fails `inspect`;
# SHIM_FAIL_UP=N fails the first N `compose up` calls; SHIM_DELAY_UP=S waits S
# seconds before one (keeps web down long enough for the pastes to meet it); SHIM_INT_AFTER_STOP=1
# sends SIGINT to the calling script right after `compose stop` took effect.
printf '%s\n' "$*" >>"${SHIM_LOG:-/dev/null}"
case "${1:-} ${2:-}" in
  'compose ps') [ "${SHIM_FAIL_PS:-}" = 1 ] && exit 1 ;;
  'compose up')
    [ -n "${SHIM_DELAY_UP:-}" ] && sleep "$SHIM_DELAY_UP"
    if [ -n "${SHIM_FAIL_UP:-}" ]; then
      n=$(cat "${SHIM_STATE:?}/up.count" 2>/dev/null || echo 0)
      echo $((n + 1)) >"$SHIM_STATE/up.count"
      [ "$n" -lt "$SHIM_FAIL_UP" ] && exit 1
    fi
    ;;
  'compose stop')
    if [ "${SHIM_INT_AFTER_STOP:-}" = 1 ]; then
      "$SHIM_REAL_DOCKER" "$@"
      kill -INT "$PPID"
      exit 0
    fi
    ;;
esac
[ "${1:-}" = inspect ] && [ "${SHIM_FAIL_INSPECT:-}" = 1 ] && exit 1
exec "$SHIM_REAL_DOCKER" "$@"
SHIM
chmod 0755 "$scratch/shim/docker"
real_docker=$(command -v docker)
lock_file_e2e="$(dirname "$TT_SECRETS_STAGE")/.unlock.lock"
lock_free() { [ "$(perl -MFcntl=:flock -e 'open(my $fh, ">>", $ARGV[0]) or exit 2; print flock($fh, LOCK_EX | LOCK_NB) ? "free" : "held"' "$1")" = free ]; }
web_running() { [ "$(docker inspect -f '{{.State.Status}}' "$(cid web)" 2>/dev/null)" = running ]; }
shim_env() { env PATH="$scratch/shim:$PATH" SHIM_REAL_DOCKER="$real_docker" SHIM_LOG="$scratch/shim.log" SHIM_STATE="$scratch/shim" "$@"; }
stopped_calls() { grep -c '^compose stop' "$scratch/shim.log" 2>/dev/null || true; }
# W: rotation runs only while web is stopped. A paste is written by the web
# container, which shares no lock with the host, so `make rotate-key` stops web,
# rotates, starts web again and unlocks. The bare CLI refuses while web could be
# running. A paste attempted during the rotation fails cleanly and nothing that
# was accepted is lost.
web_started_at() { docker inspect -f '{{.State.StartedAt}}' "$(cid web)" 2>/dev/null; }
state_cfg_key() { { cat "$TT_CONFIG" "$key_file"; ls "$TT_SECRETS_STORE"; } | openssl dgst -sha256 -r | cut -d' ' -f1; }
sum_w=$(state_cfg_key)
rc=0
tt secret rotate-key >"$scratch/w.bare.log" 2>&1 || rc=$?
check 'W: the bare CLI refuses a rotation (exit 2)' [ "$rc" -eq 2 ]
check 'W: and says to use make rotate-key' contains "$scratch/w.bare.log" 'make rotate-key'
check 'W: the refusal changed nothing (config, key and store)' [ "$(state_cfg_key)" = "$sum_w" ]
rc=0
env -u TT_UNLOCK_LOCK_TOKEN "$scratch/tt" secret rotate-key --file "$TT_CONFIG" >/dev/null 2>&1 || rc=$?
check 'W: giving the file explicitly does not bypass the refusal' [ "$rc" -eq 2 ]
accepted_code() { [ "$1" = 200 ]; }
# web down (000), up but still locked (503), or up and refusing a request made with
# the CSRF token of the process that was stopped (403): in every case nothing was written.
clean_refusal() { case $1 in 000 | 401 | 403 | 502 | 503) return 0 ;; *) return 1 ;; esac; }
expect_fail 'W: the clean-refusal check rejects a 500 (a paste that failed messily)' clean_refusal 500
expect_fail 'W: the clean-refusal check rejects a 200' clean_refusal 200
reauth || fail 'W: re-authenticate'
skip_section='W (pastes during the rotation)'
rm -f "$scratch"/w.codes "$scratch/w.stop"
: >"$scratch/w.codes"
w_started_before=$(web_started_at)
if [ "$web_can_save" -eq 1 ]; then (
  i=0
  while [ ! -e "$scratch/w.stop" ]; do
    val="planted-w-$i-$(openssl rand -hex 8)"
    path=${paths_r[$((i % 3))]}
    python3 -c 'import json, sys; print(json.dumps({"path": sys.argv[1], "value": sys.argv[2]}))' "$path" "$val" >"$scratch/w.body"
    code=$(curl -sk --noproxy '*' --max-time 10 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
      -H "Cookie: $cookie" -H "X-TT-CSRF: $csrf" --data-binary "@$scratch/w.body" "$base/api/secrets/seal" 2>/dev/null)
    printf '%s %s %s\n' "$code" "$path" "$val" >>"$scratch/w.codes"
    i=$((i + 1))
    sleep 0.1
  done
) &
w_pid=$!
fi
sleep 1
rc=0
shim_env SHIM_DELAY_UP=3 "$repo_root/scripts/rotate-key.sh" >"$scratch/w.rot.log" 2>&1 || rc=$?
sleep 1
: >"$scratch/w.stop"
[ "$web_can_save" -eq 0 ] || wait "$w_pid"
check 'W: make rotate-key succeeds while pastes are being attempted' [ "$rc" -eq 0 ]
check 'W: it stopped web first' contains "$scratch/w.rot.log" 'stopping web'
check 'W: and re-sealed 3 values' contains "$scratch/w.rot.log" 're-sealed 3 value'
check 'W: web was restarted (a new start time)' [ "$(web_started_at)" != "$w_started_before" ]
check 'W: web and worker are healthy after the unlock the wrapper ran' wait_healthy web 60
check 'W: the worker is healthy too' wait_healthy worker 60
delivered_to "$scratch/w.rot.log" worker >"$scratch/w.delivered.worker"
delivered_to "$scratch/w.rot.log" web >"$scratch/w.delivered.web"
check 'W: the unlock it ran delivered the new key to the worker' contains "$scratch/w.delivered.worker" worker_x25519.key
check 'W: and delivered web its database password' contains "$scratch/w.delivered.web" db_tt_web_password
check 'W: and no key to web' not contains "$scratch/w.delivered.web" worker_x25519
w_ok=1
n200=0
nrefused=0
n000=0
while read -r code path val; do
  if [ "$code" = 200 ]; then
    n200=$((n200 + 1))
    planted+=("$val")
  else
    nrefused=$((nrefused + 1))
    [ "$code" = 000 ] && n000=$((n000 + 1))
    clean_refusal "$code" || { w_ok=0; printf 'FAIL-DETAIL W: a paste got %s, not a clean refusal\n' "$code"; }
    planted+=("$val") # a refused value must not be in the config either
  fi
done <"$scratch/w.codes"
printf 'INFO W: %s pastes accepted, %s refused (%s with the connection refused)\n' "$n200" "$nrefused" "$n000"
pcheck 'W: every paste that did not succeed failed cleanly (web down or locked), none messily' [ "$w_ok" -eq 1 ]
pcheck 'W: pastes were accepted before the rotation' [ "$n200" -ge 1 ]
pcheck 'W: at least one paste found web down (connection refused) during the rotation' [ "$n000" -ge 1 ]
check 'W: key and config match and the key opens every value' live_consistent "$TT_CONFIG"
check 'W: no staged key is left' not test -e "$key_file.next"
w_lost=0
for f in 0 1 2; do
  last=$(awk -v p="${paths_r[$f]}" '$1 == 200 && $2 == p { v = $3 } END { print v }' "$scratch/w.codes")
  [ -n "$last" ] || continue
  open_ok "$TT_CONFIG" "${paths_r[$f]}" "$key_file" "$(sha256_of_text "$last")" || { w_lost=1; printf 'FAIL-DETAIL W: the last accepted paste at %s is not in the config\n' "${paths_r[$f]}"; }
  poll 30 digest_is "${paths_r[$f]}" "$(sha256_of_text "$last")" || { w_lost=1; printf 'FAIL-DETAIL W: the worker did not resolve it (%s)\n' "${paths_r[$f]}"; }
done
pcheck 'W: every accepted paste still resolves: the last one at each field is in the config and in the worker, opened with the new key' [ "$w_lost" -eq 0 ]
refused_in_config=0
while read -r code path val; do
  [ "$code" = 200 ] && continue
  contains "$TT_CONFIG" "$val" && refused_in_config=1
done <"$scratch/w.codes"
pcheck 'W: no refused paste left a value in the config' [ "$refused_in_config" -eq 0 ]
check 'W: the rotation output shows no ciphertext' not contains "$scratch/w.rot.log" 'sealed:v1'
expect_fail 'W: the "nothing changed" check fails once the wrapper rotated' [ "$(state_cfg_key)" = "$sum_w" ]
reauth
seal_paste_ok "$path3" "$v5"
pcheck 'W: after the rotation web accepts a paste again (200)' [ "$status" = 200 ]
pcheck 'W: sealed to the new key' open_ok "$TT_CONFIG" "$path3" "$key_file" "$(sha256_of_text "$v5")"
pcheck 'W: and the worker resolves it' poll 30 digest_is "$path3" "$(sha256_of_text "$v5")"

# R: `make rotate-key` fails closed when it cannot tell whether web is running,
# and always puts web back. docker is wrapped by a shim (first on PATH for these
# runs only) that passes everything to the real docker except the failure each
# case asks for. Nothing is rotated in the refusal cases.
check 'R: the lock is free before the fail-closed cases' lock_free "$lock_file_e2e"
sum_r=$(state_cfg_key)
web_r_before=$(web_started_at)
for mode in SHIM_FAIL_PS SHIM_FAIL_INSPECT; do
  : >"$scratch/shim.log"
  rc=0
  shim_env "$mode=1" "$repo_root/scripts/rotate-key.sh" >"$scratch/r.$mode.log" 2>&1 || rc=$?
  check "R: with $mode, rotate-key refuses (exit 1)" [ "$rc" -eq 1 ]
  check "R: and says it could not find out whether web is running ($mode)" contains "$scratch/r.$mode.log" 'could not find out whether web is running'
  check "R: nothing was changed: config, key and store ($mode)" [ "$(state_cfg_key)" = "$sum_r" ]
  check "R: web was not stopped and is still the same process ($mode)" [ "$(web_started_at)" = "$web_r_before" ]
  check "R: no stop was attempted ($mode)" [ "$(stopped_calls)" = 0 ]
  check "R: the lock was let go ($mode)" lock_free "$lock_file_e2e"
done
# Docker missing: a PATH with the tools the script needs and no docker.
mkdir -p "$scratch/nodocker"
for tool in bash env perl cat dirname basename sed grep awk mkdir rm seq sleep head tr cut date stat ls id uname tail wc sort mktemp chmod cp mv readlink touch tee printf; do
  p=$(command -v "$tool" 2>/dev/null) && [ -x "$p" ] && ln -sf "$p" "$scratch/nodocker/$tool"
done
nodocker_path="$scratch/nodocker"
has_docker_in() { [ -e "$1/docker" ]; }
check 'R: the docker-less PATH really has no docker' not has_docker_in "$nodocker_path"
expect_fail 'R: the docker check sees a directory that does hold docker (the shim)' not has_docker_in "$scratch/shim"
rc=0
env PATH="$nodocker_path" "$nodocker_path/bash" "$repo_root/scripts/rotate-key.sh" >"$scratch/r.nodocker.log" 2>&1 || rc=$?
check 'R: with docker missing, rotate-key refuses (exit 1)' [ "$rc" -eq 1 ]
check 'R: and says docker is not on PATH' contains "$scratch/r.nodocker.log" 'docker is not on PATH'
check 'R: nothing was changed (docker missing)' [ "$(state_cfg_key)" = "$sum_r" ]
check 'R: the lock was let go (docker missing)' lock_free "$lock_file_e2e"
expect_fail 'R: the "refused, nothing changed" check fails for a rotation that ran (W above)' [ "$(state_cfg_key)" = "$sum_w" ]
# SIGINT right after the stop took effect: web is running again, the lock is free.
: >"$scratch/shim.log"
rc=0
shim_env SHIM_INT_AFTER_STOP=1 "$repo_root/scripts/rotate-key.sh" >"$scratch/r.int.log" 2>&1 || rc=$?
check 'R: SIGINT right after the stop ends the script (exit 130)' [ "$rc" -eq 130 ]
check 'R: the stop did take effect first' [ "$(stopped_calls)" = 1 ]
check 'R: web is running again afterwards' poll 30 web_running
check 'R: nothing was rotated (config, key and store unchanged)' [ "$(state_cfg_key)" = "$sum_r" ]
check 'R: the lock is free' lock_free "$lock_file_e2e"
# web comes back locked: deliver its password again, as an operator would.
"$repo_root/scripts/unlock.sh" >"$scratch/r.unlock1.log" 2>&1
check 'R: web is healthy again after unlock' wait_healthy web 60
# Restart failures: always failing, then failing once.
: >"$scratch/shim.log"
rm -f "$scratch/shim/up.count"
rc=0
shim_env SHIM_FAIL_UP=99 "$repo_root/scripts/rotate-key.sh" >"$scratch/r.up.log" 2>&1 || rc=$?
check 'R: when web cannot be started again, rotate-key exits non-zero' [ "$rc" -ne 0 ]
check 'R: and says plainly that web is not running' contains "$scratch/r.up.log" 'web is NOT running'
check 'R: the start was retried (more than the one attempt of the main path)' [ "$(grep -c '^compose up' "$scratch/shim.log")" -ge 3 ]
check 'R: the lock is free' lock_free "$lock_file_e2e"
check 'R: web really is down here (so the "web is running" check can fail)' not web_running
expect_fail 'R: the web-running check fails while web is down' web_running
"${compose[@]}" up -d --no-deps web >/dev/null 2>&1
"$repo_root/scripts/unlock.sh" >"$scratch/r.unlock2.log" 2>&1
check 'R: web is back after a manual start and unlock' wait_healthy web 60
: >"$scratch/shim.log"
rm -f "$scratch/shim/up.count"
rc=0
shim_env SHIM_FAIL_UP=1 "$repo_root/scripts/rotate-key.sh" >"$scratch/r.up1.log" 2>&1 || rc=$?
check 'R: a start that fails once is retried and the rotation succeeds' [ "$rc" -eq 0 ]
check 'R: web is running' web_running
check 'R: the lock is free' lock_free "$lock_file_e2e"
check 'R: key and config match' live_consistent "$TT_CONFIG"
check 'R: web and worker are healthy after the unlock' wait_healthy web 60
check 'R: the worker is healthy too' wait_healthy worker 60
reauth

# A: audit is an intent log. The "requested" row is committed before the
# config is touched; "failed" or "set" follow. If the intent cannot be recorded
# nothing changes; if the completion row cannot be written the change stands and
# the intent row already proves the attempt.
inject_audit_failure() { psql_tt "CREATE FUNCTION tt.e2e_fail_audit() RETURNS trigger LANGUAGE plpgsql AS \$f\$ BEGIN RAISE EXCEPTION 'e2e injected audit failure'; END \$f\$; CREATE TRIGGER e2e_fail_audit BEFORE INSERT ON tt.audit_log FOR EACH ROW WHEN (NEW.action = '$1' AND NEW.target = 'integrations.x.bearer_token') EXECUTE FUNCTION tt.e2e_fail_audit();"; }
remove_audit_failure() { psql_tt 'DROP TRIGGER e2e_fail_audit ON tt.audit_log; DROP FUNCTION tt.e2e_fail_audit();'; }
xpath=integrations.x.bearer_token
v6="planted-six-$(openssl rand -hex 12)"
v7="planted-seven-$(openssl rand -hex 12)"
v8="planted-eight-$(openssl rand -hex 12)"
planted+=("$v6" "$v7" "$v8")
reauth
hash_before=$(sha256_of_file "$TT_CONFIG")
rows_before=$(audit_total)
check 'A: install a failure for the intent row' inject_audit_failure secret.set.requested
seal_paste "$xpath" "$v6"
check 'A: a paste whose intent row cannot be written is refused (503)' [ "$status" = 503 ]
check 'A: with a generic message' contains "$scratch/resp" 'audit log unavailable'
check 'A: the response carries no value' not contains "$scratch/resp" "$v6"
check 'A: the config is untouched' config_hash_is "$hash_before"
check 'A: no audit row of any kind was written' [ "$(audit_total)" = "$rows_before" ]
check 'A: remove the injected failure' remove_audit_failure
reauth
set_before=$(audit_n secret.set "$xpath")
req_before=$(audit_n secret.set.requested "$xpath")
skip_section='A (audit rows)'
check 'A: install a failure for the completion row' inject_audit_failure secret.set
seal_paste_ok "$xpath" "$v6"
pcheck 'A: a paste whose completion row cannot be written still succeeds (200)' [ "$status" = 200 ]
pcheck 'A: the change stands: the field holds the pasted value' open_ok "$TT_CONFIG" "$xpath" "$key_file" "$(sha256_of_text "$v6")"
pcheck 'A: the intent row is on record' [ "$(audit_n secret.set.requested "$xpath")" = "$((req_before + 1))" ]
pcheck 'A: no completion row was written' [ "$(audit_n secret.set "$xpath")" = "$set_before" ]
unaudited_logged() { logs_of web | grep -F 'completion could not be audited' >/dev/null; }
pcheck 'A: web logged it, naming the path only' poll 15 unaudited_logged
pcheck 'A: the worker resolves the new value' poll 30 digest_is "$xpath" "$(sha256_of_text "$v6")"
check 'A: remove the injected failure' remove_audit_failure
pexpect_fail 'A: the "config untouched" check fails for the config after the paste that went through' config_hash_is "$hash_before"
expect_fail 'A: the intent-row check fails for a field nothing was requested for' [ "$(audit_n secret.set.requested integrations.bluesky.app_password)" = "$((req_before + 1))" ]
reauth
seal_paste_ok "$xpath" "$v6"
pcheck 'A: without any failure the same paste succeeds (200)' [ "$status" = 200 ]
both_rows_written() { [ "$(audit_n secret.set.requested "$xpath")" = "$((req_before + 2))" ] && [ "$(audit_n secret.set "$xpath")" = "$((set_before + 1))" ]; }
pcheck 'A: and writes the intent row and the completion row' both_rows_written

# S: a save that fails leaves the config alone and records "requested" and
# "failed". The history directory is replaced by a file, so the writer cannot
# archive the old version and stops before it changes anything.
reauth
hash_before=$(sha256_of_file "$TT_CONFIG")
rows_before=$(audit_total)
req_before=$(audit_n secret.set.requested "$path3")
fail_before=$(audit_n secret.set.failed "$path3")
set_before=$(audit_n secret.set "$path3")
history_kind_in_web() { docker cp "$(cid web):/config/.history" - 2>/dev/null | tar -tvf - 2>/dev/null | head -n 1 | cut -c1; }
history_is_file_in_web() { [ "$(history_kind_in_web)" = - ]; }
history_is_dir_in_web() { [ "$(history_kind_in_web)" = d ]; }
pcheck 'S: web first sees .history as a directory' history_is_dir_in_web
pexpect_fail 'S: the visibility check for "a file" can fail (web sees a directory now)' history_is_file_in_web
skip_section='S (a save that fails)'
if [ "$web_can_save" -eq 0 ]; then
  skip_label 'S: replace the history directory by a file'
elif mv "$TT_CONFIG_DIR/.history" "$scratch/history.away" 2>"$scratch/mv.err" && : >"$TT_CONFIG_DIR/.history"; then
  pass 'S: replace the history directory by a file'
else
  fail 'S: replace the history directory by a file'
  cat "$scratch/mv.err"
fi
pcheck 'S: web sees the replacement (the bind mount has caught up)' poll 20 history_is_file_in_web
if [ "$web_can_save" -eq 1 ]; then
  seal_paste "$path3" "$v7"
  rm -f "$TT_CONFIG_DIR/.history"
  mv "$scratch/history.away" "$TT_CONFIG_DIR/.history"
fi
pcheck 'S: web sees the directory again (the bind mount has caught up)' poll 20 history_is_dir_in_web
pcheck 'S: a paste whose save fails is refused (500)' [ "$status" = 500 ]
pcheck 'S: with a generic message' contains "$scratch/resp" 'could not save the configuration'
pcheck 'S: the config is unchanged' config_hash_is "$hash_before"
pcheck 'S: the intent row was written' [ "$(audit_n secret.set.requested "$path3")" = "$((req_before + 1))" ]
pcheck 'S: and a failure row' [ "$(audit_n secret.set.failed "$path3")" = "$((fail_before + 1))" ]
pcheck 'S: and no completion row' [ "$(audit_n secret.set "$path3")" = "$set_before" ]
pexpect_fail 'S: the "no audit row of any kind" check of round 2 fails here (rows were written)' [ "$(audit_total)" = "$rows_before" ]
reauth
seal_paste_ok "$path3" "$v7"
pcheck 'S: with the history directory back, the same paste succeeds (200)' [ "$status" = 200 ]
pcheck 'S: the worker resolves it' poll 30 digest_is "$path3" "$(sha256_of_text "$v7")"
cp "$TT_CONFIG" "$scratch/config.pre-rotate2.yaml"

# C: a crash right after the config was saved. A marker file beside the config
# (honoured only by the image built with the e2e tag) makes web exit the moment
# its writer has saved, before it can write any further audit row.
skip_section='C (crash after a save)'
reauth
req_before=$(audit_n secret.set.requested "$path3")
set_before=$(audit_n secret.set "$path3")
web_before=$(web_started_at)
marker_in_web() { docker cp "$(cid web):/config/.e2e-exit-after-save" - >/dev/null 2>&1; }
: >"$TT_CONFIG_DIR/.e2e-exit-after-save"
pcheck 'C: web sees the crash marker' poll 20 marker_in_web
seal_paste_ok "$path3" "$v8"
rm -f "$TT_CONFIG_DIR/.e2e-exit-after-save"
pcheck 'C: the paste got no success answer (web ended before answering)' [ "$status" != 200 ]
pcheck 'C: the config changed: the pasted value is in it' open_ok "$TT_CONFIG" "$path3" "$key_file" "$(sha256_of_text "$v8")"
pcheck 'C: AND the intent row exists' [ "$(audit_n secret.set.requested "$path3")" = "$((req_before + 1))" ]
pcheck 'C: no completion row (the crash came first)' [ "$(audit_n secret.set "$path3")" = "$set_before" ]
pexpect_fail 'C: the round-2 outcome (config changed, no audit row) is rejected by the intent-row check' [ "$(audit_n secret.set.requested "$path3")" = "$req_before" ]
web_restarted() { [ "$(web_started_at)" != "$web_before" ]; }
pcheck 'C: web was restarted by the container runtime' poll 60 web_restarted
[ "$web_can_save" -eq 0 ] || "$repo_root/scripts/unlock.sh" >"$scratch/c.unlock.log" 2>&1
pcheck 'C: unlock brings web back' wait_healthy web 60
pcheck 'C: the worker resolves the value saved before the crash' poll 30 digest_is "$path3" "$(sha256_of_text "$v8")"

# ── Interrupted rotations leave a consistent state (f) ────────────────────

mk_rot() { # DIR: a config and store with two sealed values
  local d=$1
  mkdir -p "$d"
  cp "$repo_root/config/threattracker.example.yaml" "$d/config.yaml"
  rot_env "$d" config set secrets.provider file >/dev/null &&
    rot_env "$d" secret init >/dev/null &&
    rot_env "$d" config set integrations.x.bearer_token "$(printf '%s' "$v1" | rot_env "$d" secret seal)" >/dev/null &&
    rot_env "$d" config set integrations.bluesky.app_password "$(printf '%s' "$v2" | rot_env "$d" secret seal)" >/dev/null
}
state_sum() { { cat "$1/config.yaml" "$1/store/worker_x25519.key"; ls "$1/store"; } | openssl dgst -sha256 -r | cut -d' ' -f1; }
consistent() { # DIR: the key in the store is the config's key and opens every value to its plaintext
  [ "$(probe pubof "$1/store/worker_x25519.key")" = "$(config_pub_of "$1/config.yaml")" ] &&
    open_ok "$1/config.yaml" integrations.x.bearer_token "$1/store/worker_x25519.key" "$(sha256_of_text "$v1")" &&
    open_ok "$1/config.yaml" integrations.bluesky.app_password "$1/store/worker_x25519.key" "$(sha256_of_text "$v2")"
}

# Several scenarios below make something unwritable or unreadable with file
# modes. root ignores modes, so as root they would test nothing: they are
# skipped, loudly, rather than passing.
if [ "$(id -u)" -eq 0 ]; then running_as_root=1; else running_as_root=0; fi
root_skip() { printf 'NOTE skipped (running as root, file modes do not apply): %s\n' "$1"; }
consistent_pub() { # DIR: the config names the key in the store
  [ "$(probe pubof "$1/store/worker_x25519.key")" = "$(config_pub_of "$1/config.yaml")" ]
}
# A: the config cannot be saved.
mk_rot "$scratch/rotA" || fail 'prepare rotation scenario A'
check 'A: a fresh store is consistent' consistent "$scratch/rotA"
sum_a=$(state_sum "$scratch/rotA")
if [ "$running_as_root" -eq 0 ]; then
chmod 0555 "$scratch/rotA"
rc=0
rot_env "$scratch/rotA" secret rotate-key --web-stopped >"$scratch/rotA.log" 2>&1 || rc=$?
chmod 0755 "$scratch/rotA"
check 'A: a rotation whose config write fails exits non-zero' [ "$rc" -ne 0 ]
check 'A: it left the old key and the old ciphertexts, byte for byte' [ "$(state_sum "$scratch/rotA")" = "$sum_a" ]
check 'A: and no staged key' not test -e "$scratch/rotA/store/worker_x25519.key.next"
check 'A: the old key still opens every value' consistent "$scratch/rotA"
else
  root_skip 'A (config directory not writable)'
fi
# B: a value that the current key cannot open.
mk_rot "$scratch/rotB" || fail 'prepare rotation scenario B'
python3 - "$scratch/rotB/config.yaml" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p).read()
m = re.search(r'(app_password: "?sealed:v1:)([A-Za-z0-9+/=]+)', s)
body = m.group(2)
flipped = "B" if body[20] != "B" else "C"
open(p, "w").write(s[:m.start(2)] + body[:20] + flipped + body[21:] + s[m.end(2):])
PY
sum_b=$(state_sum "$scratch/rotB")
tampered=$(grep -o 'sealed:v1:[A-Za-z0-9+/=]*' "$scratch/rotB/config.yaml" | tail -n 1)
rc=0
rot_env "$scratch/rotB" secret rotate-key --web-stopped >"$scratch/rotB.log" 2>&1 || rc=$?
check 'B: a value the current key cannot open stops the rotation' [ "$rc" -ne 0 ]
check 'B: the message names the path' contains "$scratch/rotB.log" integrations.bluesky.app_password
check 'B: and not the ciphertext' not contains "$scratch/rotB.log" "$tampered"
check 'B: nothing changed (config, key and store are byte-identical)' [ "$(state_sum "$scratch/rotB")" = "$sum_b" ]
# C: a crash after the config was saved but before the new key became current.
mk_rot "$scratch/rotC" || fail 'prepare rotation scenario C'
cp "$scratch/rotC/store/worker_x25519.key" "$scratch/rotC.old"
rot_env "$scratch/rotC" secret rotate-key --web-stopped >/dev/null 2>&1
cp "$scratch/rotC/store/worker_x25519.key" "$scratch/rotC.new"
cp "$scratch/rotC.old" "$scratch/rotC/store/worker_x25519.key"
cp "$scratch/rotC.new" "$scratch/rotC/store/worker_x25519.key.next"
chmod 0600 "$scratch/rotC/store/worker_x25519.key.next"
expect_fail 'C: in the crash state the current key does not match the new config' consistent "$scratch/rotC"
rc=0
env TT_CONFIG="$scratch/rotC/config.yaml" TT_SECRETS_STORE="$scratch/rotC/store" TT_SECRETS_STAGE="$scratch/rotC/stage" "$repo_root/scripts/unlock.sh" >"$scratch/rotC.unlock.log" 2>&1 || rc=$?
check 'C: unlock refuses to deliver while a staged key is left' [ "$rc" -eq 1 ]
check 'C: and says why' contains "$scratch/rotC.unlock.log" 'interrupted rotation'
rot_env "$scratch/rotC" secret init >/dev/null 2>&1
check 'C: init finishes the interrupted rotation: no staged key is left' not test -e "$scratch/rotC/store/worker_x25519.key.next"
check 'C: the new key is current and opens every value' consistent "$scratch/rotC"
# D: a staged key that does not belong to the config is discarded.
mk_rot "$scratch/rotD" || fail 'prepare rotation scenario D'
cp "$scratch/rotC.new" "$scratch/rotD/store/worker_x25519.key.next"
chmod 0600 "$scratch/rotD/store/worker_x25519.key.next"
sum_d=$(sha256_of_file "$scratch/rotD/store/worker_x25519.key")
rot_env "$scratch/rotD" secret init >/dev/null 2>&1
check 'D: a staged key the config does not name is discarded' not test -e "$scratch/rotD/store/worker_x25519.key.next"
check 'D: and the current key is kept' [ "$(sha256_of_file "$scratch/rotD/store/worker_x25519.key")" = "$sum_d" ]
check 'D: the state is consistent' consistent "$scratch/rotD"
expect_fail 'the unchanged-state check fails after a rotation that succeeded' [ "$(state_sum "$scratch/rotC")" = "$sum_a" ]

# ── Round 2: committed vs maintenance errors, one lock, fail-closed recovery ──

# P: the config saved, then only pruning its history failed. The rotation is
# done: the key and the config match, no staged key is left, and init works.
mk_rot "$scratch/rotP" || fail 'prepare rotation scenario P'
cp "$scratch/rotP/store/worker_x25519.key" "$scratch/rotP.old"
if [ "$running_as_root" -eq 0 ]; then
chmod 0300 "$scratch/rotP/.history" # writable (the new history file lands) but not listable (pruning fails)
rc=0
rot_env "$scratch/rotP" secret rotate-key --web-stopped >"$scratch/rotP.log" 2>&1 || rc=$?
check 'P: a rotation whose only failure is pruning the history succeeds' [ "$rc" -eq 0 ]
check 'P: and says that housekeeping failed (a warning, not an error)' contains "$scratch/rotP.log" 'warning'
check 'P: the key and the config match and every value opens' consistent "$scratch/rotP"
check 'P: the new key is current (it is not the old one)' [ "$(sha256_of_file "$scratch/rotP/store/worker_x25519.key")" != "$(sha256_of_file "$scratch/rotP.old")" ]
check 'P: no staged key is left' not test -e "$scratch/rotP/store/worker_x25519.key.next"
rc=0
rot_env "$scratch/rotP" secret init >"$scratch/rotP.init.log" 2>&1 || rc=$?
check 'P: secret init succeeds afterwards' [ "$rc" -eq 0 ]
check 'P: it says the key was kept' contains "$scratch/rotP.init.log" 'sealing key: kept'
rc=0
rot_env "$scratch/rotP" config set integrations.x.bearer_token "$(printf %s "$v1" | rot_env "$scratch/rotP" secret seal)" >"$scratch/rotP.set.log" 2>&1 || rc=$?
check 'P: config set is a success with a warning too' [ "$rc" -eq 0 ]
check 'P: config set printed its warning' contains "$scratch/rotP.set.log" 'warning'
# Negative: what round 1 left behind (config re-sealed to the new key, the old
# key current, no staged key) is exactly a state the consistency check rejects.
mkdir -p "$scratch/rotP.r1/store"
cp "$scratch/rotP/config.yaml" "$scratch/rotP.r1/config.yaml"
cp "$scratch/rotP.old" "$scratch/rotP.r1/store/worker_x25519.key"
expect_fail 'P: the consistency check rejects the round-1 outcome (new config, old key, no staged key)' consistent "$scratch/rotP.r1"
else
  root_skip 'P (history directory not listable)'
fi

# K: eight rotations at once, several rounds. They serialize on the lock; every
# one that reports success is one real rotation (the history keeps each version
# the config had), and the key and config always match.
distinct_keys() { # DIR: how many different public keys the config and its history ever held
  grep -h '^  sealing_public_key:' "$1/config.yaml" "$1"/.history/* 2>/dev/null | sort -u | wc -l | tr -d ' '
}
rotations_match() { [ "$1" -ge 1 ] && [ "$1" -eq $(($2 - 1)) ]; } # SUCCESSES KEYS-SEEN
conc_ok=1
for round in 1 2 3 4; do
  d="$scratch/rotK$round"
  mk_rot "$d" || { fail "prepare concurrent rotation round $round"; conc_ok=0; continue; }
  rm -rf "$d/.history"
  pids=()
  for i in 1 2 3 4 5 6 7 8; do
    rot_env "$d" secret rotate-key --web-stopped >"$d/out.$i" 2>&1 &
    pids+=($!)
  done
  okc=0
  for pid in "${pids[@]}"; do wait "$pid" && okc=$((okc + 1)); done
  keys_seen=$(distinct_keys "$d")
  consistent "$d" || { conc_ok=0; printf 'FAIL-DETAIL round %s: key and config differ\n' "$round"; }
  [ -e "$d/store/worker_x25519.key.next" ] && { conc_ok=0; printf 'FAIL-DETAIL round %s: a staged key is left\n' "$round"; }
  rotations_match "$okc" "$keys_seen" || { conc_ok=0; printf 'FAIL-DETAIL round %s: %s reported success, %s keys seen\n' "$round" "$okc" "$keys_seen"; }
  [ "$okc" -eq 8 ] || { conc_ok=0; printf 'FAIL-DETAIL round %s: only %s of 8 succeeded\n' "$round" "$okc"; }
  rc=0
  rot_env "$d" secret init >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq 0 ] || { conc_ok=0; printf 'FAIL-DETAIL round %s: secret init failed afterwards\n' "$round"; }
done
check 'K: in 4 rounds of 8 concurrent rotate-key processes the key and config always match, no staged key is left, every success is one rotation, and init works after' [ "$conc_ok" -eq 1 ]
expect_fail 'K: the rotation-count check rejects a lost rotation (8 reported, 7 happened)' rotations_match 8 8
expect_fail 'K: the rotation-count check rejects an unreported rotation (7 reported, 9 happened)' rotations_match 7 10
# The failure the validator reproduced under round 1: a success reported, no staged key, key and config apart.
mkdir -p "$scratch/rotK.r1/store"
cp "$scratch/rotK1/config.yaml" "$scratch/rotK.r1/config.yaml"
cp "$scratch/rotP.old" "$scratch/rotK.r1/store/worker_x25519.key"
expect_fail 'K: the consistency check rejects a config whose key was lost to another rotation' consistent "$scratch/rotK.r1"

# L: one lock for the whole family. While another process holds it, init,
# rotate-key and init.sh wait and then give up, changing nothing; once it is
# free they run.
hold_lock() { # LOCKFILE: a background process that holds the flock until killed; sets $holder
  rm -f "$scratch/lk.held"
  python3 - "$1" "$scratch/lk.held" >/dev/null 2>&1 <<'PY' &
import fcntl, sys, time
f = open(sys.argv[1], "a")
fcntl.flock(f, fcntl.LOCK_EX)
open(sys.argv[2], "w").close()
time.sleep(120)
PY
  holder=$!
  poll 10 test -e "$scratch/lk.held" || fail 'the lock holder did not start'
}
drop_lock() { kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null; }
lk="$scratch/lk"
mk_rot "$lk" || fail 'prepare lock scenario'
mkdir -p "$scratch/lkstage"
init_sh_lk() { env TT_SECRETS_PROVIDER=file TT_UNLOCK_TIMEOUT=2 TT_CONFIG="$lk/config.yaml" TT_SECRETS_STORE="$lk/store" TT_SECRETS_STAGE="$scratch/lkstage/secrets" "$repo_root/scripts/init.sh"; }
rc=0
init_sh_lk >"$scratch/lk.init.ok" 2>&1 || rc=$?
check 'L: init.sh runs when nobody holds its lock' [ "$rc" -eq 0 ]
sum_lk=$(state_sum "$lk")
hold_lock "$scratch/lock.lk"
for cmd in "secret rotate-key --web-stopped" "secret init"; do
  rc=0
  # shellcheck disable=SC2086 # $cmd is two words on purpose
  TT_UNLOCK_TIMEOUT=2 rot_env "$lk" $cmd >"$scratch/lk.out" 2>&1 || rc=$?
  check "L: \`$cmd\` waits for the held lock, then gives up with exit 1" [ "$rc" -eq 1 ]
  check "L: and says it is waiting ($cmd)" grep -q 'waiting for it' "$scratch/lk.out"
  check "L: and says it gave up ($cmd)" grep -q 'gave up' "$scratch/lk.out"
done
check 'L: neither changed anything' [ "$(state_sum "$lk")" = "$sum_lk" ]
drop_lock
rc=0
rot_env "$lk" secret rotate-key --web-stopped >/dev/null 2>&1 || rc=$?
check 'L: once the lock is free the same command runs' [ "$rc" -eq 0 ]
expect_fail 'L: the "nothing changed" check fails after a rotation that ran' [ "$(state_sum "$lk")" = "$sum_lk" ]
sum_lk=$(state_sum "$lk")
hold_lock "$scratch/lkstage/.unlock.lock"
rc=0
init_sh_lk >"$scratch/lk.init.out" 2>&1 || rc=$?
check 'L: init.sh waits for the lock unlock.sh would hold, and gives up with exit 1' [ "$rc" -eq 1 ]
check 'L: and says it gave up' grep -q 'gave up' "$scratch/lk.init.out"
check 'L: and changed no key or config' [ "$(state_sum "$lk")" = "$sum_lk" ]
drop_lock

# U: a staged key the recovery cannot trust is kept, never deleted. The crash
# state is the one the contract describes (config saved, key not yet current),
# with the right staged key at the wrong mode, unreadable, or damaged.
crash_state() { # DIR: rotation saved its config, the new key is staged, the old key is still current
  mk_rot "$1" || return 1
  cp "$1/store/worker_x25519.key" "$1.old"
  rot_env "$1" secret rotate-key --web-stopped >/dev/null 2>&1 || return 1
  cp "$1/store/worker_x25519.key" "$1.new"
  cp "$1.old" "$1/store/worker_x25519.key"
  cp "$1.new" "$1/store/worker_x25519.key.next"
}
untouched() { # DIR CONFIG-SUM KEY-SUM: staged key still there, config and current key as they were
  [ -e "$1/store/worker_x25519.key.next" ] && [ "$(sha256_of_file "$1/config.yaml")" = "$2" ] && [ "$(sha256_of_file "$1/store/worker_x25519.key")" = "$3" ]
}
for mode in 0644 0000; do
  if [ "$mode" = 0000 ] && [ "$running_as_root" -eq 1 ]; then
    root_skip 'U (staged key at mode 0000 is readable by root)'
    continue
  fi
  d="$scratch/rotU$mode"
  crash_state "$d" || fail "prepare crash state $mode"
  chmod "$mode" "$d/store/worker_x25519.key.next"
  sum_cfg=$(sha256_of_file "$d/config.yaml")
  sum_cur=$(sha256_of_file "$d/store/worker_x25519.key")
  new_text=$(tr -d '\n' <"$d.new")
  for cmd in "secret init" "secret rotate-key --web-stopped"; do
    rc=0
    # shellcheck disable=SC2086 # $cmd is two words on purpose
    rot_env "$d" $cmd >"$d/out" 2>&1 || rc=$?
    check "U: with the staged key at mode $mode, \`$cmd\` exits non-zero" [ "$rc" -ne 0 ]
    check "U: and says it was left by an interrupted rotation ($mode, $cmd)" contains "$d/out" 'interrupted rotation'
    check "U: the staged key, the config and the current key are untouched ($mode, $cmd)" untouched "$d" "$sum_cfg" "$sum_cur"
    check "U: no key material is in the message ($mode, $cmd)" not contains "$d/out" "$new_text"
  done
  chmod 0600 "$d/store/worker_x25519.key.next"
  rot_env "$d" secret init >/dev/null 2>&1
  check "U: fixing the mode lets init finish the rotation ($mode)" consistent "$d"
  # Negative: with the staged key deleted (round 1) the same state is not recoverable.
  crash_state "$d.gone" || fail 'prepare crash state'
  rm -f "$d.gone/store/worker_x25519.key.next"
  expect_fail "U: the untouched check rejects a state whose staged key was deleted ($mode)" untouched "$d.gone" "$sum_cfg" "$sum_cur"
  expect_fail "U: the consistency check rejects it too ($mode)" consistent "$d.gone"
done
d="$scratch/rotUbad"
crash_state "$d" || fail 'prepare crash state'
printf 'this is not a key\n' >"$d/store/worker_x25519.key.next"
chmod 0600 "$d/store/worker_x25519.key.next"
sum_bad=$(sha256_of_file "$d/store/worker_x25519.key.next")
rc=0
rot_env "$d" secret init >"$d/out" 2>&1 || rc=$?
check 'U: a damaged staged key is kept and reported (non-zero exit)' [ "$rc" -ne 0 ]
check 'U: byte for byte' [ "$(sha256_of_file "$d/store/worker_x25519.key.next")" = "$sum_bad" ]
# E: a staged key that is not the config's, with a current key that is not either: both kept.
mk_rot "$scratch/rotE" || fail 'prepare rotation scenario E'
cp "$scratch/rotC.new" "$scratch/rotE/store/worker_x25519.key.next"
chmod 0600 "$scratch/rotE/store/worker_x25519.key.next"
cp "$scratch/rotC.old" "$scratch/rotE/store/worker_x25519.key"
sum_e_cfg=$(sha256_of_file "$scratch/rotE/config.yaml")
sum_e=$(sha256_of_file "$scratch/rotE/store/worker_x25519.key")
rc=0
rot_env "$scratch/rotE" secret init >"$scratch/rotE.out" 2>&1 || rc=$?
check 'E: with a staged key and a current key that both fail to match the config, init refuses' [ "$rc" -ne 0 ]
check 'E: and keeps the staged key, the current key and the config' untouched "$scratch/rotE" "$sum_e_cfg" "$sum_e"

# ── Durability: a config save that is not known to be on disk (round 3) ──────

# Z: the config was replaced but syncing its directory failed (injected, only in
# a binary built with the e2e tag). The rotation must not promote the new key or
# drop the old one: both stay, the new key staged, and the next init settles it.
mk_rot "$scratch/rotZ" || fail 'prepare durability scenario Z'
key_z_old=$(sha256_of_file "$scratch/rotZ/store/worker_x25519.key")
rc=0
TT_BIN="$scratch/tt-e2e" TT_E2E_FAIL_CONFIG_DIR_SYNC=1 rot_env "$scratch/rotZ" secret rotate-key --web-stopped >"$scratch/rotZ.log" 2>&1 || rc=$?
check 'Z: a rotation whose config directory sync fails exits non-zero' [ "$rc" -ne 0 ]
check 'Z: and says the config could not be confirmed on disk' contains "$scratch/rotZ.log" 'could not be confirmed on disk'
check 'Z: the staged key is still there' test -e "$scratch/rotZ/store/worker_x25519.key.next"
check 'Z: the old key is still the current key, byte for byte' [ "$(sha256_of_file "$scratch/rotZ/store/worker_x25519.key")" = "$key_z_old" ]
check 'Z: the config names the staged key' [ "$(config_pub_of "$scratch/rotZ/config.yaml")" = "$(probe pubof "$scratch/rotZ/store/worker_x25519.key.next")" ]
check 'Z: the message shows no key and no ciphertext' not contains "$scratch/rotZ.log" 'sealed:v1'
cp "$scratch/rotZ/store/worker_x25519.key.next" "$scratch/rotZ.new"
rot_env "$scratch/rotZ" secret init >/dev/null 2>&1
check 'Z: the next init promotes the staged key and the state is consistent' consistent "$scratch/rotZ"
check 'Z: no staged key is left' not test -e "$scratch/rotZ/store/worker_x25519.key.next"
# And if the new config did not survive the crash: the old config is back, the
# staged key matches nothing, and the next init drops it and keeps the old key.
mk_rot "$scratch/rotZ2" || fail 'prepare durability scenario Z2'
cp "$scratch/rotZ2/config.yaml" "$scratch/rotZ2.config.old"
TT_BIN="$scratch/tt-e2e" TT_E2E_FAIL_CONFIG_DIR_SYNC=1 rot_env "$scratch/rotZ2" secret rotate-key --web-stopped >/dev/null 2>&1
cp "$scratch/rotZ2.config.old" "$scratch/rotZ2/config.yaml"
rot_env "$scratch/rotZ2" secret init >/dev/null 2>&1
check 'Z: if the old config came back, init drops the staged key and the old key still opens everything' consistent "$scratch/rotZ2"
check 'Z: no staged key is left in that case either' not test -e "$scratch/rotZ2/store/worker_x25519.key.next"
# Negatives: without the injection the same rotation completes (so the checks above can fail), and the staged-key check rejects a finished rotation.
mk_rot "$scratch/rotZ3" || fail 'prepare durability scenario Z3'
rot_env "$scratch/rotZ3" secret rotate-key --web-stopped >/dev/null 2>&1
check 'Z: without the injection the rotation completes and the state is consistent' consistent "$scratch/rotZ3"
expect_fail 'Z: the "staged key kept" check fails for a rotation that completed' test -e "$scratch/rotZ3/store/worker_x25519.key.next"
# secret init: a key created, config saved but not confirmed: the key is kept.
mkdir -p "$scratch/rotZ4"
cp "$repo_root/config/threattracker.example.yaml" "$scratch/rotZ4/config.yaml"
rot_env "$scratch/rotZ4" config set secrets.provider file >/dev/null
rc=0
TT_BIN="$scratch/tt-e2e" TT_E2E_FAIL_CONFIG_DIR_SYNC=1 rot_env "$scratch/rotZ4" secret init >"$scratch/rotZ4.log" 2>&1 || rc=$?
check 'Z: init whose config directory sync fails exits non-zero' [ "$rc" -ne 0 ]
check 'Z: but keeps the key it created (the config may already name it)' test -s "$scratch/rotZ4/store/worker_x25519.key"
rot_env "$scratch/rotZ4" secret init >"$scratch/rotZ4.again" 2>&1
check 'Z: the next init finds key and config consistent' consistent_pub "$scratch/rotZ4"

# ── Round 4: recovery and rollback keep both keys until the config is durable ──

e2e_tt() { TT_BIN="$scratch/tt-e2e" rot_env "$@"; } # DIR ARGS...: the e2e-tag binary, failpoints from the environment
staged_of() { echo "$1/store/worker_x25519.key.next"; }
# Y1: the first save is not known to be durable, and neither is the settle that
# follows: the staged key and the current key both stay, then a clean init settles.
mk_rot "$scratch/rotY" || fail 'prepare durability scenario Y'

TT_E2E_FAIL_CONFIG_DIR_SYNC=1 e2e_tt "$scratch/rotY" secret rotate-key --web-stopped >/dev/null 2>&1
cfg_y=$(sha256_of_file "$scratch/rotY/config.yaml")
cur_y=$(sha256_of_file "$scratch/rotY/store/worker_x25519.key")
nxt_y=$(sha256_of_file "$(staged_of "$scratch/rotY")")
rc=0
TT_E2E_FAIL_CONFIG_DIR_SYNC=1 e2e_tt "$scratch/rotY" secret init >"$scratch/rotY.init.log" 2>&1 || rc=$?
check 'Y: settle with the config directory sync still failing exits non-zero' [ "$rc" -ne 0 ]
check 'Y: and says the config could not be confirmed on disk' contains "$scratch/rotY.init.log" 'could not be confirmed on disk'
check 'Y: the staged key is kept, byte for byte' [ "$(sha256_of_file "$(staged_of "$scratch/rotY")")" = "$nxt_y" ]
check 'Y: the current key is kept, byte for byte' [ "$(sha256_of_file "$scratch/rotY/store/worker_x25519.key")" = "$cur_y" ]
check 'Y: the config is untouched' [ "$(sha256_of_file "$scratch/rotY/config.yaml")" = "$cfg_y" ]
rc=0
TT_E2E_FAIL_CONFIG_DIR_SYNC=1 e2e_tt "$scratch/rotY" secret rotate-key --web-stopped >"$scratch/rotY.rot.log" 2>&1 || rc=$?
check 'Y: so does a rotation that has to settle first' [ "$rc" -ne 0 ]
check 'Y: it also kept the staged key' [ "$(sha256_of_file "$(staged_of "$scratch/rotY")")" = "$nxt_y" ]
rot_env "$scratch/rotY" secret init >/dev/null 2>&1
check 'Y: with the failpoint removed, init settles: consistent, no staged key' consistent "$scratch/rotY"
expect_fail 'Y: the staged-key-kept check fails once settle completed' test -e "$(staged_of "$scratch/rotY")"
# Y2: the key promotion fails and the rollback of the config is not known to be
# durable either: both keys stay. Settled both ways a power loss could leave it.
mk_rot "$scratch/rotY2" || fail 'prepare durability scenario Y2'
cp "$scratch/rotY2/store/worker_x25519.key" "$scratch/rotY2.oldkey"
rc=0
TT_E2E_FAIL_KEY_PROMOTE=1 TT_E2E_FAIL_CONFIG_DIR_SYNC=2 e2e_tt "$scratch/rotY2" secret rotate-key --web-stopped >"$scratch/rotY2.log" 2>&1 || rc=$?
check 'Y: a failed promotion whose rollback is not durable exits non-zero' [ "$rc" -ne 0 ]
check 'Y: and says the rollback could not be confirmed on disk' contains "$scratch/rotY2.log" 'could not be confirmed on disk'
check 'Y: the staged key is kept' test -e "$(staged_of "$scratch/rotY2")"
check 'Y: the old key is still current, byte for byte' [ "$(sha256_of_file "$scratch/rotY2/store/worker_x25519.key")" = "$(sha256_of_file "$scratch/rotY2.oldkey")" ]
check 'Y: the message shows no ciphertext' not contains "$scratch/rotY2.log" 'sealed:v1'
cp -R "$scratch/rotY2" "$scratch/rotY2b"
# (a) the rolled-back config survived: init drops the staged key, the old key opens everything.
rot_env "$scratch/rotY2" secret init >/dev/null 2>&1
check 'Y: if the rolled-back config survived, a clean init is consistent' consistent "$scratch/rotY2"
check 'Y: and the staged key is gone' not test -e "$(staged_of "$scratch/rotY2")"
# (b) the power loss brought the new config back (it is in the history): the staged key still opens it.
staged_pub=$(probe pubof "$(staged_of "$scratch/rotY2b")")
for f in "$scratch/rotY2b"/.history/*; do
  [ "$(config_pub_of "$f")" = "$staged_pub" ] && cp "$f" "$scratch/rotY2b/config.yaml"
done
check 'Y: the new config is back (found in the history)' [ "$(config_pub_of "$scratch/rotY2b/config.yaml")" = "$staged_pub" ]
expect_fail 'Y: before init, the new config does not match the current key' consistent "$scratch/rotY2b"
rot_env "$scratch/rotY2b" secret init >/dev/null 2>&1
check 'Y: if the new config came back, a clean init promotes the staged key: consistent' consistent "$scratch/rotY2b"
check 'Y: and the staged key is gone' not test -e "$(staged_of "$scratch/rotY2b")"
# Negative twin: with the rollback durable the staged key is dropped at once.
mk_rot "$scratch/rotY3" || fail 'prepare durability scenario Y3'
TT_E2E_FAIL_KEY_PROMOTE=1 e2e_tt "$scratch/rotY3" secret rotate-key --web-stopped >/dev/null 2>&1
check 'Y: with a failed promotion and a durable rollback, the old state stands and no key is staged' consistent "$scratch/rotY3"
expect_fail 'Y: the "staged key kept" check fails when the rollback was durable' test -e "$(staged_of "$scratch/rotY3")"

# R (continued): a verified-down stack (a project with no containers at all) still rotates.
mk_rot "$scratch/rotR" || fail 'prepare verified-down rotation'
mkdir -p "$scratch/rotR.stage"
key_r_old=$(sha256_of_file "$scratch/rotR/store/worker_x25519.key")
rc=0
env COMPOSE_PROJECT_NAME="$project-down" TT_CONFIG="$scratch/rotR/config.yaml" TT_SECRETS_STORE="$scratch/rotR/store" TT_SECRETS_STAGE="$scratch/rotR.stage/secrets" \
  "$repo_root/scripts/rotate-key.sh" >"$scratch/r.down.log" 2>&1 || rc=$?
check 'R: with no web container in the project (verified down), rotate-key rotates' [ "$rc" -eq 0 ]
check 'R: it stopped nothing and started nothing' not contains "$scratch/r.down.log" 'stopping web'
check 'R: the key changed and matches the config' consistent "$scratch/rotR"
check 'R: it is a different key' [ "$(sha256_of_file "$scratch/rotR/store/worker_x25519.key")" != "$key_r_old" ]
check 'R: no web container was created by it' [ -z "$(docker compose -p "$project-down" ps -aq 2>/dev/null)" ]

# ── Tampering and the wrong key give a generic error (g) ──────────────────

cp "$TT_CONFIG" "$scratch/config.tamper.yaml"
python3 - "$scratch/config.tamper.yaml" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p).read()
m = re.search(r'(bearer_token: "?sealed:v1:)([A-Za-z0-9+/=]+)', s)
body = m.group(2)
flipped = "B" if body[30] != "B" else "C"
open(p, "w").write(s[:m.start(2)] + body[:30] + flipped + body[31:] + s[m.end(2):])
PY
rc=0
out=$(probe open "$scratch/config.tamper.yaml" integrations.x.bearer_token "$key_file" 2>&1) || rc=$?
check 'a tampered ciphertext fails' [ "$rc" -ne 0 ]
check 'with the generic error and nothing else' [ "$out" = 'error: sealed value cannot be opened' ]
rc=0
out=$(probe open "$TT_CONFIG" integrations.x.bearer_token "$scratch/key.pre-rotate" 2>&1) || rc=$?
check 'the wrong key fails' [ "$rc" -ne 0 ]
check 'with the same generic error' [ "$out" = 'error: sealed value cannot be opened' ]
# Live: put the tampered value on another field; the worker names only the path.
tampered_ref=$(sed -n 's/.*bearer_token: "\{0,1\}\(sealed:v1:[A-Za-z0-9+/=]*\).*/\1/p' "$scratch/config.tamper.yaml" | head -n 1)
tt config set integrations.bluesky.app_password "$tampered_ref" >/dev/null
could_not_open() {
  logs_of worker >"$scratch/w.log"
  grep -F '"worker could not open a sealed value"' "$scratch/w.log" >"$scratch/w.warn"
  contains "$scratch/w.warn" '"path":"integrations.bluesky.app_password"'
}
check 'the worker logs the path of a value it cannot open' poll 30 could_not_open
logs_of worker >"$scratch/worker.log"
for text in "$tampered_ref" "$v1" "$v2" "$v3" "$v4"; do check 'the worker log holds neither the tampered ciphertext nor any plaintext' not contains "$scratch/worker.log" "$text"; done
check 'the worker stays healthy while one value cannot be opened' wait_healthy worker 30

# ── No plaintext anywhere (e) ─────────────────────────────────────────────

key_text=$(tr -d '\n' <"$key_file")
no_plaintext_in() { # FILE: none of the planted values, and not the private key
  local t
  for t in "$v1" "$v2" "$v3" "$v4" "${planted[@]}" "$key_text" "$(tr -d '\n' <"$scratch/key.pre-rotate")"; do contains "$1" "$t" && return 1; done
  return 0
}
check 'the config file holds none of the planted values' no_plaintext_in "$TT_CONFIG"
cat "$TT_CONFIG_DIR"/.history/* >"$scratch/history.txt" 2>/dev/null
check 'the config history holds none of the planted values' no_plaintext_in "$scratch/history.txt"
{ for s in web worker postgres migrate egress-proxy; do logs_of "$s"; done; psql_tt 'SELECT * FROM tt.audit_log'; psql_tt 'SELECT * FROM tt.config_versions'; } >"$scratch/everything.txt" 2>&1
check 'no container log, audit row or config version holds a planted value or a private key' no_plaintext_in "$scratch/everything.txt"
printf 'x %s y\n' "$v2" >"$scratch/leaky.txt"
expect_fail 'the no-plaintext check catches a file that does hold a planted value' no_plaintext_in "$scratch/leaky.txt"
check 'the config still validates' tt config validate
store_listing() { (cd "$TT_SECRETS_STORE" && printf '%s ' *); }
check 'the host store holds only the key and the startup passwords' [ "$(store_listing)" = 'db_postgres_password db_tt_migrate_password db_tt_web_password db_tt_worker_password worker_x25519.key ' ]
check './run/secrets staging was deleted' not test -e "$TT_SECRETS_STAGE"

[ "$failed" -eq 0 ]
