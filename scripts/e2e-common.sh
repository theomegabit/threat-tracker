# shellcheck shell=bash
# shellcheck disable=SC2154 # project, scratch and postgres_id are set by the script that sources this file
# Helpers shared by security-check.sh and journey-e2e.sh. Source it after setting
# repo_root, project and scratch; it sets the counters and the helpers below.
#
# Nothing here prints a secret value. Container logs are only ever shown through
# redact() (scripts/redact.sh).

passed=0
failed=0
skipped=0
last=

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() {
  failed=$((failed + 1))
  printf 'FAIL %s\n' "$1"
  if [ -n "$last" ]; then printf '     got: %s\n' "$(printf '%s' "$last" | redact | head -c 400)"; fi
}
# skip LABEL REASON: a check that cannot run on this runtime (counted and listed, never silent).
skip() { skipped=$((skipped + 1)); printf 'SKIP %s (%s)\n' "$1" "$2"; }
# check LABEL CMD...: CMD may leave a note in $last, which is shown on failure.
check() {
  local label=$1
  shift
  last=
  if "$@"; then pass "$label"; else fail "$label"; fi
}
poll() {
  local n=$1
  shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done
  return 1
}
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }

# pick_prefix FIRST-OCTET: a /24 nobody else uses, found by creating and removing
# a probe network, so parallel runs and the host's own networks never collide.
pick_prefix() {
  local first=$1 b c
  for _ in $(seq 1 40); do
    b=$((100 + RANDOM % 100))
    c=$((RANDOM % 256))
    if docker network create --subnet "$first.$b.$c.0/24" "$project-probe" >/dev/null 2>&1; then
      docker network rm "$project-probe" >/dev/null 2>&1
      printf '%s.%s.%s' "$first" "$b" "$c"
      return 0
    fi
  done
  return 1
}

# give_back_scratch: chown the scratch tree to the host user from a throwaway root
# container of this run (the postgres image has a shell and chown). web (uid 65532)
# creates .history with mode 0700 in the bind-mounted config directory; on native
# Linux the host user can neither enter nor remove it. A no-op when that image was
# never built.
give_back_scratch() {
  [ -n "$(docker image ls -q "$project-postgres:local" 2>/dev/null)" ] || return 0
  docker run --rm --name "$project-chown" --network none --user 0:0 --entrypoint sh \
    -v "$scratch:/scratch" -e "HUID=$(id -u)" -e "HGID=$(id -g)" \
    "$project-postgres:local" -c 'chown -R "$HUID:$HGID" /scratch && chmod -R u+rwX /scratch' >/dev/null 2>&1 || true
  docker rm -f "$project-chown" >/dev/null 2>&1 || true
}

# leftovers_check: nothing of this run may remain in Docker (names and labels all
# carry the unique project name).
leftovers_check() {
  local left left_nets left_vols left_imgs left_helper left_extra
  left=$(docker ps -a -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_nets=$(docker network ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_vols=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_imgs=$(docker image ls -q "$project*" 2>/dev/null | wc -l | tr -d ' ')
  left_helper=$(docker ps -a -q --filter "name=^$project-" 2>/dev/null | wc -l | tr -d ' ')
  left_extra=$(docker network ls -q --filter "name=^$project-" 2>/dev/null | wc -l | tr -d ' ')
  if [ "$left$left_nets$left_vols$left_imgs$left_helper$left_extra" = 000000 ]; then
    pass 'no containers, networks, volumes or images of this run remain'
  else
    fail "leftovers: containers=$left networks=$left_nets volumes=$left_vols images=$left_imgs helpers=$left_helper extra-networks=$left_extra"
  fi
}

health_of() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2>/dev/null; }

# sql QUERY: run as the postgres superuser inside the run's postgres container
# ($postgres_id must be set).
sql() { docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>&1 | tr -d '\r'; }
