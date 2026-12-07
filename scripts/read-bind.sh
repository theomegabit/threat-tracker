#!/usr/bin/env bash
# Print the bind address and port for the published UI port.
#
# Usage: scripts/read-bind.sh
# Output: "ADDR PORT" on one line, for example "127.0.0.1 8443".
#
# Reads server.bind_addr and server.port from config/threattracker.yaml (or
# $TT_CONFIG when set). Falls back to 127.0.0.1 and 8443 when the file or the
# keys are missing. A value that is present but unusable (a nested key, a bad
# port, a non-address) is an error: exit 1, nothing on stdout.
# Pure bash + awk: no yq, no python.

set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
config=${TT_CONFIG:-$repo_root/config/threattracker.yaml}

default_addr=127.0.0.1
default_port=8443

trim() {
  local s=$1
  s=${s#"${s%%[![:space:]]*}"}
  s=${s%"${s##*[![:space:]]}"}
  printf '%s' "$s"
}

# Print one scalar from the server: block, or nothing.
#
# Only keys indented exactly like the first child key of `server:` count, so
# `server.tls.port` is not mistaken for `server.port`. Values are read the YAML
# way: a quoted scalar ends at its closing quote, an unquoted one at " #".
server_value() {
  local key=$1
  awk -v key="$key" '
    function unquote(v,   q, i, n) {
      q = substr(v, 1, 1)
      n = length(v)
      for (i = 2; i <= n; i++)
        if (substr(v, i, 1) == q) return substr(v, 2, i - 2)
      return v
    }
    function scalar(v,   q) {
      sub(/^[[:space:]]+/, "", v)
      q = substr(v, 1, 1)
      if (q == "\"" || q == "\047") return unquote(v)
      sub(/[[:space:]]+#.*$/, "", v)
      sub(/[[:space:]]+$/, "", v)
      return v
    }
    { sub(/\r$/, "") }
    /^[[:space:]]*(#|$)/ { next }
    in_server && /^[^[:space:]]/ { in_server = 0 }
    !in_server {
      if ($0 ~ /^server:[[:space:]]*(#.*)?$/) {
        in_server = 1
        seen_child = 0
        child_indent = ""
      }
      next
    }
    {
      indent = $0
      sub(/[^[:space:]].*$/, "", indent)
      if (!seen_child) {
        child_indent = indent
        seen_child = 1
      }
      if (indent != child_indent) next
      line = $0
      sub(/^[[:space:]]+/, "", line)
      if (line ~ ("^" key ":")) {
        print scalar(substr(line, length(key) + 2))
        exit
      }
    }
  ' "$config"
}

# Print the address if it is localhost, an IPv4 address or an IPv6 address
# (one pair of enclosing brackets allowed); return 1 otherwise.
valid_addr() {
  local addr=$1 octet
  if [[ $addr == \[*\] ]]; then
    addr=${addr#[}
    addr=${addr%]}
  fi
  if [ "$addr" = localhost ]; then
    printf '%s' "$addr"
    return 0
  fi
  if [[ $addr =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    for octet in "${BASH_REMATCH[@]:1}"; do
      if [ "$((10#$octet))" -gt 255 ]; then
        return 1
      fi
    done
    printf '%s' "$addr"
    return 0
  fi
  if [[ $addr == *:* ]] && [[ $addr =~ ^[0-9A-Fa-f:.]+$ ]]; then
    printf '%s' "$addr"
    return 0
  fi
  return 1
}

if [ ! -f "$config" ]; then
  printf '%s %s\n' "$default_addr" "$default_port"
  exit 0
fi

addr=$(trim "$(server_value bind_addr)")
port=$(trim "$(server_value port)")

[ -n "$addr" ] || addr=$default_addr
[ -n "$port" ] || port=$default_port

if [[ ! $port =~ ^[1-9][0-9]{0,4}$ ]]; then
  printf 'read-bind: server.port in %s is not a valid port (1-65535, no leading zero): %s\n' "$config" "$port" >&2
  exit 1
fi
if [ "$port" -gt 65535 ]; then
  printf 'read-bind: server.port in %s is out of range (1-65535): %s\n' "$config" "$port" >&2
  exit 1
fi

if ! checked=$(valid_addr "$addr"); then
  printf 'read-bind: server.bind_addr in %s is not localhost or an IPv4/IPv6 address: %s\n' "$config" "$addr" >&2
  exit 1
fi
addr=$checked

printf '%s %s\n' "$addr" "$port"
