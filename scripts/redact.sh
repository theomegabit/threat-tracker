# shellcheck shell=bash
# Sourced by the e2e scripts and by unlock.sh: redact() filters text that may
# end up in a public CI log. Container logs can carry the first-run setup token
# (a base64url string logged as setup_token) and generated passwords, so it
# masks the value of any token, password, secret or key field (JSON or
# key=value) and any long run of hex or base64url characters.
redact() {
  sed -E \
    -e 's/("[A-Za-z0-9_.-]*(token|password|secret|key)"[[:space:]]*:[[:space:]]*")[^"]*"/\1[REDACTED]"/gI' \
    -e 's/(([A-Za-z0-9_.-]*(token|password|secret|key))=)[^[:space:]"]+/\1[REDACTED]/gI' \
    -e 's/[A-Za-z0-9_-]{32,}/[REDACTED]/g'
}
