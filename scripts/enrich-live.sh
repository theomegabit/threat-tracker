#!/usr/bin/env bash
# One-off live check of enrichment (local only, never CI): brings up the real
# stack under a unique project name, puts five well-known CVEs into tt.cves,
# turns on the NVD, EPSS and KEV lookups with no API key (the unauthenticated
# limits), waits for them, and prints a side-by-side table of what the worker
# stored against what the live NVD, EPSS and CISA APIs say when fetched
# independently with curl. Everything it creates is removed on exit, also on
# abort. It prints CVE identifiers, scores and dates only.
#
# Needs bash, Docker with Compose, python3, curl and the internet. Run it with:
#   scripts/enrich-live.sh

set -o pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-enrlive-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-enrich-live.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
stack_up=0
cves=(CVE-2021-44228 CVE-2024-3400 CVE-2023-4863 CVE-2022-22965 CVE-2019-0708)

cleanup() {
  status=$?
  trap - EXIT
  if [ "$stack_up" -eq 1 ]; then "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1 || echo 'cleanup of the compose project failed' >&2; fi
  docker image rm "$project:local" "$project-postgres:local" "$project-smokescreen:local" >/dev/null 2>&1 || true
  rm -rf "$scratch"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cat >"$scratch/compose.live.yaml" <<YAML
services:
  web:
    image: $project:local
  worker:
    image: $project:local
  migrate:
    image: $project:local
  postgres:
    image: $project-postgres:local
  egress-proxy:
    image: $project-smokescreen:local
YAML
mkdir -p "$scratch/config" "$scratch/certs" "$scratch/secrets" "$scratch/out"
chmod 0755 "$scratch/config" "$scratch/certs"
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || exit 1
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT="$port"
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.live.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.live.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  port: %s\n' "$port" >"$TT_CONFIG"
(umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1) || { redact <"$scratch/init.log" | tail -n 20; exit 1; }
cp "$TT_CONFIG" "$scratch/init.yaml"
chmod 0644 "$TT_CONFIG"
stack_up=1
echo "build and start (several minutes the first time)"
"${compose[@]}" build >"$scratch/build.log" 2>&1 || { redact <"$scratch/build.log" | tail -n 30; exit 1; }
"$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1 || { redact <"$scratch/unlock.log" | tail -n 30; exit 1; }
postgres_id=$("${compose[@]}" ps -aq postgres | head -n 1)
sql() { docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>&1 | tr -d '\r'; }

# The CVEs go in first, with enrichment still off, so the first runs of EPSS and
# KEV see them; then the three lookups are turned on (no restart needed).
values=''
for c in "${cves[@]}"; do values="$values${values:+,}('$c')"; done
sql "INSERT INTO tt.cves (cve_id) VALUES $values" >/dev/null
{
  cat "$scratch/init.yaml"
  printf 'enrichment:\n  nvd: {enabled: true, daily_cap: 50, ttl: 7d}\n  epss: {enabled: true, interval: 1d}\n  kev: {enabled: true, interval: 1d}\n'
} >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"

echo "waiting for the lookups (up to 3 minutes; the NVD allows 5 requests per 30 s without a key)"
for _ in $(seq 1 90); do
  [ "$(sql "SELECT count(*) FROM tt.cves WHERE nvd_checked_at IS NOT NULL AND epss_updated_at IS NOT NULL AND kev_checked_at IS NOT NULL")" = "${#cves[@]}" ] && break
  sleep 2
done
echo "integration_state:"
sql "SELECT integration_id || ': calls_today=' || calls_today || ' last_error=' || coalesce(last_error, '-') FROM tt.integration_state ORDER BY 1"

# What was stored, one line per CVE: cve|v3|v4|severity|cwe|vendors|products|epss|percentile|kev|kev_added|nvd_status
sql "SELECT concat_ws('|', cve_id, coalesce(cvss_v3::text,''), coalesce(cvss_v4::text,''), coalesce(severity,''), array_to_string(cwe, ','), array_to_string(vendors, ','), array_to_string(products, ','), coalesce(epss::text,''), coalesce(epss_percentile::text,''), kev::text, coalesce(to_char(kev_added_at AT TIME ZONE 'UTC', 'YYYY-MM-DD'), ''), coalesce(nvd_status,'')) FROM tt.cves ORDER BY cve_id" >"$scratch/out/stored.txt"

# The same values, fetched independently. The NVD window (5 per 30 s) was used
# by the worker, so wait it out, then one request every 7 seconds.
echo "waiting 35 s for the NVD rate window before the independent requests"
sleep 35
ua='ThreatTracker-live-check'
for c in "${cves[@]}"; do
  curl -sS --max-time 40 -A "$ua" "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=$c" -o "$scratch/out/nvd-$c.json" || echo "curl NVD $c failed" >&2
  sleep 7
done
curl -sS --max-time 40 -A "$ua" "https://api.first.org/data/v1/epss?cve=$(IFS=,; echo "${cves[*]}")" -o "$scratch/out/epss.json" || echo 'curl EPSS failed' >&2  # nosemgrep: ifs-tampering -- IFS is set only inside the $( ) subshell to join the array
curl -sS --max-time 60 -A "$ua" "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" -o "$scratch/out/kev.json" || echo 'curl KEV failed' >&2

# The comparison is a separate program (it reads the files by path and runs
# isolated). Its own parsing of the live answers is deliberately plain: the
# newest CVSS 3.x entry (Primary first), the 4.0 entry, the NVD's own severity
# label of the newest version, CWE ids, the EPSS and KEV fields as served.
cat >"$scratch/compare.py" <<'PY'
import json, sys, os

out = sys.argv[1]
stored = {}
for line in open(os.path.join(out, "stored.txt")):
    f = line.rstrip("\n").split("|")
    if len(f) == 12:
        stored[f[0]] = f


def load(name):
    try:
        with open(os.path.join(out, name)) as fh:
            return json.load(fh)
    except Exception:
        return None


def metric(cve, key):
    lst = cve.get("metrics", {}).get(key, [])
    for m in lst:
        if m.get("type") == "Primary":
            return m
    return lst[0] if lst else None


epss = {}
doc = load("epss.json") or {}
for row in doc.get("data", []):
    epss[row["cve"]] = (row["epss"], row["percentile"])
kev = {}
doc = load("kev.json") or {}
for v in doc.get("vulnerabilities", []):
    kev[v["cveID"]] = v["dateAdded"]


def fmt(x):
    return "-" if x in (None, "") else str(x)


def num(x):
    return "-" if x in (None, "") else "%.1f" % float(x)


rows = []
bad = 0
for cve in sorted(stored):
    s = stored[cve]
    live = load("nvd-%s.json" % cve) or {}
    vul = live.get("vulnerabilities", [])
    c = vul[0]["cve"] if vul else {}
    v3m = metric(c, "cvssMetricV31") or metric(c, "cvssMetricV30")
    v4m = metric(c, "cvssMetricV40")
    v3 = v3m["cvssData"]["baseScore"] if v3m else None
    v4 = v4m["cvssData"]["baseScore"] if v4m else None
    sev = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        m = metric(c, key)
        if m:
            sev = m["cvssData"]["baseSeverity"].lower()
            break
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d["value"].startswith("CWE-")})
    ep = epss.get(cve)
    kd = kev.get(cve)
    pairs = [
        ("v3", num(s[1]), num(v3)),
        ("v4", num(s[2]), num(v4)),
        ("severity", fmt(s[3]), fmt(sev)),
        ("cwe", fmt(s[4]), fmt(",".join(cwes))),
        ("epss", fmt(s[7] and "%.5f" % float(s[7])), fmt(ep and ep[0])),
        ("percentile", fmt(s[8] and "%.5f" % float(s[8])), fmt(ep and ep[1])),
        ("kev", "yes" if s[9] == "true" else "no", "yes" if kd else "no"),
        ("kev_added", fmt(s[10]), fmt(kd)),
    ]
    print(cve, "(nvd status: %s; vendors: %s; products: %s)" % (s[11], fmt(s[5]), fmt(s[6])[:70]))
    print("  %-11s %-22s %-22s %s" % ("field", "stored", "live (curl)", ""))
    for name, a, b in pairs:
        # EPSS moves daily: the worker and curl may have seen different days, so
        # only the score fields get a tolerance; everything else must be equal.
        same = a == b
        if name in ("epss", "percentile") and a != "-" and b != "-":
            same = abs(float(a) - float(b)) <= 0.02
        if not same:
            bad += 1
        print("  %-11s %-22s %-22s %s" % (name, a, b, "ok" if same else "DIFFERENT"))
print()
print("compared %d CVEs; %d fields differ" % (len(stored), bad))
sys.exit(1 if bad else 0)
PY
python3 -I "$scratch/compare.py" "$scratch/out"
