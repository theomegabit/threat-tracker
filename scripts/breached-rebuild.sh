#!/usr/bin/env bash
# Online rebuild: verify the upstream pin and compare every derived byte.
set -euo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-breached.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
curl -fLsS --max-time 60 'https://raw.githubusercontent.com/danielmiessler/SecLists/2d5dc7504a40962c53f932a6d9d5ece4b213dfc6/Passwords/Common-Credentials/10-million-password-list-top-1000000.txt' -o "$scratch/upstream"
[ "$(shasum -a 256 "$scratch/upstream" | awk '{print $1}')" = 1843265e3860a97f417b2236dfa332a0d93b38efef0fee1a0a291fdba5458478 ]
node - "$scratch/upstream" "$scratch/derived" <<'JS'
const fs=require('node:fs');
const set=new Set();
for(const line of fs.readFileSync(process.argv[2],'utf8').split('\n')) {
  const password=line.replace(/\r$/,'').toLowerCase();
  if(Array.from(password).length>=12)set.add(password);
}
if(set.size!==43940)process.exit(1);
fs.writeFileSync(process.argv[3],[...set].join('\n')+'\n');
JS
[ "$(shasum -a 256 "$scratch/derived" | awk '{print $1}')" = 54220d72e70b0a94d451f1c62db6f74806b5e46ae3c86c48d9be64563e4e5eb2 ]
[ "$(shasum -a 256 "$repo_root/internal/auth/breached/long-passwords.txt.gz" | awk '{print $1}')" = 96334acdfab72c449facb55cf1421ec4529f4046a90ce0e698c5610289450d1b ]
gzip -dc "$repo_root/internal/auth/breached/long-passwords.txt.gz" >"$scratch/bundle"
cmp "$scratch/derived" "$scratch/bundle"
printf 'PASS pinned upstream and derived SecLists SHA256 (43940 passwords)\n'
