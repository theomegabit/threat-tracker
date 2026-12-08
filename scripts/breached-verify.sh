#!/usr/bin/env bash
# Offline verification of the committed bundle; never accesses the network.
set -euo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
node - "$repo_root/internal/auth/breached/long-passwords.txt.gz" <<'JS'
const fs = require('node:fs'), crypto = require('node:crypto'), zlib = require('node:zlib');
const bundle = fs.readFileSync(process.argv[2]);
const sha = data => crypto.createHash('sha256').update(data).digest('hex');
if (sha(bundle) !== '96334acdfab72c449facb55cf1421ec4529f4046a90ce0e698c5610289450d1b') process.exit(1);
const raw = zlib.gunzipSync(bundle);
if (sha(raw) !== '54220d72e70b0a94d451f1c62db6f74806b5e46ae3c86c48d9be64563e4e5eb2') process.exit(1);
const text = raw.toString('utf8'), lines = text.slice(0, -1).split('\n');
if (!text.endsWith('\n') || text.includes('\r') || lines.length !== 43940 || new Set(lines).size !== lines.length || lines.some(p => Array.from(p).length < 12 || p !== p.toLowerCase())) process.exit(1);
console.log('PASS offline bundle SHA256 and invariants (43940 passwords)');
JS
