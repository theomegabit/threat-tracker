# config/

- `threattracker.example.yaml` — every setting, with defaults and allowed values.
- `threattracker.schema.json` — powers editor autocomplete and validation.

## Start here

```
cp config/threattracker.example.yaml config/threattracker.yaml
```

`config/threattracker.yaml` is git-ignored. Keep it out of git.

## One file, one source of truth

The config file is the only place settings live. The UI reads and writes the
same file, so UI and file stay in sync. Hand edits apply within seconds and
comments are kept. Validate after an edit:

```
make config-validate
```

## Restart-only keys

Everything else applies without a restart. For these, edit then run `make up`:

- `server.*` (address, port, hostname, TLS)
- `secrets.provider`

## Secret fields

Secret fields take a reference, never a plain value. Accepted formats:

- `op://ThreatTracker/Item/field`
- `keychain://threattracker/item-name` (macOS Keychain: the service is `secrets.keychain.service_prefix`; `make unlock` reads the item on the host and delivers it to the worker)
- `sealed:v1:BASE64…` (from `threattracker secret seal`, or pasted in the UI; `make rotate-key` re-seals them; it briefly stops the web UI while it does, because a paste in the UI must not race the rotation)
- `file:///run/secrets/name` (the file is `./secrets/name` on the host; `make unlock` delivers it to the worker)

## File access in the containers

The services run as uid 65532, not as the host user. `make init` therefore
creates `config/threattracker.yaml` with mode 0644: it holds only references
and sealed values, never a plain secret. The files that do hold secrets stay
private (`./secrets` 0700/0600, delivered by `make unlock`).

- **Reading** works on native Linux and on Docker Desktop/OrbStack.
- **Saving from the UI** needs uid 65532 to write in `config/`. On native Linux
  the directory belongs to the host user (0755), so web logs an error at start
  ("configuration directory is not writable") and UI saves fail; hand edits to
  the file still apply. Docker Desktop and OrbStack map ownership and are not
  affected.
- **TLS from files** (`server.tls.mode: files`): put the certificate and key in
  `./certs` and make both readable by uid 65532 (for example `sudo chown 65532
  certs/tls.key && chmod 0400 certs/tls.key`). Otherwise web stops with
  "tls files: ... permission denied ... must be readable by uid 65532".
  Everything in `./certs` except `.gitkeep` is git-ignored.

## Enrichment

`enrichment` turns on the lookups that fill in the CVEs the extractor found (design §6.1). Every one is off by default and nothing calls out until it is on. A change takes effect without a restart.

```yaml
enrichment:
  nvd:
    enabled: false
    daily_cap: 500      # 1 to 20000 requests a day
    ttl: 7d             # ask again about a CVE after this long (1h to 365d)
  epss:
    enabled: false
    interval: 1d        # 1h to 30d
  kev:
    enabled: false
    interval: 1d        # 1h to 30d
```

- **NVD** reads `cves/2.0?cveId=…`, one CVE per request, newest-seen CVEs first. `cvss_v3` is the 3.1 base score (3.0 when there is no 3.1), `cvss_v4` the 4.0 score; in both the NVD's "Primary" entry wins over other sources'. `severity` is the band of the score of the newest CVSS version the CVE has (4.0, then 3.1, 3.0, 2.0) in lower case: none, low (0.1–3.9), medium (4.0–6.9), high (7.0–8.9), critical (9.0–10.0); CVSS 2.0 has no critical band. It is computed from the score, never copied from the response. `cwe` lists the CWE-nnn ids (the NVD placeholders `NVD-CWE-Other` and `NVD-CWE-noinfo` are left out). `vendors` and `products` come from the CPE 2.3 strings marked vulnerable, as lower-case names (a `*` or `-` is no name), deduplicated; at most 20 CWE ids, 25 vendors and 50 products are kept. A value the answer does not carry never replaces a stored one.
- **Rate**: at most 5 requests in any 30 seconds, or 50 when `integrations.nvd` is enabled with an `api_key`. A 429 or 403 (and a server error or timeout) stops the lookup: for the `Retry-After` the server gave, else a growing wait that starts at 30 seconds and doubles to 10 minutes. `daily_cap` limits the requests in one UTC day (the count is `calls_today` in `tt.integration_state`).
- **TTL and not found**: a looked-up CVE is asked about again after `ttl`. A CVE the NVD does not know is remembered for `ttl` or one day, whichever is shorter. An answer that cannot be used is retried after ten minutes.
- **The key** (`integrations.nvd.api_key`) is sent only to the official host, `services.nvd.nist.gov` over https on port 443, exactly like the NVD source's key (see below). The NVD lookup also works with no key, at the lower rate.
- **EPSS** asks FIRST's API (`api.first.org/data/v1/epss`) for the CVEs in `tt.cves`, 50 CVEs per request (the API takes a comma-separated list; its limit is the URL length), at most 2,000 CVEs (40 requests) per run, the oldest refresh first. A CVE the API has no score for keeps a null score. Scores and percentiles outside 0 to 1, or for a CVE that was not asked about, are dropped.
- **KEV** reads the CISA catalog and sets `kev` and `kev_added_at` (the date CISA added it) for the CVEs it lists and clears them for CVEs it no longer lists. A catalog is refused as damaged, and every stored value is kept, if it has fewer than 500 usable entries, if it would clear every flagged CVE, or if it would leave fewer than half as many flagged CVEs as before when 20 or more were flagged (the net count is compared, so removals balanced by additions pass). A listed CVE whose date is missing or malformed stays flagged and keeps the date already stored.
- **Daily allowance**: every NVD, EPSS and KEV request is counted in the database before it is sent; if the count cannot be saved or the day's allowance is used up, the request is not sent. EPSS and KEV have fixed internal ceilings (2,000 and 500 requests per UTC day) on top of their intervals.
- A CVE that arrives after the daily EPSS or KEV run is picked up by an early run (at most one every ten minutes) rather than waiting a day.
- **Status**: each lookup writes `enrichment-nvd`, `enrichment-epss` and `enrichment-kev` to `tt.integration_state`: calls today, the last run and the error category of the last run (`http_status: HTTP 429`, `parse: …`, `too_large`, `timeout`, …; never a server's words).
- With the egress allowlist on, allow `services.nvd.nist.gov`, `api.first.org` and `www.cisa.gov`.

## Sources

Each entry under `sources:` is one feed or API the worker polls. Add, edit,
enable, disable or remove one in the file (or through the web API the settings
pages use) and the worker picks it up within seconds, with no restart. A source
that is removed stops being polled and keeps the items it already collected.

| Field | Meaning |
|---|---|
| `id` | Lower-case letters, digits and `-`. The runtime state (ETag, next run, health) is stored under this id; renaming it starts the source fresh. |
| `type` | `feed` (RSS 0.9x/1.0/2.0, Atom, JSON Feed), `cisa-kev`, `nvd-cve`, `github-advisories` or `json-api`. |
| `url` | Required for `feed` and `json-api`. The three built-ins use their public API when it is empty; set it to use a mirror (or GitHub Enterprise). Only `http` and `https`, no credentials in the URL. |
| `interval` | `1m` to `7d`. Each run is spread by ±10% (jitter). |
| `trust` | 1 to 5, used for ranking. |
| `auth` | Optional header: `header` (such as `Authorization`), `value` (must contain `{{secret}}`, for example `Bearer {{secret}}`; default is the secret alone) and `secret` (a secret reference, never the value). What the reference points to must be `<origin> <credential>` (see "A source's credential is bound to its origin" below). The header is sent only to the origin written there, and only when the source's own `url` is that origin. It is never sent to any other origin, not even when that URL redirects there (a redirect to another host, another port, or from `https` to `http` on the same host drops it), and it is never logged or stored. |
| `mapping` | `json-api` only (below). |

What a poll does: one conditional request (`ETag` / `If-Modified-Since`), at
most 2 requests open to one host at a time (counted on the host and port each
request, and each redirect hop, is really sent to, so sources that redirect to
one host share its 2 slots; `host` and `host:443` are the same host), and at most **200 items per fetch**
(the newest; a longer feed is cut). After a failure the next run waits twice the
interval, then four times, and so on, never more than the lower of 8 × the
interval and 24 hours (the limit is applied after the ±10% jitter, so it is never
exceeded); a `Retry-After` (also on a 429) is honoured, and any value over 24
hours, however large, counts as 24 hours. After 10 failures in a row the source is marked unhealthy; the first
success marks it healthy again. A published date before 1990 or more than a day
ahead is dropped (the item is kept without a date).

Duplicates are found by the hash of the canonical URL (lower-case host, no
default port, no fragment, query sorted, and without these tracking parameters:
`utm_*`, `hsa_*`, `fbclid`, `gclid`, `dclid`, `gbraid`, `wbraid`, `msclkid`,
`yclid`, `twclid`, `igshid`, `mc_cid`, `mc_eid`, `mkt_tok`, `_hsenc`, `_hsmi`,
`__hssc`, `__hstc`, `__hsfp`, `hsctatracking`, `vero_id`, `vero_conv`,
`oly_enc_id`, `oly_anon_id`, `ref_src`, `_ga`, `_gl`; every other parameter,
`rss`, `feedname` and `feedtype` included, stays because it can select content;
the query is not decoded or re-encoded: it is split on `&` only, each remaining
component is kept byte for byte, `;` and malformed `%` escapes included, so two
links that differ only there stay two items),
then by a hash of the whole title and the whole text. An item seen again, from
the same or another source, is stored once; another source that carried it is
recorded. When an entry is recognised by its text but came under another URL,
that URL is remembered as an address of the same item, so a later fetch of it
is the same item even if its text has changed.

A failed run records a category (`http_status` with the code, `content_type`,
`too_large`, `timeout`, `proxy_denied`, `parse`, ...) and never anything the
server said.

`nvd-cve` asks for the CVEs changed since its last run (the first run looks back
6 hours; a source that was idle is cut to 7 days). It reads 200 per poll; when
more changed in a window, the next polls carry on from where it stopped, so none
is skipped. It sends the key of `integrations.nvd`, and `github-advisories` the
token of `integrations.github`, when those integrations are enabled; both work
without. These credentials are attached only to a request for the official API
origin (`https://services.nvd.nist.gov`, `https://api.github.com`, the exact host
on the default port). A source whose `url` points anywhere else (a mirror, GitHub
Enterprise) gets no integration credential; give such a source its own `auth`.

### A source's credential is bound to its origin

The value behind a source's `auth.secret` is `<origin> <credential>`: the one
origin the credential may be sent to (`https://host` or `https://host:port`;
`http://` only if you write it), one space, then the credential itself, for
example `https://api.example.com 0123abcd…`. The worker reads the origin out of
the secret and sends the credential only to a request whose origin (scheme, host
and port, after the same normalisation the fetch uses) is exactly that one, on
the first request and on every redirect hop. If the origin is missing, malformed
or different from the source's `url`, nothing is sent and the run records
`auth_origin_mismatch`, never the value. The origin sits inside the secret, which
the web process can neither read nor forge, so editing a source's `url`, adding
a source that reuses an existing `auth.secret`, or pointing one at an
integration's reference (`integrations.nvd`, `integrations.github`: bare keys
with no origin) cannot make the worker send the credential anywhere else. By
hand, for a `file://` reference: `printf '%s' 'https://api.example.com KEY' >
secrets/example_api` (and the same text for a Keychain item, 1Password field or
`secret seal` input). A key pasted in the UI for a source is stored as
`<origin of the source's current url> <key>` for you: paste only the key, and
set the source's `url` first. For a Keychain item, type
`https://api.example.com <your key>` at the `security` prompt (the endpoint
shows the exact origin as `value_format`). If you later change the `url` to
another origin, store the key again.

### json-api mapping

`mapping.items` selects the entries from the response; the other paths are read
from each entry. A path is a small subset of JSONPath and can only select data:

- `$` is the root (the whole response for `items`, one entry for the other fields)
- `.name` or `['name']` picks a key of an object (`.name` takes letters, digits, `_` and `-`)
- `[3]` picks an element of an array
- `[*]` or `.*` takes every element of an array (or value of an object)

Recursive descent (`..`), filters, slices and script expressions are not
supported and are refused when the file is validated. `title` and `link` are
required, `published` (an ISO or RFC 2822 date, or a Unix time) and `body` are
optional; a relative `link` is resolved against the source `url`.

```yaml
- id: example-json
  type: json-api
  url: https://api.example.com/v1/alerts
  interval: 30m
  trust: 3
  auth: {header: Authorization, value: "Bearer {{secret}}", secret: "file:///run/secrets/example_api"}
  mapping:
    items: $.data[*]
    title: $.headline
    link: $.url
    published: $.published_at
    body: $.description
```
