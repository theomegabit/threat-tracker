# ThreatTracker

**Your own threat-intelligence newsroom.** ThreatTracker watches the security news and data sources you choose, merges duplicate stories into single threats, pulls out what a researcher needs, and shows it all on a dashboard you arrange yourself. It runs on your own machine in Docker.

> **Status: early.** [v0.1.0](https://github.com/theomegabit/threat-tracker/releases/tag/v0.1.0) is the first release, and `main` has moved on since. Commands and settings may still change. The [quick start](#quick-start) builds from source.

---

## What is ThreatTracker?

A self-hosted web app for security researchers, threat-intel analysts and SOC teams who need to keep up with emerging threats without checking dozens of sites by hand.

- **Collects** from the feeds and APIs you trust (RSS, CISA KEV, NVD, GitHub advisories, EPSS) on your schedule.
- **Extracts** CVEs and severity, affected vendors, threat actors, ATT&CK techniques and indicators of compromise.
- **Groups** the same story from many outlets into one threat, and shows where it is being discussed.
- **Dashboards** you build from drag-and-drop widgets across as many tabs as you like.
- **Tracks IOCs** you submit against your feeds and public threat-intel sources, and flags changes.
- **Stays yours:** self-hosted, free sources by default, and paid or AI features are optional, off and capped.

---

## Contents

- [What is ThreatTracker?](#what-is-threattracker)
- [Features](#features)
- [How it works](#how-it-works)
- [Security model](#security-model)
- [Quick start](#quick-start)
- [Everyday commands](#everyday-commands)
- [Secrets](#secrets)
- [Configuration](#configuration)
- [TLS with mkcert](#tls-with-mkcert)
- [Access over a VPN](#access-over-a-vpn)
- [Backup, restore and upgrade](#backup-restore-and-upgrade)
- [Sources](#sources)
- [Integrations](#integrations)
- [AI / LLM providers](#ai--llm-providers)
- [Dashboard and widgets](#dashboard-and-widgets)
- [IOC Tracker](#ioc-tracker)
- [Data and retention](#data-and-retention)
- [Testing](#testing)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Reporting a vulnerability](#reporting-a-vulnerability)
- [License](#license)

---

## Features

- **Your sources, your schedule.** Add any RSS, Atom or JSON Feed, or a JSON API. Set each source's poll interval anywhere from 1 minute to 1 week.
- **Built-in security feeds:**
  - CISA Known Exploited Vulnerabilities (KEV)
  - NVD CVE API
  - GitHub Security Advisories
  - FIRST EPSS scores
- **Extraction**:
  - CVEs, CVSS, EPSS and the KEV flag
  - Affected vendors and products
  - MITRE ATT&CK techniques
  - Threat actors and campaigns, with aliases folded together
  - IOCs: IPs, domains, URLs, hashes, processes and files, registry keys, wallets, ASNs and locations
- **IOCs that stay out of the way.** Each item shows a one-line summary such as `IOCs: 52 IPs · 14 domains · 7 processes · 3 locations`.
  - Click it to expand grouped, defanged lists.
  - Copy values, or pivot to every item that mentions an indicator.
  - Export as CSV or STIX 2.1.
- **IOC Tracker.** Submit and track your own indicators: emails, domains, IPs, URLs and hashes.
  - They are cross-checked against your feeds.
  - They are looked up passively in public sources you enable.
  - They are re-checked on a schedule, with a history of what changed.
- **Grouping.** Related stories collapse into one threat. Switch between grouping by CVE and title similarity, by threat actor or campaign, or no grouping.
- **"Where people are talking."** Optional lookups on Hacker News, Reddit, Bluesky, Mastodon, X and web search show discussion for each threat.
- **Customizable dashboard.**
  - Drag, resize, add and remove widgets across multiple tabs.
  - Light, dark and auto themes.
  - Preset tab layouts to start from.
- **One config file.** Every setting, including your dashboard layout, lives in a single YAML file. Edit it in the UI or by hand; both stay in sync.
- **Your choice of secret storage.** The macOS Keychain (default on macOS), encrypted values in the config file, or plain files. 1Password is not built yet.
- **Optional AI summaries.** Bring your own key for Anthropic, OpenAI, xAI (Grok), Google Gemini or any OpenAI-compatible endpoint (including a local Ollama). Off by default.
- **Secure by default.** Built to be safe even if exposed:
  - one published port, bound to localhost
  - no shells in the images
  - read-only containers
  - least-privilege database roles
  - every outbound request goes through an SSRF-filtering proxy

## How it works

```
fetch → parse → normalize → dedupe → extract → link & group → enrich → live update
```

1. A **worker** polls each enabled source on its own interval. It uses conditional requests (`ETag` / `If-Modified-Since`), jitter and exponential backoff, and respects `Retry-After`.
2. Entries are normalized, sanitized to plain text, and deduplicated by canonical URL and content hash.
3. The **extraction** engine refangs text (`hxxp`, `[.]`), then finds CVEs, ATT&CK technique IDs, known threat actors and campaigns, and IOCs. Private and reserved IPs, benign domains and other false positives are filtered out.
4. Items are linked to **keys**: CVE IDs, actor and campaign names, and title-similarity clusters. Grouping happens when a list is queried, so switching modes is instant.
5. **Enrichment** adds CVSS, CWE, affected vendors and products (NVD), EPSS and KEV status to each CVE the extractor found, once you turn it on (see [Enrichment](#enrichment)). Enabled integrations add discussion links.
6. Open dashboards update live over server-sent events.

### Architecture

```
 Browser
   │  HTTPS, 127.0.0.1:8443 by default
   ▼
┌──────────────┐   internal network, no internet   ┌──────────────┐
│ web          │◄─────────────────────────────────►│ postgres     │
│ API + UI     │                                   │ no published │
│ no egress    │                                   │ port         │
└──────┬───────┘                                   └──────▲───────┘
       │ reads/writes                                     │
       ▼                                           ┌──────┴───────┐
 config/threattracker.yaml ──── read-only ───────► │ worker       │
                                                   │ polling,     │
                                                   │ extraction,  │
                                                   │ integrations │
                                                   └──────┬───────┘
                                                          │ internal network
                                                   ┌──────▼───────┐
                                                   │ egress-proxy │──► Internet (80/443 only)
                                                   └──────────────┘
```

| Service | Role | Published ports | Internet access |
|---|---|---|---|
| `web` | Serves the UI and API, handles sign-in, reads and writes the config file | `127.0.0.1:8443` only | None |
| `worker` | Polling, extraction, grouping, enrichment, integrations, retention | None | Only through `egress-proxy` |
| `egress-proxy` | [Smokescreen](https://github.com/stripe/smokescreen) SSRF-filtering proxy, the only path out | None | Yes |
| `postgres` | Collected data, runtime state, job queue | None | None |

**Stack**:
- **Backend:** Go, one static binary with `web` and `worker` roles.
- **Frontend:** React and TypeScript, with react-grid-layout.
- **Storage and jobs:** PostgreSQL 17, with [River](https://riverqueue.com) for jobs. There is no Redis or message broker.

## Security model

ThreatTracker is meant to run on a laptop or behind a VPN, but it is built as if it were on the public internet.

- **Minimal exposure.**
  - One HTTPS port, bound to `127.0.0.1` by default.
  - No plain HTTP, no admin port and no debug endpoints.
  - The database and proxy are on internal Docker networks with no published ports.
- **Hardened containers.**
  - Distroless images with no shell or package manager.
  - Run as non-root, with a read-only root filesystem.
  - All Linux capabilities dropped, `no-new-privileges` set, and resource limits on every service.
  - The Docker socket is never mounted.
- **Egress control.**
  - The `web` service cannot reach the internet at all.
  - The `worker` can reach it only through the egress proxy. The proxy blocks private, loopback, link-local and cloud-metadata addresses (after DNS resolution, so DNS rebinding does not get past it) and allows only ports 80 and 443.
  - That block list is not configurable.
  - An optional domain allowlist can lock egress down further. The proxy re-reads the config file about once a second, so allowlist and private-endpoint edits apply without restarting the stack. A file that is missing, empty, too large, refused by the app's own validation, or that is silent about an enabled allowlist never replaces the last accepted policy. A new or changing file is only looked at once it has stopped changing (identical on two looks a second apart). An edit that only tightens (allowlist turned on, domains or the private-endpoint exception removed) then applies after about two seconds. An edit that permits more (allowlist turned off, a domain added, the private-endpoint exception added or changed; a mix counts as this) must stay byte-for-byte unchanged for about ten seconds first, and any change restarts that wait. The first policy after the proxy starts counts as permitting more (it starts by refusing everything), so a freshly started proxy refuses every request for about ten seconds after the file is stable. If the checker itself fails to run (it is killed, times out or cannot start), the file is not judged and the check is retried on the next look about a second later; only the checker's own "configuration invalid" verdict rejects a file.
  - **Limit of that safeguard: hand edits made in place.** A polling reader cannot know when an in-place edit is finished. If you edit the config file in place (the editor truncates and rewrites it) and pause for more than about ten seconds part-way through, and the half-written file is itself valid and permits more, the proxy can apply that half-written file. The app's own saves are atomic (a temporary file, then a rename) and never have this problem. Edit with an editor or tool that saves by replacing the file, or write a new file and rename it over the old one.
  - On runtimes that route between Docker bridge networks (OrbStack, Docker Desktop), `web` can reach other containers by IP on other bridges, but never the internet (the frontend network has no outbound NAT) and never the proxy (it only accepts connections from the egress network). Native Linux Docker isolates the bridges, and the end-to-end suite enforces that there.
- **Sign-in.**
  - Username and password (argon2id) plus passkeys (WebAuthn), as a second factor or on their own.
  - First-run setup requires a one-time token printed to the server log.
  - Sessions use `__Host-` cookies (`Secure`, `HttpOnly`, `SameSite=Strict`).
  - Backoff after failed attempts.
- **Least-privilege database roles.** Separate roles for migrations, the web service and the worker, each limited to the tables it needs.
- **Passive indicator lookups.** The IOC Tracker never connects to an indicator's own host. Indicators are only sent to lookup services you enable, and only if you mark them as shareable.
- **Untrusted content stays untrusted.**
  - Feed HTML is sanitized to text.
  - Remote images are never loaded, so feeds cannot plant tracking pixels.
  - Outbound links use `noopener noreferrer`, and the strict `Referrer-Policy` keeps your instance URL private.
  - IOCs are shown defanged and are never clickable.
  - LLM output is schema-checked data; the model never gets tools.
- **Strict HTTP headers.**
  - A CSP with no inline scripts and no third-party origins.
  - HSTS, `frame-ancestors 'none'`, and a deny-all `Permissions-Policy`.
- **Audit log.** An append-only record of sign-ins, configuration changes, secret changes and exports.
- **Supply chain.** Images are pinned by digest, scanned in CI, shipped with an SBOM, and signed with cosign.

## Quick start

Requirements:

- Docker with Compose (Docker Desktop or OrbStack on macOS).
- [Go](https://go.dev/dl/) 1.27 or later. `make init` and the config commands run the `threattracker` command-line tool on your machine.
- `git`, `make`, `bash`, `openssl`, `perl` and `curl`.
- Internet access for the first build, which downloads base images and dependencies.

You build the images from source on your own machine; Node.js is not needed. The first build takes several minutes.

Platforms: tested on macOS (Apple silicon, OrbStack). Linux, and Windows through WSL2, are not tested with these steps; on Linux see the file permission notes in [config/README.md](config/README.md#file-access-in-the-containers).

```bash
git clone https://github.com/theomegabit/threat-tracker.git
cd threat-tracker
./scripts/tt
```

`scripts/tt` creates the startup secrets on the first run (on macOS in the Keychain, elsewhere it asks), builds and starts the stack, prints the address and a one-time **setup token**, and opens your browser.

1. Open `https://localhost:8443`. The certificate is self-signed, so your browser warns you: continue past the warning, or set up [mkcert](#tls-with-mkcert) first. If your browser refuses to register a passkey, use mkcert.
2. Paste the setup token, choose a username and a password of at least 12 characters, then register a passkey.
3. Read the "Where your secrets live" step and click **Continue**. You are on the dashboard.
4. It is empty because every source ships disabled. Turn on the ones you want under **Settings → Sources**.

If you will reach ThreatTracker by another name (over a VPN, for example), set that up **before** step 2: [passkeys are tied to the hostname](#access-over-a-vpn).

Without `tt`, or to pick a secret store yourself:

```bash
make init                        # asks where to keep secrets and creates them
make up                          # builds and starts the stack, then returns
make logs | grep setup_token     # shows the setup token; press Ctrl-C afterwards
```

The token expires after one hour. Until the first account exists, `make down && make up` gives a new one.

**One install per machine.** The Compose project name, the image names, the database volume and the default Keychain service are fixed, so a second clone on the same machine would share them with the first.

## Everyday commands

### The `tt` launcher

Link it into a directory on your `PATH` to use it from anywhere. From the repository root:

```bash
mkdir -p ~/.local/bin
ln -s "$PWD/scripts/tt" ~/.local/bin/tt
```

If `tt` is then "command not found", add `~/.local/bin` to your `PATH`.

| Command | Does |
|---|---|
| `tt` | Starts the stack if it is not healthy (first time: creates the secrets) and opens the dashboard. `TT_NO_OPEN=1 tt` does not open a browser. |
| `tt stop` | Stops it. Your data is kept. |
| `tt status` | Shows the containers. |
| `tt logs` | Follows the logs. |
| `tt unlock` | Delivers the secrets again after a service restarted locked. |
| `tt update` | Pulls the latest `main`, then rebuilds and restarts. Fails without changing anything if you are not on a clean `main` or the pull fails. |

### make targets

```bash
make up                # build and start, or apply an update
make down              # stop everything (data is kept)
make logs              # follow service logs
make restart           # restart the containers; they come back locked
make unlock            # deliver startup secrets again
make config-validate   # check config/threattracker.yaml
make config-show       # print the effective config, secrets as references
make backup            # dump the database to ./backups
make restore FILE=...  # replace all data with a dump
make help              # list every target
```

**Locked services.** Secrets are held only in memory. After a restart of Docker, your machine or a container, the services that need secrets report *locked*: run `tt unlock` (or `make unlock`).

The release images on GHCR (`ghcr.io/theomegabit/threat-tracker`, currently `linux/amd64` only) are not used by the quick start. See [docs/releasing.md](docs/releasing.md) for how to verify one.

`make up` builds the images from your checkout. To run published release images instead, see [Run published images](docs/releasing.md#run-published-images).

## Secrets

`make init` asks where secrets should live:

```
Where should ThreatTracker keep secrets?
  1) macOS Keychain       (default on macOS; this Mac only)
  2) 1Password            (needs the op CLI and a service account; not implemented yet)
  3) Encrypted in the config file
  4) Plain files in ./secrets (least secure; for testing)
```

Where there is no Keychain (Linux, Windows), the default is 3 and choosing 1 stops with a clear message. To skip the question, set `TT_SECRETS_PROVIDER` to `keychain`, `sealed` or `file`.

What is not available:

- **1Password is not built.** Choosing 2 stops with "not implemented yet", and although an `op://` reference passes validation, nothing reads it. There is no service account to set up yet.
- **AWS Secrets Manager is not supported** (AWS work is parked): a `secrets.provider: aws-sm`, an `aws-sm://` reference or an old `aws_sm:` block fails validation and says so.

### Walkthrough: macOS Keychain

1. Run `make init` and press Enter (or just run `tt`). The startup secrets are created as Keychain items under the service `threattracker`.
2. Run `make up`.
3. For an API key, either paste it in the UI, where it is sealed into the config file, or keep it in the Keychain: add the item (`security` prompts for the value), put the reference in the config field, then unlock.

   ```bash
   security add-generic-password -U -s threattracker -a reddit-client-secret -w
   # in config/threattracker.yaml: keychain://threattracker/reddit-client-secret
   make unlock
   ```

4. To remove an item: `security delete-generic-password -s threattracker -a reddit-client-secret`.

If the Keychain is locked (typical in an SSH session), `make unlock` cannot read it; `security unlock-keychain` unlocks your login keychain.

### Walkthrough: sealed values

Use this on Linux or WSL2, or if you do not want Keychain items.

1. Run `make init` and choose 3, then `make up`.
2. Paste API keys into the UI. Or seal one yourself and paste the `sealed:v1:…` output into the config field. This reads the value without putting it in your shell history:

   ```bash
   read -rs VALUE && printf '%s' "$VALUE" | go run ./cmd/threattracker secret seal; unset VALUE
   ```

The startup secrets (database passwords and the sealing private key) stay in `./secrets/`. Keep that directory: without it the database and the sealed values cannot be opened.

### Reference

The config file never contains a plain secret. A secret field holds one of these references:

| Provider | Reference | Notes |
|---|---|---|
| 1Password | `op://ThreatTracker/Reddit/client_secret` | Not built: nothing reads this reference yet. |
| macOS Keychain | `keychain://threattracker/reddit-client-secret` | Read on the host when the stack starts, because containers cannot reach the Keychain. Run `make unlock` after changing one. See "macOS Keychain" below. |
| Encrypted in config | `sealed:v1:…` | A key you paste into the UI is encrypted straight away (see below). |
| Plain file | `file:///run/secrets/reddit_client_secret` | For testing. Put the file in `./secrets/` (here `./secrets/reddit_client_secret`); `make unlock` delivers it to the worker, which reads it once at start. |

**Startup secrets.** `make init` (providers 3 and 4, which keep their startup secrets in files; the Keychain keeps them as items, see below) creates the database passwords and the worker's sealing key in `./secrets/` (directory 0700, files 0600, git-ignored). `make up` and `make unlock` copy each service's files to `./run/secrets/<service>/`, push them into that container's RAM-backed volume, wait until every service reports healthy (each becomes healthy only after loading its secrets into memory) and then delete `./run/secrets/`. A service that restarts has lost its files and comes back *locked*: it logs one line naming `make unlock`, reports unhealthy and does not crash-loop. Run `make unlock` to bring it back; the worker records an `unlock` event in the audit log. Postgres needs its password files only the first time its data directory is created. Only one unlock runs at a time (a lock under `./run/`); a second one waits for the first. A `file://` reference may not name another service's startup secret (the `db_*_password` files and the sealing key; the worker's own database password is allowed), and web answers `503 locked` on every route until it is unlocked. `threattracker config set` is for non-secret settings: its value is visible in the process list.

**macOS Keychain.** `make init` with the Keychain stores each startup secret (the database role passwords and the worker's sealing key) as a generic-password item whose *service* is `secrets.keychain.service_prefix` (default `threattracker`) and whose *account* is the item name (`db_postgres_password`, `worker_x25519.key`, and so on). `keychain://threattracker/reddit-client-secret` means service `threattracker`, account `reddit-client-secret`. Running `make init` again keeps every existing item, and imports a missing one from `./secrets` when that holds it (so a stack that used plain files keeps the database passwords its volume was created with). If an item and a `./secrets` file for the same password hold different values, `make init` stops before importing or changing any password item and says which (init first settles an interrupted key rotation, which can update the sealing-key items, and only then checks the password files); delete the file or the item, whichever is wrong, and run it again. The worker's sealing private key is exempt: init first settles any interrupted rotation, then checks that the Keychain's key matches the public key in the config (and refuses if it does not), so a retained older key file is neither imported nor a conflict. A secret is never put on a command line: `make init` and the sealing-key code send it to `security -i` on standard input, and reads take it from the output of `security find-generic-password -w`.

`make unlock` reads the startup secrets and every `keychain://` reference in the config on the host, and delivers them the same way as files: the worker gets its own password, the sealing key and the referenced values (as `/run/secrets/keychain.<item>`); web, migrate and Postgres get only what they got before. A `keychain://` reference must use the configured service and a lower-case item name (macOS file systems ignore letter case, so `Token` and `token` would be one staged file), and may not name a startup secret (including the staged key of a rotation in progress). A file reference may not start with `keychain.` in any letter case, and two references whose staged file names differ only in letter case are refused. If you add a new `keychain://` reference to the config, the worker logs one line saying it needs `make unlock` and reports itself locked; run `make unlock` and it loads the new value.

To store a value for a field, the web API (`GET /api/secrets/keychain?path=<field>`, sign-in required) gives the exact command, for example `security add-generic-password -U -s threattracker -a integrations-reddit-client_secret -w`. The value is not in it: `-w` comes last, so `security` asks for it. `POST /api/secrets/keychain` with the same `path` (sign-in, the CSRF header and a recent re-authentication) writes the matching `keychain://` reference into the config. Then run `make unlock`. Sealing a pasted value into the config (`POST /api/secrets/seal`) still works as the fallback. No endpoint returns a secret or a ciphertext. `make rotate-key` replaces the sealing key inside the Keychain with the same ordering as the file store: the new key is stored as a staged item, the config is committed, then the staged item becomes the current one; an interrupted rotation is settled by the next `make init`.

macOS prompts (tested 2026-12-13): an item created by `security add-generic-password` (which is what `make init` and the command above do) is read back by `security find-generic-password -w` with no prompt, because the tool that created it is trusted. An item that trusts no app, for example one made in Keychain Access, shows a dialog with *Always Allow*, *Deny* and *Allow once*; after *Always Allow*, later reads need no prompt. The Keychain is for this Mac only: containers cannot reach it, which is why unlock reads it on the host.

`make keychain-e2e` proves all of this on a Mac, in throwaway keychain files that it deletes. It never touches your login keychain: a guard in front of `security` refuses (and the suite fails on) any command that does not name a throwaway keychain file, and the suite compares the login keychain's items for the services it uses (names only, never a value) before and after. The variables `TT_KEYCHAIN_FILE`, `TT_KEYCHAIN_TEST_OS` and `TT_CLI` are test-only overrides for that suite: the scripts honour them only when `TT_E2E_HARNESS=1` is also set (otherwise they ignore them and print a warning), and print a warning on standard error whenever one is active. Do not set them. (The Go program reads `TT_KEYCHAIN_FILE` only in a build made with the `e2e` tag, so a normal build ignores it.) Arguments for `security -i` that hold a newline, carriage return or other control character, and any command longer than 3072 bytes, are refused before anything is written. A Keychain service name may be at most 64 characters and an item name at most 128.

**How pasted keys are protected.** Values are sealed with a libsodium sealed box: X25519 key exchange with XSalsa20-Poly1305. The `web` service encrypts using only the worker's public key, so it can never decrypt what it stores. The worker's private key is kept in your chosen secret store and held only in memory. Secrets are never sent back to the browser, and logs redact them.

## Configuration

Everything you can configure lives in **one file**, `config/threattracker.yaml`. `make init` creates it from the annotated example, [config/threattracker.example.yaml](config/threattracker.example.yaml). It is git-ignored. The file covers:
- server and TLS settings, sign-in policy and secrets
- the network allowlist, retention and grouping
- your watchlist, sources, integrations and LLM providers
- your dashboards, including every widget's position and size

The UI reads and writes the same file:
- **Saving in the UI** rewrites the file atomically. Your comments are kept, and the last 10 versions are saved in `config/.history/`.
- **Editing the file by hand** shows up in the UI within seconds, with no restart.
- **An invalid edit** is rejected: the app keeps running on the last good version and shows you the error.
- **Only `server.*` (address, port, hostname, TLS, log level) and `secrets.provider`** need a restart: run `make down && make up`. Sign-in policy (`auth.*`) is also read only when web starts. Everything else applies live.
- **Check a hand edit** with `make config-validate`.
- **Undo** by copying a file from `config/.history/` back over `config/threattracker.yaml`.
- **On native Linux**, the containers run as uid 65532 and the `config/` directory belongs to you, so the file is readable (0644, holds only references) but UI saves fail until `config/` is writable by that uid; web says so at start. Details, and the `./certs` rule for your own TLS files, are in `config/README.md`.

A [JSON Schema](config/threattracker.schema.json) lets editors such as VS Code autocomplete and validate the file.

A few examples:

```yaml
# Keep items for 90 days (7d to 7y; default 1y)
retention:
  items: 90d
  keep_watchlist_hits: true
```

```yaml
# Add a feed, polled every 30 minutes (1m to 7d)
sources:
  - id: cisa-advisories
    name: CISA Cybersecurity Advisories
    type: feed
    url: https://www.cisa.gov/cybersecurity-advisories/all.xml
    enabled: true
    interval: 30m
    tags: [gov]
    trust: 5          # 1-5, used in ranking
```

```yaml
# Turn on Hacker News discussion lookups
integrations:
  hackernews:
    enabled: true
    interval: 1h
    daily_cap: 1000
```

```yaml
# Lock outbound traffic to a domain allowlist (off by default)
network:
  egress_allowlist:
    enabled: true
    domains: [www.cisa.gov, nvd.nist.gov]
```

```yaml
# Watch for things you care about
watchlist:
  keywords: [ransomware]
  vendors: [fortinet, ivanti]
  cves: [CVE-2024-3400]
  actors: [APT29]
```

## TLS with mkcert

By default ThreatTracker makes a new self-signed certificate each time `web` starts, which browsers warn about. [mkcert](https://github.com/FiloSottile/mkcert) gives you a certificate your own machine trusts.

```bash
brew install mkcert      # or see the mkcert README for other systems
mkcert -install          # adds mkcert's local CA to your trust store (asks for your password)
mkcert -cert-file certs/tls.crt -key-file certs/tls.key localhost 127.0.0.1 ::1
```

Then set this in `config/threattracker.yaml` and run `make down && make up`:

```yaml
server:
  tls:
    mode: files
    cert_file: /certs/tls.crt   # the container's path for ./certs/tls.crt
    key_file: /certs/tls.key
```

Add every name you browse to (your `server.hostname`) to the `mkcert` command. Everything in `certs/` is git-ignored. On native Linux the key must be readable by uid 65532: see [config/README.md](config/README.md#file-access-in-the-containers).

## Access over a VPN

The port is bound to `127.0.0.1`, so only your own machine can reach it. To use it from another device on your VPN:

1. Pick the **name** you will type in the browser, such as the machine's VPN DNS name, and make sure your devices resolve it. Use a name, not an IP address: browsers do not allow passkeys for IP addresses.
2. Edit `config/threattracker.yaml`:

   ```yaml
   server:
     bind_addr: 100.64.0.10     # example: this machine's address on the VPN interface
     port: 8443
     hostname: tracker.example  # the name from step 1
   ```

3. Make a certificate for that name (`mkcert -cert-file certs/tls.crt -key-file certs/tls.key tracker.example`), set `server.tls.mode: files`, and run `make down && make up` with the VPN connected.
4. On each other device, trust your mkcert CA: copy `rootCA.pem` from the directory `mkcert -CAROOT` prints. **Never copy `rootCA-key.pem`**; whoever has it can impersonate any site to your devices.
5. Browse to `https://tracker.example:8443`.

Things to know:

- **Passkeys are tied to `server.hostname`**, and sign-in only works at exactly `https://<hostname>:<port>`. Choose the name before you create your account. If you change it later, your passkeys no longer work and there is no recovery command.
- `localhost` stops working once `bind_addr` is the VPN address: use the name on this machine too.
- `bind_addr: 0.0.0.0` listens on every network, and `make up` warns about it. Bind the VPN address instead.
- The hostname, sign-in and certificate rules above come from the code; this guide has not been tried end to end over a real VPN.

## Backup, restore and upgrade

`make backup` (with the stack up) writes `backups/threattracker-<UTC time>-<n>.dump`: a `pg_dump` custom-format archive, in a directory of mode 0700, in a file of mode 0600, git-ignored and left out of image builds. A failed run leaves no dump (only `kill -9` can leave a `.partial.*` file behind). `backups/` must be a real directory, not a symbolic link, that you own and nobody else can write to, or `make backup` refuses; the directories above it are trusted. On macOS it also removes any access control list from that directory and from the new file (an ACL can grant access that the mode does not show), including one you set yourself.

**The dump is sensitive and is not encrypted.** It holds password hashes, passkey records, session hashes with IP addresses and user agents, the audit log, and your tracked indicators and notes. It holds no database password, and no sealed value or key: those are outside the database. Encrypt it before it leaves the machine.

Back these up along with it:

| What | Why |
|---|---|
| `config/threattracker.yaml` | All settings. Every `sealed:v1:` value is in this file. Passkeys only work under the same `server.hostname`. |
| The sealing private key: `secrets/worker_x25519.key`, or the Keychain item `worker_x25519.key` | The only thing that can open the sealed values. Without it `make init` refuses the config, and you have to remove the sealed values and enter those keys again. Keep it apart from the other two. |
| Any other file in `./secrets/` that the config names with `file://`, and the Keychain entries it references | Integration credentials. |
| `certs/` | Only if you use your own TLS files. |

The database passwords need no backup: a new install makes new ones.

To restore into your running stack, run only step 2 below. On a new machine, do both steps in a new clone:

```bash
# 1. Put back config/threattracker.yaml, ./secrets/ and, if used, ./certs/
make init      # choose the same secrets option; existing keys are kept
make up
# 2. Load the dump
make restore FILE=/path/to/threattracker-....dump
```

`make restore` **replaces all stored data**: it empties every ThreatTracker table and loads the dump's rows into it. The migration history, and its numbering, stay as the installed release wrote them. It asks you to type `restore` (without a terminal, set `TT_RESTORE_CONFIRM=yes`), stops web and worker, loads in one transaction with the application's table triggers off (the dump already holds their results), then unlocks the stack. If the load fails, the rows and sequence numbers are as they were. postgres quotes row values in its error messages, so restore prints only the error code and turns server logging off for that one transaction.

The release you restore into must have the **same database schema** as the one that made the backup: install that release, restore, then upgrade. The dump must hold every table and sequence, with the same columns, or nothing is touched.

What restore does with the file, and what it cannot promise:

- **No SQL or `psql` command from the file is run.** `pg_restore` reads a private copy of it in a throwaway container with no network; only the row data and sequence numbers are taken from the result, and every statement is written by `scripts/restore-filter.pl` and `scripts/restore.sh` from the installed database. The database's structure, functions, roles and permissions do not come from the file.
- **The rows themselves are trusted.** A dump is not signed. Someone who can edit one can add an account or passkey, change or remove any stored row, or queue work for the worker. A table with some of its rows missing looks complete. Restore only dumps you made and kept safe.
- A flaw in `pg_restore` or in postgres' reading of row data is not ruled out, and a very large file can fill the disk. Restore writes a temporary copy of the dump and its contents under `$TMPDIR` (removed when it ends, except after `kill -9`); on macOS that directory's access control list is removed first.

Accounts, passwords and sessions go back to how they were at backup time, so a session you signed out of since then can be valid again until it expires; `docker exec --user postgres threattracker-postgres-1 psql -U postgres -d threattracker -c 'DELETE FROM tt.sessions'` signs everyone out.

With the Keychain, the items are already there on the same Mac. To move to another Mac, write the key to a file without showing it (`(umask 077; security find-generic-password -s threattracker -a worker_x25519.key -w > worker_x25519.key)`), move it to `secrets/worker_x25519.key` on the new Mac before `make init`, which imports it, and delete both copies afterwards. This Keychain path is not covered by a test.

`make backup-e2e` proves the round trip with the plain-files option (a seeded stack is backed up and restored into a fresh one, and the counts match) and that bad and crafted dumps change nothing. CI runs it on Linux only, so its macOS access control list checks run only when it is run on a Mac.

**Upgrade.** Your data, config and secrets are kept; database migrations run on start.

```bash
tt update
```

or, by hand:

```bash
git pull --ff-only
make up
```

## Sources

| Type | What it reads |
|---|---|
| `feed` | RSS 0.9x/2.0, Atom, JSON Feed |
| `cisa-kev` | CISA Known Exploited Vulnerabilities catalog |
| `nvd-cve` | NVD CVE API 2.0 (recently changed CVEs) |
| `github-advisories` | GitHub Security Advisories |
| `json-api` | Any JSON endpoint, mapped with a small JSONPath subset that only selects data (items, title, link, date, body); see [config/README.md](config/README.md#sources) |

Every source, including the built-ins, ships **disabled**, and you choose what to turn on. Each source has its own interval, tags, a trust weight, and an optional auth secret. A source's credential is stored as `<origin> <credential>` (for example `https://api.example.com KEY`; the UI builds it from the source's url when you paste the key) and the worker sends it only to that origin, so a changed url, a reused secret reference or an integration key cannot send it elsewhere; see [config/README.md](config/README.md#a-sources-credential-is-bound-to-its-origin). A source that keeps failing is marked unhealthy in the Source health widget but keeps retrying with backoff.

A poll is one conditional request through the egress proxy (at most two open to one host), keeps at most 200 items, and runs through the pipeline up to the live update: normalize (canonical URL, sanitized text, a believable date), deduplicate by URL hash then content hash (a story carried by two sources is stored once and both are recorded), store, and tell open dashboards over server-sent events (ids only, never item text). Add, edit, enable, disable or remove a source in the config file, or through the web API the settings pages will use, and it takes effect without a restart. Details, limits and the mapping syntax are in [config/README.md](config/README.md#sources).

## Enrichment

The CVEs the extractor finds are filled in from three public APIs. **All three are off by default**; turn each on under `enrichment` in the config file (see [config/README.md](config/README.md#enrichment)). A change applies without a restart.

| Lookup | Reads | How often |
|---|---|---|
| NVD (`enrichment.nvd`) | CVSS v3 and v4 base scores, severity, CWE ids, vendors and products, one request per CVE | New CVEs, newest items first, and again after the TTL (7 days). At most 5 requests per 30 seconds (50 with an `integrations.nvd` key), a daily cap, and back-off on 429, 403, `Retry-After` and errors. A CVE the NVD does not know is remembered, not asked about every cycle. |
| EPSS (`enrichment.epss`) | Score and percentile from FIRST, in batches of 50 CVEs | Daily, plus an early run when a CVE has never been scored |
| KEV (`enrichment.kev`) | The CISA catalog: the flag and the date added, cleared again when CISA removes a CVE | Daily, plus an early run for a CVE never checked |

All three answers are treated as hostile input: sizes and counts are capped, scores must be in range, and an answer that does not pass stores nothing, so a bad response never overwrites a good stored value. The NVD key is sent only to `services.nvd.nist.gov`. With the egress allowlist on, allow `services.nvd.nist.gov`, `api.first.org` and `www.cisa.gov`. Each lookup's status (calls today, last run, error category) is in `tt.integration_state`. `make enrich-e2e` proves the behaviour against local fixtures.

## Integrations

Integrations add discussion links, social feeds and enrichment. **Every integration is disabled by default.** In the UI, turning one on reveals the fields it needs, its poll interval, a daily call cap, and a **Test** button. The same settings live under `integrations.<id>` in the config file. Nothing calls out until you turn it on.

| Integration | Used for | Needs | Cost |
|---|---|---|---|
| Hacker News | Discussion | Nothing | Free ([API](https://hn.algolia.com/api)) |
| Bluesky | Discussion, social feed | Nothing for search | Free ([docs](https://docs.bsky.app)) |
| Mastodon | Discussion, social feed | Instance URL + access token | Free; limits set by each instance ([docs](https://docs.joinmastodon.org/methods/search/)) |
| Reddit | Discussion | OAuth app (client ID + secret) | Free with limits for non-commercial use ([docs](https://www.reddit.com/wiki/api)) |
| X | Discussion, social feed | Bearer token | Paid, per use ([pricing](https://docs.x.com/x-api/getting-started/pricing)) |
| Web search: Brave | Discussion | API key | Paid, with a monthly credit ([pricing](https://api-dashboard.search.brave.com/documentation/pricing)) |
| Web search: Tavily | Discussion | API key | Free tier, then paid ([pricing](https://docs.tavily.com/documentation/api-credits)) |
| Web search: Exa | Discussion | API key | Free credits, then paid ([pricing](https://exa.ai/pricing)) |
| Web search: SerpAPI | Discussion | API key | Free tier, then paid ([pricing](https://serpapi.com/pricing)) |
| GeoLite2 | IP geolocation | MaxMind account + license key | Free with an account ([docs](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data)) |
| NVD API key | Higher NVD rate limits | API key | Free ([docs](https://nvd.nist.gov/developers/start-here)) |
| GitHub token | Higher GitHub rate limits | Read-only token | Free |

Prices change. The UI shows each integration's cost type and links to its current pricing page. A per-integration daily cap keeps paid usage predictable.

### Discussion integrations (Hacker News, Bluesky, Mastodon, Reddit, X)

At each integration's interval the worker looks up the newest, highest-ranked items from the lookback window (KEV first, then highest CVSS, then newest) until the daily cap is used up. The search text is the item's CVE ID, or its canonical URL (without the scheme) plus a few words of its title. Every request is counted against the daily cap before it is sent, including a Reddit token request and a Bluesky session request; a `429` or `503` with `Retry-After` pauses that platform. What comes back is untrusted: only the fields stored are read, links must be http or https, text is stored as plain text and length-capped, and a post found again updates its row instead of adding one.

- **Where the results show.** The item page lists, per enabled platform, the count, the top posts and when the platform was last asked. The **Most discussed** widget (and the top list ranked by "Most discussed") ranks items by post count. The **Social feed** widget lists the newest posts of the `social_queries` of X, Bluesky and Mastodon (stored under the group key `social:<query>`, so they never count as an item's discussion).
- **Keys.** The X bearer token, the Mastodon access token and the Reddit client ID and secret are secret fields (paste them in the UI or reference them in the file). Bluesky search needs no sign-in; with a handle and an app password it searches as that account. A key is only ever sent to its own platform's host.
- **Egress hosts.** The egress allowlist is off by default. If you turn it on, allow what you enabled: `hn.algolia.com` (Hacker News), `api.bsky.app` (Bluesky without a sign-in) or `bsky.social` (Bluesky signed in), your Mastodon instance's host, `www.reddit.com` and `oauth.reddit.com` (Reddit), `api.x.com` (X). They are not allowed automatically.
- **Proof.** `make discussion-e2e` runs all five against a fixture, including caps, token reuse, credentials only to their own host, hostile answers and zero requests while an integration is off.

### Web search (Brave, Tavily, Exa or SerpAPI)

Choose one provider and save its API key; the keys saved for the others are kept when you switch. The worker looks items up the same way as the discussion integrations above (CVE ID, else URL plus title words), one request per item, counted against the daily cap before it is sent. Redirects are not followed, answers over 1 MiB are refused, and only http or https links are stored, with a plain-text title and snippet.

- **Where the results show.** The item page's **Web** section lists the count, up to ten results with title, host, snippet and time, and when the provider was last asked. **Most discussed** counts web results like the posts of any platform, although a search result is not always a discussion.
- **Limits.** Exa is asked for results only, not page contents, so its results usually have no snippet. Tavily results usually have no date. A Tavily `advanced` search costs two credits but counts as one call against the daily cap.
- **Egress hosts.** If the egress allowlist is on, allow the chosen provider's host: `api.search.brave.com`, `api.tavily.com`, `api.exa.ai` or `serpapi.com`.
- **Proof.** `make websearch-e2e` runs all four against a fixture, including the cap, keys only to their own host and in no log or table, refused redirects, hostile answers and zero requests while off.

## AI / LLM providers

LLM features are optional and **every provider is disabled by default**. Nothing is sent anywhere until you do all three of these:
1. Acknowledge that feed text will be sent to the provider.
2. Turn on a provider. The UI prompts for its details, tests the key, and lists the models you can use.
3. Turn on at least one feature.

| Provider | Prompts for | Pricing |
|---|---|---|
| Anthropic (Claude) | API key, model | [pricing](https://platform.claude.com/docs/en/about-claude/pricing) |
| OpenAI | API key, model, optional organization and project | [pricing](https://developers.openai.com/api/docs/pricing) |
| xAI (Grok) | API key, model | [pricing](https://docs.grok.com/docs/models) |
| Google Gemini | API key, model | [pricing](https://aistudio.google.com/docs/pricing) |
| OpenAI-compatible | Base URL, model, optional key | Depends on the endpoint; free for a local Ollama or LM Studio |

| Feature | What it does |
|---|---|
| `summaries` | A short summary for each threat group |
| `extraction_review` | Reviews lower-confidence IOCs and actors |
| `tagging` | Suggests tags |

Each provider has a monthly token budget and an estimated spend shown on the Ops tab. Each feature has a daily cap. The model never gets tools, and its output must match a JSON schema or it is thrown away.

A local endpoint on your own machine or network (for example `http://host.docker.internal:11434`) is normally blocked by the egress proxy. You can allow one exact host and port with `llm.providers.compatible.allow_private_endpoint`. This is the only exception to the private-address block.

- **Settings.** The **AI / LLM** settings page saves the `llm` section. Keys are stored through the secrets controls, never in the file in clear. Setting or changing `allow_private_endpoint`, or moving the OpenAI-compatible base URL while it has a key, needs a fresh sign-in.
- **What is sent.** Only items from the last 7 days are sent. Feed text goes in as quoted data that the model is told not to follow. Extraction review sees indicators of medium confidence (0.40 to 0.80) and the item's actors, and its answers are suggestions only. They never change what was extracted.
- **Where the output shows.** Summaries, tags and review suggestions are marked as LLM-made, with the provider, model and time, on the item page. Each feature's output is shown only while that feature is on. The **LLM usage** widget on the Ops tab shows tokens, the spend estimate and any pause.
- **Budgets.** Usage is counted in tokens as the provider reports them, per UTC month. When a budget is used up, every feature using that provider pauses until the next month. A budget of 0 means no budget. Daily caps count calls per UTC day, and a call that cannot be counted is not made.
- **Egress hosts.** If the egress allowlist is on, allow the chosen provider's host: `api.anthropic.com`, `api.openai.com`, `api.x.ai` or `generativelanguage.googleapis.com`, or your compatible endpoint.
- **Proof.** `make llm-e2e` runs all five providers against a fixture. It covers zero calls while off, marked output, budgets and daily caps, injected and out-of-schema answers (stored as nothing), keys only to their own host, and the re-authentication guards.

## Dashboard and widgets

The dashboard is a grid of widgets across as many tabs as you like. Click **Edit layout** to drag and resize. Layouts are saved separately for desktop, tablet and phone.

| Widget | Shows |
|---|---|
| Emerging threats | The newest items or groups, live |
| Top list | Top N by newest, most discussed, CVSS, EPSS or number of sources |
| Count | New threats in the last N hours, days or weeks; expands into a list of linked items |
| Timeline | Items per hour or day, stacked by severity or source |
| Severity breakdown | Counts by CVSS band |
| KEV added | Known exploited vulnerabilities added today or this week |
| Watchlist | Hits on your keywords, vendors, products, CVEs and actors |
| CVE tracker | Pinned CVEs with CVSS, EPSS trend, KEV status and mentions |
| Threat actor activity | Mentions by actor over time |
| ATT&CK techniques | The most-mentioned techniques |
| IOC summary | IOC counts by type and the newest indicators |
| Social feed | Posts from your Bluesky, Mastodon or X queries |
| Most discussed | Threats ranked by discussion across platforms |
| Source health | Last success, errors, next poll and volume per source |
| Tracked IOC hits | Your tracked indicators that appeared in new stories, or whose lookup results changed |

**Preset tabs:** Overview, Vulnerabilities, Actors & campaigns, IOCs, Social chatter, Watchlist, Ops.

**Item detail** shows, for each threat:
- The source link and metadata, and a sanitized summary.
- CVE details and threat context.
- The collapsible IOC summary.
- Other sources reporting the same threat.
- A **Where people are talking** section for each enabled integration.
- A **Track** button on every indicator, which sends it to the IOC Tracker.

## IOC Tracker

The IOC Tracker is the second main view. Use it for indicators you are investigating or want to keep watching.

### Submitting indicators

- Type a single value, or **paste any text**: an email, a report excerpt, a chat message. ThreatTracker refangs it (`hxxp`, `[.]`), detects each indicator and its type, drops private and reserved addresses, and shows a preview before anything is saved.
- Import from CSV or STIX 2.1, or click **Track** on any indicator in a dashboard story.
- Supported types:
  - IPv4 and IPv6 addresses
  - domains and URLs
  - email addresses
  - file hashes (MD5, SHA-1, SHA-256, SHA-512)
  - ASNs and crypto wallets
- Each indicator can have:
  - tags, notes and a case name
  - a re-check interval, from 1 hour to 30 days (default 24 hours)
  - a **share** setting (below)

### What you see for each indicator

| Panel | Contents |
|---|---|
| In your feeds | Every collected story that mentions it. This is checked locally and nothing leaves your machine. |
| Reputation and threat intel | One panel per enabled lookup source: verdict or score, tags, related malware or campaigns, first and last seen, and a link to the source's own page |
| Infrastructure | Registration data (RDAP), certificates and subdomains from certificate transparency, passive DNS where available, and open ports and hostnames for IPs |
| Breaches | For email addresses, breach history from Have I Been Pwned, if enabled |
| Web mentions | Results from your web-search integration |
| Discussion | Posts on Reddit, Hacker News, Bluesky, Mastodon or X that mention it |
| History | Every re-check, with changes highlighted, for example "now listed on ThreatFox" |
| Related indicators | IPs, subdomains and other indicators found in the results. Each has one-click **Track**; nothing is added automatically. |

The list view shows every tracked indicator with:
- "seen in N stories" and "flagged by N of M sources"
- when it was last checked
- a **changed** badge

You can filter, bulk re-check, archive, and export to CSV or STIX 2.1. Changes and new mentions also show in the **Tracked IOC hits** dashboard widget.

### Passive and private by design

Looking up an indicator tells the lookup service what you are investigating. Touching the indicator directly can tip off whoever runs it. So:
- **ThreatTracker never contacts the indicator itself.** It does not open URLs, ping or scan IPs, or query a domain's own name servers. It only asks the third-party services you have enabled, through the egress proxy.
- **Sharing is off by default.** An indicator with *share* off is only checked against your own feeds. You decide, per indicator or per bulk paste, which ones may be sent to lookup services.
- **DNS resolution is opt-in**, and it goes through a public DNS-over-HTTPS resolver.
- **urlscan.io is used for search only.** URLs are never submitted for scanning, because submitted scans can be public.
- **Every lookup source is disabled by default.** Each one shows its cost and has a daily cap.

### Lookup sources

Every source is off until you turn it on. Costs were checked on 2026-12-06 and change, so see each provider's pricing page.

| Source | Indicator types | What it adds | Cost |
|---|---|---|---|
| [abuse.ch](https://auth.abuse.ch/) ThreatFox, URLhaus, MalwareBazaar | IP, domain, URL, hash | Malware families, distribution URLs, sample info | Free with limits (free key, fair use) |
| [AlienVault OTX](https://otx.alienvault.com/api) | IP, domain, URL, hash, email | Pulses, related indicators, passive DNS | Free with limits |
| [GreyNoise Community](https://www.greynoise.io/pricing) | IP | Is it an internet scanner or a known benign service? | Free with limits (small weekly allowance) |
| [AbuseIPDB](https://www.abuseipdb.com/pricing) | IP | Abuse confidence score and reports | Free with limits, paid plans for more |
| [Shodan InternetDB](https://internetdb.shodan.io/) | IP | Open ports, hostnames, known CVEs | Free for non-commercial use, no key |
| [Shodan API](https://account.shodan.io/billing) | IP, domain | Full host details | Free with limits, then paid |
| [VirusTotal](https://docs.virustotal.com/reference/public-vs-premium-api) | IP, domain, URL, hash | Antivirus engine verdicts and relations | Free with limits (non-commercial) |
| [urlscan.io](https://urlscan.io/pricing/) | Domain, URL, IP, hash | Existing scans and screenshots (search only) | Free with limits, then paid |
| [crt.sh](https://crt.sh/) | Domain | Certificates and subdomains | Free |
| [RDAP](https://about.rdap.org/) | Domain, IP, ASN | Registration and network owner | Free with limits |
| [Have I Been Pwned](https://haveibeenpwned.com/Subscription) | Email | Breaches the address appears in | Paid |
| [Pulsedive](https://pulsedive.com/pricing) | IP, domain, URL | Risk score and linked threats | Free with limits, then paid |
| [Hybrid Analysis](https://www.hybrid-analysis.com/docs/api/v2) | Hash | Existing sandbox reports | Free with limits |

The web-search and discussion integrations from the dashboard also fill the Web mentions and Discussion panels.

## Data and retention

- Collected items, extracted data, accounts and the audit log are stored in PostgreSQL. Configuration is in the YAML file.
- Item retention is configurable from **1 week to 7 years** (default 1 year). Items that match your watchlist are kept.
- `make backup` writes a database dump; see [Backup, restore and upgrade](#backup-restore-and-upgrade).

## Testing

ThreatTracker tests whole behaviours rather than small units:

- **End-to-end tests** (Playwright against the real Docker Compose stack). They cover:
  - the whole user journey in one browser run (`make journey-e2e`: first-run setup with the token, a virtual passkey, sign out and in, a fixture feed, the CVE, IOC and actor counts of a small golden corpus, grouping modes, layout and theme that survive a reload, the item drawer, the mock integration's Test, the config file round trip and retention)
  - first-run setup and passkeys
  - each secrets provider
  - CVE enrichment (`make enrich-e2e`: NVD, EPSS and KEV fixtures; off by default, the key only to the official host, rate limits, back-off, the daily cap, the TTL, KEV removals and hostile answers, each proven to fail on a deliberately broken build)
  - adding sources and checking extracted results against a fixed set of feeds (`make sources-e2e` covers the scheduler, every connector, deduplication, sanitizing, the web API and the event stream against local fixtures, with each key check proven to fail on a deliberately broken build)
  - grouping modes
  - dashboard layout persistence
  - the UI ↔ config file round trip
  - integration and LLM caps
  - the IOC Tracker: bulk paste, local-only indicators making zero outbound calls, lookup change detection, and that the indicator's own host is never contacted
  - the lookup providers (`make ioc-providers-e2e`: all fifteen against fixtures, each key only to its own host, the result mapping, daily caps and per-minute limits, zero calls when off or not shared, hostile answers and the settings page, with key checks proven to fail on a deliberately broken build)
  - retention
- **Security tests** (`make security-check`, one isolated stack built from the real image). Each of the following has a negative proof, a deliberately broken variant on which the same check must fail: the proxy's IP filter (SSRF and DNS rebinding), the CSP header and the ZAP gate (including empty, foreign and no-evidence reports), web reaching the proxy, the internet, an external DNS name, the fixture DNS and the fixtures by address, a wide published port, container hardening (writable root, root, root with a group, Docker socket, privileged, and the suite's own failed count), secret scanning (a plain password, the bare source credential, a missing secret input, a scan of no files), the staging directory, the unknown-setting validation message and the Trivy gate. The host connect scan, the worker's direct-internet and direct-fixture probes, the other header values and the sealed/reference-only config forms have none. They cover:
  - SSRF attempts through the real worker and proxy, including DNS rebinding, redirects to private addresses and a config file that lists private targets in the egress allowlist
  - a host port scan, and egress checks per container
  - container hardening checks
  - secret handling checks
  - an OWASP ZAP baseline scan, a Trivy scan of the image, and a header check
- **Extraction accuracy:** a corpus of real advisories with hand-checked expected output, scored by precision and recall per IOC type.

## Roadmap

| Phase | Scope |
|---|---|
| 0 | Repository, CI, hardened image build and scanning |
| 1 | Compose topology, database, config file system, sign-in, secrets |
| 2 | Sources, scheduler, egress proxy, built-in connectors |
| 3 | Extraction, enrichment, grouping, retention |
| 4 | UI: tabs and grid, widgets, item detail, settings |
| 5 | Integrations, LLM providers, and the IOC Tracker with its lookup sources |
| 6 | End-to-end and security test suites, operator documentation |

Later ideas:
- Alerts on watchlist hits (Slack, email, push).
- More source types: HTML pages, Telegram, newsletters.
- Optional push ingestion.
- A Helm chart and other cloud packaging.
- Multiple users with roles.

## Contributing

The project is not yet accepting code contributions. Issues with bugs, ideas and feedback are welcome.

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's **private vulnerability reporting** for this repository (Security tab → *Report a vulnerability*).

## License

ThreatTracker is licensed under the [MIT License](LICENSE). You may use, copy, modify and distribute it, including commercially, as long as the copyright and license notice are kept. By contributing, you agree that your contributions are licensed under the same license.

**Sealed values.** `make init` creates the worker's X25519 keypair: the private key is `./secrets/worker_x25519.key` (mode 0600, delivered by `make unlock` to the worker only), the public key goes into the config as `secrets.sealing_public_key: x25519:…`. To seal a value yourself, pipe it in (never put it on the command line) and paste the output into the config:

```bash
printf '%s' "$VALUE" | go run ./cmd/threattracker secret seal    # prints sealed:v1:…
```

A value pasted in the UI is sealed the same way, after you re-enter your password or passkey, and the answer is only "set". The worker opens sealed values in memory and re-reads them when the config changes. `make rotate-key` creates a new keypair, seals every value again to it and replaces the private key. **It briefly stops the web UI**: a paste is written by the web container, which cannot share a lock with the host, so the rotation runs only while web is stopped. The command stops web, rotates, starts web again and runs the unlock for you (web and the worker come back with the new key); a paste attempted meanwhile fails with the UI unreachable and nothing is lost. If it cannot find out whether web is running (docker is missing, or `docker compose` or `docker inspect` fails) it refuses and changes nothing; it rotates without stopping anything only when the stack is verifiably down. Whatever interrupts it after web was stopped (Ctrl-C included), it starts web again before it lets go of the lock. Running `threattracker secret rotate-key` by hand is refused for the same reason. `make init`, `make rotate-key` and `make unlock` take the same lock (`./run/.unlock.lock`), so they wait for each other. If a rotation is interrupted, `make init` finishes it, or abandons it only when it can prove the staged key is not the config's; a staged key it cannot read is kept and reported, never deleted. `make unlock` refuses to run until it is settled.
