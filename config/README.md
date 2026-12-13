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
