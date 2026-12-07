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
- `keychain://threattracker/item-name`
- `aws-sm://threattracker/item#json_key`
- `sealed:v1:BASE64…` (from `threattracker secret seal`)
- `file:///run/secrets/name`
