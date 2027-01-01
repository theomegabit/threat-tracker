# ThreatTracker — developer and operator entry points.
#
# Every target has a trailing "## " comment and `make help` lists those.
# `.SHELLFLAGS` is declared for GNU make 3.82+, but macOS ships 3.81, which
# ignores it. No recipe relies on those flags: every multi-command recipe
# either chains its commands with `&&` or sets `set -euo pipefail` itself, so
# a failure always fails the target on 3.81 and 4.x alike.

# backup and restore take their inputs as typed, so that FILE='$(shell ...)' or
# TT_BACKUP_DIR='$(...)' never runs. Make would expand a command-line variable
# when it exports it to the script: each one those scripts read is replaced by
# its unexpanded text (and still exported), and GNU make 4.4 must not copy the
# original into MAKEFLAGS. This comes first, before anything can expand a
# variable. Runs without backup or restore are left alone: other recipes paste
# values such as VERSION into shell text, where unexpanded text would run.
SCRIPT_INPUTS := FILE TMPDIR COMPOSE_FILE COMPOSE_PROJECT_NAME \
    TT_BACKUP_DIR TT_RESTORE_FILE TT_RESTORE_CONFIRM TT_UNLOCK_TIMEOUT \
    TT_CONFIG TT_CONFIG_DIR TT_CERTS_DIR TT_SECRETS_STORE TT_SECRETS_STAGE \
    TT_BIND_ADDR TT_PORT TT_KEYCHAIN_FILE TT_KEYCHAIN_TEST_OS TT_E2E_HARNESS
ifneq ($(filter backup restore,$(MAKECMDGOALS)),)
$(foreach v,$(SCRIPT_INPUTS),$(if $(filter command line,$(origin $v)),$(eval override $v := $$(value $v))$(eval export $v)))
MAKEOVERRIDES :=
endif

SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)
IMAGE ?= ghcr.io/theomegabit/threat-tracker

GO_BUILD := CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/threattracker ./cmd/threattracker

.PHONY: help web build lint image sbom scan noshell config-e2e compose-e2e \
        init up unlock down logs restart backup restore backup-e2e \
        config-validate config-show security-check require-compose \
        journey-e2e db-e2e config-versions-e2e secrets-e2e sealed-e2e keychain-e2e egress-e2e sources-e2e ui-e2e item-e2e rotate-key extract-corpus extract-e2e enrich-e2e grouping-e2e widgets-e2e integrations-e2e discussion-e2e websearch-e2e llm-e2e ioc-e2e ioc-providers-e2e ioc-view-e2e settings-e2e refdata rdap-bootstrap

help: ## Show this help
	@echo "ThreatTracker targets:"
	@echo
	@awk 'BEGIN { FS = ":.*?## " } /^[a-zA-Z0-9_.-]+:.*?## / { printf "  %-16s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

# ── Build ─────────────────────────────────────────────────────────────────

web: ## Build the front end into web/dist (needed before go build)
	cd web && npm ci && npm run build

build: web ## Build bin/threattracker with the web assets embedded
	mkdir -p bin && $(GO_BUILD)

lint: ## Run Go and front-end linters and the TypeScript type check
	golangci-lint run ./... && \
	cd web && npm run lint && \
	npm run typecheck

image: ## Build the container image, tagged with the current version
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .

sbom: ## Write an SPDX JSON SBOM for the image to sbom.spdx.json
	syft $(IMAGE):$(VERSION) -o spdx-json=sbom.spdx.json

scan: ## Fail on CRITICAL/HIGH image vulnerabilities that have a fix
	trivy image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed $(IMAGE):$(VERSION)

# "No shell" is only proved by the *right* failure: docker missing, the image
# missing, or a successful `sh -c true` must all fail this target rather than
# look like a pass.
noshell: ## Succeed only if the image has no shell
	@set -u; \
	image="$(IMAGE):$(VERSION)"; \
	if ! command -v docker >/dev/null 2>&1; then \
		echo "noshell: error: docker is not on PATH; cannot test $$image" >&2; \
		exit 1; \
	fi; \
	if ! docker image inspect "$$image" >/dev/null 2>&1; then \
		echo "noshell: error: image $$image not found, run make image first" >&2; \
		exit 1; \
	fi; \
	out=$$(mktemp) || exit 1; \
	trap 'rm -f "$$out"' EXIT INT TERM; \
	rc=0; \
	docker run --rm --entrypoint sh "$$image" -c true >"$$out" 2>&1 || rc=$$?; \
	if [ "$$rc" -eq 0 ]; then \
		echo "failed: image $$image has a shell" >&2; \
		exit 1; \
	fi; \
	if [ "$$rc" -eq 126 ] || [ "$$rc" -eq 127 ] || \
	   grep -qiE 'executable file not found|no such file or directory' "$$out"; then \
		echo "ok: image has no shell"; \
		exit 0; \
	fi; \
	echo "noshell: error: could not tell whether $$image has a shell (docker exited $$rc):" >&2; \
	sed 's/^/  /' "$$out" >&2; \
	exit 1

# ── Operations ────────────────────────────────────────────────────────────

init: ## Choose where secrets live and create the startup secrets
	./scripts/init.sh

up: require-compose ## Start the stack: build, unlock (deliver secrets), wait until loaded
	@set -euo pipefail; \
	if ! bind=$$(./scripts/read-bind.sh); then \
		echo "up: scripts/read-bind.sh failed; not starting the stack" >&2; \
		exit 1; \
	fi; \
	set -- $$bind; \
	if [ "$$#" -ne 2 ]; then \
		printf 'up: scripts/read-bind.sh returned an unusable "ADDR PORT": %s\n' "$$bind" >&2; \
		exit 1; \
	fi; \
	addr=$$1; port=$$2; \
	if [ -z "$$addr" ] || [ -z "$$port" ]; then \
		printf 'up: scripts/read-bind.sh returned an empty address or port (addr=%s port=%s)\n' "$$addr" "$$port" >&2; \
		exit 1; \
	fi; \
	if [ "$$addr" = "0.0.0.0" ]; then \
		printf '\n!!! WARNING: server.bind_addr is 0.0.0.0.\n!!! The UI will listen on every interface, not just this Mac.\n!!! Set server.bind_addr to 127.0.0.1 or a VPN address in\n!!! config/threattracker.yaml unless that is what you want.\n\n' >&2; \
	fi; \
	mkdir -p certs; \
	export TT_BIND_ADDR="$$addr" TT_PORT="$$port"; \
	echo "Publishing on $$addr:$$port"; \
	docker compose build; \
	./scripts/unlock.sh

rotate-key: ## Replace the value sealing key and re-seal every sealed value (stops web briefly, then unlocks)
	./scripts/rotate-key.sh

unlock: require-compose ## Deliver startup secrets again (after a restart left a service locked)
	./scripts/unlock.sh

# compose.yaml cannot be parsed without the published address and port, so the
# plain compose commands take them from the config file, as `make up` does.
COMPOSE = bind=$$(./scripts/read-bind.sh) && set -- $$bind && [ "$$\#" -eq 2 ] && TT_BIND_ADDR="$$1" TT_PORT="$$2" docker compose

down: require-compose ## Stop the stack
	$(COMPOSE) down

logs: require-compose ## Follow service logs
	$(COMPOSE) logs --follow --tail=200

restart: require-compose ## Restart the containers (they come back locked: run make unlock)
	$(COMPOSE) restart

backup: require-compose ## Dump the database to ./backups (sensitive; see README, Backup and restore)
	@./scripts/backup.sh

# FILE must reach the script as typed, also when it comes from the environment:
# do not export it, and pass its unexpanded text instead.
unexport FILE
restore: export TT_RESTORE_FILE = $(value FILE)
restore: require-compose ## Replace the stored data with a dump: make restore FILE=backups/<name>.dump
	@./scripts/restore.sh "$$TT_RESTORE_FILE"

# The host CLI does not compile without web/dist (web/embed.go); the web role
# refuses to start on this placeholder.
web-placeholder:
	@[ -e web/dist ] || { mkdir -p web/dist && : >web/dist/placeholder; }

config-validate: web-placeholder ## Check config/threattracker.yaml
	@if [ -x bin/threattracker ]; then exec bin/threattracker config validate; fi; \
	exec go run ./cmd/threattracker config validate

config-show: web-placeholder ## Print the effective config, secrets as references
	@if [ -x bin/threattracker ]; then exec bin/threattracker config show; fi; \
	exec go run ./cmd/threattracker config show

config-e2e: ## Exercise the config file end-to-end contract
	./scripts/config-e2e.sh

keychain-e2e: ## Prove the macOS Keychain provider end to end (macOS only; uses a throwaway keychain)
	./scripts/keychain-e2e.sh

compose-e2e: ## Prove the hardened Compose topology end to end
	./scripts/compose-e2e.sh

security-check: ## Prove the security design on one isolated stack: exposure, container hardening, SSRF, secrets at rest, headers, a ZAP baseline scan and a Trivy scan, with broken variants for the checks listed in the script header (Docker, internet only to pull pinned images)
	./scripts/security-check.sh

journey-e2e: ## Walk the user path in a real browser: setup, passkey, a fixture feed, golden counts, grouping, layout, drawer, mock integration, config round trip, retention
	./scripts/journey-e2e.sh

backup-e2e: ## Prove backup and restore: a seeded stack is backed up and restored into a fresh one, counts match, and failures leave nothing behind
	./scripts/backup-e2e.sh

# ── Helpers ───────────────────────────────────────────────────────────────

require-compose:
	@if [ ! -f compose.yaml ]; then \
		echo "compose.yaml arrives in P1 (compose card)" >&2; \
		exit 1; \
	fi

# ── Tests ─────────────────────────────────────────────────────────────────

db-e2e: ## Prove migrations and role grants end to end against postgres:17-alpine
	./scripts/db-e2e.sh

config-versions-e2e: ## Prove config change audit writes and outage recovery
	./scripts/config-versions-e2e.sh

secrets-e2e: ## Prove startup secret delivery, unlock-and-delete and the locked state
	./scripts/secrets-e2e.sh

sealed-e2e: ## Prove sealed values: keypair, seal, worker resolution, paste API, rotation
	./scripts/sealed-e2e.sh

egress-e2e: ## Prove the egress proxy and the worker HTTP client: SSRF guards, allowlist, private-endpoint exception
	./scripts/egress-e2e.sh

sources-e2e: ## Prove sources end to end: scheduler, connectors, dedupe, sanitizing, web API and event stream
	./scripts/sources-e2e.sh

ui-e2e: ## Prove the UI shell in a real browser: theme, tabs, grid, sync with the config file, presets, refusals, strict CSP
	./scripts/ui-e2e.sh

item-e2e: ## Prove the item detail view in a real browser: API, drawer and page, collapsed IOC line, copy, CSV and STIX export, marks, refusals, CSP
	./scripts/item-e2e.sh

extract-corpus: ## Run the extractor over the golden corpus; print precision and recall per IOC type (fails below 0.9 for ipv4/ipv6, hashes, domain, CVE)
	go run ./cmd/extract-corpus

extract-e2e: ## Prove extraction end to end: link tables, idempotency, backfill, filters, caps, no runtime reference data, the refdata review tool
	./scripts/extract-e2e.sh

enrich-e2e: ## Prove CVE enrichment end to end against fixtures: NVD/EPSS/KEV values, off by default, key only to the official host, pacing, back-off, daily cap, TTL, hostile answers
	./scripts/enrich-e2e.sh

grouping-e2e: ## Prove grouping modes, watchlist hits and the retention job end to end: clusters, overrides, hidden items, config changes, deletes, kept hits, audit retention, a 10,000-item timing
	./scripts/grouping-e2e.sh

integrations-e2e: ## Prove the integration framework in a real browser: toggle, fields, save, Test via the worker, daily caps, zero calls when off, refusals, CSP
	./scripts/integrations-e2e.sh

discussion-e2e: ## Prove the discussion integrations end to end: five platforms store posts, item detail and widgets show them, caps, token reuse, credentials only to their host, hostile answers, zero calls when off, CSP
	./scripts/discussion-e2e.sh

websearch-e2e: ## Prove web search end to end: four providers store results, the item page shows them, caps, keys only to their host, no key in logs or the database, redirects refused, hostile answers, zero calls when off, CSP
	./scripts/websearch-e2e.sh

llm-e2e: ## Prove the AI/LLM providers and features end to end: a fixture for the four APIs and a compatible server, marked output, budgets and caps, injection, keys, the private-endpoint guard, zero calls when off
	./scripts/llm-e2e.sh

ioc-e2e: ## Prove the IOC Tracker backend on the real stack: preview, submit, import and export, feed-mention hits, share-off zero calls, re-check changes, caps, roles, audit
	./scripts/ioc-e2e.sh

ioc-providers-e2e: ## Prove the IOC lookup providers: fifteen fake providers, keys only to their host, result mapping, caps and per-minute limits, zero calls when off or not shared, hostile answers, settings page, CSP
	./scripts/ioc-providers-e2e.sh

ioc-view-e2e: ## Prove the IOC Tracker view in a real browser: submit, list, detail panels, hits widget, Track from item detail, import and export, no indicator links, CSP
	./scripts/ioc-view-e2e.sh

postgres-upgrade-e2e: ## Prove a database from the previous postgres base opens on the current image
	./scripts/postgres-upgrade-e2e.sh

settings-e2e: ## Prove the settings pages in a real browser: each setting saves to the file, survives a reload, takes effect, is audited; hand edits show; refusals, audit page, config-file page, CSP
	./scripts/settings-e2e.sh

widgets-e2e: ## Prove the widget catalog in a real browser: numbers equal SQL, filters, grouping override, timeline clicks, live refresh, empty states, refusals, presets, 10,000-item timings
	./scripts/widgets-e2e.sh

refdata: ## Release only: rebuild the bundled reference data snapshot from upstream (needs the internet), print the review report for the PR; fails on a canary, shape or shrink failure
	go run ./cmd/gen-refdata

rdap-bootstrap: ## Refresh the embedded IANA RDAP bootstrap files (needs the internet); review the diff
	set -euo pipefail; \
	for f in dns ipv4 ipv6 asn; do \
		curl --fail --silent --show-error --proto '=https' --max-time 60 -o internal/ioctrack/rdapdata/$$f.json.new https://data.iana.org/rdap/$$f.json; \
		python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["services"]' internal/ioctrack/rdapdata/$$f.json.new; \
		mv internal/ioctrack/rdapdata/$$f.json.new internal/ioctrack/rdapdata/$$f.json; \
	done

.PHONY: auth-e2e breached-verify breached-rebuild postgres-upgrade-e2e

auth-e2e: ## Prove setup, passkeys, sessions, CSRF and HTTPS headers
	./scripts/auth-e2e.sh

breached-verify: ## Verify the bundled SecLists passwords offline
	./scripts/breached-verify.sh

breached-rebuild: ## Download pinned upstream and reproduce the SecLists bundle
	./scripts/breached-rebuild.sh
