PYTHON ?= python3
PROFILE ?= core
DATABASE_URL ?= sqlite:///.lab/lab.sqlite3
COMPOSE = docker compose --profile $(PROFILE)

.PHONY: corpus doctor lab-up lab-down seed scenario worker audit-verify metrics case verify verify-live evidence scanner-scan scanner-ingest policy-test release-check drift-check text-check test lint clean

doctor:
	@./scripts/preflight.sh $(PROFILE)

lab-up: doctor
	@mkdir -p artifacts
	@if [ "$(PROFILE)" = "security" ] || [ "$(PROFILE)" = "full" ]; then \
		docker compose --profile $(PROFILE) run --rm wazuh-certs; \
	fi
	@docker compose --profile $(PROFILE) up -d --build
	@if [ "$(PROFILE)" = "core" ] || [ "$(PROFILE)" = "security" ] || [ "$(PROFILE)" = "full" ]; then \
		attempt=0; until curl -fsS http://127.0.0.1:18080/realms/meridian >/dev/null; do \
			attempt=$$((attempt + 1)); if [ $$attempt -ge 45 ]; then echo "Keycloak did not become ready" >&2; exit 1; fi; sleep 2; \
		done; \
	fi

lab-down:
	@docker compose --profile $(PROFILE) down

seed:
	@if $(COMPOSE) ps -q control-plane 2>/dev/null | grep -q .; then \
		$(COMPOSE) exec -T control-plane python -m lab.cli seed; \
	else \
		LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli seed; \
	fi

scenario:
	@test -n "$(NAME)" || (echo "Usage: make scenario NAME=joiner-mover-leaver" && exit 2)
	@if docker compose --profile $(PROFILE) ps -q control-plane 2>/dev/null | grep -q .; then \
		docker compose --profile $(PROFILE) exec -T control-plane python -m lab.cli scenario $(NAME); \
	else \
		LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli scenario $(NAME); \
	fi

worker:
	@if $(COMPOSE) ps -q event-worker 2>/dev/null | grep -q .; then \
		$(COMPOSE) exec -T event-worker python -m lab.cli worker; \
	else \
		LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli worker; \
	fi

audit-verify:
	@if $(COMPOSE) ps -q control-plane 2>/dev/null | grep -q .; then \
		$(COMPOSE) exec -T control-plane python -m lab.cli audit-verify; \
	else \
		LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli audit-verify; \
	fi

metrics:
	@if $(COMPOSE) ps -q control-plane 2>/dev/null | grep -q .; then \
		$(COMPOSE) exec -T control-plane python -m lab.cli metrics; \
	else \
		LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli metrics; \
	fi

case:
	@test -n "$(CORRELATION)" || (echo "Usage: make case CORRELATION=endpoint-known-suspicious" && exit 2)
	@if $(COMPOSE) ps -q control-plane 2>/dev/null | grep -q .; then \
		$(COMPOSE) exec -T control-plane python -m lab.cli case $(CORRELATION); \
	else \
		LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli case $(CORRELATION); \
	fi


verify: text-check test policy-test
	@LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli verify

verify-live:
	@docker compose --profile $(PROFILE) ps
	@curl -kfs -u admin:SecretPassword https://127.0.0.1:15601/api/status >/dev/null # gitleaks:allow
	@curl -kfs -u admin:SecretPassword https://127.0.0.1:19200/_plugins/_security/health >/dev/null # gitleaks:allow
	@$(COMPOSE) exec -T control-plane python -c "from lab.db import Database; import os; db=Database(os.environ['LAB_DATABASE_URL']); db.init_schema(); count=db.query_one(\"SELECT COUNT(*) AS count FROM events WHERE source = 'wazuh' AND status = 'processed'\")[\"count\"]; print('processed Wazuh events:', count); raise SystemExit(0 if count else 1)"
	@docker compose --profile $(PROFILE) exec -T control-plane python -m lab.cli verify

evidence:
	@mkdir -p artifacts
	@if $(COMPOSE) ps -q control-plane 2>/dev/null | grep -q .; then \
		$(COMPOSE) exec -T control-plane python -m lab.cli evidence; \
	else \
		LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli evidence; \
	fi

scanner-scan:
	@mkdir -p artifacts/scans
	@docker compose --profile scanner run --rm syft python:3.12-slim -o cyclonedx-json > artifacts/scans/python-3.12-slim.sbom.json
	@docker compose --profile scanner run --rm scanner sbom:/artifacts/scans/python-3.12-slim.sbom.json -o json > artifacts/scans/python-3.12-slim.grype.json
	@docker compose --profile scanner run --rm syft version > artifacts/scans/scanner-versions.txt
	@docker compose --profile scanner run --rm scanner version >> artifacts/scans/scanner-versions.txt
	@echo "artifacts/scans/python-3.12-slim.sbom.json"
	@echo "artifacts/scans/python-3.12-slim.grype.json"

scanner-ingest:
	@test -n "$(SCAN_FILE)" || (echo "Usage: make scanner-ingest SCAN_FILE=artifacts/scans/python-3.12-slim.grype.json" && exit 2)
	@if $(COMPOSE) ps -q control-plane 2>/dev/null | grep -q .; then \
		$(COMPOSE) exec -T -e SCAN_FILE=/app/$(SCAN_FILE) control-plane python -m lab.cli scanner-ingest /app/$(SCAN_FILE); \
	else \
		LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli scanner-ingest $(SCAN_FILE); \
	fi

corpus:
	@$(PYTHON) -m lab.cli corpus $(if $(COUNT),--count $(COUNT),) $(if $(SEED),--seed $(SEED),) $(if $(MARKDOWN),--markdown,)

policy-test:
	@opa=$${LAB_OPA_BIN:-$$(command -v opa 2>/dev/null)}; \
	if [ -n "$$opa" ] && [ -x "$$opa" ]; then \
		"$$opa" check policies && "$$opa" test policies; \
	elif [ "$(REQUIRE_OPA)" = "1" ]; then \
		echo "REQUIRE_OPA=1 but no opa binary found" >&2; exit 1; \
	else \
		echo "OPA not installed; Rego unit tests and the Python/Rego parity test are skipped"; \
	fi

release-check: text-check
	@$(PYTHON) -m compileall -q lab tests
	@$(PYTHON) -m lab.cli audit-verify
	@if rg -n "uses:.*@(v[0-9]|main|master)" .github/workflows; then echo "unpinned GitHub Action reference found" >&2; exit 1; fi
	@echo "release checks: PASS"

text-check:
	@$(PYTHON) -c 'from pathlib import Path; import subprocess, sys; bad = (bytes.fromhex("e28093"), bytes.fromhex("e28094")); files = [Path(p.decode()) for p in subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0") if p]; hits = [str(p) for p in files if any(token in p.read_bytes() for token in bad)]; print("unicode dash found in: " + ", ".join(hits), file=sys.stderr) if hits else None; raise SystemExit(1 if hits else 0)'

drift-check:
	@LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli drift-check --paths compose.yaml Makefile pyproject.toml policies docs

test:
	@$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

lint:
	@$(PYTHON) -m compileall -q lab tests
	@if command -v ruff >/dev/null 2>&1; then ruff check lab tests; else echo "ruff not installed; compile check completed"; fi

clean:
	@rm -rf .lab artifacts reports/generated
