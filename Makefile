PYTHON ?= python3
PROFILE ?= core
DATABASE_URL ?= sqlite:///.lab/lab.sqlite3
COMPOSE = docker compose --profile $(PROFILE)

.PHONY: doctor lab-up lab-down seed scenario verify verify-live evidence sigma-qa scanner-scan drift-check test lint clean

doctor:
	@./scripts/preflight.sh $(PROFILE)

lab-up: doctor
	@mkdir -p artifacts
	@if [ "$(PROFILE)" = "security" ] || [ "$(PROFILE)" = "sigma-qa" ] || [ "$(PROFILE)" = "full" ]; then \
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

verify: test sigma-qa
	@LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli verify

verify-live:
	@docker compose --profile $(PROFILE) ps
	@curl -kfs -u admin:SecretPassword https://127.0.0.1:15601/api/status >/dev/null # gitleaks:allow
	@curl -kfs -u admin:SecretPassword https://127.0.0.1:19200/_plugins/_security/health >/dev/null # gitleaks:allow
	@docker compose --profile $(PROFILE) exec -T control-plane python -m lab.cli verify

evidence:
	@mkdir -p artifacts
	@if $(COMPOSE) ps -q control-plane 2>/dev/null | grep -q .; then \
		$(COMPOSE) exec -T control-plane python -m lab.cli evidence; \
	else \
		LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli evidence; \
	fi

sigma-qa:
	@$(PYTHON) -m lab.cli sigma-qa

scanner-scan:
	@mkdir -p artifacts/scans
	@docker compose --profile scanner run --rm syft python:3.12-slim -o cyclonedx-json > artifacts/scans/python-3.12-slim.sbom.json
	@docker compose --profile scanner run --rm scanner sbom:/artifacts/scans/python-3.12-slim.sbom.json -o json > artifacts/scans/python-3.12-slim.grype.json
	@docker compose --profile scanner run --rm syft version > artifacts/scans/scanner-versions.txt
	@docker compose --profile scanner run --rm scanner version >> artifacts/scans/scanner-versions.txt
	@echo "artifacts/scans/python-3.12-slim.sbom.json"
	@echo "artifacts/scans/python-3.12-slim.grype.json"

drift-check:
	@LAB_DATABASE_URL='$(DATABASE_URL)' $(PYTHON) -m lab.cli drift-check --paths compose.yaml Makefile pyproject.toml rules docs

test:
	@$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

lint:
	@$(PYTHON) -m compileall -q lab tests
	@if command -v ruff >/dev/null 2>&1; then ruff check lab tests; else echo "ruff not installed; compile check completed"; fi

clean:
	@rm -rf .lab artifacts reports/generated
