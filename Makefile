# ------------------------------------------------------------------------------
# OraDBA - Oracle Database Infrastructure and Security, 5630 Muri, Switzerland
# ------------------------------------------------------------------------------
# Name.......: Makefile
# Author.....: Stefan Oehrli (oes) stefan.oehrli@oradba.ch
# Editor.....: Stefan Oehrli
# Date.......: 2026.05.28
# Version....: 1.0.0
# Purpose....: Makefile for ora-db-audit
# Notes......: Config via environment overrides. Use 'make help' for targets.
# Reference..: https://github.com/oehrlis/ora-db-audit
# License....: Apache License Version 2.0, January 2004 as shown
#              at http://www.apache.org/licenses/
# ------------------------------------------------------------------------------

SHELL        := /bin/bash
.SHELLFLAGS  := -eu -o pipefail -c
.DEFAULT_GOAL := help
MAKEFLAGS    += --no-builtin-rules
.SUFFIXES:

PATH := /opt/homebrew/bin:/usr/local/bin:$(PATH)
export PATH

# -- Project -------------------------------------------------------------------
PROJECT_NAME := ora-db-audit
VERSION      := $(shell cat VERSION 2>/dev/null || echo "0.0.0")

# -- Directories ---------------------------------------------------------------
BIN_DIR    := bin
SQL_DIR    := sql
TOOLS_DIR  := tools
DOCS_DIR   := docs
TESTS_DIR  := tests
SCRIPTS_DIR := scripts
DIST_DIR   := dist

# -- Colors --------------------------------------------------------------------
COLOR_RESET  := \033[0m
COLOR_BOLD   := \033[1m
COLOR_GREEN  := \033[32m
COLOR_YELLOW := \033[33m
COLOR_BLUE   := \033[34m
COLOR_RED    := \033[31m

# -- Tool detection ------------------------------------------------------------
SHELLCHECK   := $(shell PATH="$(PATH)" command -v shellcheck 2>/dev/null)
MARKDOWNLINT := $(shell PATH="$(PATH)" command -v markdownlint 2>/dev/null || \
                         PATH="$(PATH)" command -v markdownlint-cli 2>/dev/null)
YAMLLINT     := $(shell PATH="$(PATH)" command -v yamllint 2>/dev/null)
PANDOC       := $(shell PATH="$(PATH)" command -v pandoc 2>/dev/null)
BATS         := $(shell PATH="$(PATH)" command -v bats 2>/dev/null)
PYTHON       := $(shell PATH="$(PATH)" command -v python3 2>/dev/null || \
                         PATH="$(PATH)" command -v python 2>/dev/null)
PYTEST       := $(shell PATH="$(PATH)" command -v pytest 2>/dev/null || \
                    { test -n "$(PYTHON)" && $(PYTHON) -m pytest --version >/dev/null 2>&1 && \
                      echo "$(PYTHON) -m pytest"; })
GIT          := $(shell PATH="$(PATH)" command -v git 2>/dev/null)

# -- Report conversion ---------------------------------------------------------
BUNDLE   ?=
MD       ?=
CSS_FILE ?= $(DOCS_DIR)/report.css

# -- Scripts -------------------------------------------------------------------
BUMP_SCRIPT := $(SCRIPTS_DIR)/bump_version.sh

# ==============================================================================
# Help
# ==============================================================================

.PHONY: help
help: ## Show this help message
	@echo -e "$(COLOR_BOLD)$(PROJECT_NAME) Makefile$(COLOR_RESET)"
	@echo "Version: $(VERSION)"
	@echo ""
	@echo "Release workflow:"
	@echo "  Patch : make release                  # bump patch -> commit -> tag"
	@echo "  Minor : make version-bump-minor && make tag"
	@echo "  Major : make version-bump-major && make tag"
	@echo "  After : git push origin main && git push origin v<VERSION>"
	@echo ""
	@echo -e "$(COLOR_BOLD)Lint:$(COLOR_RESET)"
	@grep -E '^lint[a-zA-Z_-]*:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  $(COLOR_GREEN)%-24s$(COLOR_RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo -e "$(COLOR_BOLD)Test:$(COLOR_RESET)"
	@grep -E '^test[a-zA-Z_-]*:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  $(COLOR_GREEN)%-24s$(COLOR_RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo -e "$(COLOR_BOLD)Report:$(COLOR_RESET)"
	@grep -E '^to-[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  $(COLOR_GREEN)%-24s$(COLOR_RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo -e "$(COLOR_BOLD)Build and Distribution:$(COLOR_RESET)"
	@grep -E '^(build|dist)[a-zA-Z_-]*:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  $(COLOR_GREEN)%-24s$(COLOR_RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo -e "$(COLOR_BOLD)Cleanup:$(COLOR_RESET)"
	@grep -E '^clean[a-zA-Z_-]*:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  $(COLOR_GREEN)%-24s$(COLOR_RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo -e "$(COLOR_BOLD)Version Management:$(COLOR_RESET)"
	@grep -E '^(version|check-version)[a-zA-Z_-]*:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  $(COLOR_GREEN)%-24s$(COLOR_RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo -e "$(COLOR_BOLD)Release Management:$(COLOR_RESET)"
	@grep -E '^(tag|release):.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  $(COLOR_GREEN)%-24s$(COLOR_RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo -e "$(COLOR_BOLD)Info:$(COLOR_RESET)"
	@grep -E '^status:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  $(COLOR_GREEN)%-24s$(COLOR_RESET) %s\n", $$1, $$2}'

# ==============================================================================
# Lint
# ==============================================================================

.PHONY: lint
lint: lint-shell lint-markdown ## Run all lint checks

PY36_IMAGE ?= python:3.6-slim

.PHONY: lint-py36
lint-py36: ## Compile + import tools/*.py on Python 3.6 (docker, $(PY36_IMAGE))
	@command -v docker >/dev/null 2>&1 || { \
		echo "Error: docker not found - lint-py36 needs it for $(PY36_IMAGE)"; exit 1; }
	@docker run --rm -v "$(CURDIR):/src:ro" -w /src -e PYTHONDONTWRITEBYTECODE=1 \
		$(PY36_IMAGE) python scripts/check_py36.py tools

.PHONY: lint-shell
lint-shell: ## Lint shell scripts with shellcheck
	@if [[ -z "$(SHELLCHECK)" ]]; then \
		echo "Error: shellcheck not found (install: brew install shellcheck)"; \
		exit 1; \
	fi
	@find "$(BIN_DIR)" "$(SCRIPTS_DIR)" -type f -name "*.sh" -print0 | \
		xargs -0 "$(SHELLCHECK)" -x -S warning

.PHONY: lint-markdown
lint-markdown: ## Lint markdown files with markdownlint
	@if [[ -z "$(MARKDOWNLINT)" ]]; then \
		echo "Error: markdownlint not found (install: npm install -g markdownlint-cli)"; \
		exit 1; \
	fi
	@find . -type f -name "*.md" \
		-not -path "./.git/*" \
		-not -path "./node_modules/*" \
		-not -path "./workspace/*" -print0 | \
		xargs -0 "$(MARKDOWNLINT)"

.PHONY: lint-yaml
lint-yaml: ## Lint YAML files with yamllint
	@if [[ -z "$(YAMLLINT)" ]]; then \
		echo "Error: yamllint not found (install: pip install yamllint)"; \
		exit 1; \
	fi
	@find . -type f \( -name "*.yml" -o -name "*.yaml" \) \
		-not -path "./.git/*" \
		-not -path "./node_modules/*" -print0 | \
		xargs -0 "$(YAMLLINT)"

# ==============================================================================
# Test
# ==============================================================================

.PHONY: test
test: test-bats test-pytest ## Run all tests (bats + pytest)

.PHONY: test-bats
test-bats: ## Run bats shell tests (requires bats-core)
	@if [[ -z "$(BATS)" ]]; then \
		echo "Error: bats not found (install: brew install bats-core)"; \
		exit 1; \
	fi
	"$(BATS)" "$(TESTS_DIR)/bats/"

.PHONY: test-pytest
test-pytest: ## Run Python tests with pytest
	@if [[ -z "$(PYTHON)" ]]; then \
		echo "Error: python3 not found (install: brew install python3)"; \
		exit 1; \
	fi
	@if "$(PYTHON)" -m pytest --version >/dev/null 2>&1; then \
		"$(PYTHON)" -m pytest "$(TESTS_DIR)/python/" -v; \
	elif command -v uv >/dev/null 2>&1; then \
		echo "Note: pytest not installed for $(PYTHON) - running it through uv"; \
		uv run --no-project --python "$(PYTHON)" --with pytest \
			python -m pytest "$(TESTS_DIR)/python/" -v; \
	else \
		echo "Error: pytest not found (install: pip install pytest, or install uv)"; \
		exit 1; \
	fi

# ==============================================================================
# Build and Distribution
# ==============================================================================

DIST_PACK_NAME    := $(PROJECT_NAME)-$(VERSION)
DIST_PACK_TARBALL := $(DIST_DIR)/$(DIST_PACK_NAME).tar.gz
DIST_PACK_B64     := $(DIST_PACK_TARBALL).b64

.PHONY: dist
dist: ## Build ora-db-audit-<VERSION>.tar.gz + .tar.gz.b64 for deployment
	@mkdir -p "$(DIST_DIR)"
	@stage="$$(mktemp -d -t ora_db_audit.XXXXXX)/$(DIST_PACK_NAME)"; \
	mkdir -p "$$stage/$(BIN_DIR)" "$$stage/$(TOOLS_DIR)" "$$stage/$(SQL_DIR)" \
	         "$$stage/$(SQL_DIR)/standalone" "$$stage/$(DOCS_DIR)/use-cases"; \
	cp "$(BIN_DIR)/ora-db-audit.sh"            "$$stage/$(BIN_DIR)/"; \
	chmod +x "$$stage/$(BIN_DIR)/ora-db-audit.sh"; \
	printf '#!/usr/bin/env bash\nexec "$$(cd "$$(dirname "$${BASH_SOURCE[0]}")" && pwd)/bin/ora-db-audit.sh" "$$@"\n' \
		> "$$stage/ora-db-audit"; \
	chmod +x "$$stage/ora-db-audit"; \
	cp $(SQL_DIR)/*.sql                        "$$stage/$(SQL_DIR)/"; \
	cp $(SQL_DIR)/standalone/*.sql             "$$stage/$(SQL_DIR)/standalone/"; \
	cp $(SQL_DIR)/standalone/*.md              "$$stage/$(SQL_DIR)/standalone/" 2>/dev/null || true; \
	cp $(TOOLS_DIR)/*.py                       "$$stage/$(TOOLS_DIR)/"; \
	chmod 0644 "$$stage/$(TOOLS_DIR)/"*.py; \
	cp $(DOCS_DIR)/*.md                        "$$stage/$(DOCS_DIR)/" 2>/dev/null || true; \
	cp $(DOCS_DIR)/*.css                       "$$stage/$(DOCS_DIR)/" 2>/dev/null || true; \
	cp $(DOCS_DIR)/use-cases/*.md              "$$stage/$(DOCS_DIR)/use-cases/" 2>/dev/null || true; \
	cp README.md LICENSE DISCLAIMER.md CHANGELOG.md "$$stage/"; \
	printf '%s\n' "$(VERSION)"                 > "$$stage/VERSION"; \
	printf '{"pack_name":"%s","version":"%s","built_at":"%s","entrypoint":"bin/ora-db-audit.sh"}\n' \
		"$(DIST_PACK_NAME)" "$(VERSION)" \
		"$$(date -u '+%Y-%m-%dT%H:%M:%SZ')" > "$$stage/dist_manifest.json"; \
	tar -C "$$(dirname "$$stage")" -czf "$(DIST_PACK_TARBALL)" "$(DIST_PACK_NAME)"; \
	rm -rf "$$(dirname "$$stage")"; \
	base64 "$(DIST_PACK_TARBALL)" > "$(DIST_PACK_B64)"; \
	echo "Built $(DIST_PACK_TARBALL)"; \
	echo "Built $(DIST_PACK_B64)  (email-safe base64 encoded copy)"; \
	echo "  layout: $(DIST_PACK_NAME)/{bin/, sql/*.sql, tools/*.py, docs/, README.md, CHANGELOG.md}"; \
	echo "  entrypoint: ./bin/ora-db-audit.sh --help  (or ./ora-db-audit --help)"

.PHONY: dist-verify
dist-verify: ## Verify the built distribution tarball and .b64
	@if [[ ! -f "$(DIST_PACK_TARBALL)" ]]; then \
		echo "ERROR: $(DIST_PACK_TARBALL) not found - run 'make dist' first" >&2; \
		exit 1; \
	fi
	@echo "tarball: $(DIST_PACK_TARBALL)"
	@tar -tzf "$(DIST_PACK_TARBALL)" | sort
	@for f in bin/ora-db-audit.sh ora-db-audit tools/audit_report.py tools/anonymize_bundle.py tools/export_siem.py README.md CHANGELOG.md sql/23-blind-spot-pdb.sql sql/24-blind-spot-cdb.sql sql/25-policy-effectiveness.sql sql/26-policy-effectiveness-cdb.sql sql/27-noise-signatures.sql sql/standalone/blind-spot-pdb.sql sql/standalone/blind-spot-cdb.sql sql/standalone/README.md; do \
		if ! tar -tzf "$(DIST_PACK_TARBALL)" | grep -q "$(DIST_PACK_NAME)/$$f$$"; then \
			echo "ERROR: $$f missing from tarball" >&2; \
			exit 1; \
		fi; \
	done; \
	echo "All required files present in tarball"
	@if [[ ! -f "$(DIST_PACK_B64)" ]]; then \
		echo "ERROR: $(DIST_PACK_B64) not found - run 'make dist' first" >&2; \
		exit 1; \
	fi
	@echo "base64: $(DIST_PACK_B64) ($$(wc -c < "$(DIST_PACK_B64)") bytes)"

# ==============================================================================
# Cleanup
# ==============================================================================

.PHONY: clean
clean: ## Remove build artefacts and temporary files (safe, no confirmation)
	@find . -type d -name "__pycache__" -not -path "./.git/*" -exec rm -rf {} + 2>/dev/null || true
	@find . -type f -name "*.pyc" -not -path "./.git/*" -delete 2>/dev/null || true
	@find . -type f -name "*.tmp" -not -path "./.git/*" -delete 2>/dev/null || true
	@rm -rf "$(DIST_DIR)" 2>/dev/null || true
	@rm -f "$(TESTS_DIR)/fixtures/sample_bundle.tar.gz" 2>/dev/null || true
	@echo "Clean complete"

# ==============================================================================
# Version Management
# ==============================================================================

.PHONY: version
version: ## Show current version from VERSION file
	@echo "$(VERSION)"

.PHONY: check-version
check-version: ## Validate semantic version format in VERSION file
	@grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$$' VERSION \
		&& echo "Version is valid: $(VERSION)" \
		|| (echo "Invalid version format in VERSION"; exit 1)

.PHONY: version-bump-patch
version-bump-patch: ## Bump patch (0.0.X), update CHANGELOG, commit
	@"$(BUMP_SCRIPT)" patch; \
	version="$$(cat VERSION)"; \
	$(GIT) add VERSION CHANGELOG.md; \
	$(GIT) commit -m "chore: bump version to v$$version"; \
	echo "Bumped and committed: v$$version"; \
	echo "  Next: make tag"

.PHONY: version-bump-minor
version-bump-minor: ## Bump minor (0.X.0), update CHANGELOG, commit
	@"$(BUMP_SCRIPT)" minor; \
	version="$$(cat VERSION)"; \
	$(GIT) add VERSION CHANGELOG.md; \
	$(GIT) commit -m "chore: bump version to v$$version"; \
	echo "Bumped and committed: v$$version"; \
	echo "  Next: make tag"

.PHONY: version-bump-major
version-bump-major: ## Bump major (X.0.0), update CHANGELOG, commit
	@"$(BUMP_SCRIPT)" major; \
	version="$$(cat VERSION)"; \
	$(GIT) add VERSION CHANGELOG.md; \
	$(GIT) commit -m "chore: bump version to v$$version"; \
	echo "Bumped and committed: v$$version"; \
	echo "  Next: make tag"

# ==============================================================================
# Release Management
# ==============================================================================

.PHONY: tag
tag: ## Create git tag from VERSION (guards: clean tree + VERSION committed)
	@if [[ -z "$(GIT)" ]]; then echo "Error: git not found in PATH"; exit 1; fi; \
	version="$$(cat VERSION)"; \
	tag="v$$version"; \
	if ! $(GIT) diff --quiet HEAD 2>/dev/null; then \
		echo "Working tree is dirty - commit all changes before tagging:"; \
		$(GIT) status -sb; \
		exit 1; \
	fi; \
	committed="$$($(GIT) show HEAD:VERSION 2>/dev/null | tr -d '[:space:]')"; \
	if [[ "$$committed" != "$$version" ]]; then \
		echo "VERSION ($$version) not yet committed (HEAD has: $$committed)"; \
		echo "  Run: git add VERSION CHANGELOG.md && git commit -m 'chore: bump version to v$$version'"; \
		exit 1; \
	fi; \
	if $(GIT) rev-parse "$$tag" >/dev/null 2>&1; then \
		echo "Tag $$tag already exists"; \
		exit 1; \
	fi; \
	$(GIT) tag -a "$$tag" -m "Release $$tag"; \
	echo "Created tag $$tag"; \
	echo ""; \
	echo "  Push manually:"; \
	echo "    git push origin main"; \
	echo "    git push origin $$tag"

.PHONY: release
release: ## Full patch release: bump patch -> commit -> tag
	@echo "Starting patch release..."
	@$(MAKE) --no-print-directory version-bump-patch
	@$(MAKE) --no-print-directory tag
	@version="$$(cat VERSION)"; \
	echo "Release v$$version complete!"; \
	echo ""; \
	echo "  Push manually:"; \
	echo "    git push origin main"; \
	echo "    git push origin v$$version"

# ==============================================================================
# Info
# ==============================================================================

.PHONY: status
status: ## Show git status and current version
	@echo -e "$(COLOR_BOLD)Project status$(COLOR_RESET)"
	@echo "Version: $(VERSION)"
	@if [[ -n "$(GIT)" ]]; then \
		echo ""; \
		$(GIT) status -sb; \
	fi

# ==============================================================================
# Report
# ==============================================================================

.PHONY: to-html
to-html: ## Convert audit_report.md to HTML  (BUNDLE=<dir>  or  MD=<file.md>)
	@if [[ -n "$(BUNDLE)" ]]; then \
		mdfile="$(BUNDLE)/audit_report.md"; \
	elif [[ -n "$(MD)" ]]; then \
		mdfile="$(MD)"; \
	else \
		echo -e "$(COLOR_BOLD)Usage:$(COLOR_RESET)"; \
		echo "  make to-html BUNDLE=<bundle-dir>"; \
		echo "  make to-html MD=<path/to/report.md>"; \
		echo ""; \
		echo "Examples:"; \
		echo "  make to-html BUNDLE=workspace/ora-db-audit_mydb_20260528_120000"; \
		echo "  make to-html MD=workspace/ora-db-audit_mydb_20260528_120000/audit_report.md"; \
		echo ""; \
		echo "Output: <report>.html written next to the source .md file."; \
		echo "Requires pandoc (brew install pandoc) or pip install markdown as fallback."; \
		exit 1; \
	fi; \
	if [[ ! -f "$$mdfile" ]]; then \
		echo -e "$(COLOR_RED)Error:$(COLOR_RESET) not found: $$mdfile"; \
		exit 1; \
	fi; \
	outfile="$${mdfile%.md}.html"; \
	title="$$(grep -m1 '^# ' "$$mdfile" | sed 's/^# //')"; \
	title="$${title:-Oracle Audit Report}"; \
	if [[ -n "$(PANDOC)" ]]; then \
		css_arg=""; \
		[[ -f "$(CSS_FILE)" ]] && css_arg="--css $(CSS_FILE)"; \
		"$(PANDOC)" "$$mdfile" \
			--standalone --embed-resources \
			$$css_arg \
			--metadata title="$$title" \
			--toc --toc-depth=2 \
			-o "$$outfile"; \
		echo -e "$(COLOR_GREEN)HTML report written$(COLOR_RESET) -> $$outfile  (pandoc)"; \
	else \
		echo -e "$(COLOR_YELLOW)Warning:$(COLOR_RESET) pandoc not found" \
		        "(install: brew install pandoc) - falling back to Python markdown"; \
		if [[ -z "$(PYTHON)" ]]; then \
			echo -e "$(COLOR_RED)Error:$(COLOR_RESET) python3 not found"; \
			exit 1; \
		fi; \
		if ! "$(PYTHON)" -c "import markdown" 2>/dev/null; then \
			echo -e "$(COLOR_RED)Error:$(COLOR_RESET) Python 'markdown' package missing" \
			        "(pip install markdown)"; \
			exit 1; \
		fi; \
		"$(PYTHON)" "$(TOOLS_DIR)/md_to_html.py" "$$mdfile" "$$outfile" "$$title" "$(CSS_FILE)"; \
		echo -e "$(COLOR_GREEN)HTML report written$(COLOR_RESET) -> $$outfile  (Python markdown fallback)"; \
	fi

# EOF --------------------------------------------------------------------------
