.PHONY: help build test ci-compact query run-daemon deb deb-docker rpm packages changelog-check release-tag aur clean

CARGO ?= cargo
DOCKER ?= docker
HOST ?= 127.0.0.1
PORT ?= 0
REFRESH_INTERVAL_SECS ?= 300
VERBOSE ?= 0
CI_LOG_DIR ?= .ci-logs
export VERSION

# Optional: set these when needed
PLUGINS_DIR ?=
APP_DATA_DIR ?=
PLUGIN_OVERRIDES_DIR ?=

LOG_LEVEL ?= debug
QUERY_TYPE ?=
RUN_EXISTING_INSTANCE_POLICY ?= ignore
SHARED_RUNTIME_ARGS = $(if $(PLUGINS_DIR),--plugins-dir $(PLUGINS_DIR),)
SHARED_RUNTIME_ARGS += $(if $(APP_DATA_DIR),--app-data-dir $(APP_DATA_DIR),)
SHARED_RUNTIME_ARGS += $(if $(PLUGIN_OVERRIDES_DIR),--plugin-overrides-dir $(PLUGIN_OVERRIDES_DIR),)

QUERY_ARGS = --log-level $(LOG_LEVEL)
QUERY_ARGS += --use-daemon=false
QUERY_ARGS += $(if $(QUERY_TYPE),--type $(QUERY_TYPE),)
QUERY_ARGS += $(SHARED_RUNTIME_ARGS)

RUN_DAEMON_ARGS = --host $(HOST) --port $(PORT) --refresh-interval-secs $(REFRESH_INTERVAL_SECS) --log-level $(LOG_LEVEL)
RUN_DAEMON_ARGS += $(SHARED_RUNTIME_ARGS)

CI_VERBOSE_FLAG = $(if $(filter 1 true TRUE yes YES on ON,$(VERBOSE)),--verbose,)

help:
	@printf "Targets:\n"
	@printf "  make build        Build binary (debug)\n"
	@printf "  make test         Run full test suite\n"
	@printf "  make ci-compact   Run CI parity with compact output\n"
	@printf "  make query        Run one-shot query mode\n"
	@printf "  make run-daemon   Run daemon in foreground\n"
	@printf "  make deb          Build .deb package (cargo-deb)\n"
	@printf "  make deb-docker   Build and installation-check .deb in Debian 13\n"
	@printf "  make rpm          Build .rpm package (cargo-generate-rpm)\n"
	@printf "  make packages     Build both .deb and .rpm\n"
	@printf "  make changelog-check VERSION=X.Y.Z  Preview committed release notes\n"
	@printf "  make release-tag VERSION=X.Y.Z      Create tag after checking notes\n"
	@printf "  make aur VERSION=X.Y.Z  Generate AUR package files\n\n"
	@printf "  make clean        Remove build artifacts\n"
	@printf "\nRun variables (optional):\n"
	@printf "  HOST=127.0.0.1 PORT=0 REFRESH_INTERVAL_SECS=300\n"
	@printf "  LOG_LEVEL=debug VERBOSE=1 CI_LOG_DIR=.ci-logs\n"
	@printf "  QUERY_TYPE=usage|plugins|config\n"
	@printf "  RUN_EXISTING_INSTANCE_POLICY=ignore\n"
	@printf "  PLUGINS_DIR=/path/to/plugins APP_DATA_DIR=/path/to/data\n"
	@printf "  PLUGIN_OVERRIDES_DIR=/path/to/plugin-overrides\n"

build:
	$(CARGO) build

test:
	$(CARGO) test

ci-compact:
	@mkdir -p "$(CI_LOG_DIR)"
	@set -eu; \
	run_step() { \
		name="$$1"; \
		shift; \
		log="$(CI_LOG_DIR)/$$name.log"; \
		if "$$@" >"$$log" 2>&1; then \
			printf "[OK] %s\n" "$$name"; \
		else \
			printf "[FAIL] %s\n" "$$name"; \
			grep -En "error:|error\\[|FAILED|panicked|failures:" "$$log" || true; \
			printf "Full log: %s\n" "$$log"; \
			exit 1; \
		fi; \
	}; \
	run_step fmt $(CARGO) fmt --all -- --check; \
	run_step clippy $(CARGO) clippy --locked --all-targets -- -D warnings; \
	run_step build $(CARGO) build --locked $(CI_VERBOSE_FLAG); \
	run_step test $(CARGO) test --locked $(CI_VERBOSE_FLAG)

# Query is short-lived, so cargo-run convenience is fine.
# Keep stdout clean for pipelines like `make query > out.json`.
query:
	@$(CARGO) run --quiet -- query $(QUERY_ARGS)

run-daemon:
	# Daemon is long-lived and must receive Ctrl+C directly.
	# Build first, then run the binary to avoid cargo as an extra signal-handling layer.
	$(CARGO) build
	"$(CURDIR)/target/debug/openusage-cli" run-daemon $(RUN_DAEMON_ARGS) --foreground=true --existing-instance=$(RUN_EXISTING_INSTANCE_POLICY)

deb:
	$(CARGO) deb

deb-docker:
	DOCKER_BUILDKIT=1 "$(DOCKER)" build \
		--file "$(CURDIR)/dist/docker/debian.Dockerfile" \
		--output "type=local,dest=$(CURDIR)/target/debian-docker" "$(CURDIR)"

rpm:
	$(CARGO) build --release
	$(CARGO) generate-rpm

packages: deb rpm

changelog-check:
	@bash dist/scripts/release-notes.sh "v$${VERSION:-}"

release-tag:
	@set -eu; \
		tag="v$${VERSION:-}"; \
		bash dist/scripts/release-notes.sh "$$tag" >/dev/null; \
		if git rev-parse -q --verify "refs/tags/$$tag" >/dev/null; then \
			printf 'Tag %s already exists\n' "$$tag" >&2; \
			exit 1; \
		fi; \
		git tag "$$tag"; \
		printf 'Created tag %s\n' "$$tag"; \
		printf 'After pushing the release commit, push the tag with: git push origin %s\n' "$$tag"

aur:
	@if [ -z "$(VERSION)" ]; then \
		printf "VERSION is required (example: make aur VERSION=0.2.0)\n" >&2; \
		exit 1; \
	fi
	@./dist/scripts/generate-aur-packages.sh "$(VERSION)"
	@printf "\nAUR package files generated in target/aur/\n"

clean:
	$(CARGO) clean
