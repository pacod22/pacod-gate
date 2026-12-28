# Short commands for building, testing and running pacod-gate. "make" alone shows them.
# Needs: Rust through rustup for the programs and tests, Docker with Compose for the containers.

COMPOSE ?= docker compose
CONFIG ?= config.toml
ADMIN ?= admin
GATE = $(COMPOSE) exec control /usr/bin/pacod-gate
FILES = packaging/container
TRY = $(COMPOSE) -p pacod-gate-try -f $(FILES)/compose.yaml -f $(FILES)/source.yaml -f $(FILES)/try.yaml

# On Linux, tests need the static program of a release: the sandbox starts no program that needs a loader.
ifeq ($(shell uname -s),Linux)
TARGET ?= $(shell uname -m)-unknown-linux-musl
STATIC = --target $(TARGET)
endif

.DEFAULT_GOAL := help
.PHONY: help build check test ui ui-test image up apply update admin status ps logs restart dhcp gateway down \
	try try-admin try-down compose-test clean

help: ## Show these commands
	@awk -F ':.*## ' '/^[a-z-]+:.*## / { printf "  make %-13s %s\n", $$1, $$2 }' $(firstword $(MAKEFILE_LIST))

build: ## Build the program for this computer, below target/
	cargo build --release --locked --package pacod-gate $(STATIC)

check: ## Format, clippy, all tests and the check of the dependencies
	cargo xtask check

test: ## Only the tests
	cargo test --workspace --locked $(STATIC)

ui: ## Build the web UI again (ui/dist belongs to the repository)
	cd ui && npm ci --ignore-scripts && npm run build

ui-test: ## Every page of the web UI in a browser
	cargo build --locked --package pacod-gate $(STATIC)
	PROGRAM=target/$(TARGET)/debug/pacod-gate npm test --prefix ui

compose-test: ## Build and test the containers, with ports and data of their own
	COMPOSE="$(COMPOSE)" sh packaging/tests/compose.sh

image: ## Build the container image pacod-gate:local from this repository
	$(COMPOSE) build control

up: image ## Start control and dns with the network of this machine (port 53 must be free)
	$(COMPOSE) up -d --no-build control dns

config.toml:
	cp packaging/config.example.toml $@
	@echo "config.toml is new. Look at it, change it, and then enter the same command again."
	@exit 1

apply: $(CONFIG) image ## Check and activate config.toml, or another file with CONFIG=<file>
	$(COMPOSE) run --rm -T --no-deps control apply - < $(CONFIG)

update: ## Load the lists now
	$(GATE) update

admin: ## Code for the first login to the web UI, for ADMIN=<name>
	$(GATE) user code $(ADMIN) --role administrator

status: ## State of all processes
	$(GATE) status

ps: ## State of the containers
	$(COMPOSE) --profile dhcp --profile gateway ps

logs: ## Messages of all containers, until Ctrl-C
	$(COMPOSE) --profile dhcp --profile gateway logs -f --tail 100

restart: ## Restart the containers
	$(COMPOSE) restart

dhcp: image ## Start the DHCP server too. First switch off the other one in your network
	$(COMPOSE) --profile dhcp up -d --no-build dhcp

gateway: image ## Start the URL gateway too
	$(COMPOSE) --profile gateway up -d --no-build gateway

down: ## Stop and remove the containers. Configuration, log and keys stay in the volume
	$(COMPOSE) --profile dhcp --profile gateway down

try: ## Try it on this computer only: DNS on port 15353, web UI on https://localhost:8443
	$(TRY) build control
	sed "s/:8443/:$${TRY_WEB:-8443}/" $(FILES)/try.toml | $(TRY) run --rm -T --no-deps control apply -
	$(TRY) up -d --no-build control dns
	@echo "DNS:     dig @127.0.0.1 -p $${TRY_DNS:-15353} blocked.example"
	@echo "Web UI:  https://localhost:$${TRY_WEB:-8443}, first login with the code of: make try-admin"

try-admin: ## Code for the first login to the trial
	$(TRY) exec control /usr/bin/pacod-gate user code $(ADMIN) --role administrator

try-down: ## Remove the trial with its data
	$(TRY) down --volumes

clean: ## Remove built programs
	cargo clean
