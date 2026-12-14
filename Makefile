SERVICE ?= tenant-service
FEATURES ?=

.PHONY: fmt check test build up down smoke

fmt:
	cargo fmt --all

check:
	cargo fmt --all -- --check
	cargo check --workspace

test:
	cargo test --workspace

build:
	cargo build --release -p $(SERVICE) $(if $(FEATURES),--features $(FEATURES),)

up:
	cp -n .env 2>/dev/null || cp .env.example .env
	docker compose up -d --build

down:
	docker compose down

smoke:
	bash scripts/smoke.sh
