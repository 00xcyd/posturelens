.PHONY: install dev test lint docker-up docker-down

install:
	uv sync

dev:
	uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8080

test:
	uv run pytest

lint:
	uv run ruff check .

docker-up:
	docker compose up --build

docker-down:
	docker compose down
