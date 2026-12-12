.PHONY: install test lint audit build up down
install:
	cd backend && python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt -r requirements-dev.txt
	cd frontend && npm ci
test:
	cd backend && python -m pytest -q
	cd frontend && npm test
lint:
	cd backend && ruff check app tests
	cd frontend && npm run lint && npm run typecheck
audit:
	cd backend && pip-audit -r requirements.txt
	cd frontend && npm audit --omit=dev
build:
	cd frontend && npm run build
up:
	docker compose up --build -d
down:
	docker compose down
