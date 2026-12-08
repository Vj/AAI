.PHONY: install up down logs pull-models test lint format eval eval-all eval-live governance network-check serve template ping

PY := $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; else echo python3; fi)

install:
	@if command -v uv >/dev/null 2>&1; then \
		uv venv .venv --python 3.12 || uv venv .venv; \
		uv pip install --python .venv/bin/python -e ".[dev,retrieval,persist,workers,compliance]"; \
	else \
		python3 -m venv .venv && .venv/bin/python -m pip install -e ".[dev,retrieval,persist,workers,compliance]"; \
	fi
	@echo "Activate with: source .venv/bin/activate"

up:
	docker compose -f docker/docker-compose.yml --env-file .env up -d

down:
	docker compose -f docker/docker-compose.yml down

logs:
	docker compose -f docker/docker-compose.yml logs -f --tail=100

pull-models:
	ollama pull qwen2.5:7b && ollama pull qwen2.5:14b

test:
	$(PY) -m pytest -q

lint:
	$(PY) -m ruff check src tests scripts && $(PY) -m ruff format --check src tests scripts

format:
	$(PY) -m ruff check --fix src tests scripts && $(PY) -m ruff format src tests scripts

eval:
	$(PY) scripts/run_eval.py

eval-all:
	$(PY) scripts/run_eval.py --all-agents

eval-live:
	$(PY) scripts/run_eval.py --live

governance:
	$(PY) -m aai.cli llm governance

network-check:
	$(PY) -m aai.cli llm governance --verify-network

serve:
	$(PY) -m uvicorn aai.api.main:app --host 127.0.0.1 --port 8000

template:
	cd tools/template_builder && node build_template.js && mv vapt_master.docx ../../templates/vapt_master.docx

ping:
	$(PY) -m aai.cli llm ping
