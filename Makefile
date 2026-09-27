.PHONY: install up down logs pull-models test lint eval template ping
install:
	uv venv --python 3.12 && uv pip install -e ".[dev,retrieval,persist,workers]"
up:
	docker compose -f docker/docker-compose.yml --env-file .env up -d
down:
	docker compose -f docker/docker-compose.yml down
logs:
	docker compose -f docker/docker-compose.yml logs -f --tail=100
pull-models:
	ollama pull qwen2.5:7b && ollama pull qwen2.5:14b
test:
	pytest -q
lint:
	ruff check src tests scripts && ruff format --check src tests scripts
eval:
	python scripts/run_eval.py
template:
	cd tools/template_builder && node build_template.js && mv vapt_master.docx ../../templates/vapt_master.docx
ping:
	aai llm ping
