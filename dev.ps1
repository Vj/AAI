<#
Windows PowerShell task runner (mirrors the Makefile). Usage:
    .\dev.ps1 install
    .\dev.ps1 up
    .\dev.ps1 pull-models
    .\dev.ps1 test
    .\dev.ps1 ping
    .\dev.ps1 eval
    .\dev.ps1 down
Run once first:  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
#>
param([Parameter(Mandatory=$true)][string]$Task)

function Install {
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        Write-Host "uv not found; using plain venv instead."
        python -m venv .venv
        & .venv\Scripts\pip.exe install -e ".[dev,retrieval,persist,workers]"
    } else {
        uv venv --python 3.12
        & .venv\Scripts\python.exe -m pip install -e ".[dev,retrieval,persist,workers]"
    }
    Write-Host "Now run:  .venv\Scripts\Activate.ps1"
}

function Up   { docker compose -f docker/docker-compose.yml --env-file .env up -d }
function Down { docker compose -f docker/docker-compose.yml down }
function Logs { docker compose -f docker/docker-compose.yml logs -f --tail=100 }

function PullModels {
    if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
        Write-Host "Ollama not found. Install from https://ollama.com/download/windows first."
        return
    }
    ollama pull qwen2.5:7b
    ollama pull qwen2.5:14b
}

function Test { pytest -q }
function Lint { ruff check src tests scripts; ruff format --check src tests scripts }
function Eval { python scripts\run_eval.py }
function Ping { aai llm ping }
function Template {
    Push-Location tools\template_builder
    node build_template.js
    Move-Item -Force vapt_master.docx ..\..\templates\vapt_master.docx
    Pop-Location
}

switch ($Task) {
    "install"     { Install }
    "up"          { Up }
    "down"        { Down }
    "logs"        { Logs }
    "pull-models" { PullModels }
    "test"        { Test }
    "lint"        { Lint }
    "eval"        { Eval }
    "ping"        { Ping }
    "template"    { Template }
    default       { Write-Host "Unknown task '$Task'. Options: install, up, down, logs, pull-models, test, lint, eval, ping, template" }
}