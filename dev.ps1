<#
Windows PowerShell task runner (mirrors the Makefile). Usage:
    .\dev.ps1 install
    .\dev.ps1 up
    .\dev.ps1 pull-models
    .\dev.ps1 test
    .\dev.ps1 lint
    .\dev.ps1 serve
    .\dev.ps1 governance
    .\dev.ps1 ping
    .\dev.ps1 eval
    .\dev.ps1 down
Run once first if blocked by execution policy:
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
#>
param([Parameter(Mandatory=$true)][string]$Task)

function Get-VenvPython {
    $venvPy = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
    if (Test-Path $venvPy) { return $venvPy }
    return "python"
}

function Install {
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        Write-Host "uv not found; using plain venv instead."
        python -m venv .venv
        & .venv\Scripts\python.exe -m pip install -e ".[dev,retrieval,persist,workers,compliance]"
    } else {
        uv venv .venv --python 3.12
        if ($LASTEXITCODE -ne 0) { uv venv .venv }
        uv pip install --python .venv\Scripts\python.exe -e ".[dev,retrieval,persist,workers,compliance]"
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

function Test {
    $py = Get-VenvPython
    $basetemp = Join-Path $PSScriptRoot ".pytest_cache\tmp"
    if (Test-Path $basetemp) { Remove-Item -Recurse -Force $basetemp }
    & $py -m pytest -q --basetemp="$basetemp"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

function Lint {
    $py = Get-VenvPython
    & $py -m ruff check src tests scripts
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $py -m ruff format --check src tests scripts
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

function FormatCode {
    $py = Get-VenvPython
    & $py -m ruff check --fix src tests scripts
    & $py -m ruff format src tests scripts
}

function EvalRun   { & (Get-VenvPython) scripts\run_eval.py; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } }
function EvalAll   { & (Get-VenvPython) scripts\run_eval.py --all-agents; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } }
function EvalLive  { & (Get-VenvPython) scripts\run_eval.py --live; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } }
function Ping      { & (Get-VenvPython) -m aai.cli llm ping }
function Governance { & (Get-VenvPython) -m aai.cli llm governance; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } }
function NetworkCheck { & (Get-VenvPython) -m aai.cli llm governance --verify-network; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } }
function Serve     { & (Get-VenvPython) -m uvicorn aai.api.main:app --host 127.0.0.1 --port 8000 }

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
    "format"      { FormatCode }
    "eval"          { EvalRun }
    "eval-all"      { EvalAll }
    "eval-live"     { EvalLive }
    "governance"    { Governance }
    "network-check" { NetworkCheck }
    "serve"         { Serve }
    "ping"          { Ping }
    "template"      { Template }
    default         { Write-Host "Unknown task '$Task'. Options: install, up, down, logs, pull-models, test, lint, format, eval, eval-all, eval-live, governance, network-check, serve, ping, template" }
}
