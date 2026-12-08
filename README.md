# AAI: Staarken agentic AI

Offline-first, multi-tenant, human-gated security automation for **Staarken InfoSec LLP** (Windows & macOS).

- **macOS / Linux:**
```bash
cp .env.example .env            # change all passwords
make install && source .venv/bin/activate
make test && make lint          # offline; no model or docker needed
make up && make pull-models     # postgres, qdrant, redis, litellm + Ollama models
make governance && make ping
aai vapt run tests/fixtures/burp_sample.xml -e tests/fixtures/engagement.json --stub
```

- **Windows (PowerShell):**
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
Copy-Item .env.example .env
.\dev.ps1 install
.\dev.ps1 test
.\dev.ps1 lint
.\dev.ps1 up
.\dev.ps1 pull-models
.\dev.ps1 governance
```

See [docs/user_manual.md](docs/user_manual.md), [docs/architecture.md](docs/architecture.md), and [docs/runbook.md](docs/runbook.md).
