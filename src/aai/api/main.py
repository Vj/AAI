from fastapi import FastAPI

from aai import __version__
from aai.api.routes import (
    compliance,
    contracts,
    governance,
    incident,
    integrations,
    orchestrator,
    phase4,
    portal,
    vapt,
)

app = FastAPI(title="AAI", version=__version__)
app.include_router(vapt.router)
app.include_router(contracts.router)
app.include_router(compliance.router)
app.include_router(phase4.router)
app.include_router(governance.router)
app.include_router(incident.router)
app.include_router(orchestrator.router)
app.include_router(integrations.router)
app.include_router(portal.router)


@app.get("/health")
def health():
    return {"status": "ok", "version": __version__}
