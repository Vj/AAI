from fastapi import FastAPI

from aai import __version__
from aai.api.routes import compliance, contracts, governance, phase4, vapt

app = FastAPI(title="AAI", version=__version__)
app.include_router(vapt.router)
app.include_router(contracts.router)
app.include_router(compliance.router)
app.include_router(phase4.router)
app.include_router(governance.router)


@app.get("/health")
def health():
    return {"status": "ok", "version": __version__}
