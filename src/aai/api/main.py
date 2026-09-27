from fastapi import FastAPI

from aai import __version__
from aai.api.routes import vapt

app = FastAPI(title="AAI", version=__version__)
app.include_router(vapt.router)


@app.get("/health")
def health():
    return {"status": "ok", "version": __version__}
