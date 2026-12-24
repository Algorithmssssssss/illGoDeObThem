from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .db import init_db
from .routes import android_elf, mobile_workflow, security_inventory, debug_symbols, package_security, flutter, artifact_search, ipas, jobs, compare, dynamic, codeshare, apks, android_jobs, android_flutter, reflutter, webdeob, agent_analysis, macho_inspection, macho_analysis, macho_lookup

app = FastAPI(title="iOSDeOb")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(ipas.router)
app.include_router(jobs.router)
app.include_router(compare.router)
app.include_router(dynamic.router)
app.include_router(codeshare.router)
app.include_router(apks.router)
app.include_router(artifact_search.router)
app.include_router(android_jobs.router)
app.include_router(android_flutter.router)
app.include_router(flutter.router)
app.include_router(package_security.router)
app.include_router(debug_symbols.router)
app.include_router(security_inventory.router)
app.include_router(mobile_workflow.router)
app.include_router(android_elf.router)
app.include_router(reflutter.router)
app.include_router(webdeob.router)
app.include_router(agent_analysis.router)
app.include_router(macho_inspection.router)
app.include_router(macho_analysis.router)
app.include_router(macho_lookup.router)


@app.on_event("startup")
def on_startup():
    init_db()


@app.get("/api/health")
def health():
    return {"status": "ok"}
