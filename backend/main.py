"""UB Time Bomb Detector — FastAPI application entry point."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import CORS_ORIGINS
from core.compiler import probe_clang
from models.database import init_db
from routers.analysis import router as analysis_router
from routers.evaluation import router as evaluation_router
from routers.scans import router as scans_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="UB Time Bomb Detector",
    description="Detects C/C++ undefined behavior that is benign at -O0 but exploited "
                "by the optimizer at -O2/-O3, via differential LLVM IR analysis.",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(analysis_router)
app.include_router(scans_router)
app.include_router(evaluation_router)


@app.get("/api/v1/health", tags=["meta"])
async def health():
    available, version = probe_clang()
    return {"status": "ok", "clang_available": available, "clang": version or "unavailable"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
