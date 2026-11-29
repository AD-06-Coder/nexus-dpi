from contextlib import asynccontextmanager
import logging
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as api_router
from app.api.routes_proxy import proxy_router
from app.core.config import settings
from app.database.session import init_db
from app.services.ipc_server import ipc_server
from app.services.proxy_enforcer import proxy_enforcer, restore_win_system_proxy
from app.websocket.manager import ws_manager

logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    restore_win_system_proxy()  # Clean up any leftover proxy setting from an unexpected exit
    await ipc_server.start()
    try:
        yield
    finally:
        await proxy_enforcer.stop()
        await ipc_server.stop()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="NEXUS DPI Intelligent Network Traffic Analysis & Threat Prevention API",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router)
app.include_router(proxy_router)


@app.websocket("/ws/live")
async def websocket_live(ws: WebSocket):
    await ws_manager.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        await ws_manager.disconnect(ws)
    except Exception:
        await ws_manager.disconnect(ws)
