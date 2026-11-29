from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.services.proxy_enforcer import proxy_enforcer, restore_win_system_proxy

proxy_router = APIRouter(prefix="/api/proxy", tags=["proxy"])


class ProxyStartRequest(BaseModel):
    enable_system_proxy: bool = True


@proxy_router.get("/status")
def proxy_status():
    return proxy_enforcer.status()


@proxy_router.post("/start")
async def proxy_start(payload: ProxyStartRequest):
    try:
        return await proxy_enforcer.start(enable_system_proxy=payload.enable_system_proxy)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@proxy_router.post("/stop")
async def proxy_stop():
    return await proxy_enforcer.stop()


@proxy_router.post("/restore")
def proxy_restore():
    restored = restore_win_system_proxy()
    return {"restored": restored, "status": proxy_enforcer.status()}
