import asyncio
import json
import logging
from app.core.config import settings
from app.database.session import SessionLocal
from app.services.event_ingestor import EventIngestor
from app.websocket.manager import ws_manager

logger = logging.getLogger(__name__)


class IpcTcpServer:
    """Asyncio localhost TCP server receiving JSON Lines from the C++ DPI engine."""

    def __init__(self, host: str = settings.ipc_host, port: int = settings.ipc_port) -> None:
        self.host = host
        self.port = port
        self._server: asyncio.AbstractServer | None = None
        self._active_clients = 0
        self._ingestor = EventIngestor()

    @property
    def is_listening(self) -> bool:
        return self._server is not None and self._server.is_serving()

    @property
    def active_clients(self) -> int:
        return self._active_clients

    async def start(self) -> None:
        if self._server is not None:
            return
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        if self._server.sockets:
            self.port = int(self._server.sockets[0].getsockname()[1])
        logger.info("IPC TCP server listening on %s:%s", self.host, self.port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._active_clients += 1
        try:
            while True:
                line_bytes = await reader.readline()
                if not line_bytes:
                    break
                text = line_bytes.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    event = json.loads(text)
                except json.JSONDecodeError:
                    logger.warning("Malformed IPC JSONL line ignored")
                    continue

                with SessionLocal() as db:
                    ws_msg = self._ingestor.ingest(db, event)

                if ws_msg:
                    await ws_manager.broadcast(ws_msg)
        except Exception as exc:
            logger.exception("Error in IPC client stream: %s", exc)
        finally:
            self._active_clients = max(0, self._active_clients - 1)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


ipc_server = IpcTcpServer()
