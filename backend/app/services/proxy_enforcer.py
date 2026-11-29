import asyncio
import ctypes
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sys
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import BACKEND_DIR
from app.database.session import SessionLocal
from app.models.db_models import EngineSessionModel, FirewallRuleModel
from app.services.event_ingestor import EventIngestor
from app.websocket.manager import ws_manager

logger = logging.getLogger(__name__)

BACKUP_FILE = BACKEND_DIR / "proxy_wininet_backup.json"
PROXY_SESSION_ID = "live-web-proxy"

_DOMAIN_APP_MAP: list[tuple[str, str]] = [
    ("youtube.com", "YouTube"),
    ("ytimg.com", "YouTube"),
    ("youtu.be", "YouTube"),
    ("googlevideo.com", "YouTube"),
    ("yt3.ggpht.com", "YouTube"),
    ("google.com", "Google"),
    ("googleapis.com", "Google"),
    ("gstatic.com", "Google"),
    ("googleusercontent.com", "Google"),
    ("instagram.com", "Instagram"),
    ("cdninstagram.com", "Instagram"),
    ("whatsapp.com", "WhatsApp"),
    ("whatsapp.net", "WhatsApp"),
    ("facebook.com", "Facebook"),
    ("fbcdn.net", "Facebook"),
    ("fb.com", "Facebook"),
    ("twitter.com", "Twitter/X"),
    ("twimg.com", "Twitter/X"),
    ("x.com", "Twitter/X"),
    ("t.co", "Twitter/X"),
    ("netflix.com", "Netflix"),
    ("nflxvideo.net", "Netflix"),
    ("amazon.com", "Amazon"),
    ("amazonaws.com", "Amazon"),
    ("cloudfront.net", "Amazon"),
    ("microsoft.com", "Microsoft"),
    ("office.com", "Microsoft"),
    ("live.com", "Microsoft"),
    ("apple.com", "Apple"),
    ("icloud.com", "Apple"),
    ("telegram.org", "Telegram"),
    ("tiktok.com", "TikTok"),
    ("tiktokcdn.com", "TikTok"),
    ("spotify.com", "Spotify"),
    ("zoom.us", "Zoom"),
    ("discord.com", "Discord"),
    ("discordapp.com", "Discord"),
    ("github.com", "GitHub"),
    ("githubusercontent.com", "GitHub"),
    ("cloudflare.com", "Cloudflare"),
]


def _normalize_domain(host: str) -> str:
    return host.strip().lower().rstrip(".")


def _suffix_match(domain: str, suffix: str) -> bool:
    if domain == suffix:
        return True
    return len(domain) > len(suffix) and domain.endswith("." + suffix)


def _domain_to_app(host: str, is_https: bool) -> str:
    norm = _normalize_domain(host)
    for suf, app in _DOMAIN_APP_MAP:
        if _suffix_match(norm, suf):
            return app
    return "HTTPS" if is_https else "HTTP"


def _rule_domain_match(candidate: str, pattern: str) -> bool:
    dom = _normalize_domain(candidate)
    pat = _normalize_domain(pattern)
    if not dom or not pat:
        return False
    if pat.startswith("*."):
        bare = pat[2:]
        return _suffix_match(dom, bare)
    return dom == pat


def _refresh_wininet() -> None:
    if sys.platform != "win32":
        return
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH
    except Exception as exc:
        logger.warning("Failed to refresh WinINet settings: %s", exc)


def _get_win_proxy_state() -> dict[str, Any]:
    if sys.platform != "win32":
        return {"supported": False}
    import winreg

    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ) as k:
        def _q(name: str, default: Any) -> Any:
            try:
                val, _ = winreg.QueryValueEx(k, name)
                return val
            except FileNotFoundError:
                return default

        return {
            "supported": True,
            "proxy_enable": int(_q("ProxyEnable", 0)),
            "proxy_server": _q("ProxyServer", ""),
            "proxy_override": _q("ProxyOverride", ""),
        }


def _enable_win_system_proxy(host: str, port: int) -> dict[str, Any]:
    if sys.platform != "win32":
        raise RuntimeError("Windows system proxy toggle is only supported on Windows")
    import winreg

    if not BACKUP_FILE.exists():
        current = _get_win_proxy_state()
        BACKUP_FILE.write_text(json.dumps(current, indent=2), encoding="utf-8")

    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, f"{host}:{port}")
        winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, "localhost;127.0.0.1;<local>")
    _refresh_wininet()
    return _get_win_proxy_state()


def restore_win_system_proxy() -> bool:
    if sys.platform != "win32" or not BACKUP_FILE.exists():
        return False
    import winreg

    try:
        saved = json.loads(BACKUP_FILE.read_text(encoding="utf-8"))
        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, int(saved.get("proxy_enable", 0)))
            if saved.get("proxy_server"):
                winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, str(saved["proxy_server"]))
            else:
                try:
                    winreg.DeleteValue(k, "ProxyServer")
                except FileNotFoundError:
                    pass
            if saved.get("proxy_override"):
                winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, str(saved["proxy_override"]))
            else:
                try:
                    winreg.DeleteValue(k, "ProxyOverride")
                except FileNotFoundError:
                    pass
        _refresh_wininet()
        BACKUP_FILE.unlink(missing_ok=True)
        return True
    except Exception as exc:
        logger.exception("Failed restoring Windows proxy settings: %s", exc)
        return False


class ProxyEnforcer:
    """User-space HTTP/HTTPS CONNECT proxy that enforces NEXUS DPI FirewallRuleModel rules live."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8888) -> None:
        self.host = host
        self.port = port
        self._server: asyncio.AbstractServer | None = None
        self._flow_seq = 1
        self._allowed_count = 0
        self._blocked_count = 0
        self._recent_events: list[dict[str, Any]] = []
        self._system_proxy_active = False
        self._ingestor = EventIngestor()

    @property
    def is_running(self) -> bool:
        return self._server is not None and self._server.is_serving()

    def status(self) -> dict[str, Any]:
        win_state = _get_win_proxy_state()
        return {
            "running": self.is_running,
            "host": self.host,
            "port": self.port,
            "system_proxy_active": self._system_proxy_active or bool(
                win_state.get("proxy_enable") == 1
                and win_state.get("proxy_server") == f"{self.host}:{self.port}"
            ),
            "backup_present": BACKUP_FILE.exists(),
            "allowed_requests": self._allowed_count,
            "blocked_requests": self._blocked_count,
            "recent_events": self._recent_events[:25],
        }

    async def start(self, enable_system_proxy: bool = True) -> dict[str, Any]:
        if not self.is_running:
            self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
            with SessionLocal() as db:
                if not db.get(EngineSessionModel, PROXY_SESSION_ID):
                    db.add(
                        EngineSessionModel(
                            id=PROXY_SESSION_ID,
                            mode="web-proxy",
                            source=f"{self.host}:{self.port}",
                            status="running",
                            num_lbs=0,
                            total_workers=1,
                        )
                    )
                    db.commit()
                from app.models.db_models import FlowModel
                max_fid = db.execute(
                    select(func.max(FlowModel.engine_flow_id)).where(FlowModel.session_id == PROXY_SESSION_ID)
                ).scalar_one_or_none()
                self._flow_seq = int(max_fid or 0) + 1
            logger.info("Live Web Proxy Enforcer listening on %s:%s", self.host, self.port)

        if enable_system_proxy:
            _enable_win_system_proxy(self.host, self.port)
            self._system_proxy_active = True

        return self.status()

    async def stop(self) -> dict[str, Any]:
        if self._system_proxy_active or BACKUP_FILE.exists():
            restore_win_system_proxy()
            self._system_proxy_active = False

        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
            logger.info("Live Web Proxy Enforcer stopped")

        return self.status()

    def _evaluate_rules(self, db: Session, host: str, port: int, app_name: str) -> tuple[bool, str]:
        now = datetime.now(timezone.utc)
        rules = db.execute(
            select(FirewallRuleModel).order_by(FirewallRuleModel.priority, FirewallRuleModel.created_at)
        ).scalars().all()

        for r in rules:
            if not r.enabled:
                continue
            if r.expires_at is not None:
                exp = r.expires_at if r.expires_at.tzinfo else r.expires_at.replace(tzinfo=timezone.utc)
                if now > exp:
                    continue

            hit = False
            if r.rule_type == "domain":
                hit = _rule_domain_match(host, r.value)
            elif r.rule_type == "app":
                hit = r.value.strip().lower() == app_name.lower()
            elif r.rule_type == "port":
                try:
                    hit = int(r.value.strip()) == port
                except ValueError:
                    hit = False
            elif r.rule_type == "dst_ip":
                hit = host.strip() == r.value.strip()
            elif r.rule_type == "protocol":
                hit = r.value.strip().lower() in ("tcp", "6")

            if hit:
                is_block = r.action.lower() == "block"
                return is_block, f"{r.action} via {r.rule_type}={r.value} (rule '{r.name}')"

        return False, ""

    def _record_event(
        self,
        host: str,
        port: int,
        method: str,
        app_name: str,
        blocked: bool,
        reason: str,
        byte_count: int = 0,
    ) -> None:
        now_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
        evt = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": method,
            "host": host,
            "port": port,
            "app": app_name,
            "blocked": blocked,
            "reason": reason or "allowed",
        }
        self._recent_events.insert(0, evt)
        self._recent_events = self._recent_events[:40]
        if blocked:
            self._blocked_count += 1
        else:
            self._allowed_count += 1

        fid = self._flow_seq
        self._flow_seq += 1
        with SessionLocal() as db:
            self._ingestor.ingest(
                db,
                {
                    "event": "flow_created",
                    "session_id": PROXY_SESSION_ID,
                    "flow_id": fid,
                    "worker_id": 0,
                    "src_ip": "127.0.0.1",
                    "dst_ip": host[:64],
                    "src_port": 0,
                    "dst_port": port,
                    "protocol": 6,
                    "packets_c2s": 1,
                    "packets_s2c": 0 if blocked else 1,
                    "bytes_c2s": max(64, byte_count),
                    "bytes_s2c": 0,
                    "first_seen_us": now_us,
                    "last_seen_us": now_us,
                    "state": "BLOCKED" if blocked else "CLASSIFIED",
                    "app": app_name,
                    "domain": host[:255],
                    "classification_method": "proxy_connect" if method == "CONNECT" else "http_host",
                    "classification_confidence": "high",
                    "blocked": blocked,
                    "block_reason": reason[:255],
                },
            )
            sess = db.get(EngineSessionModel, PROXY_SESSION_ID)
            if sess:
                sess.total_packets = self._allowed_count + self._blocked_count
                sess.blocked_packets = self._blocked_count
                sess.forwarded_packets = self._allowed_count
                sess.total_flows = fid
                db.commit()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        remote_writer: asyncio.StreamWriter | None = None
        try:
            first_line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not first_line:
                return
            req_line = first_line.decode("latin-1", errors="replace").strip()
            parts = req_line.split()
            if len(parts) < 3:
                return
            method, target, _version = parts[0].upper(), parts[1], parts[2]

            headers: list[bytes] = []
            host_header = ""
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=10.0)
                if not line or line in (b"\r\n", b"\n"):
                    break
                headers.append(line)
                decoded = line.decode("latin-1", errors="replace")
                if decoded.lower().startswith("host:"):
                    host_header = decoded.split(":", 1)[1].strip()

            is_https = method == "CONNECT"
            host = ""
            port = 443 if is_https else 80
            if is_https:
                if ":" in target:
                    host, p_str = target.rsplit(":", 1)
                    try:
                        port = int(p_str)
                    except ValueError:
                        port = 443
                else:
                    host = target
            else:
                # Absolute URI: http://example.com/path
                raw_host = host_header
                if "://" in target:
                    without_scheme = target.split("://", 1)[1]
                    authority = without_scheme.split("/", 1)[0]
                    raw_host = authority
                if ":" in raw_host and not raw_host.startswith("["):
                    host, p_str = raw_host.rsplit(":", 1)
                    try:
                        port = int(p_str)
                    except ValueError:
                        port = 80
                else:
                    host = raw_host

            host = host.strip("[]")
            if not host:
                return

            app_name = _domain_to_app(host, is_https)
            with SessionLocal() as db:
                blocked, reason = self._evaluate_rules(db, host, port, app_name)

            if blocked:
                self._record_event(host, port, method, app_name, True, reason)
                if is_https:
                    resp = (
                        b"HTTP/1.1 403 Forbidden\r\n"
                        b"X-Blocked-By: NEXUS-DPI\r\n"
                        b"Content-Type: text/plain\r\n"
                        b"Connection: close\r\n\r\n"
                        b"Blocked by NEXUS DPI Firewall Rule\r\n"
                    )
                else:
                    body = (
                        f"<html><body style='background:#090d14;color:#e2e8f0;font-family:sans-serif;padding:40px'>"
                        f"<h2 style='color:#f43f5e'>Blocked by NEXUS DPI</h2>"
                        f"<p>Access to <b>{host}</b> ({app_name}) was blocked by rule: <code>{reason}</code>.</p>"
                        f"</body></html>"
                    ).encode("utf-8")
                    resp = (
                        f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\n"
                        f"X-Blocked-By: NEXUS-DPI\r\nConnection: close\r\n\r\n"
                    ).encode("latin-1") + body
                writer.write(resp)
                await writer.drain()
                await ws_manager.broadcast(
                    {"type": "proxy_blocked", "data": {"host": host, "app": app_name, "reason": reason}}
                )
                return

            self._record_event(host, port, method, app_name, False, "allowed")
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=10.0
            )

            if is_https:
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
            else:
                # Rewrite absolute-form request to origin-form when forwarding
                path_part = "/"
                if "://" in target:
                    after_scheme = target.split("://", 1)[1]
                    if "/" in after_scheme:
                        path_part = "/" + after_scheme.split("/", 1)[1]
                else:
                    path_part = target
                remote_writer.write(f"{method} {path_part} HTTP/1.1\r\n".encode("latin-1"))
                for h in headers:
                    if not h.lower().startswith(b"proxy-connection:"):
                        remote_writer.write(h)
                remote_writer.write(b"\r\n")
                await remote_writer.drain()

            async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                try:
                    while True:
                        chunk = await src.read(16384)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()
                except Exception:
                    pass
                finally:
                    try:
                        dst.close()
                    except Exception:
                        pass

            await asyncio.gather(_pipe(reader, remote_writer), _pipe(remote_reader, writer))
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass
            if remote_writer:
                try:
                    remote_writer.close()
                except Exception:
                    pass


proxy_enforcer = ProxyEnforcer()
