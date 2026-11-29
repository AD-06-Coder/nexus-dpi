import asyncio
import json
import logging
import os
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import psutil
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.session import SessionLocal
from app.models.db_models import BenchmarkRunModel, EngineSessionModel, FirewallRuleModel
from app.schemas.schemas import BenchmarkRequest, EngineStartRequest
from app.services.ipc_server import ipc_server
from app.websocket.manager import ws_manager

logger = logging.getLogger(__name__)


def _win_env() -> dict[str, str]:
    env = os.environ.copy()
    winlibs_bin = (
        r"C:\Users\Aadithya\AppData\Local\Microsoft\WinGet\Packages"
        r"\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin"
    )
    if Path(winlibs_bin).exists():
        env["PATH"] = winlibs_bin + os.pathsep + env.get("PATH", "")
    return env


class EngineManager:
    def __init__(self) -> None:
        self._proc: asyncio.subprocess.Process | None = None
        self._active_session_id: str | None = None
        self._active_mode: str | None = None
        self._active_source: str | None = None
        self._watch_task: asyncio.Task | None = None

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    def resolve_input_pcap(self, rel_or_name: str) -> Path:
        if not rel_or_name or ".." in Path(rel_or_name).parts:
            raise ValueError("Invalid PCAP path")
        candidates = [
            (settings.repo_root / rel_or_name).resolve(),
            (settings.test_data_dir / rel_or_name).resolve(),
        ]
        for cand in candidates:
            if (
                str(cand).startswith(str(settings.repo_root.resolve()))
                and cand.is_file()
                and cand.suffix.lower() == ".pcap"
            ):
                return cand
        raise FileNotFoundError(f"PCAP file not found in workspace/test-data: {rel_or_name}")

    def resolve_output_pcap(self, rel_name: str | None) -> Path | None:
        if not rel_name:
            return None
        safe_name = Path(rel_name).name
        if not safe_name.lower().endswith(".pcap"):
            safe_name += ".pcap"
        settings.captures_dir.mkdir(parents=True, exist_ok=True)
        return (settings.captures_dir / safe_name).resolve()

    def list_available_pcaps(self) -> list[dict]:
        files: list[dict] = []
        seen: set[Path] = set()
        for folder in (settings.repo_root, settings.test_data_dir, settings.captures_dir):
            if not folder.exists():
                continue
            for p in sorted(folder.glob("*.pcap")):
                rp = p.resolve()
                if rp in seen:
                    continue
                seen.add(rp)
                rel = rp.relative_to(settings.repo_root.resolve()).as_posix()
                files.append({"name": p.name, "path": rel, "size_bytes": p.stat().st_size})
        return files

    def list_interfaces(self) -> dict:
        if not settings.nexus_dpi_exe.exists():
            return {"available": False, "error": "nexus_dpi.exe not built", "interfaces": []}
        res = subprocess.run(
            [str(settings.nexus_dpi_exe), "--list-interfaces"],
            capture_output=True,
            text=True,
            env=_win_env(),
            timeout=10,
        )
        raw = (res.stdout or res.stderr or "").strip()
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {"available": False, "error": raw or "Failed to query interfaces", "interfaces": []}

    def _write_rules_snapshot(self, db: Session, session_id: str) -> Path:
        settings.captures_dir.mkdir(parents=True, exist_ok=True)
        rules_path = settings.captures_dir / f"rules_{session_id}.tsv"
        rows = db.execute(select(FirewallRuleModel)).scalars().all()
        lines: list[str] = []
        for r in rows:
            exp = int(r.expires_at.timestamp()) if r.expires_at else 0
            en = 1 if r.enabled else 0
            clean_name = r.name.replace("\t", " ").replace("\n", " ")
            clean_val = r.value.replace("\t", " ").replace("\n", " ")
            lines.append(
                f"{r.id}\t{clean_name}\t{r.rule_type}\t{clean_val}\t{r.action}\t{r.priority}\t{en}\t{exp}"
            )
        rules_path.write_text("\n".join(lines), encoding="utf-8")
        return rules_path

    async def start(self, req: EngineStartRequest, db: Session) -> EngineSessionModel:
        if self.is_running:
            raise RuntimeError("Engine is already running")
        if not settings.nexus_dpi_exe.exists():
            raise FileNotFoundError(f"Engine binary missing: {settings.nexus_dpi_exe}")

        session_id = f"sess-{uuid.uuid4().hex[:10]}"
        cmd = [str(settings.nexus_dpi_exe), "--session", session_id, "--mode", req.mode]

        if req.source_type == "pcap":
            if not req.pcap_file:
                raise ValueError("pcap_file is required for offline PCAP mode")
            in_path = self.resolve_input_pcap(req.pcap_file)
            source_label = in_path.relative_to(settings.repo_root.resolve()).as_posix()
            cmd.extend(["--input", str(in_path)])
        else:
            if not req.interface_name:
                raise ValueError("interface_name is required for live capture mode")
            ifaces = self.list_interfaces()
            if not ifaces.get("available"):
                raise RuntimeError(ifaces.get("error") or "Npcap is not available on this host")
            valid_names = {i["name"] for i in ifaces.get("interfaces", [])}
            if req.interface_name not in valid_names:
                raise ValueError("Selected interface is not in discovered Npcap interfaces")
            source_label = req.interface_name
            cmd.extend(["--live", req.interface_name])
            if req.max_packets > 0:
                cmd.extend(["--max-packets", str(req.max_packets)])

        out_path = self.resolve_output_pcap(req.output_pcap)
        if out_path:
            cmd.extend(["--output", str(out_path)])

        if req.mode == "multi":
            cmd.extend(["--lbs", str(req.num_lbs), "--workers", str(req.workers_per_lb)])

        if not req.enable_security:
            cmd.append("--no-security")

        rules_file = self._write_rules_snapshot(db, session_id)
        cmd.extend(["--nexus-rules", str(rules_file)])
        cmd.extend(["--ipc-port", str(ipc_server.port), "--json-summary"])

        total_workers = 1 if req.mode == "single" else max(1, max(1, req.num_lbs) * req.workers_per_lb)
        sess = EngineSessionModel(
            id=session_id,
            mode=f"{'live-' if req.source_type == 'live' else ''}{req.mode}",
            source=source_label,
            output_pcap=str(out_path) if out_path else None,
            status="running",
            num_lbs=0 if req.mode == "single" else req.num_lbs,
            total_workers=total_workers,
        )
        db.add(sess)
        db.commit()
        db.refresh(sess)

        self._active_session_id = session_id
        self._active_mode = sess.mode
        self._active_source = source_label
        self._proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(settings.repo_root),
            env=_win_env(),
        )
        self._watch_task = asyncio.create_task(self._watch_process(session_id, rules_file))
        return sess

    async def _watch_process(self, session_id: str, rules_file: Path) -> None:
        assert self._proc is not None
        stdout_b, stderr_b = await self._proc.communicate()
        rc = self._proc.returncode
        stdout_txt = stdout_b.decode("utf-8", errors="replace").strip()
        stderr_txt = stderr_b.decode("utf-8", errors="replace").strip()

        with SessionLocal() as db:
            sess = db.get(EngineSessionModel, session_id)
            if sess:
                if rc == 0:
                    sess.status = "completed"
                else:
                    sess.status = "failed"
                    sess.error_message = stderr_txt or stdout_txt or f"Exit code {rc}"
                sess.ended_at = datetime.now(timezone.utc)
                if stdout_txt.startswith("{"):
                    try:
                        summary = json.loads(stdout_txt.splitlines()[-1])
                        sess.total_packets = int(summary.get("total_packets", sess.total_packets))
                        sess.total_bytes = int(summary.get("total_bytes", sess.total_bytes))
                        sess.forwarded_packets = int(summary.get("forwarded_packets", sess.forwarded_packets))
                        sess.blocked_packets = int(summary.get("blocked_packets", sess.blocked_packets))
                        sess.total_flows = int(summary.get("total_flows", sess.total_flows))
                        sess.total_alerts = int(summary.get("total_alerts", sess.total_alerts))
                        sess.duration_ms = float(summary.get("duration_ms", sess.duration_ms))
                        sess.packets_per_sec = float(summary.get("packets_per_sec", sess.packets_per_sec))
                        sess.megabytes_per_sec = float(summary.get("megabytes_per_sec", sess.megabytes_per_sec))
                    except Exception:
                        pass
                db.commit()

        try:
            rules_file.unlink(missing_ok=True)
        except Exception:
            pass

        await ws_manager.broadcast(
            {"type": "engine_stopped", "data": {"session_id": session_id, "returncode": rc}}
        )
        self._active_session_id = None

    async def stop(self) -> dict:
        if not self.is_running or self._proc is None:
            return {"stopped": False, "message": "No active engine process"}
        try:
            if self._proc.stdin:
                try:
                    self._proc.stdin.write(b"STOP\n")
                    await self._proc.stdin.drain()
                    self._proc.stdin.close()
                except Exception:
                    pass
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                self._proc.terminate()
                try:
                    await asyncio.wait_for(self._proc.wait(), timeout=3.0)
                except asyncio.TimeoutError:
                    self._proc.kill()
                    await self._proc.wait()
        except ProcessLookupError:
            pass
        return {"stopped": True, "session_id": self._active_session_id}

    def status(self, db: Session) -> dict:
        ifaces = self.list_interfaces()
        latest = db.execute(
            select(EngineSessionModel).order_by(EngineSessionModel.started_at.desc()).limit(1)
        ).scalar_one_or_none()
        latest_dict = None
        if latest:
            latest_dict = {
                "id": latest.id,
                "mode": latest.mode,
                "source": latest.source,
                "status": latest.status,
                "total_packets": latest.total_packets,
                "total_bytes": latest.total_bytes,
                "forwarded_packets": latest.forwarded_packets,
                "blocked_packets": latest.blocked_packets,
                "total_flows": latest.total_flows,
                "total_alerts": latest.total_alerts,
                "duration_ms": latest.duration_ms,
                "packets_per_sec": latest.packets_per_sec,
                "megabytes_per_sec": latest.megabytes_per_sec,
                "started_at": latest.started_at.isoformat() if latest.started_at else None,
                "ended_at": latest.ended_at.isoformat() if latest.ended_at else None,
            }
        return {
            "running": self.is_running,
            "active_session_id": self._active_session_id,
            "mode": self._active_mode if self.is_running else (latest.mode if latest else None),
            "source": self._active_source if self.is_running else (latest.source if latest else None),
            "ipc_connected_clients": ipc_server.active_clients,
            "npcap_available": bool(ifaces.get("available")),
            "npcap_diagnostic": ifaces.get("error"),
            "latest_session": latest_dict,
        }

    def run_benchmark_sync(self, req: BenchmarkRequest, db: Session) -> list[BenchmarkRunModel]:
        in_path = self.resolve_input_pcap(req.pcap_file)
        if not settings.nexus_dpi_exe.exists():
            raise FileNotFoundError("nexus_dpi.exe not found")

        results: list[BenchmarkRunModel] = []
        env = _win_env()

        def _exec_measured(cmd: list[str]) -> tuple[float, float | None, float | None, str]:
            import tempfile
            with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
                t0 = time.perf_counter()
                proc = subprocess.Popen(
                    cmd,
                    stdout=out_f,
                    stderr=err_f,
                    cwd=str(settings.repo_root),
                    env=env,
                )
                peak_rss = 0.0
                cpu_samples: list[float] = []
                try:
                    p = psutil.Process(proc.pid)
                    p.cpu_percent(interval=None)
                    while proc.poll() is None:
                        try:
                            mem = p.memory_info().rss / (1024.0 * 1024.0)
                            if mem > peak_rss:
                                peak_rss = mem
                            cpu_samples.append(p.cpu_percent(interval=0.05))
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            break
                except Exception:
                    proc.wait()
                proc.wait()
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                out_f.seek(0)
                err_f.seek(0)
                out_txt = out_f.read().decode("utf-8", errors="replace")
                err_txt = err_f.read().decode("utf-8", errors="replace")
                if proc.returncode != 0:
                    raise RuntimeError(err_txt or f"Benchmark exit {proc.returncode}")
                avg_cpu = sum(cpu_samples) / len(cpu_samples) if cpu_samples else None
                return elapsed_ms, avg_cpu, (peak_rss if peak_rss > 0 else None), out_txt

        # 1. Single-threaded NEXUS DPI baseline
        st_durations: list[float] = []
        st_summary: dict = {}
        st_cpu: list[float] = []
        st_rss: list[float] = []
        for _ in range(req.repeats):
            ms, cpu, rss, out_txt = _exec_measured(
                [str(settings.nexus_dpi_exe), "--input", str(in_path), "--mode", "single", "--json-summary"]
            )
            st_summary = json.loads(out_txt.strip().splitlines()[-1])
            st_durations.append(float(st_summary.get("duration_ms", ms)))
            if cpu is not None:
                st_cpu.append(cpu)
            if rss is not None:
                st_rss.append(rss)

        st_avg_ms = sum(st_durations) / len(st_durations)
        total_pkts = int(st_summary.get("total_packets", 0))
        total_bytes = int(st_summary.get("total_bytes", 0))
        st_pps = total_pkts / (st_avg_ms / 1000.0) if st_avg_ms > 0 else 0.0
        st_mbps = (total_bytes / (1024.0 * 1024.0)) / (st_avg_ms / 1000.0) if st_avg_ms > 0 else 0.0

        st_row = BenchmarkRunModel(
            pcap_file=req.pcap_file,
            engine_variant="nexus_single",
            mode="single",
            num_lbs=0,
            workers_per_lb=1,
            total_workers=1,
            total_packets=total_pkts,
            total_bytes=total_bytes,
            duration_ms=round(st_avg_ms, 3),
            packets_per_sec=round(st_pps, 2),
            megabytes_per_sec=round(st_mbps, 3),
            speedup=1.0,
            efficiency=1.0,
            cpu_percent=round(sum(st_cpu) / len(st_cpu), 2) if st_cpu else None,
            peak_rss_mb=round(max(st_rss), 2) if st_rss else None,
            queue_drops=int(st_summary.get("queue_drops", 0)),
            parse_errors=int(st_summary.get("parse_errors", 0)),
        )
        db.add(st_row)
        results.append(st_row)

        # 2. Multi-threaded NEXUS DPI across requested worker counts
        for wc in sorted(set(w for w in req.worker_counts if 1 <= w <= 32)):
            lbs = 2 if wc >= 2 and wc % 2 == 0 else 1
            w_per_lb = wc // lbs
            mt_durations: list[float] = []
            mt_summary: dict = {}
            mt_cpu: list[float] = []
            mt_rss: list[float] = []
            for _ in range(req.repeats):
                ms, cpu, rss, out_txt = _exec_measured(
                    [
                        str(settings.nexus_dpi_exe),
                        "--input",
                        str(in_path),
                        "--mode",
                        "multi",
                        "--lbs",
                        str(lbs),
                        "--workers",
                        str(w_per_lb),
                        "--json-summary",
                    ]
                )
                mt_summary = json.loads(out_txt.strip().splitlines()[-1])
                mt_durations.append(float(mt_summary.get("duration_ms", ms)))
                if cpu is not None:
                    mt_cpu.append(cpu)
                if rss is not None:
                    mt_rss.append(rss)

            mt_avg_ms = sum(mt_durations) / len(mt_durations)
            mt_pps = total_pkts / (mt_avg_ms / 1000.0) if mt_avg_ms > 0 else 0.0
            mt_mbps = (total_bytes / (1024.0 * 1024.0)) / (mt_avg_ms / 1000.0) if mt_avg_ms > 0 else 0.0
            speedup = (st_avg_ms / mt_avg_ms) if mt_avg_ms > 0 else 0.0
            efficiency = speedup / wc if wc > 0 else 0.0

            mt_row = BenchmarkRunModel(
                pcap_file=req.pcap_file,
                engine_variant=f"nexus_multi_{wc}w",
                mode="multi",
                num_lbs=lbs,
                workers_per_lb=w_per_lb,
                total_workers=wc,
                total_packets=int(mt_summary.get("total_packets", total_pkts)),
                total_bytes=int(mt_summary.get("total_bytes", total_bytes)),
                duration_ms=round(mt_avg_ms, 3),
                packets_per_sec=round(mt_pps, 2),
                megabytes_per_sec=round(mt_mbps, 3),
                speedup=round(speedup, 3),
                efficiency=round(efficiency, 3),
                cpu_percent=round(sum(mt_cpu) / len(mt_cpu), 2) if mt_cpu else None,
                peak_rss_mb=round(max(mt_rss), 2) if mt_rss else None,
                queue_drops=int(mt_summary.get("queue_drops", 0)),
                parse_errors=int(mt_summary.get("parse_errors", 0)),
            )
            db.add(mt_row)
            results.append(mt_row)

        # 3. Optional legacy preserved baselines (dpi_simple.exe and dpi_mt.exe)
        if req.include_legacy_baselines:
            settings.captures_dir.mkdir(parents=True, exist_ok=True)
            null_out = settings.captures_dir / "bench_legacy_out.pcap"
            for variant, exe, extra in (
                ("baseline_simple", settings.dpi_simple_exe, []),
                ("baseline_mt", settings.dpi_mt_exe, ["--lbs", "2", "--fps", "2"]),
            ):
                if not exe.exists():
                    continue
                durs: list[float] = []
                cpus: list[float] = []
                rsss: list[float] = []
                for _ in range(req.repeats):
                    ms, cpu, rss, _ = _exec_measured([str(exe), str(in_path), str(null_out), *extra])
                    durs.append(ms)
                    if cpu is not None:
                        cpus.append(cpu)
                    if rss is not None:
                        rsss.append(rss)
                avg_ms = sum(durs) / len(durs)
                wc = 1 if variant == "baseline_simple" else 4
                pps = total_pkts / (avg_ms / 1000.0) if avg_ms > 0 else 0.0
                mbps = (total_bytes / (1024.0 * 1024.0)) / (avg_ms / 1000.0) if avg_ms > 0 else 0.0
                spd = (st_avg_ms / avg_ms) if avg_ms > 0 else 0.0
                row = BenchmarkRunModel(
                    pcap_file=req.pcap_file,
                    engine_variant=variant,
                    mode="single" if wc == 1 else "multi",
                    num_lbs=0 if wc == 1 else 2,
                    workers_per_lb=1 if wc == 1 else 2,
                    total_workers=wc,
                    total_packets=total_pkts,
                    total_bytes=total_bytes,
                    duration_ms=round(avg_ms, 3),
                    packets_per_sec=round(pps, 2),
                    megabytes_per_sec=round(mbps, 3),
                    speedup=round(spd, 3),
                    efficiency=round(spd / wc, 3),
                    cpu_percent=round(sum(cpus) / len(cpus), 2) if cpus else None,
                    peak_rss_mb=round(max(rsss), 2) if rsss else None,
                )
                db.add(row)
                results.append(row)
            try:
                null_out.unlink(missing_ok=True)
            except Exception:
                pass

        db.commit()
        for r in results:
            db.refresh(r)
        return results


engine_manager = EngineManager()
