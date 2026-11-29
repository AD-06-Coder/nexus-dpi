#!/usr/bin/env python3
"""
Controlled ST vs. MT benchmark runner for NEXUS DPI.
Records real wall-clock timings, PPS, MB/s, Speedup, Efficiency, and RSS/CPU.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import time

import psutil

REPO_ROOT = Path(__file__).resolve().parents[1]
BUILD_DIR = REPO_ROOT / "build"
NEXUS_EXE = BUILD_DIR / "dpi-engine" / "nexus_dpi.exe"
SIMPLE_EXE = BUILD_DIR / "dpi_simple.exe"
MT_EXE = BUILD_DIR / "dpi_mt.exe"

WINLIBS_BIN = (
    r"C:\Users\Aadithya\AppData\Local\Microsoft\WinGet\Packages"
    r"\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin"
)


def make_env() -> dict[str, str]:
    env = os.environ.copy()
    if Path(WINLIBS_BIN).exists():
        env["PATH"] = WINLIBS_BIN + os.pathsep + env.get("PATH", "")
    return env


def run_once(cmd: list[str], env: dict[str, str]) -> tuple[float, dict | None, float | None]:
    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        t0 = time.perf_counter()
        proc = subprocess.Popen(
            cmd,
            stdout=out_f,
            stderr=err_f,
            cwd=str(REPO_ROOT),
            env=env,
        )
        peak_rss_mb = 0.0
        try:
            p = psutil.Process(proc.pid)
            while proc.poll() is None:
                try:
                    rss = p.memory_info().rss / (1024.0 * 1024.0)
                    if rss > peak_rss_mb:
                        peak_rss_mb = rss
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    break
                time.sleep(0.01)
        except Exception:
            proc.wait()
        proc.wait()
        wall_ms = (time.perf_counter() - t0) * 1000.0
        out_f.seek(0)
        err_f.seek(0)
        out_txt = out_f.read().decode("utf-8", errors="replace").strip()
        err_txt = err_f.read().decode("utf-8", errors="replace").strip()
        if proc.returncode != 0:
            raise RuntimeError(err_txt or f"Exit {proc.returncode}")
        summary = None
        if out_txt.startswith("{"):
            summary = json.loads(out_txt.splitlines()[-1])
        return wall_ms, summary, (peak_rss_mb if peak_rss_mb > 0 else None)


def benchmark_dataset(pcap_rel: str, repeats: int = 3) -> list[dict]:
    pcap_path = REPO_ROOT / pcap_rel
    env = make_env()
    tmp_out = REPO_ROOT / "captures" / "bench_tmp_out.pcap"
    tmp_out.parent.mkdir(parents=True, exist_ok=True)

    configs = [
        ("nexus_single", 1, [str(NEXUS_EXE), "--input", str(pcap_path), "--mode", "single", "--json-summary"]),
        ("nexus_multi_1w", 1, [str(NEXUS_EXE), "--input", str(pcap_path), "--mode", "multi", "--lbs", "0", "--workers", "1", "--json-summary"]),
        ("nexus_multi_2w", 2, [str(NEXUS_EXE), "--input", str(pcap_path), "--mode", "multi", "--lbs", "1", "--workers", "2", "--json-summary"]),
        ("nexus_multi_4w", 4, [str(NEXUS_EXE), "--input", str(pcap_path), "--mode", "multi", "--lbs", "2", "--workers", "2", "--json-summary"]),
        ("nexus_multi_8w", 8, [str(NEXUS_EXE), "--input", str(pcap_path), "--mode", "multi", "--lbs", "2", "--workers", "4", "--json-summary"]),
        ("baseline_simple", 1, [str(SIMPLE_EXE), str(pcap_path), str(tmp_out)]),
        ("baseline_mt_4w", 4, [str(MT_EXE), str(pcap_path), str(tmp_out), "--lbs", "2", "--fps", "2"]),
    ]

    rows: list[dict] = []
    st_ref_ms: float | None = None
    total_packets = 0
    total_bytes = 0

    for variant, workers, cmd in configs:
        engine_durations: list[float] = []
        wall_durations: list[float] = []
        rss_vals: list[float] = []
        for _ in range(repeats):
            wall_ms, summary, rss = run_once(cmd, env)
            wall_durations.append(wall_ms)
            if summary:
                total_packets = int(summary["total_packets"])
                total_bytes = int(summary["total_bytes"])
                engine_durations.append(float(summary["duration_ms"]))
            else:
                engine_durations.append(wall_ms)
            if rss is not None:
                rss_vals.append(rss)

        avg_ms = sum(engine_durations) / len(engine_durations)
        avg_wall_ms = sum(wall_durations) / len(wall_durations)
        if variant == "nexus_single":
            st_ref_ms = avg_ms

        secs = avg_ms / 1000.0
        pps = total_packets / secs if secs > 0 else 0.0
        mbps = (total_bytes / (1024.0 * 1024.0)) / secs if secs > 0 else 0.0
        speedup = (st_ref_ms / avg_ms) if (st_ref_ms and avg_ms > 0) else 1.0
        efficiency = speedup / workers if workers > 0 else 0.0

        rows.append({
            "dataset": pcap_rel,
            "variant": variant,
            "workers": workers,
            "repeats": repeats,
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "avg_duration_ms": round(avg_ms, 3),
            "min_duration_ms": round(min(engine_durations), 3),
            "max_duration_ms": round(max(engine_durations), 3),
            "avg_wall_ms": round(avg_wall_ms, 3),
            "pps": round(pps, 1),
            "mb_per_sec": round(mbps, 2),
            "speedup_vs_nexus_st": round(speedup, 3),
            "efficiency": round(efficiency, 3),
            "peak_rss_mb": round(max(rss_vals), 2) if rss_vals else None,
        })

    if tmp_out.exists():
        tmp_out.unlink()
    return rows


def main() -> None:
    datasets = [
        "test-data/small_1k.pcap",
        "test-data/medium_20k.pcap",
        "test-data/large_100k.pcap",
    ]
    all_rows: list[dict] = []
    for ds in datasets:
        print(f"Benchmarking {ds}...", flush=True)
        all_rows.extend(benchmark_dataset(ds, repeats=3))

    payload = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "results": all_rows,
    }
    out_json = REPO_ROOT / "docs" / "benchmark_data.json"
    out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Saved results to {out_json}")


if __name__ == "__main__":
    main()
