# NEXUS DPI — Windows Setup & Execution Guide

## 1. Prerequisites (Windows 10/11 x64)

1. **Modern C++17 Toolchain + CMake**:
   ```powershell
   winget install --id BrechtSanders.WinLibs.POSIX.UCRT --exact --source winget
   winget install --id Kitware.CMake --exact --source winget
   ```
   *(If an older 32-bit `C:\MinGW\bin` is ahead in `PATH`, prepend WinLibs `mingw64\bin` in your terminal session.)*
2. **Python 3.11+** (verified on Python `3.13.1`)
3. **Node.js 20+** (verified on Node `v24.14.0`)
4. **Optional — Npcap (for Live Windows Capture)**:
   - Install Npcap from https://npcap.com/ (requires Administrator privileges / UAC).
   - Select **"Install Npcap in WinPcap API-compatible Mode"** if needed, or keep default `\System32\Npcap\wpcap.dll` (NEXUS DPI searches `System32\Npcap\wpcap.dll` first).
   - Live capture on restricted adapters may require running the backend/engine from an elevated Administrator PowerShell.
   - Offline PCAP analysis and filtering work **without** Npcap or admin privileges.

## 2. Build the C++ DPI Engine & Baselines

```powershell
$env:PATH = "C:\Users\Aadithya\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin;C:\Program Files\CMake\bin;" + $env:PATH
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

## 3. Set Up Python Backend

```powershell
python -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\backend\.venv\Scripts\python.exe -m pytest backend\tests\test_backend.py -v
```

## 4. Set Up React Frontend

```powershell
cd frontend
npm install
npm run build
cd ..
```

## 5. Run the Full Platform

Open two PowerShell terminals (or use `scripts\start_nexus.ps1`):

**Terminal 1 — FastAPI Backend (port 8000, IPC TCP 9100):**
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — Vite React Dashboard (port 5173):**
```powershell
cd frontend
npm run dev
```

Open `http://localhost:5173` in your browser.
