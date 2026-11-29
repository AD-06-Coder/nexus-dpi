$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$WinLibs = "C:\Users\Aadithya\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin"
if (Test-Path $WinLibs) {
    $env:PATH = "$WinLibs;C:\Program Files\CMake\bin;" + $env:PATH
}

if (-not (Test-Path "$RepoRoot\build\dpi-engine\nexus_dpi.exe")) {
    Write-Host "Building NEXUS DPI C++ engine..."
    cmake -S $RepoRoot -B "$RepoRoot\build" -G Ninja -DCMAKE_BUILD_TYPE=Release
    cmake --build "$RepoRoot\build"
}

Write-Host "Starting FastAPI backend on http://127.0.0.1:8000 (IPC TCP 9100)..."
$backendProc = Start-Process -FilePath "$RepoRoot\backend\.venv\Scripts\python.exe" `
    -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" `
    -WorkingDirectory "$RepoRoot\backend" -PassThru

Write-Host "Starting Vite React dashboard on http://localhost:5173..."
$frontendProc = Start-Process -FilePath "npm.cmd" `
    -ArgumentList "run", "dev" `
    -WorkingDirectory "$RepoRoot\frontend" -PassThru

Write-Host "NEXUS DPI running. Press Enter to stop both servers."
Read-Host | Out-Null
Stop-Process -Id $backendProc.Id -Force -ErrorAction SilentlyContinue
Stop-Process -Id $frontendProc.Id -Force -ErrorAction SilentlyContinue
