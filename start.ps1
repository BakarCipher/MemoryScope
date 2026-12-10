$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (!(Test-Path '.venv/Scripts/python.exe')) { python -m venv .venv }
if (!(Test-Path 'frontend/dist/index.html')) { Push-Location frontend; npm ci; npm run build; Pop-Location }
& ./.venv/Scripts/python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8765
