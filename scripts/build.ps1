$ErrorActionPreference = "Stop"

Set-Location (Join-Path $PSScriptRoot "..")

$go = Get-Command go -ErrorAction SilentlyContinue
if (-not $go) {
    $fallback = Join-Path ${env:ProgramFiles} "Go\bin\go.exe"
    if (Test-Path $fallback) {
        $go = $fallback
    } else {
        throw "Go toolchain not found. Install Go and reopen the terminal."
    }
}

New-Item -ItemType Directory -Force -Path "dist" | Out-Null

# noasm: assembly in the video decoders would escape the bounds checks of Go.
& $go build -tags noasm -trimpath -o "dist\pc-hub.exe" "./cmd/pc-hub"
if ($LASTEXITCODE -ne 0) {
    throw "PC Hub build failed."
}

Write-Host "Built dist\pc-hub.exe"
