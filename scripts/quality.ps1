$ErrorActionPreference = "Stop"

Set-Location (Join-Path $PSScriptRoot "..")

$go = Get-Command go -ErrorAction SilentlyContinue
if (-not $go) {
    $fallback = Join-Path ${env:ProgramFiles} "Go\bin\go.exe"
    if (Test-Path $fallback) {
        $go = $fallback
    } else {
        throw "Go toolchain not found."
    }
}

& $go test ./...
if ($LASTEXITCODE -ne 0) { throw "go test failed" }

& $go vet ./...
if ($LASTEXITCODE -ne 0) { throw "go vet failed" }

$govulncheck = Get-Command govulncheck -ErrorAction SilentlyContinue
if ($govulncheck) {
    & $govulncheck ./...
} else {
    & $go run golang.org/x/vuln/cmd/govulncheck@latest ./...
}
if ($LASTEXITCODE -ne 0) { throw "govulncheck failed" }

Write-Host "Repository quality checks passed"
