# PC Hub

PC Hub is a Windows desktop application for discovering, indexing, and managing
files and memory across a small set of trusted PCs.

## Build

```powershell
.\scripts\build.ps1
```

The build output is `dist\pc-hub.exe`.

## Phase 1 quality checks

```powershell
.\scripts\quality.ps1
```

The quality script runs tests, `go vet`, and `govulncheck`.
