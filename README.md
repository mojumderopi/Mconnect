# PC Hub

PC Hub finds, previews and downloads files and manages memory across a small set
of your own Windows PCs, over a private tailnet and without opening any port to
the internet.

One program runs as two Windows services: `core` (privileged, no network) and
`net` (low rights: dashboard, index, tailnet). See
[the pipe contract](docs/pipe-contract.md), [the API contract](docs/api-contract.md)
and [the threat list](docs/threat-list.md).

## Build

```powershell
.\scripts\build.ps1
```

The build output is `dist\pc-hub.exe`.

## Quality checks

```powershell
.\scripts\quality.ps1
```

The quality script runs tests, `go vet`, and `govulncheck`.

## Install and use

Follow [the runbook](docs/runbook.md). In short: `pc-hub setup` on every PC, then
`pc-hub pair`, then open PC Hub from the Start menu.

HEIC photos and MP4, MOV and MKV videos (H.264 or HEVC) get thumbnails without any
Windows codec. Other videos, such as WebM and AVI, show a placeholder. All of them
open by downloading.
