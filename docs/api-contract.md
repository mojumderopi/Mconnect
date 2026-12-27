# PC Hub API Contract

All local routes are served by `127.0.0.1:8080`. Peer routes use tsnet port
8080 only.

## Local routes

| Route | Purpose |
|---|---|
| `GET /api/devices` | Device status |
| `GET /api/search?q=&type=&device=` | Search local manifest |
| `GET /api/devices/{device}/thumb?id=` | Cached thumbnail |
| `GET /api/devices/{device}/file?id=` | Preview/download by indexed ID |
| `GET /api/devices/{device}/processes` | Process list |
| `POST /api/devices/{device}/trim` | Trim working sets |
| `POST /api/devices/{device}/kill` | End process |

## Peer routes

| Route | Purpose |
|---|---|
| `GET /peer/status` | Online state and resource state |
| `GET /peer/manifest?since=` | Indexed manifest changes |
| `GET /peer/thumb?id=` | Cached thumbnail |
| `GET /peer/file?id=` | Read-only file stream |
| `GET /peer/processes` | Process list |
| `POST /peer/trim` | Trim working sets |
| `POST /peer/kill` | End process |

## Limits

- Request URL: 16 KiB
- JSON body: 64 KiB
- Search query: 256 characters
- Search results: 500
- Thumbnail: 20 MiB source; 2048 square pixels
- File download: range support; 2 GiB per range
- Request timeout: 30 seconds
- Peer rate limit: 60 requests/minute/device; burst 10

JSON errors use `{"error":{"code":"string","message":"string"}}`. Security
failures do not reveal policy details. Unknown routes and fields are rejected.
