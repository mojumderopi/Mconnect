# PC Hub API Contract

All local routes are served by `127.0.0.1:8080`. Peer routes use tsnet port
8080 only, and only on peers: the controller opens no tailnet port.

## Local routes

Every route except `/api/session` needs the session cookie and the
`X-PC-Hub-Token` header. A download may use a `ticket` instead of the header.

| Route | Purpose |
|---|---|
| `POST /api/session` | Exchange a one-time `code` for the cookie and token |
| `GET /api/devices` | Device status, last seen, and whether indexing is paused |
| `GET /api/search?q=&type=&device=&limit=&offset=` | Search local manifest; type `photo` means all images and videos |
| `GET /api/trim-settings`, `POST /api/trim-settings` | Automatic trim of this PC |
| `GET /api/devices/{device}/thumb?id=` | Cached thumbnail |
| `GET /api/devices/{device}/file?id=` | Download by indexed ID; `preview=1` shows safe types inline |
| `GET /api/devices/{device}/ticket?id=` | Ticket that lets the browser download this one file |
| `GET /api/devices/{device}/processes` | Process list |
| `POST /api/devices/{device}/trim` | Trim working sets |
| `POST /api/devices/{device}/kill` | End process |
| `POST /api/devices/{device}/wake` | Send Wake-on-LAN here and through online peers |

## Peer routes

The caller must be tagged `tag:pchub` and be the pinned controller.

| Route | Purpose |
|---|---|
| `GET /peer/status` | CPU, RAM and network card addresses |
| `GET /peer/manifest?since=` | Up to 1000 file changes numbered after `since`, with `generation`, `cursor`, `more` |
| `GET /peer/thumb?id=` | Cached thumbnail |
| `GET /peer/file?id=` | Read-only file stream with ranges |
| `GET /peer/processes` | Process list |
| `POST /peer/trim` | Trim working sets |
| `POST /peer/kill` | End process |
| `POST /peer/wake` | Broadcast a Wake-on-LAN packet for `mac` |

## Limits

- Request URL: 16 KiB
- JSON body: 64 KiB
- Search query: 256 characters
- Search results: 500 per request
- Preview: images 20 MiB, text 1 MiB
- Thumbnail: JPEG, PNG, GIF, WebP and HEIC up to 20 MiB; H.264 and HEVC video in
  MP4, MOV and MKV of any size; 64 million pixels source; 320 pixels output; 10 seconds;
  768 MiB of memory; 512 MiB cache
- File download: range support, any size, 12 hours
- Request timeout: 30 seconds
- Peer rate limit: 60 requests/minute/device, burst 10; thumbnails, files and
  manifests 20/second/device, burst 100

JSON errors use `{"error":{"code":"string","message":"string"}}`. Security
failures do not reveal policy details. Unknown routes and fields are rejected.
