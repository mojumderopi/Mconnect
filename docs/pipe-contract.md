# Privileged Core Pipe Contract

The named-pipe server accepts one length-prefixed JSON request and one JSON
response. It does not execute strings or programs.

| Command | Fields | Limits |
|---|---|---|
| `ping` | none | 64-byte request |
| `status` | none | 64-byte request |
| `list_folder` | `path`, `access_mode`, `device_id` | path 32767 bytes |
| `open_file` | `file_id`, `access_mode`, `device_id`, `offset`, `length` | ID 128 chars; length <= 512 MiB |
| `processes` | none | 64-byte request |
| `trim` | `process_id`, `confirmed`, `device_id` | process_id 1..2^32-1 |
| `kill` | `process_id`, `start_time_unix_ms`, `confirmed`, `device_id` | confirmed required; timestamps exact |
| `set_policy` | `access_mode`, `folders`, `device_id` | max 1024 folders; 32767 bytes each |

Time limits: 5 seconds per request, 30 seconds per open handle operation.
Maximum response: 16 MiB. Unknown commands and fields are refused.

Audit records are required for trim, kill, and policy changes.
