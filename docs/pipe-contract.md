# Privileged Core Pipe Contract

The named pipe `\\.\pipe\PC-Hub-Core` accepts one length-prefixed JSON request
and returns one JSON response per connection. It does not execute strings or
programs. Only SYSTEM, administrators and the `NT SERVICE\PCHubNet` account can
connect, and the client checks that SYSTEM or administrators own the pipe.

| Command | Fields | Result |
|---|---|---|
| `ping` | none | `"pong"` |
| `status` | none | `cpu_percent`, `ram_used_bytes`, `ram_total_bytes`, `on_battery` |
| `roots` | none | Final paths of the shared folders |
| `list_folder` | `path`, `after` | `path`, up to 5000 `entries` whose names sort after `after`, `more` |
| `changes` | none | `folders` changed since the last call (max 4096), `overflow` |
| `open_file` | `path` | `handle`: read-only, already duplicated into the calling process |
| `processes` | none | Process list |
| `trim` | `process_id`, `confirmed`, `device_id` | `before`, `after` |
| `kill` | `process_id`, `start_time_unix_ms`, `confirmed`, `device_id` | none |

Limits: request 64 KiB, response 16 MiB, path 32767 bytes, 5 seconds to send a
request, 30 seconds to answer it. Unknown commands and fields are refused.

There is no command to change the policy. The core reads the access mode and
folders from `config.json`, which only administrators can write, when it starts.

Paths come from the index, never from an API caller. The core checks the final
path of the handle it opened and refuses any path that differs from it.

Audit records are written for trim, kill, and the policy at every start, to
`audit\core-audit.jsonl`, which the network service cannot open.

## Sign-in pipe

The network service answers on `\\.\pipe\PC-Hub-SignIn` with the same framing.
Only the owner's Windows account and administrators can connect.

| Command | Result |
|---|---|
| `sign_in` | `url` with a one-time code, valid for one minute |
| `state` | Tailnet state, sign-in link, this PC's key, tagged devices |
