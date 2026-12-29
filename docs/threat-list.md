# PC Hub Threat List

| Threat | Defence | Test |
|---|---|---|
| Lost laptop | Revoke and block the Laptop pairing; no PC1/PC2 control until re-paired locally | T-LAPTOP-REVOCATION |
| Stolen Tailscale account | Require 2FA, tagged-device keys, key pinning, and immediate account/device removal | T-ACCOUNT-2FA |
| Hostile website | Loopback-only local server, one-time code over an owner-only pipe, Host/Origin allowlists, per-run token, CSP | T-HOSTILE-WEB |
| Hostile file | Never parse untrusted content in the privileged core; size/type limits; thumbnails made in a low-integrity worker with memory and time limits that cannot read PC Hub's data; video decoders built without assembly | T-HOSTILE-FILE |
| Local user | Restrict named pipe, configuration, state, and data directories; require administrator approval | T-LOCAL-USER |
| Unpaired or untagged peer | Refuse at every peer route using tsnet `WhoIs`, tags, and pinned public keys | T-UNKNOWN-PEER |
| File escape | Final resolved path policy check denies traversal, junctions, streams, short names, and links | T-FILE-ESCAPE |
| Wrong process ended | Require PID and exact process start time; reject stale/protected processes | T-PROCESS-RACE |
| Secret disclosure | Redact tokens and keys; never log private file content or config secrets | T-SECRET-LOG |
| Service compromise | Network service is low-rights and core has no network listener or shell execution | T-SERVICE-BOUNDARY |

Known limits:

- A hard link is another real name of the same file, so a blocked file is shared if
  someone who can change it links it into a shared folder.
- The thumbnail worker can still open network connections. An AppContainer would
  stop that.
- A program that takes a pipe name first keeps that service from starting. It gets
  no data, because callers check who owns the pipe.

No defence guarantees isolation. Windows updates and BitLocker remain mandatory.
