# PC Hub Code Review

Date: 28 December 2026

Review scope: current repository state after Phase 6.

## Status

All eight findings below are fixed as of 29 December 2026.

| # | Fix | Test |
|---|---|---|
| 1 | A controller accepts no peer calls and opens no tailnet port; a peer accepts only its pinned, tagged controller | `mesh: TestOnlyPinnedTaggedControllerMayCallPeer` |
| 2 | One-time code handed out over a pipe that Windows opens only for the owner and administrators | `local: TestLocalHandlerSessionAndDevices`, `security: TestSignInCodeWorksOnce` |
| 3 | The core duplicates a real read-only handle into the network service | `core: TestPipeHandsOverReadOnlyHandle` |
| 4 | Identity, protection and termination use one handle | `core: TestKillChecksStartTimeAndProtection` |
| 5 | `set_policy` removed; policy comes from administrator-only `config.json` | `pipe: TestDecodeFrameRefusesPolicyChange` |
| 6 | A PC is online only after it answers; last contact is stored | `peer: TestRegistrySyncsAndReportsRealReachability` |
| 7 | Change log with resumable cursors and database generations | `index: TestManifestSync` |
| 8 | `LIKE ? ESCAPE '\'` | `index: TestSearchTreatsWildcardsLiterally` |

Also found and fixed while doing this work:

- Junctions inside a shared folder escaped the file policy, and files below
  `.ssh` or a browser profile were allowed (`core: TestPolicyEscapes`,
  `TestPolicyBlocksBelowBlockedFolders`).
- Forwarded peer responses were cancelled before their body was read, and trim
  and kill requests could be sent twice (`peer: TestOnlyReadsAreRetried`).
- Core responses above 64 KiB were dropped.
- The automatic trim setting was never used, and inline styles broke the page's
  own content security policy.

## High-confidence bugs

### 1. Peer devices can control a controller

**Severity:** High

**Location:** [internal/mesh/pairing.go](/C:/Users/pc/Desktop/Mconnect/internal/mesh/pairing.go:123)

Only peer-role callers are rejected when the local role is `peer`. On a
controller, pinned peer devices remain accepted and can reach trim and kill
routes.

**Fix:** Reject peer-role callers on controller nodes. Enforce controller-to-peer
calls and deny peer-to-controller control requests.

### 2. Local session issuance has no Windows-user authorization

**Severity:** High

**Locations:**

- [internal/api/local/handler.go](/C:/Users/pc/Desktop/Mconnect/internal/api/local/handler.go:61)
- [internal/security/local.go](/C:/Users/pc/Desktop/Mconnect/internal/security/local.go:67)

The `/api/session` route bypasses `CheckAPI` and issues both the bearer token and
session cookie based only on Host and optional Origin checks.
`LocalGuard.Owner` is never verified. Any local process or other signed-in Windows
user can obtain the session and call authenticated control APIs.

**Fix:** Bind session issuance to the owning Windows user/session and reject callers
that cannot prove that identity.

### 3. Read-only file handles are not actually transferred

**Severity:** High

**Location:** [internal/core/server.go](/C:/Users/pc/Desktop/Mconnect/internal/core/server.go:69)

The core opens and immediately closes a file, then returns only a JSON
`"handle":"read-only"` field. No Windows handle is duplicated or handed across
the named pipe.

**Fix:** Implement a real read-only handle duplication and a safe named-pipe handle
transfer protocol, or return bytes through a separately validated streaming
channel.

### 4. Kill may terminate a reused PID

**Severity:** Medium

**Location:** [internal/core/process_windows.go](/C:/Users/pc/Desktop/Mconnect/internal/core/process_windows.go:167)

Start time is checked through one process handle, protection is checked through
a separate process listing, and termination opens yet another handle. A PID
reuse between these operations can terminate the wrong process.

**Fix:** Open the target once, verify the supplied start time and protected state
through that same handle, and terminate that handle.

### 5. Network service can alter privileged file policy

**Severity:** Medium

**Locations:**

- [internal/core/server.go](/C:/Users/pc/Desktop/Mconnect/internal/core/server.go:77)
- [internal/core/pipe_windows.go](/C:/Users/pc/Desktop/Mconnect/internal/core/pipe_windows.go:15)

The pipe ACL grants the Network Service full access, and `set_policy` accepts
`allow_all` without administrator approval.

**Fix:** Remove `set_policy` from the network-facing pipe interface or require
administrator authorization for policy changes.

### 6. Offline devices are reported as online

**Severity:** Medium

**Locations:**

- [internal/api/peer/handler.go](/C:/Users/pc/Desktop/Mconnect/internal/api/peer/handler.go:119)
- [internal/api/local/handler.go](/C:/Users/pc/Desktop/Mconnect/internal/api/local/handler.go:145)

Peer status hardcodes `online: true`. The local dashboard also marks every
configured peer online whenever a host exists.

**Fix:** Record actual peer reachability and last-seen data, and mark configured
but unreachable devices offline.

### 7. Manifest sync is unimplemented

**Severity:** Medium

**Location:** [internal/api/peer/handler.go](/C:/Users/pc/Desktop/Mconnect/internal/api/peer/handler.go:132)

The peer manifest route always returns empty `changed` and `deleted` lists.

**Fix:** Return manifest rows and deletions changed after the supplied cursor or
timestamp, and persist the cursor across interrupted transfers.

### 8. Search wildcards are not escaped correctly

**Severity:** Low

**Locations:**

- [internal/index/indexer.go](/C:/Users/pc/Desktop/Mconnect/internal/index/indexer.go:323)
- [internal/index/indexer.go](/C:/Users/pc/Desktop/Mconnect/internal/index/indexer.go:396)

`_` and `%` are escaped, but the SQL query has no `ESCAPE` clause, so SQLite
may still interpret wildcard characters.

**Fix:** Use a parameterized `LIKE ? ESCAPE '\'` clause or remove wildcard
patterns and use literal substring matching.
