# PC Hub Agent Instructions

## Build and verify

- Windows is the target platform.
- Use Go 1.27 or newer.
- Build with `.\scripts\build.ps1`.
- Run `go test ./...`, `go vet ./...`, and the repository quality script before
  finishing a task.
- Keep changes small enough to review in one sitting.

## Security rules

These rules apply to every task and are never traded for speed:

1. The network service never runs as administrator or SYSTEM.
2. The privileged core opens no network port and exposes only a fixed command
   allowlist. Never execute a program or shell string.
3. Deny by default: unknown devices, routes, files, and commands are refused.
4. The core checks file policy on the final resolved path. Traversal, junction,
   short-name, stream, and symbolic-link escapes are denied.
5. Only the Laptop can control PC1 and PC2 unless pairing is changed locally.
   PC1 cannot control PC2 or the Laptop.
6. Access mode and pairing changes require local administrator approval.
7. Untrusted file names and metadata are only parsed or displayed by low-
   privilege code.
8. No secrets in source, logs, configuration, or Git.

The implementation must also:

- Listen for the local dashboard only on `127.0.0.1`.
- Check peer callers with tsnet `WhoIs` and pinned device keys.
- Require Host, Origin, and a per-run token for local API requests.
- Use indexed file IDs instead of caller-supplied paths.
- Include process start time in every kill request.
- Keep privileged core operations behind the named-pipe boundary.
- Log no authentication tokens, pairing keys, or private file content.

## Code style

- Use descriptive Go package names and small, testable functions.
- Return errors to callers; do not silently fall back from security failures.
- Set bounded request sizes and explicit network timeouts.
- Add tests for every security-sensitive branch.
- For security tasks, write failing tests before the implementation.
- Keep generated output in `dist/`; never commit binaries or local secrets.
- Follow existing contracts. Contract changes require their own task.
