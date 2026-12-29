# PC Hub Runbook

## Before the first install

1. Turn on BitLocker and Windows Update on every PC, and two-factor sign-in on
   the account you use for Tailscale.
2. In the Tailscale admin console, open **Access controls** and add the tag and a
   rule that lets PC Hub nodes reach only port 8080 of each other:

   ```json
   "tagOwners": { "tag:pchub": ["autogroup:admin"] },
   "grants": [
     { "src": ["tag:pchub"], "dst": ["tag:pchub"], "ip": ["tcp:8080"] }
   ]
   ```

   Remove the default rule that allows everything, unless other devices need it.
3. Create a signing certificate once, on the PC where you build:

   ```powershell
   New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=PC Hub" -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(5)
   ```

   Export it **without** the private key and import that file on every PC, as
   administrator, into `Cert:\LocalMachine\Root` and
   `Cert:\LocalMachine\TrustedPublisher`. Anything signed with this certificate
   is then trusted, so keep the private key on the build PC only.

## Build a release

```powershell
.\scripts\release.ps1 -Thumbprint <certificate thumbprint>
```

It runs the quality checks, builds, signs, and writes `dist\SHA256SUMS`. Rebuild
monthly with updated libraries (`go get -u ./...`, then the quality script),
because there are no automatic updates. Keep the hash separate from the file.

## Install on each PC

1. Copy `pc-hub.exe` over and compare its hash with the recorded one:

   ```powershell
   Get-FileHash .\pc-hub.exe -Algorithm SHA256
   ```

2. Run `.\pc-hub.exe setup` as the Windows user who will use the dashboard, and
   approve the administrator prompt. The Laptop is `controller`; PC1 and PC2 are
   `peer`. A build without a trusted signature is accepted only after you type
   `UNSIGNED`; do that only when the hash matches.
3. Open the printed link and sign the PC in to your tailnet.
4. When all PCs are installed, run `pc-hub pair` on each one and compare the full
   keys. On PC1 and PC2 pair **only** the Laptop. On the Laptop pair PC1 and PC2.

Run `pc-hub setup` again to change the access mode, folders or keep-awake.
Changing the role ends all pairings of that PC. A shared folder that is moved or
replaced by a link stops being shared until you choose it again.
`pc-hub.exe` is in `C:\Program Files\PCHub`.

Wake-on-LAN also has to be on in the BIOS and in the network card's power
settings, and works best over Ethernet.

## Update, roll back, remove

```powershell
.\pc-hub.exe update C:\path\to\new\pc-hub.exe <recorded sha256>
.\pc-hub.exe rollback
.\pc-hub.exe uninstall
```

A build that does not start is rolled back automatically.

## Lost or stolen laptop

Do this from any other device, in this order:

1. Tailscale admin console: remove the Laptop, then sign out all sessions of your
   account and change its password.
2. On PC1 and PC2: `pc-hub unpair Laptop`. From then on they refuse it even if it
   comes back to the tailnet.
3. Read `C:\ProgramData\PCHub\audit\core-audit.jsonl` on PC1 and PC2 for trim and
   end-process requests you did not make.
4. Change the passwords that were saved on the Laptop.

## Stolen Tailscale account

1. Recover the account, reset two-factor sign-in, and remove unknown devices and
   auth keys in the admin console.
2. Unknown devices cannot use PC Hub, because every PC checks pinned keys. Run
   `pc-hub pair` and compare: it lists every tagged device that is **not** pinned.
3. If a PC's own key may be exposed, uninstall with DELETE, install it again, and
   pair it again everywhere.

## Rebuild a PC

1. On the other PCs: `pc-hub unpair <name>`.
2. Remove the old device in the admin console.
3. Install and pair as above. The file index rebuilds itself.

## Problems

- `logs\net.log` shows scans, their duration, and tailnet state.
- "Indexing is paused" means the PC is on battery or busy. New files still appear.
- "PC Hub is not running for this Windows user" means a service is stopped, or
  setup was run by someone else.

## Acceptance run (task 10.7)

Tick each item on the real PCs before you rely on a release.

- [ ] After a reboot, with nobody signed in, PC1 and PC2 are online on the Laptop.
- [ ] The Laptop on a phone hotspot finds, previews and downloads a photo from PC1.
- [ ] A download over 4 GB, interrupted once, has the same `Get-FileHash` as the original.
- [ ] With PC2 off, search still shows its files, marked offline; Wake starts it.
- [ ] A tailnet device that is untagged, and one that is tagged but not paired, get
      403 from `http://<pc1>:8080/peer/status`.
- [ ] PC1 gets no answer from port 8080 of the Laptop, and 403 from PC2.
- [ ] Another Windows user on the Laptop cannot open the dashboard, read
      `C:\ProgramData\PCHub`, or replace `C:\Program Files\PCHub\pc-hub.exe`.
- [ ] Files in `.ssh`, browser profiles and unshared folders never show in search.
- [ ] `sc.exe qprivs PCHubNet` lists only `SeChangeNotifyPrivilege`.
- [ ] A real iPhone photo (HEIC) and a phone video show thumbnails, the right way up.
- [ ] `lsass.exe` and `pc-hub.exe` have no End button.
- [ ] A folder of damaged images shows placeholders and both services keep running.
- [ ] Ending each service in Task Manager brings it back within a minute.
- [ ] Turning Wi-Fi off and on recovers without help.
- [ ] `update` with a wrong hash is refused; `update` then `rollback` works.
- [ ] `unpair` cuts the Laptop off at once.
- [ ] After two days, CPU and memory of both services are within your budget.
