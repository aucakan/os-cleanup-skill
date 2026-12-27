# Safety Guardrails & LLM Execution Playbook

This playbook defines **how the LLM agent reasons over scanner JSON reports** before proposing or running any deletion. Deterministic scripts find candidates quickly; **your contextual intelligence eliminates false positives and prevents system damage.**

## 1. Fail-Closed Protection Rules (Never Violate)

Both `_common.py` and `_planner.py` enforce fail-closed guardrails. Never bypass them:

- **OS Core Roots & Registry Roots:**
  - Windows: `%SystemDrive%\Windows`, `System32`, `SysWOW64`, `WinSxS`, `Windows\Installer` (and **all** child `.msi`/`.msp` files inside it), `Program Files`, `Program Files (x86)`, `Common Files`, `ProgramData`, `Users`, `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `WindowsApps` (use `Remove-AppxPackage` only), and core Registry root keys (`HKLM\SOFTWARE`, `HKCU\Software`, `HKLM\SYSTEM\CurrentControlSet\Services`, `...\Uninstall`, `...\Run`, `...\Classes`, `...\Microsoft`).
  - macOS: `/`, `/System`, `/usr`, `/bin`, `/sbin`, `/Library/Apple`, SIP-protected paths, top-level `/Library/*`, `~`, `~/Library`, and top-level `~/Library/*` category folders (`Application Support`, `Caches`, `Containers`, `Preferences`, `LaunchAgents`, etc.).
- **Currently Active Processes (Binary AND Parent Directory):**
  If `C:\Program Files\Docker\Docker Desktop.exe` is running, **both** the binary and its parent folder `C:\Program Files\Docker` are marked `protected: true`. Quit the app cleanly first before re-scanning.
- **Credentials, Agents, Personal Data & Cloud Roots:**
  `.ssh`, `.gnupg`, `.gemini`, `.claude`, `.codex`, macOS `Keychains`, cloud sync folders (`OneDrive`, `iCloud Drive` / `Mobile Documents`, `Dropbox`, `Google Drive`), and user `Desktop`/`Documents`/`Downloads`/`Pictures`/`Music`/`Videos` roots on any drive.
- **Browser Signed Databases:**
  Never edit or delete `Secure Preferences`, `Login Data`, `Cookies`, or `Local State` inside an **actively installed** browser profile. Guide users to browser extension settings instead.

## 2. Reversible-First Cleanup Default

- **Windows User Files (`clean_user.ps1`):** Default uses `.NET` Recycle Bin soft-delete (`Microsoft.VisualBasic.FileIO.FileSystem::DeleteDirectory/DeleteFile(..., 'SendToRecycleBin')`) and unlinks NTFS junctions/symlinks safely without recursion.
- **macOS User Files (`clean_user.zsh`):** Default unlinks symlinks directly, uses macOS native `/usr/bin/trash` on verified absolute paths, falls back to parameterized JXA (`NSFileManager.trashItemAtURL` via `argv` — zero string interpolation, zero Finder Automation prompt), and finally stages into `~/.Trash/os_cleanup_<ts>/` without ever silently escalating to `rm -rf`.
- **Opt-In `--permanent`:** Only pass `--permanent` to `plan` when the user explicitly requests permanent deletion (e.g., freeing massive caches immediately without filling Recycle Bin / Trash).
- **Windows Registry & System Text Integrity:**
  - Registry values are removed via literal `.NET` `[Microsoft.Win32.Registry]` (no PowerShell `-Name` wildcard bugs on `[ ] * ?`) after `reg.exe export` backups.
  - `PATH` edits preserve `REG_EXPAND_SZ` (`%SystemRoot%`) using `DoNotExpandEnvironmentNames` + `ExpandString`.
  - `PcaAppLaunchDic.txt` edits preserve native BOM-less ANSI encoding (`[System.Text.Encoding]::Default`).

## 3. False-Positive Filtering Rubric (LLM Step)

Before presenting findings to the user, inspect `--output` JSON carefully:

1. **Check `warnings` & `probe_status` First:**
   If macOS reports missing Full Disk Access or `sfltool_btm: skipped_no_privilege`, or Windows reports `bam_traces`/`prefetch: skipped_no_privilege` or `powershell_batch: timeout`, tell the user explicitly which layers were skipped.
2. **Shared Vendor Parent Trap:**
   Never delete shared parents (`Google`, `Adobe`, `Microsoft`, `JetBrains`, `Apple`, `Valve`, `ASUS`) if sibling apps remain installed. Target only the specific child app folder.
3. **High-Risk Bloat Guard:**
   `Docker`, `WSL`, `OrbStack`, `Lima`, `UTM`, `Xcode Archives`, `Xcode CoreSimulator Devices`, `MobileSync/Backup`, and `ProgramData\Package Cache` are `risk="high"` because deleting them destroys VMs, builds, or backups. Always explain consequences clearly before touching them.
4. **Estimated Sizes (`size_estimated: true`):**
   Directories exceeding 20,000 files show a `+` suffix (e.g., `4.12 GB+`) indicating the actual disk usage is at least that amount.
5. **Driver / Hardware Coupling Trap:**
   `pnputil` OEM `.inf` packages and kernel `.sys` drivers may belong to currently unplugged peripherals. Keep them in High Risk / Admin review and avoid `/force` unless confirmed unused.

## 4. Communication Style

- Always respond in the **user's language** (Turkish, English, etc.).
- Explain *what* each finding is in plain language (never force users to guess what `StartupApproved`, `Package Cache`, `Daemon Containers`, or `cfprefsd` is).
- Require **explicit user confirmation** before executing any cleanup script, and run `verify` afterward.
