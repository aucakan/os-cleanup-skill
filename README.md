# os-cleanup-skill

Read-only OS residue auditor, full-disk analyzer, and reversible cleanup planner for **macOS** and **Windows**. Built as a zero-dependency Python stdlib skill for AI coding agents (Antigravity, Claude Code, Codex, Gemini CLI) or direct CLI use.

```text
$ uv run --no-project skills/os-cleanup-skill/scripts/cleanup_audit.py disk --limit 50 --output disk.json
Volume: 248.40 GB used / 512.00 GB total (Free: 263.60 GB, Purgeable: 12.60 GB)
Scanned: 164.20 GB (418,900 files in 8.4s) | APFS System Volumes: 42.10 GB
Virtual Mounts: OrbStack:/OrbStack (38.50 GB), iOS Simulator Runtimes (15.40 GB)

$ uv run --no-project skills/os-cleanup-skill/scripts/cleanup_audit.py audit --limit 250 --output audit.json
Findings: 14 total | Reclaimable: 642.10 MB | Warnings: Full Disk Access partial, sfltool dumpbtm requires sudo

$ uv run --no-project skills/os-cleanup-skill/scripts/cleanup_audit.py plan --input audit.json --ids id1,id2 --include-elevated --script-dir ./out --output plan.json
Delete mode: soft_delete_reversible | User: 8 (Trash) | Elevated: 2 (0700 quarantine)
```

## Architecture

Deterministic scanner collects facts; the agent supplies context.

1. **Discover (read-only):** `disk`, `audit`, `hunt`, `snapshot`, `bloat`, `inventory` emit structured JSON and surface privilege or Full Disk Access gaps explicitly via `warnings` and `probe_status`.
2. **Filter:** The agent separates true leftovers from shared vendor folders, embedded app helpers, and active runtimes.
3. **Plan (fail-closed):** `plan` requires explicit selectors (`--ids`, `--risk`, or `--layers`) and writes separate reviewable user and elevated scripts (`.zsh` / `.ps1`).
4. **Verify:** `verify` runs an untruncated re-scan preserving exact scope, classifies degraded probes as `indeterminate` rather than resolved, and reports observed volume free-space delta.

## Coverage

| Platform | Scope |
| :--- | :--- |
| **macOS** | APFS single-pass full-disk analyzer (sparse/iCloud-dataless-aware, hardlink-deduplicated, purgeable & `AssetsV2`/virtual-mount telemetry), `LaunchAgents`/`LaunchDaemons`/`launchctl`, `sudo sfltool dumpbtm`, `~/Library` & `/Library` (with `codesign` App Group ownership & embedded helper detection), `pkgutil` BOMs, `systemextensionsctl`, `crontab`, browser `NativeMessagingHosts`, dangling symlinks, orphaned Homebrew Caskroom, dev/AI/VM bloat, `tmutil` local snapshots. |
| **Windows** | 18 layers: Desktop/MSI/AppX/Scoop/WinGet/Chocolatey inventory, `Uninstall` ghosts (`64`/`32` Registry views + `MsiGetProductInfoExW`), broken `.lnk`/`.url`, `Run`/`StartupApproved`, orphaned `Services`/drivers, multi-action/COM `ScheduledTasks`, Firewall rules, ShellEx/COM/BHO/IFEO/Autoruns, URI protocols, `App Paths`, `SharedDLLs`, MSI/`Package Cache`, browser hooks/policies, `MuiCache`/`AppCompat`/`UserAssist` (ROT13)/`PCA`/`BAM`/`Prefetch`/Defender exclusions, `PATH`/fonts, `WER`, `pnputil` OEM `.inf`, WSL registry disks. |

## Safety Invariants

- **Zero dependencies:** Pure Python standard library + native OS tools; zero network calls.
- **Reversible by default:** User files move to macOS Trash (`/usr/bin/trash` -> parameterized JXA `NSFileManager` -> atomic staging) or Windows Recycle Bin (`.NET FileSystem`); elevated files move to `0700` quarantine; Registry/PCA/PATH mutations verify `.reg`/`.json`/`.bak` backups before writing. Pass `--permanent` to opt out.
- **Hard guardrails:** Blocks OS/SIP roots, `Windows\Installer`, `WindowsApps`, core Registry hives, `~` and `~/Library` roots, `.ssh`/`.gnupg`/`.aws`/`.kube`/`.gemini`/`.claude`/`.codex`/`Keychains`, cloud-sync roots, personal folder roots, browser profile databases, `.kext`, active `uninstall_entry`, and running process binaries/parent dirs.
- **Runtime verification:** Generated scripts re-check `dev`/`ino`/`mtime`, ancestor symlinks/reparse points, and live processes before mutating; macOS `launchctl bootout` disambiguates EIO (`rc=5`) fail-closed via `launchctl print`.

## Install

```bash
# macOS
chmod +x ./install.sh
./install.sh antigravity-plugin   # or: antigravity-skill | claude | codex | gemini | workspace
```

```powershell
# Windows
.\install.ps1 -Target antigravity-plugin   # or: antigravity-skill | claude | codex | gemini | workspace
```

Uninstall with `--uninstall` (macOS) or `-Uninstall` (Windows).

## CLI

```bash
uv run --no-project skills/os-cleanup-skill/scripts/cleanup_audit.py disk      --limit 50  --output disk.json
uv run --no-project skills/os-cleanup-skill/scripts/cleanup_audit.py audit     --limit 250 --output audit.json
uv run --no-project skills/os-cleanup-skill/scripts/cleanup_audit.py bloat     --limit 50  --output bloat.json
uv run --no-project skills/os-cleanup-skill/scripts/cleanup_audit.py inventory --limit 100 --output inventory.json
uv run --no-project skills/os-cleanup-skill/scripts/cleanup_audit.py snapshot  --target "App Name" --output snap.json
uv run --no-project skills/os-cleanup-skill/scripts/cleanup_audit.py hunt      --targets "App Name" --snapshot snap.json --limit 200 --output hunt.json
uv run --no-project skills/os-cleanup-skill/scripts/cleanup_audit.py plan      --input hunt.json --ids "id1,id2" --include-elevated --script-dir ./out --output plan.json
uv run --no-project skills/os-cleanup-skill/scripts/cleanup_audit.py verify    --before hunt.json --output verify.json
```

*(Works with `python3 -B` on macOS or `python -B` on Windows if `uv` is unavailable.)*

## Test

```bash
python3 -B -m unittest discover -s tests -v   # macOS
python -B -m unittest discover -s tests -v    # Windows
```

## License

[MIT](LICENSE)
