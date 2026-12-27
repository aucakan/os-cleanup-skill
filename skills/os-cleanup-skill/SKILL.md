---
name: os-cleanup-skill
description: >-
  Cross-platform (Windows and macOS) read-only full-disk analyzer, forensic
  uninstaller residue hunter, installed app inventory, system-wide orphan
  auditor, dev bloat inspector, and guarded cleanup planner. Use when inspecting
  disk usage, installed apps by size/last-used, hunting app leftovers across
  Registry/Library/services/launchd/drivers/Autoruns, auditing broken links or
  startup items, reclaiming dev caches, or verifying a cleanup. Do not use for
  RAM boosters, bypassing OS security (SIP/Defender), deleting user documents,
  or mutating active browser profiles.
---

# OS Cleanup Skill

## Overview

Pairs a zero-dependency Python stdlib scanner ([cleanup_audit.py](./scripts/cleanup_audit.py)) with LLM contextual filtering across Windows (18 layers) and macOS (16 layers + APFS full-disk analysis).

All discovery commands are strictly read-only, report privilege/Full Disk Access gaps in `warnings` and `probe_status`, and write JSON to `--output`. You filter false positives, present a risk-tiered plan in the user's language, wait for explicit approval, emit reversible Trash/Recycle Bin/quarantine scripts (or `--permanent` on request), and run `verify`.

## Runtime & Path Resolution

- **Runtime:** Python 3.9+ stdlib only (zero external packages). Prefer `uv run --no-project`, falling back to `python -B` (Windows) or `python3 -B` (macOS).
- **Script Path:** Always resolve `<SKILL_DIR>` to the directory containing this `SKILL.md` and invoke `<SKILL_DIR>/scripts/cleanup_audit.py`. Never assume `cwd` is `<SKILL_DIR>`.
- **References (read before proposing deletions):**
  - [safety-and-llm-playbook.md](./references/safety-and-llm-playbook.md)
  - [windows-forensic-layers.md](./references/windows-forensic-layers.md)
  - [macos-forensic-layers.md](./references/macos-forensic-layers.md)

## Commands

Create a dedicated per-run directory first (e.g. `<SCRATCH>/os_cleanup_run_<timestamp>/`) and write all `--output` and `--script-dir` files inside it:

```bash
# Full-disk read-only storage breakdown (APFS volumes/purgeable, large files, installers, build artifacts)
uv run --no-project "<SKILL_DIR>/scripts/cleanup_audit.py" disk --limit 50 --output "<RUN_DIR>/disk.json"

# Installed apps sorted by size (MSI/Store/Scoop/WinGet/Choco on Windows; .app/Cask/last-used on macOS)
uv run --no-project "<SKILL_DIR>/scripts/cleanup_audit.py" inventory --limit 100 --output "<RUN_DIR>/inventory.json"

# OS-wide orphan & broken-reference sweep
uv run --no-project "<SKILL_DIR>/scripts/cleanup_audit.py" audit --limit 250 --output "<RUN_DIR>/audit.json"

# Pre-uninstall footprint capture (run BEFORE vendor uninstaller)
uv run --no-project "<SKILL_DIR>/scripts/cleanup_audit.py" snapshot --target "App Name" --output "<RUN_DIR>/snap.json"

# Targeted leftover hunt (consumes optional --snapshot automatically)
uv run --no-project "<SKILL_DIR>/scripts/cleanup_audit.py" hunt --targets "App Name" --snapshot "<RUN_DIR>/snap.json" --limit 200 --output "<RUN_DIR>/hunt.json"

# Reclaimable dev/IDE/AI/VM caches & temp bloat
uv run --no-project "<SKILL_DIR>/scripts/cleanup_audit.py" bloat --limit 50 --output "<RUN_DIR>/bloat.json"

# Guarded script generator (fail-closed; requires --ids, --risk, or --layers)
uv run --no-project "<SKILL_DIR>/scripts/cleanup_audit.py" plan --input "<RUN_DIR>/hunt.json" --ids "id1,id2" --include-elevated --script-dir "<RUN_DIR>/scripts" --output "<RUN_DIR>/plan.json"

# Untruncated before/after verification with degraded-probe tracking
uv run --no-project "<SKILL_DIR>/scripts/cleanup_audit.py" verify --before "<RUN_DIR>/hunt.json" --output "<RUN_DIR>/verify.json"
```

### Key Planner Guarantees
- Defaults to **reversible mode**: Windows Recycle Bin / macOS Trash for user files and `0700` quarantine for elevated files, with backup verification and runtime `dev`/`ino`/`mtime`/symlink/running-process guards.
- Creates an isolated per-plan directory (`<script-dir>/plan_<timestamp>_<id>/`) and reports exact `effective_delete_mode` per action.
- Refuses emptying macOS Trash (`layer="trash"`) unless `--permanent` AND `--ids` target only that Trash finding ID. Always refuses active `uninstall_entry`, `.kext`, and `kind="advisory"` items (including all `disk` items).
- Non-automated items (`cron_entry`, `shell_rc_entry`, macOS `env_path`) go into `manual_actions[]`.

## Workflow

1. **Isolate `<RUN_DIR>` & Discover (or Snapshot First):**
   If uninstalling an installed app, run `snapshot` first, then run/guide the native uninstaller (`msiexec /x <ProductCode>` for MSI, `QuietUninstallString`/`UninstallString` for desktop installers, `Remove-AppxPackage` for Store apps; quit + `brew uninstall --cask` or Trash `.app` on macOS). Check Windows MSI exit codes (`0` OK, `3010`/`1641` reboot before remnant cleanup, `1602` cancelled, `1618` busy).
2. **Inspect JSON Compactly & Check Observability:**
   Never dump large raw JSON into chat. Check `warnings` and `probe_status` immediately and report missing elevation or Full Disk Access honestly.
3. **LLM Contextual Filtering:**
   Apply [safety-and-llm-playbook.md](./references/safety-and-llm-playbook.md): drop false positives (shared vendor parents, embedded helper bundles, active runtimes, sibling suite containers), honor `protected: true`, `kind: "advisory"`, and `size_estimated: true` (`+`), group by **Low / Medium / High (Admin/sudo)**, and state each action's `effective_delete_mode`.
4. **Confirm -> Plan -> Review -> Apply:**
   Wait for explicit user confirmation. Generate scripts with `plan --ids ...`, inspect every generated line before running, execute User steps, check exit codes / `Failed=` counts, and present Elevated scripts clearly.
5. **Verify & Clean `<RUN_DIR>`:**
   Run `verify`, report `resolved_count`, `indeterminate_count`, `remaining_from_before_count`, `newly_detected_items`, and `observed_volume_free_delta_human`. Mention pending reboot, `killall cfprefsd`, or `tccutil reset All <bundle_id>` if relevant. Delete only the temporary reports/scripts inside `<RUN_DIR>` after finishing — keep rollback backups (`%LOCALAPPDATA%\OsCleanupSkill\backups\...`, Trash, or `/private/var/tmp/os_cleanup_quarantine_*`) intact unless asked.

## Compact JSON Inspection

```bash
python3 -B -c "import json; d=json.load(open('<RUN_DIR>/audit.json',encoding='utf-8')); print(d['summary']); print('probes:', d.get('probe_status')); print('warnings:', d['warnings']); [print(f['id'], f['layer'], f['kind'], f['risk'], f'prot={f[\"protected\"]}', f['size_human'], f['location'], '|', f['reason']) for f in d['findings'][:25]]"
```

- **Top-level (`audit`/`hunt`/`bloat`/`disk`):** `os`, `mode`, `user_context`, `warnings`, `probe_status`, `product_status`, `system`, `summary`, `pagination`, `findings[]` (plus `category_summary`, `root_breakdown`, `home_breakdown`, `library_breakdown`, `top_directories`, `largest_files`, `installer_files`, `project_artifacts`, `sparse_files` for `disk`).
- **Per-finding:** `id`, `layer`, `kind`, `location`, `name`, `target_path`, `reason`, `confidence`, `risk`, `requires_elevation`, `registry_view`, `size_bytes`, `size_human`, `size_estimated`, `protected`, `protection_reason`, `matched_targets`, `fs_fingerprint`.
- **`verify`:** `resolved_count`, `indeterminate_count`, `indeterminate_new_count`, `remaining_from_before_count`, `newly_detected_count`, `product_status`, `observed_disk_volume`, `observed_volume_free_delta_human`, `after_probe_status`, `remaining_items[]`, `indeterminate_items[]`, `newly_detected_items[]`.
