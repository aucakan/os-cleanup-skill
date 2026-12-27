#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Cross-platform CLI for OS Cleanup Skill (Windows + macOS).

All discovery subcommands (`inventory`, `audit`, `hunt`, `snapshot`, `bloat`,
`verify`) are 100% read-only. `plan` writes only reviewable backup-first script
files into an explicit --script-dir and refuses protected OS/user paths.
"""

from __future__ import annotations

import argparse
import platform
import sys
from pathlib import Path
from typing import Any

# Prevent writing __pycache__/*.pyc into the installed skill directory.
sys.dont_write_bytecode = True

# Ensure sibling helper modules inside scripts/ are importable regardless of cwd.
_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
  sys.path.insert(0, _SCRIPTS_DIR)

from _common import load_json_input, write_json_output
from _disk import run_disk_analysis
from _macos import (
    run_macos_audit,
    run_macos_bloat_scan,
    run_macos_inventory,
    run_macos_snapshot,
)
from _planner import compare_reports, generate_remediation_plan
from _windows import (
    run_windows_audit,
    run_windows_bloat_scan,
    run_windows_inventory,
    run_windows_snapshot,
)


def detect_supported_os() -> str:
  """Returns canonical OS name ('windows' or 'darwin') or raises RuntimeError."""
  sys_name = platform.system().lower()
  if sys_name == "windows":
    return "windows"
  if sys_name == "darwin":
    return "darwin"
  raise RuntimeError(f"Unsupported OS '{platform.system()}'. OS Cleanup Skill supports Windows and macOS.")


def _parse_csv_list(raw: str | None) -> list[str]:
  if not raw:
    return []
  return [x.strip() for x in raw.split(",") if x.strip()]


def _cmd_inventory(args: argparse.Namespace) -> dict[str, Any]:
  os_name = detect_supported_os()
  if os_name == "windows":
    return run_windows_inventory(limit=args.limit)
  return run_macos_inventory(limit=args.limit)


def _cmd_audit(args: argparse.Namespace) -> dict[str, Any]:
  os_name = detect_supported_os()
  if os_name == "windows":
    return run_windows_audit(mode="audit", targets=[], limit=args.limit)
  return run_macos_audit(mode="audit", targets=[], limit=args.limit)


def _cmd_hunt(args: argparse.Namespace) -> dict[str, Any]:
  os_name = detect_supported_os()
  targets = _parse_csv_list(args.targets)
  bundle_ids = _parse_csv_list(args.bundle_ids)
  install_locations: list[str] = []
  service_names: dict[str, str] = {}
  task_paths: dict[str, str] = {}
  uninstall_entries: list[dict[str, Any]] = []
  pkg_receipts: list[str] = []
  launch_plists: list[str] = []
  launch_plist_meta: list[dict[str, Any]] = []
  app_entries: list[dict[str, Any]] = []

  if args.snapshot:
    snap = load_json_input(args.snapshot)
    for tok in snap.get("discovered_tokens", []) or []:
      if tok and tok not in targets:
        targets.append(tok)
    for bid in snap.get("bundle_ids", []) or []:
      if bid and bid not in bundle_ids:
        bundle_ids.append(bid)
    for loc in snap.get("install_locations", []) or []:
      if loc and loc not in install_locations:
        install_locations.append(loc)
    for svc in snap.get("matched_services", []) or []:
      sname = str(svc.get("name", "")).split(" (", 1)[0].strip()
      if sname:
        service_names[sname] = str(svc.get("target_path", "") or "")
    for tsk in snap.get("matched_scheduled_tasks", []) or []:
      tloc = str(tsk.get("location", "")).strip()
      if tloc:
        task_paths[tloc] = str(tsk.get("target_path", "") or "")
    for uent in snap.get("matched_uninstall_entries", []) or []:
      if isinstance(uent, dict):
        uninstall_entries.append({
            "hive": uent.get("hive", ""),
            "key": uent.get("key", ""),
            "query_key": uent.get("query_key", uent.get("key", "")),
            "registry_view": uent.get("registry_view", ""),
            "subkey": uent.get("subkey", ""),
            "display_name": uent.get("display_name", ""),
            "product_code": uent.get("product_code", ""),
            "is_msi": bool(uent.get("is_msi")),
            "scope": "machine" if uent.get("hive") == "HKLM" else "current_user",
        })
    raw_app_entries = snap.get("app_entries") or snap.get("matched_app_bundles") or []
    for ae in raw_app_entries:
      if isinstance(ae, dict) and ae.get("path"):
        app_entries.append({
            "path": str(ae.get("path", "")),
            "bundle_id": str(ae.get("bundle_id", "")),
            "name": str(ae.get("name", "")),
        })
    for pkg in snap.get("matched_pkg_receipts", []) or []:
      if pkg and pkg not in pkg_receipts:
        pkg_receipts.append(str(pkg))
    for grp_key in ("matched_launch_agents", "matched_launch_daemons"):
      for item in snap.get(grp_key, []) or []:
        if not isinstance(item, dict):
          continue
        ploc = str(item.get("location", "")).strip()
        if ploc and ploc not in launch_plists:
          launch_plists.append(ploc)
        if ploc:
          launch_plist_meta.append({
              "location": ploc,
              "name": str(item.get("name", "")),
              "target_path": str(item.get("target_path", "")),
              "layer": str(item.get("layer", "")),
          })

  if not targets and not bundle_ids and not install_locations and not service_names and not task_paths and not pkg_receipts and not launch_plists:
    raise ValueError("Provide --targets <app1,app2>, --bundle-ids, or --snapshot.")

  if os_name == "windows":
    return run_windows_audit(
        mode="hunt",
        targets=targets,
        limit=args.limit,
        extra_bundle_ids=bundle_ids,
        extra_install_locations=install_locations,
        extra_service_names=service_names or None,
        extra_task_paths=task_paths or None,
        extra_uninstall_entries=uninstall_entries or None,
    )
  return run_macos_audit(
      mode="hunt",
      targets=targets,
      limit=args.limit,
      extra_bundle_ids=bundle_ids,
      extra_install_locations=install_locations,
      extra_pkg_receipts=pkg_receipts or None,
      extra_launch_plists=launch_plists or None,
      extra_app_entries=app_entries or None,
      extra_launch_plist_meta=launch_plist_meta or None,
  )


def _cmd_snapshot(args: argparse.Namespace) -> dict[str, Any]:
  os_name = detect_supported_os()
  if os_name == "windows":
    return run_windows_snapshot(args.target)
  return run_macos_snapshot(args.target)


def _cmd_bloat(args: argparse.Namespace) -> dict[str, Any]:
  os_name = detect_supported_os()
  if os_name == "windows":
    return run_windows_bloat_scan(limit=args.limit)
  return run_macos_bloat_scan(limit=args.limit)


def _cmd_disk(args: argparse.Namespace) -> dict[str, Any]:
  os_name = detect_supported_os()
  custom_paths = _parse_csv_list(args.paths) if args.paths else None
  return run_disk_analysis(
      os_name=os_name,
      limit=args.limit,
      paths=custom_paths,
      min_file_mb=args.min_file_mb,
      min_dir_mb=args.min_dir_mb,
      max_files=args.max_files,
      timeout_seconds=args.timeout,
  )


def _cmd_plan(args: argparse.Namespace) -> dict[str, Any]:
  report = load_json_input(args.input)
  return generate_remediation_plan(
      report,
      ids=_parse_csv_list(args.ids) if args.ids else None,
      risks=_parse_csv_list(args.risk) if args.risk else None,
      layers=_parse_csv_list(args.layers) if args.layers else None,
      include_elevated=args.include_elevated,
      script_dir=args.script_dir,
      permanent=args.permanent,
  )


def _cmd_verify(args: argparse.Namespace) -> dict[str, Any]:
  before = load_json_input(args.before)
  after_path = args.after
  if not after_path:
    # Run an untruncated live re-scan (limit=0) matching before's exact mode & structured snapshot scope.
    os_name = detect_supported_os()
    b_mode = before.get("mode", "audit")
    b_targets = before.get("targets", []) or []
    b_bids = before.get("bundle_ids", []) or []
    b_locs = before.get("install_locations", []) or []
    b_svcs = dict(before.get("service_targets") or {})
    if not b_svcs:
      b_svcs = {s: "" for s in (before.get("service_names", []) or [])}
    b_tasks = dict(before.get("task_targets") or {})
    if not b_tasks:
      b_tasks = {t: "" for t in (before.get("task_paths", []) or [])}
    b_uninst = before.get("uninstall_entries", []) or []
    b_pkgs = before.get("pkg_receipts", []) or []
    b_plists = before.get("launch_plists", []) or []
    b_app_entries = before.get("app_entries", []) or []
    b_plist_meta = before.get("launch_plist_meta", []) or []
    if b_mode == "bloat":
      after = run_windows_bloat_scan(0) if os_name == "windows" else run_macos_bloat_scan(0)
    elif b_mode == "disk":
      after = run_disk_analysis(os_name=os_name, limit=0, paths=before.get("scoped_paths") or None)
    elif b_mode == "hunt" and (b_targets or b_bids or b_locs or b_svcs or b_tasks or b_pkgs or b_plists or b_uninst):
      if os_name == "windows":
        after = run_windows_audit(
            mode="hunt",
            targets=b_targets,
            limit=0,
            extra_bundle_ids=b_bids,
            extra_install_locations=b_locs,
            extra_service_names=b_svcs or None,
            extra_task_paths=b_tasks or None,
            extra_uninstall_entries=b_uninst or None,
        )
      else:
        after = run_macos_audit(
            mode="hunt",
            targets=b_targets,
            limit=0,
            extra_bundle_ids=b_bids,
            extra_install_locations=b_locs,
            extra_pkg_receipts=b_pkgs or None,
            extra_launch_plists=b_plists or None,
            extra_app_entries=b_app_entries or None,
            extra_launch_plist_meta=b_plist_meta or None,
        )
    else:
      after = run_windows_audit(mode="audit", targets=[], limit=0) if os_name == "windows" else run_macos_audit(mode="audit", targets=[], limit=0)
  else:
    after = load_json_input(after_path)
  return compare_reports(before, after)


def build_parser() -> argparse.ArgumentParser:
  parser = argparse.ArgumentParser(
      prog="cleanup_audit.py",
      description="Cross-platform (Windows + macOS) deep system residue scanner, app inventory, and guarded cleanup planner.",
  )
  sub = parser.add_subparsers(dest="command", required=True)

  p_inv = sub.add_parser("inventory", help="List installed desktop/Store apps (Windows) or .app bundles (macOS) sorted by size.")
  p_inv.add_argument("--limit", type=int, required=True, help="Max apps returned in JSON (use 0 for all).")
  p_inv.add_argument("--output", required=True, help="Output JSON file path.")

  p_audit = sub.add_parser("audit", help="Read-only OS-wide broken reference & orphan residue sweep.")
  p_audit.add_argument("--limit", type=int, required=True, help="Max findings returned in JSON (use 0 for all).")
  p_audit.add_argument("--output", required=True, help="Output JSON file path.")

  p_hunt = sub.add_parser("hunt", help="Deep-hunt traces for specific apps/targets across all OS layers.")
  p_hunt.add_argument("--targets", default="", help="Comma-separated app/vendor names (e.g. 'Docker,Zoom').")
  p_hunt.add_argument("--bundle-ids", default="", help="Optional macOS CFBundleIdentifiers (comma-separated).")
  p_hunt.add_argument("--snapshot", default="", help="Optional pre-uninstall JSON snapshot file from `snapshot`.")
  p_hunt.add_argument("--limit", type=int, required=True, help="Max findings returned in JSON (use 0 for all).")
  p_hunt.add_argument("--output", required=True, help="Output JSON file path.")

  p_snap = sub.add_parser("snapshot", help="Capture installed footprint BEFORE running an app's native uninstaller.")
  p_snap.add_argument("--target", required=True, help="Installed app name to fingerprint.")
  p_snap.add_argument("--output", required=True, help="Output snapshot JSON file path.")

  p_bloat = sub.add_parser("bloat", help="Measure reclaimable dev caches, container disks, IDE SDKs, and temp bloat.")
  p_bloat.add_argument("--limit", type=int, required=True, help="Max space-hog entries returned in JSON.")
  p_bloat.add_argument("--output", required=True, help="Output JSON file path.")

  p_disk = sub.add_parser("disk", help="Read-only full-disk (or --paths) storage analyzer with APFS telemetry, large files, installers, and build artifacts.")
  p_disk.add_argument("--limit", type=int, required=True, help="Max top directories/files/findings returned in JSON (use 0 for all).")
  p_disk.add_argument("--paths", default="", help="Optional comma-separated directories to drill down into instead of full-disk roots.")
  p_disk.add_argument("--min-file-mb", type=int, default=20, help="Minimum file size in MB for largest_files (default: 20).")
  p_disk.add_argument("--min-dir-mb", type=int, default=25, help="Minimum directory size in MB for top_directories (default: 25).")
  p_disk.add_argument("--max-files", type=int, default=1500000, help="Safety cap on files scanned (default: 1500000).")
  p_disk.add_argument("--timeout", type=int, default=90, help="Time budget in seconds for disk scan (default: 90).")
  p_disk.add_argument("--output", required=True, help="Output JSON file path.")

  p_plan = sub.add_parser("plan", help="Emit backup-first reviewable cleanup scripts from an audit/hunt JSON report.")
  p_plan.add_argument("--input", required=True, help="Input report JSON from audit/hunt/bloat.")
  p_plan.add_argument("--ids", default="", help="Comma-separated finding IDs approved by the user.")
  p_plan.add_argument("--risk", default="", help="Comma-separated risk tiers (e.g. 'low' or 'low,medium').")
  p_plan.add_argument("--layers", default="", help="Optional comma-separated layer names to include.")
  p_plan.add_argument("--include-elevated", action="store_true", help="Emit separate Admin/sudo script section.")
  p_plan.add_argument("--permanent", action="store_true", help="Use permanent deletion instead of Recycle Bin / Trash soft-delete for user files.")
  p_plan.add_argument("--script-dir", default="", help="Optional directory to write .ps1/.zsh remediation scripts.")
  p_plan.add_argument("--output", required=True, help="Output plan JSON file path.")

  p_verify = sub.add_parser("verify", help="Compare pre-cleanup and post-cleanup JSON reports (or re-scan live untruncated).")
  p_verify.add_argument("--before", required=True, help="Before-cleanup JSON report path.")
  p_verify.add_argument("--after", default="", help="Optional after-cleanup JSON report path (if omitted, runs live untruncated scan).")
  p_verify.add_argument("--output", required=True, help="Output verification JSON file path.")

  return parser


def _print_short_summary(result: dict[str, Any], out_path: Path) -> None:
  mode = result.get("mode", "")
  os_name = result.get("os", "")
  warns = result.get("warnings") or []
  if mode == "inventory":
    pg = result.get("pagination", {})
    sys_info = result.get("system", {})
    print(f"Success! {os_name} inventory written to: {out_path}")
    print(f"Apps: {pg.get('total_items', 0)} total (returned {pg.get('returned_items', 0)}) | Free Disk: {sys_info.get('free_human', 'n/a')}")
  elif mode in ("audit", "hunt", "bloat"):
    pg = result.get("pagination", {})
    sm = result.get("summary", {})
    sys_info = result.get("system", {})
    print(f"Success! {os_name} {mode} written to: {out_path}")
    print(
        f"Findings: {pg.get('total_findings', 0)} total "
        f"(returned {pg.get('returned_findings', 0)}, truncated={pg.get('truncated', False)}) | "
        f"Reclaimable: {sm.get('reclaimable_human', '0 B')} | Free Disk: {sys_info.get('free_human', 'n/a')}"
    )
    top_layers = list((sm.get("by_layer") or {}).items())[:6]
    if top_layers:
      print("Top layers: " + ", ".join(f"{k}={v}" for k, v in top_layers))
  elif mode == "disk":
    sys_info = result.get("system", {})
    print(f"Success! {os_name} read-only disk analysis written to: {out_path}")
    print(
        f"Volume: {sys_info.get('used_human', 'n/a')} used / {sys_info.get('total_human', 'n/a')} total "
        f"(Free: {sys_info.get('free_human', 'n/a')}"
        + (f", Purgeable: {sys_info.get('purgeable_estimate_human')}" if sys_info.get("purgeable_estimate_human") and sys_info.get("purgeable_estimate_human") != "unavailable" else "")
        + f") | Scanned: {sys_info.get('scanned_disk_human', '0 B')} ({sys_info.get('files_scanned', 0)} files in {sys_info.get('elapsed_seconds', 0)}s)"
    )
    top_cats = list((result.get("category_summary") or {}).items())[:5]
    if top_cats:
      print("Top categories: " + ", ".join(f"{k}={v.get('disk_human', '0 B')}" for k, v in top_cats))
  elif mode == "snapshot":
    print(f"Success! {os_name} snapshot written to: {out_path}")
    print(
        f"Target: {result.get('target')} | Tokens: {len(result.get('discovered_tokens', []))} | "
        f"BundleIDs: {len(result.get('bundle_ids', []))} | InstallLocs: {len(result.get('install_locations', []))}"
    )
  elif mode == "plan":
    print(f"Success! {os_name} remediation plan written to: {out_path}")
    print(
        f"Delete mode: {result.get('delete_mode')} | User actions: {result.get('user_actions_count', 0)} | "
        f"Elevated actions: {result.get('elevated_actions_count', 0)} | "
        f"Manual: {result.get('manual_actions_count', 0)} | Skipped/Protected: {result.get('skipped_count', 0)}"
    )
    if result.get("plan_script_dir"):
      print(f"Plan script dir: {result['plan_script_dir']}")
  elif mode == "verify":
    vol = result.get("observed_disk_volume") or ""
    vol_tag = f" ({vol})" if vol else ""
    print(f"Success! {os_name} verification written to: {out_path}")
    print(
        f"Resolved: {result.get('resolved_count', 0)} | "
        f"Indeterminate: {result.get('indeterminate_count', 0)} | "
        f"Remaining: {result.get('remaining_from_before_count', 0)} | "
        f"Observed volume delta{vol_tag}: {result.get('observed_volume_free_delta_human', '0 B')}"
    )
    ps_info = result.get("product_status")
    if isinstance(ps_info, dict) and ps_info.get("overall"):
      print(f"Product uninstall status: {ps_info['overall']}")
  if warns:
    print(f"Warnings ({len(warns)}): " + "; ".join(w.get("message", "") for w in warns[:3]))


def main(argv: list[str] | None = None) -> int:
  if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
      sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
      pass

  parser = build_parser()
  args = parser.parse_args(argv)
  handlers = {
      "inventory": _cmd_inventory,
      "audit": _cmd_audit,
      "hunt": _cmd_hunt,
      "snapshot": _cmd_snapshot,
      "bloat": _cmd_bloat,
      "disk": _cmd_disk,
      "plan": _cmd_plan,
      "verify": _cmd_verify,
  }
  try:
    result = handlers[args.command](args)
    out_path = write_json_output(result, args.output)
    _print_short_summary(result, out_path)
    return 0
  except Exception as exc:
    print(f"Error ({args.command}): {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
  sys.exit(main())
