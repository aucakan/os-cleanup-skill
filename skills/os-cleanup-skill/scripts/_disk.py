"""Read-only full-disk storage analyzer (macOS APFS + Windows) for OS Cleanup Skill.

Performs a strictly read-only, single-pass, symlink-/reparse-safe, hardlink-deduplicated,
sparse- and iCloud-dataless-aware disk space analysis across the entire local volume (or
explicit --paths). Classifies every major space consumer into clear categories so users
and LLMs can distinguish reclaimable junk, developer build artifacts, forgotten installers,
VM/AI models, app data, system/APFS overhead, and protected personal files.
"""

from __future__ import annotations

import heapq
import json
import os
import plistlib
import shutil
import stat
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from _common import (
    allocated_bytes_from_stat,
    cap_findings,
    disk_usage_bytes_from_stat,
    format_bytes,
    is_icloud_dataless_stat,
    is_reparse_or_symlink,
    make_finding,
    summarize_findings,
)

# Project build/dependency directories treated as atomic regenerable dev artifacts.
DEV_ARTIFACT_DIR_NAMES = frozenset({
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".svelte-kit",
    ".dart_tool",
    "pods",
    "deriveddata",
})

# Conditional artifact names (only treated as build artifacts when sibling project marker exists).
CONDITIONAL_ARTIFACT_MARKERS: dict[str, tuple[str, ...]] = {
    "target": ("Cargo.toml", "pom.xml"),
    "build": ("build.gradle", "build.gradle.kts", "CMakeLists.txt", "Package.swift", "pubspec.yaml", "setup.py", "pyproject.toml"),
    ".gradle": ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"),
}

INSTALLER_EXTENSIONS_MAC = frozenset({".dmg", ".pkg", ".mpkg", ".iso", ".ipsw", ".xip"})
INSTALLER_EXTENSIONS_WIN = frozenset({".msi", ".msp", ".iso", ".msix", ".appx", ".cab"})
ARCHIVE_EXTENSIONS = frozenset({".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"})

# macOS Library container folders where depth-1 children (the individual app folders) are meaningful units.
MAC_LIBRARY_UNIT_PARENTS = frozenset({
    "application support",
    "application scripts",
    "caches",
    "containers",
    "daemon containers",
    "group containers",
    "httpstorages",
    "webkit",
    "logs",
    "saved application state",
    "preferences",
})

MAC_RECLAIMABLE_CACHE_PARENTS = frozenset({
    "caches",
    "saved application state",
    "httpstorages",
    "webkit",
    "logs",
    "diagnosticreports",
})

MAC_VM_AI_TOKENS = (
    "com.docker.docker",
    ".docker",
    ".orbstack",
    ".lima",
    "group.com.utmapp.utm",
    ".ollama",
    ".lmstudio",
    "huggingface",
    "parallels",
    "vmware",
    "virtualbox",
    "coresimulator",
    "avd",
    "whisper",
    "ollama",
)

PERSONAL_ROOT_NAMES = frozenset({
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "music",
    "movies",
    "videos",
    "onedrive",
    "dropbox",
    "google drive",
    "icloud drive",
    "mobile documents",
    "cloudstorage",
})


def _collect_macos_volume_telemetry(
    user_home: Path,
    warnings: list[dict[str, str]],
    probe_status: dict[str, str],
) -> dict[str, Any]:
  """Collects read-only macOS APFS volume breakdown, purgeable estimate, snapshots, and external volumes."""
  du_target = user_home if user_home.exists() else Path("/")
  du = shutil.disk_usage(str(du_target))
  telemetry: dict[str, Any] = {
      "disk_volume": "/",
      "total_bytes": du.total,
      "total_human": format_bytes(du.total),
      "used_bytes": du.used,
      "used_human": format_bytes(du.used),
      "free_bytes": du.free,
      "free_human": format_bytes(du.free),
      "available_important_bytes": None,
      "available_important_human": "unavailable",
      "purgeable_estimate_bytes": None,
      "purgeable_estimate_human": "unavailable",
      "apfs_volumes": [],
      "timemachine_local_snapshots_count": None,
      "timemachine_local_snapshots": [],
      "mounted_volumes": [],
  }

  # 1. NSURLVolumeAvailableCapacityForImportantUsageKey (free + APFS purgeable space)
  if shutil.which("osascript"):
    try:
      jxa = (
          'ObjC.import("Foundation");'
          'var u=$.NSURL.fileURLWithPath("/");'
          'var keys=["NSURLVolumeTotalCapacityKey","NSURLVolumeAvailableCapacityKey",'
          '"NSURLVolumeAvailableCapacityForImportantUsageKey","NSURLVolumeAvailableCapacityForOpportunisticUsageKey"];'
          'var res=u.resourceValuesForKeysError($(keys),$());'
          'var out={};'
          'if(res){for(var i=0;i<keys.length;i++){var v=res.objectForKey(keys[i]);if(v)out[keys[i]]=ObjC.unwrap(v);}}'
          'JSON.stringify(out);'
      )
      proc = subprocess.run(
          ["osascript", "-l", "JavaScript", "-e", jxa],
          capture_output=True,
          text=True,
          encoding="utf-8",
          errors="replace",
          timeout=6,
      )
      if proc.returncode == 0 and proc.stdout.strip():
        ns_data = json.loads(proc.stdout.strip())
        tot = ns_data.get("NSURLVolumeTotalCapacityKey")
        avail = ns_data.get("NSURLVolumeAvailableCapacityKey")
        imp = ns_data.get("NSURLVolumeAvailableCapacityForImportantUsageKey")
        if isinstance(tot, (int, float)) and tot > 0:
          telemetry["total_bytes"] = int(tot)
          telemetry["total_human"] = format_bytes(int(tot))
        if isinstance(avail, (int, float)) and avail >= 0:
          telemetry["free_bytes"] = int(avail)
          telemetry["free_human"] = format_bytes(int(avail))
          telemetry["used_bytes"] = max(0, telemetry["total_bytes"] - int(avail))
          telemetry["used_human"] = format_bytes(telemetry["used_bytes"])
        if isinstance(imp, (int, float)) and imp >= 0:
          telemetry["available_important_bytes"] = int(imp)
          telemetry["available_important_human"] = format_bytes(int(imp))
          purgeable = max(0, int(imp) - telemetry["free_bytes"])
          telemetry["purgeable_estimate_bytes"] = purgeable
          telemetry["purgeable_estimate_human"] = format_bytes(purgeable)
        probe_status["apfs_purgeable"] = "ok"
      else:
        probe_status["apfs_purgeable"] = "failed"
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
      probe_status["apfs_purgeable"] = "failed"

  # 2. APFS container volumes via `diskutil apfs list -plist` (shows OS vs Data vs VM swap vs Recovery!)
  if shutil.which("diskutil"):
    try:
      proc = subprocess.run(
          ["diskutil", "apfs", "list", "-plist"],
          capture_output=True,
          timeout=10,
      )
      if proc.returncode == 0 and proc.stdout:
        pdata = plistlib.loads(proc.stdout)
        containers = pdata.get("Containers") if isinstance(pdata, dict) else []
        apfs_vols: list[dict[str, Any]] = []
        for cont in containers or []:
          if not isinstance(cont, dict):
            continue
          cref = str(cont.get("ContainerReference", ""))
          c_cap = int(cont.get("CapacityCeiling") or 0)
          c_free = int(cont.get("CapacityFree") or 0)
          for vol in cont.get("Volumes", []) or []:
            if not isinstance(vol, dict):
              continue
            in_use = int(vol.get("CapacityInUse") or 0)
            roles = [str(r) for r in (vol.get("Roles") or [])]
            apfs_vols.append({
                "container": cref,
                "device": str(vol.get("DeviceIdentifier", "")),
                "name": str(vol.get("Name", "")),
                "roles": roles,
                "mount_point": str(vol.get("MountPoint") or ""),
                "used_bytes": in_use,
                "used_human": format_bytes(in_use),
                "container_total_bytes": c_cap,
                "container_free_bytes": c_free,
            })
        telemetry["apfs_volumes"] = apfs_vols
        probe_status["apfs_diskutil"] = "ok"
      else:
        probe_status["apfs_diskutil"] = "failed"
    except Exception:
      probe_status["apfs_diskutil"] = "failed"

  # 3. Time Machine local snapshots
  if shutil.which("tmutil"):
    try:
      proc = subprocess.run(
          ["tmutil", "listlocalsnapshots", "/"],
          capture_output=True,
          text=True,
          encoding="utf-8",
          errors="replace",
          timeout=10,
      )
      if proc.returncode == 0:
        snaps = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip().startswith("com.apple.TimeMachine.")]
        telemetry["timemachine_local_snapshots_count"] = len(snaps)
        telemetry["timemachine_local_snapshots"] = snaps[:20]
        probe_status["tmutil"] = "ok"
      else:
        probe_status["tmutil"] = "failed"
        warnings.append({"probe": "tmutil", "severity": "warning", "message": f"tmutil listlocalsnapshots exited with code {proc.returncode}."})
    except subprocess.TimeoutExpired:
      probe_status["tmutil"] = "timeout"
      warnings.append({"probe": "tmutil", "severity": "warning", "message": "tmutil listlocalsnapshots timed out after 10s."})
    except (OSError, subprocess.SubprocessError):
      probe_status["tmutil"] = "failed"

  # 4. External / mounted volumes under /Volumes & notable virtual/VM mounts via `df -k` (metadata only; never walked!)
  vol_dir = Path("/Volumes")
  if vol_dir.is_dir():
    try:
      with os.scandir(vol_dir) as it:
        for e in it:
          try:
            if e.is_symlink():
              continue
            vdu = shutil.disk_usage(e.path)
            telemetry["mounted_volumes"].append({
                "name": e.name,
                "path": e.path,
                "total_bytes": vdu.total,
                "total_human": format_bytes(vdu.total),
                "used_bytes": vdu.used,
                "used_human": format_bytes(vdu.used),
                "free_bytes": vdu.free,
                "free_human": format_bytes(vdu.free),
            })
          except OSError:
            continue
    except OSError:
      pass

  telemetry["virtual_and_runtime_mounts"] = []
  if shutil.which("df"):
    try:
      proc = subprocess.run(
          ["df", "-k"],
          capture_output=True,
          text=True,
          encoding="utf-8",
          errors="replace",
          timeout=6,
      )
      if proc.returncode == 0:
        for ln in proc.stdout.splitlines()[1:]:
          parts = ln.split(None, 8)
          if len(parts) < 9:
            continue
          fs_src, blocks_k, used_k, avail_k = parts[0], parts[1], parts[2], parts[3]
          mnt = parts[8].strip()
          is_vm = any(tok in fs_src.lower() or tok in mnt.lower() for tok in ("orbstack", "lima", "docker", "simulatorruntime", "cryptex"))
          if not is_vm:
            continue
          try:
            u_b = int(used_k) * 1024
            t_b = int(blocks_k) * 1024
          except ValueError:
            continue
          if u_b <= 0:
            continue
          telemetry["virtual_and_runtime_mounts"].append({
              "source": fs_src,
              "mount_point": mnt,
              "used_bytes": u_b,
              "used_human": format_bytes(u_b),
              "total_bytes": t_b,
              "total_human": format_bytes(t_b),
          })
    except (OSError, subprocess.SubprocessError):
      pass

  return telemetry


def _is_dev_artifact_dir(dir_name: str, parent_path: str) -> bool:
  low_parent = parent_path.replace("\\", "/").lower()
  # Never classify system/package-manager/IDE-internal runtime folders as user project build artifacts.
  if any(
      seg in low_parent
      for seg in (
          "/opt/homebrew",
          "/usr/local",
          "/library/",
          "/.vscode/extensions",
          "/.cursor/extensions",
          "/.cache/",
          "/.gemini/python-runtime",
          "/.local/share/uv",
      )
  ):
    return False
  low = dir_name.lower()
  if low in DEV_ARTIFACT_DIR_NAMES:
    return True
  markers = CONDITIONAL_ARTIFACT_MARKERS.get(low)
  if markers:
    for m in markers:
      if os.path.lexists(os.path.join(parent_path, m)):
        return True
  return False


def _classify_path(
    path: str,
    *,
    os_name: str,
    user_home_low: str,
    is_dir: bool,
    is_dev_artifact: bool = False,
) -> tuple[str, str, str, bool]:
  """Classifies a path into (category, layer, risk, safe_as_actionable).

  Returns safe_as_actionable=False (kind='advisory') for all personal, system, VM, AI,
  installed-app, and app-data items so read-only disk reports can never accidentally
  feed user documents or OS files into automated deletion.
  """
  norm = path.replace("\\", "/").rstrip("/")
  low = norm.lower()
  parts = [p for p in low.split("/") if p]
  base = parts[-1] if parts else ""
  ext = os.path.splitext(base)[1] if not is_dir else ""

  if is_dev_artifact:
    return "dev_build_artifact", "disk_dev_artifact", "low", False

  if os_name == "darwin":
    in_user_home = bool(user_home_low and (low == user_home_low or low.startswith(user_home_low + "/")))
    if low == f"{user_home_low}/.trash" or low.startswith(f"{user_home_low}/.trash/"):
      return "trash", "trash", "high", False
    if is_dir and base.endswith(".app") and "/library/" not in low:
      if base.startswith("install macos"):
        return "installer_archive", "disk_installer_archive", "medium", False
      return "installed_app", "disk_installed_app", "medium", False
    if not is_dir and ext in INSTALLER_EXTENSIONS_MAC:
      return "installer_archive", "disk_installer_archive", "low", False
    if any(tok in low for tok in MAC_VM_AI_TOKENS):
      return "vm_or_ai_model", "disk_vm_ai_model", "high", False
    if any(seg in low for seg in ("/mobilesync/backup", "/mail downloads", "/messages/attachments", "/iphone software updates")):
      return "device_backup_or_mail", "disk_device_backup", "high", False
    if "/library/developer/xcode/deriveddata" in low or "/library/developer/xcode/ios devicesupport" in low or "/library/developer/xcode/watchos devicesupport" in low or "/library/developer/xcode/tvos devicesupport" in low or "/library/developer/xcode/visionos devicesupport" in low:
      return "reclaimable_cache", "disk_dev_cache", "low", False
    if "/library/developer/xcode/archives" in low or "/library/android/sdk" in low:
      return "app_data", "disk_dev_sdk", "high", False
    if any(seg in low for seg in (
        "/.cache/pip", "/.cache/uv", "/.npm", "/.bun/install/cache", "/.cargo/registry/cache",
        "/go/pkg/mod/cache", "/.gradle/caches", "/.pub-cache", "/.cache/pre-commit",
        "/.cache/cypress", "/.cache/ms-playwright", "/library/pnpm/store",
    )):
      return "reclaimable_cache", "disk_dev_cache", "low", False
    if "/library/caches/" in low or low.endswith("/library/caches") or "/library/saved application state" in low or "/library/httpstorages" in low or "/library/webkit" in low or "/library/logs" in low:
      return "reclaimable_cache", "disk_cache_log", "low", False
    if "/library/mobile documents" in low or "/library/cloudstorage" in low:
      return "personal_data", "disk_personal_data", "high", False
    if in_user_home:
      if low == user_home_low:
        return "personal_data", "disk_personal_data", "high", False
      rel_first = low[len(user_home_low) + 1:].split("/", 1)[0]
      if rel_first == "library":
        return "app_data", "disk_app_data", "medium", False
      if rel_first in PERSONAL_ROOT_NAMES:
        return "personal_data", "disk_personal_data", "high", False
      if rel_first.startswith("."):
        return "app_data", "disk_dot_dir", "medium", False
      return "personal_data", "disk_personal_data", "high", False
    if low.startswith(("/system/library/assetsv2",)):
      if "simulatorruntime" in low:
        return "vm_or_ai_model", "disk_vm_ai_model", "high", False
      return "os_swap_and_system", "disk_system_overhead", "high", False
    if low.startswith(("/private/var/vm", "/var/vm", "/private/var/db", "/var/db", "/library/updates")):
      return "os_swap_and_system", "disk_system_overhead", "high", False
    if low.startswith(("/private/var/folders", "/var/folders", "/private/tmp", "/tmp", "/private/var/tmp", "/var/tmp", "/private/var/log", "/var/log")):
      return "reclaimable_cache", "disk_os_temp", "medium", False
    if "/library/" in low or low.startswith(("/opt/", "/usr/local/")):
      return "app_data", "disk_app_data", "medium", False
    return "other", "disk_other", "medium", False

  # Windows classification
  if not is_dir and ext in INSTALLER_EXTENSIONS_WIN:
    return "installer_archive", "disk_installer_archive", "low", False
  if any(tok in low for tok in ("/docker", "/wsl", "/.ollama", "/.lmstudio", "/huggingface", "/virtualbox", "/vmware")):
    return "vm_or_ai_model", "disk_vm_ai_model", "high", False
  if any(tok in low for tok in ("/temp", "/d3dscache", "/crashdumps", "/npm-cache", "/pip/cache", "/uv/cache", "/.gradle/caches", "/.nuget/packages", "/yarn/cache", "/pnpm/store", "/ms-playwright")):
    return "reclaimable_cache", "disk_cache_log", "low", False
  if user_home_low and low.startswith(user_home_low + "/"):
    rel_first = low[len(user_home_low) + 1:].split("/", 1)[0]
    if rel_first in PERSONAL_ROOT_NAMES:
      return "personal_data", "disk_personal_data", "high", False
  if "/program files" in low or "/appdata/" in low or "/programdata/" in low:
    return "app_data", "disk_app_data", "medium", False
  return "other", "disk_other", "medium", False


def _should_record_dir_candidate(path: str, rel_depth: int, os_name: str, is_dev_artifact: bool, is_app_bundle: bool) -> bool:
  """Selects meaningful rollup directories for top_directories without flooding with noisy leaf subdirs."""
  if is_dev_artifact or is_app_bundle:
    return True
  if rel_depth <= 2:
    return True
  if os_name == "darwin":
    parent_name = os.path.basename(os.path.dirname(path.rstrip("/"))).lower()
    if parent_name in MAC_LIBRARY_UNIT_PARENTS:
      return True
    grandparent_name = os.path.basename(os.path.dirname(os.path.dirname(path.rstrip("/")))).lower()
    if grandparent_name in ("application support", "caches", "developer") and rel_depth <= 4:
      return True
  return rel_depth <= 3


def run_disk_analysis(
    *,
    os_name: str,
    limit: int = 50,
    paths: list[str] | None = None,
    min_file_mb: int = 20,
    min_dir_mb: int = 25,
    max_files: int = 1_500_000,
    timeout_seconds: int = 90,
    home: Path | None = None,
    fs_root: Path | None = None,
    live_system_probes: bool = True,
) -> dict[str, Any]:
  """Executes a strictly read-only full-disk (or targeted --paths) space analysis."""
  t_start = time.monotonic()
  deadline = t_start + max(5, int(timeout_seconds))
  warnings: list[dict[str, str]] = []
  probe_status: dict[str, str] = {}

  if os_name == "darwin":
    from _macos import _resolve_macos_user_home
    user_home, user_ctx = _resolve_macos_user_home(home, warnings=warnings)
    root = fs_root or Path("/")
  else:
    user_home = home or Path(os.environ.get("USERPROFILE") or Path.home())
    user_ctx = {
        "username": os.environ.get("USERNAME", ""),
        "userprofile": str(user_home),
    }
    root = fs_root or Path(os.environ.get("SystemDrive", "C:") + "\\")

  user_home_low = str(user_home).replace("\\", "/").rstrip("/").lower()

  # Determine non-overlapping scan roots (prevents APFS firmlink double-counting!).
  scan_roots: list[tuple[str, str]] = []  # (label, path_str)
  if paths:
    for raw_p in paths:
      p_obj = Path(raw_p).expanduser().resolve()
      if p_obj.exists():
        scan_roots.append((p_obj.name or str(p_obj), str(p_obj)))
      else:
        warnings.append({"probe": "disk_scan", "severity": "warning", "message": f"Requested --paths target does not exist: {raw_p}"})
  elif os_name == "darwin":
    candidates = [
        ("User Home (~)", user_home),
        ("Applications", root / "Applications"),
        ("System Library (/Library)", root / "Library"),
        ("Apple MobileAssets & Simulators (/System/Library/AssetsV2)", root / "System" / "Library" / "AssetsV2"),
        ("Users Shared", root / "Users" / "Shared"),
        ("Opt (/opt)", root / "opt"),
        ("Usr Local (/usr/local)", root / "usr" / "local"),
        ("VM Swap & Sleepimage (/private/var/vm)", root / "private" / "var" / "vm"),
        ("Darwin Temp & Caches (/private/var/folders)", root / "private" / "var" / "folders"),
        ("System Logs (/private/var/log)", root / "private" / "var" / "log"),
        ("System Temp (/private/var/tmp)", root / "private" / "var" / "tmp"),
        ("System DB (/private/var/db)", root / "private" / "var" / "db"),
        ("Tmp (/private/tmp)", root / "private" / "tmp"),
    ]
    seen_real: set[str] = set()
    for lbl, p in candidates:
      if p.exists() and not is_reparse_or_symlink(p):
        try:
          rp = os.path.realpath(str(p))
        except OSError:
          rp = str(p)
        if rp not in seen_real:
          seen_real.add(rp)
          scan_roots.append((lbl, str(p)))
    # Also note other /Users/* homes if present.
    users_dir = root / "Users"
    if users_dir.is_dir():
      try:
        with os.scandir(users_dir) as uit:
          for ue in uit:
            if not ue.is_dir(follow_symlinks=False) or ue.is_symlink() or ue.name.startswith("."):
              continue
            rp = os.path.realpath(ue.path)
            if rp not in seen_real:
              seen_real.add(rp)
              scan_roots.append((f"Other User ({ue.name})", ue.path))
      except OSError:
        pass
  else:
    win_candidates = [
        ("User Profile", user_home),
        ("Program Files", Path(os.environ.get("ProgramFiles", r"C:\Program Files"))),
        ("Program Files (x86)", Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))),
        ("ProgramData", Path(os.environ.get("ProgramData", r"C:\ProgramData"))),
        ("Windows Temp", Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Temp"),
        ("Windows SoftwareDistribution", Path(os.environ.get("SystemRoot", r"C:\Windows")) / "SoftwareDistribution"),
        ("Windows Installer (read-only)", Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Installer"),
    ]
    seen_real_w: set[str] = set()
    for lbl, p in win_candidates:
      if p.exists() and not is_reparse_or_symlink(p):
        norm_p = os.path.normcase(os.path.normpath(str(p)))
        if norm_p not in seen_real_w:
          seen_real_w.add(norm_p)
          scan_roots.append((lbl, str(p)))

  min_file_bytes = max(1, int(min_file_mb)) * 1024 * 1024
  min_installer_bytes = min(min_file_bytes, 10 * 1024 * 1024)
  min_dir_bytes = max(1, int(min_dir_mb)) * 1024 * 1024
  min_artifact_bytes = min(min_dir_bytes, 10 * 1024 * 1024)

  seen_hardlinks: set[tuple[int, int]] = set()
  files_scanned = 0
  dirs_scanned = 0
  truncated_by_budget = False
  budget_reason = ""
  permission_denied_paths: list[str] = []
  permission_denied_count = 0
  icloud_dataless_files = 0
  icloud_dataless_logical_bytes = 0
  total_scanned_disk_bytes = 0
  total_scanned_logical_bytes = 0

  # Min-heaps for top files, sparse files, installer files.
  top_file_cap = max(60, (limit if limit > 0 else 100) * 2)
  largest_files_heap: list[tuple[int, int, dict[str, Any]]] = []
  installer_files: list[dict[str, Any]] = []
  sparse_files: list[dict[str, Any]] = []
  project_artifacts: list[dict[str, Any]] = []
  dir_candidates: list[dict[str, Any]] = []
  root_breakdown: list[dict[str, Any]] = []
  home_children_breakdown: list[dict[str, Any]] = []
  library_children_breakdown: list[dict[str, Any]] = []
  category_totals: dict[str, dict[str, Any]] = {}

  heap_seq = 0
  now_ts = time.time()
  installer_exts = INSTALLER_EXTENSIONS_MAC if os_name == "darwin" else INSTALLER_EXTENSIONS_WIN
  home_str_norm = os.path.normpath(str(user_home))
  u_lib_norm = os.path.normpath(str(user_home / "Library")) if os_name == "darwin" else ""

  def _add_cat(cat: str, d_bytes: int, l_bytes: int) -> None:
    rec = category_totals.get(cat)
    if rec is None:
      rec = {"disk_bytes": 0, "logical_bytes": 0, "file_count": 0}
      category_totals[cat] = rec
    rec["disk_bytes"] += d_bytes
    rec["logical_bytes"] += l_bytes
    rec["file_count"] += 1

  # Iterative post-order DFS per root so every directory gets exact aggregated subtree disk & logical bytes!
  for root_label, root_path in scan_roots:
    if truncated_by_budget:
      break
    try:
      root_st = os.lstat(root_path)
      root_dev = root_st.st_dev
    except PermissionError:
      permission_denied_count += 1
      if len(permission_denied_paths) < 50:
        permission_denied_paths.append(root_path)
      continue
    except OSError:
      continue

    # Frame: [path, rel_depth, is_atomic_unit, is_dev_artifact, is_app_bundle, disk_bytes, logical_bytes, file_count, expanded, dir_category, parent_frame]
    root_cat, _, _, _ = _classify_path(root_path, os_name=os_name, user_home_low=user_home_low, is_dir=True)
    stack: list[list[Any]] = [[root_path, 0, False, False, False, 0, 0, 0, False, root_cat, None]]
    root_disk = 0
    root_logical = 0
    root_files = 0

    while stack:
      frame = stack[-1]
      cur_path: str = frame[0]
      rel_depth: int = frame[1]
      in_atomic: bool = frame[2]
      is_artifact: bool = frame[3]
      is_app: bool = frame[4]
      expanded: bool = frame[8]
      dir_cat: str = frame[9]
      parent_ref = frame[10]

      if not expanded:
        frame[8] = True
        dirs_scanned += 1
        if dirs_scanned % 256 == 0 and time.monotonic() >= deadline:
          truncated_by_budget = True
          budget_reason = f"Reached {timeout_seconds}s scan time budget"
          # Roll up partial totals before exiting.
          break
        try:
          with os.scandir(cur_path) as it:
            child_dirs: list[list[Any]] = []
            for entry in it:
              if files_scanned >= max_files:
                truncated_by_budget = True
                budget_reason = f"Reached {max_files} file scan budget"
                break
              try:
                if entry.is_symlink():
                  continue
                st = entry.stat(follow_symlinks=False)
                # On Windows, DirEntry.stat() leaves st_dev=0 while os.lstat() populates VolumeSerialNumber;
                # cross-volume NTFS mounts are still skipped via FILE_ATTRIBUTE_REPARSE_POINT below.
                if root_dev and st.st_dev and st.st_dev != root_dev:
                  continue
                attrs = getattr(st, "st_file_attributes", 0)
                if attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
                  continue

                if stat.S_ISDIR(st.st_mode):
                  # Skip macOS mounted/virtual pseudo-trees if scanning custom '/' root.
                  ename = entry.name
                  if os_name == "darwin" and entry.path in ("/System/Volumes", "/Volumes", "/dev", "/net", "/Network"):
                    continue
                  child_is_art = (not in_atomic) and _is_dev_artifact_dir(ename, cur_path)
                  child_is_app = (
                      os_name == "darwin"
                      and (not in_atomic)
                      and ename.endswith(".app")
                      and cur_path in (str(root / "Applications"), str(user_home / "Applications"))
                  )
                  child_atomic = in_atomic or child_is_art or child_is_app
                  if in_atomic:
                    child_cat = dir_cat
                  else:
                    child_cat, _, _, _ = _classify_path(
                        entry.path,
                        os_name=os_name,
                        user_home_low=user_home_low,
                        is_dir=True,
                        is_dev_artifact=child_is_art,
                    )
                  child_dirs.append([
                      entry.path,
                      rel_depth + 1,
                      child_atomic,
                      child_is_art,
                      child_is_app,
                      0,
                      0,
                      0,
                      False,
                      child_cat,
                      frame,
                  ])
                elif stat.S_ISREG(st.st_mode):
                  files_scanned += 1
                  if st.st_nlink > 1 and st.st_ino:
                    hl = (st.st_dev, st.st_ino)
                    if hl in seen_hardlinks:
                      continue
                    seen_hardlinks.add(hl)

                  l_bytes = int(st.st_size)
                  if is_icloud_dataless_stat(st):
                    d_bytes = 0
                    icloud_dataless_files += 1
                    icloud_dataless_logical_bytes += l_bytes
                  else:
                    # Use physical allocated bytes (APFS blocks) on POSIX for honest disk accounting;
                    # cap sparse discrepancies safely.
                    alloc = allocated_bytes_from_stat(st)
                    d_bytes = alloc if alloc > 0 else disk_usage_bytes_from_stat(st)

                  frame[5] += d_bytes
                  frame[6] += l_bytes
                  frame[7] += 1

                  ext_low = os.path.splitext(entry.name)[1].lower()
                  cur_low = cur_path.replace("\\", "/").lower()
                  is_real_installer_ext = (
                      (ext_low in installer_exts or entry.name.lower().endswith(".dmg.aea"))
                      and not in_atomic
                      and "/library/developer/" not in cur_low
                      and "/system/library/assetsv2/" not in cur_low
                  )
                  file_cat = "installer_archive" if is_real_installer_ext else dir_cat
                  _add_cat(file_cat, d_bytes, l_bytes)

                  if l_bytes >= 50 * 1024 * 1024 and l_bytes > max(d_bytes * 2, 1):
                    if len(sparse_files) < 50:
                      sparse_files.append({
                          "path": entry.path,
                          "name": entry.name,
                          "disk_bytes": d_bytes,
                          "disk_human": format_bytes(d_bytes),
                          "logical_bytes": l_bytes,
                          "logical_human": format_bytes(l_bytes),
                          "is_icloud_dataless": is_icloud_dataless_stat(st),
                      })

                  if is_real_installer_ext and d_bytes >= min_installer_bytes:
                    age_days = max(0, int((now_ts - st.st_mtime) // 86400))
                    installer_files.append({
                        "path": entry.path,
                        "name": entry.name,
                        "extension": ".dmg.aea" if entry.name.lower().endswith(".dmg.aea") else ext_low,
                        "disk_bytes": d_bytes,
                        "disk_human": format_bytes(d_bytes),
                        "logical_bytes": l_bytes,
                        "age_days": age_days,
                        "mtime_iso": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d"),
                    })

                  if d_bytes >= min_file_bytes:
                    age_days = max(0, int((now_ts - st.st_mtime) // 86400))
                    f_row = {
                        "path": entry.path,
                        "name": entry.name,
                        "extension": ext_low,
                        "category": file_cat,
                        "disk_bytes": d_bytes,
                        "disk_human": format_bytes(d_bytes),
                        "logical_bytes": l_bytes,
                        "logical_human": format_bytes(l_bytes),
                        "is_sparse": bool(l_bytes > d_bytes * 2 and l_bytes >= 50 * 1024 * 1024),
                        "age_days": age_days,
                        "mtime_iso": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d"),
                    }
                    heap_seq += 1
                    if len(largest_files_heap) < top_file_cap:
                      heapq.heappush(largest_files_heap, (d_bytes, heap_seq, f_row))
                    elif d_bytes > largest_files_heap[0][0]:
                      heapq.heapreplace(largest_files_heap, (d_bytes, heap_seq, f_row))
              except PermissionError:
                permission_denied_count += 1
                if len(permission_denied_paths) < 50:
                  permission_denied_paths.append(entry.path)
              except OSError:
                continue
          if child_dirs:
            stack.extend(child_dirs)
        except PermissionError:
          permission_denied_count += 1
          if len(permission_denied_paths) < 50:
            permission_denied_paths.append(cur_path)
        except OSError:
          pass
        continue

      # Post-order pop: finalize this directory's totals and propagate STRICTLY to its true parent_ref (never sibling!).
      stack.pop()
      d_disk: int = frame[5]
      d_logical: int = frame[6]
      d_files: int = frame[7]

      if parent_ref is not None:
        parent_ref[5] += d_disk
        parent_ref[6] += d_logical
        parent_ref[7] += d_files
      else:
        root_disk = d_disk
        root_logical = d_logical
        root_files = d_files

      # Record category totals at atomic boundaries or root-level direct files without double-counting:
      # We accumulate category on atomic units (dev artifacts / .app) OR leaf non-parent directories below.
      norm_cur = os.path.normpath(cur_path)
      if os.path.dirname(norm_cur) == home_str_norm and d_disk > 0:
        cat_h, _, _, _ = _classify_path(cur_path, os_name=os_name, user_home_low=user_home_low, is_dir=True, is_dev_artifact=is_artifact)
        home_children_breakdown.append({
            "name": os.path.basename(norm_cur),
            "path": cur_path,
            "category": cat_h,
            "disk_bytes": d_disk,
            "disk_human": format_bytes(d_disk),
            "logical_bytes": d_logical,
            "file_count": d_files,
        })
      elif u_lib_norm and os.path.dirname(norm_cur) == u_lib_norm and d_disk > 0:
        cat_l, _, _, _ = _classify_path(cur_path, os_name=os_name, user_home_low=user_home_low, is_dir=True, is_dev_artifact=is_artifact)
        library_children_breakdown.append({
            "name": os.path.basename(norm_cur),
            "path": cur_path,
            "category": cat_l,
            "disk_bytes": d_disk,
            "disk_human": format_bytes(d_disk),
            "logical_bytes": d_logical,
            "file_count": d_files,
        })

      if is_artifact and d_disk >= min_artifact_bytes:
        project_artifacts.append({
            "path": cur_path,
            "name": os.path.basename(cur_path),
            "parent": os.path.basename(os.path.dirname(cur_path)),
            "disk_bytes": d_disk,
            "disk_human": format_bytes(d_disk),
            "logical_bytes": d_logical,
            "file_count": d_files,
        })

      if not in_atomic or is_artifact or is_app:
        if d_disk >= min_dir_bytes and _should_record_dir_candidate(cur_path, rel_depth, os_name, is_artifact, is_app):
          d_cat, d_layer, d_risk, _ = _classify_path(
              cur_path,
              os_name=os_name,
              user_home_low=user_home_low,
              is_dir=True,
              is_dev_artifact=is_artifact,
          )
          dir_candidates.append({
              "path": cur_path,
              "name": os.path.basename(cur_path.rstrip("\\/")) or cur_path,
              "category": d_cat,
              "layer": d_layer,
              "risk": d_risk,
              "depth": rel_depth,
              "is_atomic": bool(is_artifact or is_app),
              "disk_bytes": d_disk,
              "disk_human": format_bytes(d_disk),
              "logical_bytes": d_logical,
              "logical_human": format_bytes(d_logical),
              "file_count": d_files,
          })

    # If budget hit mid-stack, unwind remaining frames strictly to their true parent_ref.
    while stack:
      f_rem = stack.pop()
      p_rem = f_rem[10]
      if p_rem is not None:
        p_rem[5] += f_rem[5]
        p_rem[6] += f_rem[6]
        p_rem[7] += f_rem[7]
      else:
        root_disk = f_rem[5]
        root_logical = f_rem[6]
        root_files = f_rem[7]

    total_scanned_disk_bytes += root_disk
    total_scanned_logical_bytes += root_logical
    r_cat, _, _, _ = _classify_path(root_path, os_name=os_name, user_home_low=user_home_low, is_dir=True)
    root_breakdown.append({
        "label": root_label,
        "path": root_path,
        "category": r_cat,
        "disk_bytes": root_disk,
        "disk_human": format_bytes(root_disk),
        "logical_bytes": root_logical,
        "logical_human": format_bytes(root_logical),
        "file_count": root_files,
    })

  # Sort & trim outputs (category_totals was accumulated exact per-file with zero overlap!).
  root_breakdown.sort(key=lambda x: -x["disk_bytes"])
  home_children_breakdown.sort(key=lambda x: -x["disk_bytes"])
  library_children_breakdown.sort(key=lambda x: -x["disk_bytes"])
  project_artifacts.sort(key=lambda x: -x["disk_bytes"])
  installer_files.sort(key=lambda x: -x["disk_bytes"])
  sparse_files.sort(key=lambda x: -(x["logical_bytes"] - x["disk_bytes"]))
  largest_files = [item[2] for item in sorted(largest_files_heap, key=lambda t: -t[0])]

  # Deduplicate top_directories: prefer specific actionable/deep units when a single child dominates (>=85%) its parent.
  dir_candidates.sort(key=lambda x: (-x["disk_bytes"], -x["depth"]))
  top_dirs = dir_candidates[: max(80, (limit if limit > 0 else 100))]

  # Build normalized advisory findings for unified CLI summary & LLM inspection (100% read-only; personal/system always protected/advisory).
  findings: list[dict[str, Any]] = []
  seen_finding_paths: set[str] = set()

  def _add_disk_finding(
      *,
      layer: str,
      kind: str,
      location: str,
      name: str,
      reason: str,
      risk: str,
      size_bytes: int,
      extra: dict[str, Any] | None = None,
  ) -> None:
    nk = location.lower()
    if nk in seen_finding_paths:
      return
    seen_finding_paths.add(nk)
    elev = False
    if os_name == "darwin":
      elev = not location.startswith(str(user_home))
    else:
      elev = bool(user_home_low and not location.replace("\\", "/").lower().startswith(user_home_low))
    findings.append(make_finding(
        os_name=os_name,
        layer=layer,
        kind=kind,
        location=location,
        name=name,
        reason=reason,
        confidence="high",
        risk=risk,
        requires_elevation=elev,
        size_bytes=size_bytes,
        extra=extra,
    ))

  for art in project_artifacts[:50]:
    _add_disk_finding(
        layer="disk_dev_artifact",
        kind="advisory",
        location=art["path"],
        name=f"{art['parent']}/{art['name']}",
        reason=f"Regenerable project build/dependency folder ({art['disk_human']}, {art['file_count']} files)",
        risk="low",
        size_bytes=art["disk_bytes"],
        extra={"category": "dev_build_artifact", "file_count": art["file_count"]},
    )

  for inst in installer_files[:40]:
    _add_disk_finding(
        layer="disk_installer_archive",
        kind="advisory",
        location=inst["path"],
        name=inst["name"],
        reason=f"Installer archive ({inst['extension']}, {inst['disk_human']}, {inst['age_days']}d old)",
        risk="low",
        size_bytes=inst["disk_bytes"],
        extra={"category": "installer_archive", "age_days": inst["age_days"], "mtime_iso": inst["mtime_iso"]},
    )

  for drow in top_dirs:
    if drow["depth"] == 0:
      continue
    _add_disk_finding(
        layer=drow["layer"],
        kind="advisory",
        location=drow["path"],
        name=drow["name"],
        reason=f"[{drow['category']}] {drow['disk_human']} on disk ({drow['file_count']} files)",
        risk=drow["risk"],
        size_bytes=drow["disk_bytes"],
        extra={"category": drow["category"], "logical_bytes": drow["logical_bytes"], "file_count": drow["file_count"]},
    )

  findings.sort(key=lambda f: -int(f.get("size_bytes") or 0))
  summary = summarize_findings(findings)
  capped, cap_meta = cap_findings(findings, limit)

  # System telemetry & observability warnings
  if os_name == "darwin" and live_system_probes:
    sys_info = _collect_macos_volume_telemetry(user_home, warnings, probe_status)
  else:
    du = shutil.disk_usage(str(user_home) if user_home.exists() else str(root))
    sys_info = {
        "disk_volume": str(root),
        "total_bytes": du.total,
        "total_human": format_bytes(du.total),
        "used_bytes": du.used,
        "used_human": format_bytes(du.used),
        "free_bytes": du.free,
        "free_human": format_bytes(du.free),
    }

  elapsed = round(time.monotonic() - t_start, 2)
  if permission_denied_count > 0:
    probe_status["disk_scan"] = "partial"
    warnings.append({
        "probe": "disk_scan",
        "severity": "warning",
        "message": (
            f"Permission denied on {permission_denied_count} path(s) (e.g., {permission_denied_paths[0]}). "
            + ("Grant Full Disk Access to Terminal/Antigravity for full Library/Mail/Messages visibility." if os_name == "darwin" else "Run elevated for system folder visibility.")
        ),
    })
  elif truncated_by_budget:
    probe_status["disk_scan"] = "partial_budget"
    warnings.append({
        "probe": "disk_scan",
        "severity": "warning",
        "message": f"Disk scan stopped early: {budget_reason}. Increase --timeout or --max-files, or drill down with --paths.",
    })
  else:
    probe_status["disk_scan"] = "ok"

  # Separate APFS non-Data system volumes (System, Preboot, Recovery, Update, VM) from unaccounted Data volume space!
  apfs_sys_roles = {"System", "Preboot", "Recovery", "Update", "VM"}
  apfs_sys_bytes = sum(
      int(v.get("used_bytes") or 0)
      for v in (sys_info.get("apfs_volumes") or [])
      if any(r in apfs_sys_roles for r in (v.get("roles") or []))
  )
  # Avoid double-counting /private/var/vm sleepimage if already scanned inside total_scanned_disk_bytes.
  vm_scanned = sum(r["disk_bytes"] for r in root_breakdown if r["path"].rstrip("/").endswith("/var/vm"))
  eff_apfs_sys = max(0, apfs_sys_bytes - vm_scanned)
  unaccounted_bytes = max(0, int(sys_info.get("used_bytes") or 0) - total_scanned_disk_bytes - eff_apfs_sys)
  sys_info.update({
      "apfs_system_volumes_bytes": apfs_sys_bytes,
      "apfs_system_volumes_human": format_bytes(apfs_sys_bytes),
      "scanned_disk_bytes": total_scanned_disk_bytes,
      "scanned_disk_human": format_bytes(total_scanned_disk_bytes),
      "scanned_logical_bytes": total_scanned_logical_bytes,
      "scanned_logical_human": format_bytes(total_scanned_logical_bytes),
      "unaccounted_used_bytes": unaccounted_bytes,
      "unaccounted_used_human": format_bytes(unaccounted_bytes),
      "unaccounted_note": (
          "Remaining unaccounted space after subtracting APFS System/Preboot/Recovery/Update/VM volumes and scanned roots "
          "typically reflects TCC/Full-Disk-Access-protected folders (e.g. ~/.Trash, ~/Library/Group Containers such as OrbStack data, "
          "~/Library/Photos, ~/Library/Messages), APFS local snapshots, or other users' private directories."
          if os_name == "darwin"
          else "Unaccounted used space typically includes C:\\Windows OS files, pagefile/hiberfil, VSS shadow copies, and restricted system folders."
      ),
      "files_scanned": files_scanned,
      "dirs_scanned": dirs_scanned,
      "elapsed_seconds": elapsed,
      "scan_complete": not truncated_by_budget,
      "icloud_dataless_files_count": icloud_dataless_files,
      "icloud_dataless_logical_bytes": icloud_dataless_logical_bytes,
      "icloud_dataless_logical_human": format_bytes(icloud_dataless_logical_bytes),
  })

  cat_summary_out = {
      k: {
          "disk_bytes": v["disk_bytes"],
          "disk_human": format_bytes(v["disk_bytes"]),
          "logical_bytes": v["logical_bytes"],
          "logical_human": format_bytes(v["logical_bytes"]),
          "file_count": v["file_count"],
      }
      for k, v in sorted(category_totals.items(), key=lambda kv: -kv[1]["disk_bytes"])
  }

  return {
      "os": os_name,
      "mode": "disk",
      "read_only": True,
      "scoped_paths": [p for _, p in scan_roots],
      "user_context": user_ctx,
      "warnings": warnings,
      "probe_status": probe_status,
      "system": sys_info,
      "category_summary": cat_summary_out,
      "root_breakdown": root_breakdown,
      "home_breakdown": home_children_breakdown[:40],
      "library_breakdown": library_children_breakdown[:40],
      "top_directories": top_dirs[: (limit if limit > 0 else 100)],
      "largest_files": largest_files[: (limit if limit > 0 else 60)],
      "installer_files": installer_files[:50],
      "project_artifacts": project_artifacts[:50],
      "sparse_files": sparse_files[:30],
      "permission_denied": {
          "count": permission_denied_count,
          "sample": permission_denied_paths[:25],
      },
      "summary": summary,
      "pagination": cap_meta,
      "findings": capped,
  }
