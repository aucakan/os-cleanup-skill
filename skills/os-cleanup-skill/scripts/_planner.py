"""Guarded remediation plan, backup-first script generator, and honest verifier."""

from __future__ import annotations

import base64
import os
import re
import secrets
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from _common import PROBE_TO_LAYERS, classify_protection, format_bytes

# PowerShell treats ASCII ' plus four Unicode typographic apostrophes as single-quote delimiters.
_PS_SPECIAL_QUOTE_CHARS = ("\u2018", "\u2019", "\u201a", "\u201b", "\r", "\n", "\x00")

# Backward-compatible alias backed by single-source-of-truth _common.PROBE_TO_LAYERS.
_PROBE_TO_LAYERS = PROBE_TO_LAYERS

_WIN_SHARED_CONTAINER_SUFFIXES = (
    "\\temp",
    "\\d3dscache",
    "\\crashdumps",
    "\\wer\\reportarchive",
    "\\wer\\reportqueue",
    "\\softwaredistribution\\download",
    "\\deliveryoptimization\\cache",
)

_MAC_SHARED_CONTAINER_SUFFIXES = (
    "/library/logs",
    "/library/logs/diagnosticreports",
)


def _is_symlink_finding(item: dict[str, Any]) -> bool:
  fp = item.get("fs_fingerprint") or {}
  return bool(item.get("layer") == "broken_symlink" or fp.get("is_symlink"))


def _is_trash_finding(item: dict[str, Any]) -> bool:
  loc = str(item.get("location") or "").replace("\\", "/").rstrip("/").lower()
  return bool(item.get("layer") == "trash" or loc.endswith("/.trash"))


def _is_windows_shared_container_dir(item: dict[str, Any]) -> bool:
  """Returns True ONLY for shared root cache/WER/temp containers, never individual AppCrash_* subdirs."""
  if item.get("kind") != "dir":
    return False
  norm_loc = str(item.get("location") or "").replace("/", "\\").rstrip("\\").lower()
  return any(norm_loc.endswith(sfx) for sfx in _WIN_SHARED_CONTAINER_SUFFIXES)


def _is_macos_shared_container_dir(item: dict[str, Any]) -> bool:
  """Returns True ONLY for shared macOS temp/log container roots, never individual crash subdirs."""
  if item.get("kind") != "dir":
    return False
  norm_loc = str(item.get("location") or "").replace("\\", "/").rstrip("/").lower()
  return bool(
      item.get("layer") == "os_temp"
      or any(norm_loc.endswith(sfx) for sfx in _MAC_SHARED_CONTAINER_SUFFIXES)
  )


def _hklm_redirected_view_missing(location: str, reg_view: str) -> bool:
  """Fail-closed check: HKLM\\SOFTWARE\\... mutations require an explicit 64/32-bit registry_view."""
  hive, sub, _ = _split_windows_hive(location)
  if hive != "HKLM":
    return False
  low = sub.lower()
  if low.startswith("software\\wow6432node\\"):
    return False
  if low.startswith("software\\"):
    return reg_view not in ("32", "64")
  return False


def _sanitize_comment(text: str, max_len: int = 220) -> str:
  """Forces dynamic comment metadata onto one inert line (prevents comment-breakout injection)."""
  cleaned = re.sub(r"[\r\n\u2028\u2029\x00]+", " ", str(text or "")).strip()
  if len(cleaned) > max_len:
    cleaned = cleaned[: max_len - 3] + "..."
  return cleaned


def _ps_quote(text: str) -> str:
  """Quotes a string safely for PowerShell 5.1/7, neutralizing curly quotes and newlines."""
  s = str(text or "")
  if any(ch in s for ch in _PS_SPECIAL_QUOTE_CHARS):
    b64 = base64.b64encode(s.encode("utf-8")).decode("ascii")
    return f"([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{b64}')))"
  return "'" + s.replace("'", "''") + "'"


def _sh_quote(text: str) -> str:
  """Quotes a string safely for zsh, keeping multiline/control values single-line."""
  s = str(text or "")
  if any(ch in s for ch in ("\r", "\n", "\x00")):
    esc = (
        s.replace("\\", "\\\\")
        .replace("'", "\\'")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\x00", "")
    )
    return f"$'{esc}'"
  return "'" + s.replace("'", "'\"'\"'") + "'"


def _is_manual_only_item(item: dict[str, Any], os_name: str) -> tuple[bool, str]:
  """Identifies findings that have no safe automated command and belong in manual_actions."""
  kind = item.get("kind", "")
  layer = item.get("layer", "")
  if os_name != "windows":
    if kind == "line_entry" and layer in ("shell_rc_entry", "cron_entry", "env_path"):
      return True, f"Manual edit required for {layer} ({item.get('location', '')})"
    if kind not in ("file", "dir", "pkg_receipt") and layer not in ("launch_agent", "system_launch_agent", "launch_daemon"):
      return True, f"Unsupported automated kind '{kind}' on macOS; review manually"
  else:
    if kind == "line_entry" and layer not in ("execution_trace_pca", "env_path"):
      return True, f"Manual edit required for {layer}"
    if kind not in ("file", "dir", "registry_key", "registry_value", "service", "scheduled_task", "firewall_rule", "driver_pkg", "line_entry"):
      return True, f"Unsupported automated kind '{kind}' on Windows; review manually"
  return False, ""


def _effective_delete_mode(item: dict[str, Any], *, os_name: str, is_elevated: bool, permanent: bool) -> str:
  """Computes honest per-action remediation mode so plan metadata never misleads."""
  kind = item.get("kind", "")
  layer = item.get("layer", "")
  if kind in ("file", "dir"):
    if _is_trash_finding(item):
      return "permanent_empty_trash"
    if _is_symlink_finding(item):
      return "unlink_symlink" if permanent else "unlink_symlink_with_manifest"
    if permanent:
      return "permanent"
    if is_elevated:
      return "quarantine"
    return "recycle_bin" if os_name == "windows" else "trash"
  if kind in ("registry_key", "registry_value"):
    return "registry_backup_delete"
  if kind == "service":
    return "service_backup_delete"
  if kind == "scheduled_task":
    return "task_backup_unregister"
  if kind == "firewall_rule":
    return "firewall_exact_remove"
  if kind == "driver_pkg":
    return "pnputil_uninstall"
  if kind == "pkg_receipt":
    return "pkgutil_forget"
  if kind == "line_entry":
    return "backup_filter_edit"
  return "manual"


def _decide_action_policy(
    item: dict[str, Any],
    *,
    os_name: str,
    permanent: bool,
    ids: set[str] | None,
    risks: set[str] | None,
    layers: set[str] | None,
) -> tuple[str, str]:
  """Single source of truth for plan eligibility: returns ('allow'|'skip'|'manual', reason)."""
  fid = item.get("id", "")
  loc = item.get("location", "")
  kind = item.get("kind", "")
  layer = item.get("layer", "")

  prot, prot_reason = classify_protection(
      location=loc,
      target_path=item.get("target_path", ""),
      os_name=os_name,
      kind=kind,
  )
  if item.get("protected") or prot:
    return "skip", item.get("protection_reason") or prot_reason or "Protected item"

  # Planner-level defense-in-depth regardless of report version.
  if layer == "kernel_extension":
    return "skip", "Kernel extensions (.kext) cannot be auto-deleted; unload/remove via vendor uninstaller or kmutil"
  if layer == "uninstall_entry":
    return "skip", "Active installed product Uninstall entry cannot be removed via raw registry delete; run native uninstaller first"

  if kind == "advisory":
    return "skip", f"Advisory only: {item.get('reason', '')}"

  # Emptying Trash requires --permanent AND dedicated single-ID selection.
  if _is_trash_finding(item):
    dedicated_trash_only = bool(permanent and not risks and not layers and ids == {fid})
    if not dedicated_trash_only:
      return (
          "skip",
          "Emptying Trash is irreversible; re-run plan explicitly with --permanent and --ids targeting ONLY the Trash finding ID (never broad --risk/--layers or mixed plans)",
      )

  if os_name == "windows" and kind in ("registry_key", "registry_value"):
    if _hklm_redirected_view_missing(loc, str(item.get("registry_view") or "")):
      return (
          "skip",
          "HKLM\\SOFTWARE registry finding lacks explicit 64/32-bit registry_view; re-scan before planning destructive mutation",
      )

  is_manual, manual_reason = _is_manual_only_item(item, os_name)
  if is_manual:
    return "manual", manual_reason

  return "allow", ""


def _select_findings(
    report: dict[str, Any],
    *,
    ids: set[str] | None,
    risks: set[str] | None,
    layers: set[str] | None,
    include_elevated: bool,
    permanent: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
  """Partitions findings into user, elevated, manual_actions, and skipped items."""
  if not ids and not risks and not layers:
    raise ValueError(
        "Fail-closed: specify at least one explicit selector (--ids, --risk, or --layers)."
    )

  user_items: list[dict[str, Any]] = []
  elevated_items: list[dict[str, Any]] = []
  manual_items: list[dict[str, Any]] = []
  skipped: list[dict[str, Any]] = []

  os_name = report.get("os", "")
  for item in report.get("findings", []) or []:
    fid = item.get("id", "")
    if ids and fid not in ids:
      continue
    if risks and item.get("risk") not in risks:
      continue
    if layers and item.get("layer") not in layers:
      continue

    loc = item.get("location", "")
    layer = item.get("layer", "")
    decision, reason = _decide_action_policy(
        item,
        os_name=os_name,
        permanent=permanent,
        ids=ids,
        risks=risks,
        layers=layers,
    )
    if decision == "skip":
      skipped.append({"id": fid, "location": loc, "skip_reason": reason})
      continue
    if decision == "manual":
      manual_items.append({
          "id": fid,
          "layer": layer,
          "location": loc,
          "name": item.get("name", ""),
          "risk": item.get("risk", "medium"),
          "reason": reason,
      })
      continue

    if item.get("requires_elevation"):
      if include_elevated:
        elevated_items.append(item)
      else:
        skipped.append({
            "id": fid,
            "location": loc,
            "skip_reason": "Requires elevation (re-run plan with --include-elevated to emit admin/sudo section)",
        })
    else:
      user_items.append(item)

  return user_items, elevated_items, manual_items, skipped


def _split_windows_hive(location: str) -> tuple[str, str, str]:
  """Returns (hive_token, subkey_path, reg_exe_path) for HKCU/HKLM/HKCR without corrupting '/' in key names."""
  clean = location.strip("\\")
  for prefix in ("HKCU\\", "HKLM\\", "HKCR\\"):
    if clean.upper().startswith(prefix):
      hive = prefix[:-1]
      sub = clean[len(prefix):]
      return hive, sub, f"{hive}\\{sub}"
  return "", clean, clean


def _normalize_win_reg_subkey_for_view(hive: str, subkey: str, view: str) -> tuple[str, str]:
  """Normalizes HKLM subkey & RegistryView so 32-bit and 64-bit PowerShell target the exact same key."""
  if hive != "HKLM":
    return subkey, ""
  low = subkey.lower()
  if low.startswith("software\\wow6432node\\"):
    # Strip WOW6432Node when explicitly using Registry32 view so WOW64 doesn't double-redirect.
    return "SOFTWARE\\" + subkey[len("software\\wow6432node\\"):], "32"
  if view in ("32", "64"):
    return subkey, view
  return subkey, "64"


def _ns_to_dotnet_utc_ticks(ns: int | None) -> int:
  """Converts POSIX nanoseconds since epoch to .NET DateTime UTC Ticks."""
  if not ns or ns <= 0:
    return 0
  return (int(ns) // 100) + 621355968000000000


def _emit_windows_commands(
    items: list[dict[str, Any]],
    *,
    is_admin: bool,
    permanent: bool,
) -> list[str]:
  """Renders backup-verified, injection-safe PowerShell commands with runtime TOCTOU & error checks."""
  scope_tag = "admin" if is_admin else "user"
  use_recycle_bin = (not permanent) and (not is_admin)
  use_quarantine = (not permanent) and is_admin
  if permanent:
    mode_label = "Permanent"
  elif use_quarantine:
    mode_label = "Reversible Quarantine"
  else:
    mode_label = "Recycle-Bin Soft-Delete"

  # Derive scan ceiling timestamp from item fingerprints (or current time fallback) for container mtime guard.
  cap_times = [
      int((it.get("fs_fingerprint") or {}).get("captured_at_ns") or 0)
      for it in items
      if isinstance(it.get("fs_fingerprint"), dict)
  ]
  scan_time_ns = max(cap_times) if any(cap_times) else time.time_ns()
  scan_ticks = _ns_to_dotnet_utc_ticks(scan_time_ns)

  lines = [
      f"# OS Cleanup Skill - Windows {'Elevated Admin' if is_admin else 'User-Level'} Remediation Script ({mode_label})",
      "# Review every line carefully before running.",
      "$ErrorActionPreference = 'Continue'",
      "$OkCount = 0; $SkipCount = 0; $FailCount = 0",
      f"$ScanTimeUtcTicks = [int64]{scan_ticks}",
      "$RunStamp = (Get-Date -Format 'yyyyMMdd_HHmmss_fff') + '_' + $PID",
      "$BackupBase = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'OsCleanupSkill\\backups' } else { Join-Path $env:USERPROFILE '.os-cleanup-skill-backups' }",
      f"$BackupRoot = Join-Path $BackupBase ('backup_{scope_tag}_' + $RunStamp)",
      "$QuarantineRoot = Join-Path $BackupRoot 'quarantine'",
      "New-Item -ItemType Directory -Path $BackupRoot -Force -ErrorAction Stop | Out-Null",
      "",
      "Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction SilentlyContinue",
      "try { [System.Text.Encoding]::RegisterProvider([System.Text.CodePagesEncodingProvider]::Instance) } catch {}",
      "",
      "# Win32 file identity (VolumeSerial + FileIndex) & native GetACP() helper.",
      "try {",
      "  if (-not ('DscWinNative' -as [type])) {",
      "    Add-Type -TypeDefinition @'",
      "using System;",
      "using System.Runtime.InteropServices;",
      "using Microsoft.Win32.SafeHandles;",
      "public static class DscWinNative {",
      "  [StructLayout(LayoutKind.Sequential)]",
      "  public struct BY_HANDLE_FILE_INFORMATION {",
      "    public uint FileAttributes;",
      "    public uint CreationTimeLow; public uint CreationTimeHigh;",
      "    public uint LastAccessTimeLow; public uint LastAccessTimeHigh;",
      "    public uint LastWriteTimeLow; public uint LastWriteTimeHigh;",
      "    public uint VolumeSerialNumber;",
      "    public uint FileSizeHigh; public uint FileSizeLow;",
      "    public uint NumberOfLinks;",
      "    public uint FileIndexHigh; public uint FileIndexLow;",
      "  }",
      "  [StructLayout(LayoutKind.Sequential)]",
      "  public struct FILE_ID_INFO {",
      "    public ulong VolumeSerialNumber;",
      "    public ulong FileIdLow;",
      "    public ulong FileIdHigh;",
      "  }",
      '  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]',
      "  private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);",
      '  [DllImport("kernel32.dll", SetLastError = true)]',
      "  private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);",
      '  [DllImport("kernel32.dll", SetLastError = true)]',
      "  private static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int FileInformationClass, out FILE_ID_INFO lpFileInformation, uint dwBufferSize);",
      '  [DllImport("kernel32.dll")]',
      "  public static extern uint GetACP();",
      "  public static ulong[] GetFileId(string path) {",
      "    using (var h = CreateFileW(path, 0u, 7u, IntPtr.Zero, 3u, 0x02200000u, IntPtr.Zero)) {",
      "      if (h == null || h.IsInvalid) return null;",
      "      ulong dev32 = 0, dev64 = 0, ino = 0;",
      "      BY_HANDLE_FILE_INFORMATION b;",
      "      bool bOk = GetFileInformationByHandle(h, out b);",
      "      if (bOk) {",
      "        dev32 = (ulong)b.VolumeSerialNumber;",
      "        ino = (((ulong)b.FileIndexHigh) << 32) | ((ulong)b.FileIndexLow);",
      "      }",
      "      FILE_ID_INFO f;",
      "      bool exOk = GetFileInformationByHandleEx(h, 18, out f, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO)));",
      "      if (exOk) {",
      "        dev64 = f.VolumeSerialNumber;",
      "        if (f.FileIdHigh == 0) ino = f.FileIdLow;",
      "      }",
      "      if (!bOk && !exOk) return null;",
      "      return new ulong[] { dev64, dev32, ino };",
      "    }",
      "  }",
      "}",
      "'@ -ErrorAction Stop",
      "  }",
      "} catch {}",
      "",
      "function Test-AncestorReparsePoint {",
      "  param([string]$LiteralTarget)",
      "  try {",
      "    $cur = Split-Path -Path $LiteralTarget -Parent",
      "    while ($cur -and ($cur.Length -gt 3)) {",
      "      if (Test-Path -LiteralPath $cur) {",
      "        $it = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue",
      "        if ($it -and ($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $true }",
      "      }",
      "      $next = Split-Path -Path $cur -Parent",
      "      if ($next -eq $cur) { break }",
      "      $cur = $next",
      "    }",
      "  } catch { return $true }",
      "  return $false",
      "}",
      "",
      "function Test-TargetContainsRunningProcess {",
      "  param([string]$LiteralTarget)",
      "  $norm = $LiteralTarget.TrimEnd('\\').ToLowerInvariant()",
      "  try {",
      "    $procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath }",
      "    foreach ($proc in $procs) {",
      "      $p = $proc.ExecutablePath.TrimEnd('\\').ToLowerInvariant()",
      "      if ($p -eq $norm -or $p.StartsWith($norm + '\\')) { return $true }",
      "    }",
      "  } catch {}",
      "  return $false",
      "}",
      "",
      "function Test-FileLocked {",
      "  param([string]$LiteralFile)",
      "  try {",
      "    $fs = [IO.File]::Open($LiteralFile, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)",
      "    $fs.Close()",
      "    return $false",
      "  } catch [System.IO.IOException] {",
      "    return $true",
      "  } catch {",
      "    return $false",
      "  }",
      "}",
      "",
      "function Test-DirectoryHasLockedFile {",
      "  param([string]$LiteralDir, [int]$MaxCheck = 2000)",
      "  # Iterative, reparse-point-safe lock scan so DeleteDirectory never pops a modal Win32 dialog.",
      "  $stack = New-Object System.Collections.Generic.Stack[string]",
      "  $stack.Push($LiteralDir)",
      "  $checked = 0",
      "  while ($stack.Count -gt 0 -and $checked -lt $MaxCheck) {",
      "    $cur = $stack.Pop()",
      "    try {",
      "      foreach ($entry in (Get-ChildItem -LiteralPath $cur -Force -ErrorAction Stop)) {",
      "        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }",
      "        if ($entry.PSIsContainer) {",
      "          $stack.Push($entry.FullName)",
      "        } else {",
      "          if (Test-FileLocked -LiteralFile $entry.FullName) { return $true }",
      "          $checked++",
      "          if ($checked -ge $MaxCheck) { break }",
      "        }",
      "      }",
      "    } catch {",
      "      return $true",
      "    }",
      "  }",
      "  return $false",
      "}",
      "",
      "function Move-ToQuarantine {",
      "  param([string]$LiteralTarget)",
      "  New-Item -ItemType Directory -Path $QuarantineRoot -Force -ErrorAction Stop | Out-Null",
      "  $slot = Join-Path $QuarantineRoot ([guid]::NewGuid().ToString('N'))",
      "  New-Item -ItemType Directory -Path $slot -Force -ErrorAction Stop | Out-Null",
      "  $leaf = Split-Path -Path $LiteralTarget -Leaf",
      "  $dest = Join-Path $slot $leaf",
      "  $srcRoot = [IO.Path]::GetPathRoot($LiteralTarget).ToLowerInvariant()",
      "  $dstRoot = [IO.Path]::GetPathRoot($QuarantineRoot).ToLowerInvariant()",
      "  $manifestFile = Join-Path $QuarantineRoot 'manifest.jsonl'",
      "  $entryJson = (@{ source = $LiteralTarget; quarantine = $dest; utc = (Get-Date).ToUniversalTime().ToString('o') } | ConvertTo-Json -Compress)",
      "  if ($srcRoot -ne $dstRoot) {",
      "    # Cross-volume quarantine (e.g. D:\\ -> C:\\): copy, verify, record manifest fail-closed, then remove.",
      "    Copy-Item -LiteralPath $LiteralTarget -Destination $dest -Recurse -Force -ErrorAction Stop",
      "    if (-not (Test-Path -LiteralPath $dest)) { throw 'Cross-volume quarantine copy verification failed' }",
      "    Add-Content -LiteralPath $manifestFile -Value $entryJson -Encoding UTF8 -ErrorAction Stop",
      "    Remove-Item -LiteralPath $LiteralTarget -Recurse -Force -ErrorAction Stop",
      "  } else {",
      "    Move-Item -LiteralPath $LiteralTarget -Destination $dest -Force -ErrorAction Stop",
      "    Add-Content -LiteralPath $manifestFile -Value $entryJson -Encoding UTF8 -ErrorAction Stop",
      "  }",
      "}",
      "",
      "function Remove-PathSafe {",
      "  param(",
      "    [string]$LiteralTarget,",
      "    [switch]$UseRecycleBin,",
      "    [switch]$UseQuarantine,",
      "    [string]$ExpectedKind = '',",
      "    [uint64]$ExpectedDev = 0,",
      "    [uint64]$ExpectedIno = 0,",
      "    [int64]$ExpectedMtimeTicks = 0,",
      "    [switch]$IgnoreLocked",
      "  )",
      "  if (-not (Test-Path -LiteralPath $LiteralTarget)) { $script:SkipCount++; return }",
      "  if (Test-AncestorReparsePoint -LiteralTarget $LiteralTarget) {",
      '    Write-Warning "SKIP (ancestor symlink/junction detected): $LiteralTarget"',
      "    $script:SkipCount++; return",
      "  }",
      "  if (Test-TargetContainsRunningProcess -LiteralTarget $LiteralTarget) {",
      '    Write-Warning "SKIP (running process inside target): $LiteralTarget"',
      "    $script:SkipCount++; return",
      "  }",
      "  $item = Get-Item -LiteralPath $LiteralTarget -Force -ErrorAction SilentlyContinue",
      "  if (-not $item) { $script:SkipCount++; return }",
      "  $isReparse = [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)",
      "  if ($ExpectedKind -eq 'symlink' -and -not $isReparse) {",
      '    Write-Warning "SKIP (expected symlink/reparse point changed since scan): $LiteralTarget"',
      "    $script:SkipCount++; return",
      "  }",
      "  if ($ExpectedKind -eq 'dir' -and (-not $item.PSIsContainer -or $isReparse)) {",
      '    Write-Warning "SKIP (object type changed since scan): $LiteralTarget"',
      "    $script:SkipCount++; return",
      "  }",
      "  if ($ExpectedKind -eq 'file' -and ($item.PSIsContainer -or $isReparse)) {",
      '    Write-Warning "SKIP (object type changed since scan): $LiteralTarget"',
      "    $script:SkipCount++; return",
      "  }",
      "  if (($ExpectedDev -gt 0 -or $ExpectedIno -gt 0) -and ('DscWinNative' -as [type])) {",
      "    $fid = [DscWinNative]::GetFileId($LiteralTarget)",
      "    if ($null -eq $fid) {",
      '      Write-Warning "SKIP (could not verify file identity): $LiteralTarget"',
      "      $script:SkipCount++; return",
      "    }",
      "    if (($ExpectedDev -gt 0 -and $fid[0] -ne $ExpectedDev -and $fid[1] -ne $ExpectedDev) -or ($ExpectedIno -gt 0 -and $fid[2] -ne $ExpectedIno)) {",
      '      Write-Warning "SKIP (file/dir replaced since scan - dev/ino mismatch): $LiteralTarget"',
      "      $script:SkipCount++; return",
      "    }",
      "  }",
      "  if ($ExpectedMtimeTicks -gt 0) {",
      "    if ([Math]::Abs($item.LastWriteTimeUtc.Ticks - $ExpectedMtimeTicks) -gt 10000000) {",
      '      Write-Warning "SKIP (modified since scan): $LiteralTarget"',
      "      $script:SkipCount++; return",
      "    }",
      "  }",
      "  try {",
      "    # Never follow NTFS junctions or symlinks recursively; record target to manifest before unlinking.",
      "    if ($isReparse) {",
      "      if ($UseQuarantine -or $UseRecycleBin) {",
      "        $symLog = Join-Path $BackupRoot 'symlinks_manifest.jsonl'",
      "        $symObj = (@{ link = $LiteralTarget; target = ($item.Target -join ';'); utc = (Get-Date).ToUniversalTime().ToString('o') } | ConvertTo-Json -Compress)",
      "        Add-Content -LiteralPath $symLog -Value $symObj -Encoding UTF8 -ErrorAction Stop",
      "      }",
      "      if ($item.PSIsContainer) { [IO.Directory]::Delete($LiteralTarget) } else { [IO.File]::Delete($LiteralTarget) }",
      "      $script:OkCount++; return",
      "    }",
      "    if ($UseQuarantine) {",
      "      Move-ToQuarantine -LiteralTarget $LiteralTarget",
      "    } elseif ($UseRecycleBin) {",
      "      if ($item.PSIsContainer) {",
      "        if (Test-DirectoryHasLockedFile -LiteralDir $LiteralTarget) {",
      '          Write-Warning "SKIP (directory contains locked or inaccessible file): $LiteralTarget"',
      "          if ($IgnoreLocked) { $script:SkipCount++ } else { $script:FailCount++ }",
      "          return",
      "        }",
      "        [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($LiteralTarget, 'OnlyErrorDialogs', 'SendToRecycleBin')",
      "      } else {",
      "        if (Test-FileLocked -LiteralFile $LiteralTarget) {",
      '          Write-Warning "SKIP (file locked by active process): $LiteralTarget"',
      "          if ($IgnoreLocked) { $script:SkipCount++ } else { $script:FailCount++ }",
      "          return",
      "        }",
      "        [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($LiteralTarget, 'OnlyErrorDialogs', 'SendToRecycleBin')",
      "      }",
      "    } else {",
      "      Remove-Item -LiteralPath $LiteralTarget -Recurse -Force -ErrorAction Stop",
      "    }",
      "    $script:OkCount++",
      "  } catch {",
      "    if ($IgnoreLocked -and ($_.Exception -is [System.IO.IOException])) {",
      '      Write-Warning "SKIP (locked temp item): $LiteralTarget"',
      "      $script:SkipCount++",
      "      return",
      "    }",
      '    Write-Warning "FAIL removing $LiteralTarget : $($_.Exception.Message)"',
      "    $script:FailCount++",
      "  }",
      "}",
      "",
      "function Clear-DirContentsSafe {",
      "  param([string]$LiteralTarget, [switch]$UseRecycleBin, [switch]$UseQuarantine, [switch]$IgnoreLocked)",
      "  if (-not (Test-Path -LiteralPath $LiteralTarget)) { $script:SkipCount++; return }",
      "  if (Test-AncestorReparsePoint -LiteralTarget $LiteralTarget) {",
      '    Write-Warning "SKIP (ancestor symlink/junction detected): $LiteralTarget"',
      "    $script:SkipCount++; return",
      "  }",
      "  $parent = Get-Item -LiteralPath $LiteralTarget -Force -ErrorAction SilentlyContinue",
      "  if (-not $parent -or -not $parent.PSIsContainer) { $script:SkipCount++; return }",
      "  if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { $script:SkipCount++; return }",
      "  # Fail loudly on access-denied container enumeration; distinguish empty from denied.",
      "  try {",
      "    $children = @(Get-ChildItem -LiteralPath $LiteralTarget -Force -ErrorAction Stop)",
      "  } catch {",
      '    Write-Warning "FAIL enumerating container $LiteralTarget : $($_.Exception.Message)"',
      "    $script:FailCount++",
      "    return",
      "  }",
      "  if ($children.Count -eq 0) { $script:SkipCount++; return }",
      "  foreach ($ch in $children) {",
      "    if ($ScanTimeUtcTicks -gt 0 -and $ch.LastWriteTimeUtc.Ticks -gt ($ScanTimeUtcTicks + 10000000)) {",
      '      Write-Warning "SKIP (created/modified after scan): $($ch.FullName)"',
      "      $script:SkipCount++",
      "      continue",
      "    }",
      "    Remove-PathSafe -LiteralTarget $ch.FullName -UseRecycleBin:$UseRecycleBin -UseQuarantine:$UseQuarantine -IgnoreLocked:$IgnoreLocked",
      "  }",
      "}",
      "",
      "function Open-RegBaseKey {",
      "  param([string]$Hive, [string]$View = '')",
      "  $rv = switch ($View) {",
      "    '64' { [Microsoft.Win32.RegistryView]::Registry64 }",
      "    '32' { [Microsoft.Win32.RegistryView]::Registry32 }",
      "    default { [Microsoft.Win32.RegistryView]::Default }",
      "  }",
      "  $rh = switch ($Hive) {",
      "    'HKCU' { [Microsoft.Win32.RegistryHive]::CurrentUser }",
      "    'HKLM' { [Microsoft.Win32.RegistryHive]::LocalMachine }",
      "    'HKCR' { [Microsoft.Win32.RegistryHive]::ClassesRoot }",
      "    default { $null }",
      "  }",
      "  if ($null -eq $rh) { return $null }",
      "  return [Microsoft.Win32.RegistryKey]::OpenBaseKey($rh, $rv)",
      "}",
      "",
      "function Test-RegKeyExists {",
      "  param([string]$Hive, [string]$SubKey, [string]$View = '')",
      "  $root = Open-RegBaseKey -Hive $Hive -View $View",
      "  if (-not $root) { return $false }",
      "  try {",
      "    $k = $root.OpenSubKey($SubKey, $false)",
      "    if ($k) { $k.Close(); return $true }",
      "    return $false",
      "  } catch { return $true } finally { $root.Dispose() }",
      "}",
      "",
      "$BackedRegKeys = @{}",
      "function Backup-RegKeyStrict {",
      "  param([string]$Hive, [string]$SubKey, [string]$RegPath, [string]$OutFile, [string]$View = '')",
      "  # Idempotency check: skip cleanly if key was already removed.",
      "  if (-not (Test-RegKeyExists -Hive $Hive -SubKey $SubKey -View $View)) { return 'missing' }",
      "  $cacheKey = ($RegPath + '|' + $View).ToLowerInvariant()",
      "  if ($BackedRegKeys.ContainsKey($cacheKey)) { return $BackedRegKeys[$cacheKey] }",
      "  $regArgs = @('export', $RegPath, $OutFile, '/y')",
      "  if ($View -eq '64') { $regArgs += '/reg:64' }",
      "  elseif ($View -eq '32') { $regArgs += '/reg:32' }",
      "  & reg.exe @regArgs 2>$null | Out-Null",
      "  $ok = ($LASTEXITCODE -eq 0) -and (Test-Path -LiteralPath $OutFile) -and ((Get-Item -LiteralPath $OutFile).Length -gt 0)",
      "  $state = if ($ok) { 'ok' } else { 'failed' }",
      "  $BackedRegKeys[$cacheKey] = $state",
      "  if (-not $ok) {",
      '    Write-Warning "FAIL backup (aborting delete): $RegPath (view=$View)"',
      "    $script:FailCount++",
      "  }",
      "  return $state",
      "}",
      "",
      "function Backup-RegSingleValueStrict {",
      "  param([string]$Hive, [string]$SubKey, [string]$ValueName, [string]$OutFile, [string]$View = '')",
      "  # Backs up ONLY the selected registry value (never dumps sibling Environment secrets).",
      "  $root = Open-RegBaseKey -Hive $Hive -View $View",
      "  if (-not $root) { $script:FailCount++; return 'failed' }",
      "  try {",
      "    $k = $root.OpenSubKey($SubKey, $false)",
      "    if (-not $k) { return 'missing' }",
      "    try {",
      "      $rawVal = $k.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)",
      "      if ($null -eq $rawVal) { return 'missing' }",
      "      $vkind = [string]$k.GetValueKind($ValueName)",
      "      $payload = @{ hive = $Hive; subkey = $SubKey; view = $View; value_name = $ValueName; kind = $vkind; raw_value = $rawVal } | ConvertTo-Json -Depth 3",
      "      Set-Content -LiteralPath $OutFile -Value $payload -Encoding UTF8 -ErrorAction Stop",
      "      if (-not (Test-Path -LiteralPath $OutFile) -or ((Get-Item -LiteralPath $OutFile).Length -le 0)) { throw 'Empty backup file' }",
      "      return 'ok'",
      "    } finally { $k.Close() }",
      "  } catch {",
      '    Write-Warning "FAIL single-value backup $Hive\\$SubKey::$ValueName : $($_.Exception.Message)"',
      "    $script:FailCount++",
      "    return 'failed'",
      "  } finally { $root.Dispose() }",
      "}",
      "",
      "function Remove-RegValueLiteral {",
      "  param([string]$Hive, [string]$SubKey, [string]$ValueName, [string]$View = '')",
      "  $root = Open-RegBaseKey -Hive $Hive -View $View",
      "  if (-not $root) { $script:FailCount++; return }",
      "  try {",
      "    $k = $root.OpenSubKey($SubKey, $true)",
      "    if ($k) {",
      "      try {",
      "        if ($null -ne $k.GetValue($ValueName, $null)) {",
      "          $k.DeleteValue($ValueName, $false)",
      "          $script:OkCount++",
      "        } else { $script:SkipCount++ }",
      "      } finally { $k.Close() }",
      "    } else { $script:SkipCount++ }",
      "  } catch {",
      '    Write-Warning "FAIL deleting registry value $Hive\\$SubKey::$ValueName : $($_.Exception.Message)"',
      "    $script:FailCount++",
      "  } finally { $root.Dispose() }",
      "}",
      "",
      "function Remove-RegKeyLiteral {",
      "  param([string]$Hive, [string]$SubKey, [string]$View = '')",
      "  $root = Open-RegBaseKey -Hive $Hive -View $View",
      "  if (-not $root) { $script:FailCount++; return }",
      "  try {",
      "    $probe = $root.OpenSubKey($SubKey, $false)",
      "    if ($probe) {",
      "      $probe.Close()",
      "      $root.DeleteSubKeyTree($SubKey, $false)",
      "      $script:OkCount++",
      "    } else { $script:SkipCount++ }",
      "  } catch {",
      '    Write-Warning "FAIL deleting registry key $Hive\\$SubKey : $($_.Exception.Message)"',
      "    $script:FailCount++",
      "  } finally { $root.Dispose() }",
      "}",
      "",
      "function Remove-ScheduledTaskExact {",
      "  param([string]$ExactPath, [string]$ExactName, [string]$BackupFile)",
      "  # Exact TaskPath + TaskName comparison with -InputObject (prevents root-folder blast & CIM wildcards).",
      "  try {",
      "    $matches = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -ceq $ExactPath -and $_.TaskName -ceq $ExactName })",
      "    if ($matches.Count -eq 0) { $script:SkipCount++; return }",
      "    if ($matches.Count -gt 1) {",
      '      Write-Warning "FAIL ambiguous scheduled task match ($($matches.Count)): $ExactPath$ExactName"',
      "      $script:FailCount++; return",
      "    }",
      "    $taskXml = Export-ScheduledTask -InputObject $matches[0] -ErrorAction Stop",
      "    Set-Content -LiteralPath $BackupFile -Value $taskXml -Encoding UTF8 -ErrorAction Stop",
      "    if (-not (Test-Path -LiteralPath $BackupFile) -or ((Get-Item -LiteralPath $BackupFile).Length -le 0)) { throw 'Scheduled task backup verification failed' }",
      "    Unregister-ScheduledTask -InputObject $matches[0] -Confirm:$false -ErrorAction Stop",
      "    $script:OkCount++",
      "  } catch {",
      '    Write-Warning "FAIL scheduled task $ExactPath$ExactName : $($_.Exception.Message)"',
      "    $script:FailCount++",
      "  }",
      "}",
      "",
      "function Normalize-WinProgramPath {",
      "  param([string]$RawPath)",
      "  # Matches Python expand_win_path so quoted/prefixed/slash Firewall rules verify accurately.",
      "  if (-not $RawPath) { return '' }",
      "  $s = $RawPath.Trim().Trim('\"', \"'\")",
      "  if ($s.StartsWith('\\\\?\\UNC\\', [System.StringComparison]::OrdinalIgnoreCase)) { $s = '\\\\' + $s.Substring(8) }",
      "  elseif ($s.StartsWith('\\\\?\\', [System.StringComparison]::OrdinalIgnoreCase)) { $s = $s.Substring(4) }",
      "  elseif ($s.StartsWith('\\??\\', [System.StringComparison]::OrdinalIgnoreCase)) { $s = $s.Substring(4) }",
      "  if ($s -match '^[A-Za-z]:[\\\\/]') { $s = $s.Replace('/', '\\') }",
      "  if ($s -match '^\\\\SystemRoot\\\\') { $s = $env:SystemRoot + $s.Substring(11) }",
      "  $s = [Environment]::ExpandEnvironmentVariables($s)",
      "  if ($s -match '^[A-Za-z]:[\\\\/]') { $s = $s.Replace('/', '\\') }",
      "  return $s.TrimEnd('\\').ToLowerInvariant()",
      "}",
      "",
      "function Remove-FirewallRuleExact {",
      "  param([string]$ExactName, [string]$ExpectedProgram = '')",
      "  try {",
      "    $matches = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.Name -ceq $ExactName })",
      "    if ($matches.Count -eq 1) {",
      "      if ($ExpectedProgram) {",
      "        $af = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $matches[0] -ErrorAction Stop",
      "        $curRaw = if ($af -and $af.Program) { [string]$af.Program } else { '' }",
      "        $curExp = Normalize-WinProgramPath -RawPath $curRaw",
      "        $expNorm = Normalize-WinProgramPath -RawPath $ExpectedProgram",
      "        if ($curExp -ne $expNorm) {",
      '          Write-Warning "SKIP (firewall rule program changed since scan: expected=$ExpectedProgram actual=$curRaw): $ExactName"',
      "          $script:SkipCount++; return",
      "        }",
      "      }",
      "      Remove-NetFirewallRule -InputObject $matches[0] -ErrorAction Stop",
      "      $script:OkCount++",
      "    } elseif ($matches.Count -eq 0) {",
      "      $script:SkipCount++",
      "    } else {",
      '      Write-Warning "FAIL ambiguous firewall rule match ($($matches.Count)): $ExactName"',
      "      $script:FailCount++",
      "    }",
      "  } catch {",
      '    Write-Warning "FAIL removing firewall rule $ExactName : $($_.Exception.Message)"',
      "    $script:FailCount++",
      "  }",
      "}",
      "",
  ]

  # Group PCA targets by (exact pca_file location, planned codepage).
  pca_groups: dict[tuple[str, int], list[str]] = {}
  path_removals: dict[str, list[str]] = {}

  for idx, item in enumerate(items, start=1):
    kind = item.get("kind")
    loc = item.get("location", "")
    name = item.get("name", "")
    layer = item.get("layer", "")
    reg_view = str(item.get("registry_view") or "")
    fp = item.get("fs_fingerprint") if isinstance(item.get("fs_fingerprint"), dict) else {}
    lines.append(
        f"# [{_sanitize_comment(item.get('id', ''), 64)}] "
        f"({_sanitize_comment(layer, 48)} | risk={_sanitize_comment(item.get('risk', ''), 16)}) "
        f"{_sanitize_comment(item.get('reason', ''))}"
    )

    if kind in ("file", "dir"):
      qloc = _ps_quote(loc)
      mode_flag = " -UseQuarantine" if use_quarantine else (" -UseRecycleBin" if use_recycle_bin else "")
      lock_flag = " -IgnoreLocked" if layer == "os_temp" else ""
      if _is_windows_shared_container_dir(item):
        lines.append(f"Clear-DirContentsSafe -LiteralTarget {qloc}{mode_flag}{lock_flag}")
      else:
        exp_kind = "symlink" if _is_symlink_finding(item) else kind
        id_args = f" -ExpectedKind {_ps_quote(exp_kind)}"
        if fp.get("dev"):
          id_args += f" -ExpectedDev {int(fp['dev'])}"
        if fp.get("ino"):
          id_args += f" -ExpectedIno {int(fp['ino'])}"
        if fp.get("mtime_ns"):
          id_args += f" -ExpectedMtimeTicks {_ns_to_dotnet_utc_ticks(int(fp['mtime_ns']))}"
        lines.append(f"Remove-PathSafe -LiteralTarget {qloc}{mode_flag}{id_args}{lock_flag}")
    elif kind == "registry_key":
      hive, raw_sub, _ = _split_windows_hive(loc)
      sub, eff_view = _normalize_win_reg_subkey_for_view(hive, raw_sub, reg_view)
      reg_path = f"{hive}\\{sub}"
      view_arg = f" -View {_ps_quote(eff_view)}" if eff_view else ""
      lines.append(f'$bk_{idx} = Backup-RegKeyStrict -Hive {_ps_quote(hive)} -SubKey {_ps_quote(sub)} -RegPath {_ps_quote(reg_path)} -OutFile "$BackupRoot\\reg_{idx}.reg"{view_arg}')
      lines.append(f"if ($bk_{idx} -eq 'ok') {{")
      lines.append(f"  Remove-RegKeyLiteral -Hive {_ps_quote(hive)} -SubKey {_ps_quote(sub)}{view_arg}")
      lines.append(f"}} elseif ($bk_{idx} -eq 'missing') {{ $SkipCount++ }}")
    elif kind == "registry_value":
      hive, raw_sub, _ = _split_windows_hive(loc)
      sub, eff_view = _normalize_win_reg_subkey_for_view(hive, raw_sub, reg_view)
      reg_path = f"{hive}\\{sub}"
      view_arg = f" -View {_ps_quote(eff_view)}" if eff_view else ""
      if layer == "env_var":
        # Single-value JSON backup so sibling secrets in HKCU/HKLM Environment are never exported.
        lines.append(f'$bk_{idx} = Backup-RegSingleValueStrict -Hive {_ps_quote(hive)} -SubKey {_ps_quote(sub)} -ValueName {_ps_quote(name)} -OutFile "$BackupRoot\\env_val_{idx}.json"{view_arg}')
      else:
        lines.append(f'$bk_{idx} = Backup-RegKeyStrict -Hive {_ps_quote(hive)} -SubKey {_ps_quote(sub)} -RegPath {_ps_quote(reg_path)} -OutFile "$BackupRoot\\reg_{idx}.reg"{view_arg}')
      lines.append(f"if ($bk_{idx} -eq 'ok') {{")
      lines.append(f"  Remove-RegValueLiteral -Hive {_ps_quote(hive)} -SubKey {_ps_quote(sub)} -ValueName {_ps_quote(name)}{view_arg}")
      lines.append(f"}} elseif ($bk_{idx} -eq 'missing') {{ $SkipCount++ }}")
    elif kind == "service":
      svc_name = name.split(" (", 1)[0].strip()
      hive, sub, reg_path = _split_windows_hive(loc)
      lines.append(f'$bk_{idx} = Backup-RegKeyStrict -Hive {_ps_quote(hive)} -SubKey {_ps_quote(sub)} -RegPath {_ps_quote(reg_path)} -OutFile "$BackupRoot\\svc_{idx}.reg" -View \'64\'')
      lines.append(f"if ($bk_{idx} -eq 'ok') {{")
      lines.append(f"  & sc.exe stop {_ps_quote(svc_name)} 2>$null | Out-Null")
      lines.append(f"  & sc.exe delete {_ps_quote(svc_name)} | Out-Null")
      lines.append("  if ($LASTEXITCODE -eq 0) { $OkCount++ } else { Write-Warning 'FAIL sc delete service'; $FailCount++ }")
      lines.append(f"}} elseif ($bk_{idx} -eq 'missing') {{ $SkipCount++ }}")
    elif kind == "scheduled_task":
      # Exact TaskPath (always starts and ends with '\') + TaskName.
      norm_t = loc.replace("/", "\\")
      if "\\" in norm_t:
        t_dir, t_leaf = norm_t.rsplit("\\", 1)
        task_path = (t_dir.rstrip("\\") + "\\") if t_dir else "\\"
        task_name = t_leaf or name
      else:
        task_path = "\\"
        task_name = name or norm_t
      if not task_path.startswith("\\"):
        task_path = "\\" + task_path
      lines.append(
          f'Remove-ScheduledTaskExact -ExactPath {_ps_quote(task_path)} '
          f'-ExactName {_ps_quote(task_name)} -BackupFile "$BackupRoot\\task_{idx}.xml"'
      )
    elif kind == "firewall_rule":
      exp_prog = str(item.get("target_path") or "")
      prog_arg = f" -ExpectedProgram {_ps_quote(exp_prog)}" if exp_prog else ""
      lines.append(f"Remove-FirewallRuleExact -ExactName {_ps_quote(loc)}{prog_arg}")
    elif kind == "driver_pkg":
      lines.append("# Confirm hardware is no longer used before uninstalling DriverStore INF (add /force manually only if needed)")
      lines.append(f"& pnputil /delete-driver {_ps_quote(loc)} /uninstall")
      lines.append("if ($LASTEXITCODE -eq 0) { $OkCount++ } else { $FailCount++ }")
    elif kind == "line_entry" and layer == "execution_trace_pca":
      pca_loc = loc or os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "appcompat", "pca", "PcaAppLaunchDic.txt")
      extra_d = item.get("extra") if isinstance(item.get("extra"), dict) else {}
      cp_val = int(extra_d.get("codepage") or 0)
      pca_groups.setdefault((pca_loc, cp_val), []).append(item.get("target_path") or name)
    elif kind == "line_entry" and layer == "env_path":
      path_removals.setdefault(loc, []).append(name)
    lines.append("")

  for p_idx, ((pca_file, planned_acp), pca_targets) in enumerate(pca_groups.items(), start=1):
    lines.append("# Byte-preserving, race-checked PcaAppLaunchDic.txt filter with PS7 CodePagesEncodingProvider")
    lines.append(f"$PcaPath = {_ps_quote(pca_file)}")
    lines.append(f"$PlannedAcp = {int(planned_acp)}")
    lines.append("if (Test-Path -LiteralPath $PcaPath) {")
    lines.append("  try {")
    lines.append("    $preInfo = Get-Item -LiteralPath $PcaPath -ErrorAction Stop")
    lines.append(f'    $PcaBak = Join-Path $BackupRoot "PcaAppLaunchDic_{p_idx}.txt.bak"')
    lines.append("    Copy-Item -LiteralPath $PcaPath -Destination $PcaBak -Force -ErrorAction Stop")
    lines.append("    if (-not (Test-Path -LiteralPath $PcaBak)) { throw 'PCA backup verification failed' }")
    quoted_targets = ", ".join(_ps_quote(p.lower()) for p in pca_targets)
    lines.append(f"    $DropPaths = @({quoted_targets})")
    lines.append("    $Acp = $PlannedAcp")
    lines.append("    if ($Acp -le 0 -and ('DscWinNative' -as [type])) { $Acp = [int][DscWinNative]::GetACP() }")
    lines.append("    if ($Acp -le 0) { $Acp = [System.Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage }")
    lines.append("    if ($Acp -le 0) { $Acp = 1252 }")
    lines.append("    $AnsiEnc = [System.Text.Encoding]::GetEncoding($Acp)")
    lines.append("    $RawBytes = [System.IO.File]::ReadAllBytes($PcaPath)")
    lines.append("    $OutStream = New-Object System.IO.MemoryStream")
    lines.append("    $removedLines = 0")
    lines.append("    $pos = 0")
    lines.append("    while ($pos -lt $RawBytes.Length) {")
    lines.append("      $nl = [Array]::IndexOf($RawBytes, [byte]10, $pos)")
    lines.append("      $end = if ($nl -ge 0) { $nl + 1 } else { $RawBytes.Length }")
    lines.append("      $len = $end - $pos")
    lines.append("      $lineStr = $AnsiEnc.GetString($RawBytes, $pos, $len)")
    lines.append("      $matchedPca = $false")
    lines.append("      foreach ($col in ($lineStr -split '\\|')) {")
    lines.append("        $cNorm = $col.Trim().ToLowerInvariant()")
    lines.append("        if ($cNorm -and ($DropPaths -contains $cNorm)) { $matchedPca = $true; break }")
    lines.append("      }")
    lines.append("      if (-not $matchedPca) { $OutStream.Write($RawBytes, $pos, $len) } else { $removedLines++ }")
    lines.append("      $pos = $end")
    lines.append("    }")
    lines.append("    $outBytes = $OutStream.ToArray()")
    lines.append("    $OutStream.Dispose()")
    lines.append("    if ($removedLines -eq 0) {")
    lines.append('      Write-Warning "SKIP PCA filter (0 matching lines found): $PcaPath"')
    lines.append("      $SkipCount++")
    lines.append("    } else {")
    lines.append("      $postInfo = Get-Item -LiteralPath $PcaPath -ErrorAction Stop")
    lines.append("      if ($postInfo.Length -ne $preInfo.Length -or $postInfo.LastWriteTimeUtc.Ticks -ne $preInfo.LastWriteTimeUtc.Ticks) {")
    lines.append("        throw 'Concurrent write detected on PCA log before replace; aborting to prevent data loss'")
    lines.append("      }")
    lines.append('      $PcaTmp = "$PcaPath.dsc_tmp_$PID"')
    lines.append("      [System.IO.File]::WriteAllBytes($PcaTmp, $outBytes)")
    lines.append("      if ((Get-Item -LiteralPath $PcaTmp).Length -ne $outBytes.Length) { Remove-Item -LiteralPath $PcaTmp -Force -ErrorAction SilentlyContinue; throw 'PCA temp write verification failed' }")
    lines.append("      try { [System.IO.File]::Replace($PcaTmp, $PcaPath, $null) } catch { Move-Item -LiteralPath $PcaTmp -Destination $PcaPath -Force -ErrorAction Stop }")
    lines.append("      $OkCount++")
    lines.append("    }")
    lines.append("  } catch { Write-Warning ('FAIL PCA filter: ' + $_.Exception.Message); $FailCount++ }")
    lines.append("} else { $SkipCount++ }")
    lines.append("")

  for loc_key, dead_segs in path_removals.items():
    is_machine = loc_key.upper().startswith("HKLM\\")
    hive_name = "HKLM" if is_machine else "HKCU"
    sub_expr = r"'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'" if is_machine else "'Environment'"
    view_expr = "'64'" if is_machine else "''"
    scope_label = "Machine" if is_machine else "User"
    lines.append(f"# Clean dead {scope_label} PATH entries while preserving original ValueKind, empty segments, and re-appeared dirs")
    quoted_dead = ", ".join(_ps_quote(s.strip().rstrip("\\").lower()) for s in dead_segs)
    lines.append(f"$DeadPathSegs = @({quoted_dead})")
    lines.append(f"$EnvRoot = Open-RegBaseKey -Hive '{hive_name}' -View {view_expr}")
    lines.append("if ($EnvRoot) {")
    lines.append("  try {")
    lines.append(f"    $EnvKey = $EnvRoot.OpenSubKey({sub_expr}, $true)")
    lines.append("    if ($EnvKey) {")
    lines.append("      try {")
    lines.append("        $RawPath = [string]$EnvKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)")
    lines.append("        if ($RawPath) {")
    lines.append("          $OrigKind = $EnvKey.GetValueKind('Path')")
    lines.append(f'          $PathBak = Join-Path $BackupRoot "path_{scope_label.lower()}.json"')
    lines.append("          $bakObj = @{ value_name = 'Path'; kind = [string]$OrigKind; raw_value = $RawPath } | ConvertTo-Json -Depth 2")
    lines.append("          Set-Content -LiteralPath $PathBak -Value $bakObj -Encoding UTF8 -ErrorAction Stop")
    lines.append("          if (-not (Test-Path -LiteralPath $PathBak)) { throw 'PATH backup verification failed' }")
    lines.append("          $ChangedPath = $false")
    lines.append("          $NewSegs = New-Object System.Collections.Generic.List[string]")
    lines.append("          foreach ($seg in ($RawPath -split ';')) {")
    lines.append("            $normSeg = $seg.Trim().TrimEnd('\\').ToLowerInvariant()")
    lines.append("            if ($normSeg -and ($DeadPathSegs -contains $normSeg)) {")
    lines.append("              $expSeg = [Environment]::ExpandEnvironmentVariables($seg.Trim())")
    lines.append("              if (-not (Test-Path -LiteralPath $expSeg)) { $ChangedPath = $true; continue }")
    lines.append("            }")
    lines.append("            $NewSegs.Add($seg)")
    lines.append("          }")
    lines.append("          if ($ChangedPath) {")
    lines.append("            $EnvKey.SetValue('Path', ($NewSegs -join ';'), $OrigKind)")
    lines.append("            $OkCount++")
    lines.append("          } else { $SkipCount++ }")
    lines.append("        } else { $SkipCount++ }")
    lines.append("      } finally { $EnvKey.Close() }")
    lines.append("    } else { $SkipCount++ }")
    lines.append("  } catch { Write-Warning ('FAIL PATH cleanup: ' + $_.Exception.Message); $FailCount++ } finally { $EnvRoot.Dispose() }")
    lines.append("}")
    lines.append("")

  lines.append('Write-Host "Summary: OK=$OkCount Skipped=$SkipCount Failed=$FailCount | Backups: $BackupRoot"')
  lines.append("if ($FailCount -gt 0) { exit 1 }")
  return lines


def _emit_macos_commands(
    items: list[dict[str, Any]],
    *,
    is_sudo: bool,
    permanent: bool,
) -> list[str]:
  """Renders injection-safe zsh commands with atomic 0700 quarantine/Trash, TOCTOU dev/ino/mtime guards, and error accounting."""
  prefix = "sudo " if is_sudo else ""
  use_trash = (not permanent) and (not is_sudo)
  use_quarantine = (not permanent) and is_sudo
  if permanent:
    mode_label = "Permanent"
  elif use_quarantine:
    mode_label = "Reversible Quarantine"
  else:
    mode_label = "Reversible Trash"

  cap_times = [
      int((it.get("fs_fingerprint") or {}).get("captured_at_ns") or 0)
      for it in items
      if isinstance(it.get("fs_fingerprint"), dict)
  ]
  scan_epoch = (max(cap_times) // 1_000_000_000) if any(cap_times) else int(time.time())

  lines = [
      "#!/usr/bin/env zsh",
      f"# OS Cleanup Skill - macOS {'Elevated (sudo)' if is_sudo else 'User-Level'} Remediation Script ({mode_label})",
      "# Review every command carefully before running.",
      "set -u",
      "",
  ]
  if is_sudo:
    lines.extend([
        '# Require root execution so [ -e ], [ -r ], stat, and glob checks never run unprivileged on 0700 dirs.',
        'if [ "$(id -u)" -ne 0 ]; then',
        '  echo "ERROR: This elevated remediation script must be run with sudo (e.g. sudo zsh clean_sudo.zsh)." >&2',
        '  exit 1',
        'fi',
        "",
    ])
  lines.extend([
      'OK_COUNT=0',
      'SKIP_COUNT=0',
      'FAIL_COUNT=0',
      f'SCAN_EPOCH={scan_epoch}',
      'RUN_STAMP="$(date +%Y%m%d_%H%M%S)_$$"',
      'FALLBACK_TRASH="$HOME/.Trash/os_cleanup_${RUN_STAMP}"',
      'QUARANTINE_ROOT=""',
      '# Resolve real desktop user UID even when invoked via sudo.',
      'TARGET_UID="${SUDO_UID:-$(id -u)}"',
      'if [ "$TARGET_UID" = "0" ]; then',
      '  CONSOLE_UID="$(stat -f \'%u\' /dev/console 2>/dev/null || echo 0)"',
      '  if [ -n "$CONSOLE_UID" ] && [ "$CONSOLE_UID" != "0" ]; then TARGET_UID="$CONSOLE_UID"; fi',
      'fi',
      "",
      "ensure_quarantine_root() {",
      '  if [ -n "$QUARANTINE_ROOT" ] && [ -d "$QUARANTINE_ROOT" ]; then return 0; fi',
      f'  if [ "{"1" if is_sudo else "0"}" = "1" ]; then',
      '    QUARANTINE_ROOT="$(sudo mktemp -d "/private/var/tmp/os_cleanup_quarantine_${RUN_STAMP}.XXXXXX")" || return 1',
      '    sudo chmod 0700 "$QUARANTINE_ROOT" || return 1',
      '  else',
      '    QUARANTINE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/os_cleanup_quarantine_${RUN_STAMP}.XXXXXX")" || return 1',
      '    chmod 0700 "$QUARANTINE_ROOT" || return 1',
      '  fi',
      '  return 0',
      "}",
      "",
      "has_ancestor_symlink() {",
      '  local cur="${1:h}"',
      '  while [ -n "$cur" ] && [ "$cur" != "/" ] && [ "$cur" != "." ]; do',
      '    # Allow standard macOS root firmlinks/symlinks (/var -> private/var, /tmp -> private/tmp, /etc -> private/etc).',
      '    case "$cur" in',
      '      /var|/tmp|/etc) ;;',
      '      *) if [ -L "$cur" ]; then return 0; fi ;;',
      '    esac',
      '    local next="${cur:h}"',
      '    if [ "$next" = "$cur" ]; then break; fi',
      '    cur="$next"',
      '  done',
      '  return 1',
      "}",
      "",
      "is_target_running() {",
      '  local norm="${(L)1%/}"',
      '  [ -n "$norm" ] || return 1',
      '  # Fresh ps snapshot + APFS case-insensitive exact or directory-boundary prefix match.',
      '  local live_procs proc',
      '  live_procs="$(ps -axo comm= 2>/dev/null || true)"',
      '  for proc in ${(f)live_procs}; do',
      '    proc="${(L)proc}"',
      '    if [ "$proc" = "$norm" ] || [[ "$proc" == "$norm/"* ]]; then return 0; fi',
      '  done',
      '  return 1',
      "}",
      "",
      "get_stat_triple() {",
      '  # BSD/macOS stat without -L calls lstat(); GNU fallback uses stat -c.',
      '  stat -f \'%d:%i:%m\' -- "$1" 2>/dev/null || stat -c \'%d:%i:%Y\' -- "$1" 2>/dev/null || true',
      "}",
      "",
      "verify_fs_identity() {",
      '  local p="$1"',
      '  local exp_kind="${2:-}"',
      '  local exp_dev="${3:-0}"',
      '  local exp_ino="${4:-0}"',
      '  local exp_mtime="${5:-0}"',
      '  if [ ! -e "$p" ] && [ ! -L "$p" ]; then return 2; fi',
      '  if [ "$exp_kind" = "symlink" ] && [ ! -L "$p" ]; then echo "SKIP (expected symlink changed): $p" >&2; return 3; fi',
      '  if [ "$exp_kind" = "dir" ] && { [ -L "$p" ] || [ ! -d "$p" ]; }; then echo "SKIP (type changed): $p" >&2; return 3; fi',
      '  if [ "$exp_kind" = "file" ] && { [ -L "$p" ] || [ -d "$p" ]; }; then echo "SKIP (type changed): $p" >&2; return 3; fi',
      '  if [ "$exp_dev" != "0" ] || [ "$exp_ino" != "0" ] || [ "$exp_mtime" != "0" ]; then',
      '    local st cur_dev cur_ino cur_mtime',
      '    st="$(get_stat_triple "$p")"',
      '    if [ -z "$st" ]; then echo "SKIP (stat unavailable): $p" >&2; return 3; fi',
      '    cur_dev="${st%%:*}"',
      '    local rest="${st#*:}"',
      '    cur_ino="${rest%%:*}"',
      '    cur_mtime="${rest#*:}"',
      '    if [ "$exp_dev" != "0" ] && [ "$cur_dev" != "$exp_dev" ]; then echo "SKIP (device changed since scan): $p" >&2; return 3; fi',
      '    if [ "$exp_ino" != "0" ] && [ "$cur_ino" != "$exp_ino" ]; then echo "SKIP (inode replaced since scan): $p" >&2; return 3; fi',
      '    if [ "$exp_mtime" != "0" ]; then',
      '      local diff=$(( cur_mtime - exp_mtime ))',
      '      if [ "$diff" -lt 0 ]; then diff=$(( -diff )); fi',
      '      if [ "$diff" -gt 1 ]; then echo "SKIP (modified since scan): $p" >&2; return 3; fi',
      '    fi',
      '  fi',
      '  return 0',
      "}",
      "",
      "record_symlink_manifest() {",
      '  local src="$1"',
      '  local root="$2"',
      '  local use_sudo="$3"',
      '  local tgt',
      '  tgt="$(readlink -- "$src" 2>/dev/null || echo "")"',
      '  if [ "$use_sudo" = "1" ]; then',
      '    printf "%s -> %s\\n" "$src" "$tgt" | sudo tee -a "$root/symlinks_manifest.txt" >/dev/null || return 1',
      '  else',
      '    mkdir -p -- "$root" || return 1',
      '    printf "%s -> %s\\n" "$src" "$tgt" >> "$root/symlinks_manifest.txt" || return 1',
      '  fi',
      '  return 0',
      "}",
      "",
      "stage_atomic_dir() {",
      '  local src="$1"',
      '  local root="$2"',
      '  local use_sudo="$3"',
      '  if [ "$use_sudo" = "1" ]; then',
      '    [ -n "$root" ] && [ -d "$root" ] || return 1',
      '  else',
      '    mkdir -p -- "$root" || return 1',
      '  fi',
      '  local item_dir',
      '  if [ "$use_sudo" = "1" ]; then',
      '    item_dir="$(sudo mktemp -d "$root/item.XXXXXX")" || return 1',
      '  else',
      '    item_dir="$(mktemp -d "$root/item.XXXXXX")" || return 1',
      '  fi',
      '  local base="${src:t}"',
      '  local dest="$item_dir/$base"',
      '  if [ "$use_sudo" = "1" ]; then',
      '    sudo mv -n -- "$src" "$dest" || { sudo rmdir "$item_dir" 2>/dev/null || true; return 1; }',
      '    printf "%s -> %s\\n" "$src" "$dest" | sudo tee -a "$root/manifest.txt" >/dev/null || return 1',
      '  else',
      '    mv -n -- "$src" "$dest" || { rmdir "$item_dir" 2>/dev/null || true; return 1; }',
      '    printf "%s -> %s\\n" "$src" "$dest" >> "$root/manifest.txt" || return 1',
      '  fi',
      '  return 0',
      "}",
      "",
      "move_to_trash() {",
      '  local p="$1"',
      '  local exp_kind="${2:-}" exp_dev="${3:-0}" exp_ino="${4:-0}" exp_mtime="${5:-0}"',
      '  local vrc=0',
      '  verify_fs_identity "$p" "$exp_kind" "$exp_dev" "$exp_ino" "$exp_mtime" || vrc=$?',
      '  if [ "$vrc" -ne 0 ]; then SKIP_COUNT=$((SKIP_COUNT+1)); return 0; fi',
      '  if has_ancestor_symlink "$p"; then echo "SKIP (ancestor symlink): $p" >&2; SKIP_COUNT=$((SKIP_COUNT+1)); return 0; fi',
      '  if is_target_running "$p"; then echo "SKIP (running process inside target): $p" >&2; SKIP_COUNT=$((SKIP_COUNT+1)); return 0; fi',
      '  if [ -L "$p" ]; then',
      '    if record_symlink_manifest "$p" "$FALLBACK_TRASH" 0 && rm -f -- "$p"; then OK_COUNT=$((OK_COUNT+1)); return 0; else FAIL_COUNT=$((FAIL_COUNT+1)); return 1; fi',
      '  fi',
      '  if [ -x /usr/bin/trash ]; then',
      '    # Apple /usr/bin/trash does not accept "--" (treats it as literal "./--" and exits 5); guard with leading "/".',
      '    if [[ "$p" == /* ]] && /usr/bin/trash "$p"; then OK_COUNT=$((OK_COUNT+1)); return 0; fi',
      '  fi',
      '  # Parameterized JXA via argv: zero string interpolation, zero Finder Automation prompt.',
      "  if osascript -l JavaScript -e 'function run(argv){ObjC.import(\"Foundation\");var fm=$.NSFileManager.defaultManager;var u=$.NSURL.fileURLWithPath(argv[0]);var e=$(),r=$();if(!fm.trashItemAtURLResultingItemURLError(u,r,e))throw new Error(\"trash failed\");}' -- \"$p\" >/dev/null 2>&1; then",
      '    OK_COUNT=$((OK_COUNT+1)); return 0',
      '  fi',
      '  # Atomic per-item staging dir inside ~/.Trash (zero same-second overwrites).',
      '  if stage_atomic_dir "$p" "$FALLBACK_TRASH" 0; then',
      '    OK_COUNT=$((OK_COUNT+1)); return 0',
      '  fi',
      '  echo "FAIL moving to Trash: $p" >&2',
      '  FAIL_COUNT=$((FAIL_COUNT+1))',
      '  return 1',
      "}",
      "",
      "move_to_quarantine() {",
      '  local p="$1"',
      '  local exp_kind="${2:-}" exp_dev="${3:-0}" exp_ino="${4:-0}" exp_mtime="${5:-0}"',
      '  local vrc=0',
      '  verify_fs_identity "$p" "$exp_kind" "$exp_dev" "$exp_ino" "$exp_mtime" || vrc=$?',
      '  if [ "$vrc" -ne 0 ]; then SKIP_COUNT=$((SKIP_COUNT+1)); return 0; fi',
      '  if has_ancestor_symlink "$p"; then echo "SKIP (ancestor symlink): $p" >&2; SKIP_COUNT=$((SKIP_COUNT+1)); return 0; fi',
      '  if is_target_running "$p"; then echo "SKIP (running process inside target): $p" >&2; SKIP_COUNT=$((SKIP_COUNT+1)); return 0; fi',
      '  if ! ensure_quarantine_root; then echo "FAIL creating private quarantine root" >&2; FAIL_COUNT=$((FAIL_COUNT+1)); return 1; fi',
      '  if [ -L "$p" ]; then',
      f'    if record_symlink_manifest "$p" "$QUARANTINE_ROOT" {"1" if is_sudo else "0"} && {prefix}rm -f -- "$p"; then OK_COUNT=$((OK_COUNT+1)); return 0; else FAIL_COUNT=$((FAIL_COUNT+1)); return 1; fi',
      '  fi',
      f'  if stage_atomic_dir "$p" "$QUARANTINE_ROOT" {"1" if is_sudo else "0"}; then',
      '    OK_COUNT=$((OK_COUNT+1)); return 0',
      '  fi',
      '  echo "FAIL moving to quarantine: $p" >&2',
      '  FAIL_COUNT=$((FAIL_COUNT+1))',
      '  return 1',
      "}",
      "",
      "remove_permanent_safe() {",
      '  local p="$1"',
      '  local exp_kind="${2:-}" exp_dev="${3:-0}" exp_ino="${4:-0}" exp_mtime="${5:-0}"',
      '  local vrc=0',
      '  verify_fs_identity "$p" "$exp_kind" "$exp_dev" "$exp_ino" "$exp_mtime" || vrc=$?',
      '  if [ "$vrc" -ne 0 ]; then SKIP_COUNT=$((SKIP_COUNT+1)); return 0; fi',
      '  if has_ancestor_symlink "$p"; then echo "SKIP (ancestor symlink): $p" >&2; SKIP_COUNT=$((SKIP_COUNT+1)); return 0; fi',
      '  if is_target_running "$p"; then echo "SKIP (running process inside target): $p" >&2; SKIP_COUNT=$((SKIP_COUNT+1)); return 0; fi',
      f'  if {prefix}rm -rf -- "$p"; then OK_COUNT=$((OK_COUNT+1)); return 0; fi',
      '  echo "FAIL removing: $p" >&2',
      '  FAIL_COUNT=$((FAIL_COUNT+1))',
      '  return 1',
      "}",
      "",
      "clear_dir_contents() {",
      '  local d="$1"',
      '  local mode="$2"',
      '  if [ ! -e "$d" ]; then SKIP_COUNT=$((SKIP_COUNT+1)); return 0; fi',
      '  if [ ! -d "$d" ] || [ -L "$d" ] || has_ancestor_symlink "$d"; then SKIP_COUNT=$((SKIP_COUNT+1)); return 0; fi',
      '  if [ ! -r "$d" ]; then echo "FAIL permission denied reading container: $d" >&2; FAIL_COUNT=$((FAIL_COUNT+1)); return 1; fi',
      '  local child st c_mtime',
      '  for child in "$d"/*(DN); do',
      '    st="$(get_stat_triple "$child")"',
      '    c_mtime="${st##*:}"',
      '    if [ -n "$c_mtime" ] && [ "$SCAN_EPOCH" -gt 0 ] && [ "$c_mtime" -gt $((SCAN_EPOCH + 1)) ]; then',
      '      echo "SKIP (created/modified after scan): $child" >&2',
      '      SKIP_COUNT=$((SKIP_COUNT+1))',
      '      continue',
      '    fi',
      '    if [ "$mode" = "trash" ]; then',
      '      move_to_trash "$child"',
      '    elif [ "$mode" = "quarantine" ]; then',
      '      move_to_quarantine "$child"',
      '    else',
      '      remove_permanent_safe "$child"',
      '    fi',
      '  done',
      "}",
      "",
      "bootout_launchd_safe() {",
      '  local domain="$1"',
      '  local plist="$2"',
      '  local use_sudo="$3"',
      '  if [ "$domain" = "gui/0" ]; then',
      '    echo "FAIL launchctl bootout: resolved GUI domain is gui/0 (no desktop user session); preserving $plist" >&2',
      '    FAIL_COUNT=$((FAIL_COUNT+1))',
      '    return 1',
      '  fi',
      '  local err_out=""',
      '  local rc=0',
      '  if [ "$use_sudo" = "1" ]; then',
      '    err_out="$(sudo launchctl bootout "$domain" "$plist" 2>&1)" || rc=$?',
      '  else',
      '    err_out="$(launchctl bootout "$domain" "$plist" 2>&1)" || rc=$?',
      '  fi',
      '  if [ "$rc" -eq 0 ]; then return 0; fi',
      '  # Only treat explicit unloaded states as success; NEVER blindly ignore opaque EIO.',
      '  if [ "$rc" -eq 3 ] || printf "%s" "$err_out" | grep -Eiq "no such process|could not find service|service not found|not loaded"; then',
      '    return 0',
      '  fi',
      '  # macOS 13+ launchctl bootout <domain> <plist> returns rc=5 (EIO) even when a service is already unloaded.',
      '  # Disambiguate fail-closed via launchctl print <domain>/<Label> (rc=113 = proven not loaded).',
      '  if [ "$rc" -eq 5 ]; then',
      '    local lbl=""',
      '    lbl="$(/usr/libexec/PlistBuddy -c "Print :Label" "$plist" 2>/dev/null || true)"',
      '    if [ -n "$lbl" ]; then',
      '      local pr_out="" pr_rc=0',
      '      if [ "$use_sudo" = "1" ]; then',
      '        pr_out="$(sudo launchctl print "$domain/$lbl" 2>&1)" || pr_rc=$?',
      '      else',
      '        pr_out="$(launchctl print "$domain/$lbl" 2>&1)" || pr_rc=$?',
      '      fi',
      '      if [ "$pr_rc" -eq 113 ] || printf "%s" "$pr_out" | grep -Eiq "could not find service|service not found"; then',
      '        return 0',
      '      fi',
      '      if [ "$pr_rc" -eq 0 ]; then',
      '        local b2_out="" b2_rc=0',
      '        if [ "$use_sudo" = "1" ]; then',
      '          b2_out="$(sudo launchctl bootout "$domain/$lbl" 2>&1)" || b2_rc=$?',
      '        else',
      '          b2_out="$(launchctl bootout "$domain/$lbl" 2>&1)" || b2_rc=$?',
      '        fi',
      '        if [ "$b2_rc" -eq 0 ] || [ "$b2_rc" -eq 3 ] || printf "%s" "$b2_out" | grep -Eiq "no such process|could not find service|service not found|not loaded"; then',
      '          return 0',
      '        fi',
      '      fi',
      '    fi',
      '  fi',
      '  echo "FAIL launchctl bootout ($domain) for $plist (rc=$rc): $err_out" >&2',
      '  FAIL_COUNT=$((FAIL_COUNT+1))',
      '  return 1',
      "}",
      "",
  ])

  touched_prefs = False
  for item in items:
    kind = item.get("kind")
    loc = item.get("location", "")
    layer = item.get("layer", "")
    fp = item.get("fs_fingerprint") if isinstance(item.get("fs_fingerprint"), dict) else {}
    exp_dev = int(fp.get("dev") or 0)
    exp_ino = int(fp.get("ino") or 0)
    exp_mtime = (int(fp["mtime_ns"]) // 1_000_000_000) if fp.get("mtime_ns") else 0
    lines.append(
        f"# [{_sanitize_comment(item.get('id', ''), 64)}] "
        f"({_sanitize_comment(layer, 48)} | risk={_sanitize_comment(item.get('risk', ''), 16)}) "
        f"{_sanitize_comment(item.get('reason', ''))}"
    )

    if layer in ("launch_agent", "system_launch_agent", "launch_daemon"):
      qloc = _sh_quote(loc)
      exp_kind = "symlink" if _is_symlink_finding(item) else "file"
      id_tail = f"{exp_kind} {exp_dev} {exp_ino} {exp_mtime}"
      # Verify plist identity BEFORE launchctl bootout so replaced/repurposed plists are never unloaded.
      if layer == "launch_daemon":
        boot_cmd = f'bootout_launchd_safe "system" {qloc} 1'
      elif layer == "system_launch_agent":
        boot_cmd = f'bootout_launchd_safe "gui/$TARGET_UID" {qloc} {"1" if is_sudo else "0"}'
      else:
        boot_cmd = f'bootout_launchd_safe "gui/$TARGET_UID" {qloc} 0'
      if use_trash:
        del_cmd = f"move_to_trash {qloc} {id_tail}"
      elif use_quarantine:
        del_cmd = f"move_to_quarantine {qloc} {id_tail}"
      else:
        del_cmd = f"remove_permanent_safe {qloc} {id_tail}"
      lines.append(f"if verify_fs_identity {qloc} {id_tail}; then if {boot_cmd}; then {del_cmd}; fi; else SKIP_COUNT=$((SKIP_COUNT+1)); fi")
    elif kind == "pkg_receipt":
      lines.append(f"if {prefix}pkgutil --forget {_sh_quote(loc)}; then OK_COUNT=$((OK_COUNT+1)); else FAIL_COUNT=$((FAIL_COUNT+1)); fi")
    elif kind in ("file", "dir"):
      qloc = _sh_quote(loc)
      exp_kind = "symlink" if _is_symlink_finding(item) else kind
      id_tail = f"{exp_kind} {exp_dev} {exp_ino} {exp_mtime}"
      if _is_trash_finding(item):
        lines.append(f"clear_dir_contents {qloc} permanent")
      elif _is_macos_shared_container_dir(item):
        c_mode = "trash" if use_trash else ("quarantine" if use_quarantine else "permanent")
        lines.append(f"clear_dir_contents {qloc} {c_mode}")
      elif use_trash:
        lines.append(f"move_to_trash {qloc} {id_tail}")
      elif use_quarantine:
        lines.append(f"move_to_quarantine {qloc} {id_tail}")
      else:
        lines.append(f"remove_permanent_safe {qloc} {id_tail}")
      if "preferences" in layer:
        touched_prefs = True
    lines.append("")

  if touched_prefs:
    lines.append("# Flush macOS preference daemon cache so deleted plists stay gone")
    lines.append("killall cfprefsd 2>/dev/null || true")
    lines.append("")

  lines.append('echo "Summary: OK=$OK_COUNT Skipped=$SKIP_COUNT Failed=$FAIL_COUNT"')
  if use_quarantine:
    lines.append('if [ -n "$QUARANTINE_ROOT" ]; then echo "Reversible quarantine: $QUARANTINE_ROOT"; fi')
  lines.append('if [ "$FAIL_COUNT" -gt 0 ]; then exit 1; fi')
  return lines


def _create_isolated_plan_dir(base_dir: Path) -> Path:
  """Atomically creates a unique per-plan subdirectory without ever touching sibling files."""
  base_dir.mkdir(parents=True, exist_ok=True)
  stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
  for _ in range(16):
    cand = base_dir / f"plan_{stamp}_{secrets.token_hex(3)}"
    try:
      cand.mkdir(parents=False, exist_ok=False)
      return cand
    except FileExistsError:
      continue
  raise RuntimeError(f"Could not allocate unique isolated plan directory inside {base_dir}")


def generate_remediation_plan(
    report: dict[str, Any],
    *,
    ids: list[str] | None,
    risks: list[str] | None,
    layers: list[str] | None,
    include_elevated: bool,
    script_dir: str | None,
    permanent: bool = False,
) -> dict[str, Any]:
  """Builds structured cleanup plan and optional isolated per-plan OS scripts."""
  id_set = {x.strip() for x in ids if x and x.strip()} if ids else None
  risk_set = {x.strip().lower() for x in risks if x and x.strip()} if risks else None
  layer_set = {x.strip() for x in layers if x and x.strip()} if layers else None

  user_items, elevated_items, manual_items, skipped = _select_findings(
      report,
      ids=id_set,
      risks=risk_set,
      layers=layer_set,
      include_elevated=include_elevated,
      permanent=permanent,
  )

  os_name = report.get("os", "windows")
  emitted_files: dict[str, str] = {}
  isolated_dir_str = ""

  if script_dir and (user_items or elevated_items):
    base_dir = Path(script_dir).expanduser().resolve()
    plan_dir = _create_isolated_plan_dir(base_dir)
    isolated_dir_str = str(plan_dir)

    if os_name == "windows":
      if user_items:
        p_user = plan_dir / "clean_user.ps1"
        p_user.write_text(
            "\n".join(_emit_windows_commands(user_items, is_admin=False, permanent=permanent)) + "\n",
            encoding="utf-8-sig",
        )
        emitted_files["user_script"] = str(p_user)
      if elevated_items:
        p_admin = plan_dir / "clean_admin.ps1"
        p_admin.write_text(
            "\n".join(_emit_windows_commands(elevated_items, is_admin=True, permanent=permanent)) + "\n",
            encoding="utf-8-sig",
        )
        emitted_files["elevated_script"] = str(p_admin)
    else:
      if user_items:
        p_user = plan_dir / "clean_user.zsh"
        with p_user.open("w", encoding="utf-8", newline="\n") as fh:
          fh.write("\n".join(_emit_macos_commands(user_items, is_sudo=False, permanent=permanent)) + "\n")
        emitted_files["user_script"] = str(p_user)
      if elevated_items:
        p_sudo = plan_dir / "clean_sudo.zsh"
        with p_sudo.open("w", encoding="utf-8", newline="\n") as fh:
          fh.write("\n".join(_emit_macos_commands(elevated_items, is_sudo=True, permanent=permanent)) + "\n")
        emitted_files["elevated_script"] = str(p_sudo)

  user_bytes = sum(int(i.get("size_bytes") or 0) for i in user_items)
  elev_bytes = sum(int(i.get("size_bytes") or 0) for i in elevated_items)
  return {
      "os": os_name,
      "mode": "plan",
      "delete_mode": "permanent" if permanent else "soft_delete_reversible",
      "user_actions_count": len(user_items),
      "elevated_actions_count": len(elevated_items),
      "manual_actions_count": len(manual_items),
      "skipped_count": len(skipped),
      "estimated_reclaimable_bytes": user_bytes + elev_bytes,
      "estimated_reclaimable_human": format_bytes(user_bytes + elev_bytes),
      "plan_script_dir": isolated_dir_str,
      "generated_scripts": emitted_files,
      "user_actions": [
          {
              "id": x["id"],
              "layer": x["layer"],
              "location": x["location"],
              "name": x["name"],
              "risk": x["risk"],
              "effective_delete_mode": _effective_delete_mode(x, os_name=os_name, is_elevated=False, permanent=permanent),
          }
          for x in user_items
      ],
      "elevated_actions": [
          {
              "id": x["id"],
              "layer": x["layer"],
              "location": x["location"],
              "name": x["name"],
              "risk": x["risk"],
              "effective_delete_mode": _effective_delete_mode(x, os_name=os_name, is_elevated=True, permanent=permanent),
          }
          for x in elevated_items
      ],
      "manual_actions": manual_items,
      "skipped_items": skipped,
  }


def _degraded_layers_from_report(report: dict[str, Any]) -> set[str]:
  """Returns layers whose probe was incomplete, timed out, failed, or permission-denied."""
  degraded: set[str] = set()
  ok_states = {"ok", "ok_observed_scope", "empty", "skipped"}
  for probe, state in (report.get("probe_status") or {}).items():
    if str(state).lower() not in ok_states:
      degraded.update(PROBE_TO_LAYERS.get(probe, set()))
  for w in (report.get("warnings") or []):
    probe = str(w.get("probe") or "")
    if probe in PROBE_TO_LAYERS:
      degraded.update(PROBE_TO_LAYERS[probe])
  return degraded


def _norm_scope_list(items: Any) -> list[str]:
  return sorted({str(x).strip().lower() for x in (items or []) if str(x).strip()})


def compare_reports(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
  """Compares pre-cleanup and post-cleanup JSON reports with strict scope & bidirectional observability checks."""
  b_os = before.get("os")
  a_os = after.get("os")
  if b_os and a_os and b_os != a_os:
    raise ValueError(f"Scope mismatch: cannot compare reports across different operating systems ({b_os} vs {a_os}).")

  b_mode = before.get("mode")
  a_mode = after.get("mode")
  if b_mode and a_mode and b_mode != a_mode:
    raise ValueError(f"Scope mismatch: cannot compare '{b_mode}' report against '{a_mode}' report.")

  # Verify user context home/username parity when both reports carry it.
  b_uc = before.get("user_context") or {}
  a_uc = after.get("user_context") or {}
  if b_uc and a_uc:
    b_home = str(b_uc.get("home") or b_uc.get("userprofile") or "").strip().lower()
    a_home = str(a_uc.get("home") or a_uc.get("userprofile") or "").strip().lower()
    if b_home and a_home and b_home != a_home:
      raise ValueError(f"Scope mismatch: reports come from different user homes ({b_home} vs {a_home}).")

  if b_mode == "hunt":
    scope_fields = [
        ("targets", _norm_scope_list(before.get("targets")), _norm_scope_list(after.get("targets"))),
        ("bundle_ids", _norm_scope_list(before.get("bundle_ids")), _norm_scope_list(after.get("bundle_ids"))),
        ("install_locations", _norm_scope_list(before.get("install_locations")), _norm_scope_list(after.get("install_locations"))),
        ("pkg_receipts", _norm_scope_list(before.get("pkg_receipts")), _norm_scope_list(after.get("pkg_receipts"))),
        ("launch_plists", _norm_scope_list(before.get("launch_plists")), _norm_scope_list(after.get("launch_plists"))),
        ("service_names", _norm_scope_list(before.get("service_names") or (before.get("service_targets") or {}).keys()), _norm_scope_list(after.get("service_names") or (after.get("service_targets") or {}).keys())),
        ("task_paths", _norm_scope_list(before.get("task_paths") or (before.get("task_targets") or {}).keys()), _norm_scope_list(after.get("task_paths") or (after.get("task_targets") or {}).keys())),
    ]
    mismatches = [f"{fname}(before={bv} vs after={av})" for fname, bv, av in scope_fields if bv != av]
    if mismatches:
      raise ValueError(f"Scope mismatch: hunt parameters differ ({'; '.join(mismatches)}).")

  b_map = {f["id"]: f for f in before.get("findings", []) or []}
  a_map = {f["id"]: f for f in after.get("findings", []) or []}

  before_trunc = bool(before.get("pagination", {}).get("truncated"))
  after_trunc = bool(after.get("pagination", {}).get("truncated"))
  before_degraded = _degraded_layers_from_report(before)
  after_degraded = _degraded_layers_from_report(after)

  missing_from_after = sorted(set(b_map) - set(a_map))
  remaining_ids = sorted(set(b_map) & set(a_map))
  raw_new_ids = [] if before_trunc else sorted(set(a_map) - set(b_map))

  # Bidirectional observability check:
  # 1. Disappeared findings in layers degraded in `after` -> indeterminate (never falsely resolved).
  resolved_ids: list[str] = []
  indeterminate_ids: list[str] = []
  for fid in missing_from_after:
    layer = b_map[fid].get("layer", "")
    if after_trunc or (layer in after_degraded):
      indeterminate_ids.append(fid)
    else:
      resolved_ids.append(fid)

  # 2. Newly appearing findings in layers degraded in `before` -> indeterminate_new (visibility gained, not true regression).
  new_ids: list[str] = []
  indeterminate_new_ids: list[str] = []
  for fid in raw_new_ids:
    layer = a_map[fid].get("layer", "")
    if layer in before_degraded:
      indeterminate_new_ids.append(fid)
    else:
      new_ids.append(fid)

  b_sys = before.get("system") or {}
  a_sys = after.get("system") or {}
  b_vol = str(b_sys.get("disk_volume") or b_sys.get("drive") or "").strip()
  a_vol = str(a_sys.get("disk_volume") or a_sys.get("drive") or "").strip()
  b_free_raw = b_sys.get("free_bytes")
  a_free_raw = a_sys.get("free_bytes")
  has_valid_free = (
      isinstance(b_free_raw, (int, float))
      and not isinstance(b_free_raw, bool)
      and isinstance(a_free_raw, (int, float))
      and not isinstance(a_free_raw, bool)
  )
  same_vol = True
  if b_vol and a_vol:
    if (a_os or b_os) == "windows":
      same_vol = (b_vol.rstrip("\\").lower() == a_vol.rstrip("\\").lower())
    else:
      same_vol = (b_vol.rstrip("/") == a_vol.rstrip("/"))

  if has_valid_free and same_vol:
    b_free = int(b_free_raw)
    a_free = int(a_free_raw)
    delta_free: int | None = a_free - b_free
    delta_str = ("+" if delta_free >= 0 else "-") + format_bytes(abs(delta_free))
    b_free_human = format_bytes(b_free)
    a_free_human = format_bytes(a_free)
    observed_vol = a_vol or b_vol
    disk_note = "Observed OS volume free-space delta (includes concurrent system activity and excludes non-monitored volumes)."
  else:
    delta_free = None
    delta_str = "unavailable"
    b_free_human = format_bytes(int(b_free_raw)) if isinstance(b_free_raw, (int, float)) and not isinstance(b_free_raw, bool) else "unavailable"
    a_free_human = format_bytes(int(a_free_raw)) if isinstance(a_free_raw, (int, float)) and not isinstance(a_free_raw, bool) else "unavailable"
    observed_vol = a_vol if same_vol else f"mismatch ({b_vol} vs {a_vol})"
    disk_note = (
        f"Unavailable: disk_volume mismatch between before ({b_vol}) and after ({a_vol})."
        if not same_vol
        else "Unavailable: missing free_bytes measurement in before or after report."
    )

  warnings: list[dict[str, str]] = list(after.get("warnings") or [])
  if before_trunc:
    warnings.append({
        "probe": "verify_diff",
        "severity": "info",
        "message": "The 'before' report was truncated by --limit; newly_detected_count is suppressed to avoid backfill artifacts.",
    })
  if after_trunc:
    warnings.append({
        "probe": "verify_diff",
        "severity": "warning",
        "message": "The 'after' report was truncated by --limit; missing findings are classified as indeterminate rather than resolved.",
    })
  if indeterminate_ids and not after_trunc:
    warnings.append({
        "probe": "verify_diff",
        "severity": "warning",
        "message": f"{len(indeterminate_ids)} finding(s) could not be verified because their probes were partial/denied/failed in the after-scan.",
    })
  if indeterminate_new_ids:
    warnings.append({
        "probe": "verify_diff",
        "severity": "info",
        "message": f"{len(indeterminate_new_ids)} finding(s) appeared in layers that were degraded/unobservable during the before-scan (classified separately from newly_detected).",
    })

  result: dict[str, Any] = {
      "os": a_os or b_os,
      "mode": "verify",
      "verified_mode": b_mode or a_mode or "audit",
      "before_total_findings": before.get("pagination", {}).get("total_findings", len(b_map)),
      "after_total_findings": after.get("pagination", {}).get("total_findings", len(a_map)),
      "before_was_truncated": before_trunc,
      "after_was_truncated": after_trunc,
      "resolved_count": len(resolved_ids),
      "indeterminate_count": len(indeterminate_ids),
      "indeterminate_new_count": len(indeterminate_new_ids),
      "remaining_from_before_count": len(remaining_ids),
      "newly_detected_count": len(new_ids),
      "observed_disk_volume": observed_vol,
      "free_space_before_human": b_free_human,
      "free_space_after_human": a_free_human,
      "net_disk_change_bytes": delta_free,
      "net_disk_change_human": delta_str,
      "observed_volume_free_delta_bytes": delta_free,
      "observed_volume_free_delta_human": delta_str,
      "disk_delta_note": disk_note,
      "after_probe_status": after.get("probe_status") or {},
      "pending_reboot": a_sys.get("pending_reboot"),
      "cfprefsd_note": a_sys.get("cfprefsd_note"),
      "warnings": warnings,
      "remaining_items": [
          {"id": fid, "layer": a_map[fid]["layer"], "location": a_map[fid]["location"], "name": a_map[fid]["name"]}
          for fid in remaining_ids
      ],
      "indeterminate_items": [
          {"id": fid, "layer": b_map[fid]["layer"], "location": b_map[fid]["location"], "name": b_map[fid]["name"]}
          for fid in indeterminate_ids
      ],
      "indeterminate_new_items": [
          {"id": fid, "layer": a_map[fid]["layer"], "location": a_map[fid]["location"], "name": a_map[fid]["name"]}
          for fid in indeterminate_new_ids
      ],
      "newly_detected_items": [
          {"id": fid, "layer": a_map[fid]["layer"], "location": a_map[fid]["location"], "name": a_map[fid]["name"]}
          for fid in new_ids
      ],
      "resolved_ids": resolved_ids,
      "indeterminate_ids": indeterminate_ids,
  }
  if after.get("product_status"):
    result["product_status"] = after["product_status"]
  return result
