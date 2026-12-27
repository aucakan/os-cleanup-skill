"""Windows 18-layer deep audit, trace hunter, inventory, snapshot, and dev bloat scanner."""

from __future__ import annotations

import codecs
import ctypes
import json
import locale
import ntpath
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from _common import (
    GENERIC_STOP_WORDS,
    UMBRELLA_PUBLISHERS,
    TargetMatcher,
    canonicalize_os_path_str,
    cap_findings,
    clean_publisher_token,
    dir_is_empty,
    format_bytes,
    is_reparse_or_symlink,
    is_secret_env_name,
    make_finding,
    measure_path_size,
    measure_path_size_info,
    normalize_slug,
    normalize_win_extended_path,
    split_camel_and_segments,
    summarize_findings,
)

try:
  import winreg  # type: ignore[import-not-found]
except ImportError:
  winreg = None  # Allows unit-testing pure parsers on non-Windows hosts

KNOWN_FOLDER_GUIDS = {
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": os.environ.get("SystemRoot", r"C:\Windows") + r"\System32",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": os.environ.get("SystemRoot", r"C:\Windows"),
    "{905E63B6-C1BF-494E-B29C-65B732D3D21A}": os.environ.get("ProgramFiles", r"C:\Program Files"),
    "{6D809377-6AF0-444B-8957-A3773F02200E}": os.environ.get("ProgramFiles", r"C:\Program Files"),
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}": os.environ.get("LOCALAPPDATA", ""),
    "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}": os.environ.get("APPDATA", ""),
    "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": os.path.join(os.environ.get("USERPROFILE", ""), "Desktop"),
    "{5E6C858F-0E22-4760-9AFE-EA3317B67173}": os.environ.get("USERPROFILE", ""),
}

WRAPPER_EXECUTABLES = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe",
    "regsvr32.exe", "wscript.exe", "cscript.exe", "mshta.exe",
})

SHARED_VENDORS = frozenset({
    "microsoft", "windows", "windowsapps", "modifiablewindowsapps",
    "common files", "reference assemblies", "internet explorer",
    "windows defender", "windows mail", "windows media player",
    "windows nt", "windows photo viewer", "windows powershell",
    "windows security", "powershell", "package cache", "dotnet",
    "msbuild", "uninstall information", "softwaredistribution",
    "ssh", "usoshared", "microsoft.net",
})

_BAT_PS_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$out = @{}
$probe = @{}

try {
  $out.runningPaths = @(
    Get-CimInstance Win32_Process -ErrorAction Stop |
      Where-Object { $_.ExecutablePath } |
      Select-Object -ExpandProperty ExecutablePath -Unique
  )
  $probe.running_processes = 'ok'
} catch {
  $out.runningPaths = @()
  $probe.running_processes = 'failed'
}

$tasksOut = @()
try {
  Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
    $tName = $_.TaskName
    $tPath = $_.TaskPath
    $tState = [string]$_.State
    $isWinInbox = ($tPath -like '\Microsoft\Windows\*')
    $acts = @($_.Actions)
    if ($acts.Count -eq 0) { return }
    $actRows = @()
    foreach ($act in $acts) {
      $execStr = if ($act.PSObject.Properties['Execute']) { [string]$act.Execute } else { '' }
      $argStr = if ($act.PSObject.Properties['Arguments']) { [string]$act.Arguments } else { '' }
      $clsId = if ($act.PSObject.Properties['ClassId']) { [string]$act.ClassId } else { '' }
      $actRows += [pscustomobject]@{
        execute = $execStr
        args = $argStr
        classId = $clsId
      }
    }
    $tasksOut += [pscustomobject]@{
      name = $tName
      path = $tPath
      state = $tState
      isWinInbox = $isWinInbox
      actions = $actRows
    }
  }
  $probe.scheduled_tasks = 'ok'
} catch {
  $probe.scheduled_tasks = 'failed'
}
$out.scheduledTasks = $tasksOut

$fwMeta = @{}
try {
  Get-NetFirewallRule -ErrorAction Stop | ForEach-Object { $fwMeta[$_.Name] = $_ }
  $out.firewallApps = @(
    Get-NetFirewallApplicationFilter -ErrorAction Stop | Where-Object { $_.Program } | ForEach-Object {
      $rule = $fwMeta[$_.InstanceID]
      [pscustomobject]@{
        instanceId = $_.InstanceID
        program = $_.Program
        displayName = if ($rule) { $rule.DisplayName } else { $_.InstanceID }
        group = if ($rule) { [string]$rule.Group } else { '' }
        enabled = if ($rule) { [string]$rule.Enabled } else { '' }
        action = if ($rule) { [string]$rule.Action } else { '' }
        policyStore = if ($rule -and $rule.PSObject.Properties['PolicyStoreSourceType']) { [string]$rule.PolicyStoreSourceType } else { '' }
      }
    }
  )
  $probe.firewall_rules = 'ok'
} catch {
  $out.firewallApps = @()
  $probe.firewall_rules = 'failed'
}

$lnks = @()
$urls = @()
$scErrors = 0
try {
  $shell = New-Object -ComObject WScript.Shell
  $lnkRoots = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu",
    "$env:ProgramData\Microsoft\Windows\Start Menu",
    "$env:USERPROFILE\Desktop",
    "$env:PUBLIC\Desktop",
    "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar",
    "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\User Pinned\StartMenu",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
  ) | Where-Object { $_ -and (Test-Path $_) }

  foreach ($root in $lnkRoots) {
    $gciErr = @()
    Get-ChildItem -Path $root -Filter *.lnk -Recurse -File -ErrorAction SilentlyContinue -ErrorVariable gciErr | ForEach-Object {
      try {
        $sc = $shell.CreateShortcut($_.FullName)
        $lnks += [pscustomobject]@{
          linkPath = $_.FullName
          targetPath = [string]$sc.TargetPath
          arguments = [string]$sc.Arguments
          iconLocation = [string]$sc.IconLocation
        }
      } catch {
        $scErrors++
      }
    }
    if ($gciErr.Count -gt 0) { $scErrors += $gciErr.Count }
    $gciErr2 = @()
    Get-ChildItem -Path $root -Filter *.url -Recurse -File -ErrorAction SilentlyContinue -ErrorVariable gciErr2 | ForEach-Object {
      try {
        $raw = Get-Content -LiteralPath $_.FullName -ErrorAction Stop
        $iconLine = ($raw | Where-Object { $_ -match '^IconFile=' } | Select-Object -First 1)
        $urlLine = ($raw | Where-Object { $_ -match '^URL=' } | Select-Object -First 1)
        $urls += [pscustomobject]@{
          linkPath = $_.FullName
          iconFile = if ($iconLine) { $iconLine.Substring(9).Trim() } else { '' }
          url = if ($urlLine) { $urlLine.Substring(4).Trim() } else { '' }
        }
      } catch {
        $scErrors++
      }
    }
    if ($gciErr2.Count -gt 0) { $scErrors += $gciErr2.Count }
  }
  $probe.shortcuts = if ($scErrors -gt 0) { 'partial' } else { 'ok' }
} catch {
  $probe.shortcuts = 'failed'
}
$out.shortcuts = $lnks
$out.urlShortcuts = $urls

try {
  $rb = (New-Object -ComObject Shell.Application).NameSpace(10)
  $rbItems = @($rb.Items())
  $rbBytes = 0L
  foreach ($ri in $rbItems) {
    try { $rbBytes += [int64]$ri.Size } catch {}
  }
  $out.recycleBinCount = $rbItems.Count
  $out.recycleBinBytes = $rbBytes
  $probe.recycle_bin = 'ok'
} catch {
  $out.recycleBinCount = -1
  $out.recycleBinBytes = 0
  $probe.recycle_bin = 'failed'
}

try {
  $out.appx = @(
    Get-AppxPackage -ErrorAction Stop | Where-Object { -not $_.IsFramework -and $_.SignatureKind -ne 'System' } | ForEach-Object {
      [pscustomobject]@{
        name = $_.Name
        packageFullName = $_.PackageFullName
        publisher = $_.Publisher
        version = [string]$_.Version
        installLocation = $_.InstallLocation
        scope = 'current_user'
      }
    }
  )
  $probe.appx_packages = 'ok'
} catch {
  $out.appx = @()
  $probe.appx_packages = 'failed'
}

$out.probeStatus = $probe
$out | ConvertTo-Json -Depth 5 -Compress
"""


def _hive_label(hive: int) -> str:
  if not winreg:
    return "UNKNOWN"
  return {
      winreg.HKEY_CURRENT_USER: "HKCU",
      winreg.HKEY_LOCAL_MACHINE: "HKLM",
      winreg.HKEY_CLASSES_ROOT: "HKCR",
  }.get(hive, "REG")


def _expand_win_env_vars(text: str) -> str:
  """Expands Windows %VAR% references case-insensitively across both Windows and POSIX hosts."""
  if not text or "%" not in text:
    return text
  env_ci = {k.lower(): v for k, v in os.environ.items()}
  return re.sub(
      r"%([^%]+)%",
      lambda m: env_ci.get(m.group(1).lower(), m.group(0)),
      text,
  )


def expand_win_path(raw: str) -> str:
  """Expands Windows environment variables, kernel prefixes, and \\\\?\\ extended paths."""
  if not raw:
    return ""
  s = raw.strip().strip('"').strip("'")
  if not s:
    return ""
  s, _ = normalize_win_extended_path(s)
  if re.match(r"^[A-Za-z]:[\\/]", s):
    s = s.replace("/", "\\")
  low = s.lower()
  sys_root = os.environ.get("SystemRoot", r"C:\Windows")
  if low.startswith(r"\systemroot"):
    s = sys_root + s[len(r"\systemroot"):]
  elif low.startswith("system32\\"):
    s = os.path.join(sys_root, s)
  elif low.startswith("syswow64\\"):
    s = os.path.join(sys_root, s)
  s = _expand_win_env_vars(s)
  s = os.path.expandvars(s)
  s, _ = normalize_win_extended_path(s)
  if re.match(r"^[A-Za-z]:[\\/]", s):
    s = s.replace("/", "\\")
  return s


_WIN_BIN_EXT_RE = r"(?:exe|dll|sys|msi|bat|cmd|ps1|vbs|msc|cpl|ico|icl|ocx|scr|ax)"


def extract_path_with_type(raw_cmd: str) -> tuple[str, str]:
  """Extracts a concrete executable/icon path and classifies it as ('local'|'unc'|'device'|'').

  Preserves extended UNC paths (\\\\?\\UNC\\server\\share\\app.exe -> \\\\server\\share\\app.exe, 'unc'),
  handles forward-slash drive paths and .ico/.icl/.ocx/.scr/.ax assets, and checks direct
  on-disk existence before splitting unquoted paths containing spaces.
  """
  if not raw_cmd:
    return "", ""
  s = os.path.expandvars(_expand_win_env_vars(raw_cmd.strip()))
  if not s:
    return "", ""
  while s.startswith('""') and len(s) > 2:
    s = s[1:]
  s = s.replace('""', '"')
  low = s.lower()
  if low.startswith(("@", "ms-settings:", "shell:", "{", "http://", "https://")):
    return "", ""
  if "msiexec" in low and ("/x" in low or "/i" in low or "{" in low):
    return "", ""
  if low.startswith(r"\device\\") or low.startswith(r"\??\volume"):
    return s, "device"

  sys_root = os.environ.get("SystemRoot", r"C:\Windows")
  if low.startswith(r"\systemroot"):
    s = sys_root + s[len(r"\systemroot"):]
  else:
    s, _ = normalize_win_extended_path(s)

  # Strip trailing icon index like ",0" or ",-101".
  if "," in s and not s.startswith('"'):
    head, tail = s.rsplit(",", 1)
    if tail.strip().lstrip("-").isdigit():
      s = head.strip()
  elif '",' in s:
    s = s.split('",', 1)[0] + '"'

  candidate = ""
  rest = ""
  if s.startswith('"'):
    end_q = s.find('"', 1)
    if end_q > 1:
      candidate = s[1:end_q]
      rest = s[end_q + 1:].strip()
    else:
      candidate = s.strip('"')
      rest = ""
  else:
    s_norm, is_unc_raw = normalize_win_extended_path(s)
    # Check direct filesystem existence BEFORE splitting on spaces (fixes unquoted spaces & .ico paths).
    if not is_unc_raw and re.match(r"^[A-Za-z]:[\\/]", s_norm):
      direct_cand = expand_win_path(s_norm.replace("/", "\\"))
      if win_path_exists(direct_cand):
        candidate = direct_cand
        rest = ""
    if not candidate:
      unc_match = re.match(
          rf'^(\\\\[^\\"\r\n]+\\[^\\"\r\n]+\\[^"\r\n]*?\.{_WIN_BIN_EXT_RE})(?:\s|$|,)',
          s_norm,
          re.IGNORECASE,
      )
      exe_match = re.match(
          rf'^([A-Za-z]:[\\/][^"\r\n]*?\.{_WIN_BIN_EXT_RE})(?:\s|$|,)',
          s_norm,
          re.IGNORECASE,
      )
      if unc_match:
        candidate = unc_match.group(1)
        rest = s_norm[unc_match.end():].strip()
      elif exe_match:
        candidate = exe_match.group(1).replace("/", "\\")
        rest = s_norm[exe_match.end():].strip()
      else:
        parts = s_norm.split(None, 1)
        candidate = parts[0]
        if re.match(r"^[A-Za-z]:/", candidate):
          candidate = candidate.replace("/", "\\")
        rest = parts[1] if len(parts) > 1 else ""

  expanded = expand_win_path(candidate)
  base = os.path.basename(expanded).lower()
  if base in WRAPPER_EXECUTABLES and rest:
    rest_exp = expand_win_path(rest)
    nested_unc = re.search(
        r'(\\\\[^\\"\r\n]+\\[^\\"\r\n]+\\[^"\r\n]+?\.(?:exe|dll|vbs|ps1|bat|cmd|msi))',
        rest_exp,
        re.IGNORECASE,
    )
    if nested_unc:
      return nested_unc.group(1).strip().strip('"'), "unc"
    nested_match = re.search(
        r'([A-Za-z]:[\\/][^"\r\n]+?\.(?:exe|dll|vbs|ps1|bat|cmd|msi))',
        rest_exp,
        re.IGNORECASE,
    )
    if nested_match:
      return nested_match.group(1).strip().strip('"').replace("/", "\\"), "local"
    return "", ""

  if re.match(r"^\\\\[^\\]+\\[^\\]+", expanded):
    return expanded, "unc"
  if re.match(r"^[A-Za-z]:\\", expanded):
    return expanded, "local"
  return "", ""


def extract_executable_path(raw_cmd: str) -> str:
  """Extracts a concrete local drive executable/binary path from a Windows command or icon string."""
  path, kind = extract_path_with_type(raw_cmd)
  return path if kind == "local" else ""


def win_path_exists(path: str) -> bool:
  """Checks file existence safely, including WOW64 Sysnative fallback."""
  if not path:
    return False
  try:
    if os.path.lexists(path):
      return True
    low = path.lower()
    if "\\windows\\system32\\" in low:
      alt = re.sub(r"(?i)\\windows\\system32\\", lambda _m: "\\Windows\\Sysnative\\", path, count=1)
      if os.path.lexists(alt):
        return True
    return False
  except OSError:
    return False


def parse_pnputil_drivers(raw_text: str) -> list[dict[str, str]]:
  """Parses pnputil /enum-drivers output reliably across Windows locales."""
  drivers: list[dict[str, str]] = []
  blocks = re.split(r"\r?\n\s*\r?\n", raw_text or "")
  for block in blocks:
    kv_lines = [ln.strip() for ln in block.splitlines() if ":" in ln]
    if len(kv_lines) < 3:
      continue
    pairs = [(ln.split(":", 1)[0].strip().lower(), ln.split(":", 1)[1].strip()) for ln in kv_lines]
    vals = [v for _, v in pairs]
    published = next((v for v in vals if re.match(r"^oem\d+\.inf$", v, re.IGNORECASE)), "")
    if not published:
      continue
    original = next(
        (v for v in vals if v.lower().endswith(".inf") and v.lower() != published.lower()),
        "",
    )
    version = next((v for v in vals if re.search(r"\d{2}/\d{2}/\d{4}", v)), "")
    # Match provider/class by known key fragments first, then non-INF/non-GUID/non-version fallback.
    provider = next((v for k, v in pairs if any(tok in k for tok in ("provider", "sağlayıcı", "anbieter", "fournisseur"))), "")
    cls_name = next((v for k, v in pairs if any(tok in k for tok in ("class name", "sınıf adı", "klassenname", "classe")) and not v.startswith("{")), "")
    if not provider:
      remaining = [
          v for v in vals
          if v not in (published, original, version)
          and not v.startswith("{")
          and not v.lower().endswith(".inf")
      ]
      provider = remaining[0] if remaining else ""
      if not cls_name and len(remaining) > 1:
        cls_name = remaining[1]

    drivers.append({
        "published_name": published,
        "original_name": original,
        "provider": provider,
        "class_name": cls_name,
        "version": version,
    })
  return drivers


def decode_userassist_name(raw_name: str) -> str:
  """Decodes ROT13 UserAssist value names and expands known Windows folder GUIDs."""
  decoded = codecs.decode(raw_name or "", "rot_13")
  for guid, real_dir in KNOWN_FOLDER_GUIDS.items():
    if real_dir and decoded.upper().startswith(guid.upper()):
      suffix = decoded[len(guid):].lstrip("\\/")
      return ntpath.join(real_dir, suffix)
  return decoded


def parse_pca_file_lines(content: str) -> list[str]:
  """Extracts executable paths recorded in PcaAppLaunchDic.txt or PcaGeneralDb0.txt."""
  paths: list[str] = []
  seen: set[str] = set()
  for line in (content or "").splitlines():
    if not line.strip():
      continue
    parts = [p.strip() for p in line.split("|")]
    candidate = next((p for p in parts if re.match(r"^[A-Za-z]:\\", p)), "")
    if candidate:
      norm = os.path.normcase(candidate)
      if norm not in seen:
        seen.add(norm)
        paths.append(candidate)
  return paths


def _reg_access_flags(view: str = "") -> int:
  """Returns winreg KEY_READ combined with explicit 64-bit or 32-bit Registry view."""
  if not winreg:
    return 0
  flags = winreg.KEY_READ
  if view == "64":
    flags |= getattr(winreg, "KEY_WOW64_64KEY", 0)
  elif view == "32":
    flags |= getattr(winreg, "KEY_WOW64_32KEY", 0)
  return flags


def _reg_read_values(hive: int, subkey: str, view: str = "") -> list[tuple[str, Any, int]]:
  if not winreg:
    return []
  rows: list[tuple[str, Any, int]] = []
  try:
    with winreg.OpenKey(hive, subkey, 0, _reg_access_flags(view)) as key:
      i = 0
      while True:
        try:
          rows.append(winreg.EnumValue(key, i))
          i += 1
        except OSError:
          break
  except OSError:
    return []
  return rows


def _reg_enum_subkeys(hive: int, subkey: str, view: str = "") -> list[str]:
  if not winreg:
    return []
  names: list[str] = []
  try:
    with winreg.OpenKey(hive, subkey, 0, _reg_access_flags(view)) as key:
      i = 0
      while True:
        try:
          names.append(winreg.EnumKey(key, i))
          i += 1
        except OSError:
          break
  except OSError:
    return []
  return names


def _reg_get_str(hive: int, subkey: str, value_name: str = "", view: str = "") -> str:
  if not winreg:
    return ""
  try:
    with winreg.OpenKey(hive, subkey, 0, _reg_access_flags(view)) as key:
      val, _ = winreg.QueryValueEx(key, value_name)
      return str(val) if val is not None else ""
  except OSError:
    return ""


def _reg_can_open(hive: int, subkey: str, view: str = "") -> tuple[bool, bool]:
  """Returns (opened_ok, permission_denied) for privilege-sensitive registry probes."""
  if not winreg:
    return False, False
  try:
    with winreg.OpenKey(hive, subkey, 0, _reg_access_flags(view)):
      return True, False
  except PermissionError:
    return False, True
  except OSError as exc:
    return False, getattr(exc, "winerror", 0) == 5


def _reg_has_value(hive: int, subkey: str, value_name: str, view: str = "") -> bool:
  """Returns True if a Registry value exists (even when its data is an empty string)."""
  if not winreg:
    return False
  try:
    with winreg.OpenKey(hive, subkey, 0, _reg_access_flags(view)) as key:
      winreg.QueryValueEx(key, value_name)
      return True
  except OSError:
    return False


_GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")


def query_msi_product_state(product_code: str, scope: str = "") -> str:
  """Read-only Windows Installer check via MsiGetProductInfoExW.

  Returns 'installed', 'not_installed', or 'indeterminate' without mutating system state.
  """
  if os.name != "nt" or not product_code or not _GUID_RE.fullmatch(product_code.strip()):
    return "indeterminate"
  try:
    msi = ctypes.windll.msi  # type: ignore[attr-defined]
    fn = msi.MsiGetProductInfoExW
    fn.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    fn.restype = ctypes.c_uint32
  except Exception:
    return "indeterminate"

  # MSIINSTALLCONTEXT_USERMANAGED=1, USERUNMANAGED=2, MACHINE=4
  if scope == "machine":
    contexts = (4,)
  elif scope == "current_user":
    contexts = (2, 1)
  else:
    contexts = (4, 2, 1)

  saw_unknown = False
  saw_indeterminate = False
  for ctx in contexts:
    sz = ctypes.c_uint32(0)
    rc = int(fn(product_code.strip(), None, ctx, "ProductName", None, ctypes.byref(sz)))
    if rc in (0, 234):  # ERROR_SUCCESS / ERROR_MORE_DATA
      return "installed"
    if rc == 1605:  # ERROR_UNKNOWN_PRODUCT
      saw_unknown = True
    else:
      saw_indeterminate = True
  if saw_indeterminate:
    return "indeterminate"
  return "not_installed" if saw_unknown else "indeterminate"


def _build_nt_device_drive_map() -> dict[str, str]:
  """Maps NT device prefixes (e.g. '\\device\\harddiskvolume3') to mounted drive letters ('C:')."""
  mapping: dict[str, str] = {}
  if os.name != "nt":
    return mapping
  try:
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    buf = ctypes.create_unicode_buffer(1024)
    for code in range(ord("A"), ord("Z") + 1):
      drive = f"{chr(code)}:"
      res = kernel32.QueryDosDeviceW(drive, buf, len(buf))
      if res > 0 and buf.value:
        mapping[buf.value.rstrip("\\").lower()] = drive
  except Exception:
    pass
  return mapping


def resolve_nt_device_path(nt_path: str, device_map: dict[str, str] | None = None) -> str:
  """Translates '\\Device\\HarddiskVolume<N>\\...' using a mounted NT device map; returns '' if unmounted."""
  m = re.match(r"^(\\Device\\HarddiskVolume\d+)\\(.+)$", nt_path or "", re.IGNORECASE)
  if not m:
    return ""
  dmap = device_map if device_map is not None else _build_nt_device_drive_map()
  drive = dmap.get(m.group(1).lower(), "")
  if not drive:
    return ""
  return f"{drive}\\{m.group(2)}"


def _windows_user_context() -> dict[str, Any]:
  """Captures current user identity and elevation status for verify scope parity."""
  is_admin = False
  if os.name == "nt":
    try:
      is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
      is_admin = False
  return {
      "username": os.environ.get("USERNAME", ""),
      "userprofile": os.environ.get("USERPROFILE", ""),
      "is_admin": is_admin,
  }


def _run_batched_ps(warnings: list[dict[str, str]], probe_status: dict[str, str]) -> dict[str, Any]:
  try:
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"],
        input=_BAT_PS_SCRIPT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=45,
    )
    if proc.returncode == 0 and proc.stdout.strip():
      data = json.loads(proc.stdout.strip())
      sub_statuses = data.get("probeStatus") if isinstance(data, dict) else None
      failed_subs: list[str] = []
      if isinstance(sub_statuses, dict):
        for pname, pstat in sub_statuses.items():
          probe_status[f"ps_{pname}"] = str(pstat)
          if pstat != "ok":
            failed_subs.append(f"{pname}={pstat}")
      if failed_subs:
        probe_status["powershell_batch"] = "partial"
        warnings.append({
            "probe": "powershell_batch",
            "severity": "warning",
            "message": f"PowerShell sub-probes reported errors ({', '.join(failed_subs)}); affected layers may be incomplete.",
        })
      else:
        probe_status["powershell_batch"] = "ok"
      return data if isinstance(data, dict) else {}
    probe_status["powershell_batch"] = "failed"
    warnings.append({
        "probe": "powershell_batch",
        "severity": "warning",
        "message": f"Batched PowerShell probe exited with code {proc.returncode}; running processes, scheduled tasks, firewall, shortcuts, and AppX probes were skipped.",
    })
  except subprocess.TimeoutExpired:
    probe_status["powershell_batch"] = "timeout"
    warnings.append({
        "probe": "powershell_batch",
        "severity": "warning",
        "message": "Batched PowerShell probe timed out after 45s; running-process shield and PS-backed layers may be incomplete.",
    })
  except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
    probe_status["powershell_batch"] = "failed"
    warnings.append({
        "probe": "powershell_batch",
        "severity": "warning",
        "message": f"Batched PowerShell probe failed ({exc}); running-process shield and PS-backed layers were skipped.",
    })
  return {}


def _check_pending_reboot() -> dict[str, Any]:
  if not winreg:
    return {"reboot_pending": False, "reasons": []}
  reasons: list[str] = []
  checks = [
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending", "CBS RebootPending"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired", "Windows Update RebootRequired"),
  ]
  for hive, path, label in checks:
    try:
      with winreg.OpenKey(hive, path, 0, _reg_access_flags("64")):
        reasons.append(label)
    except OSError:
      pass
  if _reg_get_str(
      winreg.HKEY_LOCAL_MACHINE,
      r"SYSTEM\CurrentControlSet\Control\Session Manager",
      "PendingFileRenameOperations",
      view="64",
  ):
    reasons.append("PendingFileRenameOperations")
  return {"reboot_pending": bool(reasons), "reasons": reasons}


def _collect_installed_apps() -> list[dict[str, Any]]:
  """Reads installed desktop programs from explicit 64-bit, 32-bit, and HKCU Uninstall keys."""
  if not winreg:
    return []
  apps: list[dict[str, Any]] = []
  seen_keys: set[tuple[str, str, str]] = set()
  # Use explicit KEY_WOW64_64KEY / KEY_WOW64_32KEY so 32-bit and 64-bit Python read identical views.
  roots = [
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "32"),
      (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall", r"Software\Microsoft\Windows\CurrentVersion\Uninstall", ""),
  ]
  for hive, query_root, display_root, view in roots:
    for sub in _reg_enum_subkeys(hive, query_root, view=view):
      dedup_k = (_hive_label(hive), view, sub.lower())
      if dedup_k in seen_keys:
        continue
      seen_keys.add(dedup_k)
      query_full = f"{query_root}\\{sub}"
      display_full = f"{display_root}\\{sub}"
      vals = {k: v for k, v, _ in _reg_read_values(hive, query_full, view=view)}
      display_name = str(vals.get("DisplayName", "")).strip()
      if not display_name:
        continue
      est_kb = vals.get("EstimatedSize", 0)
      est_bytes = int(est_kb) * 1024 if isinstance(est_kb, int) and est_kb > 0 else 0
      uninst_str = str(vals.get("UninstallString", "")).strip()
      quiet_str = str(vals.get("QuietUninstallString", "")).strip()
      win_inst_flag = vals.get("WindowsInstaller", 0)
      guid_m = _GUID_RE.search(sub) or _GUID_RE.search(uninst_str) or _GUID_RE.search(quiet_str)
      msi_guid = guid_m.group(0) if guid_m else ""
      is_msi = bool(
          (isinstance(win_inst_flag, int) and win_inst_flag == 1)
          or (msi_guid and ("msiexec" in uninst_str.lower() or "msiexec" in quiet_str.lower()))
      )
      apps.append({
          "hive": _hive_label(hive),
          "key": display_full,
          "query_key": query_full,
          "registry_view": view,
          "subkey": sub,
          "display_name": display_name,
          "publisher": str(vals.get("Publisher", "")).strip(),
          "version": str(vals.get("DisplayVersion", "")).strip(),
          "install_date": str(vals.get("InstallDate", "")).strip(),
          "estimated_size_bytes": est_bytes,
          "install_location": str(vals.get("InstallLocation", "")).strip(),
          "uninstall_string": uninst_str,
          "quiet_uninstall_string": quiet_str,
          "display_icon": str(vals.get("DisplayIcon", "")).strip(),
          "is_msi": is_msi,
          "product_code": msi_guid if is_msi else "",
          "package_manager": "msi" if is_msi else "desktop_installer",
      })
  return apps


def _build_active_installed_baseline(
    apps: list[dict[str, Any]],
    ps_data: dict[str, Any],
    pkg_rows: list[dict[str, Any]] | None = None,
) -> tuple[set[str], set[str]]:
  """Builds sets of active tokens and normalized filesystem paths for installed apps."""
  tokens: set[str] = set()
  paths: set[str] = set()
  for p in ps_data.get("runningPaths", []) or []:
    paths.add(os.path.normcase(os.path.normpath(p)))
    stem = normalize_slug(os.path.splitext(os.path.basename(p))[0])
    if len(stem) >= 4 and stem not in GENERIC_STOP_WORDS:
      tokens.add(stem)

  for app in apps:
    for field in (app["display_name"], app["publisher"]):
      slug = normalize_slug(field)
      if len(slug) >= 4 and slug not in GENERIC_STOP_WORDS:
        tokens.add(slug)
      for seg in split_camel_and_segments(field):
        if len(seg) >= 4 and seg not in GENERIC_STOP_WORDS:
          tokens.add(seg)
    for raw_p in (app["install_location"], app["display_icon"], app["uninstall_string"], app.get("quiet_uninstall_string", "")):
      ex = extract_executable_path(raw_p)
      if ex and win_path_exists(ex):
        paths.add(os.path.normcase(os.path.normpath(ex)))
    loc = expand_win_path(app["install_location"])
    if loc and win_path_exists(loc):
      paths.add(os.path.normcase(os.path.normpath(loc)))

  for pkg in pkg_rows or []:
    pname = str(pkg.get("name", "") or "")
    slug = normalize_slug(pname)
    if len(slug) >= 4 and slug not in GENERIC_STOP_WORDS:
      tokens.add(slug)
    for seg in split_camel_and_segments(pname):
      if len(seg) >= 4 and seg not in GENERIC_STOP_WORDS:
        tokens.add(seg)
    ploc = expand_win_path(str(pkg.get("install_location", "") or ""))
    if ploc and win_path_exists(ploc):
      paths.add(os.path.normcase(os.path.normpath(ploc)))
    persist_p = expand_win_path(str(pkg.get("persist_path", "") or ""))
    if persist_p and win_path_exists(persist_p):
      paths.add(os.path.normcase(os.path.normpath(persist_p)))
  return tokens, paths


def _drive_is_mounted(path: str) -> bool:
  """Returns False if a drive-letter path targets a currently unmounted/disconnected volume."""
  m = re.match(r"^([A-Za-z]:)\\", path or "")
  if not m:
    return True
  return os.path.exists(m.group(1) + "\\")


def _classify_uninstall_entry(app: dict[str, Any]) -> tuple[str, str, str]:
  """Evaluates ALL uninstall anchors independently; returns ('ghost'|'conflicting'|'ok', target, reason)."""
  anchors: list[tuple[str, str]] = []
  unc_anchors: list[tuple[str, str]] = []
  seen_paths: set[str] = set()

  def _add_anchor(label: str, path: str, ptype: str) -> None:
    if not path:
      return
    if ptype == "unc":
      unc_anchors.append((label, path))
      return
    if ptype != "local":
      return
    nk = os.path.normcase(os.path.normpath(path))
    if nk not in seen_paths:
      seen_paths.add(nk)
      anchors.append((label, path))

  loc = expand_win_path(app.get("install_location", "")).strip('"')
  if loc:
    if re.match(r"^\\\\[^\\]+\\[^\\]+", loc):
      _add_anchor("InstallLocation", loc, "unc")
    elif re.match(r"^[A-Za-z]:\\", loc):
      _add_anchor("InstallLocation", loc, "local")

  for lbl, field in (
      ("UninstallString", "uninstall_string"),
      ("QuietUninstallString", "quiet_uninstall_string"),
      ("DisplayIcon", "display_icon"),
  ):
    p, pt = extract_path_with_type(app.get(field, ""))
    _add_anchor(lbl, p, pt)

  if unc_anchors:
    u_lbl, u_path = unc_anchors[0]
    return (
        "conflicting",
        u_path,
        f"Network/UNC uninstall anchor ({u_lbl}: {u_path}) cannot be safely verified offline; review manually",
    )

  if not anchors:
    return "ok", "", ""

  # If any anchor lives on a disconnected/unmounted drive, never flag as removable ghost!
  disconnected = [p for _, p in anchors if not _drive_is_mounted(p)]
  if disconnected:
    return "conflicting", disconnected[0], f"Target drive appears disconnected/unmounted ({disconnected[0]}); verify drive before removing"

  present = [(lbl, p) for lbl, p in anchors if win_path_exists(p)]
  missing = [(lbl, p) for lbl, p in anchors if not win_path_exists(p)]
  if not missing:
    return "ok", "", ""
  if present:
    # A missing cosmetic .ico/.icl DisplayIcon alongside a healthy InstallLocation or Uninstaller
    # must NOT trigger a false uninstall_conflict (e.g. Adobe UXP WebView Support).
    has_non_icon_present = any(lbl != "DisplayIcon" for lbl, _ in present)
    only_cosmetic_icon_missing = all(
        lbl == "DisplayIcon" and p.lower().endswith((".ico", ".icl"))
        for lbl, p in missing
    )
    if has_non_icon_present and only_cosmetic_icon_missing:
      return "ok", "", ""
    m_lbl, m_path = missing[0]
    p_lbl, p_path = present[0]
    return (
        "conflicting",
        m_path,
        f"Conflicting uninstall metadata: {m_lbl} missing ({m_path}) while {p_lbl} still exists ({p_path}); repair or review manually",
    )

  # Every recorded filesystem anchor is missing on a mounted volume -> genuine ghost.
  m_lbl, m_path = missing[0]
  return "ghost", m_path, f"All recorded uninstall targets missing on disk ({m_lbl}: {m_path})"


def _should_flag_uninstall_ghost(app: dict[str, Any]) -> tuple[bool, str, str]:
  """Backward-compatible wrapper returning True only for unambiguous ghosts."""
  status, target_p, reason = _classify_uninstall_entry(app)
  return (status == "ghost"), target_p, (reason if status == "ghost" else "")


def _scan_shortcuts(ps_data: dict[str, Any], matcher: TargetMatcher | None, active_paths: set[str]) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  for sc in ps_data.get("shortcuts", []) or []:
    link_path = sc.get("linkPath", "")
    target_raw = sc.get("targetPath", "")
    icon_raw = sc.get("iconLocation", "")
    if not link_path:
      continue
    if not target_raw and "\\windows\\installer" in icon_raw.lower():
      continue
    args = sc.get("arguments", "")
    target, ttype = (
        extract_path_with_type(f'"{target_raw}" {args}'.strip())
        if target_raw
        else ("", "")
    )
    if not target and target_raw:
      exp_raw = expand_win_path(target_raw)
      if re.match(r"^\\\\[^\\]+\\[^\\]+", exp_raw):
        target, ttype = exp_raw, "unc"
      elif re.match(r"^[A-Za-z]:\\", exp_raw):
        target, ttype = exp_raw, "local"
    is_unc = (ttype == "unc")
    is_broken = bool(ttype == "local" and target and not win_path_exists(target))
    matched = matcher.match(os.path.basename(link_path), target, args) if matcher else []

    if (matcher and matched) or (not matcher and (is_broken or is_unc)):
      low_link = link_path.lower()
      elev = "\\programdata\\" in low_link or "\\public\\" in low_link
      if is_unc:
        kind = "advisory"
        reason = f"Shortcut targets network/UNC path ({target}); offline availability cannot be verified safely"
      else:
        kind = "file"
        reason = f"Broken shortcut target missing: {target}" if is_broken else f"Shortcut references target: {target or link_path}"
      findings.append(make_finding(
          os_name="windows",
          layer="broken_shortcut",
          kind=kind,
          location=link_path,
          name=os.path.basename(link_path),
          target_path=target,
          reason=reason,
          confidence="high" if is_broken else "medium",
          risk="low",
          requires_elevation=elev,
          size_bytes=measure_path_size(link_path),
          matched_targets=matched,
          active_paths=active_paths,
      ))

  # Dead.url internet/game shortcuts (valid http/https URLs with missing local icon -> advisory).
  for u in ps_data.get("urlShortcuts", []) or []:
    link_path = u.get("linkPath", "")
    icon_file = expand_win_path(u.get("iconFile", ""))
    url_val = str(u.get("url", "") or "").strip()
    if not link_path:
      continue
    broken_icon = bool(icon_file and re.match(r"^[A-Za-z]:\\", icon_file) and not win_path_exists(icon_file))
    is_web_url = bool(re.match(r"^https?://", url_val, re.IGNORECASE))
    matched = matcher.match(os.path.basename(link_path), icon_file, url_val) if matcher else []
    if (matcher and matched) or (not matcher and broken_icon):
      low_link = link_path.lower()
      elev = "\\programdata\\" in low_link or "\\public\\" in low_link
      # Valid web URL whose only issue is a missing local icon must NEVER become an automatic file delete.
      icon_only_advisory = is_web_url and broken_icon and (not matcher or not matcher.match(url_val))
      kind = "advisory" if icon_only_advisory else "file"
      if icon_only_advisory:
        reason = f"Internet shortcut has a valid web URL ({url_val}) and only its local icon is missing ({icon_file}); repair icon instead of auto-deleting"
      elif broken_icon:
        reason = f"URL shortcut references missing icon binary: {icon_file}"
      else:
        reason = f"URL shortcut matches target: {url_val}"
      findings.append(make_finding(
          os_name="windows",
          layer="broken_shortcut",
          kind=kind,
          location=link_path,
          name=os.path.basename(link_path),
          target_path=icon_file or url_val,
          reason=reason,
          confidence="medium" if icon_only_advisory else ("high" if broken_icon else "medium"),
          risk="low",
          requires_elevation=elev,
          size_bytes=measure_path_size(link_path),
          matched_targets=matched,
          active_paths=active_paths,
      ))
  return findings


def _scan_run_and_startup_approved(matcher: TargetMatcher | None, active_paths: set[str]) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  if not winreg:
    return findings
  # Index active Run names strictly by (hive, registry_view, name) — never mixing HKCU/HKLM or RunOnce!
  active_run_index: set[tuple[str, str, str]] = set()
  run_roots = [
      (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\Run", False, "", True),
      (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", False, "", False),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", True, "64", True),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", True, "32", True),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", True, "64", False),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", True, "32", False),
  ]
  for hive, query_sub, disp_sub, elev, view, is_persistent_run in run_roots:
    h_lbl = _hive_label(hive)
    for val_name, val_data, _ in _reg_read_values(hive, query_sub, view=view):
      if is_persistent_run:
        active_run_index.add((h_lbl, view, val_name.lower()))
      cmd = str(val_data or "")
      exe, ptype = extract_path_with_type(cmd)
      is_unc = (ptype == "unc")
      broken = bool(ptype == "local" and exe and not win_path_exists(exe))
      matched = matcher.match(val_name, cmd, exe) if matcher else []
      if (matcher and matched) or (not matcher and (broken or is_unc)):
        kind = "advisory" if is_unc else "registry_value"
        if is_unc:
          reason = f"Startup entry references a network/UNC target ({exe}); offline availability cannot be verified safely"
        elif broken:
          reason = f"Startup entry points to missing executable: {exe}"
        else:
          reason = f"Startup entry matches target: {cmd}"
        findings.append(make_finding(
            os_name="windows",
            layer="startup_run",
            kind=kind,
            location=f"{h_lbl}\\{disp_sub}",
            name=val_name,
            target_path=exe,
            reason=reason,
            confidence="medium" if is_unc else ("high" if broken else "medium"),
            risk="medium",
            requires_elevation=elev,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=view,
        ))

  # StartupApproved ghosts indexed per hive & view (HKCU Run, HKLM 64-bit Run, HKLM 32-bit Run32).
  approved_roots = [
      (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", False, "", ""),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", True, "64", "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32", True, "64", "32"),
  ]
  for hive, sub, elev, read_view, match_view in approved_roots:
    h_lbl = _hive_label(hive)
    for val_name, _, _ in _reg_read_values(hive, sub, view=read_view):
      orphaned = (h_lbl, match_view, val_name.lower()) not in active_run_index
      matched = matcher.match(val_name) if matcher else []
      if (matcher and matched) or (not matcher and orphaned):
        findings.append(make_finding(
            os_name="windows",
            layer="startup_approved_ghost",
            kind="registry_value",
            location=f"{h_lbl}\\{sub}",
            name=val_name,
            reason="Orphaned StartupApproved entry has no matching active Run key in the same hive/view" if orphaned else f"StartupApproved entry matches target: {val_name}",
            confidence="medium" if orphaned else "low",
            risk="low",
            requires_elevation=elev,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=read_view,
        ))
  return findings


def _scan_services(
    matcher: TargetMatcher | None,
    active_paths: set[str],
    extra_service_names: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  if not winreg:
    return findings
  snap_svcs = {k.lower(): v for k, v in (extra_service_names or {}).items()}
  svc_root = r"SYSTEM\CurrentControlSet\Services"
  for svc in _reg_enum_subkeys(winreg.HKEY_LOCAL_MACHINE, svc_root, view="64"):
    sub = f"{svc_root}\\{svc}"
    vals = {k: v for k, v, _ in _reg_read_values(winreg.HKEY_LOCAL_MACHINE, sub, view="64")}
    img_raw = str(vals.get("ImagePath", "")).strip()
    disp = str(vals.get("DisplayName", "")).strip()
    desc = str(vals.get("Description", "")).strip()
    svc_type = int(vals.get("Type", 0) or 0) if isinstance(vals.get("Type"), int) else 0
    exe = extract_executable_path(img_raw)
    is_driver = svc_type in (1, 2) or exe.lower().endswith(".sys")
    broken = bool(exe and not win_path_exists(exe))
    is_builtin_sys = "microsoft" in disp.lower() and "\\system32\\" in exe.lower() and not is_driver
    matched = matcher.match(svc, disp, desc, img_raw, exe) if matcher else []

    snap_orig = snap_svcs.get(svc.lower())
    snap_changed = False
    if snap_orig is not None:
      if not matched and matcher:
        matched = list(matcher.raw_targets[:1]) or [f"snapshot:{svc}"]
      if snap_orig and exe and os.path.normcase(snap_orig) != os.path.normcase(exe):
        snap_changed = True

    if (matcher and matched) or (not matcher and broken and not is_builtin_sys):
      kind = "advisory" if snap_changed else "service"
      if snap_changed:
        reason = f"Snapshotted service '{svc}' binary changed ({snap_orig} -> {exe}); verify ownership manually"
      elif broken:
        reason = f"Service/driver binary missing on disk: {exe}"
      else:
        reason = f"Service matches target: {img_raw}"
      findings.append(make_finding(
          os_name="windows",
          layer="orphan_driver_service" if is_driver else "orphan_service",
          kind=kind,
          location=f"HKLM\\{sub}",
          name=f"{svc} ({disp})" if disp else svc,
          target_path=exe,
          reason=reason,
          confidence="high" if broken and not snap_changed else "medium",
          risk="high",
          requires_elevation=True,
          matched_targets=matched,
          active_paths=active_paths,
          registry_view="64",
      ))
  return findings


def _clsid_key_exists(clsid: str, hive: int | None = None) -> tuple[bool, bool]:
  """Checks whether a COM CLSID is registered in any hive/view.

  Returns (exists, permission_denied) so deleted-CLSID ShellEx orphans are caught without false positives.
  """
  if not winreg or not clsid.startswith("{"):
    return True, False
  candidates: list[tuple[int, str, str]] = []
  if hive == winreg.HKEY_CURRENT_USER:
    candidates.append((winreg.HKEY_CURRENT_USER, f"Software\\Classes\\CLSID\\{clsid}", ""))
  candidates.extend([
      (winreg.HKEY_CLASSES_ROOT, f"CLSID\\{clsid}", ""),
      (winreg.HKEY_LOCAL_MACHINE, f"SOFTWARE\\Classes\\CLSID\\{clsid}", "64"),
      (winreg.HKEY_LOCAL_MACHINE, f"SOFTWARE\\Classes\\CLSID\\{clsid}", "32"),
  ])
  any_denied = False
  for h, base, view in candidates:
    opened, denied = _reg_can_open(h, base, view=view)
    if opened:
      return True, False
    if denied:
      any_denied = True
  return False, any_denied


def _resolve_clsid_binary(clsid: str, hive: int | None = None) -> str:
  if not winreg or not clsid.startswith("{"):
    return ""
  candidates: list[tuple[int, str, str]] = []
  if hive == winreg.HKEY_CURRENT_USER:
    candidates.append((winreg.HKEY_CURRENT_USER, f"Software\\Classes\\CLSID\\{clsid}", ""))
  candidates.extend([
      (winreg.HKEY_CLASSES_ROOT, f"CLSID\\{clsid}", ""),
      (winreg.HKEY_LOCAL_MACHINE, f"SOFTWARE\\Classes\\CLSID\\{clsid}", "64"),
      (winreg.HKEY_LOCAL_MACHINE, f"SOFTWARE\\Classes\\CLSID\\{clsid}", "32"),
  ])
  for h, base, view in candidates:
    raw = _reg_get_str(h, f"{base}\\InprocServer32", view=view) or _reg_get_str(h, f"{base}\\LocalServer32", view=view)
    if raw:
      return extract_executable_path(raw)
  return ""


def _scan_scheduled_tasks(
    ps_data: dict[str, Any],
    matcher: TargetMatcher | None,
    active_paths: set[str],
    extra_task_paths: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  snap_tasks = {k.lower(): v for k, v in (extra_task_paths or {}).items()}

  # Normalize both grouped (actions[]) and legacy flat task entries by full task path.
  grouped: dict[str, dict[str, Any]] = {}
  for task in ps_data.get("scheduledTasks", []) or []:
    full_name = f"{task.get('path', '')}{task.get('name', '')}"
    if not full_name:
      continue
    entry = grouped.setdefault(full_name, {
        "name": task.get("name", ""),
        "path": task.get("path", ""),
        "isWinInbox": bool(task.get("isWinInbox")) or str(task.get("path", "")).lower().startswith("\\microsoft\\windows\\"),
        "actions": [],
    })
    raw_actions = task.get("actions")
    if isinstance(raw_actions, list):
      entry["actions"].extend(raw_actions)
    else:
      entry["actions"].append({
          "execute": task.get("execute", ""),
          "args": task.get("args", ""),
          "classId": task.get("classId", ""),
      })

  for full_name, entry in grouped.items():
    if not matcher and entry["isWinInbox"]:
      continue
    missing_exes: list[str] = []
    valid_exes: list[str] = []
    unc_exes: list[str] = []
    unresolvable = 0
    matched: list[str] = []
    combined_desc: list[str] = []

    for act in entry["actions"]:
      exe_raw = str(act.get("execute", "") or "")
      args = str(act.get("args", "") or "")
      clsid = str(act.get("classId", "") or "")
      combined = f"{exe_raw} {args}".strip()
      if combined or clsid:
        combined_desc.append(combined or clsid)
      p1, t1 = extract_path_with_type(exe_raw)
      if not p1:
        p1, t1 = extract_path_with_type(combined)
      if not p1 and clsid:
        cbin = _resolve_clsid_binary(clsid)
        if cbin:
          p1, t1 = cbin, "local"
      exe = p1 if t1 == "local" else ""
      if t1 == "unc" and p1:
        unc_exes.append(p1)
      elif exe:
        if win_path_exists(exe):
          valid_exes.append(exe)
        else:
          missing_exes.append(exe)
      else:
        unresolvable += 1
      if matcher:
        for m in matcher.match(full_name, combined, p1, clsid):
          if m not in matched:
            matched.append(m)

    snap_orig = snap_tasks.get(full_name.lower())
    snap_changed = False
    all_exes = missing_exes + valid_exes
    if snap_orig is not None:
      if not matched and matcher:
        matched = list(matcher.raw_targets[:1]) or [f"snapshot:{full_name}"]
      if snap_orig and all_exes and not any(os.path.normcase(snap_orig) == os.path.normcase(e) for e in all_exes):
        snap_changed = True

    all_broken = bool(missing_exes) and not valid_exes and not unc_exes and unresolvable == 0
    mixed_broken = bool(missing_exes) and (bool(valid_exes) or bool(unc_exes) or unresolvable > 0)
    all_unresolvable = (not missing_exes and not valid_exes and not unc_exes and unresolvable > 0)
    unc_only = bool(unc_exes) and not missing_exes and not valid_exes
    if (matcher and matched) or (not matcher and (all_broken or mixed_broken or unc_only)):
      if entry["isWinInbox"]:
        # Never auto-unregister Windows inbox tasks under \Microsoft\Windows\* even in hunt mode.
        kind = "advisory"
        reason = f"Windows inbox scheduled task under \\Microsoft\\Windows\\* matches target ({full_name}); inspect in Task Scheduler instead of auto-unregistering"
      elif snap_changed:
        kind = "advisory"
        reason = f"Snapshotted scheduled task action changed ({snap_orig} -> {', '.join(all_exes)}); review manually"
      elif mixed_broken:
        kind = "advisory"
        reason = f"Multi-action scheduled task has missing action ({missing_exes[0]}) alongside active/unresolvable action(s); edit in Task Scheduler instead of unregistering whole task"
      elif unc_only:
        kind = "advisory"
        reason = f"Scheduled task targets network/UNC path ({unc_exes[0]}); offline availability cannot be verified safely"
      elif all_unresolvable:
        # Unresolvable COM/wrapper actions must never be auto-unregistered in hunt mode.
        kind = "advisory"
        reason = f"Scheduled task actions could not be resolved to concrete local executables ({combined_desc[0] if combined_desc else full_name}); review in Task Scheduler before unregistering"
      elif all_broken:
        kind = "scheduled_task"
        reason = f"Scheduled task action binary missing: {missing_exes[0]}"
      else:
        kind = "advisory" if (valid_exes and len(entry["actions"]) > 1) else "scheduled_task"
        reason = f"Scheduled task matches target: {(combined_desc[0] if combined_desc else full_name)}"

      findings.append(make_finding(
          os_name="windows",
          layer="orphan_scheduled_task",
          kind=kind,
          location=full_name,
          name=entry["name"],
          target_path=missing_exes[0] if missing_exes else (valid_exes[0] if valid_exes else (unc_exes[0] if unc_exes else "")),
          reason=reason,
          confidence="high" if all_broken and not snap_changed and not entry["isWinInbox"] else "medium",
          risk="high",
          requires_elevation=True,
          matched_targets=matched,
          active_paths=active_paths,
      ))
  return findings


def _scan_firewall_rules(ps_data: dict[str, Any], matcher: TargetMatcher | None, active_paths: set[str]) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  for fw in ps_data.get("firewallApps", []) or []:
    prog_raw = fw.get("program", "")
    exe = expand_win_path(prog_raw)
    if not re.match(r"^[A-Za-z]:\\", exe):
      continue
    group = fw.get("group", "").lower()
    if not matcher and (group.startswith("@firewallapi.dll") or "\\windows\\ehome\\" in exe.lower()):
      continue
    broken = not win_path_exists(exe)
    disp = fw.get("displayName", "") or fw.get("instanceId", "")
    matched = matcher.match(disp, exe) if matcher else []
    if (matcher and matched) or (not matcher and broken):
      extra_fw: dict[str, Any] = {"raw_program": prog_raw}
      if fw.get("policyStore"):
        extra_fw["policy_store"] = str(fw.get("policyStore", ""))
      findings.append(make_finding(
          os_name="windows",
          layer="firewall_rule",
          kind="firewall_rule",
          location=fw.get("instanceId", ""),
          name=disp,
          target_path=exe,
          reason=f"Firewall rule references missing executable: {exe}" if broken else f"Firewall rule matches target: {exe}",
          confidence="high" if broken else "medium",
          risk="medium",
          requires_elevation=True,
          matched_targets=matched,
          active_paths=active_paths,
          extra=extra_fw,
      ))
  return findings


def _scan_shell_autoruns_and_com(matcher: TargetMatcher | None, active_paths: set[str]) -> list[dict[str, Any]]:
  """Scans ShellEx handlers, IconOverlays, ShellExecuteHooks, BHOs, IFEO, AppInit_DLLs, Print Monitors, and Protocols."""
  findings: list[dict[str, Any]] = []
  if not winreg:
    return findings

  # (hive, query_path, display_path, requires_elevation, view)
  shellex_targets = [
      (winreg.HKEY_CURRENT_USER, r"Software\Classes\*\shellex\ContextMenuHandlers", r"Software\Classes\*\shellex\ContextMenuHandlers", False, ""),
      (winreg.HKEY_CURRENT_USER, r"Software\Classes\Directory\shellex\ContextMenuHandlers", r"Software\Classes\Directory\shellex\ContextMenuHandlers", False, ""),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers", r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers", True, "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\*\shellex\PropertySheetHandlers", r"SOFTWARE\Classes\*\shellex\PropertySheetHandlers", True, "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers", r"SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers", True, "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\Directory\Background\shellex\ContextMenuHandlers", r"SOFTWARE\Classes\Directory\Background\shellex\ContextMenuHandlers", True, "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\Directory\shellex\DragDropHandlers", r"SOFTWARE\Classes\Directory\shellex\DragDropHandlers", True, "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\Directory\shellex\CopyHookHandlers", r"SOFTWARE\Classes\Directory\shellex\CopyHookHandlers", True, "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers", r"SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers", True, "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers", True, "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", True, "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", True, "32"),
  ]
  for hive, query_path, disp_path, elev, view in shellex_targets:
    for handler in _reg_enum_subkeys(hive, query_path, view=view):
      q_sub = f"{query_path}\\{handler}"
      d_sub = f"{disp_path}\\{handler}"
      clsid = handler if handler.startswith("{") else _reg_get_str(hive, q_sub, "", view=view).strip()
      if not clsid.startswith("{"):
        continue
      bin_path = _resolve_clsid_binary(clsid, hive)
      missing_clsid = False
      if not bin_path:
        exists_clsid, denied_clsid = _clsid_key_exists(clsid, hive)
        missing_clsid = (not exists_clsid and not denied_clsid)
      broken = bool((bin_path and not win_path_exists(bin_path)) or missing_clsid)
      matched = matcher.match(handler, clsid, bin_path) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        if missing_clsid:
          reason = f"Orphaned shell/COM handler references non-existent CLSID: {clsid}"
        elif broken:
          reason = f"Broken shell/COM handler binary missing: {bin_path}"
        else:
          reason = f"Shell/COM handler matches target: {bin_path or clsid}"
        findings.append(make_finding(
            os_name="windows",
            layer="shell_extension_com",
            kind="registry_key",
            location=f"{_hive_label(hive)}\\{d_sub}",
            name=f"{handler} ({clsid})",
            target_path=bin_path,
            reason=reason,
            confidence="high" if broken else "medium",
            risk="medium" if not elev else "high",
            requires_elevation=elev,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=view,
        ))

  # ShellExecuteHooks (value names are CLSIDs)
  for hive, path, elev, view in [
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks", True, "64"),
      (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks", False, ""),
  ]:
    for val_name, _, _ in _reg_read_values(hive, path, view=view):
      if not val_name.startswith("{"):
        continue
      bin_path = _resolve_clsid_binary(val_name, hive)
      missing_clsid = False
      if not bin_path:
        exists_clsid, denied_clsid = _clsid_key_exists(val_name, hive)
        missing_clsid = (not exists_clsid and not denied_clsid)
      broken = bool((bin_path and not win_path_exists(bin_path)) or missing_clsid)
      matched = matcher.match(val_name, bin_path) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        if missing_clsid:
          reason = f"Orphaned ShellExecuteHook references non-existent CLSID: {val_name}"
        elif broken:
          reason = f"Broken ShellExecuteHook binary missing: {bin_path}"
        else:
          reason = f"ShellExecuteHook matches target: {bin_path or val_name}"
        findings.append(make_finding(
            os_name="windows",
            layer="autoruns_persistence",
            kind="registry_value",
            location=f"{_hive_label(hive)}\\{path}",
            name=val_name,
            target_path=bin_path,
            reason=reason,
            confidence="high" if broken else "medium",
            risk="high",
            requires_elevation=elev,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=view,
        ))

  # IFEO Debugger hooks
  ifeo_root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
  for sub in _reg_enum_subkeys(winreg.HKEY_LOCAL_MACHINE, ifeo_root, view="64"):
    dbg = _reg_get_str(winreg.HKEY_LOCAL_MACHINE, f"{ifeo_root}\\{sub}", "Debugger", view="64")
    if not dbg:
      continue
    exe = extract_executable_path(dbg)
    broken = bool(exe and not win_path_exists(exe))
    matched = matcher.match(sub, dbg, exe) if matcher else []
    if (matcher and matched) or (not matcher and broken):
      findings.append(make_finding(
          os_name="windows",
          layer="autoruns_persistence",
          kind="registry_value",
          location=f"HKLM\\{ifeo_root}\\{sub}",
          name="Debugger",
          target_path=exe,
          reason=f"IFEO Debugger redirect points to missing binary: {exe}" if broken else f"IFEO Debugger matches target: {dbg}",
          confidence="high" if broken else "medium",
          risk="high",
          requires_elevation=True,
          matched_targets=matched,
          active_paths=active_paths,
          registry_view="64",
      ))

  # AppInit_DLLs
  for q_sub, d_sub, view in [
      (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "64"),
      (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", "32"),
  ]:
    raw_dlls = _reg_get_str(winreg.HKEY_LOCAL_MACHINE, q_sub, "AppInit_DLLs", view=view).strip()
    if not raw_dlls:
      continue
    for tok in re.split(r"[\s,]+", raw_dlls):
      dll = expand_win_path(tok)
      if not re.match(r"^[A-Za-z]:\\", dll):
        continue
      broken = not win_path_exists(dll)
      matched = matcher.match(dll) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        findings.append(make_finding(
            os_name="windows",
            layer="autoruns_persistence",
            kind="advisory",
            location=f"HKLM\\{d_sub}\\AppInit_DLLs",
            name=dll,
            target_path=dll,
            reason=f"AppInit_DLLs references missing DLL: {dll}" if broken else f"AppInit_DLLs matches target: {dll}",
            confidence="high" if broken else "medium",
            risk="high",
            requires_elevation=True,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=view,
        ))

  # Print Monitors
  pm_root = r"SYSTEM\CurrentControlSet\Control\Print\Monitors"
  for mon in _reg_enum_subkeys(winreg.HKEY_LOCAL_MACHINE, pm_root, view="64"):
    drv = _reg_get_str(winreg.HKEY_LOCAL_MACHINE, f"{pm_root}\\{mon}", "Driver", view="64").strip()
    if not drv:
      continue
    full_drv = expand_win_path(drv) if re.match(r"^[A-Za-z]:\\", drv) else os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", drv)
    broken = not win_path_exists(full_drv)
    matched = matcher.match(mon, drv, full_drv) if matcher else []
    if (matcher and matched) or (not matcher and broken):
      findings.append(make_finding(
          os_name="windows",
          layer="autoruns_persistence",
          kind="advisory",
          location=f"HKLM\\{pm_root}\\{mon}",
          name=f"Print Monitor: {mon}",
          target_path=full_drv,
          reason=f"Print Monitor driver DLL missing: {full_drv}" if broken else f"Print Monitor matches target: {drv}",
          confidence="high" if broken else "medium",
          risk="high",
          requires_elevation=True,
          matched_targets=matched,
          active_paths=active_paths,
          registry_view="64",
      ))

  # Custom Applications & URI Protocol Handlers
  for hive, base, elev, view in [
      (winreg.HKEY_CURRENT_USER, r"Software\Classes", False, ""),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes", True, "64"),
  ]:
    apps_root = f"{base}\\Applications"
    for app_exe in _reg_enum_subkeys(hive, apps_root, view=view):
      cmd = _reg_get_str(hive, f"{apps_root}\\{app_exe}\\shell\\open\\command", view=view)
      exe = extract_executable_path(cmd)
      broken = bool(exe and not win_path_exists(exe))
      matched = matcher.match(app_exe, cmd, exe) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        findings.append(make_finding(
            os_name="windows",
            layer="protocol_handler",
            kind="registry_key",
            location=f"{_hive_label(hive)}\\{apps_root}\\{app_exe}",
            name=app_exe,
            target_path=exe,
            reason=f"Registered application command missing binary: {exe}" if broken else f"Registered app handler matches target: {exe}",
            confidence="high" if broken else "medium",
            risk="low",
            requires_elevation=elev,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=view,
        ))

  # URI Protocols (verified via 'URL Protocol' value; scan HKLM\SOFTWARE\Classes too in hunt mode)
  uri_roots = [(winreg.HKEY_CURRENT_USER, r"Software\Classes", False, "")]
  if matcher:
    uri_roots.append((winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes", True, "64"))
  uri_deadline = time.monotonic() + 3.0
  for hive, cls_root, elev, view in uri_roots:
    for cls_key in _reg_enum_subkeys(hive, cls_root, view=view):
      if elev and time.monotonic() > uri_deadline:
        break
      if cls_key.startswith((".", "{")) or cls_key.lower() in ("applications", "clsid", "interface", "typelib", "wow6432node"):
        continue
      cls_sub = f"{cls_root}\\{cls_key}"
      if not _reg_has_value(hive, cls_sub, "URL Protocol", view=view):
        continue
      cmd = _reg_get_str(hive, f"{cls_sub}\\shell\\open\\command", view=view)
      if not cmd:
        continue
      exe = extract_executable_path(cmd)
      broken = bool(exe and not win_path_exists(exe))
      matched = matcher.match(cls_key, cmd, exe) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        findings.append(make_finding(
            os_name="windows",
            layer="protocol_handler",
            kind="registry_key",
            location=f"{_hive_label(hive)}\\{cls_sub}",
            name=f"{cls_key}://",
            target_path=exe,
            reason=f"URI protocol handler points to missing binary: {exe}" if broken else f"URI protocol handler matches target: {exe}",
            confidence="high" if broken else "medium",
            risk="low" if not elev else "medium",
            requires_elevation=elev,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=view,
        ))

  # Hunt-only deep COM CLSID check (user hive + bounded machine hive scan).
  if matcher:
    deadline = time.monotonic() + 3.5
    for hive, clsid_root, elev, view in [
        (winreg.HKEY_CURRENT_USER, r"Software\Classes\CLSID", False, ""),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\CLSID", True, "64"),
    ]:
      for clsid in _reg_enum_subkeys(hive, clsid_root, view=view):
        if time.monotonic() > deadline:
          break
        sub = f"{clsid_root}\\{clsid}"
        raw_srv = _reg_get_str(hive, f"{sub}\\InprocServer32", view=view) or _reg_get_str(hive, f"{sub}\\LocalServer32", view=view)
        if not raw_srv:
          continue
        bin_path = extract_executable_path(raw_srv)
        if not bin_path:
          continue
        m = matcher.match(bin_path, _reg_get_str(hive, sub, view=view))
        if m:
          findings.append(make_finding(
              os_name="windows",
              layer="shell_extension_com",
              kind="registry_key",
              location=f"{_hive_label(hive)}\\{sub}",
              name=f"CLSID {clsid}",
              target_path=bin_path,
              reason=f"COM CLSID server matches target: {bin_path}",
              confidence="high" if not win_path_exists(bin_path) else "medium",
              risk="high" if elev else "medium",
              requires_elevation=elev,
              matched_targets=m,
              active_paths=active_paths,
              registry_view=view,
          ))
  return findings


def _scan_app_paths_and_shared_dlls(matcher: TargetMatcher | None, active_paths: set[str]) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  if not winreg:
    return findings
  for hive, path, elev, view in [
      (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\App Paths", False, ""),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", True, "64"),
  ]:
    for sub in _reg_enum_subkeys(hive, path, view=view):
      full = f"{path}\\{sub}"
      raw = _reg_get_str(hive, full, "", view=view)
      exe = extract_executable_path(raw) or expand_win_path(raw)
      if not re.match(r"^[A-Za-z]:\\", exe):
        continue
      broken = not win_path_exists(exe)
      matched = matcher.match(sub, exe) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        findings.append(make_finding(
            os_name="windows",
            layer="app_paths",
            kind="registry_key",
            location=f"{_hive_label(hive)}\\{full}",
            name=sub,
            target_path=exe,
            reason=f"App Paths target missing on disk: {exe}" if broken else f"App Paths matches target: {exe}",
            confidence="high" if broken else "medium",
            risk="low",
            requires_elevation=elev,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=view,
        ))

  for q_path, d_path, view in [
      (r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs", r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs", "64"),
      (r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\SharedDLLs", "32"),
  ]:
    for val_name, _, _ in _reg_read_values(winreg.HKEY_LOCAL_MACHINE, q_path, view=view):
      dll = expand_win_path(val_name)
      if not re.match(r"^[A-Za-z]:\\", dll):
        continue
      dll_low = dll.lower()
      # Skip Windows inbox legacy .NET v1.0/v1.1 SharedDLL placeholders in general audit.
      if not matcher and (
          "\\microsoft.net\\framework\\v1.0.3705\\" in dll_low
          or "\\microsoft.net\\framework\\v1.1.4322\\" in dll_low
      ):
        continue
      broken = not win_path_exists(dll)
      matched = matcher.match(dll) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        findings.append(make_finding(
            os_name="windows",
            layer="shared_dll",
            kind="registry_value",
            location=f"HKLM\\{d_path}",
            name=val_name,
            target_path=dll,
            reason=f"SharedDLL reference points to missing file: {dll}" if broken else f"SharedDLL matches target: {dll}",
            confidence="high" if broken else "medium",
            risk="low",
            requires_elevation=True,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=view,
        ))
  return findings


def _scan_msi_and_package_cache(matcher: TargetMatcher | None, active_paths: set[str]) -> list[dict[str, Any]]:
  """Audits Windows Installer MSI products, orphaned C:\\Windows\\Installer advisory, and Package Cache."""
  findings: list[dict[str, Any]] = []
  if not winreg:
    return findings

  registered_packages: set[str] = set()
  prod_root = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products"
  for prod in _reg_enum_subkeys(winreg.HKEY_LOCAL_MACHINE, prod_root):
    props = f"{prod_root}\\{prod}\\InstallProperties"
    vals = {k: v for k, v, _ in _reg_read_values(winreg.HKEY_LOCAL_MACHINE, props)}
    local_pkg = str(vals.get("LocalPackage", "")).strip()
    if local_pkg:
      registered_packages.add(os.path.normcase(os.path.normpath(local_pkg)))
    if matcher:
      dname = str(vals.get("DisplayName", "")).strip()
      pub = str(vals.get("Publisher", "")).strip()
      inst_loc = str(vals.get("InstallLocation", "")).strip()
      m = matcher.match(dname, pub, inst_loc, local_pkg)
      if m:
        findings.append(make_finding(
            os_name="windows",
            layer="msi_installer",
            kind="advisory",
            location=f"HKLM\\{props}",
            name=dname or prod,
            target_path=local_pkg,
            reason=f"Windows Installer MSI registration matches target (remove only via msiexec /x, never raw file deletion)",
            confidence="medium",
            risk="high",
            requires_elevation=True,
            matched_targets=m,
            active_paths=active_paths,
        ))

  # Collect registered MSP patches too before calculating orphaned Windows\Installer advisory.
  patch_root = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Patches"
  for patch in _reg_enum_subkeys(winreg.HKEY_LOCAL_MACHINE, patch_root):
    lp = _reg_get_str(winreg.HKEY_LOCAL_MACHINE, f"{patch_root}\\{patch}", "LocalPackage")
    if lp:
      registered_packages.add(os.path.normcase(os.path.normpath(lp)))

  if not matcher and registered_packages:
    inst_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Installer")
    if os.path.isdir(inst_dir):
      orphan_count = 0
      orphan_bytes = 0
      try:
        with os.scandir(inst_dir) as entries:
          for e in entries:
            if not e.is_file(follow_symlinks=False):
              continue
            if not e.name.lower().endswith((".msi", ".msp")):
              continue
            norm_p = os.path.normcase(os.path.normpath(e.path))
            if norm_p not in registered_packages:
              orphan_count += 1
              try:
                orphan_bytes += e.stat(follow_symlinks=False).st_size
              except OSError:
                pass
      except OSError:
        pass
      if orphan_count > 0 and orphan_bytes > 50 * 1024 * 1024:
        findings.append(make_finding(
            os_name="windows",
            layer="msi_installer",
            kind="advisory",
            location=inst_dir,
            name=f"Orphaned Windows Installer cache ({orphan_count} files, {format_bytes(orphan_bytes)})",
            reason="Advisory only: unregistered .msi/.msp files detected in Windows\\Installer (inspect carefully before archiving/moving; never blindly rm)",
            confidence="low",
            risk="high",
            requires_elevation=True,
            size_bytes=orphan_bytes,
            active_paths=active_paths,
        ))

  # Hunt inside C:\ProgramData\Package Cache (Visual Studio / SDK / Driver installers)
  if matcher:
    pkg_cache = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Package Cache")
    if os.path.isdir(pkg_cache):
      try:
        with os.scandir(pkg_cache) as entries:
          for e in entries:
            if not e.is_dir(follow_symlinks=False) or is_reparse_or_symlink(e.path):
              continue
            matched_child = ""
            m = matcher.match(e.name)
            if not m:
              try:
                with os.scandir(e.path) as sub_it:
                  for se in sub_it:
                    m2 = matcher.match(se.name)
                    if m2:
                      m = m2
                      matched_child = se.name
                      break
              except OSError:
                pass
            if m:
              sz, est = measure_path_size_info(e.path)
              findings.append(make_finding(
                  os_name="windows",
                  layer="package_cache",
                  kind="dir",
                  location=e.path,
                  name=f"{e.name} ({matched_child})" if matched_child else e.name,
                  reason="Installer Package Cache payload matches target",
                  confidence="medium",
                  risk="high",
                  requires_elevation=True,
                  size_bytes=sz,
                  size_estimated=est,
                  matched_targets=m,
                  active_paths=active_paths,
              ))
      except OSError:
        pass
  return findings


def _scan_browser_native_hosts_and_policies(
    matcher: TargetMatcher | None,
    active_paths: set[str],
    warnings: list[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  if not winreg:
    return findings
  # (hive, query_base, display_base, elev, bname, view) — includes WOW6432Node (view='32') and Brave HKLM
  browsers = [
      (winreg.HKEY_CURRENT_USER, r"Software\Google\Chrome\NativeMessagingHosts", r"Software\Google\Chrome\NativeMessagingHosts", False, "Chrome", ""),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Google\Chrome\NativeMessagingHosts", r"SOFTWARE\Google\Chrome\NativeMessagingHosts", True, "Chrome", "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Google\Chrome\NativeMessagingHosts", r"SOFTWARE\WOW6432Node\Google\Chrome\NativeMessagingHosts", True, "Chrome (32-bit)", "32"),
      (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Edge\NativeMessagingHosts", r"Software\Microsoft\Edge\NativeMessagingHosts", False, "Edge", ""),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts", r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts", True, "Edge", "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts", r"SOFTWARE\WOW6432Node\Microsoft\Edge\NativeMessagingHosts", True, "Edge (32-bit)", "32"),
      (winreg.HKEY_CURRENT_USER, r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts", r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts", False, "Brave", ""),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts", r"SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts", True, "Brave", "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts", r"SOFTWARE\WOW6432Node\BraveSoftware\Brave-Browser\NativeMessagingHosts", True, "Brave (32-bit)", "32"),
      (winreg.HKEY_CURRENT_USER, r"Software\Mozilla\NativeMessagingHosts", r"Software\Mozilla\NativeMessagingHosts", False, "Firefox", ""),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Mozilla\NativeMessagingHosts", r"SOFTWARE\Mozilla\NativeMessagingHosts", True, "Firefox", "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Mozilla\NativeMessagingHosts", r"SOFTWARE\WOW6432Node\Mozilla\NativeMessagingHosts", True, "Firefox (32-bit)", "32"),
  ]
  for hive, q_base, d_base, elev, bname, view in browsers:
    for host in _reg_enum_subkeys(hive, q_base, view=view):
      q_sub = f"{q_base}\\{host}"
      d_sub = f"{d_base}\\{host}"
      manifest = expand_win_path(_reg_get_str(hive, q_sub, "", view=view))
      host_bin = ""
      broken = False
      reason = ""
      if manifest:
        if not win_path_exists(manifest):
          broken = True
          reason = f"{bname} NativeMessagingHost manifest missing: {manifest}"
        else:
          try:
            with open(manifest, "r", encoding="utf-8", errors="replace") as fh:
              mdata = json.load(fh)
            if not isinstance(mdata, dict):
              if warnings is not None:
                warnings.append({
                    "probe": "browser_native_host",
                    "severity": "warning",
                    "message": f"Malformed {bname} NativeMessagingHost manifest (expected JSON object): {manifest}",
                })
            else:
              raw_path_obj = mdata.get("path", "")
              if isinstance(raw_path_obj, str):
                raw_path = raw_path_obj.strip()
                if raw_path:
                  host_bin = expand_win_path(raw_path if os.path.isabs(raw_path) else os.path.join(os.path.dirname(manifest), raw_path))
                  if not win_path_exists(host_bin):
                    broken = True
                    reason = f"{bname} NativeMessagingHost binary missing: {host_bin}"
              elif raw_path_obj is not None and warnings is not None:
                warnings.append({
                    "probe": "browser_native_host",
                    "severity": "warning",
                    "message": f"Malformed {bname} NativeMessagingHost 'path' field in manifest: {manifest}",
                })
          except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            if warnings is not None:
              warnings.append({
                  "probe": "browser_native_host",
                  "severity": "warning",
                  "message": f"Could not parse {bname} NativeMessagingHost manifest {manifest}: {exc}",
              })
      matched = matcher.match(host, manifest, host_bin) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        findings.append(make_finding(
            os_name="windows",
            layer="browser_native_host",
            kind="registry_key",
            location=f"{_hive_label(hive)}\\{d_sub}",
            name=f"{bname}: {host}",
            target_path=host_bin or manifest,
            reason=reason or f"{bname} NativeMessagingHost matches target",
            confidence="high" if broken else "medium",
            risk="medium",
            requires_elevation=elev,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=view,
        ))

  policy_roots = [
      (winreg.HKEY_CURRENT_USER, r"Software\Policies\Google\Chrome", False, "Chrome", ""),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Google\Chrome", True, "Chrome", "64"),
      (winreg.HKEY_CURRENT_USER, r"Software\Policies\Microsoft\Edge", False, "Edge", ""),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Edge", True, "Edge", "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\BraveSoftware\Brave", True, "Brave", "64"),
  ]
  for hive, p_root, elev, bname, view in policy_roots:
    p_vals = _reg_read_values(hive, p_root, view=view)
    p_subs = _reg_enum_subkeys(hive, p_root, view=view)
    if not p_vals and not p_subs:
      continue
    sub_tokens: list[str] = []
    for psub in p_subs:
      sub_tokens.append(psub)
      for sk, sv, _ in _reg_read_values(hive, f"{p_root}\\{psub}", view=view):
        sub_tokens.append(sk)
        sub_tokens.append(str(sv))
    joined = " ".join([k for k, _, _ in p_vals] + [str(v) for _, v, _ in p_vals] + sub_tokens)
    # Never pass p_root (contains vendor name 'Google'/'Microsoft') into matcher.match.
    matched = matcher.match(joined) if matcher else []
    if not matcher or matched:
      findings.append(make_finding(
          os_name="windows",
          layer="browser_policy",
          kind="advisory",
          location=f"{_hive_label(hive)}\\{p_root}",
          name=f"{bname} Policies ({len(p_vals)} values, {len(p_subs)} subkeys)",
          reason=f"{bname} registry policies exist (review if browser shows unexpected 'Managed by your organization' notice)",
          confidence="low" if not matched else "medium",
          risk="high",
          requires_elevation=elev,
          matched_targets=matched,
          active_paths=active_paths,
          registry_view=view,
      ))
  return findings


def _scan_shell_and_forensic_traces(
    matcher: TargetMatcher | None,
    active_paths: set[str],
    warnings: list[dict[str, str]],
    probe_status: dict[str, str],
) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  if not winreg:
    return findings

  path_value_keys = [
      ("shell_muicache", winreg.HKEY_CURRENT_USER, r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", False, "low", ""),
      ("compat_store", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store", False, "low", ""),
      ("compat_persisted", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted", False, "low", ""),
      ("compat_layers", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers", False, "low", ""),
      ("compat_layers", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers", True, "low", "64"),
  ]
  for layer, hive, sub, elev, risk, view in path_value_keys:
    for val_name, _, _ in _reg_read_values(hive, sub, view=view):
      clean = val_name.split(".FriendlyAppName", 1)[0].split(".ApplicationCompany", 1)[0]
      if not re.match(r"^[A-Za-z]:\\", clean):
        continue
      broken = not win_path_exists(clean)
      matched = matcher.match(clean) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        findings.append(make_finding(
            os_name="windows",
            layer=layer,
            kind="registry_value",
            location=f"{_hive_label(hive)}\\{sub}",
            name=val_name,
            target_path=clean,
            reason=f"Cached path no longer exists on disk: {clean}" if broken else f"Cached path matches target: {clean}",
            confidence="high" if broken else "low",
            risk=risk,
            requires_elevation=elev,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=view,
        ))

  # FeatureUsage subfolders
  fu_base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage"
  for subname in ("AppSwitched", "AppLaunch", "AppBadgeUpdated", "ShowJumpView"):
    fu_sub = f"{fu_base}\\{subname}"
    for val_name, _, _ in _reg_read_values(winreg.HKEY_CURRENT_USER, fu_sub):
      if not re.match(r"^[A-Za-z]:\\", val_name):
        continue
      broken = not win_path_exists(val_name)
      matched = matcher.match(val_name) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        findings.append(make_finding(
            os_name="windows",
            layer="feature_usage",
            kind="registry_value",
            location=f"HKCU\\{fu_sub}",
            name=val_name,
            target_path=val_name,
            reason=f"FeatureUsage entry points to missing file: {val_name}" if broken else f"FeatureUsage entry matches target: {val_name}",
            confidence="high" if broken else "low",
            risk="low",
            requires_elevation=False,
            matched_targets=matched,
            active_paths=active_paths,
        ))

  # UserAssist ROT13 decoded entries
  ua_base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
  for guid in _reg_enum_subkeys(winreg.HKEY_CURRENT_USER, ua_base):
    ua_count = f"{ua_base}\\{guid}\\Count"
    for val_name, _, _ in _reg_read_values(winreg.HKEY_CURRENT_USER, ua_count):
      decoded = decode_userassist_name(val_name)
      if not re.match(r"^[A-Za-z]:\\", decoded):
        continue
      broken = not win_path_exists(decoded)
      matched = matcher.match(decoded) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        findings.append(make_finding(
            os_name="windows",
            layer="execution_trace_userassist",
            kind="registry_value",
            location=f"HKCU\\{ua_count}",
            name=val_name,
            target_path=decoded,
            reason=f"ROT13 UserAssist trace points to missing file: {decoded}" if broken else f"UserAssist trace matches target: {decoded}",
            confidence="low",
            risk="low",
            requires_elevation=False,
            matched_targets=matched,
            active_paths=active_paths,
            extra={"decoded_path": decoded},
        ))

  # Notifications\Settings & Software\Classes\AppUserModelId (path-based AUMIDs use '/' in registry key names)
  for aumid_root, label_prefix in [
      (r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings", "Notification AUMID"),
      (r"Software\Classes\AppUserModelId", "AppUserModelId"),
  ]:
    for aumid in _reg_enum_subkeys(winreg.HKEY_CURRENT_USER, aumid_root):
      if re.match(r"^[A-Za-z]:[\\/]", aumid):
        fs_aumid = aumid.replace("/", "\\")
        broken = not win_path_exists(fs_aumid)
        matched = matcher.match(fs_aumid, aumid) if matcher else []
        if (matcher and matched) or (not matcher and broken):
          findings.append(make_finding(
              os_name="windows",
              layer="notifications_aumid",
              kind="registry_key",
              location=f"HKCU\\{aumid_root}\\{aumid}",
              name=aumid,
              target_path=fs_aumid,
              reason=f"{label_prefix} path missing: {fs_aumid}" if broken else f"{label_prefix} matches target: {fs_aumid}",
              confidence="high" if broken else "medium",
              risk="low",
              requires_elevation=False,
              matched_targets=matched,
              active_paths=active_paths,
          ))
      elif matcher:
        matched = matcher.match(aumid)
        if matched:
          findings.append(make_finding(
              os_name="windows",
              layer="notifications_aumid",
              kind="registry_key",
              location=f"HKCU\\{aumid_root}\\{aumid}",
              name=aumid,
              reason=f"{label_prefix} key matches target: {aumid}",
              confidence="medium",
              risk="low",
              requires_elevation=False,
              matched_targets=matched,
              active_paths=active_paths,
          ))

  if matcher:
    toast_sub = r"Software\Microsoft\Windows\CurrentVersion\ApplicationAssociationToasts"
    for val_name, _, _ in _reg_read_values(winreg.HKEY_CURRENT_USER, toast_sub):
      m = matcher.match(val_name)
      if m:
        findings.append(make_finding(
            os_name="windows",
            layer="app_association_toast",
            kind="registry_value",
            location=f"HKCU\\{toast_sub}",
            name=val_name,
            reason=f"ApplicationAssociationToasts entry matches target: {val_name}",
            confidence="low",
            risk="low",
            requires_elevation=False,
            matched_targets=m,
            active_paths=active_paths,
        ))

    # Taskband binary blob hunt (advisory so Explorer taskbar pins aren't corrupted blindly)
    try:
      with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Taskband", 0, winreg.KEY_READ) as k:
        fav_blob, _ = winreg.QueryValueEx(k, "Favorites")
      if isinstance(fav_blob, bytes):
        utf16_text = fav_blob.decode("utf-16-le", errors="ignore")
        strings = re.findall(r"[A-Za-z0-9_\\.: -]{6,}", utf16_text)
        hits = [s for s in strings if matcher.match(s)]
        if hits:
          findings.append(make_finding(
              os_name="windows",
              layer="taskband_pin_blob",
              kind="advisory",
              location=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Taskband",
              name="Taskband Favorites binary pin reference",
              reason=f"Taskbar pin cache still references target string ({hits[0][:80]}); unpin from Taskbar or remove .lnk in User Pinned\\TaskBar",
              confidence="medium",
              risk="low",
              requires_elevation=False,
              matched_targets=matcher.match(" ".join(hits[:5])),
              active_paths=active_paths,
          ))
    except OSError:
      pass

  # Windows 11 PCA logs: PcaAppLaunchDic.txt (host ANSI code page) & PcaGeneralDb0.txt (UTF-16LE)
  sys_root = os.environ.get("SystemRoot", r"C:\Windows")
  pca_path = os.path.join(sys_root, "appcompat", "pca", "PcaAppLaunchDic.txt")
  if os.path.isfile(pca_path):
    try:
      acp_num = 0
      try:
        acp_num = int(ctypes.windll.kernel32.GetACP())  # type: ignore[attr-defined]
      except Exception:
        acp_num = 0
      pca_enc = f"cp{acp_num}" if acp_num > 0 else (locale.getpreferredencoding(False) or "cp1252")
      with open(pca_path, "rb") as fh:
        raw_pca = fh.read()
      pca_entries = parse_pca_file_lines(raw_pca.decode(pca_enc, errors="replace"))
      probe_status["pca_logs"] = "ok"
      for p in pca_entries:
        broken = not win_path_exists(p)
        matched = matcher.match(p) if matcher else []
        if (matcher and matched) or (not matcher and broken):
          findings.append(make_finding(
              os_name="windows",
              layer="execution_trace_pca",
              kind="line_entry",
              location=pca_path,
              name=p,
              target_path=p,
              reason=f"PCA AppLaunchDic records missing executable: {p}" if broken else f"PCA AppLaunchDic matches target: {p}",
              confidence="low" if not broken else "medium",
              risk="high",
              requires_elevation=True,
              matched_targets=matched,
              active_paths=active_paths,
              extra={"encoding": pca_enc, "codepage": acp_num},
          ))
    except PermissionError:
      probe_status["pca_logs"] = "skipped_no_privilege"
      warnings.append({"probe": "pca_logs", "severity": "info", "message": "PcaAppLaunchDic.txt unreadable without elevation."})
    except OSError:
      probe_status["pca_logs"] = "failed"

  pca_db0 = os.path.join(sys_root, "appcompat", "pca", "PcaGeneralDb0.txt")
  if matcher and os.path.isfile(pca_db0):
    try:
      with open(pca_db0, "r", encoding="utf-16-le", errors="replace") as fh:
        db0_entries = parse_pca_file_lines(fh.read())
      for p in db0_entries:
        m = matcher.match(p)
        if m:
          findings.append(make_finding(
              os_name="windows",
              layer="execution_trace_pca",
              kind="advisory",
              location=pca_db0,
              name=p,
              target_path=p,
              reason=f"Windows 11 PcaGeneralDb0.txt (UTF-16LE) records target executable: {p}",
              confidence="low",
              risk="high",
              requires_elevation=True,
              matched_targets=m,
              active_paths=active_paths,
          ))
    except OSError:
      pass

  # BAM (Background Activity Moderator — admin-readable; resolves NT volume numbers via QueryDosDeviceW)
  bam_root = r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"
  bam_ok, bam_denied = _reg_can_open(winreg.HKEY_LOCAL_MACHINE, bam_root, view="64")
  if bam_denied:
    probe_status["bam_traces"] = "skipped_no_privilege"
    warnings.append({"probe": "bam_traces", "severity": "info", "message": "BAM execution history (HKLM\\...\\Services\\bam) requires Administrator privileges."})
  elif bam_ok:
    probe_status["bam_traces"] = "ok"
    dev_drive_map = _build_nt_device_drive_map()
    for sid in _reg_enum_subkeys(winreg.HKEY_LOCAL_MACHINE, bam_root, view="64"):
      sid_sub = f"{bam_root}\\{sid}"
      for val_name, _, _ in _reg_read_values(winreg.HKEY_LOCAL_MACHINE, sid_sub, view="64"):
        if not re.match(r"^\\Device\\HarddiskVolume\d+\\.+$", val_name, re.IGNORECASE):
          continue
        resolved_path = resolve_nt_device_path(val_name, dev_drive_map)
        # Never assume unmounted HarddiskVolume numbers belong to SystemDrive C:\.
        broken = bool(resolved_path and not win_path_exists(resolved_path))
        matched = matcher.match(resolved_path or val_name, val_name) if matcher else []
        if (matcher and matched) or (not matcher and broken):
          disp_target = resolved_path or val_name
          findings.append(make_finding(
              os_name="windows",
              layer="execution_trace_bam",
              kind="advisory",
              location=f"HKLM\\{sid_sub}",
              name=val_name,
              target_path=disp_target,
              reason=f"BAM history references missing executable: {disp_target}" if broken else f"BAM history matches target: {disp_target}",
              confidence="low",
              risk="high",
              requires_elevation=True,
              matched_targets=matched,
              active_paths=active_paths,
              registry_view="64",
          ))

  # Prefetch (hunt mode, admin-readable)
  if matcher:
    prefetch_dir = os.path.join(sys_root, "Prefetch")
    try:
      with os.scandir(prefetch_dir) as entries:
        probe_status["prefetch"] = "ok"
        for e in entries:
          if not e.name.lower().endswith(".pf"):
            continue
          m = matcher.match(e.name)
          if m:
            findings.append(make_finding(
                os_name="windows",
                layer="execution_trace_prefetch",
                kind="file",
                location=e.path,
                name=e.name,
                reason="Windows Prefetch trace matches target",
                confidence="medium",
                risk="low",
                requires_elevation=True,
                size_bytes=measure_path_size(e.path),
                matched_targets=m,
                active_paths=active_paths,
            ))
    except PermissionError:
      probe_status["prefetch"] = "skipped_no_privilege"
      warnings.append({"probe": "prefetch", "severity": "info", "message": "C:\\Windows\\Prefetch requires Administrator privileges to inspect."})
    except OSError:
      pass

  # Windows Defender stale path exclusions (admin-readable)
  def_excl_sub = r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"
  def_ok, def_denied = _reg_can_open(winreg.HKEY_LOCAL_MACHINE, def_excl_sub, view="64")
  if def_denied:
    probe_status["defender_exclusions"] = "skipped_no_privilege"
    warnings.append({"probe": "defender_exclusions", "severity": "info", "message": "Windows Defender path exclusions require Administrator privileges to inspect."})
  elif def_ok:
    probe_status["defender_exclusions"] = "ok"
    for val_name, _, _ in _reg_read_values(winreg.HKEY_LOCAL_MACHINE, def_excl_sub, view="64"):
      p = expand_win_path(val_name)
      if not re.match(r"^[A-Za-z]:\\", p):
        continue
      broken = not win_path_exists(p)
      matched = matcher.match(p) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        findings.append(make_finding(
            os_name="windows",
            layer="defender_exclusion",
            kind="advisory",
            location=f"HKLM\\{def_excl_sub}",
            name=val_name,
            target_path=p,
            reason=f"Windows Defender path exclusion points to missing path: {p} (remove via Remove-MpPreference)" if broken else f"Defender exclusion matches target: {p}",
            confidence="high" if broken else "medium",
            risk="high",
            requires_elevation=True,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view="64",
        ))

  return findings


def _scan_env_and_fonts(matcher: TargetMatcher | None, active_paths: set[str]) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  if not winreg:
    return findings
  for hive, sub, elev, label in [
      (winreg.HKEY_CURRENT_USER, r"Environment", False, "User"),
      (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", True, "Machine"),
  ]:
    for val_name, val_data, _ in _reg_read_values(hive, sub):
      sval = str(val_data or "")
      if val_name.lower() == "path":
        for seg in [p.strip() for p in sval.split(";") if p.strip()]:
          exp = expand_win_path(seg)
          if re.match(r"^[A-Za-z]:\\", exp) and not win_path_exists(exp):
            matched = matcher.match(exp, seg) if matcher else []
            if not matcher or matched:
              findings.append(make_finding(
                  os_name="windows",
                  layer="env_path",
                  kind="line_entry",
                  location=f"{_hive_label(hive)}\\{sub}\\Path",
                  name=seg,
                  target_path=exp,
                  reason=f"{label} PATH directory does not exist: {exp}",
                  confidence="high",
                  risk="medium" if not elev else "high",
                  requires_elevation=elev,
                  matched_targets=matched,
                  active_paths=active_paths,
              ))
      else:
        secret_var = is_secret_env_name(val_name)
        exp_val = "" if secret_var else expand_win_path(sval)
        looks_like_path = bool(exp_val and (re.match(r"^[A-Za-z]:\\", exp_val) or exp_val.startswith("\\\\")) and ";" not in sval)
        is_dead_sdk_var = (
            not matcher
            and not secret_var
            and val_name.upper().endswith(("_HOME", "_ROOT", "_DIR", "_PATH"))
            and looks_like_path
            and not win_path_exists(exp_val)
        )
        # Never pass secret values into matcher, JSON reason, or target_path.
        matched = (
            matcher.match(val_name)
            if (matcher and secret_var)
            else (matcher.match(val_name, sval, exp_val) if matcher else [])
        )
        if (matcher and matched) or is_dead_sdk_var:
          if secret_var:
            reason = f"{label} secret-like environment variable matches target by name ({val_name}=[REDACTED]); review and remove manually"
          elif is_dead_sdk_var:
            reason = f"{label} environment variable points to missing directory: {exp_val}"
          else:
            reason = f"{label} environment variable matches target: {val_name}" + (f"={sval}" if looks_like_path else " (non-path value)")
          findings.append(make_finding(
              os_name="windows",
              layer="env_var",
              kind="advisory" if secret_var else "registry_value",
              location=f"{_hive_label(hive)}\\{sub}",
              name=val_name,
              target_path=exp_val if looks_like_path else "",
              reason=reason,
              confidence="high" if is_dead_sdk_var else "medium",
              risk="high" if (elev or secret_var) else "medium",
              requires_elevation=elev,
              matched_targets=matched,
              active_paths=active_paths,
              registry_view="64" if elev else "",
          ))

  # Installed Fonts pointing to missing .ttf/.otf/.ttc files (check both System and per-user LocalAppData Fonts)
  sys_fonts_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Fonts")
  user_fonts_dir = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "Windows", "Fonts")
  for hive, f_sub, elev, view in [
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts", True, "64"),
      (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows NT\CurrentVersion\Fonts", False, ""),
  ]:
    for font_name, font_file, _ in _reg_read_values(hive, f_sub, view=view):
      fstr = str(font_file or "").strip()
      if not fstr:
        continue
      if re.match(r"^[A-Za-z]:\\", fstr):
        full_font = expand_win_path(fstr)
        broken = not win_path_exists(full_font)
      else:
        primary = os.path.join(user_fonts_dir, fstr) if not elev and user_fonts_dir else os.path.join(sys_fonts_dir, fstr)
        secondary = os.path.join(sys_fonts_dir, fstr) if not elev else os.path.join(user_fonts_dir, fstr)
        full_font = primary
        broken = not (win_path_exists(primary) or (secondary and win_path_exists(secondary)))
      matched = matcher.match(font_name, full_font) if matcher else []
      if (matcher and matched) or (not matcher and broken):
        findings.append(make_finding(
            os_name="windows",
            layer="broken_font",
            kind="registry_value",
            location=f"{_hive_label(hive)}\\{f_sub}",
            name=font_name,
            target_path=full_font,
            reason=f"Registered font file missing on disk: {full_font}" if broken else f"Font registration matches target: {font_name}",
            confidence="high" if broken else "low",
            risk="low",
            requires_elevation=elev,
            matched_targets=matched,
            active_paths=active_paths,
            registry_view=view,
        ))
  return findings


def _dir_looks_shared_or_foreign(dir_path: str, matcher: TargetMatcher) -> str:
  """Checks whether a snapshotted install dir appears shared with non-target apps."""
  if not os.path.isdir(dir_path):
    return ""
  base = os.path.basename(dir_path.rstrip("\\/"))
  base_low = base.lower()
  if base_low in SHARED_VENDORS or base_low in UMBRELLA_PUBLISHERS:
    return f"Shared vendor root '{base}'"
  if matcher.match(base):
    return ""
  # Basename doesn't match target (e.g. C:\Tools or C:\PortableApps): check for non-matching sibling apps.
  foreign_hits: list[str] = []
  try:
    with os.scandir(dir_path) as it:
      for idx, entry in enumerate(it):
        if idx >= 40:
          break
        ename = entry.name
        if entry.is_dir(follow_symlinks=False):
          if not matcher.match(ename) and ename.lower() not in ("bin", "lib", "data", "logs", "cache", "config", "resources", "locales", "plugins"):
            foreign_hits.append(ename)
        elif ename.lower().endswith(".exe") and not matcher.match(ename):
          if not any(u in ename.lower() for u in ("unins", "setup", "update", "crash", "helper")):
            foreign_hits.append(ename)
        if len(foreign_hits) >= 2:
          break
  except OSError:
    return "directory could not be enumerated to confirm exclusive ownership"
  if foreign_hits:
    return f"folder name '{base}' does not match target and contains unrelated entries ({', '.join(foreign_hits[:2])})"
  return ""


def _scan_filesystem_remnants(
    matcher: TargetMatcher | None,
    active_tokens: set[str],
    active_paths: set[str],
    extra_install_locations: list[str] | None = None,
    installed_apps: list[dict[str, Any]] | None = None,
    pkg_rows: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  seen_locs: set[str] = set()
  local_app = os.environ.get("LOCALAPPDATA", "")
  roaming_app = os.environ.get("APPDATA", "")
  user_prof = os.environ.get("USERPROFILE", "")
  prog_data = os.environ.get("ProgramData", r"C:\ProgramData")
  pf64 = os.environ.get("ProgramFiles", r"C:\Program Files")
  pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")

  pkg_managed_dirs: list[tuple[str, str, bool]] = []
  for pkg in pkg_rows or []:
    pname = str(pkg.get("name", "") or "package")
    pmgr = str(pkg.get("package_manager", "") or "pkg")
    ploc = expand_win_path(str(pkg.get("install_location", "") or ""))
    if ploc:
      pkg_managed_dirs.append((f"{pmgr}:{pname}", os.path.normcase(canonicalize_os_path_str(ploc, "windows")), False))
    persist_p = expand_win_path(str(pkg.get("persist_path", "") or ""))
    if persist_p:
      pkg_managed_dirs.append((f"{pmgr}:persist/{pname}", os.path.normcase(canonicalize_os_path_str(persist_p, "windows")), True))

  def _pkg_overlap(path_norm_case: str) -> tuple[str, bool]:
    for label, pdir, is_persist in pkg_managed_dirs:
      if path_norm_case == pdir or path_norm_case.startswith(pdir.rstrip("\\") + "\\") or pdir.startswith(path_norm_case.rstrip("\\") + "\\"):
        return label, is_persist
    return "", False

  # Explicitly verify snapshot install_locations (including secondary D:\ / E:\ drives!),
  # verifying exclusive ownership and canonicalizing path before emitting.
  if matcher and extra_install_locations:
    other_app_dirs: list[tuple[str, str]] = []
    for app in installed_apps or []:
      if matcher.match(app.get("display_name", ""), app.get("subkey", "")):
        continue
      a_loc = expand_win_path(app.get("install_location", ""))
      if a_loc:
        other_app_dirs.append((app.get("display_name", "installed app"), os.path.normcase(canonicalize_os_path_str(a_loc, "windows"))))
      a_exe = extract_executable_path(app.get("uninstall_string", ""))
      if a_exe:
        other_app_dirs.append((app.get("display_name", "installed app"), os.path.normcase(canonicalize_os_path_str(os.path.dirname(a_exe), "windows"))))
    for pkg in pkg_rows or []:
      if matcher.match(str(pkg.get("name", "") or "")):
        continue
      ploc = expand_win_path(str(pkg.get("install_location", "") or ""))
      if ploc:
        other_app_dirs.append((f"{pkg.get('package_manager', 'pkg')}:{pkg.get('name', '')}", os.path.normcase(canonicalize_os_path_str(ploc, "windows"))))

    for raw_loc in extra_install_locations:
      exp_raw = expand_win_path(raw_loc)
      if not exp_raw:
        continue
      exp = canonicalize_os_path_str(exp_raw, "windows")
      if not exp or not os.path.exists(exp) or is_reparse_or_symlink(exp):
        continue
      norm_k = os.path.normcase(exp)
      if norm_k in seen_locs:
        continue
      seen_locs.add(norm_k)
      shared_with = [
          name for name, odir in other_app_dirs
          if odir == norm_k or odir.startswith(norm_k.rstrip("\\") + "\\")
      ]
      foreign_reason = _dir_looks_shared_or_foreign(exp, matcher) if not shared_with else ""
      pkg_lbl, pkg_is_persist = _pkg_overlap(norm_k)
      sz, est = measure_path_size_info(exp)
      elev = not exp.lower().startswith(user_prof.lower()) if user_prof else True
      if shared_with:
        findings.append(make_finding(
            os_name="windows",
            layer="snapshot_install_dir",
            kind="advisory",
            location=exp,
            name=os.path.basename(exp.rstrip("\\/")) or exp,
            reason=f"Snapshot install location is shared with other installed software ({', '.join(sorted(set(shared_with))[:3])}); inspect manually",
            confidence="medium",
            risk="high",
            requires_elevation=elev,
            size_bytes=sz,
            size_estimated=est,
            matched_targets=matcher.raw_targets[:3],
            active_paths=active_paths,
        ))
      elif foreign_reason or pkg_is_persist:
        why = f"Package manager persistent data ({pkg_lbl}); inspect manually" if pkg_is_persist else f"Snapshot install location ownership is ambiguous ({foreign_reason}); inspect manually"
        findings.append(make_finding(
            os_name="windows",
            layer="snapshot_install_dir",
            kind="advisory",
            location=exp,
            name=os.path.basename(exp.rstrip("\\/")) or exp,
            reason=why,
            confidence="medium",
            risk="high",
            requires_elevation=elev,
            size_bytes=sz,
            size_estimated=est,
            matched_targets=matcher.raw_targets[:3],
            active_paths=active_paths,
        ))
      else:
        findings.append(make_finding(
            os_name="windows",
            layer="snapshot_install_dir",
            kind="dir" if os.path.isdir(exp) else "file",
            location=exp,
            name=os.path.basename(exp.rstrip("\\/")) or exp,
            reason="Pre-uninstall snapshot install location still exists on disk",
            confidence="high",
            risk="high" if elev else "medium",
            requires_elevation=elev,
            size_bytes=sz,
            size_estimated=est,
            matched_targets=matcher.raw_targets[:3],
            active_paths=active_paths,
        ))

  roots = [
      (pf64, True, 2, "program_files"),
      (pf86, True, 2, "program_files"),
      (os.path.join(pf64, "Common Files") if pf64 else "", True, 2, "program_files"),
      (os.path.join(pf86, "Common Files") if pf86 else "", True, 2, "program_files"),
      (prog_data, True, 2, "program_data"),
      (local_app, False, 2, "appdata_local"),
      (roaming_app, False, 2, "appdata_roaming"),
      (os.path.join(user_prof, "AppData", "LocalLow") if user_prof else "", False, 2, "appdata_locallow"),
  ]

  for root, elev, max_depth, layer_label in roots:
    if not root or not os.path.isdir(root):
      continue
    try:
      with os.scandir(root) as l1_entries:
        for e1 in l1_entries:
          if not e1.is_dir(follow_symlinks=False) or is_reparse_or_symlink(e1.path):
            continue
          name_low = e1.name.lower()
          if not matcher and name_low in SHARED_VENDORS:
            continue

          if not matcher and layer_label in ("program_files", "program_data") and dir_is_empty(e1.path):
            norm_k = os.path.normcase(os.path.normpath(e1.path))
            if norm_k not in seen_locs:
              seen_locs.add(norm_k)
              findings.append(make_finding(
                  os_name="windows",
                  layer="empty_app_dir",
                  kind="dir",
                  location=e1.path,
                  name=e1.name,
                  reason=f"Empty directory left inside {root}",
                  confidence="medium",
                  risk="low",
                  requires_elevation=elev,
                  size_bytes=0,
                  active_paths=active_paths,
              ))
            continue

          if matcher:
            # Never pass full OS path (which contains Windows username!) into matcher.match.
            # Never flag umbrella/shared vendor parents at depth-1; descend into depth-2 instead.
            is_shared_vendor = name_low in SHARED_VENDORS or name_low in UMBRELLA_PUBLISHERS
            m1 = [] if is_shared_vendor else matcher.match(e1.name)
            if m1:
              norm_k = os.path.normcase(os.path.normpath(e1.path))
              if norm_k not in seen_locs:
                seen_locs.add(norm_k)
                sz, est = measure_path_size_info(e1.path)
                pkg_lbl, pkg_is_persist = _pkg_overlap(norm_k)
                kind_1 = "advisory" if pkg_lbl else "dir"
                reason_1 = (
                    f"Directory belongs to package-manager root ({pkg_lbl}); uninstall via package manager or inspect persistent user data manually"
                    if pkg_lbl
                    else f"Directory matches target in {root}"
                )
                findings.append(make_finding(
                    os_name="windows",
                    layer=layer_label,
                    kind=kind_1,
                    location=e1.path,
                    name=e1.name,
                    reason=reason_1,
                    confidence="high" if normalize_slug(e1.name) not in active_tokens else "medium",
                    risk="high" if (elev or pkg_lbl) else "medium",
                    requires_elevation=elev,
                    size_bytes=sz,
                    size_estimated=est,
                    matched_targets=m1,
                    active_paths=active_paths,
                ))
              continue

            if max_depth >= 2:
              try:
                with os.scandir(e1.path) as l2_entries:
                  for e2 in l2_entries:
                    if is_reparse_or_symlink(e2.path):
                      continue
                    m2 = matcher.match(e2.name, f"{e1.name}/{e2.name}")
                    if m2:
                      norm_k = os.path.normcase(os.path.normpath(e2.path))
                      if norm_k not in seen_locs:
                        seen_locs.add(norm_k)
                        sz, est = measure_path_size_info(e2.path)
                        pkg_lbl, _ = _pkg_overlap(norm_k)
                        kind_2 = "advisory" if pkg_lbl else ("dir" if e2.is_dir(follow_symlinks=False) else "file")
                        reason_2 = (
                            f"Subdirectory belongs to package-manager root ({pkg_lbl}); uninstall via package manager or inspect manually"
                            if pkg_lbl
                            else f"Subdirectory matches target under {e1.name}"
                        )
                        findings.append(make_finding(
                            os_name="windows",
                            layer=layer_label,
                            kind=kind_2,
                            location=e2.path,
                            name=f"{e1.name}\\{e2.name}",
                            reason=reason_2,
                            confidence="high",
                            risk="high" if (elev or pkg_lbl) else "medium",
                            requires_elevation=elev,
                            size_bytes=sz,
                            size_estimated=est,
                            matched_targets=m2,
                            active_paths=active_paths,
                        ))
              except OSError:
                pass
    except OSError:
      continue

  if matcher and user_prof and os.path.isdir(user_prof):
    try:
      with os.scandir(user_prof) as u_entries:
        for e in u_entries:
          if not e.name.startswith(".") or is_reparse_or_symlink(e.path):
            continue
          m = matcher.match(e.name)
          if m:
            sz, est = measure_path_size_info(e.path)
            findings.append(make_finding(
                os_name="windows",
                layer="user_dot_dir",
                kind="advisory",
                location=e.path,
                name=e.name,
                reason="Hidden home dot-directory/file matches target; inspect manually for shared CLI credentials or configs before deleting",
                confidence="medium",
                risk="high",
                requires_elevation=False,
                size_bytes=sz,
                size_estimated=est,
                matched_targets=m,
                active_paths=active_paths,
            ))
    except OSError:
      pass

  return findings


def _scan_hunt_registry_software_keys(matcher: TargetMatcher, active_paths: set[str]) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  if not winreg:
    return findings
  # Explicit KEY_WOW64_64KEY / KEY_WOW64_32KEY views so HKLM Software mutations carry registry_view.
  roots = [
      (winreg.HKEY_CURRENT_USER, r"Software", r"Software", False, ""),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE", r"SOFTWARE", True, "64"),
      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE", r"SOFTWARE\WOW6432Node", True, "32"),
  ]
  for hive, q_base, d_base, elev, view in roots:
    for top in _reg_enum_subkeys(hive, q_base, view=view):
      top_low = top.lower()
      if top_low in ("classes", "microsoft", "policies", "clients", "registeredapplications", "wow6432node"):
        continue
      q_top = f"{q_base}\\{top}"
      d_top = f"{d_base}\\{top}"
      m1 = [] if top_low in UMBRELLA_PUBLISHERS else matcher.match(top)
      if m1:
        findings.append(make_finding(
            os_name="windows",
            layer="registry_software",
            kind="registry_key",
            location=f"{_hive_label(hive)}\\{d_top}",
            name=top,
            reason=f"Software registry key matches target: {top}",
            confidence="medium",
            risk="high" if elev else "medium",
            requires_elevation=elev,
            matched_targets=m1,
            active_paths=active_paths,
            registry_view=view,
        ))
        continue
      for child in _reg_enum_subkeys(hive, q_top, view=view):
        m2 = matcher.match(child, f"{top}\\{child}")
        if m2:
          findings.append(make_finding(
              os_name="windows",
              layer="registry_software",
              kind="registry_key",
              location=f"{_hive_label(hive)}\\{d_top}\\{child}",
              name=f"{top}\\{child}",
              reason=f"Nested software registry key matches target: {top}\\{child}",
              confidence="medium",
              risk="high" if elev else "medium",
              requires_elevation=elev,
              matched_targets=m2,
              active_paths=active_paths,
              registry_view=view,
          ))
  return findings


def _scan_drivers_pnputil(
    matcher: TargetMatcher | None,
    active_paths: set[str],
    warnings: list[dict[str, str]],
    probe_status: dict[str, str],
) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  try:
    proc = subprocess.run(
        ["pnputil", "/enum-drivers"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    if proc.returncode != 0:
      err_hint = (proc.stderr or proc.stdout or "").strip()[:160]
      probe_status["pnputil_drivers"] = "skipped_no_privilege" if proc.returncode == 5 else "failed"
      warnings.append({
          "probe": "pnputil_drivers",
          "severity": "warning",
          "message": f"pnputil /enum-drivers exited with code {proc.returncode}: {err_hint}",
      })
      return findings
    parsed = parse_pnputil_drivers(proc.stdout)
    probe_status["pnputil_drivers"] = "ok"
  except subprocess.TimeoutExpired:
    probe_status["pnputil_drivers"] = "timeout"
    warnings.append({"probe": "pnputil_drivers", "severity": "warning", "message": "pnputil /enum-drivers timed out after 20s."})
    return findings
  except (OSError, subprocess.SubprocessError) as exc:
    probe_status["pnputil_drivers"] = "failed"
    warnings.append({"probe": "pnputil_drivers", "severity": "warning", "message": f"pnputil /enum-drivers failed: {exc}"})
    return findings

  if matcher:
    for drv in parsed:
      prov = drv["provider"]
      orig = drv["original_name"]
      pub = drv["published_name"]
      m = matcher.match(orig, prov, drv["class_name"], pub)
      if m:
        findings.append(make_finding(
            os_name="windows",
            layer="driver_oem_inf",
            kind="driver_pkg",
            location=pub,
            name=f"{pub} ({orig})",
            reason=f"DriverStore OEM package from {prov or 'unknown'} matches target",
            confidence="medium",
            risk="high",
            requires_elevation=True,
            matched_targets=m,
            active_paths=active_paths,
            extra=drv,
        ))
  return findings


def _scan_wer_crash_archives(matcher: TargetMatcher | None, active_paths: set[str]) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  wer_roots = [
      (os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft", "Windows", "WER", "ReportArchive"), True),
      (os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft", "Windows", "WER", "ReportQueue"), True),
      (os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "Windows", "WER", "ReportArchive"), False),
      (os.path.join(os.environ.get("LOCALAPPDATA", ""), "CrashDumps"), False),
  ]
  for root, elev in wer_roots:
    if not root or not os.path.isdir(root):
      continue
    try:
      with os.scandir(root) as entries:
        for e in entries:
          if matcher:
            m = matcher.match(e.name)
            if not m:
              continue
          else:
            m = []
          sz, est = measure_path_size_info(e.path)
          if matcher or sz > 0:
            findings.append(make_finding(
                os_name="windows",
                layer="crash_wer",
                kind="dir" if e.is_dir(follow_symlinks=False) else "file",
                location=e.path,
                name=e.name,
                reason="Windows crash dump / WER report archive",
                confidence="high" if matcher else "low",
                risk="low",
                requires_elevation=elev,
                size_bytes=sz,
                size_estimated=est,
                matched_targets=m,
                active_paths=active_paths,
            ))
    except OSError:
      continue
  return findings


def _collect_wsl_distros_from_registry() -> list[dict[str, Any]]:
  """Reads WSL distros safely from HKCU\\...\\Lxss without ever invoking wsl.exe."""
  if not winreg:
    return []
  distros: list[dict[str, Any]] = []
  lxss_root = r"Software\Microsoft\Windows\CurrentVersion\Lxss"
  for guid in _reg_enum_subkeys(winreg.HKEY_CURRENT_USER, lxss_root):
    sub = f"{lxss_root}\\{guid}"
    dname = _reg_get_str(winreg.HKEY_CURRENT_USER, sub, "DistributionName")
    base = expand_win_path(_reg_get_str(winreg.HKEY_CURRENT_USER, sub, "BasePath"))
    if dname or base:
      sz, est = measure_path_size_info(base) if base and os.path.exists(base) else (0, False)
      distros.append({"name": dname or guid, "base_path": base, "size_bytes": sz, "size_estimated": est})
  return distros


def _evaluate_snapshotted_products(
    extra_uninstall_entries: list[dict[str, Any]] | None,
) -> dict[str, Any]:
  """Read-only verification of snapshotted uninstall entries & MSI ProductCode state."""
  if not extra_uninstall_entries:
    return {}
  hive_map = {
      "HKLM": getattr(winreg, "HKEY_LOCAL_MACHINE", 0) if winreg else 0,
      "HKCU": getattr(winreg, "HKEY_CURRENT_USER", 0) if winreg else 0,
  }
  entries_out: list[dict[str, Any]] = []
  any_installed = False
  any_indeterminate = False
  for raw in extra_uninstall_entries:
    if not isinstance(raw, dict):
      continue
    hive_name = str(raw.get("hive", "") or "")
    qkey = str(raw.get("query_key", "") or raw.get("key", "") or "")
    view = str(raw.get("registry_view", "") or "")
    pcode = str(raw.get("product_code", "") or "")
    scope = str(raw.get("scope", "") or ("machine" if hive_name == "HKLM" else "current_user"))
    dname = str(raw.get("display_name", "") or raw.get("name", "") or raw.get("subkey", ""))

    reg_state = "indeterminate"
    if winreg and hive_name in hive_map and qkey:
      opened, denied = _reg_can_open(hive_map[hive_name], qkey, view=view)
      if opened:
        reg_state = "installed"
      elif denied:
        reg_state = "indeterminate"
      else:
        reg_state = "not_installed"

    msi_state = query_msi_product_state(pcode, scope) if pcode else ""
    if reg_state == "installed" or msi_state == "installed":
      eff = "still_installed"
      any_installed = True
    elif reg_state == "indeterminate" or msi_state == "indeterminate":
      eff = "indeterminate"
      any_indeterminate = True
    else:
      eff = "removed_verified"

    entries_out.append({
        "display_name": dname,
        "hive": hive_name,
        "registry_view": view,
        "key": str(raw.get("key", qkey)),
        "product_code": pcode,
        "registry_state": reg_state,
        "msi_state": msi_state or "n/a",
        "status": eff,
    })

  if not entries_out:
    return {}
  if any_installed:
    overall = "still_installed"
  elif any_indeterminate:
    overall = "indeterminate"
  else:
    overall = "removed_verified"
  return {"overall": overall, "entries": entries_out}


def run_windows_audit(
    *,
    mode: str,
    targets: list[str],
    limit: int,
    extra_bundle_ids: list[str] | None = None,
    extra_install_locations: list[str] | None = None,
    extra_service_names: dict[str, str] | None = None,
    extra_task_paths: dict[str, str] | None = None,
    extra_uninstall_entries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
  """Runs Windows audit or hunt across 18 layers and returns a structured payload."""
  warnings: list[dict[str, str]] = []
  probe_status: dict[str, str] = {}

  ps_data = _run_batched_ps(warnings, probe_status)
  apps = _collect_installed_apps()
  user_prof = os.environ.get("USERPROFILE", "")
  local_app = os.environ.get("LOCALAPPDATA", "")
  prog_data = os.environ.get("ProgramData", r"C:\ProgramData")
  pkg_rows = _collect_windows_pkg_manager_inventory(user_prof, local_app, prog_data)
  active_tokens, active_paths = _build_active_installed_baseline(apps, ps_data, pkg_rows=pkg_rows)
  matcher = TargetMatcher(targets, extra_bundle_ids) if mode == "hunt" else None

  findings: list[dict[str, Any]] = []

  for app in apps:
    u_status, target_p, u_reason = _classify_uninstall_entry(app)
    is_ghost = (u_status == "ghost")
    is_conflict = (u_status == "conflicting")
    matched = matcher.match(app["display_name"], app["publisher"], app["install_location"], app["subkey"]) if matcher else []
    if (matcher and matched) or (not matcher and (is_ghost or is_conflict)):
      # NEVER emit active (status == 'ok') uninstall_entry as deletable registry_key!
      kind = "registry_key" if is_ghost else "advisory"
      layer = "uninstall_ghost" if is_ghost else ("uninstall_conflict" if is_conflict else "uninstall_entry")
      if u_reason:
        reason = u_reason
      elif app.get("is_msi") and app.get("product_code"):
        reason = f"Active installed MSI product matches target ({app['publisher']}); uninstall via `msiexec /x {app['product_code']}`, never raw registry deletion"
      else:
        reason = f"Active installed product Uninstall entry matches target ({app['publisher']}); run its native uninstaller first, never raw registry deletion"
      extra_u: dict[str, Any] = {"package_manager": app.get("package_manager", "desktop_installer")}
      if app.get("product_code"):
        extra_u["product_code"] = app["product_code"]
      findings.append(make_finding(
          os_name="windows",
          layer=layer,
          kind=kind,
          location=f"{app['hive']}\\{app['key']}",
          name=app["display_name"],
          target_path=target_p or extract_executable_path(app["uninstall_string"]),
          reason=reason,
          confidence="high" if is_ghost else "medium",
          risk="high" if app["hive"] == "HKLM" else "medium",
          requires_elevation=(app["hive"] == "HKLM"),
          matched_targets=matched,
          active_paths=active_paths,
          registry_view=app.get("registry_view", ""),
          extra=extra_u,
      ))

  findings.extend(_scan_shortcuts(ps_data, matcher, active_paths))
  findings.extend(_scan_run_and_startup_approved(matcher, active_paths))
  findings.extend(_scan_services(matcher, active_paths, extra_service_names=extra_service_names))
  findings.extend(_scan_scheduled_tasks(ps_data, matcher, active_paths, extra_task_paths=extra_task_paths))
  findings.extend(_scan_firewall_rules(ps_data, matcher, active_paths))
  findings.extend(_scan_shell_autoruns_and_com(matcher, active_paths))
  findings.extend(_scan_app_paths_and_shared_dlls(matcher, active_paths))
  findings.extend(_scan_msi_and_package_cache(matcher, active_paths))
  findings.extend(_scan_browser_native_hosts_and_policies(matcher, active_paths, warnings=warnings))
  findings.extend(_scan_shell_and_forensic_traces(matcher, active_paths, warnings, probe_status))
  findings.extend(_scan_env_and_fonts(matcher, active_paths))
  findings.extend(_scan_filesystem_remnants(matcher, active_tokens, active_paths, extra_install_locations, installed_apps=apps, pkg_rows=pkg_rows))
  findings.extend(_scan_wer_crash_archives(matcher, active_paths))

  if mode == "hunt" and matcher:
    findings.extend(_scan_hunt_registry_software_keys(matcher, active_paths))
    findings.extend(_scan_drivers_pnputil(matcher, active_paths, warnings, probe_status))
    for pkg in pkg_rows:
      m_pkg = matcher.match(str(pkg.get("name", "") or ""), str(pkg.get("install_location", "") or ""))
      if m_pkg:
        findings.append(make_finding(
            os_name="windows",
            layer="package_manager_app",
            kind="advisory",
            location=str(pkg.get("install_location", "") or pkg.get("name", "")),
            name=f"{pkg.get('package_manager', 'pkg')}: {pkg.get('name', '')}",
            target_path=str(pkg.get("install_location", "") or ""),
            reason=f"Managed {pkg.get('package_manager', 'package')} app matches target (remove via `{pkg.get('uninstall_string', '')}` rather than raw folder deletion)",
            confidence="high",
            risk="medium",
            requires_elevation=(pkg.get("scope") == "machine"),
            size_bytes=int(pkg.get("size_bytes", 0) or 0),
            matched_targets=m_pkg,
            active_paths=active_paths,
        ))
    for appx in ps_data.get("appx", []) or []:
      m = matcher.match(appx.get("name", ""), appx.get("packageFullName", ""), appx.get("publisher", ""))
      if m:
        findings.append(make_finding(
            os_name="windows",
            layer="appx_package",
            kind="advisory",
            location=appx.get("packageFullName", ""),
            name=appx.get("name", ""),
            target_path=appx.get("installLocation", ""),
            reason="Store AppX/MSIX package installed (remove only via Remove-AppxPackage)",
            confidence="high",
            risk="medium",
            requires_elevation=False,
            matched_targets=m,
            active_paths=active_paths,
        ))
    for dist in _collect_wsl_distros_from_registry():
      m = matcher.match(dist["name"], dist["base_path"])
      if m:
        findings.append(make_finding(
            os_name="windows",
            layer="wsl_distro",
            kind="advisory",
            location=dist["base_path"] or dist["name"],
            name=f"WSL Distro: {dist['name']}",
            reason=f"WSL Linux distro registered (remove safely via `wsl --unregister {dist['name']}`)",
            confidence="high",
            risk="high",
            requires_elevation=False,
            size_bytes=dist["size_bytes"],
            size_estimated=dist["size_estimated"],
            matched_targets=m,
            active_paths=active_paths,
        ))

  history_layers = frozenset({
      "execution_trace_userassist", "compat_store", "compat_persisted",
      "shell_muicache", "feature_usage", "execution_trace_pca",
      "execution_trace_bam", "execution_trace_prefetch", "crash_wer",
      "app_association_toast",
  })
  risk_rank = {"low": 1, "medium": 2, "high": 3}
  conf_rank = {"high": 0, "medium": 1, "low": 2}
  findings.sort(key=lambda f: (
      f["protected"],
      f["layer"] in history_layers,
      conf_rank.get(f["confidence"], 1),
      risk_rank.get(f["risk"], 2),
      -f["size_bytes"],
      f["layer"],
  ))

  summary = summarize_findings(findings)
  capped, cap_meta = cap_findings(findings, limit)

  sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
  du = shutil.disk_usage(sys_drive)
  product_status = _evaluate_snapshotted_products(extra_uninstall_entries)
  result: dict[str, Any] = {
      "os": "windows",
      "mode": mode,
      "targets": targets,
      "bundle_ids": extra_bundle_ids or [],
      "install_locations": extra_install_locations or [],
      "service_names": sorted(extra_service_names.keys()) if extra_service_names else [],
      "task_paths": sorted(extra_task_paths.keys()) if extra_task_paths else [],
      "service_targets": dict(extra_service_names or {}),
      "task_targets": dict(extra_task_paths or {}),
      "uninstall_entries": list(extra_uninstall_entries or []),
      "user_context": _windows_user_context(),
      "warnings": warnings,
      "probe_status": probe_status,
      "system": {
          "drive": sys_drive,
          "disk_volume": sys_drive,
          "free_bytes": du.free,
          "free_human": format_bytes(du.free),
          "used_bytes": du.used,
          "used_human": format_bytes(du.used),
          "total_bytes": du.total,
          "recycle_bin_items": ps_data.get("recycleBinCount", -1),
          "recycle_bin_bytes": ps_data.get("recycleBinBytes", 0),
          "pending_reboot": _check_pending_reboot(),
          "installed_desktop_apps_count": len(apps),
      },
      "summary": summary,
      "pagination": cap_meta,
      "findings": capped,
  }
  if product_status:
    result["product_status"] = product_status
  return result


def run_windows_bloat_scan(limit: int, user_home: Path | None = None) -> dict[str, Any]:
  """Measures major Windows developer caches, WSL/Docker disks, driver extract dirs, and temp bloat."""
  user_prof = str(user_home) if user_home else os.environ.get("USERPROFILE", "")
  local_app = os.path.join(user_prof, "AppData", "Local") if user_home else os.environ.get("LOCALAPPDATA", "")
  roaming = os.path.join(user_prof, "AppData", "Roaming") if user_home else os.environ.get("APPDATA", "")
  prog_data = os.environ.get("ProgramData", r"C:\ProgramData")
  win_dir = os.environ.get("SystemRoot", r"C:\Windows")
  sys_drive = os.environ.get("SystemDrive", "C:") + "\\"

  # (label, path, requires_elevation, layer, risk, kind, custom_reason)
  candidates: list[tuple[str, str, bool, str, str, str, str]] = [
      ("pip cache", os.path.join(local_app, "pip", "Cache"), False, "dev_cache", "low", "dir", ""),
      ("uv cache", os.path.join(local_app, "uv", "cache"), False, "dev_cache", "low", "dir", ""),
      ("npm cache", os.path.join(local_app, "npm-cache"), False, "dev_cache", "low", "dir", ""),
      ("npm roaming cache", os.path.join(roaming, "npm-cache"), False, "dev_cache", "low", "dir", ""),
      ("pnpm store", os.path.join(local_app, "pnpm", "store"), False, "dev_cache", "low", "dir", ""),
      ("yarn cache", os.path.join(local_app, "Yarn", "Cache"), False, "dev_cache", "low", "dir", ""),
      ("bun cache", os.path.join(user_prof, ".bun", "install", "cache"), False, "dev_cache", "low", "dir", ""),
      ("cargo registry cache", os.path.join(user_prof, ".cargo", "registry", "cache"), False, "dev_cache", "low", "dir", ""),
      ("go module cache", os.path.join(user_prof, "go", "pkg", "mod", "cache"), False, "dev_cache", "low", "dir", ""),
      ("nuget packages", os.path.join(user_prof, ".nuget", "packages"), False, "dev_cache", "low", "dir", ""),
      ("gradle caches", os.path.join(user_prof, ".gradle", "caches"), False, "dev_cache", "low", "dir", ""),
      ("maven repository (advisory — may contain local mvn install JARs)", os.path.join(user_prof, ".m2", "repository"), False, "dev_cache", "high", "advisory", "Maven local repository may contain locally-built (`mvn install`) artifacts not hosted on remote repos; prune via `mvn dependency:purge-local-repository` or inspect manually"),
      ("Playwright browsers", os.path.join(local_app, "ms-playwright"), False, "dev_cache", "low", "dir", ""),
      ("Docker Desktop data", os.path.join(local_app, "Docker"), False, "vm_container", "high", "dir", ""),
      ("VS Code CachedExtensionVSIXs", os.path.join(roaming, "Code", "CachedExtensionVSIXs"), False, "ide_cache", "low", "dir", ""),
      ("VS Code Cache", os.path.join(roaming, "Code", "Cache"), False, "ide_cache", "low", "dir", ""),
      ("DirectX Shader Cache", os.path.join(local_app, "D3DSCache"), False, "os_temp", "low", "dir", ""),
      ("User Temp", os.path.join(local_app, "Temp") if user_home else os.environ.get("TEMP", os.path.join(local_app, "Temp")), False, "os_temp", "low", "dir", ""),
      ("User CrashDumps", os.path.join(local_app, "CrashDumps"), False, "crash_wer", "low", "dir", ""),
  ]
  if not user_home:
    candidates.extend([
        ("WER ReportArchive (System)", os.path.join(prog_data, "Microsoft", "Windows", "WER", "ReportArchive"), True, "crash_wer", "low", "dir", ""),
        ("Windows Temp", os.path.join(win_dir, "Temp"), True, "os_temp", "low", "dir", ""),
        ("Windows Update Download Cache", os.path.join(win_dir, "SoftwareDistribution", "Download"), True, "os_temp", "high", "dir", ""),
        ("Delivery Optimization Cache", os.path.join(win_dir, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization", "Cache"), True, "os_temp", "low", "dir", ""),
        ("ProgramData Package Cache", os.path.join(prog_data, "Package Cache"), True, "package_cache", "high", "advisory", ""),
        ("NVIDIA Driver Extract Folder", os.path.join(sys_drive, "NVIDIA"), True, "driver_extract", "low", "dir", ""),
        ("AMD Driver Extract Folder", os.path.join(sys_drive, "AMD"), True, "driver_extract", "low", "dir", ""),
        ("Intel Driver Extract Folder", os.path.join(sys_drive, "Intel"), True, "driver_extract", "low", "dir", ""),
        ("HP SWSetup Extract Folder", os.path.join(sys_drive, "SWSetup"), True, "driver_extract", "low", "dir", ""),
    ])

  # JetBrains safety: expose only documented regenerable cache subdirs (caches/index)
  # as selectable ide_cache; keep LocalHistory and parent JetBrains system dirs advisory-only!
  jb_root = os.path.join(local_app, "JetBrains")
  if jb_root and os.path.isdir(jb_root):
    jb_has_safe_child = False
    try:
      with os.scandir(jb_root) as prod_entries:
        for pe in prod_entries:
          if not pe.is_dir(follow_symlinks=False) or is_reparse_or_symlink(pe.path):
            continue
          for safe_sub in ("caches", "index", "tmp"):
            sub_p = os.path.join(pe.path, safe_sub)
            if os.path.isdir(sub_p) and not is_reparse_or_symlink(sub_p):
              jb_has_safe_child = True
              candidates.append((f"JetBrains {pe.name} ({safe_sub})", sub_p, False, "ide_cache", "low", "dir", ""))
    except OSError:
      pass
    if not jb_has_safe_child:
      candidates.append(("JetBrains System Data (advisory — may contain LocalHistory)", jb_root, False, "ide_cache", "high", "advisory", "JetBrains system directory may contain LocalHistory (uncommitted edit recovery); clean caches inside IDE via File > Invalidate Caches"))

  items: list[dict[str, Any]] = []
  for label, path, elev, layer, risk, kind, custom_reason in candidates:
    if not path or not os.path.exists(path):
      continue
    sz, est = measure_path_size_info(path)
    if sz <= 0:
      continue
    reason = custom_reason or f"Reclaimable cache, extract folder, or VM storage ({format_bytes(sz)}{'+' if est else ''})"
    items.append(make_finding(
        os_name="windows",
        layer=layer,
        kind=kind,
        location=path,
        name=label,
        reason=reason,
        confidence="high",
        risk=risk,
        requires_elevation=elev,
        size_bytes=sz,
        size_estimated=est,
    ))

  # Add WSL distro virtual disks safely from registry (no wsl.exe spawn).
  if not user_home:
    for dist in _collect_wsl_distros_from_registry():
      if dist["size_bytes"] > 0:
        items.append(make_finding(
            os_name="windows",
            layer="vm_container",
            kind="advisory",
            location=dist["base_path"],
            name=f"WSL Distro Disk: {dist['name']}",
            reason=f"WSL Linux virtual disk ({format_bytes(dist['size_bytes'])}); unregister via `wsl --unregister {dist['name']}` if unused",
            confidence="high",
            risk="high",
            requires_elevation=False,
            size_bytes=dist["size_bytes"],
            size_estimated=dist["size_estimated"],
        ))

  items.sort(key=lambda x: -x["size_bytes"])
  summary = summarize_findings(items)
  capped, cap_meta = cap_findings(items, limit)
  du = shutil.disk_usage(str(user_home) if user_home and user_home.exists() else sys_drive)
  return {
      "os": "windows",
      "mode": "bloat",
      "warnings": [],
      "probe_status": {"wsl_registry": "ok" if not user_home else "skipped"},
      "system": {
          "disk_volume": sys_drive,
          "free_bytes": du.free,
          "free_human": format_bytes(du.free),
      },
      "summary": summary,
      "pagination": cap_meta,
      "findings": capped,
  }


def _read_winget_configured_roots(local_app: str) -> tuple[str, str]:
  """Reads optional WinGet portablePackageUserRoot / portablePackageMachineRoot from settings.json."""
  if not local_app:
    return "", ""
  settings_p = os.path.join(
      local_app,
      "Packages",
      "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe",
      "LocalState",
      "settings.json",
  )
  if not os.path.isfile(settings_p):
    return "", ""
  try:
    with open(settings_p, "r", encoding="utf-8", errors="replace") as fh:
      raw = fh.read()
    # Strip // single-line JSONC comments safely (only outside quotes is ideal; tolerate standard WinGet settings).
    cleaned = re.sub(r"(?m)^\s*//.*$", "", raw)
    data = json.loads(cleaned)
    if not isinstance(data, dict):
      return "", ""
    ib = data.get("installBehavior")
    if not isinstance(ib, dict):
      return "", ""
    u_root = expand_win_path(str(ib.get("portablePackageUserRoot", "") or ""))
    m_root = expand_win_path(str(ib.get("portablePackageMachineRoot", "") or ""))
    return u_root, m_root
  except (OSError, json.JSONDecodeError, TypeError, ValueError):
    return "", ""


def _collect_windows_pkg_manager_inventory(
    user_prof: str,
    local_app: str,
    prog_data: str,
) -> list[dict[str, Any]]:
  """Read-only discovery of Scoop (user/global/SCOOP env), WinGet portable (configured roots), and Chocolatey."""
  rows: list[dict[str, Any]] = []
  seen_locs: set[str] = set()

  # 1. Scoop apps — respect SCOOP / SCOOP_GLOBAL env vars plus defaults (current_user & machine)
  scoop_roots: list[tuple[str, str]] = []
  env_scoop = expand_win_path(os.environ.get("SCOOP", ""))
  if env_scoop:
    scoop_roots.append((env_scoop, "current_user"))
  if user_prof:
    scoop_roots.append((os.path.join(user_prof, "scoop"), "current_user"))
  env_scoop_global = expand_win_path(os.environ.get("SCOOP_GLOBAL", ""))
  if env_scoop_global:
    scoop_roots.append((env_scoop_global, "machine"))
  if prog_data:
    scoop_roots.append((os.path.join(prog_data, "scoop"), "machine"))

  seen_scoop_roots: set[str] = set()
  for s_root, scope in scoop_roots:
    if not s_root:
      continue
    s_apps = os.path.join(s_root, "apps")
    rk = os.path.normcase(os.path.normpath(s_apps))
    if rk in seen_scoop_roots or not os.path.isdir(s_apps):
      continue
    seen_scoop_roots.add(rk)
    s_persist_base = os.path.join(s_root, "persist")
    try:
      with os.scandir(s_apps) as entries:
        for e in entries:
          if not e.is_dir(follow_symlinks=False) or e.name.lower() == "scoop":
            continue
          nk = os.path.normcase(os.path.normpath(e.path))
          if nk in seen_locs:
            continue
          seen_locs.add(nk)
          cur = os.path.join(e.path, "current")
          manifest_p = os.path.join(cur, "manifest.json")
          ver = ""
          if os.path.isfile(manifest_p):
            try:
              with open(manifest_p, "r", encoding="utf-8", errors="replace") as fh:
                md = json.load(fh)
              if isinstance(md, dict):
                ver = str(md.get("version", "") or "")
            except (OSError, json.JSONDecodeError):
              pass
          sz, est = measure_path_size_info(e.path)
          persist_dir = os.path.join(s_persist_base, e.name)
          flag_g = " -g" if scope == "machine" else ""
          rows.append({
              "type": "scoop",
              "package_manager": "scoop",
              "scope": scope,
              "name": e.name,
              "publisher": "",
              "version": ver,
              "install_date": "",
              "size_bytes": sz,
              "size_human": format_bytes(sz) + ("+" if est else ""),
              "install_location": e.path,
              "persist_path": persist_dir if os.path.isdir(persist_dir) else "",
              "uninstall_string": f"scoop uninstall{flag_g} {e.name}",
              "quiet_uninstall_string": f"scoop uninstall{flag_g} {e.name}",
              "registry_key": "",
          })
    except OSError:
      pass

  # 2. WinGet portable packages — configured portablePackageUserRoot / portablePackageMachineRoot + default
  wg_user_cfg, wg_mach_cfg = _read_winget_configured_roots(local_app)
  winget_roots: list[tuple[str, str]] = []
  if wg_user_cfg:
    winget_roots.append((wg_user_cfg, "current_user"))
  if local_app:
    winget_roots.append((os.path.join(local_app, "Microsoft", "WinGet", "Packages"), "current_user"))
  if wg_mach_cfg:
    winget_roots.append((wg_mach_cfg, "machine"))
  pf64 = os.environ.get("ProgramFiles", r"C:\Program Files")
  if pf64:
    winget_roots.append((os.path.join(pf64, "WinGet", "Packages"), "machine"))

  seen_wg_roots: set[str] = set()
  for wg_root, scope in winget_roots:
    if not wg_root:
      continue
    rk = os.path.normcase(os.path.normpath(wg_root))
    if rk in seen_wg_roots or not os.path.isdir(wg_root):
      continue
    seen_wg_roots.add(rk)
    try:
      with os.scandir(wg_root) as entries:
        for e in entries:
          if not e.is_dir(follow_symlinks=False):
            continue
          nk = os.path.normcase(os.path.normpath(e.path))
          if nk in seen_locs:
            continue
          seen_locs.add(nk)
          sz, est = measure_path_size_info(e.path)
          pkg_id = e.name.split("_", 1)[0]
          rows.append({
              "type": "winget_portable",
              "package_manager": "winget",
              "scope": scope,
              "name": pkg_id or e.name,
              "publisher": "",
              "version": "",
              "install_date": "",
              "size_bytes": sz,
              "size_human": format_bytes(sz) + ("+" if est else ""),
              "install_location": e.path,
              "uninstall_string": f"winget uninstall --id {pkg_id}" if pkg_id else "",
              "quiet_uninstall_string": "",
              "registry_key": "",
          })
    except OSError:
      pass

  # 3. Chocolatey packages — respect ChocolateyInstall env var + %ProgramData%\chocolatey
  choco_roots: list[str] = []
  env_choco = expand_win_path(os.environ.get("ChocolateyInstall", ""))
  if env_choco:
    choco_roots.append(os.path.join(env_choco, "lib"))
  if prog_data:
    choco_roots.append(os.path.join(prog_data, "chocolatey", "lib"))

  seen_choco_roots: set[str] = set()
  for choco_lib in choco_roots:
    if not choco_lib:
      continue
    rk = os.path.normcase(os.path.normpath(choco_lib))
    if rk in seen_choco_roots or not os.path.isdir(choco_lib):
      continue
    seen_choco_roots.add(rk)
    try:
      with os.scandir(choco_lib) as entries:
        for e in entries:
          if not e.is_dir(follow_symlinks=False) or e.name.lower() == "chocolatey":
            continue
          nk = os.path.normcase(os.path.normpath(e.path))
          if nk in seen_locs:
            continue
          seen_locs.add(nk)
          sz, est = measure_path_size_info(e.path)
          rows.append({
              "type": "chocolatey",
              "package_manager": "chocolatey",
              "scope": "machine",
              "name": e.name,
              "publisher": "",
              "version": "",
              "install_date": "",
              "size_bytes": sz,
              "size_human": format_bytes(sz) + ("+" if est else ""),
              "install_location": e.path,
              "uninstall_string": f"choco uninstall {e.name}",
              "quiet_uninstall_string": f"choco uninstall {e.name} -y",
              "registry_key": "",
          })
    except OSError:
      pass
  return rows


def run_windows_inventory(
    limit: int,
    user_home: Path | None = None,
    prog_data_override: Path | None = None,
    live_system_probes: bool = True,
) -> dict[str, Any]:
  """Returns installed desktop (msi vs desktop_installer), Store (current_user), Scoop, WinGet portable, and Chocolatey apps."""
  warnings: list[dict[str, str]] = []
  probe_status: dict[str, str] = {}
  ps_data = _run_batched_ps(warnings, probe_status) if live_system_probes else {}
  apps = _collect_installed_apps() if live_system_probes else []

  user_prof = str(user_home) if user_home else os.environ.get("USERPROFILE", "")
  local_app = os.path.join(user_prof, "AppData", "Local") if user_home else os.environ.get("LOCALAPPDATA", "")
  prog_data = str(prog_data_override) if prog_data_override else os.environ.get("ProgramData", r"C:\ProgramData")

  rows: list[dict[str, Any]] = []
  for a in apps:
    rows.append({
        "type": "desktop",
        "package_manager": a.get("package_manager", "desktop_installer"),
        "scope": "machine" if a["hive"] == "HKLM" else "current_user",
        "name": a["display_name"],
        "publisher": a["publisher"],
        "version": a["version"],
        "install_date": a["install_date"],
        "size_bytes": a["estimated_size_bytes"],
        "size_human": format_bytes(a["estimated_size_bytes"]),
        "install_location": a["install_location"],
        "uninstall_string": a["uninstall_string"],
        "quiet_uninstall_string": a["quiet_uninstall_string"],
        "product_code": a.get("product_code", ""),
        "registry_key": f"{a['hive']}\\{a['key']}",
        "registry_view": a.get("registry_view", ""),
    })
  for x in ps_data.get("appx", []) or []:
    rows.append({
        "type": "appx_msix",
        "package_manager": "msix",
        "scope": x.get("scope", "current_user"),
        "name": x.get("name", ""),
        "publisher": x.get("publisher", ""),
        "version": x.get("version", ""),
        "install_date": "",
        "size_bytes": 0,
        "size_human": "n/a",
        "install_location": x.get("installLocation", ""),
        "uninstall_string": f"Remove-AppxPackage '{x.get('packageFullName', '')}'",
        "quiet_uninstall_string": "",
        "registry_key": x.get("packageFullName", ""),
    })
  rows.extend(_collect_windows_pkg_manager_inventory(user_prof, local_app, prog_data))

  rows.sort(key=lambda r: (-int(r["size_bytes"] or 0), r["name"].lower()))
  total = len(rows)
  capped = rows[:limit] if limit > 0 and total > limit else rows
  sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
  du = shutil.disk_usage(str(user_home) if user_home and user_home.exists() else sys_drive)
  return {
      "os": "windows",
      "mode": "inventory",
      "user_context": _windows_user_context(),
      "warnings": warnings,
      "probe_status": probe_status,
      "system": {
          "disk_volume": sys_drive,
          "free_bytes": du.free,
          "free_human": format_bytes(du.free),
      },
      "pagination": {
          "total_items": total,
          "returned_items": len(capped),
          "truncated": len(capped) < total,
      },
      "apps": capped,
  }


def run_windows_snapshot(target: str) -> dict[str, Any]:
  """Captures exact footprint of an installed Windows app before running its native uninstaller."""
  warnings: list[dict[str, str]] = []
  probe_status: dict[str, str] = {}
  matcher = TargetMatcher([target])
  apps = _collect_installed_apps()
  ps_data = _run_batched_ps(warnings, probe_status)

  matched_apps = [
      a for a in apps
      if matcher.match(a["display_name"], a["publisher"], a["install_location"], a["subkey"])
  ]
  matched_appx = [
      x for x in (ps_data.get("appx", []) or [])
      if matcher.match(x.get("name", ""), x.get("packageFullName", ""), x.get("publisher", ""))
  ]
  matched_services = [
      {"name": f["name"], "location": f["location"], "target_path": f["target_path"]}
      for f in _scan_services(matcher, set())
  ]
  matched_tasks = [
      {"name": f["name"], "location": f["location"], "target_path": f["target_path"]}
      for f in _scan_scheduled_tasks(ps_data, matcher, set())
  ]

  discovered_tokens: list[str] = [target]
  install_paths: list[str] = []
  for app in matched_apps:
    dname = app["display_name"]
    if dname and dname not in discovered_tokens:
      discovered_tokens.append(dname)
    # Never dump umbrella publishers ("Microsoft Corporation", "Google LLC") into hunt tokens!
    pub_tok = clean_publisher_token(app["publisher"])
    if pub_tok and pub_tok not in discovered_tokens:
      discovered_tokens.append(pub_tok)
    if app["install_location"]:
      canon_loc = canonicalize_os_path_str(expand_win_path(app["install_location"]), "windows")
      if canon_loc and canon_loc not in install_paths:
        install_paths.append(canon_loc)

  return {
      "os": "windows",
      "mode": "snapshot",
      "target": target,
      "user_context": _windows_user_context(),
      "warnings": warnings,
      "probe_status": probe_status,
      "matched_uninstall_entries": matched_apps,
      "matched_appx_packages": matched_appx,
      "matched_services": matched_services,
      "matched_scheduled_tasks": matched_tasks,
      "discovered_tokens": discovered_tokens,
      "install_locations": install_paths,
      "bundle_ids": [],
  }
