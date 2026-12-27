"""Shared data structures, matching helpers, safety guardrails, and IO utilities."""

from __future__ import annotations

import ctypes
import hashlib
import json
import ntpath
import os
import posixpath
import re
import stat
import time
from pathlib import Path
from typing import Any

GENERIC_STOP_WORDS = frozenset({
    "a", "ag", "an", "and", "app", "application", "applications", "apps", "agent",
    "base", "bin", "bundle", "bv", "cache", "caches", "cli", "client", "cloud",
    "co", "common", "com", "company", "config", "container", "containers", "core",
    "corp", "corporation", "daemon", "data", "desktop", "dev", "driver", "drivers",
    "edition", "editor", "engine", "enterprise", "enterprises", "exe", "ext",
    "extension", "extensions", "file", "files", "for", "foundation", "framework",
    "frameworks", "free", "game", "games", "global", "gmbh", "group", "gui",
    "helper", "helpers", "holding", "holdings", "home", "host", "hub", "inc", "install",
    "installer", "interactive", "international", "kit", "lab", "labs", "launcher",
    "lib", "library", "limited", "lite", "llc", "local", "log", "logs", "ltd",
    "mac", "macos", "manager", "microsoft", "net", "open", "org", "pack",
    "package", "packages", "pkg", "platform", "player", "plugin", "plugins",
    "plus", "preferences", "prefs", "pro", "program", "programs", "project",
    "pty", "runtime", "sa", "sdk", "server", "service", "services", "setup",
    "shared", "shell", "software", "solution", "solutions", "source", "srl",
    "standard", "state", "studio", "studios", "support", "sys", "system",
    "systems", "tech", "technologies", "technology", "temp", "tmp", "the", "tool",
    "tools", "tray", "uninstall", "uninstaller", "update", "updater", "user",
    "users", "util", "utilities", "utility", "viewer", "web", "win", "win32",
    "win64", "windows", "x64", "x86", "apple",
})

# Multi-product vendors that must never be added as broad standalone hunt tokens by `snapshot`.
UMBRELLA_PUBLISHERS = frozenset({
    "microsoft", "google", "apple", "adobe", "intel", "amd", "nvidia", "oracle",
    "meta", "amazon", "jetbrains", "valve", "asus", "lenovo", "hp", "dell",
    "realtek", "broadcom", "qualcomm", "mozilla", "ibm", "cisco", "vmware",
})

SENSITIVE_DIR_NAMES = frozenset({
    ".ssh",
    ".gnupg",
    ".gpg",
    ".gemini",
    ".claude",
    ".codex",
    ".aws",
    ".azure",
    ".kube",
    ".terraform.d",
    ".1password",
    ".password-store",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    "keychains",
})

# Cloud sync roots protected only under personal profile / CloudStorage trees (never Registry/AppData leftovers).
CLOUD_SYNC_ROOT_NAMES = frozenset({
    "mobile documents",
    "icloud drive",
    "onedrive",
    "google drive",
    "dropbox",
    "cloudstorage",
})

SENSITIVE_DIR_PAIRS = frozenset({
    (".config", "gcloud"),
    (".config", "gh"),
    (".config", "op"),
    (".config", "1password"),
    (".config", "sops"),
})

BROWSER_PROFILE_SUBPATHS = (
    ("google", "chrome"),
    ("google", "chrome beta"),
    ("google", "chrome canary"),
    ("google", "chrome dev"),
    ("chromium",),
    ("microsoft", "edge"),
    ("microsoft", "edge beta"),
    ("microsoft", "edge dev"),
    ("microsoft", "edge canary"),
    ("microsoft edge",),
    ("bravesoftware", "brave-browser"),
    ("bravesoftware", "brave-browser-beta"),
    ("vivaldi",),
    ("opera software",),
    ("mozilla", "firefox"),
    ("waterfox",),
    ("librewolf",),
    ("zen",),
    ("arc",),
    ("safari",),
)

BROWSER_VENDOR_PARENT_NAMES = frozenset({
    "google",
    "mozilla",
    "bravesoftware",
    "microsoft",
})

REGENERABLE_BROWSER_CACHE_LEAVES = frozenset({
    "cache",
    "code cache",
    "gpucache",
    "shadercache",
    "grshadercache",
    "dawnwebgpucache",
    "dawngraphitecache",
    "cache_data",
})

SECRET_ENV_NAME_RE = re.compile(
    r"(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|PWD|API[_]?KEY|PRIVATE[_]?KEY|"
    r"CREDENTIAL|CREDENTIALS|AUTH|PAT|ACCESS[_]?KEY|BEARER|COOKIE|SESSION|"
    r"SIGNING[_]?KEY|ENCRYPTION[_]?KEY|CONN(?:ECTION)?[_]?STR(?:ING)?|DSN)(?:$|_)",
    re.IGNORECASE,
)

PERSONAL_LIBRARY_SEGMENTS = frozenset({
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "music",
    "movies",
    "videos",
})

BROWSER_STRICT_SENSITIVE_FILENAMES = frozenset({
    "secure preferences",
    "login data",
    "login data for account",
})

BROWSER_SENSITIVE_FILENAMES = BROWSER_STRICT_SENSITIVE_FILENAMES | frozenset({
    "cookies",
    "web data",
    "history",
    "bookmarks",
    "local state",
})

NON_FS_KINDS = frozenset({
    "registry_key",
    "registry_value",
    "service",
    "scheduled_task",
    "firewall_rule",
    "driver_pkg",
    "pkg_receipt",
    "line_entry",
})

ALWAYS_PROTECTED_MACOS_EXACT = frozenset({
    "/",
    "/applications",
    "/library",
    "/library/application support",
    "/library/caches",
    "/library/extensions",
    "/library/frameworks",
    "/library/launchagents",
    "/library/launchdaemons",
    "/library/logs",
    "/library/preferences",
    "/library/privilegedhelpertools",
    "/system",
    "/usr",
    "/usr/local",
    "/usr/local/bin",
    "/opt",
    "/opt/homebrew",
    "/opt/homebrew/bin",
    "/bin",
    "/sbin",
    "/etc",
    "/private/etc",
    "/tmp",
    "/private/tmp",
    "/var",
    "/var/root",
    "/var/db",
    "/private",
    "/private/var",
    "/private/var/root",
    "/private/var/db",
    "/users",
    "/users/shared",
})

# Single source of truth for macOS Library layers and probe->layer observability mapping.
MACOS_LIBRARY_LAYERS = frozenset({
    "app_support", "app_scripts", "app_cache", "sandbox_container",
    "daemon_container", "group_container", "preferences_plist",
    "preferences_byhost", "synced_preferences", "saved_state",
    "http_storage", "webkit_data", "cookies", "app_logs", "crash_reports",
    "browser_plugin", "quicklook_plugin", "pref_pane", "finder_service",
    "spotlight_plugin", "screen_saver", "context_menu_item",
    "system_app_support", "system_cache", "system_crash_reports",
    "system_preferences", "system_framework", "kernel_extension",
    "privileged_helper", "system_spotlight_plugin", "system_quicklook_plugin",
    "system_pref_pane", "system_browser_plugin", "audio_plugin",
    "input_method", "auth_plugin", "startup_item", "users_shared",
})

PROBE_TO_LAYERS: dict[str, set[str]] = {
    "powershell_batch": {
        "broken_shortcut", "orphan_scheduled_task", "firewall_rule", "appx_package",
    },
    "ps_shortcuts": {"broken_shortcut"},
    "ps_scheduled_tasks": {"orphan_scheduled_task"},
    "ps_firewall_rules": {"firewall_rule"},
    "ps_appx_packages": {"appx_package"},
    "ps_running_processes": set(),
    "pnputil_drivers": {"driver_oem_inf"},
    "pca_logs": {"execution_trace_pca"},
    "bam_traces": {"execution_trace_bam"},
    "prefetch": {"execution_trace_prefetch"},
    "defender_exclusions": {"defender_exclusion"},
    "browser_native_host": {"browser_native_host"},
    "full_disk_access": set(MACOS_LIBRARY_LAYERS),
    "crontab": {"cron_entry"},
    "pkgutil": {"pkg_receipt"},
    "sfltool_btm": {"btm_login_item"},
    "btm_login_items": {"btm_login_item"},
    "system_extensions": {"system_extension"},
    "launchctl_list": {"launchd_loaded_job"},
    "launchctl": {"launchd_loaded_job", "launch_agent", "system_launch_agent", "launch_daemon"},
    "launch_agent": {"launch_agent"},
    "system_launch_agent": {"system_launch_agent"},
    "launch_daemon": {"launch_daemon"},
    "disk_scan": {"disk_dev_artifact", "disk_installer_archive", "disk_cache_log", "disk_app_data", "disk_personal_data"},
}

PROTECTED_MACOS_USER_LIB_SUBDIRS = frozenset({
    "library",
    "library/application support",
    "library/application scripts",
    "library/caches",
    "library/containers",
    "library/cookies",
    "library/daemon containers",
    "library/group containers",
    "library/httpstorages",
    "library/launchagents",
    "library/logs",
    "library/logs/diagnosticreports",
    "library/preferences",
    "library/preferences/byhost",
    "library/saved application state",
    "library/syncedpreferences",
    "library/webkit",
})

PROTECTED_WINDOWS_REGISTRY_ROOTS = frozenset({
    "hklm",
    "hkcu",
    "hkcr",
    r"hklm\software",
    r"hklm\software\wow6432node",
    r"hklm\software\classes",
    r"hklm\software\microsoft",
    r"hklm\software\microsoft\windows",
    r"hklm\software\microsoft\windows\currentversion",
    r"hklm\software\microsoft\windows\currentversion\uninstall",
    r"hklm\software\wow6432node\microsoft\windows\currentversion\uninstall",
    r"hklm\software\microsoft\windows\currentversion\run",
    r"hklm\software\microsoft\windows\currentversion\runonce",
    r"hklm\software\microsoft\windows nt",
    r"hklm\software\microsoft\windows nt\currentversion",
    r"hklm\software\policies",
    r"hklm\system",
    r"hklm\system\currentcontrolset",
    r"hklm\system\currentcontrolset\services",
    r"hklm\system\currentcontrolset\control",
    r"hkcu\software",
    r"hkcu\software\classes",
    r"hkcu\software\microsoft",
    r"hkcu\software\microsoft\windows",
    r"hkcu\software\microsoft\windows\currentversion",
    r"hkcu\software\microsoft\windows\currentversion\uninstall",
    r"hkcu\software\microsoft\windows\currentversion\run",
    r"hkcu\software\microsoft\windows\currentversion\runonce",
    r"hkcu\software\policies",
})


def format_bytes(size_bytes: int | float | None) -> str:
  """Formats a byte count into a concise human-readable string."""
  if not size_bytes or size_bytes <= 0:
    return "0 B"
  units = ["B", "KB", "MB", "GB", "TB"]
  value = float(size_bytes)
  idx = 0
  while value >= 1024.0 and idx < len(units) - 1:
    value /= 1024.0
    idx += 1
  if idx == 0:
    return f"{int(value)} B"
  return f"{value:.2f} {units[idx]}"


def is_reparse_or_symlink(path: str | Path) -> bool:
  """Returns True for symlinks or Windows NTFS junctions/reparse points."""
  try:
    p = str(path)
    if os.path.islink(p):
      return True
    st = os.lstat(p)
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse_flag)
  except OSError:
    return False


def is_icloud_dataless_stat(st: os.stat_result) -> bool:
  """Returns True when a POSIX/macOS file is iCloud-evicted (UF_DATALESS) or pure sparse."""
  flags = getattr(st, "st_flags", 0)
  if flags & 0x40000000:  # macOS UF_DATALESS
    return True
  blocks = getattr(st, "st_blocks", None)
  return bool(blocks is not None and blocks == 0 and st.st_size > 0)


def disk_usage_bytes_from_stat(st: os.stat_result) -> int:
  """Returns accurate local disk footprint without inflating sparse/iCloud-dataless files."""
  blocks = getattr(st, "st_blocks", None)
  if blocks is None:
    return int(st.st_size)
  alloc = int(blocks) * 512
  if alloc == 0 and st.st_size > 0:
    return 0
  return min(int(st.st_size), alloc)


def allocated_bytes_from_stat(st: os.stat_result) -> int:
  """Returns physical allocated bytes (st_blocks * 512 on POSIX, st_size on Windows)."""
  blocks = getattr(st, "st_blocks", None)
  if blocks is None:
    return int(st.st_size)
  return int(blocks) * 512


def measure_path_size_info(path: str | Path, max_files: int = 20000) -> tuple[int, bool]:
  """Measures local file/directory disk usage safely (sparse-, iCloud-, symlink-, and hardlink-aware)."""
  try:
    p = str(path)
    if not os.path.lexists(p):
      return 0, False
    if is_reparse_or_symlink(p):
      return 0, False
    if os.path.isfile(p):
      return disk_usage_bytes_from_stat(os.lstat(p)), False
    if not os.path.isdir(p):
      return 0, False
  except OSError:
    return 0, False

  total = 0
  seen_files = 0
  seen_hardlinks: set[tuple[int, int]] = set()
  stack = [str(path)]
  while stack:
    current = stack.pop()
    try:
      with os.scandir(current) as entries:
        for entry in entries:
          try:
            if entry.is_symlink():
              continue
            st = entry.stat(follow_symlinks=False)
            attrs = getattr(st, "st_file_attributes", 0)
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            if attrs & reparse_flag:
              continue
            if entry.is_file(follow_symlinks=False):
              if st.st_nlink > 1 and st.st_ino:
                hl_key = (st.st_dev, st.st_ino)
                if hl_key in seen_hardlinks:
                  seen_files += 1
                  if seen_files >= max_files:
                    return total, True
                  continue
                seen_hardlinks.add(hl_key)
              total += disk_usage_bytes_from_stat(st)
              seen_files += 1
              if seen_files >= max_files:
                return total, True
            elif entry.is_dir(follow_symlinks=False):
              stack.append(entry.path)
          except OSError:
            continue
    except OSError:
      continue
  return total, False


def measure_path_size(path: str | Path, max_files: int = 20000) -> int:
  """Safely measures file or directory size without following symlinks or junctions."""
  size_bytes, _ = measure_path_size_info(path, max_files=max_files)
  return size_bytes


def dir_is_empty(path: str | Path) -> bool:
  """Returns True when path is an existing directory with zero immediate entries."""
  try:
    if not os.path.isdir(path) or is_reparse_or_symlink(path):
      return False
    with os.scandir(path) as it:
      return next(it, None) is None
  except OSError:
    return False


def split_camel_and_segments(text: str) -> list[str]:
  """Splits camelCase, PascalCase, and separator-delimited text into lowercase words."""
  if not text:
    return []
  spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
  spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
  return [tok.lower() for tok in re.findall(r"[a-zA-Z0-9]+", spaced)]


def normalize_slug(text: str) -> str:
  """Reduces text to lowercase alphanumeric characters for fuzzy equivalence."""
  return re.sub(r"[^a-z0-9]+", "", (text or "").lower())


def is_umbrella_publisher(publisher: str) -> bool:
  """Returns True for broad multi-product vendors unsafe as standalone hunt tokens."""
  segs = [s for s in split_camel_and_segments(publisher) if s not in GENERIC_STOP_WORDS]
  if not segs:
    return True
  return all(s in UMBRELLA_PUBLISHERS for s in segs)


def clean_publisher_token(publisher: str) -> str:
  """Strips corporate legal suffixes and rejects umbrella vendors for snapshot tokens."""
  if not publisher or is_umbrella_publisher(publisher):
    return ""
  significant = [s for s in split_camel_and_segments(publisher) if len(s) >= 3 and s not in GENERIC_STOP_WORDS]
  if not significant:
    return ""
  return " ".join(significant)


class TargetMatcher:
  """Matches candidate artifacts against target application names or bundle IDs.

  Avoids CamelCase-splitting single compound product names (e.g. MySQL, VirtualBox,
  PostgreSQL, SumatraPDF) into independent OR-tokens that collide with unrelated
  components like MyASUS, Virtual Pet, SQLite, or Adobe PDF.
  """

  def __init__(self, targets: list[str], extra_bundle_ids: list[str] | None = None):
    self.raw_targets = [t.strip() for t in (targets or []) if t and t.strip()]
    self.phrases: list[tuple[str, str]] = []
    self.slugs: list[tuple[str, str]] = []
    self.single_brand_tokens: list[tuple[str, str]] = []
    self.multi_word_and_groups: list[tuple[str, tuple[str, ...]]] = []
    self.bundle_ids: list[tuple[str, str]] = []

    for target in self.raw_targets:
      lower = target.lower()
      slug = normalize_slug(target)
      if len(lower) >= 2:
        self.phrases.append((target, lower))
      if len(slug) >= 4 and slug not in GENERIC_STOP_WORDS:
        self.slugs.append((target, slug))

      # Split targets ONLY on whitespace/punctuation (never CamelCase inside one word).
      raw_words = [w.lower() for w in re.findall(r"[a-zA-Z0-9]+", target)]
      if len(raw_words) >= 2:
        sig_words = [w for w in raw_words if len(w) >= 3 and w not in GENERIC_STOP_WORDS]
        if len(sig_words) == 1 and len(sig_words[0]) >= 4:
          # never reduce multi-word product ("Google Cloud SDK") to a bare umbrella publisher ("google").
          if sig_words[0] not in UMBRELLA_PUBLISHERS:
            self.single_brand_tokens.append((target, sig_words[0]))
          else:
            fallback_grp = tuple(w for w in raw_words if len(w) >= 3)
            if len(fallback_grp) >= 2:
              self.multi_word_and_groups.append((target, fallback_grp))
        elif len(sig_words) >= 2:
          self.multi_word_and_groups.append((target, tuple(sig_words)))

    for bid in extra_bundle_ids or []:
      clean_bid = (bid or "").strip().lower()
      if len(clean_bid) >= 4:
        self.bundle_ids.append((clean_bid, clean_bid))

  @property
  def is_active(self) -> bool:
    return bool(self.raw_targets or self.bundle_ids)

  def match(self, *candidates: str | None) -> list[str]:
    """Returns matched target labels for one or more candidate strings."""
    if not self.is_active:
      return []
    combined_parts = [c for c in candidates if c]
    if not combined_parts:
      return []
    joined_lower = " | ".join(combined_parts).lower()
    joined_segments: set[str] = set()
    joined_slugs: set[str] = set()
    for part in combined_parts:
      joined_segments.update(split_camel_and_segments(part))
      for token in re.findall(r"[a-zA-Z0-9]+", part):
        tl = token.lower()
        joined_segments.add(tl)
        if len(tl) >= 4:
          joined_slugs.add(tl)
      part_slug = normalize_slug(part)
      if part_slug:
        joined_slugs.add(part_slug)
      leaf = os.path.basename(part.rstrip("\\/"))
      if leaf:
        leaf_slug = normalize_slug(os.path.splitext(leaf)[0])
        if leaf_slug:
          joined_slugs.add(leaf_slug)

    matched: list[str] = []
    seen: set[str] = set()

    def _add(label: str) -> None:
      if label not in seen:
        seen.add(label)
        matched.append(label)

    for label, bid in self.bundle_ids:
      # Strict identifier boundary match so com.example.editor never matches com.example.editorial.
      if re.search(rf"(?<![a-z0-9_-]){re.escape(bid)}(?=$|[^a-z0-9_-])", joined_lower):
        _add(label)

    for label, phrase in self.phrases:
      escaped = re.escape(phrase)
      if re.search(rf"(?<![a-z0-9]){escaped}(?![a-z0-9])", joined_lower):
        _add(label)

    for label, slug in self.slugs:
      for cand_slug in joined_slugs:
        if (
            slug == cand_slug
            or (len(slug) >= 5 and cand_slug.startswith(slug))
            or (len(slug) >= 7 and slug in cand_slug)
        ):
          _add(label)
          break

    for label, tok in self.single_brand_tokens:
      if tok in joined_segments:
        _add(label)
        continue
      if len(tok) >= 5:
        for cand_slug in joined_slugs:
          if cand_slug.startswith(tok) or (len(tok) >= 7 and tok in cand_slug):
            _add(label)
            break

    for label, group in self.multi_word_and_groups:
      if all(w in joined_segments for w in group):
        _add(label)

    return matched

  def match_exact_bundle_id(self, bundle_id: str | None) -> list[str]:
    """Matches an app's CFBundleIdentifier strictly by exact identity (no prefix bleed)."""
    clean = (bundle_id or "").strip().lower()
    if not clean:
      return []
    return [label for label, bid in self.bundle_ids if clean == bid]


def normalize_win_extended_path(raw: str) -> tuple[str, bool]:
  """Normalizes Win32 extended-length (\\\\?\\, \\??\\) paths to standard drive/UNC form."""
  s = str(raw or "").strip()
  if not s:
    return "", False
  low = s.lower()
  if low.startswith("\\\\?\\unc\\"):
    return "\\\\" + s[8:], True
  if low.startswith("\\\\?\\") or low.startswith("\\??\\"):
    inner = s[4:]
    if re.match(r"^[A-Za-z]:", inner):
      return inner, True
    if inner.lower().startswith("unc\\"):
      return "\\\\" + inner[4:], True
    return s, True
  return s, False


_WIN_83_ROOT_MAP = {
    "progra~1": "program files",
    "progra~2": "program files (x86)",
    "window~1": "windows",
}


def _resolve_win_short_path(path: str) -> str:
  """Resolves Windows 8.3 short paths (e.g. JOHNDO~1, PROGRA~1) via GetLongPathNameW + fallback."""
  if "~" not in path:
    return path
  if os.name == "nt":
    try:
      buf_len = ctypes.windll.kernel32.GetLongPathNameW(path, None, 0)  # type: ignore[attr-defined]
      if buf_len > 0:
        buf = ctypes.create_unicode_buffer(buf_len + 1)
        res = ctypes.windll.kernel32.GetLongPathNameW(path, buf, buf_len + 1)  # type: ignore[attr-defined]
        if res > 0 and buf.value:
          return buf.value
    except Exception:
      pass
  # Offline / unit-test deterministic fallback for standard root 8.3 names.
  parts = path.split("\\")
  for idx, seg in enumerate(parts):
    low = seg.lower()
    if low in _WIN_83_ROOT_MAP:
      parts[idx] = _WIN_83_ROOT_MAP[low]
  return "\\".join(parts)


def canonicalize_os_path(raw: str, os_name: str = "") -> tuple[str, bool]:
  """Normalizes extended prefixes, double slashes, dot/dotdot segments, and 8.3 names."""
  s = str(raw or "").strip()
  if not s:
    return "", False
  norm_input, _ = normalize_win_extended_path(s)
  is_win = (
      os_name == "windows"
      or (len(norm_input) >= 2 and norm_input[1] == ":")
      or norm_input.startswith("\\\\")
  )
  if is_win:
    cleaned = norm_input.replace("/", "\\")
    is_unc = cleaned.startswith("\\\\")
    if is_unc:
      # Collapse redundant slashes while preserving leading UNC \\ prefix.
      body = re.sub(r"\\+", "\\\\", cleaned.lstrip("\\"))
      normed = ntpath.normpath("\\\\" + body)
    else:
      cleaned = re.sub(r"\\+", "\\\\", cleaned)
      normed = ntpath.normpath(cleaned)
    normed = _resolve_win_short_path(normed)
    if re.match(r"^[A-Za-z]:\\$", normed):
      return normed[:2], True
    return normed.rstrip("\\"), True

  norm_mac = posixpath.normpath(norm_input)
  return (norm_mac if norm_mac == "/" else norm_mac.rstrip("/")), False


def canonicalize_os_path_str(raw: str, os_name: str = "") -> str:
  """Returns only the canonicalized OS path string, keeping trailing backslash on Windows drive roots."""
  canon, is_win = canonicalize_os_path(raw, os_name)
  if is_win and re.fullmatch(r"[A-Za-z]:", canon):
    return canon + "\\"
  return canon


def is_secret_env_name(name: str) -> bool:
  """Returns True if an environment variable name is likely to hold secrets/tokens."""
  return bool(name and SECRET_ENV_NAME_RE.search(name))


def capture_fs_fingerprint(path: str | Path) -> dict[str, Any] | None:
  """Captures lightweight lstat object identity metadata for TOCTOU verification."""
  try:
    p = str(path)
    if not p or not os.path.lexists(p):
      return None
    st = os.lstat(p)
    return {
        "dev": int(getattr(st, "st_dev", 0)),
        "ino": int(getattr(st, "st_ino", 0)),
        "mtime_ns": int(getattr(st, "st_mtime_ns", 0)),
        "size": int(getattr(st, "st_size", 0)),
        "is_dir": bool(stat.S_ISDIR(st.st_mode)),
        "is_symlink": bool(is_reparse_or_symlink(p)),
        "captured_at_ns": time.time_ns(),
    }
  except OSError:
    return None


def _is_in_browser_profile_tree(segments: list[str]) -> bool:
  """Returns True when path resides in a user-data/profile tree rather than an app binaries install tree."""
  if not segments:
    return False
  # Binary-only install trees (e.g. AppData\Local\Programs\Google\Chrome\Application) are NOT user profiles!
  if "programs" in segments or "application" in segments or "applications" in segments:
    if "user data" not in segments and "profiles" not in segments:
      return False
  return any(
      s in ("appdata", "application support", "caches", "config", ".config", "mozilla")
      for s in segments
  ) or ("user data" in segments) or ("profiles" in segments)


def _is_browser_profile_path(raw_loc: str, segments: list[str], kind: str) -> tuple[bool, str]:
  """Protects browser profile roots, ancestor vendor roots containing profiles, and live profile data."""
  if kind in NON_FS_KINDS or not segments:
    return False, ""
  if "nativemessaginghosts" in segments:
    return False, ""
  leaf = segments[-1]
  if leaf in REGENERABLE_BROWSER_CACHE_LEAVES:
    return False, ""

  in_profile_tree = _is_in_browser_profile_tree(segments)
  if in_profile_tree:
    for sub in BROWSER_PROFILE_SUBPATHS:
      n = len(sub)
      for i in range(len(segments) - n + 1):
        if tuple(segments[i:i + n]) == sub:
          if any(c in segments[i + n:] for c in REGENERABLE_BROWSER_CACHE_LEAVES):
            return False, ""
          return True, f"Browser profile root or user-data directory ({'/'.join(sub)}); manage profiles inside browser UI"

    # Protect vendor parent directory (e.g. AppData\Local\Google or Library/Application Support/Google)
    # when it is directly inside a profile tree and can contain Chrome/Edge/Firefox/Brave user data!
    if leaf in BROWSER_VENDOR_PARENT_NAMES and len(segments) >= 2 and segments[-2] in ("local", "roaming", "application support"):
      return True, f"Shared browser vendor root ({leaf}) may contain active browser profiles; target specific non-browser subfolders"

  # On-disk check: directory directly or 1-level-down contains Chromium User Data or Firefox profiles.ini.
  try:
    if os.path.isdir(raw_loc) and not is_reparse_or_symlink(raw_loc):
      profile_probes = (
          ("User Data", "Local State"),
          ("User Data", "Default", "Bookmarks"),
          ("User Data", "Default", "Login Data"),
          ("Default", "Bookmarks"),
          ("Default", "Login Data"),
          ("Local State",),
          ("profiles.ini",),
          ("Chrome", "User Data"),
          ("Edge", "User Data"),
          ("Brave-Browser", "User Data"),
          ("Firefox", "profiles.ini"),
          ("Firefox", "Profiles"),
      )
      for probe in profile_probes:
        if os.path.lexists(os.path.join(raw_loc, *probe)):
          return True, f"Directory contains live browser profile data ({'/'.join(probe)})"
  except OSError:
    pass
  return False, ""


def _is_cloud_sync_personal_path(segments: list[str], is_win_path: bool, kind: str) -> tuple[bool, str]:
  """Protects personal cloud-sync folders (~/Dropbox, ~/OneDrive, ~/Library/CloudStorage) without blocking app leftovers."""
  if kind in NON_FS_KINDS or not segments:
    return False, ""
  # Never treat Program Files, ProgramData, AppData, or ~/Library/{Caches,Logs,Preferences,LaunchAgents} as personal sync roots.
  non_sync_parents = {"program files", "program files (x86)", "programdata", "appdata", "caches", "logs", "preferences", "launchagents", "saved application state"}
  if any(s in non_sync_parents for s in segments):
    return False, ""
  for idx, seg in enumerate(segments):
    if seg in CLOUD_SYNC_ROOT_NAMES:
      if seg in ("mobile documents", "cloudstorage"):
        return True, f"Personal cloud-sync directory ({seg})"
      # Windows: <drive>:\users\<user>\OneDrive or Dropbox; macOS: /users/<user>/Dropbox
      if is_win_path and len(segments) >= 4 and re.match(r"^[a-z]:$", segments[0]) and segments[1] == "users" and idx == 3:
        return True, f"Personal cloud-sync root ({seg})"
      if not is_win_path and len(segments) >= 3 and segments[0] == "users" and idx == 2:
        return True, f"Personal cloud-sync root ({seg})"
  return False, ""


def _windows_protected_roots(extra_drive: str = "") -> tuple[set[str], set[str]]:
  """Computes exact and prefix-protected Windows system roots across any drive letter."""
  drives = {"c:"}
  sys_drive = os.environ.get("SystemDrive", "C:").strip().rstrip("\\").lower()
  if re.match(r"^[a-z]:$", sys_drive):
    drives.add(sys_drive)
  if extra_drive and re.match(r"^[a-z]:$", extra_drive.lower()):
    drives.add(extra_drive.lower())

  exact: set[str] = set()
  prefixes: set[str] = set()
  for drv in drives:
    exact.update({
        drv,
        f"{drv}\\windows",
        f"{drv}\\windows\\system32",
        f"{drv}\\windows\\syswow64",
        f"{drv}\\windows\\winsxs",
        f"{drv}\\windows\\installer",
        f"{drv}\\program files",
        f"{drv}\\program files (x86)",
        f"{drv}\\program files\\common files",
        f"{drv}\\program files (x86)\\common files",
        f"{drv}\\programdata",
        f"{drv}\\users",
        f"{drv}\\$recycle.bin",
        f"{drv}\\system volume information",
    })
    prefixes.update({
        f"{drv}\\windows\\winsxs",
        f"{drv}\\windows\\system32\\drivers\\etc",
        f"{drv}\\windows\\installer",
        f"{drv}\\program files\\windowsapps",
    })

  user_prof = os.environ.get("USERPROFILE", "").strip().rstrip("\\").lower()
  if user_prof:
    exact.update({
        user_prof,
        f"{user_prof}\\appdata",
        f"{user_prof}\\appdata\\local",
        f"{user_prof}\\appdata\\roaming",
        f"{user_prof}\\appdata\\locallow",
    })
  return exact, prefixes


def _is_registry_root_protected(location: str, kind: str) -> tuple[bool, str]:
  loc_clean = str(location).strip().replace("/", "\\").rstrip("\\").lower()
  if not loc_clean.startswith(("hklm\\", "hkcu\\", "hkcr\\")) and loc_clean not in ("hklm", "hkcu", "hkcr"):
    return False, ""
  # Only block recursive key deletion of protected root keys (registry_value deletes a single named value).
  if kind == "registry_key" and loc_clean in PROTECTED_WINDOWS_REGISTRY_ROOTS:
    return True, f"Core Windows Registry root key ({location})"
  return False, ""


def classify_protection(
    location: str,
    target_path: str = "",
    active_paths: set[str] | None = None,
    os_name: str = "",
    kind: str = "",
) -> tuple[bool, str]:
  """Evaluates fail-closed protection guardrails for files, folders, and registry keys."""
  raw_loc = str(location or "").strip()
  if not raw_loc:
    return False, ""

  reg_prot, reg_reason = _is_registry_root_protected(raw_loc, kind)
  if reg_prot:
    return True, reg_reason

  # Skip filesystem path guardrails for non-filesystem kinds (except active_paths on target_path below).
  is_non_fs = kind in NON_FS_KINDS
  canon_loc, is_win_path = canonicalize_os_path(raw_loc, os_name) if not is_non_fs else (raw_loc, os_name == "windows")

  if not is_non_fs:
    if is_win_path:
      norm_win = canon_loc.lower()
      # Protect ANY Windows drive root (C:\, D:\, E:\, ...) and ANY UNC share root (\\server\share).
      if re.match(r"^[a-z]:$", norm_win):
        return True, f"Windows volume drive root ({norm_win.upper()}\\)"
      if norm_win.startswith("\\\\"):
        unc_parts = [p for p in norm_win.split("\\") if p]
        if len(unc_parts) <= 2:
          return True, f"Windows UNC network share root ({norm_win})"
      drv_match = re.match(r"^([a-z]:)", norm_win)
      win_exact, win_prefixes = _windows_protected_roots(drv_match.group(1) if drv_match else "")
      if norm_win in win_exact:
        return True, "Core Windows OS or user profile root directory"
      for pref in win_prefixes:
        if norm_win == pref or norm_win.startswith(pref + "\\"):
          if pref.endswith("\\installer"):
            return True, "Windows Installer MSI database (never delete raw files from Windows\\Installer)"
          if pref.endswith("\\windowsapps"):
            return True, "AppX/MSIX store root (must use Remove-AppxPackage, never raw file deletion)"
          return True, "Critical Windows OS subsystem path"
      # Structural Windows user-profile root protection across ANY drive & 8.3 short names.
      win_parts = [p for p in norm_win.split("\\") if p]
      if len(win_parts) >= 3 and re.match(r"^[a-z]:$", win_parts[0]) and win_parts[1] == "users":
        if len(win_parts) == 3:
          return True, f"Windows user profile root directory ({canon_loc})"
        rel_win = "\\".join(win_parts[3:])
        if rel_win in ("appdata", "appdata\\local", "appdata\\roaming", "appdata\\locallow"):
          return True, f"Windows user AppData root directory ({canon_loc})"
    else:
      norm_mac = canon_loc.lower() or "/"
      if norm_mac in ALWAYS_PROTECTED_MACOS_EXACT:
        return True, "Core macOS root directory"
      if norm_mac in ("/volumes", "/system/volumes", "/system/volumes/data"):
        return True, "macOS volume mount root"
      mac_parts = [p for p in norm_mac.split("/") if p]
      if len(mac_parts) == 2 and mac_parts[0] == "volumes":
        return True, f"macOS mounted volume root ({canon_loc})"
      if norm_mac.startswith(("/system/", "/usr/bin", "/usr/sbin", "/usr/lib", "/library/apple")):
        return True, "SIP-protected Apple OS path"
      # Protect user home root (~) and ~/Library top-level category roots.
      if len(mac_parts) == 2 and mac_parts[0] == "users":
        return True, "macOS user home root directory"
      if len(mac_parts) >= 3 and mac_parts[0] == "users":
        rel_user = "/".join(mac_parts[2:])
        if rel_user in PROTECTED_MACOS_USER_LIB_SUBDIRS:
          return True, f"macOS user Library root directory (~/{rel_user})"

    # Check sensitive credential folders anywhere in filesystem path segments.
    segments = [s.lower() for s in re.split(r"[\\/]+", canon_loc) if s]
    for seg in segments:
      if seg in SENSITIVE_DIR_NAMES:
        return True, f"Sensitive credential or agent directory ({seg})"
    for i in range(len(segments) - 1):
      if (segments[i], segments[i + 1]) in SENSITIVE_DIR_PAIRS:
        return True, f"Sensitive credential directory ({segments[i]}/{segments[i + 1]})"

    # Protect personal cloud-sync roots without blocking Registry/AppData leftovers.
    cloud_prot, cloud_reason = _is_cloud_sync_personal_path(segments, is_win_path, kind)
    if cloud_prot:
      return True, cloud_reason

    # Never flag top-level personal folders (Desktop, Documents, Downloads...) on any drive.
    if len(segments) >= 3 and segments[-1] in PERSONAL_LIBRARY_SEGMENTS:
      is_win_personal = len(segments) == 4 and bool(re.match(r"^[a-z]:$", segments[0])) and segments[1] == "users"
      is_mac_personal = len(segments) == 3 and segments[0] == "users"
      if is_win_personal or is_mac_personal:
        return True, f"Personal user folder root ({segments[-1]})"

    # Protect signed browser state files AND profile roots (scoped away from Registry keys).
    base_lower = os.path.basename(canon_loc.rstrip("\\/")).lower()
    if base_lower in BROWSER_STRICT_SENSITIVE_FILENAMES:
      return True, f"Signed browser profile database ({base_lower}); remove extensions inside browser UI"
    if base_lower in BROWSER_SENSITIVE_FILENAMES and _is_in_browser_profile_tree(segments):
      return True, f"Browser profile database ({base_lower}); manage inside browser UI"
    browser_prot, browser_reason = _is_browser_profile_path(canon_loc, segments, kind)
    if browser_prot:
      return True, browser_reason

  # Active process shield: protect exact binary AND any parent directory containing a running binary.
  if active_paths:
    sep = "\\" if is_win_path else "/"
    check_list = [target_path] if is_non_fs else [canon_loc, target_path]
    for check in check_list:
      if not check:
        continue
      c_canon, _ = canonicalize_os_path(check, os_name)
      c_norm = c_canon.lower()
      if not c_norm:
        continue
      for ap in active_paths:
        ap_canon, _ = canonicalize_os_path(ap, os_name)
        ap_norm = ap_canon.lower()
        if c_norm == ap_norm or ap_norm.startswith(c_norm + sep):
          return True, f"Path contains or belongs to a currently running process ({ap})"

  return False, ""


def make_finding(
    *,
    os_name: str,
    layer: str,
    kind: str,
    location: str,
    name: str,
    reason: str,
    confidence: str = "medium",
    risk: str = "medium",
    requires_elevation: bool = False,
    target_path: str = "",
    size_bytes: int = 0,
    size_estimated: bool = False,
    matched_targets: list[str] | None = None,
    active_paths: set[str] | None = None,
    registry_view: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
  """Builds a normalized finding dictionary with deterministic ID and safety flags."""
  raw_key = f"{os_name}|{layer}|{kind}|{location}|{name}"
  if registry_view:
    raw_key += f"|view={registry_view}"
  digest = hashlib.sha1(raw_key.encode("utf-8", "replace")).hexdigest()[:8]
  prefix = "win" if os_name == "windows" else "mac"
  finding_id = f"{prefix}-{layer}-{digest}"

  protected, prot_reason = classify_protection(
      location=location,
      target_path=target_path,
      active_paths=active_paths,
      os_name=os_name,
      kind=kind,
  )

  item: dict[str, Any] = {
      "id": finding_id,
      "os": os_name,
      "layer": layer,
      "kind": kind,
      "location": location,
      "name": name,
      "target_path": target_path,
      "reason": reason,
      "confidence": confidence,
      "risk": risk,
      "requires_elevation": requires_elevation,
      "size_bytes": int(size_bytes or 0),
      "size_human": format_bytes(size_bytes) + ("+" if size_estimated else ""),
      "size_estimated": bool(size_estimated),
      "protected": protected,
      "protection_reason": prot_reason,
      "matched_targets": matched_targets or [],
  }
  if registry_view:
    item["registry_view"] = registry_view
  if kind in ("file", "dir"):
    fp = capture_fs_fingerprint(location)
    if fp is not None:
      item["fs_fingerprint"] = fp
  if extra:
    item["extra"] = extra
  return item


def cap_findings(
    findings: list[dict[str, Any]],
    limit: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
  """Applies an explicit result cap while preserving full summary metadata."""
  total = len(findings)
  if limit <= 0 or total <= limit:
    return findings, {
        "total_findings": total,
        "returned_findings": total,
        "truncated": False,
        "omitted_count": 0,
    }
  return findings[:limit], {
      "total_findings": total,
      "returned_findings": limit,
      "truncated": True,
      "omitted_count": total - limit,
  }


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
  """Aggregates counts and separates actionable reclaimable bytes from advisory bytes."""
  by_layer: dict[str, int] = {}
  by_risk: dict[str, int] = {"low": 0, "medium": 0, "high": 0}
  by_confidence: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
  total_bytes = 0
  advisory_bytes = 0
  any_estimated = False
  advisory_estimated = False
  protected_count = 0
  advisory_count = 0
  elevation_count = 0

  for f in findings:
    layer = f["layer"]
    by_layer[layer] = by_layer.get(layer, 0) + 1
    r = f.get("risk", "medium")
    by_risk[r] = by_risk.get(r, 0) + 1
    c = f.get("confidence", "medium")
    by_confidence[c] = by_confidence.get(c, 0) + 1
    sz = int(f.get("size_bytes") or 0)
    if f.get("protected"):
      protected_count += 1
    elif f.get("kind") == "advisory":
      advisory_count += 1
      advisory_bytes += sz
      if f.get("size_estimated"):
        advisory_estimated = True
    else:
      total_bytes += sz
      if f.get("size_estimated"):
        any_estimated = True
    if f.get("requires_elevation"):
      elevation_count += 1

  return {
      "by_layer": dict(sorted(by_layer.items(), key=lambda kv: (-kv[1], kv[0]))),
      "by_risk": by_risk,
      "by_confidence": by_confidence,
      "reclaimable_bytes": total_bytes,
      "reclaimable_human": format_bytes(total_bytes) + ("+" if any_estimated else ""),
      "reclaimable_estimated": any_estimated,
      "advisory_bytes": advisory_bytes,
      "advisory_human": format_bytes(advisory_bytes) + ("+" if advisory_estimated else ""),
      "advisory_count": advisory_count,
      "protected_count": protected_count,
      "requires_elevation_count": elevation_count,
  }


def write_json_output(data: dict[str, Any], output_path: str) -> Path:
  """Writes formatted UTF-8 JSON to disk, creating parent directories if needed."""
  out = Path(output_path).expanduser().resolve()
  out.parent.mkdir(parents=True, exist_ok=True)
  with out.open("w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2, ensure_ascii=False)
  return out


def load_json_input(input_path: str) -> dict[str, Any]:
  """Loads a JSON report file safely."""
  inp = Path(input_path).expanduser().resolve()
  if not inp.is_file():
    raise FileNotFoundError(f"Input JSON file not found: {inp}")
  with inp.open("r", encoding="utf-8", errors="replace") as fh:
    return json.load(fh)
