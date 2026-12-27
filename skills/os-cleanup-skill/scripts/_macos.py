"""macOS 16-layer deep audit, trace hunter, inventory, snapshot, and dev bloat scanner."""

from __future__ import annotations

import json
import os
import plistlib
import re
import shlex
import shutil
import stat
import subprocess
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

try:
  import pwd  # type: ignore[import-not-found]
except ImportError:
  pwd = None

from _common import (
    GENERIC_STOP_WORDS,
    UMBRELLA_PUBLISHERS,
    TargetMatcher,
    canonicalize_os_path_str,
    cap_findings,
    capture_fs_fingerprint,
    dir_is_empty,
    format_bytes,
    make_finding,
    measure_path_size,
    measure_path_size_info,
    normalize_slug,
    split_camel_and_segments,
    summarize_findings,
)

APPLE_SYSTEM_PREFIXES = (
    "com.apple.",
    "group.com.apple.",
    "systemgroup.com.apple.",
    "group.is.workflow.",
)

MAC_CORE_ALLOWLIST = frozenset({
    "apple", "application scripts", "askpermission", "assistant", "assistants",
    "audiomidisetup", "autosave information", "baseband", "caches", "calendars",
    "callservices", "cloudkit", "colors", "components", "compositions",
    "containers", "cookies", "coredata", "crashreporter", "daemon containers",
    "databases", "diagnosticlogs", "dictionaries", "fam", "familycircled",
    "favorites", "fontcollections", "fonts", "group containers", "homeenergyd",
    "homekit", "httpstorages", "identityservices", "input methods", "installers",
    "intelligenceflow", "internet plug-ins", "keyboard layouts", "keychains",
    "launchagents", "logs", "mail", "mas", "messages", "metadata",
    "mobile documents", "mozilla", "passkit", "personalizationportrait",
    "preferences", "printers", "privacypreservingmeasurement", "proapps",
    "quicklook", "receipts", "retired", "safari", "saved application state",
    "sc info", "screen savers", "scripts", "services", "sharing",
    "sirittsservice", "sounds", "spelling", "spotlight", "stagedextensions",
    "suggestions", "syncedpreferences", "syncservices", "vst", "webkit",
    "workflow", "xsan",
})

_UUID_DIR_RE = re.compile(r"^[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$")

WRAPPER_BINS = frozenset({
    "/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/env", "/usr/bin/open",
})


def _is_apple_identifier(name: str) -> bool:
  low = (name or "").lower().strip()
  return low == "com.apple" or any(low.startswith(pref) for pref in APPLE_SYSTEM_PREFIXES)


def _strip_byhost_and_plist(filename: str) -> str:
  """Strips .plist and macOS ByHost hardware UUID suffix from preference names."""
  stem = filename[:-6] if filename.lower().endswith(".plist") else filename
  stem = re.sub(r"\.[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$", "", stem)
  stem = re.sub(r"\.[0-9A-Fa-f]{12}$", "", stem)
  return stem


def _strip_group_team_prefix(name: str) -> str:
  """Strips Apple 10-char Team ID prefix from Group Containers (e.g., UBF8T346G9.com.foo)."""
  m = re.match(r"^[A-Z0-9]{10}\.(.+)$", name)
  return m.group(1) if m else name


def _is_reverse_dns(name: str) -> bool:
  clean = name
  if clean.lower().endswith(".savedstate"):
    clean = clean[:-11]
  elif clean.lower().endswith(".plist"):
    clean = _strip_byhost_and_plist(clean)
  clean = _strip_group_team_prefix(clean)
  return bool(re.match(r"^[a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+$", clean))


def read_plist_checked(path: str | Path) -> tuple[dict[str, Any], bool]:
  """Reads XML/binary macOS .plist safely and reports (data, permission_denied)."""
  try:
    with open(path, "rb") as fh:
      data = plistlib.load(fh)
    return (data if isinstance(data, dict) else {}), False
  except PermissionError:
    return {}, True
  except Exception:
    return {}, False


def read_plist_safe(path: str | Path) -> dict[str, Any]:
  """Reads XML or binary macOS .plist safely using Python stdlib plistlib."""
  data, _ = read_plist_checked(path)
  return data


_CRON_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")
_CRON_MACROS = frozenset({"@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly"})


def parse_crontab_line_command(line: str) -> str:
  """Extracts only a directly verifiable absolute binary path from a crontab entry."""
  st = (line or "").strip()
  if not st or st.startswith("#") or _CRON_ENV_RE.match(st):
    return ""

  parts = st.split(None, 1)
  if not parts:
    return ""
  if parts[0].lower() in _CRON_MACROS:
    cmd_part = parts[1].strip() if len(parts) > 1 else ""
  else:
    fields = st.split(None, 5)
    if len(fields) < 6:
      return ""
    cmd_part = fields[5].strip()

  if not cmd_part:
    return ""
  try:
    tokens = shlex.split(cmd_part)
  except ValueError:
    tokens = cmd_part.split()

  # Skip leading inline environment assignments (e.g. PATH=... /usr/local/bin/job).
  idx = 0
  while idx < len(tokens) and _CRON_ENV_RE.match(tokens[idx]):
    idx += 1
  if idx >= len(tokens):
    return ""

  exe = tokens[idx]
  if exe in WRAPPER_BINS:
    # Shell wrappers / /usr/bin/env run arbitrary inline shell expressions; leave indeterminate.
    return ""
  if exe.startswith("/") and not exe.startswith("/dev/"):
    return exe
  return ""


_SHELL_META_CHARS = frozenset({"|", "&", ";", "<", ">", "(", ")", "$", "`", "\n", "\r"})


def _resolve_macos_user_home(
    home: Path | None,
    warnings: list[dict[str, str]] | None = None,
) -> tuple[Path, dict[str, Any]]:
  """Resolves real user home safely even when invoked via sudo."""
  if home is not None:
    return home, {"username": "", "home": str(home), "is_root": False}
  geteuid = getattr(os, "geteuid", None)
  is_root = bool(geteuid and geteuid() == 0)
  sudo_user = os.environ.get("SUDO_USER", "").strip()
  resolved_home = Path.home()
  username = os.environ.get("USER", "")
  if is_root and sudo_user and sudo_user != "root" and pwd is not None:
    try:
      pw = pwd.getpwnam(sudo_user)
      if pw.pw_dir:
        resolved_home = Path(pw.pw_dir)
        username = sudo_user
        if warnings is not None:
          warnings.append({
              "probe": "user_context",
              "severity": "info",
              "message": f"Running under sudo; scanning user Library under SUDO_USER '{sudo_user}' ({resolved_home}).",
          })
    except KeyError:
      pass
  elif is_root and warnings is not None:
    warnings.append({
        "probe": "user_context",
        "severity": "warning",
        "message": f"Running as root without SUDO_USER; user Library resolves to {resolved_home} instead of a desktop user home.",
    })
  return resolved_home, {"username": username, "home": str(resolved_home), "is_root": is_root}


def _resolve_mount_point(path: Path) -> str:
  """Climbs parents to find the real mount point for accurate volume comparison."""
  try:
    cur = path.resolve() if path.exists() else path
    while cur != cur.parent:
      if os.path.ismount(str(cur)):
        return str(cur)
      cur = cur.parent
    return str(cur)
  except OSError:
    return str(path)


def extract_launchd_executable(plist_data: dict[str, Any]) -> str:
  """Extracts only a directly verifiable executable path from a launchd plist."""
  prog = str(plist_data.get("Program") or "").strip()
  args = plist_data.get("ProgramArguments")
  arg_list = [str(a).strip() for a in args] if isinstance(args, list) else []

  candidate = prog or (arg_list[0] if arg_list else "")
  rest = arg_list[1:] if (not prog and arg_list) else arg_list

  if candidate in ("/bin/sh", "/bin/bash", "/bin/zsh"):
    # Check for -c / -lc / -ic command string flag first.
    for idx, arg in enumerate(rest):
      if re.fullmatch(r"-[a-zA-Z]*c", arg):
        if idx + 1 >= len(rest):
          return ""
        cmd_str = rest[idx + 1]
        if not cmd_str or any(ch in cmd_str for ch in _SHELL_META_CHARS):
          return ""
        try:
          tokens = shlex.split(cmd_str)
        except ValueError:
          return ""
        t_idx = 0
        while t_idx < len(tokens) and (_CRON_ENV_RE.match(tokens[t_idx]) or tokens[t_idx] == "exec"):
          t_idx += 1
        if t_idx >= len(tokens):
          return ""
        first_tok = tokens[t_idx]
        if first_tok.startswith("/") and not first_tok.startswith("/dev/") and first_tok not in WRAPPER_BINS:
          return first_tok
        return ""
    # No -c flag: inspect ONLY the first non-flag script path argument (never trailing config/log args).
    for arg in rest:
      if arg.startswith("-"):
        continue
      if arg.startswith("/") and not arg.startswith("/dev/") and arg not in WRAPPER_BINS:
        return arg
      return ""
    return ""

  if candidate == "/usr/bin/env":
    skip_next = False
    for arg in rest:
      if skip_next:
        skip_next = False
        continue
      if arg in ("-u", "-C", "-S"):
        skip_next = (arg in ("-u", "-C"))
        continue
      if arg.startswith("-") or _CRON_ENV_RE.match(arg):
        continue
      if arg.startswith("/") and not arg.startswith("/dev/") and arg not in WRAPPER_BINS:
        return arg
      return ""
    return ""

  if candidate == "/usr/bin/open":
    i = 0
    while i < len(rest):
      arg = rest[i]
      if arg == "-a" and i + 1 < len(rest):
        app_arg = rest[i + 1]
        if app_arg.startswith("/") and not app_arg.startswith("/dev/"):
          return app_arg
        return ""
      if arg in ("-b", "--args"):
        return ""
      if arg.startswith("-"):
        i += 1
        continue
      if arg.startswith("/") and not arg.startswith("/dev/"):
        return arg
      return ""
    return ""

  if candidate and candidate.startswith("/"):
    return candidate

  # macOS 13+ SMAppService plists may use BundleProgram relative to an app bundle.
  bundle_prog = str(plist_data.get("BundleProgram") or "").strip()
  if bundle_prog.startswith("/"):
    return bundle_prog
  return ""


def _decode_file_url(url_str: str) -> str:
  """Converts a file:///... URL into a normalized POSIX filesystem path."""
  raw = (url_str or "").strip()
  if not raw or raw == "(null)":
    return ""
  if raw.startswith("file://"):
    parsed = urlparse(raw)
    path = unquote(parsed.path or "")
    return path.rstrip("/") if path != "/" else path
  return raw if raw.startswith("/") else ""


def parse_sfltool_dumpbtm(raw_text: str) -> list[dict[str, Any]]:
  """Parses real macOS Ventura/Sonoma/Sequoia `sudo sfltool dumpbtm` output blocks."""
  items: list[dict[str, Any]] = []
  current: dict[str, Any] = {}

  def _flush() -> None:
    if current and (
        current.get("name")
        or current.get("executable_path")
        or current.get("url_path")
        or current.get("identifier")
    ):
      items.append(dict(current))
    current.clear()

  for line in (raw_text or "").splitlines():
    stripped = line.strip()
    if not stripped or stripped.startswith("===="):
      continue
    if re.match(r"^#\d+\b", stripped) or stripped.startswith("Records for UID"):
      _flush()
      continue
    if ":" not in stripped:
      continue
    k, v = stripped.split(":", 1)
    kl = k.strip().lower()
    val = v.strip()
    if val in ("(null)", "null", "none"):
      val = ""

    if kl == "uuid":
      if current.get("uuid"):
        _flush()
      current["uuid"] = val
    elif kl == "name":
      current["name"] = val
    elif kl == "developer name":
      current["developer_name"] = val
    elif kl == "team identifier":
      current["team_identifier"] = val
    elif kl == "type":
      current["type"] = val
    elif kl == "disposition":
      current["disposition"] = val
    elif kl == "identifier":
      current["identifier"] = val
      # Extract quoted bundle ID inside designated requirement strings when present.
      req_m = re.search(r'identifier\s+"([^"]+)"', val)
      if req_m and not current.get("bundle_identifier"):
        current["bundle_identifier"] = req_m.group(1)
      elif not current.get("bundle_identifier") and _is_reverse_dns(val):
        current["bundle_identifier"] = val
    elif kl == "bundle identifier":
      current["bundle_identifier"] = val
    elif kl == "assoc. bundle ids":
      cleaned = val.strip("[]")
      bids = [b.strip().strip('"').strip("'") for b in cleaned.split(",") if b.strip()]
      current["assoc_bundle_ids"] = bids
      if bids and not current.get("bundle_identifier"):
        current["bundle_identifier"] = bids[0]
    elif kl == "parent identifier":
      current["parent_identifier"] = val
    elif kl == "executable path":
      current["executable_path"] = val
    elif kl == "url":
      current["url"] = val
      url_path = _decode_file_url(val)
      if url_path:
        current["url_path"] = url_path

  _flush()
  return items


def parse_systemextensionsctl_list(raw_text: str) -> list[dict[str, str]]:
  """Parses `systemextensionsctl list` lines into structured third-party extensions."""
  exts: list[dict[str, str]] = []
  for line in (raw_text or "").splitlines():
    stripped = line.strip()
    if not stripped or stripped.startswith(("---", "enabled", "*")) and "\t" not in line:
      continue
    # Typical format: "*\t*\tTEAMID\tcom.vendor.ext (1.0/1)\tExt Name\t[activated enabled]"
    m = re.search(r"([A-Z0-9]{10})\s+([a-zA-Z0-9.-]+\.[a-zA-Z0-9.-]+)\s+\(([^)]+)\)\s+(.+?)\s+\[([^\]]+)\]$", stripped)
    if m:
      exts.append({
          "team_id": m.group(1),
          "bundle_id": m.group(2),
          "version": m.group(3),
          "name": m.group(4).strip(),
          "state": m.group(5).strip(),
      })
  return exts


def _extract_app_groups_from_plist(data: dict[str, Any]) -> list[str]:
  groups: list[str] = []
  for key in ("com.apple.security.application-groups", "AppGroups"):
    val = data.get(key)
    if isinstance(val, list):
      for g in val:
        if isinstance(g, str) and g.strip():
          groups.append(g.strip())
  ent = data.get("Entitlements")
  if isinstance(ent, dict):
    val = ent.get("com.apple.security.application-groups")
    if isinstance(val, list):
      for g in val:
        if isinstance(g, str) and g.strip():
          groups.append(g.strip())
  return groups


def _collect_app_groups_for_bundle(
    app_dir: Path,
    info: dict[str, Any],
    live_codesign: bool = False,
    codesign_deadline: float | None = None,
    budget_hit: list[bool] | None = None,
) -> list[str]:
  """Collects declared macOS App Group IDs from Info.plist, provisioning profiles, PlugIns, or bounded codesign."""
  found: list[str] = []
  seen: set[str] = set()

  def _add(gid: str) -> None:
    low = gid.strip().lower()
    if low and low not in seen:
      seen.add(low)
      found.append(gid.strip())

  for g in _extract_app_groups_from_plist(info):
    _add(g)

  # Check embedded provisioning profile or entitlements plists inside bundle and PlugIns/*.appex.
  contents_dirs = [app_dir / "Contents"]
  appex_dirs: list[Path] = []
  plugins_dir = app_dir / "Contents" / "PlugIns"
  if plugins_dir.is_dir():
    try:
      with os.scandir(plugins_dir) as pe:
        for entry in pe:
          if entry.is_dir(follow_symlinks=False) and entry.name.endswith(".appex"):
            ap = Path(entry.path)
            appex_dirs.append(ap)
            contents_dirs.append(ap / "Contents")
    except OSError:
      pass

  for cdir in contents_dirs:
    for rel in ("Info.plist", "Resources/entitlements.plist", "entitlements.plist"):
      p = cdir / rel
      if p.is_file():
        for g in _extract_app_groups_from_plist(read_plist_safe(p)):
          _add(g)
    prov = cdir / "embedded.provisionprofile"
    if prov.is_file():
      try:
        raw = prov.read_bytes()
        s_idx = raw.find(b"<?xml")
        e_idx = raw.find(b"</plist>")
        if s_idx != -1 and e_idx != -1 and e_idx > s_idx:
          pdata = plistlib.loads(raw[s_idx:e_idx + 8])
          if isinstance(pdata, dict):
            for g in _extract_app_groups_from_plist(pdata):
              _add(g)
      except Exception:
        pass

  # Skip /System/Applications and com.apple.* for codesign, and enforce overall time budget.
  bid = str(info.get("CFBundleIdentifier") or "").strip()
  app_posix = str(app_dir).replace("\\", "/")
  skip_cs = _is_apple_identifier(bid) or "/System/Applications/" in app_posix or app_posix.startswith("/System/")
  if live_codesign and not skip_cs and shutil.which("codesign"):
    for cs_target in [app_dir] + appex_dirs:
      if codesign_deadline is not None and time.monotonic() >= codesign_deadline:
        if budget_hit is not None:
          budget_hit[0] = True
        break
      try:
        proc = subprocess.run(
            ["codesign", "-d", "--entitlements", ":-", str(cs_target)],
            capture_output=True,
            timeout=2,
        )
        if proc.returncode == 0 and proc.stdout:
          raw_out = proc.stdout
          s_idx = raw_out.find(b"<?xml")
          if s_idx != -1:
            edata = plistlib.loads(raw_out[s_idx:])
            if isinstance(edata, dict):
              for g in _extract_app_groups_from_plist(edata):
                _add(g)
      except Exception:
        pass
  return found


def _collect_installed_bundles(
    fs_root: Path,
    home: Path,
    live_codesign: bool = False,
    warnings: list[dict[str, str]] | None = None,
    probe_status: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
  """Scans standard macOS Applications folders for .app Info.plist & App Group metadata."""
  app_roots = [
      fs_root / "Applications",
      fs_root / "System" / "Applications",
      fs_root / "System" / "Applications" / "Utilities",
      home / "Applications",
      fs_root / "Library" / "Application Support" / "Microsoft" / "MAU2.0",
  ]
  bundles: list[dict[str, Any]] = []
  seen_paths: set[str] = set()
  codesign_deadline = (time.monotonic() + 10.0) if live_codesign else None
  budget_hit = [False]

  def _inspect_app(app_dir: Path) -> None:
    resolved = str(app_dir)
    if resolved in seen_paths or not app_dir.name.endswith(".app"):
      return
    seen_paths.add(resolved)
    info = read_plist_safe(app_dir / "Contents" / "Info.plist")
    bid = str(info.get("CFBundleIdentifier") or "").strip()
    bname = str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or app_dir.stem).strip()
    bexec = str(info.get("CFBundleExecutable") or "").strip()
    bver = str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "").strip()
    app_groups = _collect_app_groups_for_bundle(
        app_dir,
        info,
        live_codesign=live_codesign,
        codesign_deadline=codesign_deadline,
        budget_hit=budget_hit,
    )
    # Also collect nested embedded helper/login-item/extension bundle IDs so active embedded helpers
    # are never falsely flagged as orphans in audit mode.
    embedded_bundle_ids: list[str] = []
    for rel_sub in ("SharedSupport", "Helpers", "Library/LoginItems", "PlugIns"):
      sub_dir = app_dir / "Contents" / rel_sub
      if not sub_dir.is_dir():
        continue
      try:
        with os.scandir(sub_dir) as se:
          for entry in se:
            if not entry.is_dir(follow_symlinks=False):
              continue
            if not entry.name.endswith((".app", ".appex", ".xpc")):
              continue
            sub_info = read_plist_safe(Path(entry.path) / "Contents" / "Info.plist")
            sub_bid = str(sub_info.get("CFBundleIdentifier") or "").strip()
            if sub_bid and sub_bid not in embedded_bundle_ids:
              embedded_bundle_ids.append(sub_bid)
      except OSError:
        pass
    bundles.append({
        "bundle_id": bid,
        "name": bname,
        "app_stem": app_dir.stem,
        "executable": bexec,
        "version": bver,
        "path": resolved,
        "app_groups": app_groups,
        "embedded_bundle_ids": embedded_bundle_ids,
    })

  for root in app_roots:
    if not root.is_dir():
      continue
    try:
      with os.scandir(root) as entries:
        for entry in entries:
          p = Path(entry.path)
          if entry.name.endswith(".app") and entry.is_dir(follow_symlinks=False):
            _inspect_app(p)
          elif entry.is_dir(follow_symlinks=False) and not entry.is_symlink():
            try:
              with os.scandir(entry.path) as sub_entries:
                for sub in sub_entries:
                  if sub.name.endswith(".app") and sub.is_dir(follow_symlinks=False):
                    _inspect_app(Path(sub.path))
            except OSError:
              pass
    except OSError:
      continue

  if live_codesign and probe_status is not None:
    if budget_hit[0]:
      probe_status["codesign_app_groups"] = "partial_timeout"
      if warnings is not None:
        warnings.append({
            "probe": "codesign_app_groups",
            "severity": "warning",
            "message": "codesign entitlement inspection hit its 10s budget; Group Containers will be treated conservatively as advisory.",
        })
    else:
      probe_status["codesign_app_groups"] = "ok"
  return bundles


def _build_group_owners(bundles: list[dict[str, Any]]) -> dict[str, list[dict[str, str]]]:
  """Maps lowercase App Group IDs (raw and team-prefix-stripped) to declaring installed bundles."""
  owners: dict[str, list[dict[str, str]]] = {}
  for b in bundles:
    meta = {
        "name": str(b.get("name") or b.get("app_stem") or ""),
        "bundle_id": str(b.get("bundle_id") or "").lower(),
        "path": str(b.get("path") or ""),
    }
    for grp in b.get("app_groups", []) or []:
      g_raw = str(grp).strip().lower()
      g_stripped = _strip_group_team_prefix(str(grp).strip()).lower()
      for k in {g_raw, g_stripped}:
        if k:
          owners.setdefault(k, []).append(meta)
  return owners


def _collect_homebrew_names(fs_root: Path) -> tuple[set[str], set[str]]:
  """Fast filesystem read of Homebrew Cellar formulae and Caskroom casks (zero Ruby startup)."""
  formulae: set[str] = set()
  casks: set[str] = set()
  for cellar in (fs_root / "opt" / "homebrew" / "Cellar", fs_root / "usr" / "local" / "Cellar"):
    if cellar.is_dir():
      try:
        with os.scandir(cellar) as entries:
          for e in entries:
            if e.is_dir(follow_symlinks=False):
              formulae.add(normalize_slug(e.name))
      except OSError:
        pass
  for cask_dir in (fs_root / "opt" / "homebrew" / "Caskroom", fs_root / "usr" / "local" / "Caskroom"):
    if cask_dir.is_dir():
      try:
        with os.scandir(cask_dir) as entries:
          for e in entries:
            if e.is_dir(follow_symlinks=False):
              casks.add(normalize_slug(e.name))
      except OSError:
        pass
  return formulae, casks


def _collect_running_paths() -> tuple[set[str], set[str]]:
  """Collects active macOS process paths and command stems via `ps`."""
  paths: set[str] = set()
  stems: set[str] = set()
  try:
    proc = subprocess.run(
        ["ps", "-axo", "comm="],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
    )
    if proc.returncode == 0:
      for ln in proc.stdout.splitlines():
        p = ln.strip()
        if not p:
          continue
        paths.add(os.path.normpath(p).lower())
        stem = normalize_slug(os.path.basename(p))
        if len(stem) >= 3 and stem not in GENERIC_STOP_WORDS:
          stems.add(stem)
  except (OSError, subprocess.SubprocessError):
    pass
  return paths, stems


def _build_installed_baseline(
    bundles: list[dict[str, str]],
    running_stems: set[str],
    homebrew_formulae: set[str],
) -> tuple[set[str], set[str], set[str]]:
  installed_ids: set[str] = set()
  installed_tokens: set[str] = set()
  short_exact_stems: set[str] = set()

  # Put 3-char Homebrew formulae & running stems (mpv, vim, git, bun, zig) into short_exact_stems.
  for tok in set(running_stems) | set(homebrew_formulae):
    if not tok or tok in GENERIC_STOP_WORDS:
      continue
    if len(tok) >= 4:
      installed_tokens.add(tok)
    elif len(tok) == 3:
      short_exact_stems.add(tok)

  for b in bundles:
    for grp in b.get("app_groups", []) or []:
      g_low = str(grp).strip().lower()
      if g_low:
        installed_ids.add(g_low)
        stripped_g = _strip_group_team_prefix(str(grp).strip()).lower()
        if stripped_g:
          installed_ids.add(stripped_g)
    for e_bid in b.get("embedded_bundle_ids", []) or []:
      e_low = str(e_bid).strip().lower()
      if e_low:
        installed_ids.add(e_low)
        # Also register 3-segment family prefix (e.g. com.openai.sky from com.openai.sky.dive).
        e_parts = [p for p in e_low.split(".") if p]
        if len(e_parts) >= 3:
          installed_ids.add(".".join(e_parts[:3]))
    bid = b["bundle_id"].lower()
    if bid:
      installed_ids.add(bid)
      parts = [normalize_slug(p) for p in bid.split(".") if p]
      for idx, pnorm in enumerate(parts):
        if len(pnorm) >= 4 and pnorm not in GENERIC_STOP_WORDS:
          installed_tokens.add(pnorm)
        elif len(pnorm) == 3 and idx == len(parts) - 1 and pnorm not in GENERIC_STOP_WORDS:
          short_exact_stems.add(pnorm)
    for field in (b["name"], b["app_stem"], b["executable"]):
      s = normalize_slug(field)
      if len(s) >= 4 and s not in GENERIC_STOP_WORDS:
        installed_tokens.add(s)
      elif len(s) == 3 and s not in GENERIC_STOP_WORDS:
        short_exact_stems.add(s)
      for seg in split_camel_and_segments(field):
        if len(seg) >= 4 and seg not in GENERIC_STOP_WORDS:
          installed_tokens.add(seg)
  return installed_ids, installed_tokens, short_exact_stems


def _matches_installed_bundle(
    candidate_id_or_name: str,
    installed_ids: set[str],
    installed_tokens: set[str],
    short_exact_stems: set[str] | None = None,
) -> bool:
  """Returns True when an identifier/name belongs to an installed .app, helper, or Homebrew CLI."""
  clean = _strip_group_team_prefix(_strip_byhost_and_plist(candidate_id_or_name))
  if clean.lower().endswith(".savedstate"):
    clean = clean[:-11]
  low = clean.lower()
  if low in installed_ids:
    return True
  for bid in installed_ids:
    if low.startswith(bid + ".") or bid.startswith(low + "."):
      return True
  parts = [normalize_slug(p) for p in low.split(".") if p]
  short_set = short_exact_stems or set()
  for seg in reversed(parts[-2:] if len(parts) >= 2 else parts):
    if seg in GENERIC_STOP_WORDS:
      continue
    if len(seg) >= 4 and seg in installed_tokens:
      return True
    if len(seg) == 3 and seg in short_set:
      return True
  slug = normalize_slug(clean)
  if len(slug) >= 4 and slug in installed_tokens:
    return True
  return bool(len(slug) == 3 and slug in short_set)


def _scan_launchd_dirs(
    dirs: list[tuple[Path, str, bool]],
    matcher: TargetMatcher | None,
    installed_ids: set[str],
    installed_tokens: set[str],
    short_exact_stems: set[str],
    active_paths: set[str],
    warnings: list[dict[str, str]],
) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  for folder, layer, elev in dirs:
    if not folder.is_dir():
      continue
    try:
      with os.scandir(folder) as entries:
        for entry in entries:
          if not entry.name.endswith(".plist") or entry.is_dir(follow_symlinks=False):
            continue
          if not matcher and _is_apple_identifier(entry.name):
            continue
          pdata = read_plist_safe(entry.path)
          label = str(pdata.get("Label") or Path(entry.name).stem).strip()
          assoc = pdata.get("AssociatedBundleIdentifiers") or []
          if isinstance(assoc, str):
            assoc = [assoc]
          assoc_list = [str(x) for x in assoc] if isinstance(assoc, list) else []
          assoc_str = " ".join(assoc_list)
          exe = extract_launchd_executable(pdata)
          bundle_prog = str(pdata.get("BundleProgram") or "").strip()

          # Detect broken explicit binary OR broken BundleProgram whose AssociatedBundleIdentifiers are all missing.
          broken = bool(exe and not os.path.lexists(exe))
          if not broken and bundle_prog and assoc_list:
            if not any(_matches_installed_bundle(a, installed_ids, installed_tokens, short_exact_stems) for a in assoc_list):
              broken = True

          matched = matcher.match(entry.name, label, assoc_str, exe, bundle_prog) if matcher else []

          if matcher and matched:
            findings.append(make_finding(
                os_name="darwin",
                layer=layer,
                kind="file",
                location=entry.path,
                name=label,
                target_path=exe or bundle_prog,
                reason=f"Launchd plist matches target ({exe or bundle_prog or label})",
                confidence="high" if broken else "medium",
                risk="high" if elev else "medium",
                requires_elevation=elev,
                size_bytes=measure_path_size(entry.path),
                matched_targets=matched,
                active_paths=active_paths,
            ))
          elif not matcher and broken:
            if any(_matches_installed_bundle(a, installed_ids, installed_tokens, short_exact_stems) for a in assoc_list):
              continue
            findings.append(make_finding(
                os_name="darwin",
                layer=layer,
                kind="file",
                location=entry.path,
                name=label,
                target_path=exe or bundle_prog,
                reason=f"Orphaned launchd plist points to missing executable/bundle: {exe or bundle_prog}",
                confidence="high",
                risk="high" if elev else "medium",
                requires_elevation=elev,
                size_bytes=measure_path_size(entry.path),
                active_paths=active_paths,
            ))
    except PermissionError:
      warnings.append({"probe": layer, "severity": "warning", "message": f"Permission denied reading {folder}."})
    except OSError:
      continue
  return findings


def _scan_library_matrix(
    home: Path,
    fs_root: Path,
    matcher: TargetMatcher | None,
    installed_ids: set[str],
    installed_tokens: set[str],
    short_exact_stems: set[str],
    active_paths: set[str],
    warnings: list[dict[str, str]],
    probe_status: dict[str, str],
    group_owners: dict[str, list[dict[str, str]]] | None = None,
    target_bundle_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
  """Scans macOS ~/Library and /Library leftover directories (including depth-2 vendor dirs)."""
  findings: list[dict[str, Any]] = []
  fda_denied: list[str] = []
  u_lib = home / "Library"
  s_lib = fs_root / "Library"
  grp_owners = group_owners or {}
  t_bids = {b.lower() for b in (target_bundle_ids or set()) if b}
  codesign_incomplete = probe_status.get("codesign_app_groups") in ("partial_timeout", "failed")

  def _lookup_group_owners(entry_name: str) -> list[dict[str, str]]:
    raw_k = entry_name.strip().lower()
    str_k = _strip_group_team_prefix(entry_name.strip()).lower()
    seen_p: set[str] = set()
    res: list[dict[str, str]] = []
    for k in (raw_k, str_k):
      for meta in grp_owners.get(k, []):
        pk = meta.get("path") or meta.get("bundle_id") or meta.get("name", "")
        if pk not in seen_p:
          seen_p.add(pk)
          res.append(meta)
    return res

  # (path, layer, requires_elevation, default_risk, audit_reverse_dns_orphans, allow_depth2_hunt)
  locations: list[tuple[Path, str, bool, str, bool, bool]] = [
      (u_lib / "Application Support", "app_support", False, "medium", True, True),
      (u_lib / "Application Scripts", "app_scripts", False, "medium", True, False),
      (u_lib / "Caches", "app_cache", False, "low", True, True),
      (u_lib / "Containers", "sandbox_container", False, "medium", True, False),
      (u_lib / "Daemon Containers", "daemon_container", False, "medium", True, False),
      (u_lib / "Group Containers", "group_container", False, "medium", True, False),
      (u_lib / "Preferences", "preferences_plist", False, "medium", True, False),
      (u_lib / "Preferences" / "ByHost", "preferences_byhost", False, "low", True, False),
      (u_lib / "SyncedPreferences", "synced_preferences", False, "medium", True, False),
      (u_lib / "Saved Application State", "saved_state", False, "low", True, False),
      (u_lib / "HTTPStorages", "http_storage", False, "low", True, False),
      (u_lib / "WebKit", "webkit_data", False, "low", True, False),
      (u_lib / "Cookies", "cookies", False, "low", True, False),
      (u_lib / "Logs", "app_logs", False, "low", False, True),
      (u_lib / "Logs" / "DiagnosticReports", "crash_reports", False, "low", False, False),
      (u_lib / "Internet Plug-Ins", "browser_plugin", False, "medium", False, False),
      (u_lib / "QuickLook", "quicklook_plugin", False, "low", False, False),
      (u_lib / "PreferencePanes", "pref_pane", False, "medium", False, False),
      (u_lib / "Services", "finder_service", False, "low", False, False),
      (u_lib / "Spotlight", "spotlight_plugin", False, "low", False, False),
      (u_lib / "Screen Savers", "screen_saver", False, "low", False, False),
      (u_lib / "Contextual Menu Items", "context_menu_item", False, "low", False, False),
      (s_lib / "Application Support", "system_app_support", True, "high", False, True),
      (s_lib / "Caches", "system_cache", True, "low", False, True),
      (s_lib / "Logs" / "DiagnosticReports", "system_crash_reports", True, "low", False, False),
      (s_lib / "Preferences", "system_preferences", True, "high", False, False),
      (s_lib / "Frameworks", "system_framework", True, "high", False, False),
      (s_lib / "Extensions", "kernel_extension", True, "high", False, False),
      (s_lib / "PrivilegedHelperTools", "privileged_helper", True, "high", True, False),
      (s_lib / "Spotlight", "system_spotlight_plugin", True, "medium", False, False),
      (s_lib / "QuickLook", "system_quicklook_plugin", True, "medium", False, False),
      (s_lib / "PreferencePanes", "system_pref_pane", True, "medium", False, False),
      (s_lib / "Internet Plug-Ins", "system_browser_plugin", True, "medium", False, False),
      (s_lib / "Audio" / "Plug-Ins", "audio_plugin", True, "medium", False, True),
      (s_lib / "Input Methods", "input_method", True, "high", False, False),
      (s_lib / "Security" / "SecurityAgentPlugins", "auth_plugin", True, "high", False, False),
      (s_lib / "StartupItems", "startup_item", True, "high", False, False),
      (fs_root / "Users" / "Shared", "users_shared", True, "medium", False, False),
  ]

  for folder, layer, elev, risk, audit_rdns, allow_d2 in locations:
    if not folder.is_dir():
      continue
    try:
      with os.scandir(folder) as entries:
        for entry in entries:
          if entry.name.startswith("."):
            continue
          if not matcher and (_is_apple_identifier(entry.name) or entry.name.lower() in MAC_CORE_ALLOWLIST):
            continue
          # Skip transient Unix domain sockets (e.g., *.sock) in general audit.
          if not matcher:
            if entry.name.lower().endswith(".sock"):
              continue
            try:
              if stat.S_ISSOCK(entry.stat(follow_symlinks=False).st_mode):
                continue
            except OSError:
              pass

          extra_meta: dict[str, Any] = {}
          candidate_id = entry.name
          if layer in ("sandbox_container", "daemon_container") and entry.is_dir(follow_symlinks=False):
            meta_p = Path(entry.path) / ".com.apple.containermanagerd.metadata.plist"
            meta, meta_denied = read_plist_checked(meta_p)
            if meta_denied:
              fda_denied.append(str(meta_p))
            if meta.get("MCMMetadataIdentifier"):
              candidate_id = str(meta["MCMMetadataIdentifier"])
              extra_meta["container_bundle_id"] = candidate_id
              if not matcher and _is_apple_identifier(candidate_id):
                continue

          is_kext = (layer == "kernel_extension")

          if matcher:
            # Never pass full OS path (which contains macOS username / Library folder names!) into matcher.match.
            # For umbrella vendor parents when allow_d2 is True, descend into depth-2 instead of deleting the whole vendor dir!
            is_umbrella_parent = allow_d2 and (entry.name.lower() in UMBRELLA_PUBLISHERS or entry.name.lower() in MAC_CORE_ALLOWLIST)
            m = [] if is_umbrella_parent else (
                matcher.match(entry.name, candidate_id) if candidate_id != entry.name else matcher.match(entry.name)
            )
            if m:
              sz, est = measure_path_size_info(entry.path)
              kind_h = "dir" if entry.is_dir(follow_symlinks=False) else "file"
              reason_h = f"Leftover artifact matches target in {folder.name}"
              if is_kext:
                kind_h = "advisory"
                reason_h = f"Kernel extension (.kext) matches target in {folder.name}; unload/remove via vendor uninstaller or `kmutil`, never raw-delete"
              elif layer == "group_container":
                # Shared App Group ownership guard in hunt mode!
                declared_owners = _lookup_group_owners(entry.name)
                other_owners = [
                    o["name"] or o["bundle_id"]
                    for o in declared_owners
                    if not (o["bundle_id"] and (o["bundle_id"] in t_bids or matcher.match_exact_bundle_id(o["bundle_id"])))
                ]
                if other_owners:
                  kind_h = "advisory"
                  extra_meta["shared_app_group_owners"] = sorted(set(other_owners))
                  reason_h = (
                      f"Shared App Group Container '{entry.name}' is still actively declared by installed app(s): "
                      f"{', '.join(sorted(set(other_owners))[:4])}; do NOT auto-delete"
                  )
                elif codesign_incomplete:
                  kind_h = "advisory"
                  reason_h = f"App Group Container '{entry.name}' matches target but codesign ownership scan was incomplete; verify shared apps manually"
              findings.append(make_finding(
                  os_name="darwin",
                  layer=layer,
                  kind=kind_h,
                  location=entry.path,
                  name=entry.name,
                  reason=reason_h,
                  confidence="high" if kind_h != "advisory" else "medium",
                  risk="high" if kind_h == "advisory" else risk,
                  requires_elevation=elev,
                  size_bytes=sz,
                  size_estimated=est,
                  matched_targets=m,
                  active_paths=active_paths,
                  extra=extra_meta or None,
              ))
              continue

            # Depth-2 vendor subfolder hunt (e.g., ~/Library/Application Support/JetBrains/PyCharm).
            if allow_d2 and entry.is_dir(follow_symlinks=False) and not entry.is_symlink():
              try:
                with os.scandir(entry.path) as sub_entries:
                  for sub in sub_entries:
                    if sub.name.startswith("."):
                      continue
                    m2 = matcher.match(sub.name, f"{entry.name}/{sub.name}")
                    if m2:
                      sz, est = measure_path_size_info(sub.path)
                      findings.append(make_finding(
                          os_name="darwin",
                          layer=layer,
                          kind="dir" if sub.is_dir(follow_symlinks=False) else "file",
                          location=sub.path,
                          name=f"{entry.name}/{sub.name}",
                          reason=f"Nested artifact matches target under {folder.name}/{entry.name}",
                          confidence="high",
                          risk=risk,
                          requires_elevation=elev,
                          size_bytes=sz,
                          size_estimated=est,
                          matched_targets=m2,
                          active_paths=active_paths,
                      ))
              except PermissionError:
                fda_denied.append(entry.path)
              except OSError:
                pass
            continue

          # General audit mode:
          # 1. Kernel extensions (.kext) MUST always be advisory — even if empty!
          if is_kext:
            if entry.is_dir(follow_symlinks=False) and dir_is_empty(entry.path):
              findings.append(make_finding(
                  os_name="darwin",
                  layer=layer,
                  kind="advisory",
                  location=entry.path,
                  name=entry.name,
                  reason=f"Empty kernel extension (.kext) directory in {folder.name}; remove only via vendor uninstaller or `kmutil`",
                  confidence="medium",
                  risk="high",
                  requires_elevation=elev,
                  size_bytes=0,
                  active_paths=active_paths,
              ))
            continue

          # 2. Group Containers: check declared App Group owners BEFORE empty-dir check!
          if layer == "group_container":
            declared_owners = _lookup_group_owners(entry.name)
            if declared_owners:
              continue
            if _is_reverse_dns(candidate_id) and not _matches_installed_bundle(candidate_id, installed_ids, installed_tokens, short_exact_stems):
              sz, est = measure_path_size_info(entry.path)
              findings.append(make_finding(
                  os_name="darwin",
                  layer=layer,
                  kind="advisory",
                  location=entry.path,
                  name=entry.name,
                  reason=f"Group Container '{candidate_id}' has no matching installed bundle/App Group entitlement; verify shared extension ownership manually",
                  confidence="medium",
                  risk=risk,
                  requires_elevation=elev,
                  size_bytes=sz,
                  size_estimated=est,
                  active_paths=active_paths,
                  extra=extra_meta or None,
              ))
            continue

          # 3. Empty directories in non-kext, non-group layers:
          # Never flag empty dirs belonging to installed apps, macOS UUID sandbox slots, or normal empty Application Scripts!
          if entry.is_dir(follow_symlinks=False) and dir_is_empty(entry.path):
            if _UUID_DIR_RE.fullmatch(entry.name):
              continue
            if _matches_installed_bundle(candidate_id, installed_ids, installed_tokens, short_exact_stems):
              continue
            if layer == "app_scripts":
              # macOS creates empty Application Scripts/<bundle_id> folders automatically for sandboxed apps;
              # only flag non-Apple reverse-DNS bundle IDs confirmed unmatched to any installed bundle/App Group.
              if _lookup_group_owners(entry.name):
                continue
              if not _is_reverse_dns(candidate_id):
                continue
            findings.append(make_finding(
                os_name="darwin",
                layer=layer,
                kind="dir",
                location=entry.path,
                name=entry.name,
                reason=f"Empty directory left inside {folder.name}",
                confidence="medium",
                risk="low",
                requires_elevation=elev,
                size_bytes=0,
                active_paths=active_paths,
            ))
            continue

          if audit_rdns and _is_reverse_dns(candidate_id):
            if not _matches_installed_bundle(candidate_id, installed_ids, installed_tokens, short_exact_stems):
              sz, est = measure_path_size_info(entry.path)
              findings.append(make_finding(
                  os_name="darwin",
                  layer=layer,
                  kind="dir" if entry.is_dir(follow_symlinks=False) else "file",
                  location=entry.path,
                  name=entry.name,
                  reason=f"Orphaned bundle ID '{candidate_id}' has no matching installed .app or Homebrew package",
                  confidence="high" if layer == "saved_state" else "medium",
                  risk=risk,
                  requires_elevation=elev,
                  size_bytes=sz,
                  size_estimated=est,
                  active_paths=active_paths,
                  extra=extra_meta or None,
              ))
    except PermissionError:
      fda_denied.append(str(folder))
    except OSError:
      continue

  if fda_denied:
    probe_status["full_disk_access"] = "partial"
    warnings.append({
        "probe": "full_disk_access",
        "severity": "warning",
        "message": f"Permission denied on {len(fda_denied)} macOS Library path(s) (e.g., {fda_denied[0]}). Grant Full Disk Access to Terminal/Antigravity for complete inspection.",
    })
  else:
    probe_status["full_disk_access"] = "ok_observed_scope"

  return findings


def _scan_browser_native_hosts_and_policies_mac(
    home: Path,
    fs_root: Path,
    matcher: TargetMatcher | None,
    active_paths: set[str],
    warnings: list[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  host_dirs = [
      (home / "Library" / "Application Support" / "Google" / "Chrome" / "NativeMessagingHosts", False, "Chrome"),
      (fs_root / "Library" / "Google" / "Chrome" / "NativeMessagingHosts", True, "Chrome"),
      (home / "Library" / "Application Support" / "Microsoft Edge" / "NativeMessagingHosts", False, "Edge"),
      (fs_root / "Library" / "Microsoft" / "Edge" / "NativeMessagingHosts", True, "Edge"),
      (home / "Library" / "Application Support" / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts", False, "Brave"),
      (fs_root / "Library" / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts", True, "Brave"),
      (home / "Library" / "Application Support" / "Arc" / "User Data" / "NativeMessagingHosts", False, "Arc"),
      (home / "Library" / "Application Support" / "Mozilla" / "NativeMessagingHosts", False, "Firefox"),
      (fs_root / "Library" / "Application Support" / "Mozilla" / "NativeMessagingHosts", True, "Firefox"),
  ]
  for folder, elev, browser in host_dirs:
    if not folder.is_dir():
      continue
    try:
      with os.scandir(folder) as entries:
        for entry in entries:
          if not entry.name.endswith(".json"):
            continue
          host_bin = ""
          broken = False
          try:
            with open(entry.path, "r", encoding="utf-8", errors="replace") as fh:
              data = json.load(fh)
            if not isinstance(data, dict):
              if warnings is not None:
                warnings.append({
                    "probe": "browser_native_host",
                    "severity": "warning",
                    "message": f"Malformed {browser} NativeMessagingHost manifest (expected JSON object): {entry.path}",
                })
            else:
              path_obj = data.get("path")
              if isinstance(path_obj, str):
                host_bin = path_obj.strip()
                if host_bin and not os.path.lexists(host_bin):
                  broken = True
              elif path_obj is not None and warnings is not None:
                warnings.append({
                    "probe": "browser_native_host",
                    "severity": "warning",
                    "message": f"Malformed {browser} NativeMessagingHost 'path' field in manifest: {entry.path}",
                })
          except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            if warnings is not None:
              warnings.append({
                  "probe": "browser_native_host",
                  "severity": "warning",
                  "message": f"Could not parse {browser} NativeMessagingHost manifest {entry.path}: {exc}",
              })
          matched = matcher.match(entry.name, host_bin) if matcher else []
          if (matcher and matched) or (not matcher and broken):
            findings.append(make_finding(
                os_name="darwin",
                layer="browser_native_host",
                kind="file",
                location=entry.path,
                name=f"{browser}: {entry.name}",
                target_path=host_bin,
                reason=f"{browser} NativeMessagingHost binary missing: {host_bin}" if broken else f"{browser} NativeMessagingHost matches target",
                confidence="high" if broken else "medium",
                risk="medium",
                requires_elevation=elev,
                size_bytes=measure_path_size(entry.path),
                matched_targets=matched,
                active_paths=active_paths,
            ))
    except OSError:
      continue

  # /Library/Managed Preferences (MDM / enterprise browser policies advisory)
  mp_dir = fs_root / "Library" / "Managed Preferences"
  if mp_dir.is_dir():
    try:
      with os.scandir(mp_dir) as entries:
        for e in entries:
          if e.name.startswith("."):
            continue
          matched = matcher.match(e.name) if matcher else []
          if matcher and matched:
            findings.append(make_finding(
                os_name="darwin",
                layer="managed_preference",
                kind="advisory",
                location=e.path,
                name=e.name,
                reason="Managed Preference profile matches target (review MDM profiles before changing)",
                confidence="medium",
                risk="high",
                requires_elevation=True,
                matched_targets=matched,
                active_paths=active_paths,
            ))
    except OSError:
      pass
  return findings


def _scan_broken_symlinks_and_path(
    home: Path,
    fs_root: Path,
    matcher: TargetMatcher | None,
    active_paths: set[str],
    extra_install_locations: list[str] | None = None,
    extra_app_entries: list[dict[str, Any]] | None = None,
    seen_app_paths: set[str] | None = None,
) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []

  if matcher and (extra_install_locations or extra_app_entries):
    seen_snap: set[str] = {os.path.normpath(p) for p in (seen_app_paths or set()) if p}
    expected_bids: dict[str, str] = {}
    all_snap_locs: list[str] = []
    for ae in extra_app_entries or []:
      if isinstance(ae, dict) and ae.get("path"):
        ap = str(ae["path"])
        all_snap_locs.append(ap)
        if ae.get("bundle_id"):
          expected_bids[os.path.normpath(ap)] = str(ae["bundle_id"]).strip().lower()
    for raw_loc in extra_install_locations or []:
      if raw_loc:
        all_snap_locs.append(raw_loc)

    for raw_loc in all_snap_locs:
      canon_loc = canonicalize_os_path_str(raw_loc, "darwin") if raw_loc.startswith("/") else os.path.normpath(raw_loc)
      norm_loc = os.path.normpath(canon_loc)
      if not canon_loc or norm_loc in seen_snap or not os.path.exists(canon_loc):
        continue
      seen_snap.add(norm_loc)
      sz, est = measure_path_size_info(canon_loc)
      kind_s = "dir" if os.path.isdir(canon_loc) else "file"
      reason_s = "Pre-uninstall snapshot install location still exists on disk"
      conf_s = "high"

      # Re-verify.app CFBundleIdentifier before ever allowing delete on a snapshotted app path!
      if canon_loc.rstrip("/").endswith(".app") and os.path.isdir(canon_loc):
        info_s = read_plist_safe(Path(canon_loc) / "Contents" / "Info.plist")
        actual_bid = str(info_s.get("CFBundleIdentifier") or "").strip().lower()
        exp_bid = expected_bids.get(norm_loc, "")
        if exp_bid:
          if not actual_bid or actual_bid != exp_bid:
            kind_s = "advisory"
            conf_s = "medium"
            reason_s = (
                f"Snapshotted app path '{canon_loc}' now holds a different or unreadable bundle "
                f"(expected '{exp_bid}', found '{actual_bid or 'unreadable'}'); do NOT auto-delete"
            )
        elif matcher.bundle_ids:
          if not actual_bid or not matcher.match_exact_bundle_id(actual_bid):
            kind_s = "advisory"
            conf_s = "medium"
            reason_s = (
                f"Snapshotted app path '{canon_loc}' bundle ID ('{actual_bid or 'unreadable'}') does not match "
                f"target bundle ID(s); inspect manually before deleting"
            )

      findings.append(make_finding(
          os_name="darwin",
          layer="snapshot_install_dir",
          kind=kind_s,
          location=canon_loc,
          name=os.path.basename(canon_loc.rstrip("/")) or canon_loc,
          reason=reason_s,
          confidence=conf_s,
          risk="high" if (kind_s == "advisory" or not canon_loc.startswith(str(home))) else "medium",
          requires_elevation=not canon_loc.startswith(str(home)),
          size_bytes=sz,
          size_estimated=est,
          matched_targets=matcher.raw_targets[:3] or [b for _, b in matcher.bundle_ids[:2]],
          active_paths=active_paths,
      ))

  symlink_roots = [
      (fs_root / "opt" / "homebrew" / "bin", False),
      (fs_root / "opt" / "homebrew" / "sbin", False),
      (fs_root / "usr" / "local" / "bin", True),
      (home / ".local" / "bin", False),
  ]
  for folder, elev in symlink_roots:
    if not folder.is_dir():
      continue
    try:
      with os.scandir(folder) as entries:
        for entry in entries:
          if not entry.is_symlink():
            continue
          try:
            link_target = os.readlink(entry.path)
          except OSError:
            link_target = ""
          broken = not os.path.exists(entry.path)
          matched = matcher.match(entry.name, link_target) if matcher else []
          if (matcher and matched) or (not matcher and broken):
            findings.append(make_finding(
                os_name="darwin",
                layer="broken_symlink",
                kind="file",
                location=entry.path,
                name=entry.name,
                target_path=link_target,
                reason=f"Dangling symlink points to missing target: {link_target}" if broken else f"Symlink matches target: {link_target}",
                confidence="high" if broken else "medium",
                risk="low",
                requires_elevation=elev,
                matched_targets=matched,
                active_paths=active_paths,
            ))
    except OSError:
      continue

  if str(fs_root) == "/":
    for seg in os.environ.get("PATH", "").split(":"):
      seg = seg.strip()
      if not seg or not seg.startswith("/"):
        continue
      # Skip macOS built-in Cryptex/Apple bootstrap PATH entries in general audit.
      if not matcher and seg.startswith(("/var/run/com.apple.security.cryptexd/", "/Library/Apple/")):
        continue
      if not os.path.isdir(seg):
        matched = matcher.match(seg) if matcher else []
        if not matcher or matched:
          findings.append(make_finding(
              os_name="darwin",
              layer="env_path",
              kind="line_entry",
              location="PATH",
              name=seg,
              target_path=seg,
              reason=f"PATH entry does not exist on disk: {seg}",
              confidence="high",
              risk="low",
              requires_elevation=False,
              matched_targets=matched,
              active_paths=active_paths,
          ))

  if matcher and home.is_dir():
    try:
      with os.scandir(home) as entries:
        for entry in entries:
          if not entry.name.startswith(".") or entry.is_symlink():
            continue
          m = matcher.match(entry.name)
          if m:
            sz, est = measure_path_size_info(entry.path)
            findings.append(make_finding(
                os_name="darwin",
                layer="user_dot_dir",
                kind="advisory",
                location=entry.path,
                name=entry.name,
                reason="Home dot-directory/file matches target; inspect manually for shared CLI credentials or configs before deleting",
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

    for rc_name in (".zshrc", ".zprofile", ".bash_profile", ".bashrc"):
      rc_file = home / rc_name
      if rc_file.is_file():
        try:
          with open(rc_file, "r", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh, start=1):
              m_line = matcher.match(line)
              if m_line:
                # Never copy raw shell RC line text into JSON reason (prevents secret token leakage).
                findings.append(make_finding(
                    os_name="darwin",
                    layer="shell_rc_entry",
                    kind="line_entry",
                    location=f"{rc_file}:{idx}",
                    name=f"{rc_name} line {idx}",
                    reason=f"Shell profile {rc_name} line {idx} matches target ({', '.join(m_line[:3])}); inspect and edit manually",
                    confidence="medium",
                    risk="medium",
                    requires_elevation=False,
                    matched_targets=m_line,
                    active_paths=active_paths,
                ))
        except OSError:
          pass
  return findings


def _scan_live_mac_subsystems(
    matcher: TargetMatcher | None,
    active_paths: set[str],
    warnings: list[dict[str, str]],
    probe_status: dict[str, str],
) -> list[dict[str, Any]]:
  """Runs live macOS CLI probes: pkgutil, sfltool dumpbtm, launchctl list, systemextensionsctl, crontab, mdfind."""
  findings: list[dict[str, Any]] = []

  # 1. Apple Installer Receipts (pkgutil --pkgs + --files summary in hunt mode)
  if matcher and shutil.which("pkgutil"):
    try:
      proc = subprocess.run(
          ["pkgutil", "--pkgs"],
          capture_output=True,
          text=True,
          encoding="utf-8",
          errors="replace",
          timeout=15,
      )
      if proc.returncode == 0:
        probe_status["pkgutil"] = "ok"
        for pkg_id in proc.stdout.splitlines():
          pid = pkg_id.strip()
          if not pid or _is_apple_identifier(pid):
            continue
          m = matcher.match(pid)
          if m:
            bom_sample: list[str] = []
            try:
              fp = subprocess.run(
                  ["pkgutil", "--files", pid],
                  capture_output=True,
                  text=True,
                  encoding="utf-8",
                  errors="replace",
                  timeout=8,
              )
              if fp.returncode == 0:
                bom_sample = [x.strip() for x in fp.stdout.splitlines() if x.strip()][:25]
            except (OSError, subprocess.SubprocessError):
              pass
            findings.append(make_finding(
                os_name="darwin",
                layer="pkg_receipt",
                kind="pkg_receipt",
                location=pid,
                name=pid,
                reason=f"Apple Installer receipt registered ({len(bom_sample)}+ BOM entries; forget with: sudo pkgutil --forget {pid})",
                confidence="high",
                risk="high",
                requires_elevation=True,
                matched_targets=m,
                active_paths=active_paths,
                extra={"bom_files_sample": bom_sample} if bom_sample else None,
            ))
      else:
        probe_status["pkgutil"] = "failed"
        warnings.append({"probe": "pkgutil", "severity": "warning", "message": f"pkgutil --pkgs exited with code {proc.returncode}."})
    except subprocess.TimeoutExpired:
      probe_status["pkgutil"] = "timeout"
      warnings.append({"probe": "pkgutil", "severity": "warning", "message": "pkgutil --pkgs timed out after 15s."})
    except (OSError, subprocess.SubprocessError) as exc:
      probe_status["pkgutil"] = "failed"
      warnings.append({"probe": "pkgutil", "severity": "warning", "message": f"pkgutil --pkgs failed: {exc}"})

  # 2. Background Task Management (`sfltool dumpbtm` — requires root on macOS 13+)
  if shutil.which("sfltool"):
    is_root = getattr(os, "geteuid", lambda: -1)() == 0
    if not is_root:
      probe_status["sfltool_btm"] = "skipped_no_privilege"
      warnings.append({
          "probe": "sfltool_btm",
          "severity": "info",
          "message": "macOS Background Task Management (`sfltool dumpbtm`) requires root/sudo; run under sudo to inspect BTM Login Items.",
      })
    else:
      try:
        proc = subprocess.run(
            ["sfltool", "dumpbtm"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout:
          probe_status["sfltool_btm"] = "ok"
          for item in parse_sfltool_dumpbtm(proc.stdout):
            exe = item.get("executable_path") or item.get("url_path") or ""
            name = item.get("name") or item.get("bundle_identifier") or item.get("identifier") or ""
            bid = item.get("bundle_identifier", "")
            assoc_str = " ".join(item.get("assoc_bundle_ids", []) or [])
            if not matcher and (_is_apple_identifier(bid) or _is_apple_identifier(item.get("identifier", ""))):
              continue
            broken = bool(exe and exe.startswith("/") and not os.path.lexists(exe))
            matched = matcher.match(name, bid, assoc_str, exe, item.get("developer_name", "")) if matcher else []
            if (matcher and matched) or (not matcher and broken):
              findings.append(make_finding(
                  os_name="darwin",
                  layer="btm_login_item",
                  kind="advisory",
                  location=exe or name,
                  name=name,
                  target_path=exe,
                  reason=f"Background Task Management item points to missing path: {exe}" if broken else f"BTM login item matches target: {name}",
                  confidence="high" if broken else "medium",
                  risk="medium",
                  requires_elevation=False,
                  matched_targets=matched,
                  active_paths=active_paths,
                  extra=item,
              ))
        else:
          probe_status["sfltool_btm"] = "failed"
          warnings.append({"probe": "sfltool_btm", "severity": "warning", "message": f"sfltool dumpbtm exited with code {proc.returncode}."})
      except subprocess.TimeoutExpired:
        probe_status["sfltool_btm"] = "timeout"
        warnings.append({"probe": "sfltool_btm", "severity": "warning", "message": "sfltool dumpbtm timed out after 15s."})
      except (OSError, subprocess.SubprocessError) as exc:
        probe_status["sfltool_btm"] = "failed"
        warnings.append({"probe": "sfltool_btm", "severity": "warning", "message": f"sfltool dumpbtm failed: {exc}"})

  # 3. Live loaded launchctl jobs (catches ghost loaded jobs whose plist was deleted without bootout)
  if matcher and shutil.which("launchctl"):
    try:
      proc = subprocess.run(
          ["launchctl", "list"],
          capture_output=True,
          text=True,
          encoding="utf-8",
          errors="replace",
          timeout=10,
      )
      if proc.returncode == 0:
        probe_status["launchctl_list"] = "ok"
        for ln in proc.stdout.splitlines()[1:]:
          parts = ln.split()
          if len(parts) < 3:
            continue
          label = parts[2]
          if _is_apple_identifier(label):
            continue
          m = matcher.match(label)
          if m:
            findings.append(make_finding(
                os_name="darwin",
                layer="launchd_loaded_job",
                kind="advisory",
                location=label,
                name=label,
                reason=f"Job still loaded in launchd memory (run `launchctl bootout gui/$(id -u)/{label}` if orphaned)",
                confidence="high",
                risk="medium",
                requires_elevation=False,
                matched_targets=m,
                active_paths=active_paths,
            ))
      else:
        probe_status["launchctl_list"] = "failed"
        warnings.append({"probe": "launchctl_list", "severity": "warning", "message": f"launchctl list exited with code {proc.returncode}."})
    except subprocess.TimeoutExpired:
      probe_status["launchctl_list"] = "timeout"
      warnings.append({"probe": "launchctl_list", "severity": "warning", "message": "launchctl list timed out after 10s."})
    except (OSError, subprocess.SubprocessError) as exc:
      probe_status["launchctl_list"] = "failed"
      warnings.append({"probe": "launchctl_list", "severity": "warning", "message": f"launchctl list failed: {exc}"})

  # 4. System Extensions (`systemextensionsctl list`)
  if shutil.which("systemextensionsctl"):
    try:
      proc = subprocess.run(
          ["systemextensionsctl", "list"],
          capture_output=True,
          text=True,
          encoding="utf-8",
          errors="replace",
          timeout=10,
      )
      if proc.returncode == 0:
        probe_status["system_extensions"] = "ok"
        for ext in parse_systemextensionsctl_list(proc.stdout):
          if _is_apple_identifier(ext["bundle_id"]):
            continue
          stale = "waiting to uninstall" in ext["state"].lower() or "uninstalled" in ext["state"].lower()
          matched = matcher.match(ext["bundle_id"], ext["name"]) if matcher else []
          if (matcher and matched) or (not matcher and stale):
            findings.append(make_finding(
                os_name="darwin",
                layer="system_extension",
                kind="advisory",
                location=ext["bundle_id"],
                name=f"{ext['name']} ({ext['bundle_id']})",
                reason=f"macOS System Extension state: [{ext['state']}]",
                confidence="high" if stale else "medium",
                risk="high",
                requires_elevation=True,
                matched_targets=matched,
                active_paths=active_paths,
                extra=ext,
            ))
      else:
        probe_status["system_extensions"] = "failed"
        warnings.append({"probe": "system_extensions", "severity": "warning", "message": f"systemextensionsctl list exited with code {proc.returncode}."})
    except subprocess.TimeoutExpired:
      probe_status["system_extensions"] = "timeout"
      warnings.append({"probe": "system_extensions", "severity": "warning", "message": "systemextensionsctl list timed out after 10s."})
    except (OSError, subprocess.SubprocessError) as exc:
      probe_status["system_extensions"] = "failed"
      warnings.append({"probe": "system_extensions", "severity": "warning", "message": f"systemextensionsctl list failed: {exc}"})

  # 5. User crontab entries
  if shutil.which("crontab"):
    try:
      proc = subprocess.run(
          ["crontab", "-l"],
          capture_output=True,
          text=True,
          encoding="utf-8",
          errors="replace",
          timeout=8,
      )
      if proc.returncode == 0:
        probe_status["crontab"] = "ok"
        for idx, ln in enumerate(proc.stdout.splitlines(), start=1):
          st = ln.strip()
          if not st or st.startswith("#"):
            continue
          cmd_path = parse_crontab_line_command(st)
          broken = bool(cmd_path and not os.path.lexists(cmd_path))
          matched = matcher.match(st, cmd_path) if matcher else []
          if (matcher and matched) or (not matcher and broken):
            findings.append(make_finding(
                os_name="darwin",
                layer="cron_entry",
                kind="line_entry",
                location=f"crontab:{idx}",
                name=f"crontab line {idx}",
                target_path=cmd_path,
                reason=f"Cron job points to missing binary: {cmd_path}" if broken else f"Cron job line {idx} matches target ({', '.join(matched[:3])})",
                confidence="high" if broken else "medium",
                risk="medium",
                requires_elevation=False,
                matched_targets=matched,
                active_paths=active_paths,
            ))
      else:
        if "no crontab" in (proc.stderr or "").lower():
          probe_status["crontab"] = "empty"
        else:
          probe_status["crontab"] = "failed"
          warnings.append({"probe": "crontab", "severity": "warning", "message": f"crontab -l exited with code {proc.returncode}."})
    except subprocess.TimeoutExpired:
      probe_status["crontab"] = "timeout"
      warnings.append({"probe": "crontab", "severity": "warning", "message": "crontab -l timed out after 8s."})
    except (OSError, subprocess.SubprocessError) as exc:
      probe_status["crontab"] = "failed"
      warnings.append({"probe": "crontab", "severity": "warning", "message": f"crontab -l failed: {exc}"})

  # 6. Spotlight mdfind fallback for .app bundles outside /Applications (hunt with explicit bundle IDs)
  if matcher and matcher.bundle_ids and shutil.which("mdfind"):
    for _, bid in matcher.bundle_ids:
      if not re.fullmatch(r"[A-Za-z0-9._+-]+", bid):
        continue
      try:
        proc = subprocess.run(
            ["mdfind", f"kMDItemCFBundleIdentifier == '{bid}'"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if proc.returncode == 0:
          for found_path in [x.strip() for x in proc.stdout.splitlines() if x.strip()]:
            if found_path.endswith(".app") and not found_path.startswith(("/Applications/", "/System/")):
              # Require positive Info.plist CFBundleIdentifier verification.
              info = read_plist_safe(Path(found_path) / "Contents" / "Info.plist")
              actual_bid = str(info.get("CFBundleIdentifier") or "").strip().lower()
              if actual_bid and actual_bid != bid:
                continue
              on_mounted_vol = found_path.startswith("/Volumes/")
              unverified_plist = not actual_bid
              sz, est = measure_path_size_info(found_path)
              if on_mounted_vol:
                kind_md = "advisory"
                reason_md = f"Spotlight found matching .app bundle on mounted volume/DMG ({found_path}); eject/unmount or inspect manually"
              elif unverified_plist:
                kind_md = "advisory"
                reason_md = f"Spotlight matched '{found_path}' for {bid}, but Info.plist CFBundleIdentifier could not be verified; inspect manually"
              else:
                kind_md = "dir"
                reason_md = f"Spotlight found matching .app bundle outside /Applications ({bid})"
              findings.append(make_finding(
                  os_name="darwin",
                  layer="installed_app_bundle",
                  kind=kind_md,
                  location=found_path,
                  name=os.path.basename(found_path),
                  reason=reason_md,
                  confidence="high" if kind_md == "dir" else "medium",
                  risk="high" if kind_md == "advisory" else "medium",
                  requires_elevation=False,
                  size_bytes=sz,
                  size_estimated=est,
                  matched_targets=[bid],
                  active_paths=active_paths,
              ))
      except (OSError, subprocess.SubprocessError):
        pass

  return findings


def _scan_caskroom(
    fs_root: Path,
    matcher: TargetMatcher | None,
    bundles: list[dict[str, Any]],
    active_paths: set[str],
) -> list[dict[str, Any]]:
  findings: list[dict[str, Any]] = []
  installed_stems = {normalize_slug(b["app_stem"]) for b in bundles} | {normalize_slug(b["name"]) for b in bundles}

  for cask_root in (fs_root / "opt" / "homebrew" / "Caskroom", fs_root / "usr" / "local" / "Caskroom"):
    if not cask_root.is_dir():
      continue
    try:
      with os.scandir(cask_root) as entries:
        for e in entries:
          if not e.is_dir(follow_symlinks=False):
            continue
          if matcher:
            m = matcher.match(e.name)
            if m:
              sz, est = measure_path_size_info(e.path)
              findings.append(make_finding(
                  os_name="darwin",
                  layer="homebrew_caskroom",
                  kind="dir",
                  location=e.path,
                  name=e.name,
                  reason="Homebrew Caskroom directory matches target",
                  confidence="high",
                  risk="medium",
                  requires_elevation=False,
                  size_bytes=sz,
                  size_estimated=est,
                  matched_targets=m,
                  active_paths=active_paths,
              ))
            continue

          if dir_is_empty(e.path):
            findings.append(make_finding(
                os_name="darwin",
                layer="homebrew_caskroom",
                kind="dir",
                location=e.path,
                name=e.name,
                reason="Empty leftover Homebrew Caskroom folder",
                confidence="medium",
                risk="low",
                requires_elevation=False,
                active_paths=active_paths,
            ))
            continue

          # Detect orphaned Caskroom entries including broken moved.app symlinks.
          cask_slug = normalize_slug(e.name)
          has_wrapper_or_app_ref = False
          has_broken_app_symlink = False
          app_found_installed = cask_slug in installed_stems
          try:
            for root_dir, dirs, files in os.walk(e.path, followlinks=False):
              for name in list(dirs) + list(files):
                if not name.endswith(".app"):
                  continue
                has_wrapper_or_app_ref = True
                full_app = os.path.join(root_dir, name)
                if os.path.islink(full_app):
                  raw_tgt = os.readlink(full_app)
                  resolved_tgt = raw_tgt if os.path.isabs(raw_tgt) else os.path.join(root_dir, raw_tgt)
                  # Inside mock fs_root tests, map absolute target under fs_root when fs_root != '/'.
                  check_tgt = str(fs_root / resolved_tgt.lstrip("/")) if str(fs_root) != "/" and resolved_tgt.startswith("/") and not os.path.exists(resolved_tgt) else resolved_tgt
                  if os.path.exists(check_tgt):
                    app_found_installed = True
                  else:
                    has_broken_app_symlink = True
                elif normalize_slug(name[:-4]) in installed_stems:
                  app_found_installed = True
              if root_dir.count(os.sep) - e.path.count(os.sep) >= 2:
                dirs.clear()
          except OSError:
            pass

          if (has_broken_app_symlink or (has_wrapper_or_app_ref and not app_found_installed)):
            sz, est = measure_path_size_info(e.path)
            findings.append(make_finding(
                os_name="darwin",
                layer="homebrew_caskroom",
                kind="advisory",
                location=e.path,
                name=e.name,
                reason=(
                    f"Homebrew Cask '{e.name}' has a broken .app symlink (app removed from /Applications; run `brew uninstall --cask --force {e.name}`)"
                    if has_broken_app_symlink
                    else f"Homebrew Cask '{e.name}' appears orphaned (app missing from /Applications; run `brew uninstall --cask --force {e.name}`)"
                ),
                confidence="high" if has_broken_app_symlink else "medium",
                risk="low",
                requires_elevation=False,
                size_bytes=sz,
                size_estimated=est,
                active_paths=active_paths,
            ))
    except OSError:
      continue
  return findings


def scan_macos_root(
    *,
    mode: str,
    targets: list[str],
    limit: int,
    extra_bundle_ids: list[str] | None = None,
    extra_install_locations: list[str] | None = None,
    extra_pkg_receipts: list[str] | None = None,
    extra_launch_plists: list[str] | None = None,
    extra_app_entries: list[dict[str, Any]] | None = None,
    extra_launch_plist_meta: list[dict[str, Any]] | None = None,
    fs_root: Path | None = None,
    home: Path | None = None,
    live_system_probes: bool = True,
) -> dict[str, Any]:
  """Runs macOS audit or hunt against fs_root/home across 16 layers."""
  warnings: list[dict[str, str]] = []
  probe_status: dict[str, str] = {}

  root = fs_root or Path("/")
  user_home, user_ctx = _resolve_macos_user_home(home, warnings=warnings)
  bundles = _collect_installed_bundles(
      root,
      user_home,
      live_codesign=live_system_probes,
      warnings=warnings,
      probe_status=probe_status,
  )
  group_owners = _build_group_owners(bundles)
  hb_formulae, _hb_casks = _collect_homebrew_names(root)
  active_paths, running_stems = _collect_running_paths() if live_system_probes else (set(), set())
  installed_ids, installed_tokens, short_exact_stems = _build_installed_baseline(bundles, running_stems, hb_formulae)
  matcher = TargetMatcher(targets, extra_bundle_ids) if mode == "hunt" else None

  findings: list[dict[str, Any]] = []
  seen_app_paths: set[str] = set()
  target_bundle_ids: set[str] = {b.strip().lower() for b in (extra_bundle_ids or []) if b and b.strip()}
  for ae in extra_app_entries or []:
    if isinstance(ae, dict) and ae.get("bundle_id"):
      target_bundle_ids.add(str(ae["bundle_id"]).strip().lower())

  if matcher:
    text_only = TargetMatcher(matcher.raw_targets) if matcher.raw_targets else None
    for b in bundles:
      # Strict CFBundleIdentifier exact matching:
      # When explicit bundle IDs are supplied and a bundle declares a CFBundleIdentifier,
      # NEVER match a sibling app with a DIFFERENT CFBundleIdentifier via loose name tokens!
      b_bid = str(b.get("bundle_id") or "").strip()
      m = matcher.match_exact_bundle_id(b_bid)
      if not m and text_only and (not matcher.bundle_ids or not b_bid):
        m = text_only.match(b["name"], b["app_stem"])
      if m:
        if b_bid:
          target_bundle_ids.add(b_bid.lower())
        seen_app_paths.add(os.path.normpath(b["path"]))
        sz, est = measure_path_size_info(b["path"])
        findings.append(make_finding(
            os_name="darwin",
            layer="installed_app_bundle",
            kind="dir",
            location=b["path"],
            name=f"{b['name']} ({b['bundle_id'] or 'no bundle id'})",
            reason="Matching .app bundle still present in Applications",
            confidence="high",
            risk="medium",
            requires_elevation=not str(b["path"]).startswith(str(user_home)),
            size_bytes=sz,
            size_estimated=est,
            matched_targets=m,
            active_paths=active_paths,
            extra=b,
        ))

  launch_dirs = [
      (user_home / "Library" / "LaunchAgents", "launch_agent", False),
      (root / "Library" / "LaunchAgents", "system_launch_agent", True),
      (root / "Library" / "LaunchDaemons", "launch_daemon", True),
  ]
  findings.extend(_scan_launchd_dirs(launch_dirs, matcher, installed_ids, installed_tokens, short_exact_stems, active_paths, warnings))

  # Re-verify exact LaunchAgent/LaunchDaemon plists captured by pre-uninstall snapshot.
  if matcher and (extra_launch_plists or extra_launch_plist_meta):
    meta_by_loc: dict[str, dict[str, Any]] = {}
    all_lps: list[str] = []
    for lm in extra_launch_plist_meta or []:
      if isinstance(lm, dict) and lm.get("location"):
        lp_s = str(lm["location"])
        meta_by_loc[os.path.normpath(lp_s)] = lm
        all_lps.append(lp_s)
    for lp_s in extra_launch_plists or []:
      if lp_s:
        all_lps.append(lp_s)

    seen_launch = {os.path.normpath(f["location"]) for f in findings}
    for lp in all_lps:
      norm_lp = os.path.normpath(lp)
      if not lp or norm_lp in seen_launch or not os.path.lexists(lp):
        continue
      seen_launch.add(norm_lp)
      is_sys = lp.startswith("/Library/") or "/Library/LaunchDaemons/" in lp
      orig = meta_by_loc.get(norm_lp, {})
      layer = str(orig.get("layer") or ("launch_daemon" if "/LaunchDaemons/" in lp else ("system_launch_agent" if is_sys else "launch_agent")))
      pdata = read_plist_safe(lp)
      cur_label = str(pdata.get("Label") or os.path.splitext(os.path.basename(lp))[0]).strip()
      cur_exe = extract_launchd_executable(pdata)
      orig_label = str(orig.get("name") or orig.get("label") or "").strip()
      orig_target = str(orig.get("target_path") or "").strip()
      repurposed = bool(
          (orig_label and cur_label and orig_label.lower() != cur_label.lower())
          or (orig_target and cur_exe and os.path.normpath(orig_target) != os.path.normpath(cur_exe))
      )
      findings.append(make_finding(
          os_name="darwin",
          layer=layer,
          kind="advisory" if repurposed else "file",
          location=lp,
          name=cur_label or os.path.basename(lp),
          target_path=cur_exe,
          reason=(
              f"Snapshotted launchd plist changed label/target ({orig_label}/{orig_target} -> {cur_label}/{cur_exe}); inspect manually"
              if repurposed
              else "Snapshotted launchd plist still exists on disk"
          ),
          confidence="medium" if repurposed else "high",
          risk="high" if (is_sys or repurposed) else "medium",
          requires_elevation=is_sys,
          size_bytes=measure_path_size(lp),
          matched_targets=matcher.raw_targets[:2] or list(extra_bundle_ids or [])[:2],
          active_paths=active_paths,
      ))

  findings.extend(_scan_library_matrix(
      user_home,
      root,
      matcher,
      installed_ids,
      installed_tokens,
      short_exact_stems,
      active_paths,
      warnings,
      probe_status,
      group_owners=group_owners,
      target_bundle_ids=target_bundle_ids,
  ))
  findings.extend(_scan_browser_native_hosts_and_policies_mac(user_home, root, matcher, active_paths, warnings=warnings))
  findings.extend(_scan_broken_symlinks_and_path(
      user_home,
      root,
      matcher,
      active_paths,
      extra_install_locations=extra_install_locations,
      extra_app_entries=extra_app_entries,
      seen_app_paths=seen_app_paths,
  ))
  findings.extend(_scan_caskroom(root, matcher, bundles, active_paths))
  if live_system_probes:
    findings.extend(_scan_live_mac_subsystems(matcher, active_paths, warnings, probe_status))
    # Verify exact pkg receipts captured in snapshot if not already returned.
    if matcher and extra_pkg_receipts and shutil.which("pkgutil"):
      seen_pkgs = {f["location"] for f in findings if f["kind"] == "pkg_receipt"}
      for pkg_id in extra_pkg_receipts:
        if pkg_id in seen_pkgs:
          continue
        try:
          proc = subprocess.run(["pkgutil", "--pkg-info", pkg_id], capture_output=True, text=True, timeout=5)
          if proc.returncode == 0:
            findings.append(make_finding(
                os_name="darwin",
                layer="pkg_receipt",
                kind="pkg_receipt",
                location=pkg_id,
                name=pkg_id,
                reason="Snapshotted macOS installer package receipt still registered",
                confidence="high",
                risk="high",
                requires_elevation=True,
                matched_targets=matcher.raw_targets[:2] or [pkg_id],
                active_paths=active_paths,
            ))
        except (OSError, subprocess.SubprocessError):
          pass

  risk_rank = {"low": 1, "medium": 2, "high": 3}
  conf_rank = {"high": 0, "medium": 1, "low": 2}
  findings.sort(key=lambda f: (f["protected"], conf_rank.get(f["confidence"], 1), risk_rank.get(f["risk"], 2), -f["size_bytes"], f["layer"]))

  summary = summarize_findings(findings)
  capped, cap_meta = cap_findings(findings, limit)

  du_target = user_home if user_home.exists() else root
  vol_mount = _resolve_mount_point(du_target)
  du = shutil.disk_usage(str(du_target))
  return {
      "os": "darwin",
      "mode": mode,
      "targets": targets,
      "bundle_ids": extra_bundle_ids or [],
      "install_locations": extra_install_locations or [],
      "app_entries": list(extra_app_entries or []),
      "pkg_receipts": extra_pkg_receipts or [],
      "launch_plists": extra_launch_plists or [],
      "launch_plist_meta": list(extra_launch_plist_meta or []),
      "user_context": user_ctx,
      "warnings": warnings,
      "probe_status": probe_status,
      "system": {
          "disk_volume": vol_mount,
          "free_bytes": du.free,
          "free_human": format_bytes(du.free),
          "used_bytes": du.used,
          "used_human": format_bytes(du.used),
          "total_bytes": du.total,
          "installed_apps_count": len(bundles),
          "cfprefsd_note": "Run `killall cfprefsd` after removing ~/Library/Preferences/*.plist so macOS does not rewrite cached defaults.",
      },
      "summary": summary,
      "pagination": cap_meta,
      "findings": capped,
  }


def run_macos_audit(
    *,
    mode: str,
    targets: list[str],
    limit: int,
    extra_bundle_ids: list[str] | None = None,
    extra_install_locations: list[str] | None = None,
    extra_pkg_receipts: list[str] | None = None,
    extra_launch_plists: list[str] | None = None,
    extra_app_entries: list[dict[str, Any]] | None = None,
    extra_launch_plist_meta: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
  """Live entrypoint for macOS audit and hunt commands."""
  return scan_macos_root(
      mode=mode,
      targets=targets,
      limit=limit,
      extra_bundle_ids=extra_bundle_ids,
      extra_install_locations=extra_install_locations,
      extra_pkg_receipts=extra_pkg_receipts,
      extra_launch_plists=extra_launch_plists,
      extra_app_entries=extra_app_entries,
      extra_launch_plist_meta=extra_launch_plist_meta,
      live_system_probes=True,
  )


def _get_darwin_user_dir(var_name: str) -> Path | None:
  if not shutil.which("getconf"):
    return None
  try:
    proc = subprocess.run(
        ["getconf", var_name],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5,
    )
    if proc.returncode == 0 and proc.stdout.strip():
      p = Path(proc.stdout.strip())
      if p.is_dir():
        return p
  except (OSError, subprocess.SubprocessError):
    pass
  return None


def _get_darwin_user_cache_dir() -> Path | None:
  return _get_darwin_user_dir("DARWIN_USER_CACHE_DIR")


def parse_tmutil_local_snapshots(raw_text: str) -> list[str]:
  """Extracts strictly real Time Machine snapshot IDs, ignoring header lines."""
  return [
      ln.strip()
      for ln in (raw_text or "").splitlines()
      if ln.strip().startswith("com.apple.TimeMachine.")
  ]


def run_macos_bloat_scan(limit: int, home: Path | None = None) -> dict[str, Any]:
  """Measures major macOS developer caches, Xcode, AI models, VM disks, logs, backups, and Trash."""
  warnings: list[dict[str, str]] = []
  user_home, user_ctx = _resolve_macos_user_home(home, warnings=warnings)
  u_lib = user_home / "Library"
  active_paths, _running_stems = _collect_running_paths() if home is None else (set(), set())

  # (label, path, requires_elevation, layer, risk, kind)
  candidates: list[tuple[str, Path, bool, str, str, str]] = [
      ("Xcode DerivedData", u_lib / "Developer" / "Xcode" / "DerivedData", False, "ide_cache", "low", "dir"),
      ("Xcode Archives", u_lib / "Developer" / "Xcode" / "Archives", False, "ide_cache", "high", "dir"),
      ("Xcode iOS DeviceSupport", u_lib / "Developer" / "Xcode" / "iOS DeviceSupport", False, "ide_cache", "low", "dir"),
      ("Xcode watchOS DeviceSupport", u_lib / "Developer" / "Xcode" / "watchOS DeviceSupport", False, "ide_cache", "low", "dir"),
      ("Xcode tvOS DeviceSupport", u_lib / "Developer" / "Xcode" / "tvOS DeviceSupport", False, "ide_cache", "low", "dir"),
      ("Xcode visionOS DeviceSupport", u_lib / "Developer" / "Xcode" / "visionOS DeviceSupport", False, "ide_cache", "low", "dir"),
      ("Xcode Caches", u_lib / "Caches" / "com.apple.dt.Xcode", False, "ide_cache", "low", "dir"),
      ("Xcode CoreSimulator Devices", u_lib / "Developer" / "CoreSimulator" / "Devices", False, "ide_cache", "high", "dir"),
      ("Xcode CoreSimulator Caches", u_lib / "Developer" / "CoreSimulator" / "Caches", False, "ide_cache", "low", "dir"),
      ("VS Code CachedExtensionVSIXs", u_lib / "Application Support" / "Code" / "CachedExtensionVSIXs", False, "ide_cache", "low", "dir"),
      ("VS Code Cache", u_lib / "Application Support" / "Code" / "Cache", False, "ide_cache", "low", "dir"),
      ("VS Code CachedData", u_lib / "Application Support" / "Code" / "CachedData", False, "ide_cache", "low", "dir"),
      ("Cursor Cache", u_lib / "Application Support" / "Cursor" / "Cache", False, "ide_cache", "low", "dir"),
      ("Cursor CachedData", u_lib / "Application Support" / "Cursor" / "CachedData", False, "ide_cache", "low", "dir"),
      ("Cursor CachedExtensionVSIXs", u_lib / "Application Support" / "Cursor" / "CachedExtensionVSIXs", False, "ide_cache", "low", "dir"),
      ("Windsurf Cache", u_lib / "Application Support" / "Windsurf" / "Cache", False, "ide_cache", "low", "dir"),
      ("Zed Cache", u_lib / "Caches" / "Zed", False, "ide_cache", "low", "dir"),
      ("Android SDK (advisory)", u_lib / "Android" / "sdk", False, "ide_cache", "high", "advisory"),
      ("Android Emulator AVDs (advisory)", user_home / ".android" / "avd", False, "vm_container", "high", "advisory"),
      ("Homebrew Caches", u_lib / "Caches" / "Homebrew", False, "dev_cache", "low", "dir"),
      ("pip cache (Library)", u_lib / "Caches" / "pip", False, "dev_cache", "low", "dir"),
      ("pip cache (~/.cache)", user_home / ".cache" / "pip", False, "dev_cache", "low", "dir"),
      ("uv cache", user_home / ".cache" / "uv", False, "dev_cache", "low", "dir"),
      ("npm cache", user_home / ".npm", False, "dev_cache", "low", "dir"),
      ("yarn cache", u_lib / "Caches" / "Yarn", False, "dev_cache", "low", "dir"),
      ("bun cache", user_home / ".bun" / "install" / "cache", False, "dev_cache", "low", "dir"),
      ("pnpm store", u_lib / "pnpm" / "store", False, "dev_cache", "low", "dir"),
      ("cargo registry cache", user_home / ".cargo" / "registry" / "cache", False, "dev_cache", "low", "dir"),
      ("go module cache", user_home / "go" / "pkg" / "mod" / "cache", False, "dev_cache", "low", "dir"),
      ("gradle caches", user_home / ".gradle" / "caches", False, "dev_cache", "low", "dir"),
      ("maven repository (advisory — may contain local mvn install JARs)", user_home / ".m2" / "repository", False, "dev_cache", "high", "advisory"),
      ("CocoaPods cache", u_lib / "Caches" / "CocoaPods", False, "dev_cache", "low", "dir"),
      ("Flutter/Dart pub-cache", user_home / ".pub-cache", False, "dev_cache", "low", "dir"),
      ("Deno cache", u_lib / "Caches" / "deno", False, "dev_cache", "low", "dir"),
      ("pre-commit cache", user_home / ".cache" / "pre-commit", False, "dev_cache", "low", "dir"),
      ("node-gyp cache", u_lib / "Caches" / "node-gyp", False, "dev_cache", "low", "dir"),
      ("TypeScript cache", u_lib / "Caches" / "typescript", False, "dev_cache", "low", "dir"),
      ("Electron cache", u_lib / "Caches" / "electron", False, "dev_cache", "low", "dir"),
      ("Cypress cache (Library)", u_lib / "Caches" / "Cypress", False, "dev_cache", "low", "dir"),
      ("Cypress cache (~/.cache)", user_home / ".cache" / "Cypress", False, "dev_cache", "low", "dir"),
      ("Playwright browsers (Library)", u_lib / "Caches" / "ms-playwright", False, "dev_cache", "low", "dir"),
      ("Playwright browsers (~/.cache)", user_home / ".cache" / "ms-playwright", False, "dev_cache", "low", "dir"),
      ("Google Chrome Caches", u_lib / "Caches" / "Google" / "Chrome", False, "browser_cache", "low", "dir"),
      ("Brave Browser Caches", u_lib / "Caches" / "BraveSoftware", False, "browser_cache", "low", "dir"),
      ("Microsoft Edge Caches", u_lib / "Caches" / "Microsoft Edge", False, "browser_cache", "low", "dir"),
      ("Ollama AI Models (advisory)", user_home / ".ollama" / "models", False, "ai_model_cache", "high", "advisory"),
      ("HuggingFace Hub Cache (advisory)", user_home / ".cache" / "huggingface", False, "ai_model_cache", "high", "advisory"),
      ("LM Studio Models (advisory)", user_home / ".lmstudio" / "models", False, "ai_model_cache", "high", "advisory"),
      ("PyTorch Hub Cache", user_home / ".cache" / "torch", False, "ai_model_cache", "medium", "dir"),
      ("Whisper Model Cache", user_home / ".cache" / "whisper", False, "ai_model_cache", "medium", "dir"),
      ("Docker Desktop VM data", u_lib / "Containers" / "com.docker.docker", False, "vm_container", "high", "dir"),
      ("OrbStack VM/Container Data (advisory)", u_lib / "Group Containers" / "HUAQ24HBR6.dev.orbstack" / "data", False, "vm_container", "high", "advisory"),
      ("OrbStack data", user_home / ".orbstack", False, "vm_container", "high", "dir"),
      ("Claude Desktop VM Bundles (advisory)", u_lib / "Application Support" / "Claude" / "vm_bundles", False, "vm_container", "high", "advisory"),
      ("Lima VMs", user_home / ".lima", False, "vm_container", "high", "dir"),
      ("UTM Virtual Machines", u_lib / "Group Containers" / "group.com.utmapp.UTM", False, "vm_container", "high", "dir"),
      ("iOS Device Backups (MobileSync)", u_lib / "Application Support" / "MobileSync" / "Backup", False, "device_backup", "high", "advisory"),
      ("iPhone/iPad Firmware Updates (IPSW)", u_lib / "iTunes" / "iPhone Software Updates", False, "device_backup", "medium", "advisory"),
      ("Apple Mail Downloads", u_lib / "Containers" / "com.apple.mail" / "Data" / "Library" / "Mail Downloads", False, "app_cache", "medium", "advisory"),
      ("Apple Messages Attachments (advisory)", u_lib / "Messages" / "Attachments", False, "device_backup", "high", "advisory"),
      ("User Logs", u_lib / "Logs", False, "app_logs", "low", "advisory"),
      ("DiagnosticReports", u_lib / "Logs" / "DiagnosticReports", False, "crash_reports", "low", "advisory"),
      ("User Trash (~/.Trash)", user_home / ".Trash", False, "trash", "high", "dir"),
  ]
  if home is None:
    candidates.extend([
        ("CoreSimulator Runtime Images (advisory)", Path("/Library/Developer/CoreSimulator/Images"), True, "ide_cache", "high", "advisory"),
        ("macOS System Updates Staging (advisory)", Path("/Library/Updates"), True, "os_temp", "high", "advisory"),
        ("Apple Content Caching (AssetCache)", Path("/Library/Application Support/Apple/AssetCache"), True, "os_temp", "medium", "advisory"),
    ])
    apps_root = Path("/Applications")
    if apps_root.is_dir():
      try:
        with os.scandir(apps_root) as app_it:
          for ae in app_it:
            if ae.is_dir(follow_symlinks=False) and ae.name.startswith("Install macOS") and ae.name.endswith(".app"):
              candidates.append((f"Leftover macOS Installer ({ae.name})", Path(ae.path), True, "os_installer", "medium", "advisory"))
      except OSError:
        pass

  # JetBrains safety: expose only documented regenerable subdirs (caches/index/tmp);
  # keep LocalHistory and parent ~/Library/Caches/JetBrains advisory-only!
  jb_cache_root = u_lib / "Caches" / "JetBrains"
  if jb_cache_root.is_dir():
    jb_added = False
    try:
      with os.scandir(jb_cache_root) as prod_entries:
        for pe in prod_entries:
          if not pe.is_dir(follow_symlinks=False) or pe.is_symlink():
            continue
          for safe_sub in ("caches", "index", "tmp"):
            sp = Path(pe.path) / safe_sub
            if sp.is_dir() and not sp.is_symlink():
              jb_added = True
              candidates.append((f"JetBrains {pe.name} ({safe_sub})", sp, False, "ide_cache", "low", "dir"))
    except OSError:
      pass
    if not jb_added:
      candidates.append(("JetBrains Caches (advisory — may contain LocalHistory)", jb_cache_root, False, "ide_cache", "high", "advisory"))

  darwin_cache = _get_darwin_user_cache_dir() if home is None else None
  if darwin_cache:
    candidates.append(("Darwin User Cache Dir (/private/var/folders/.../C)", darwin_cache, False, "os_temp", "medium", "advisory"))
  darwin_temp = _get_darwin_user_dir("DARWIN_USER_TEMP_DIR") if home is None else None
  if darwin_temp:
    candidates.append(("Darwin User Temp Dir (/private/var/folders/.../T)", darwin_temp, False, "os_temp", "medium", "advisory"))

  items: list[dict[str, Any]] = []
  for label, path, elev, layer, risk, kind in candidates:
    if not path.exists():
      continue
    sz, est = measure_path_size_info(path)
    if sz <= 0:
      continue
    items.append(make_finding(
        os_name="darwin",
        layer=layer,
        kind=kind,
        location=str(path),
        name=label,
        reason=f"Reclaimable cache, VM storage, or backup ({format_bytes(sz)}{'+' if est else ''})",
        confidence="high",
        risk=risk,
        requires_elevation=elev,
        size_bytes=sz,
        size_estimated=est,
        active_paths=active_paths,
    ))

  tm_snapshots: list[str] = []
  tm_count: int | None = None
  if home is not None:
    tm_status = "skipped"
  elif not shutil.which("tmutil"):
    tm_status = "unavailable"
  else:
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
        tm_snapshots = parse_tmutil_local_snapshots(proc.stdout)
        tm_count = len(tm_snapshots)
        tm_status = "ok"
      else:
        tm_status = "failed"
        warnings.append({"probe": "tmutil", "severity": "warning", "message": f"tmutil listlocalsnapshots exited with code {proc.returncode}."})
    except subprocess.TimeoutExpired:
      tm_status = "timeout"
      warnings.append({"probe": "tmutil", "severity": "warning", "message": "tmutil listlocalsnapshots timed out after 10s; local snapshot count unknown."})
    except (OSError, subprocess.SubprocessError) as exc:
      tm_status = "failed"
      warnings.append({"probe": "tmutil", "severity": "warning", "message": f"tmutil listlocalsnapshots failed: {exc}"})

  items.sort(key=lambda x: -x["size_bytes"])
  summary = summarize_findings(items)
  capped, cap_meta = cap_findings(items, limit)
  du_target = user_home if user_home.exists() else Path("/")
  vol_mount = _resolve_mount_point(du_target)
  du = shutil.disk_usage(str(du_target))
  return {
      "os": "darwin",
      "mode": "bloat",
      "user_context": user_ctx,
      "warnings": warnings,
      "probe_status": {"tmutil": tm_status},
      "system": {
          "disk_volume": vol_mount,
          "free_bytes": du.free,
          "free_human": format_bytes(du.free),
          "timemachine_local_snapshots_count": tm_count,
          "timemachine_local_snapshots": tm_snapshots[:20],
      },
      "summary": summary,
      "pagination": cap_meta,
      "findings": capped,
  }


def run_macos_inventory(
    limit: int,
    fs_root: Path | None = None,
    home: Path | None = None,
    live_system_probes: bool = True,
) -> dict[str, Any]:
  """Lists installed macOS .app bundles with size, version, Cask flag, and bounded last-used lookup."""
  warnings: list[dict[str, str]] = []
  root = fs_root or Path("/")
  user_home, user_ctx = _resolve_macos_user_home(home, warnings=warnings)
  bundles = _collect_installed_bundles(root, user_home, live_codesign=False)
  _formulae, casks = _collect_homebrew_names(root)

  rows: list[dict[str, Any]] = []
  for b in bundles:
    sz, est = measure_path_size_info(b["path"])
    rows.append({
        "type": "app_bundle",
        "name": b["name"],
        "bundle_id": b["bundle_id"],
        "version": b["version"],
        "path": b["path"],
        "size_bytes": sz,
        "size_human": format_bytes(sz) + ("+" if est else ""),
        "size_estimated": est,
        "managed_by_homebrew_cask": normalize_slug(b["app_stem"]) in casks or normalize_slug(b["name"]) in casks,
        "last_used": "",
    })

  # Sort & apply --limit BEFORE querying Spotlight `mdls` so --limit 20 never hangs on 200 apps.
  rows.sort(key=lambda r: (-int(r["size_bytes"] or 0), r["name"].lower()))
  total = len(rows)
  capped = rows[:limit] if limit > 0 and total > limit else rows

  has_mdls = live_system_probes and bool(shutil.which("mdls"))
  mdls_status = "skipped"
  if has_mdls:
    mdls_status = "ok"
    budget_deadline = time.monotonic() + 15.0
    timed_out = 0
    failed = 0
    for r in capped:
      if time.monotonic() >= budget_deadline:
        mdls_status = "partial_timeout"
        warnings.append({"probe": "mdls", "severity": "warning", "message": "mdls overall 15s time budget reached; remaining rows omit last_used."})
        break
      try:
        proc = subprocess.run(
            ["mdls", "-name", "kMDItemLastUsedDate", "-raw", r["path"]],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
        )
        if proc.returncode == 0 and proc.stdout.strip() and proc.stdout.strip() != "(null)":
          r["last_used"] = proc.stdout.strip()
        elif proc.returncode != 0:
          failed += 1
      except subprocess.TimeoutExpired:
        timed_out += 1
      except (OSError, subprocess.SubprocessError):
        failed += 1
    if timed_out > 0 and mdls_status == "ok":
      mdls_status = "partial_timeout"
      warnings.append({"probe": "mdls", "severity": "warning", "message": f"mdls timed out on {timed_out} app(s); last_used may be incomplete."})
    elif failed > 0 and mdls_status == "ok":
      mdls_status = "partial"

  du_target = user_home if user_home.exists() else root
  vol_mount = _resolve_mount_point(du_target)
  du = shutil.disk_usage(str(du_target))
  return {
      "os": "darwin",
      "mode": "inventory",
      "user_context": user_ctx,
      "warnings": warnings,
      "probe_status": {"mdls": mdls_status},
      "system": {
          "disk_volume": vol_mount,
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


def run_macos_snapshot(target: str, fs_root: Path | None = None, home: Path | None = None) -> dict[str, Any]:
  """Captures exact installed bundle IDs, app entries, LaunchAgents/Daemons, and pkg receipts prior to uninstall."""
  launch_warnings: list[dict[str, str]] = []
  root = fs_root or Path("/")
  user_home, user_ctx = _resolve_macos_user_home(home, warnings=launch_warnings)
  matcher = TargetMatcher([target])
  bundles = _collect_installed_bundles(root, user_home, live_codesign=False)
  matched_bundles = [
      b for b in bundles
      if matcher.match(b["name"], b["app_stem"], b["bundle_id"])
  ]
  matched_paths = {b["path"] for b in matched_bundles}
  other_bundles = [b for b in bundles if b["path"] not in matched_paths]

  tokens = [target]
  bundle_ids: list[str] = []
  install_locs: list[str] = []
  app_entries: list[dict[str, Any]] = []
  for b in matched_bundles:
    for val in (b["name"], b["app_stem"]):
      if not val or val in tokens:
        continue
      # Never emit a short token that collides with a sibling installed app (Paperleaf Journal vs Paperleaf Studio)!
      cand_m = TargetMatcher([val])
      collides_sibling = any(
          cand_m.match(ob["name"], ob["app_stem"], ob["bundle_id"])
          for ob in other_bundles
      )
      if not collides_sibling:
        tokens.append(val)
    if b["bundle_id"] and b["bundle_id"] not in bundle_ids:
      bundle_ids.append(b["bundle_id"])
    install_locs.append(b["path"])
    app_entries.append({
        "path": b["path"],
        "bundle_id": b["bundle_id"],
        "name": b["name"],
        "fs_fingerprint": capture_fs_fingerprint(b["path"]),
    })

  snap_matcher = TargetMatcher(tokens, bundle_ids)
  launch_dirs = [
      (user_home / "Library" / "LaunchAgents", "launch_agent", False),
      (root / "Library" / "LaunchAgents", "system_launch_agent", True),
      (root / "Library" / "LaunchDaemons", "launch_daemon", True),
  ]
  matched_launch_findings = _scan_launchd_dirs(
      launch_dirs,
      snap_matcher,
      set(),
      set(),
      set(),
      set(),
      launch_warnings,
  )
  matched_launch_agents = [
      {"name": f["name"], "location": f["location"], "target_path": f["target_path"], "layer": f["layer"]}
      for f in matched_launch_findings
      if f["layer"] in ("launch_agent", "system_launch_agent")
  ]
  matched_launch_daemons = [
      {"name": f["name"], "location": f["location"], "target_path": f["target_path"], "layer": f["layer"]}
      for f in matched_launch_findings
      if f["layer"] == "launch_daemon"
  ]

  matched_pkgs: list[str] = []
  if fs_root is None and shutil.which("pkgutil"):
    try:
      proc = subprocess.run(["pkgutil", "--pkgs"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
      if proc.returncode == 0:
        for ln in proc.stdout.splitlines():
          pid = ln.strip()
          if pid and not _is_apple_identifier(pid) and snap_matcher.match(pid):
            matched_pkgs.append(pid)
    except (OSError, subprocess.SubprocessError):
      pass

  return {
      "os": "darwin",
      "mode": "snapshot",
      "target": target,
      "user_context": user_ctx,
      "warnings": launch_warnings,
      "probe_status": {},
      "matched_app_bundles": matched_bundles,
      "app_entries": app_entries,
      "matched_launch_agents": matched_launch_agents,
      "matched_launch_daemons": matched_launch_daemons,
      "matched_pkg_receipts": matched_pkgs,
      "discovered_tokens": tokens,
      "bundle_ids": bundle_ids,
      "install_locations": install_locs,
  }
