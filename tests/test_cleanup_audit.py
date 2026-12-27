"""Comprehensive unit, security-regression, and read-only CLI integration tests."""

from __future__ import annotations

import codecs
import json
import os
import platform
import plistlib
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "os-cleanup-skill" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
  sys.path.insert(0, str(SCRIPTS_DIR))

from unittest import mock

from _common import (
    TargetMatcher,
    canonicalize_os_path,
    canonicalize_os_path_str,
    capture_fs_fingerprint,
    classify_protection,
    clean_publisher_token,
    format_bytes,
    is_secret_env_name,
    is_umbrella_publisher,
    make_finding,
    measure_path_size_info,
    normalize_win_extended_path,
    summarize_findings,
)
from _macos import (
    _build_installed_baseline,
    _matches_installed_bundle,
    extract_launchd_executable,
    parse_crontab_line_command,
    parse_sfltool_dumpbtm,
    parse_systemextensionsctl_list,
    parse_tmutil_local_snapshots,
    run_macos_bloat_scan,
    run_macos_inventory,
    run_macos_snapshot,
    scan_macos_root,
)
from _planner import (
    _emit_macos_commands,
    _emit_windows_commands,
    _split_windows_hive,
    compare_reports,
    generate_remediation_plan,
)
from _windows import (
    _classify_uninstall_entry,
    _scan_filesystem_remnants,
    _scan_scheduled_tasks,
    _scan_shortcuts,
    decode_userassist_name,
    expand_win_path,
    extract_executable_path,
    extract_path_with_type,
    parse_pca_file_lines,
    parse_pnputil_drivers,
    resolve_nt_device_path,
    run_windows_bloat_scan,
    run_windows_inventory,
    run_windows_snapshot,
)


class CommonLogicTests(unittest.TestCase):
  def test_target_matcher_and_publisher_sanitization(self) -> None:
    matcher = TargetMatcher(["Docker Desktop", "Go", "PostgreSQL"])
    self.assertTrue(matcher.match("com.docker.docker"))
    self.assertTrue(matcher.match("DockerDesktop.exe"))
    # Generic stop words & corporate suffixes must not trigger false matches.
    self.assertEqual(matcher.match(r"C:\Program Files\RemoteDesktop\rdp.exe"), [])
    self.assertEqual(matcher.match(r"C:\Program Files\Google\Chrome\chrome.exe"), [])
    self.assertTrue(matcher.match("/opt/homebrew/bin/go"))
    self.assertTrue(matcher.match("PostgreSQL 17"))

    # Compound product names must NEVER split on CamelCase into colliding half-words!
    compound = TargetMatcher(["MySQL", "PostgreSQL", "SumatraPDF", "VirtualBox", "Visual Studio Code", "Unity"])
    self.assertEqual(compound.match("The Git Development Community"), [])
    self.assertEqual(compound.match(r"C:\Program Files\Microsoft Visual Studio\2022\Community\devenv.exe"), [])
    self.assertTrue(compound.match(r"C:\Program Files\UnityHub\UnityHub.exe"))
    self.assertEqual(compound.match(r"C:\ProgramData\ASUS\MyASUS"), [])
    self.assertEqual(compound.match(r"PowerToys.FindMyMouse.dll"), [])
    self.assertEqual(compound.match(r"C:\Users\Alice\AppData\Roaming\Signal\sql"), [])
    self.assertEqual(compound.match(r"C:\Program Files\DB Browser for SQLite\SQLCipher.exe"), [])
    self.assertEqual(compound.match(r"PowerToys.PdfPreviewHandlerCpp.dll"), [])
    self.assertEqual(compound.match(r"MSEdgePDF_.pdf"), [])
    self.assertEqual(compound.match(r"C:\Program Files\ASUS\Virtual Pet\Virtual Pet.exe"), [])
    self.assertEqual(compound.match(r"NVIDIA Virtual Audio"), [])
    self.assertEqual(compound.match(r"Microsoft Outlook Mailbox"), [])
    self.assertEqual(compound.match(r"Microsoft Visual C++ Redistributable"), [])
    self.assertTrue(compound.match(r"C:\Program Files\MySQL\MySQL Workbench 8.0\MySQLWorkbench.exe"))
    self.assertTrue(compound.match(r"C:\Users\Alice\AppData\Local\SumatraPDF-data"))
    self.assertTrue(compound.match(r"C:\Program Files\Oracle\VirtualBox\VirtualBoxVM.exe"))
    self.assertTrue(compound.match(r"Visual Studio Code"))

    # Umbrella publisher filtering prevents snapshot token explosions.
    self.assertTrue(is_umbrella_publisher("Microsoft Corporation"))
    self.assertTrue(is_umbrella_publisher("Google LLC"))
    self.assertTrue(is_umbrella_publisher("Adobe Inc."))
    self.assertEqual(clean_publisher_token("Microsoft Corporation"), "")
    self.assertEqual(clean_publisher_token("Blackmagic Design Pty Ltd"), "blackmagic design")

  def test_protection_guardrails_p0_hardening(self) -> None:
    # Windows core + child files inside Windows\Installer + registry root keys + non-C personal dirs
    self.assertTrue(classify_protection(r"C:\Windows\Installer", os_name="windows")[0])
    self.assertTrue(classify_protection(r"C:\Windows\Installer\1a2b3c.msi", os_name="windows")[0])
    self.assertTrue(classify_protection(r"C:\Program Files\WindowsApps\Foo", os_name="windows")[0])
    self.assertTrue(classify_protection(r"C:\Users\Alice\.ssh", os_name="windows")[0])
    self.assertTrue(classify_protection(r"D:\Users\Alice\Documents", os_name="windows")[0])
    self.assertTrue(classify_protection(r"HKLM\SOFTWARE", os_name="windows", kind="registry_key")[0])
    self.assertTrue(classify_protection(r"HKLM\SYSTEM\CurrentControlSet\Services", os_name="windows", kind="registry_key")[0])
    self.assertFalse(classify_protection(r"HKLM\SYSTEM\CurrentControlSet\Services\DeadVendorSvc", os_name="windows", kind="registry_key")[0])
    self.assertTrue(classify_protection(r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Secure Preferences", os_name="windows")[0])

    # Active running process MUST protect its parent directory as well as exact binary!
    active = {r"C:\Program Files\Docker\Docker Desktop.exe"}
    self.assertTrue(classify_protection(r"C:\Program Files\Docker", active_paths=active, os_name="windows")[0])
    self.assertFalse(classify_protection(r"C:\Program Files\DockerOld", active_paths=active, os_name="windows")[0])

    # macOS core, home root, and ~/Library category roots
    self.assertTrue(classify_protection("/System/Library/CoreServices/Finder.app", os_name="darwin")[0])
    self.assertTrue(classify_protection("/Users/alice", os_name="darwin")[0])
    self.assertTrue(classify_protection("/Users/alice/Library", os_name="darwin")[0])
    self.assertTrue(classify_protection("/Users/alice/Library/Application Support", os_name="darwin")[0])
    self.assertTrue(classify_protection("/Users/alice/Library/Mobile Documents", os_name="darwin")[0])
    self.assertTrue(classify_protection("/Users/alice/.gemini", os_name="darwin")[0])
    self.assertFalse(classify_protection("/Users/alice/Library/Caches/com.deleted.app", os_name="darwin")[0])

  def test_size_estimated_flag_and_deterministic_id(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      for i in range(5):
        (Path(td) / f"f{i}.bin").write_bytes(b"x" * 100)
      sz, est = measure_path_size_info(td, max_files=3)
      self.assertEqual(sz, 300)
      self.assertTrue(est)
      sz_all, est_all = measure_path_size_info(td, max_files=10)
      self.assertEqual(sz_all, 500)
      self.assertFalse(est_all)

    f1 = make_finding(os_name="windows", layer="broken_shortcut", kind="file", location=r"C:\a.lnk", name="a.lnk", reason="dead", size_bytes=1536, size_estimated=True)
    f2 = make_finding(os_name="windows", layer="broken_shortcut", kind="file", location=r"C:\a.lnk", name="a.lnk", reason="dead")
    self.assertEqual(f1["id"], f2["id"])
    self.assertEqual(f1["size_human"], "1.50 KB+")
    self.assertEqual(format_bytes(1536), "1.50 KB")


class WindowsParserTests(unittest.TestCase):
  def test_extract_executable_path_variants(self) -> None:
    self.assertEqual(
        extract_executable_path(r'"C:\Program Files\Example App\app.exe" --minimized'),
        r"C:\Program Files\Example App\app.exe",
    )
    self.assertEqual(
        extract_executable_path(r"C:\Program Files (x86)\Vendor Tool\tool.exe,0"),
        r"C:\Program Files (x86)\Vendor Tool\tool.exe",
    )
    self.assertEqual(
        extract_executable_path(r'rundll32.exe "C:\Tools\helper.dll",EntryPoint'),
        r"C:\Tools\helper.dll",
    )
    os.environ["MOCK_PF_DIR"] = r"C:\Program Files (x86)"
    try:
      self.assertEqual(
          extract_executable_path(r"%MOCK_PF_DIR%\Windows Media Player\mplayer2.exe --flag"),
          r"C:\Program Files (x86)\Windows Media Player\mplayer2.exe",
      )
    finally:
      os.environ.pop("MOCK_PF_DIR", None)
    self.assertEqual(
        extract_executable_path(r'""C:\Tools\My App\svc.exe""'),
        r"C:\Tools\My App\svc.exe",
    )
    self.assertEqual(extract_executable_path("msiexec.exe /x {12345678-1234-1234-1234-1234567890AB}"), "")
    self.assertEqual(extract_executable_path("@shell32.dll,-100"), "")

  def test_userassist_rot13_and_pca_and_pnputil(self) -> None:
    encoded = codecs.encode(r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe", "rot_13")
    self.assertTrue(decode_userassist_name(encoded).lower().endswith(r"\system32\notepad.exe"))

    sample = "C:\\Tools\\Dead.exe|12345\nC:\\Tools\\Dead.exe|99999\nUWP!foo|1\n"
    self.assertEqual(parse_pca_file_lines(sample), [r"C:\Tools\Dead.exe"])

    localized = """Microsoft PnP Utility

Published:          oem42.inf
Original:           badvendor_ext.inf
Provider:           BadVendor Corp
Class Name:         Extension
Driver Version:     05/12/2023 2.0.1.0

Published Name:     oem11.inf
Original Name:      goodvendor.inf
Provider Name:      GoodVendor
Class Name:         HIDClass
Driver Version:     01/02/2024 1.2.3.4
"""
    parsed = parse_pnputil_drivers(localized)
    self.assertEqual(len(parsed), 2)
    self.assertEqual(parsed[0]["published_name"], "oem42.inf")
    self.assertEqual(parsed[0]["provider"], "BadVendor Corp")
    self.assertEqual(parsed[1]["original_name"], "goodvendor.inf")


class MacOSScannerTests(unittest.TestCase):
  def _build_mock_macos(self, tmp: Path) -> tuple[Path, Path]:
    root = tmp / "root"
    home = tmp / "home"
    # Active normal app + active 3-letter app (VLC)
    for app_name, bid, exe in [
        ("ActiveApp", "com.activevendor.activeapp", "ActiveApp"),
        ("VLC", "org.videolan.vlc", "VLC"),
    ]:
      contents = root / "Applications" / f"{app_name}.app" / "Contents"
      contents.mkdir(parents=True)
      with open(contents / "Info.plist", "wb") as fh:
        plistlib.dump({
            "CFBundleIdentifier": bid,
            "CFBundleName": app_name,
            "CFBundleShortVersionString": "1.2.3",
            "CFBundleExecutable": exe,
        }, fh, fmt=plistlib.FMT_BINARY)
      (contents / "data.bin").write_bytes(b"A" * 2048)

    # Homebrew Cellar active CLI (ripgrep) + orphaned non-empty Caskroom cask (OldCask.app missing!)
    (root / "opt" / "homebrew" / "Cellar" / "ripgrep").mkdir(parents=True)
    orphan_cask = root / "opt" / "homebrew" / "Caskroom" / "oldcask" / "1.0" / "OldCask.app"
    orphan_cask.mkdir(parents=True)
    (orphan_cask / "stub").write_bytes(b"123")

    # Active app & 3-letter app & Apple containers (must NOT be flagged in audit)
    active_c = home / "Library" / "Containers" / "com.activevendor.activeapp"
    active_c.mkdir(parents=True)
    with open(active_c / ".com.apple.containermanagerd.metadata.plist", "wb") as fh:
      plistlib.dump({"MCMMetadataIdentifier": "com.activevendor.activeapp"}, fh)
    (home / "Library" / "Preferences").mkdir(parents=True)
    (home / "Library" / "Preferences" / "org.videolan.vlc.plist").write_bytes(b"vlc")
    (home / "Library" / "Containers" / "com.apple.Safari").mkdir(parents=True)

    # Depth-2 vendor subfolder under Application Support (e.g. JetBrains/PyCharm2025)
    jb_sub = home / "Library" / "Application Support" / "JetBrains" / "PyCharm2025"
    jb_sub.mkdir(parents=True)
    (jb_sub / "settings.xml").write_text("<xml/>", encoding="utf-8")

    # Modern macOS Daemon Containers + SyncedPreferences + Saved State + Group Containers
    (home / "Library" / "Daemon Containers" / "com.ghostvendor.daemon").mkdir(parents=True)
    (home / "Library" / "Daemon Containers" / "com.ghostvendor.daemon" / "x").write_bytes(b"1")
    (home / "Library" / "SyncedPreferences").mkdir(parents=True)
    (home / "Library" / "SyncedPreferences" / "com.ghostvendor.ghostapp.plist").write_bytes(b"1")

    dead_saved = home / "Library" / "Saved Application State" / "com.ghostvendor.ghostapp.savedState"
    dead_saved.mkdir(parents=True)
    (dead_saved / "data.data").write_bytes(b"abc" * 50)

    dead_group = home / "Library" / "Group Containers" / "AB12CD34EF.com.ghostvendor.shared"
    dead_group.mkdir(parents=True)
    (dead_group / "cache.db").write_bytes(b"123456")

    la_dir = home / "Library" / "LaunchAgents"
    la_dir.mkdir(parents=True)
    with open(la_dir / "com.ghostvendor.agent.plist", "wb") as fh:
      plistlib.dump({
          "Label": "com.ghostvendor.agent",
          "ProgramArguments": ["/Applications/GhostApp.app/Contents/MacOS/GhostAgent", "--daemon"],
      }, fh)

    nm_dir = home / "Library" / "Application Support" / "Google" / "Chrome" / "NativeMessagingHosts"
    nm_dir.mkdir(parents=True)
    (nm_dir / "com.ghostvendor.host.json").write_text(
        json.dumps({"name": "com.ghostvendor.host", "path": "/Applications/GhostApp.app/Contents/MacOS/host"}),
        encoding="utf-8",
    )

    # Bloat directories (including VM containers that MUST be risk="high")
    for rel, size in [
        ("Library/Containers/com.docker.docker/disk.raw", 5000),
        (".orbstack/vm.img", 4000),
        (".lima/default/diffdisk", 3000),
        ("Library/Developer/Xcode/DerivedData/tmp.o", 2000),
        ("Library/Developer/Xcode/Archives/app.xcarchive", 2500),
        ("Library/Application Support/Code/Cache/c.bin", 1000),
    ]:
      p = home / rel
      p.parent.mkdir(parents=True, exist_ok=True)
      p.write_bytes(b"0" * size)

    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_ed25519").write_text("PRIVATE", encoding="utf-8")
    return root, home

  def test_macos_audit_hunt_inventory_and_bloat_risks(self) -> None:
    with tempfile.TemporaryDirectory() as td:
      root, home = self._build_mock_macos(Path(td))
      audit = scan_macos_root(
          mode="audit",
          targets=[],
          limit=100,
          fs_root=root,
          home=home,
          live_system_probes=False,
      )
      locs = {f["location"] for f in audit["findings"]}
      layers = {f["layer"] for f in audit["findings"]}
      self.assertIn("launch_agent", layers)
      self.assertIn("daemon_container", layers)
      self.assertIn("synced_preferences", layers)
      self.assertIn("saved_state", layers)
      self.assertIn("browser_native_host", layers)
      self.assertIn("homebrew_caskroom", layers)
      # Active apps (including 3-letter VLC) & Apple containers must NOT be flagged!
      self.assertFalse(any("com.activevendor.activeapp" in loc for loc in locs))
      self.assertFalse(any("org.videolan.vlc" in loc for loc in locs))
      self.assertFalse(any("com.apple.Safari" in loc for loc in locs))

      # Depth-2 vendor subfolder hunt (JetBrains/PyCharm2025)
      jb_hunt = scan_macos_root(
          mode="hunt",
          targets=["PyCharm"],
          limit=50,
          fs_root=root,
          home=home,
          live_system_probes=False,
      )
      self.assertTrue(any("PyCharm2025" in f["location"] for f in jb_hunt["findings"]))

      # Snapshot + inventory checks
      snap = run_macos_snapshot("ActiveApp", fs_root=root, home=home)
      self.assertEqual(snap["bundle_ids"], ["com.activevendor.activeapp"])
      inv = run_macos_inventory(limit=20, fs_root=root, home=home, live_system_probes=False)
      self.assertEqual(inv["pagination"]["total_items"], 2)

      # P0 regression test: Docker / OrbStack / Lima / Xcode Archives MUST be risk="high"!
      bloat = run_macos_bloat_scan(limit=50, home=home)
      risk_by_name = {f["name"]: f["risk"] for f in bloat["findings"]}
      self.assertEqual(risk_by_name["Docker Desktop VM data"], "high")
      self.assertEqual(risk_by_name["OrbStack data"], "high")
      self.assertEqual(risk_by_name["Lima VMs"], "high")
      self.assertEqual(risk_by_name["Xcode Archives"], "high")
      self.assertEqual(risk_by_name["Xcode DerivedData"], "low")
      self.assertEqual(risk_by_name["VS Code Cache"], "low")

      # macOS zsh script safety: zero AppleScript Finder string injection & zero silent rm -rf fallback
      hunt = scan_macos_root(
          mode="hunt",
          targets=["GhostApp", "GhostVendor"],
          limit=100,
          fs_root=root,
          home=home,
          live_system_probes=False,
      )
      out_scripts = Path(td) / "mac_scripts"
      plan = generate_remediation_plan(
          hunt,
          ids=None,
          risks=["low", "medium"],
          layers=None,
          include_elevated=True,
          script_dir=str(out_scripts),
      )
      self.assertGreater(plan["user_actions_count"], 0)
      user_sh = Path(plan["generated_scripts"]["user_script"]).read_text(encoding="utf-8")
      self.assertIn("launchctl bootout", user_sh)
      self.assertIn("/usr/bin/trash", user_sh)
      self.assertIn("trashItemAtURLResultingItemURLError", user_sh)
      self.assertNotIn('tell application \\"Finder\\"', user_sh)
      self.assertNotIn('|| rm -rf "$p"', user_sh)

  def test_real_sfltool_dumpbtm_and_tmutil_and_sys_ext_parsers(self) -> None:
    # Real macOS Ventura/Sonoma/Sequoia `sudo sfltool dumpbtm` output format!
    real_btm = """========================
Records for UID 501
========================
#1
UUID: 68D88F8B-A750-4A4D-AD31-520E2436FE9F
Name: LuLu
Developer Name: (null)
Team Identifier: VBG97UB4TA
Type: app (0x2)
Disposition: [enabled allowed visible notified] (11)
Identifier: anchor apple generic and identifier "com.objective-see.lulu.app" and certificate leaf
URL: file:///Applications/LuLu%20App.app/
Executable Path: (null)
Generation: 2
Parent Identifier: (null)

#2
UUID: 17A60CB8-537A-44D1-A6F8-2EBD22439076
Name: AGSService
Developer Name: Adobe Creative Cloud
Team Identifier: JQ525L2MZD
Type: curated legacy daemon (0x90010)
Disposition: [enabled allowed visible notified] (11)
Identifier: Adobe_Genuine_Software_Integrity_Service
URL: file:///Library/LaunchDaemons/com.adobe.agsservice.plist
Executable Path: /Library/Application Support/Adobe/AdobeGCClient/AGSService
Assoc. Bundle IDs: [com.adobe.acc.AdobeCreativeCloud]
Parent Identifier: Adobe Creative Cloud
"""
    parsed = parse_sfltool_dumpbtm(real_btm)
    self.assertEqual(len(parsed), 2)
    self.assertEqual(parsed[0]["bundle_identifier"], "com.objective-see.lulu.app")
    self.assertEqual(parsed[0]["url_path"], "/Applications/LuLu App.app")
    self.assertEqual(parsed[0]["executable_path"], "")
    self.assertEqual(parsed[1]["bundle_identifier"], "com.adobe.acc.AdobeCreativeCloud")
    self.assertEqual(parsed[1]["executable_path"], "/Library/Application Support/Adobe/AdobeGCClient/AGSService")

    # tmutil header-only output MUST return 0 snapshots
    self.assertEqual(parse_tmutil_local_snapshots("Snapshots for disk /:\n"), [])
    self.assertEqual(
        len(parse_tmutil_local_snapshots("Snapshots for disk /:\ncom.apple.TimeMachine.2026-01-01-120000.local\n")),
        1,
    )

    # systemextensionsctl list parser
    sysext_out = "*\t*\tUBF8T346G9\tcom.vendor.netext (2.1/4)\tVendor NetExt\t[terminated waiting to uninstall]\n"
    exts = parse_systemextensionsctl_list(sysext_out)
    self.assertEqual(len(exts), 1)
    self.assertEqual(exts[0]["bundle_id"], "com.vendor.netext")
    self.assertIn("waiting to uninstall", exts[0]["state"])

    self.assertEqual(
        extract_launchd_executable({"ProgramArguments": ["/usr/bin/open", "-a", "/Applications/Foo.app"]}),
        "/Applications/Foo.app",
    )


class PlannerAndVerifyTests(unittest.TestCase):
  def test_plan_fail_closed_and_windows_p0_fixes(self) -> None:
    report = {
        "os": "windows",
        "mode": "hunt",
        "pagination": {"total_findings": 6, "returned_findings": 5, "truncated": True},
        "system": {"free_bytes": 1000},
        "findings": [
            make_finding(
                os_name="windows",
                layer="broken_shortcut",
                kind="file",
                location=r"C:\Users\Test\Desktop\Dead App.lnk",
                name="Dead App.lnk",
                reason="broken",
                risk="low",
                size_bytes=512,
            ),
            make_finding(
                os_name="windows",
                layer="shell_muicache",
                kind="registry_value",
                location=r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
                name=r"C:\Tools\App[1]\setup.exe.FriendlyAppName",
                reason="dead bracket value",
                risk="low",
            ),
            make_finding(
                os_name="windows",
                layer="user_dot_dir",
                kind="dir",
                location=r"C:\Users\Test\.ssh",
                name=".ssh",
                reason="must stay protected",
                risk="low",
                size_bytes=2048,
            ),
            make_finding(
                os_name="windows",
                layer="execution_trace_pca",
                kind="line_entry",
                location=r"C:\Windows\appcompat\pca\PcaAppLaunchDic.txt",
                name=r"C:\Tools\Gone.exe",
                target_path=r"C:\Tools\Gone.exe",
                reason="dead PCA entry",
                risk="high",
                requires_elevation=True,
            ),
            make_finding(
                os_name="windows",
                layer="env_path",
                kind="line_entry",
                location=r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\Path",
                name=r"C:\DeletedTool\bin",
                target_path=r"C:\DeletedTool\bin",
                reason="dead machine PATH",
                risk="high",
                requires_elevation=True,
            ),
        ],
    }

    # Fail-closed when no selector is provided!
    with self.assertRaises(ValueError):
      generate_remediation_plan(report, ids=None, risks=None, layers=None, include_elevated=False, script_dir=None)

    with tempfile.TemporaryDirectory() as td:
      all_ids = [f["id"] for f in report["findings"]]
      plan = generate_remediation_plan(
          report,
          ids=all_ids,
          risks=None,
          layers=None,
          include_elevated=True,
          script_dir=td,
          permanent=False,
      )
      self.assertEqual(plan["delete_mode"], "soft_delete_reversible")
      self.assertEqual(plan["user_actions_count"], 2)
      self.assertEqual(plan["elevated_actions_count"], 2)
      self.assertEqual(plan["skipped_count"], 1)
      self.assertEqual(plan["skipped_items"][0]["location"], r"C:\Users\Test\.ssh")

      user_ps1 = Path(plan["generated_scripts"]["user_script"]).read_text(encoding="utf-8-sig")
      # Default Windows user file cleanup uses Recycle Bin soft-delete & literal .NET Registry API!
      self.assertIn("-UseRecycleBin", user_ps1)
      self.assertIn("SendToRecycleBin", user_ps1)
      self.assertIn("Remove-RegValueLiteral", user_ps1)
      self.assertNotIn("Remove-ItemProperty", user_ps1)
      self.assertIn('"$BackupRoot\\reg_', user_ps1)

      admin_ps1 = Path(plan["generated_scripts"]["elevated_script"]).read_text(encoding="utf-8-sig")
      # P0 regression checks: byte-preserving ANSI PCA + original ValueKind PATH preservation!
      self.assertIn("ANSICodePage", admin_ps1)
      self.assertIn("ReadAllBytes", admin_ps1)
      self.assertIn("DoNotExpandEnvironmentNames", admin_ps1)
      self.assertIn("GetValueKind('Path')", admin_ps1)
      self.assertNotIn("SetEnvironmentVariable", admin_ps1)
      self.assertNotIn(".ssh", admin_ps1)

      # Truncated `before` suppresses false newly_detected_count inflation in `verify`
      after = {
          "os": "windows",
          "mode": "hunt",
          "pagination": {"total_findings": 2, "returned_findings": 2, "truncated": False},
          "system": {"free_bytes": 5096},
          "findings": [
              report["findings"][2],
              make_finding(os_name="windows", layer="broken_shortcut", kind="file", location=r"C:\other.lnk", name="other.lnk", reason="previously truncated"),
          ],
      }
      ver = compare_reports(report, after)
      self.assertEqual(ver["resolved_count"], 4)
      self.assertEqual(ver["newly_detected_count"], 0)
      self.assertTrue(ver["before_was_truncated"])

  def test_bom_backup_container_dirs_and_locale_invariant_lowering(self) -> None:
    win_report = {
        "os": "windows",
        "mode": "bloat",
        "findings": [
            make_finding(
                os_name="windows",
                layer="os_temp",
                kind="dir",
                location=r"C:\Users\John Doe\AppData\Local\Temp",
                name="User Temp",
                reason="temp bloat",
                risk="low",
                requires_elevation=False,
            ),
            make_finding(
                os_name="windows",
                layer="env_path",
                kind="line_entry",
                location=r"HKCU\Environment\Path",
                name=r"C:\Users\John Doe\AppData\Local\Programs\OpenAI\Codex\bin",
                reason="dead PATH",
                risk="medium",
                requires_elevation=False,
            ),
            make_finding(
                os_name="windows",
                layer="execution_trace_pca",
                kind="line_entry",
                location=r"C:\Windows\appcompat\pca\PcaAppLaunchDic.txt",
                name="dead.exe",
                target_path=r"C:\Intel\dead.exe",
                reason="dead PCA",
                risk="low",
                requires_elevation=True,
            ),
        ],
    }
    mac_report = {
        "os": "darwin",
        "mode": "bloat",
        "findings": [
            make_finding(
                os_name="darwin",
                layer="trash",
                kind="dir",
                location="/Users/demo/.Trash",
                name="User Trash",
                reason="trash",
                risk="medium",
                requires_elevation=False,
            ),
            make_finding(
                os_name="darwin",
                layer="os_temp",
                kind="dir",
                location="/Users/demo/tmp/app_temp_cache",
                name="Temp Cache",
                reason="temp cache",
                risk="low",
                requires_elevation=False,
            ),
            make_finding(
                os_name="darwin",
                layer="crash_reports",
                kind="dir",
                location="/Users/demo/Library/Logs/DiagnosticReports",
                name="DiagnosticReports",
                reason="crash logs root stays protected",
                risk="low",
                requires_elevation=False,
            ),
            make_finding(
                os_name="darwin",
                layer="app_logs",
                kind="dir",
                location="/Users/demo/Library/Logs",
                name="User Logs Root",
                reason="logs root stays protected",
                risk="low",
                requires_elevation=False,
            ),
        ],
    }
    with tempfile.TemporaryDirectory() as td:
      wdir = Path(td) / "win"
      w_plan = generate_remediation_plan(
          win_report,
          ids=None,
          risks=["low", "medium"],
          layers=None,
          include_elevated=True,
          script_dir=str(wdir),
          permanent=True,
      )
      u_raw = Path(w_plan["generated_scripts"]["user_script"]).read_bytes()
      a_raw = Path(w_plan["generated_scripts"]["elevated_script"]).read_bytes()
      # PowerShell 5.1 requires UTF-8 BOM for non-ASCII usernames/paths
      self.assertTrue(u_raw.startswith(b"\xef\xbb\xbf"))
      self.assertTrue(a_raw.startswith(b"\xef\xbb\xbf"))
      u_txt = u_raw.decode("utf-8-sig")
      a_txt = a_raw.decode("utf-8-sig")
      # BackupRoot MUST NOT live inside $env:TEMP, MUST separate user vs admin dirs, and os_temp MUST clear contents only!
      self.assertNotIn("Join-Path $env:TEMP", u_txt)
      self.assertIn("OsCleanupSkill\\backups", u_txt)
      self.assertIn("backup_user_", u_txt)
      self.assertIn("backup_admin_", a_txt)
      self.assertIn("Clear-DirContentsSafe -LiteralTarget", u_txt)
      # Turkish-I safe case-folding (.ToLowerInvariant, never .ToLower())
      self.assertIn(".ToLowerInvariant()", u_txt)
      self.assertIn(".ToLowerInvariant()", a_txt)
      self.assertNotIn(".ToLower()", u_txt)
      self.assertNotIn(".ToLower()", a_txt)

      mdir = Path(td) / "mac"
      m_plan = generate_remediation_plan(
          mac_report,
          ids=None,
          risks=["low", "medium"],
          layers=None,
          include_elevated=False,
          script_dir=str(mdir),
          permanent=False,
      )
      # ~/.Trash MUST be skipped in default soft-delete mode (+ ~/Library/Logs & DiagnosticReports protected).
      self.assertEqual(m_plan["skipped_count"], 3)
      m_raw = Path(m_plan["generated_scripts"]["user_script"]).read_bytes()
      # Zsh scripts MUST NOT have a UTF-8 BOM or CRLF before #!/usr/bin/env zsh
      self.assertFalse(m_raw.startswith(b"\xef\xbb\xbf"))
      self.assertNotIn(b"\r\n", m_raw)
      m_txt = m_raw.decode("utf-8")
      self.assertNotIn("/Users/demo/.Trash", m_txt)
      self.assertIn("clear_dir_contents '/Users/demo/tmp/app_temp_cache' trash", m_txt)

      # Explicit --permanent mode with dedicated single-ID selector IS required to empty ~/.Trash.
      m_perm = generate_remediation_plan(
          mac_report,
          ids=[mac_report["findings"][0]["id"]],
          risks=None,
          layers=None,
          include_elevated=False,
          script_dir=str(Path(td) / "mac_perm"),
          permanent=True,
      )
      self.assertEqual(m_perm["user_actions_count"], 1)
      m_perm_txt = Path(m_perm["generated_scripts"]["user_script"]).read_text(encoding="utf-8")
      self.assertIn("clear_dir_contents '/Users/demo/.Trash' permanent", m_perm_txt)

      # Untruncated verify must include detailed newly_detected_items (e.g. cascaded StartupApproved ghost)
      f_new = make_finding(
          os_name="windows",
          layer="startup_approved_ghost",
          kind="registry_value",
          location=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
          name="TeamsMachineInstaller",
          reason="cascaded ghost",
      )
      v_diff = compare_reports(
          {"os": "windows", "mode": "audit", "pagination": {"truncated": False}, "system": {"free_bytes": 100, "disk_volume": "C:\\"}, "findings": []},
          {"os": "windows", "mode": "audit", "pagination": {"truncated": False}, "system": {"free_bytes": 200, "disk_volume": "C:\\"}, "findings": [f_new]},
      )
      self.assertEqual(v_diff["newly_detected_count"], 1)
      self.assertEqual(len(v_diff["newly_detected_items"]), 1)
      self.assertEqual(v_diff["newly_detected_items"][0]["name"], "TeamsMachineInstaller")
      self.assertEqual(v_diff["observed_disk_volume"], "C:\\")


class HardeningRegressionTests(unittest.TestCase):
  """Regression tests for planner, guardrail, scanner, and verification hardening."""

  def test_planner_quoting_quarantine_and_registry_view_hardening(self) -> None:
    # Windows planner hardening: elevated quarantine, curly apostrophe quoting, multiline comment sanitization,
    # runtime RunStamp, Backup-RegKeyStrict, RegistryView, Firewall exact object match, stale script cleanup.
    win_report = {
        "os": "windows",
        "mode": "hunt",
        "targets": ["Ghost"],
        "findings": [
            make_finding(
                os_name="windows",
                layer="program_files",
                kind="dir",
                location="C:\\Program Files\\O\u2019Connor App",
                name="O\u2019Connor App",
                reason="Line1\nRemove-Item -Force C:\\important",
                risk="high",
                requires_elevation=True,
            ),
            make_finding(
                os_name="windows",
                layer="firewall_rule",
                kind="firewall_rule",
                location=r"UDP Query [1] C:\Ghost\app.exe",
                name="Ghost FW",
                reason="dead firewall",
                risk="medium",
                requires_elevation=True,
            ),
            make_finding(
                os_name="windows",
                layer="startup_run",
                kind="registry_value",
                location=r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                name="Ghost32",
                reason="dead 32-bit startup",
                risk="medium",
                requires_elevation=True,
                registry_view="32",
            ),
            make_finding(
                os_name="windows",
                layer="orphan_scheduled_task",
                kind="scheduled_task",
                location=r"\Ghost\Updater",
                name="Updater",
                reason="dead task",
                risk="high",
                requires_elevation=True,
            ),
            make_finding(
                os_name="windows",
                layer="broken_shortcut",
                kind="file",
                location=r"C:\Users\Demo\Desktop\Ghost.lnk",
                name="Ghost.lnk",
                reason="dead link",
                risk="low",
                requires_elevation=False,
            ),
        ],
    }
    with tempfile.TemporaryDirectory() as td:
      sdir = Path(td) / "scripts"
      plan = generate_remediation_plan(
          win_report,
          ids=[f["id"] for f in win_report["findings"]],
          risks=None,
          layers=None,
          include_elevated=True,
          script_dir=str(sdir),
          permanent=False,
      )
      # elevated file actions in default mode MUST use quarantine, NOT permanent!
      elev_modes = {a["layer"]: a["effective_delete_mode"] for a in plan["elevated_actions"]}
      self.assertEqual(elev_modes["program_files"], "quarantine")
      admin_ps1 = Path(plan["generated_scripts"]["elevated_script"]).read_text(encoding="utf-8-sig")
      # curly apostrophe U+2019 encoded via FromBase64String; multiline reason sanitized!
      self.assertIn("FromBase64String", admin_ps1)
      self.assertNotIn("\nRemove-Item -Force C:\\important", admin_ps1)
      # / 05 / 06 / 13 / 14 / 20 / 22 checks:
      self.assertIn("-UseQuarantine", admin_ps1)
      self.assertIn("$RunStamp = (Get-Date", admin_ps1)
      self.assertIn("Backup-RegKeyStrict", admin_ps1)
      self.assertIn("Test-AncestorReparsePoint", admin_ps1)
      self.assertIn("Test-TargetContainsRunningProcess", admin_ps1)
      self.assertIn("RegistryView]::Registry32", admin_ps1)
      self.assertIn("-View '32'", admin_ps1)
      self.assertIn("Export-ScheduledTask", admin_ps1)
      self.assertIn("Remove-FirewallRuleExact", admin_ps1)
      self.assertIn("if ($FailCount -gt 0) { exit 1 }", admin_ps1)

      # second user-only plan creates isolated plan subdir without touching first plan or sibling files!
      unrelated = sdir / "clean_admin.ps1"
      unrelated.write_text("# user custom file", encoding="utf-8")
      plan2 = generate_remediation_plan(
          win_report,
          ids=[win_report["findings"][-1]["id"]],
          risks=None,
          layers=None,
          include_elevated=False,
          script_dir=str(sdir),
          permanent=False,
      )
      self.assertNotEqual(plan2["plan_script_dir"], plan["plan_script_dir"])
      self.assertTrue(Path(plan2["generated_scripts"]["user_script"]).exists())
      self.assertNotIn("elevated_script", plan2["generated_scripts"])
      self.assertFalse((Path(plan2["plan_script_dir"]) / "clean_admin.ps1").exists())
      self.assertEqual(unrelated.read_text(encoding="utf-8"), "# user custom file")

      # macOS planner hardening:
      mac_rep = {
          "os": "darwin",
          "mode": "hunt",
          "targets": ["Ghost"],
          "findings": [
              make_finding(
                  os_name="darwin",
                  layer="system_launch_agent",
                  kind="file",
                  location="/Library/LaunchAgents/com.ghost.agent.plist",
                  name="com.ghost.agent.plist",
                  reason="line1\nrm -rf /",
                  risk="high",
                  requires_elevation=True,
              ),
              make_finding(
                  os_name="darwin",
                  layer="launch_daemon",
                  kind="file",
                  location="/Library/LaunchDaemons/com.ghost.daemon.plist",
                  name="com.ghost.daemon.plist",
                  reason="dead daemon",
                  risk="high",
                  requires_elevation=True,
              ),
              make_finding(
                  os_name="darwin",
                  layer="env_path",
                  kind="line_entry",
                  location="PATH",
                  name="/opt/ghost/bin",
                  reason="dead mac PATH",
                  risk="low",
                  requires_elevation=False,
              ),
              make_finding(
                  os_name="darwin",
                  layer="cron_entry",
                  kind="line_entry",
                  location="crontab:1",
                  name="crontab line 1",
                  reason="dead cron",
                  risk="medium",
                  requires_elevation=False,
              ),
              make_finding(
                  os_name="darwin",
                  layer="shell_rc_entry",
                  kind="line_entry",
                  location="/Users/demo/.zshrc:10",
                  name=".zshrc line 10",
                  reason="shell rc",
                  risk="medium",
                  requires_elevation=False,
              ),
          ],
      }
      mdir = Path(td) / "mac_scripts"
      mplan = generate_remediation_plan(
          mac_rep,
          ids=[f["id"] for f in mac_rep["findings"]],
          risks=None,
          layers=None,
          include_elevated=True,
          script_dir=str(mdir),
          permanent=False,
      )
      # PATH + cron + shell_rc are manual_actions (3), NOT user_actions (0)!
      self.assertEqual(mplan["user_actions_count"], 0)
      self.assertEqual(mplan["manual_actions_count"], 3)
      self.assertEqual(mplan["elevated_actions_count"], 2)
      sudo_zsh = Path(mplan["generated_scripts"]["elevated_script"]).read_text(encoding="utf-8")
      # multiline comment injection neutralized
      self.assertNotIn("\nrm -rf /", sudo_zsh)
      # atomic 0700 mktemp -d staging + mv -n
      self.assertIn("mktemp -d", sudo_zsh)
      self.assertIn("chmod 0700", sudo_zsh)
      self.assertIn("mv -n --", sudo_zsh)
      # /Library/LaunchAgents uses gui/$TARGET_UID (never gui/0),
      # verified via verify_fs_identity BEFORE bootout, and no broad input/output error ignore!
      self.assertIn('TARGET_UID="${SUDO_UID:-$(id -u)}"', sudo_zsh)
      self.assertIn('bootout_launchd_safe "gui/$TARGET_UID" \'/Library/LaunchAgents/com.ghost.agent.plist\' 1', sudo_zsh)
      self.assertIn('bootout_launchd_safe "system" \'/Library/LaunchDaemons/com.ghost.daemon.plist\' 1', sudo_zsh)
      self.assertNotIn("input/output error", sudo_zsh)
      self.assertIn('if [ "$FAIL_COUNT" -gt 0 ]; then exit 1; fi', sudo_zsh)

  def test_guardrails_browser_profiles_and_bundle_matching(self) -> None:
    # Browser profile roots protected (even when browser is closed), cache leaves allowed.
    for bpath, osn in [
        (r"C:\Users\Demo\AppData\Local\Google\Chrome", "windows"),
        (r"C:\Users\Demo\AppData\Local\Google\Chrome\User Data", "windows"),
        ("/Users/demo/Library/Application Support/Google/Chrome", "darwin"),
        ("/Users/demo/Library/Application Support/Mozilla/Firefox", "darwin"),
    ]:
      prot, _ = classify_protection(bpath, os_name=osn, kind="dir")
      self.assertTrue(prot, msg=f"Browser profile must be protected: {bpath}")
    cache_prot, _ = classify_protection(r"C:\Users\Demo\AppData\Local\Google\Chrome\User Data\Default\Cache", os_name="windows", kind="dir")
    self.assertFalse(cache_prot)

    # Any drive root (D:\, E:\), UNC share, /Volumes/Data, and \\?\ extended paths protected!
    for root_p, osn in [
        ("D:\\", "windows"),
        ("E:\\", "windows"),
        (r"\\?\D:\\", "windows"),
        (r"\\fileserver\shared", "windows"),
        (r"D:\Program Files", "windows"),
        ("/Volumes/ExternalDisk", "darwin"),
    ]:
      prot, _ = classify_protection(root_p, os_name=osn, kind="dir")
      self.assertTrue(prot, msg=f"Volume/share root must be protected: {root_p}")

    # Extended-length Win32 path parsing equals normal path parsing.
    self.assertEqual(
        extract_executable_path(r'\\?\C:\Program Files\My App\runner.exe --bg'),
        r"C:\Program Files\My App\runner.exe",
    )
    self.assertEqual(normalize_win_extended_path(r"\\?\UNC\srv\share\dir")[0], r"\\srv\share\dir")

    # Cloud & secret credential dirs protected.
    for cred_p, osn in [
        (r"C:\Users\Demo\.aws", "windows"),
        ("/Users/demo/.aws", "darwin"),
        ("/Users/demo/.kube", "darwin"),
        ("/Users/demo/.azure", "darwin"),
        ("/Users/demo/.config/gcloud", "darwin"),
    ]:
      prot, _ = classify_protection(cred_p, os_name=osn, kind="dir")
      self.assertTrue(prot, msg=f"Credential dir must be protected: {cred_p}")

    # Secret env var detection.
    self.assertTrue(is_secret_env_name("ACME_API_TOKEN"))
    self.assertTrue(is_secret_env_name("DB_PASSWORD"))
    self.assertFalse(is_secret_env_name("JAVA_HOME"))

    # Bundle ID matching must NOT prefix-bleed com.example.editor -> com.example.editorial!
    bm = TargetMatcher([], ["com.example.editor"])
    self.assertEqual(bm.match_exact_bundle_id("com.example.editor"), ["com.example.editor"])
    self.assertEqual(bm.match_exact_bundle_id("com.example.editorial"), [])
    self.assertEqual(bm.match("com.example.editorial"), [])
    self.assertTrue(bm.match("com.example.editor.plist"))

  def test_scanners_crontab_caskroom_and_verify_observability(self) -> None:
    # macOS crontab schedule parsing (never treat */5 as /5 binary!).
    self.assertEqual(parse_crontab_line_command("*/5 * * * * /usr/bin/true"), "/usr/bin/true")
    self.assertEqual(parse_crontab_line_command("@reboot /opt/custom/start.sh"), "/opt/custom/start.sh")
    self.assertEqual(parse_crontab_line_command("PATH=/usr/local/bin:/usr/bin"), "")
    self.assertEqual(parse_crontab_line_command("0 3 * * * /bin/sh -c 'echo hi'"), "")

    # Mixed multi-action Windows ScheduledTask -> advisory, NEVER removable scheduled_task!
    with tempfile.TemporaryDirectory() as td:
      existing_exe = Path(td) / "real_backup.exe"
      existing_exe.write_bytes(b"MZ")
      ps_mixed = {
          "scheduledTasks": [{
              "name": "MixedJob",
              "path": "\\Vendor\\",
              "isWinInbox": False,
              "actions": [
                  {"execute": r"C:\NonExistent\old_updater.exe", "args": "", "classId": ""},
                  {"execute": str(existing_exe), "args": "", "classId": ""},
              ],
          }]
      }
      t_findings = _scan_scheduled_tasks(ps_mixed, None, set())
      self.assertEqual(len(t_findings), 1)
      self.assertEqual(t_findings[0]["kind"], "advisory")

      # Stale InstallLocation + existing UninstallString -> conflicting (NOT ghost)!
      status_conf, _, _ = _classify_uninstall_entry({
          "install_location": r"C:\Missing\OldDir",
          "uninstall_string": f'"{existing_exe}" /uninstall',
          "quiet_uninstall_string": "",
          "display_icon": "",
      })
      self.assertEqual(status_conf, "conflicting")
      status_disc, _, _ = _classify_uninstall_entry({
          "install_location": r"Q:\UnmountedDrive\App",
          "uninstall_string": "",
          "quiet_uninstall_string": "",
          "display_icon": "",
      })
      self.assertEqual(status_disc, "conflicting")

      # Windows bloat protects Maven & JetBrains LocalHistory; inventory finds Scoop/WinGet/Choco.
      fake_home = Path(td) / "winhome"
      fake_pd = Path(td) / "ProgramData"
      (fake_home / ".m2" / "repository" / "local").mkdir(parents=True)
      (fake_home / ".m2" / "repository" / "local" / "custom.jar").write_bytes(b"JAR")
      (fake_home / "AppData" / "Local" / "JetBrains" / "PyCharm2025" / "caches").mkdir(parents=True)
      (fake_home / "AppData" / "Local" / "JetBrains" / "PyCharm2025" / "caches" / "idx.dat").write_bytes(b"CACHE")
      (fake_home / "AppData" / "Local" / "JetBrains" / "PyCharm2025" / "LocalHistory").mkdir(parents=True)
      (fake_home / "AppData" / "Local" / "JetBrains" / "PyCharm2025" / "LocalHistory" / "changes.storage").write_bytes(b"UNCOMMITTED")
      wbloat = run_windows_bloat_scan(50, user_home=fake_home)
      by_name = {f["name"]: f for f in wbloat["findings"]}
      maven_hit = [f for f in wbloat["findings"] if ".m2" in f["location"]][0]
      self.assertEqual(maven_hit["kind"], "advisory")
      self.assertIn("JetBrains PyCharm2025 (caches)", by_name)
      self.assertFalse(any("LocalHistory" in f["location"] for f in wbloat["findings"]))

      (fake_home / "scoop" / "apps" / "ripgrep" / "current").mkdir(parents=True)
      (fake_home / "scoop" / "apps" / "ripgrep" / "current" / "manifest.json").write_text('{"version":"14.1"}', encoding="utf-8")
      (fake_home / "AppData" / "Local" / "Microsoft" / "WinGet" / "Packages" / "BurntSushi.ripgrep_abc").mkdir(parents=True)
      (fake_home / "AppData" / "Local" / "Microsoft" / "WinGet" / "Packages" / "BurntSushi.ripgrep_abc" / "rg.exe").write_bytes(b"EXE")
      (fake_pd / "chocolatey" / "lib" / "jq").mkdir(parents=True)
      (fake_pd / "chocolatey" / "lib" / "jq" / "jq.exe").write_bytes(b"EXE")
      winv = run_windows_inventory(50, user_home=fake_home, prog_data_override=fake_pd, live_system_probes=False)
      pkg_types = {a["type"] for a in winv["apps"]}
      self.assertTrue({"scoop", "winget_portable", "chocolatey"}.issubset(pkg_types))

      # on mock macOS tree!
      mroot = Path(td) / "macroot"
      mhome = mroot / "Users" / "tester"
      for app_name, bid, extra_info in [
          ("Editor.app", "com.example.editor", {"com.apple.security.application-groups": ["TEAM123456.shared.vault"]}),
          ("Editorial.app", "com.example.editorial", {}),
          ("Extra1.app", "com.extra.one", {}),
      ]:
        ip = mroot / "Applications" / app_name / "Contents" / "Info.plist"
        ip.parent.mkdir(parents=True, exist_ok=True)
        payload = {"CFBundleIdentifier": bid, "CFBundleName": app_name[:-4]}
        payload.update(extra_info)
        with open(ip, "wb") as fh:
          plistlib.dump(payload, fh)

      # shared Group Container owned via entitlement MUST NOT be flagged as orphan!
      gc_shared = mhome / "Library" / "Group Containers" / "TEAM123456.shared.vault"
      gc_shared.mkdir(parents=True)
      (gc_shared / "data.sqlite").write_bytes(b"SQLITE")
      gc_unknown = mhome / "Library" / "Group Containers" / "group.com.mystery.suite"
      gc_unknown.mkdir(parents=True)
      (gc_unknown / "db.sqlite").write_bytes(b"DB")

      # malformed null JSON manifest alongside valid manifest MUST NOT crash audit!
      nmh = mhome / "Library" / "Application Support" / "Google" / "Chrome" / "NativeMessagingHosts"
      nmh.mkdir(parents=True)
      (nmh / "bad_null.json").write_text("null", encoding="utf-8")
      (nmh / "dead_valid.json").write_text('{"path": "/nonexistent/host_bin"}', encoding="utf-8")

      # /Library/Extensions/*.kext MUST be advisory even in hunt mode!
      kext = mroot / "Library" / "Extensions" / "EditorDriver.kext"
      kext.mkdir(parents=True)
      (kext / "Info.plist").write_text("kext", encoding="utf-8")

      # LaunchAgent captured in snapshot!
      la = mhome / "Library" / "LaunchAgents" / "com.example.editor.plist"
      la.parent.mkdir(parents=True)
      with open(la, "wb") as fh:
        plistlib.dump({"Label": "com.example.editor", "Program": "/Applications/Editor.app/Contents/MacOS/Editor"}, fh)

      # broken.app symlink inside Caskroom!
      cask_broken = mroot / "opt" / "homebrew" / "Caskroom" / "gonecask" / "1.0"
      cask_broken.mkdir(parents=True)
      try:
        os.symlink("/Applications/GoneCask.app", cask_broken / "GoneCask.app")
        symlink_supported = True
      except OSError:
        symlink_supported = False

      maudit = scan_macos_root(mode="audit", targets=[], limit=100, fs_root=mroot, home=mhome, live_system_probes=False)
      # verified: warning emitted AND dead_valid.json still detected!
      self.assertTrue(any("bad_null.json" in w["message"] for w in maudit["warnings"]))
      self.assertTrue(any("dead_valid.json" in f["location"] for f in maudit["findings"]))
      # verified: entitled shared.vault NOT flagged; unknown non-empty Group Container is advisory!
      self.assertFalse(any("shared.vault" in f["location"] for f in maudit["findings"]))
      unk_gc = [f for f in maudit["findings"] if "com.mystery.suite" in f["location"]]
      self.assertEqual(len(unk_gc), 1)
      self.assertEqual(unk_gc[0]["kind"], "advisory")
      if symlink_supported:
        self.assertTrue(any(f["layer"] == "homebrew_caskroom" and f["name"] == "gonecask" for f in maudit["findings"]))

      # verified in hunt mode!
      mhunt = scan_macos_root(
          mode="hunt",
          targets=[],
          extra_bundle_ids=["com.example.editor"],
          limit=100,
          fs_root=mroot,
          home=mhome,
          live_system_probes=False,
      )
      app_hits = [f["location"] for f in mhunt["findings"] if f["layer"] == "installed_app_bundle"]
      self.assertTrue(any("Editor.app" in p for p in app_hits))
      self.assertFalse(any("Editorial.app" in p for p in app_hits))
      mhunt_kext = scan_macos_root(mode="hunt", targets=["EditorDriver"], limit=50, fs_root=mroot, home=mhome, live_system_probes=False)
      kext_hits = [f for f in mhunt_kext["findings"] if f["layer"] == "kernel_extension"]
      self.assertEqual(len(kext_hits), 1)
      self.assertEqual(kext_hits[0]["kind"], "advisory")

      # verified: macOS snapshot returns matched_launch_agents!
      msnap = run_macos_snapshot("Editor", fs_root=mroot, home=mhome)
      self.assertEqual(len(msnap["matched_launch_agents"]), 1)

      # verified: macOS inventory --limit 1 calls mdls at most once!
      with mock.patch("shutil.which", return_value="/usr/bin/mdls"), mock.patch("subprocess.run") as mrun:
        mrun.return_value = mock.Mock(returncode=0, stdout="2026-11-01 00:00:00 +0000\n")
        minv = run_macos_inventory(limit=1, fs_root=mroot, home=mhome, live_system_probes=True)
        self.assertEqual(len(minv["apps"]), 1)
        self.assertEqual(mrun.call_count, 1)

    # verify scope checks & indeterminate classification on truncated or degraded probes!
    f1 = make_finding(os_name="darwin", layer="app_support", kind="dir", location="/Users/d/Library/Application Support/X", name="X", reason="r")
    f2 = make_finding(os_name="darwin", layer="saved_state", kind="dir", location="/Users/d/Library/Saved Application State/Y.savedState", name="Y", reason="r")
    before_rep = {
        "os": "darwin",
        "mode": "hunt",
        "targets": ["X"],
        "bundle_ids": [],
        "pagination": {"total_findings": 2, "returned_findings": 2, "truncated": False},
        "system": {"free_bytes": 1000, "disk_volume": "/Users/d"},
        "findings": [f1, f2],
    }
    # Truncated after -> missing f2 MUST be indeterminate, NOT resolved!
    after_trunc = dict(before_rep, pagination={"total_findings": 2, "returned_findings": 1, "truncated": True}, findings=[f1])
    v_trunc = compare_reports(before_rep, after_trunc)
    self.assertEqual(v_trunc["resolved_count"], 0)
    self.assertEqual(v_trunc["indeterminate_count"], 1)

    # Degraded FDA probe in after -> missing items MUST be indeterminate & warnings preserved!
    after_fda = dict(
        before_rep,
        probe_status={"full_disk_access": "partial"},
        warnings=[{"probe": "full_disk_access", "severity": "warning", "message": "Denied"}],
        findings=[],
    )
    v_fda = compare_reports(before_rep, after_fda)
    self.assertEqual(v_fda["resolved_count"], 0)
    self.assertEqual(v_fda["indeterminate_count"], 2)
    self.assertTrue(any(w["probe"] == "full_disk_access" for w in v_fda["warnings"]))

    # Mismatched targets MUST fail-closed with ValueError!
    after_mismatch = dict(before_rep, targets=["DifferentApp"], findings=[])
    with self.assertRaises(ValueError):
      compare_reports(before_rep, after_mismatch)


class CLIIntegrationTests(unittest.TestCase):
  def test_live_cli_smoke_read_only(self) -> None:
    cli = str(SCRIPTS_DIR / "cleanup_audit.py")
    with tempfile.TemporaryDirectory() as td:
      inv_out = Path(td) / "inventory.json"
      proc_inv = subprocess.run(
          [sys.executable, cli, "inventory", "--limit", "25", "--output", str(inv_out)],
          capture_output=True,
          text=True,
          encoding="utf-8",
          errors="replace",
          timeout=60,
      )
      self.assertEqual(proc_inv.returncode, 0, msg=proc_inv.stderr)
      idata = json.loads(inv_out.read_text(encoding="utf-8"))
      self.assertEqual(idata["mode"], "inventory")
      self.assertIn("apps", idata)

      audit_out = Path(td) / "audit.json"
      proc = subprocess.run(
          [sys.executable, cli, "audit", "--limit", "150", "--output", str(audit_out)],
          capture_output=True,
          text=True,
          encoding="utf-8",
          errors="replace",
          timeout=60,
      )
      self.assertEqual(proc.returncode, 0, msg=proc.stderr)
      self.assertLess(len(proc.stdout.splitlines()), 25)
      data = json.loads(audit_out.read_text(encoding="utf-8"))
      self.assertEqual(data["os"], platform.system().lower())
      self.assertIn("warnings", data)
      self.assertIn("probe_status", data)

      bloat_out = Path(td) / "bloat.json"
      proc2 = subprocess.run(
          [sys.executable, cli, "bloat", "--limit", "30", "--output", str(bloat_out)],
          capture_output=True,
          text=True,
          encoding="utf-8",
          errors="replace",
          timeout=60,
      )
      self.assertEqual(proc2.returncode, 0, msg=proc2.stderr)
      bdata = json.loads(bloat_out.read_text(encoding="utf-8"))
      self.assertEqual(bdata["mode"], "bloat")

      verify_out = Path(td) / "verify.json"
      proc3 = subprocess.run(
          [sys.executable, cli, "verify", "--before", str(audit_out), "--after", str(audit_out), "--output", str(verify_out)],
          capture_output=True,
          text=True,
          encoding="utf-8",
          errors="replace",
          timeout=30,
      )
      self.assertEqual(proc3.returncode, 0, msg=proc3.stderr)
      vdata = json.loads(verify_out.read_text(encoding="utf-8"))
      self.assertEqual(vdata["resolved_count"], 0)

      # Fail-closed errors MUST exit with code 1
      bad_hunt = subprocess.run(
          [sys.executable, cli, "hunt", "--limit", "10", "--output", str(Path(td) / "bad.json")],
          capture_output=True,
          text=True,
          timeout=15,
      )
      self.assertEqual(bad_hunt.returncode, 1)

      bad_plan = subprocess.run(
          [sys.executable, cli, "plan", "--input", str(audit_out), "--output", str(Path(td) / "bad_plan.json")],
          capture_output=True,
          text=True,
          timeout=15,
      )
      self.assertEqual(bad_plan.returncode, 1)


class ExtendedSafetyRegressionTests(unittest.TestCase):
  """Extended regression tests for cross-platform safety, TOCTOU, and installer integrity."""

  def test_canonical_path_protection_and_umbrella_matcher(self) -> None:
    # canonicalize_os_path blocks 8.3 short paths, .. traversal, duplicate slashes, D:\Users, C:\Users\Public, macOS /private/etc & /tmp.
    for win_p in (
        r"C:\PROGRA~1",
        r"C:\PROGRA~2",
        r"C:\PROGRA~1\Common Files",
        r"C:\Users\JOHNDO~1",
        r"C:\Users\JOHNDO~1\AppData\Local",
        r"C:\Users\Public",
        r"D:\Users\Alice",
        r"D:\Users\Alice\AppData\Roaming",
        r"C:\\Windows\\System32",
        r"C:\Program Files\SomeApp\..",
        r"C:\Windows\System32\..\System32",
    ):
      prot, reason = classify_protection(win_p, os_name="windows", kind="dir")
      self.assertTrue(prot, msg=f"Path bypass must be blocked: {win_p} (got {reason})")

    for mac_p in (
        "/private/etc",
        "/tmp",
        "/private/tmp",
        "/var/root",
        "/private/var/root",
        "/var/db",
        "/private/var/db",
        "/Users/alice/Library/Caches/..",
    ):
      prot, _ = classify_protection(mac_p, os_name="darwin", kind="dir")
      self.assertTrue(prot, msg=f" macOS path must be blocked: {mac_p}")

    # stop-word stripping must NOT promote bare umbrella publishers ("Google Cloud SDK" -> "google")!
    gc_matcher = TargetMatcher(["Google Cloud SDK"])
    self.assertEqual(gc_matcher.match(r"C:\Program Files\Google\Chrome\Application\chrome.exe"), [])
    self.assertEqual(gc_matcher.match("Google Chrome"), [])
    self.assertTrue(gc_matcher.match(r"C:\Users\Alice\AppData\Local\Google\Cloud SDK"))

    # real browser vendor parents containing live profiles protected; Programs binary dir NOT falsely treated as profile.
    with tempfile.TemporaryDirectory() as td:
      fake_local = Path(td) / "Users" / "Alice" / "AppData" / "Local"
      chrome_prof = fake_local / "Google" / "Chrome" / "User Data"
      chrome_prof.mkdir(parents=True)
      prot_vendor, _ = classify_protection(str(fake_local / "Google"), os_name="windows", kind="dir")
      self.assertTrue(prot_vendor)
      prog_dir = fake_local / "Programs" / "MyApp"
      prog_dir.mkdir(parents=True)
      prot_prog, _ = classify_protection(str(prog_dir), os_name="windows", kind="dir")
      self.assertFalse(prot_prog)

    # Registry keys & AppData/Program Files leftovers for Dropbox/History NOT falsely protected; real sync roots ARE protected.
    self.assertFalse(classify_protection(r"HKCU\Software\DeletedApp\History", os_name="windows", kind="registry_key")[0])
    self.assertFalse(classify_protection(r"HKCU\Software\Dropbox", os_name="windows", kind="registry_key")[0])
    self.assertFalse(classify_protection(r"C:\Program Files (x86)\Dropbox", os_name="windows", kind="dir")[0])
    self.assertFalse(classify_protection(r"C:\Users\Alice\AppData\Local\Dropbox", os_name="windows", kind="dir")[0])
    self.assertTrue(classify_protection(r"C:\Users\Alice\Dropbox", os_name="windows", kind="dir")[0])
    self.assertTrue(classify_protection(r"C:\Users\Alice\OneDrive", os_name="windows", kind="dir")[0])
    self.assertTrue(classify_protection("/Users/alice/Dropbox", os_name="darwin", kind="dir")[0])
    self.assertTrue(classify_protection("/Users/alice/Library/CloudStorage/Dropbox", os_name="darwin", kind="dir")[0])

  def test_windows_uninstall_tasks_bam_and_pkg_managers(self) -> None:
    #.ico unquoted paths with spaces & forward-slash paths parsed without space-truncation!
    self.assertEqual(
        extract_executable_path(r"C:\Program Files\Git\mingw64\share\git\git-for-windows.ico"),
        r"C:\Program Files\Git\mingw64\share\git\git-for-windows.ico",
    )
    self.assertEqual(
        extract_executable_path("C:/Program Files/Vendor App/app.ico,0"),
        r"C:\Program Files\Vendor App\app.ico",
    )

    # Normal & extended UNC paths carry exact 'unc' classification and produce advisory conflict (never silent drop or ghost).
    p1, t1 = extract_path_with_type(r"\\fileserver\apps\tool.exe --flag")
    p2, t2 = extract_path_with_type(r"\\?\UNC\fileserver\apps\tool.exe --flag")
    self.assertEqual((p1, t1), (r"\\fileserver\apps\tool.exe", "unc"))
    self.assertEqual((p2, t2), (r"\\fileserver\apps\tool.exe", "unc"))
    unc_status, _, _ = _classify_uninstall_entry({
        "install_location": "",
        "uninstall_string": r"\\?\UNC\fileserver\apps\uninst.exe",
        "quiet_uninstall_string": "",
        "display_icon": "",
    })
    self.assertEqual(unc_status, "conflicting")

    # Both UninstallString AND QuietUninstallString evaluated independently (no elif shadow!).
    with tempfile.TemporaryDirectory() as td:
      real_quiet = Path(td) / "quiet_uninst.exe"
      real_quiet.write_bytes(b"MZ")
      st, _, _ = _classify_uninstall_entry({
          "install_location": r"C:\NonExistent\Dir",
          "uninstall_string": r"C:\NonExistent\old_uninst.exe",
          "quiet_uninstall_string": f'"{real_quiet}" /S',
          "display_icon": "",
      })
      self.assertEqual(st, "conflicting")

    # Valid HTTPS.url with missing local IconFile -> advisory (zero automatic file deletes!).
    sc_findings = _scan_shortcuts(
        {
            "shortcuts": [],
            "urlShortcuts": [{
                "linkPath": r"C:\Users\Demo\Desktop\Docs.url",
                "iconFile": r"C:\Missing\icon.ico",
                "url": "https://example.com/docs",
            }],
        },
        None,
        set(),
    )
    self.assertEqual(len(sc_findings), 1)
    self.assertEqual(sc_findings[0]["kind"], "advisory")

    # \Microsoft\Windows\* inbox task AND all-unresolvable tasks in hunt -> advisory!
    task_res = _scan_scheduled_tasks(
        {
            "scheduledTasks": [
                {
                    "name": "TargetSync",
                    "path": "\\Microsoft\\Windows\\TargetApp\\",
                    "isWinInbox": True,
                    "actions": [{"execute": r"C:\NonExistent\TargetApp.exe", "args": "", "classId": ""}],
                },
                {
                    "name": "OpaqueCom",
                    "path": "\\TargetApp\\",
                    "isWinInbox": False,
                    "actions": [{"execute": "", "args": "", "classId": "{11111111-1111-1111-1111-111111111111}"}],
                },
            ]
        },
        TargetMatcher(["TargetApp"]),
        set(),
    )
    self.assertEqual(len(task_res), 2)
    self.assertTrue(all(f["kind"] == "advisory" for f in task_res))

    # _split_windows_hive preserves forward slashes inside path-based AUMID registry key names!
    self.assertEqual(
        _split_windows_hive(r"HKCU\Software\Classes\AppUserModelId\C:/Tools/Dead.exe"),
        ("HKCU", r"Software\Classes\AppUserModelId\C:/Tools/Dead.exe", r"HKCU\Software\Classes\AppUserModelId\C:/Tools/Dead.exe"),
    )

    # BAM NT device mapping resolves mounted volumes and NEVER maps unknown volumes to C:\!
    dmap = {r"\device\harddiskvolume3": "C:", r"\device\harddiskvolume5": "D:"}
    self.assertEqual(resolve_nt_device_path(r"\Device\HarddiskVolume5\Games\app.exe", dmap), r"D:\Games\app.exe")
    self.assertEqual(resolve_nt_device_path(r"\Device\HarddiskVolume99\Games\app.exe", dmap), "")

    # Configured SCOOP_GLOBAL, ChocolateyInstall, and WinGet settings.json portablePackageUserRoot discovered!
    with tempfile.TemporaryDirectory() as td:
      root = Path(td)
      custom_scoop_g = root / "GlobalScoop"
      (custom_scoop_g / "apps" / "fd" / "current").mkdir(parents=True)
      (custom_scoop_g / "apps" / "fd" / "current" / "manifest.json").write_text('{"version":"9.0"}', encoding="utf-8")
      custom_choco = root / "CustomChoco"
      (custom_choco / "lib" / "bat").mkdir(parents=True)
      (custom_choco / "lib" / "bat" / "bat.exe").write_bytes(b"MZ")
      custom_wg = root / "CustomWinGet"
      (custom_wg / "Sharkdp.Hyperfine_123").mkdir(parents=True)
      (custom_wg / "Sharkdp.Hyperfine_123" / "hyperfine.exe").write_bytes(b"MZ")
      fake_home = root / "UserHome"
      wg_cfg = fake_home / "AppData" / "Local" / "Packages" / "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe" / "LocalState" / "settings.json"
      wg_cfg.parent.mkdir(parents=True)
      wg_cfg.write_text(json.dumps({"installBehavior": {"portablePackageUserRoot": str(custom_wg)}}), encoding="utf-8")
      with mock.patch.dict(os.environ, {"SCOOP_GLOBAL": str(custom_scoop_g), "ChocolateyInstall": str(custom_choco)}):
        inv = run_windows_inventory(50, user_home=fake_home, prog_data_override=root / "PD", live_system_probes=False)
      by_name = {a["name"]: a for a in inv["apps"]}
      self.assertIn("fd", by_name)
      self.assertEqual(by_name["fd"]["scope"], "machine")
      self.assertIn("bat", by_name)
      self.assertEqual(by_name["bat"]["package_manager"], "chocolatey")
      self.assertIn("Sharkdp.Hyperfine", by_name)
      self.assertEqual(by_name["Sharkdp.Hyperfine"]["package_manager"], "winget")

    # summarize_findings excludes advisory bytes from reclaimable_bytes!
    adv_only = make_finding(
        os_name="windows", layer="dev_cache", kind="advisory",
        location=r"C:\Users\Demo\.m2\repository", name="Maven repo", reason="advisory", size_bytes=50000,
    )
    sm = summarize_findings([adv_only])
    self.assertEqual(sm["reclaimable_bytes"], 0)
    self.assertEqual(sm["advisory_bytes"], 50000)
    self.assertEqual(sm["advisory_count"], 1)

    # planner refuses active uninstall_entry even if a legacy report marked kind="registry_key"!
    legacy_active = make_finding(
        os_name="windows", layer="uninstall_entry", kind="registry_key",
        location=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{11111111-1111-1111-1111-111111111111}",
        name="Active MSI App", reason="active", registry_view="64", requires_elevation=True,
    )
    plan_u = generate_remediation_plan(
        {"os": "windows", "mode": "hunt", "findings": [legacy_active]},
        ids=[legacy_active["id"]], risks=None, layers=None, include_elevated=True, script_dir=None,
    )
    self.assertEqual(plan_u["elevated_actions_count"], 0)
    self.assertEqual(plan_u["skipped_count"], 1)

  def test_macos_launchd_group_containers_kext_and_snapshots(self) -> None:
    # /bin/sh -c extracts only first executable token (never whole command string!), complex pipeline -> "".
    self.assertEqual(
        extract_launchd_executable({"ProgramArguments": ["/bin/sh", "-c", "/opt/homebrew/bin/redis-server /opt/homebrew/etc/redis.conf"]}),
        "/opt/homebrew/bin/redis-server",
    )
    self.assertEqual(
        extract_launchd_executable({"ProgramArguments": ["/bin/sh", "-c", "cd /opt/foo && ./run.sh"]}),
        "",
    )
    self.assertEqual(
        extract_launchd_executable({"ProgramArguments": ["/bin/bash", "/usr/local/bin/job.sh", "/var/log/out.log"]}),
        "/usr/local/bin/job.sh",
    )

    # 3-char Homebrew formulae (mpv, vim, git) recognized in _matches_installed_bundle!
    self.assertTrue(_matches_installed_bundle("io.mpv.plist", *_build_installed_baseline([], set(), {"mpv"})))
    self.assertTrue(_matches_installed_bundle("org.vim.Vim.plist", *_build_installed_baseline([], set(), {"vim"})))

    # on Paperleaf Journal / Studio / Orchard Atlas mock!
    with tempfile.TemporaryDirectory() as td:
      mroot = Path(td) / "mac"
      # Username deliberately matches a target token ("Paperleaf") to verify path-leak fix!
      mhome = mroot / "Users" / "Paperleaf"

      # Install Paperleaf Journal & sibling Paperleaf Studio sharing an App Group!
      shared_grp = "TEAM123456.org.orchard.journal.shared"
      for app_dir_name, disp_name, bid in [
          ("Paperleaf Journal.app", "Paperleaf", "org.orchard.journal"),
          ("Paperleaf Studio.app", "Paperleaf Studio", "org.orchard.studio"),
      ]:
        ip = mroot / "Applications" / app_dir_name / "Contents" / "Info.plist"
        ip.parent.mkdir(parents=True)
        with open(ip, "wb") as fh:
          plistlib.dump({
              "CFBundleIdentifier": bid,
              "CFBundleName": disp_name,
              "com.apple.security.application-groups": [shared_grp],
          }, fh)

      # Empty 0-byte shared Group Container (must STILL be advisory, never auto-deleted!).
      gc_dir = mhome / "Library" / "Group Containers" / shared_grp
      gc_dir.mkdir(parents=True)

      # Unrelated app under /Users/Paperleaf/Library/Application Support/UnrelatedApp (must NOT match via username!).
      unrel = mhome / "Library" / "Application Support" / "UnrelatedApp"
      unrel.mkdir(parents=True)
      (unrel / "data.bin").write_bytes(b"123")

      # Empty.kext in /Library/Extensions (must be advisory even in audit!).
      empty_kext = mroot / "Library" / "Extensions" / "EmptyDriver.kext"
      empty_kext.mkdir(parents=True)

      #.zshrc line containing a secret token alongside target name (must NOT leak raw line!).
      (mhome / ".zshrc").write_text("export PAPERLEAF_JOURNAL_API_KEY='TOP_SECRET_TOKEN_99999'\n", encoding="utf-8")

      # 1. Pre-uninstall snapshot of Paperleaf Journal (must NOT emit colliding "Paperleaf" token!).
      snap = run_macos_snapshot("Paperleaf Journal", fs_root=mroot, home=mhome)
      self.assertEqual(snap["bundle_ids"], ["org.orchard.journal"])
      self.assertNotIn("Paperleaf", snap["discovered_tokens"])

      # 2. Simulate replacing /Applications/Paperleaf Journal.app with a completely different app (Orchard Atlas)!
      with open(mroot / "Applications" / "Paperleaf Journal.app" / "Contents" / "Info.plist", "wb") as fh:
        plistlib.dump({"CFBundleIdentifier": "org.orchard.atlas", "CFBundleName": "Orchard Atlas"}, fh)

      hunt = scan_macos_root(
          mode="hunt",
          targets=snap["discovered_tokens"],
          extra_bundle_ids=snap["bundle_ids"],
          extra_install_locations=snap["install_locations"],
          extra_app_entries=snap["app_entries"],
          limit=100,
          fs_root=mroot,
          home=mhome,
          live_system_probes=False,
      )
      # Paperleaf Studio MUST NOT be matched!
      self.assertFalse(any("Paperleaf Studio.app" in f["location"] for f in hunt["findings"]))
      # UnrelatedApp under /Users/Paperleaf MUST NOT match via username!
      self.assertFalse(any("UnrelatedApp" in f["location"] for f in hunt["findings"]))
      # Replaced Paperleaf Journal.app (now Orchard Atlas) MUST be advisory!
      snap_hits = [f for f in hunt["findings"] if f["layer"] == "snapshot_install_dir"]
      self.assertEqual(len(snap_hits), 1)
      self.assertEqual(snap_hits[0]["kind"], "advisory")
      # Shared 0-byte App Group owned by surviving Paperleaf Studio MUST be advisory!
      gc_hits = [f for f in hunt["findings"] if f["layer"] == "group_container"]
      self.assertEqual(len(gc_hits), 1)
      self.assertEqual(gc_hits[0]["kind"], "advisory")
      self.assertIn("Paperleaf Studio", gc_hits[0]["reason"])
      #.zshrc finding MUST NOT contain raw secret token!
      rc_hits = [f for f in hunt["findings"] if f["layer"] == "shell_rc_entry"]
      self.assertEqual(len(rc_hits), 1)
      self.assertNotIn("TOP_SECRET_TOKEN_99999", rc_hits[0]["reason"])

      # 3. Audit mode: empty.kext MUST be advisory!
      audit = scan_macos_root(mode="audit", targets=[], limit=100, fs_root=mroot, home=mhome, live_system_probes=False)
      kext_a = [f for f in audit["findings"] if f["layer"] == "kernel_extension"]
      self.assertEqual(len(kext_a), 1)
      self.assertEqual(kext_a[0]["kind"], "advisory")

  def test_planner_toctou_and_bidirectional_verify_hardening(self) -> None:
    # Trash refused under --permanent --risk high or mixed --ids; symlink reports unlink_symlink_with_manifest.
    f_trash = make_finding(os_name="darwin", layer="trash", kind="dir", location="/Users/demo/.Trash", name="Trash", reason="r", risk="high")
    f_sym = make_finding(os_name="darwin", layer="broken_symlink", kind="file", location="/opt/homebrew/bin/dead", name="dead", reason="r", risk="low")
    f_kext = make_finding(os_name="darwin", layer="kernel_extension", kind="dir", location="/Library/Extensions/Bad.kext", name="Bad.kext", reason="r", risk="high", requires_elevation=True)
    mac_rep = {"os": "darwin", "mode": "audit", "findings": [f_trash, f_sym, f_kext]}
    # Broad --risk high --permanent MUST skip Trash & kext!
    p_broad = generate_remediation_plan(mac_rep, ids=None, risks=["high"], layers=None, include_elevated=True, script_dir=None, permanent=True)
    self.assertEqual(p_broad["user_actions_count"], 0)
    self.assertEqual(p_broad["elevated_actions_count"], 0)
    self.assertEqual(p_broad["skipped_count"], 2)
    # Mixed --ids (trash + sym) --permanent MUST still skip Trash!
    p_mix = generate_remediation_plan(mac_rep, ids=[f_trash["id"], f_sym["id"]], risks=None, layers=None, include_elevated=False, script_dir=None, permanent=True)
    self.assertEqual(p_mix["user_actions_count"], 1)
    self.assertEqual(p_mix["user_actions"][0]["id"], f_sym["id"])
    # Reversible symlink mode is honestly reported as unlink_symlink_with_manifest!
    p_sym = generate_remediation_plan(mac_rep, ids=[f_sym["id"]], risks=None, layers=None, include_elevated=False, script_dir=None, permanent=False)
    self.assertEqual(p_sym["user_actions"][0]["effective_delete_mode"], "unlink_symlink_with_manifest")

    # HKLM\SOFTWARE key lacking explicit registry_view MUST be refused by planner!
    f_noview = make_finding(os_name="windows", layer="registry_software", kind="registry_key", location=r"HKLM\SOFTWARE\SomeApp", name="SomeApp", reason="r", requires_elevation=True)
    p_nv = generate_remediation_plan({"os": "windows", "mode": "hunt", "findings": [f_noview]}, ids=[f_noview["id"]], risks=None, layers=None, include_elevated=True, script_dir=None)
    self.assertEqual(p_nv["elevated_actions_count"], 0)
    self.assertEqual(p_nv["skipped_count"], 1)

    # Windows script emissions:
    f_appcrash = make_finding(
        os_name="windows", layer="crash_wer", kind="dir",
        location=r"C:\Users\Demo\AppData\Local\Microsoft\Windows\WER\ReportArchive\AppCrash_dead.exe_1",
        name="AppCrash_dead.exe_1", reason="r",
    )
    f_env = make_finding(
        os_name="windows", layer="env_var", kind="registry_value",
        location=r"HKCU\Environment", name="DEAD_SDK_HOME", reason="r",
    )
    f_root_task = make_finding(
        os_name="windows", layer="orphan_scheduled_task", kind="scheduled_task",
        location=r"\RootUpdater", name="RootUpdater", reason="r", requires_elevation=True,
    )
    f_fw = make_finding(
        os_name="windows", layer="firewall_rule", kind="firewall_rule",
        location="{FW-1}", name="DeadFW", target_path=r"C:\Dead\app.exe", reason="r", requires_elevation=True,
    )
    f_pca = make_finding(
        os_name="windows", layer="execution_trace_pca", kind="line_entry",
        location=r"C:\CustomPca\PcaAppLaunchDic.txt", name=r"C:\Dead\app.exe", target_path=r"C:\Dead\app.exe",
        reason="r", requires_elevation=True, extra={"codepage": 1254},
    )
    win_user_src = "\n".join(_emit_windows_commands([f_appcrash, f_env], is_admin=False, permanent=False))
    self.assertIn("Remove-PathSafe -LiteralTarget 'C:\\Users\\Demo\\AppData\\Local\\Microsoft\\Windows\\WER\\ReportArchive\\AppCrash_dead.exe_1'", win_user_src)
    self.assertIn("Backup-RegSingleValueStrict", win_user_src)
    self.assertIn("ErrorAction Stop", win_user_src)
    self.assertIn("Test-FileLocked", win_user_src)

    win_admin_src = "\n".join(_emit_windows_commands([f_root_task, f_fw, f_pca], is_admin=True, permanent=False))
    self.assertIn("Remove-ScheduledTaskExact -ExactPath '\\' -ExactName 'RootUpdater'", win_admin_src)
    self.assertIn("Remove-FirewallRuleExact -ExactName '{FW-1}' -ExpectedProgram 'C:\\Dead\\app.exe'", win_admin_src)
    self.assertIn("CodePagesEncodingProvider", win_admin_src)
    self.assertIn("$PlannedAcp = 1254", win_admin_src)
    self.assertIn("C:\\CustomPca\\PcaAppLaunchDic.txt", win_admin_src)
    self.assertIn("Copy-Item -LiteralPath $LiteralTarget -Destination $dest -Recurse -Force -ErrorAction Stop", win_admin_src)

    # macOS script emissions:
    mac_src = "\n".join(_emit_macos_commands([f_sym], is_sudo=True, permanent=False))
    self.assertIn('/var|/tmp|/etc)', mac_src)
    self.assertIn('[[ "$proc" == "$norm/"* ]]', mac_src)
    self.assertIn('sudo mktemp -d "/private/var/tmp/os_cleanup_quarantine_', mac_src)
    self.assertIn('sudo chmod 0700', mac_src)

    # verify checks:
    f_btm = make_finding(os_name="darwin", layer="btm_login_item", kind="advisory", location="/Applications/X.app", name="X", reason="r")
    f_ld = make_finding(os_name="darwin", layer="launchd_loaded_job", kind="advisory", location="com.x.job", name="com.x.job", reason="r")
    f_priv = make_finding(os_name="darwin", layer="privileged_helper", kind="file", location="/Library/PrivilegedHelperTools/com.x.helper", name="com.x.helper", reason="r")
    v_mac = compare_reports(
        {"os": "darwin", "mode": "hunt", "targets": ["X"], "pagination": {"truncated": False}, "system": {"free_bytes": 100, "disk_volume": "/"}, "findings": [f_btm, f_ld, f_priv]},
        {"os": "darwin", "mode": "hunt", "targets": ["X"], "pagination": {"truncated": False}, "system": {"free_bytes": 300, "disk_volume": "/Volumes/Other"}, "probe_status": {"sfltool_btm": "skipped_no_privilege", "launchctl_list": "failed", "full_disk_access": "partial"}, "findings": []},
    )
    self.assertEqual(v_mac["indeterminate_count"], 3)
    self.assertEqual(v_mac["resolved_count"], 0)
    self.assertEqual(v_mac["observed_volume_free_delta_human"], "unavailable")
    self.assertIsNone(v_mac["observed_volume_free_delta_bytes"])

    # Bidirectional indeterminate: finding appearing in after when before probe was degraded -> indeterminate_new_count!
    v_bi = compare_reports(
        {"os": "windows", "mode": "audit", "pagination": {"truncated": False}, "probe_status": {"bam_traces": "skipped_no_privilege"}, "system": {"disk_volume": "C:\\"}, "findings": []},
        {"os": "windows", "mode": "audit", "pagination": {"truncated": False}, "probe_status": {"bam_traces": "ok"}, "system": {"free_bytes": 500, "disk_volume": "C:\\"}, "findings": [
            make_finding(os_name="windows", layer="execution_trace_bam", kind="advisory", location=r"HKLM\bam", name="x", reason="r")
        ]},
    )
    self.assertEqual(v_bi["indeterminate_new_count"], 1)
    self.assertEqual(v_bi["newly_detected_count"], 0)
    self.assertEqual(v_bi["observed_volume_free_delta_human"], "unavailable")

    # Scope parity on install_locations / pkg_receipts / launch_plists!
    with self.assertRaises(ValueError):
      compare_reports(
          {"os": "darwin", "mode": "hunt", "targets": ["X"], "install_locations": ["/Applications/X.app"], "findings": []},
          {"os": "darwin", "mode": "hunt", "targets": ["X"], "install_locations": [], "findings": []},
      )

  @unittest.skipUnless(platform.system().lower() == "windows", "Windows PowerShell runtime test")
  def test_windows_powershell_ast_runtime_toctou_pca_and_installer(self) -> None:
    import shutil
    with tempfile.TemporaryDirectory() as td:
      tdir = Path(td)
      # 1. Runtime TOCTOU test: untouched file deleted, modified file skipped!
      f_ok = tdir / "untouched.tmp"
      f_ok.write_text("same", encoding="utf-8")
      f_mod = tdir / "modified.tmp"
      f_mod.write_text("v1", encoding="utf-8")
      # 2. Turkish CP1254 PCA filter test!
      pca_f = tdir / "PcaAppLaunchDic.txt"
      keep_line = "C:\\Tools\\Keep.exe|111\r\n".encode("cp1252")
      drop_line = "C:\\Tools\\Dead.exe|222\r\n".encode("cp1252")
      pca_f.write_bytes(keep_line + drop_line)

      finding_ok = make_finding(os_name="windows", layer="broken_shortcut", kind="file", location=str(f_ok), name=f_ok.name, reason="r")
      finding_mod = make_finding(os_name="windows", layer="broken_shortcut", kind="file", location=str(f_mod), name=f_mod.name, reason="r")
      finding_pca = make_finding(
          os_name="windows", layer="execution_trace_pca", kind="line_entry",
          location=str(pca_f), name="C:\\Tools\\Dead.exe", target_path="C:\\Tools\\Dead.exe",
          reason="r", requires_elevation=False, extra={"codepage": 1252},
      )

      # Replace/modify f_mod AFTER scan fingerprint was captured!
      f_mod.write_text("v2-replaced-content", encoding="utf-8")
      os.utime(f_mod, (time.time() + 120, time.time() + 120))

      sdir = tdir / "scripts"
      plan = generate_remediation_plan(
          {"os": "windows", "mode": "hunt", "findings": [finding_ok, finding_mod, finding_pca]},
          ids=[finding_ok["id"], finding_mod["id"], finding_pca["id"]],
          risks=None, layers=None, include_elevated=False, script_dir=str(sdir), permanent=True,
      )
      ps1_path = Path(plan["generated_scripts"]["user_script"])

      # AST parse check on generated .ps1 AND repo install.ps1!
      ast_cmd = (
          "$errs = $null; "
          f"[void][System.Management.Automation.Language.Parser]::ParseFile('{str(ps1_path)}', [ref]$null, [ref]$errs); "
          "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 2 }; "
          "$errs2 = $null; "
          f"[void][System.Management.Automation.Language.Parser]::ParseFile('{str(REPO_ROOT / 'install.ps1')}', [ref]$null, [ref]$errs2); "
          "if ($errs2.Count -gt 0) { $errs2 | ForEach-Object { Write-Error $_.Message }; exit 3 }"
      )
      ast_proc = subprocess.run(["powershell", "-NoProfile", "-Command", ast_cmd], capture_output=True, text=True, timeout=30)
      self.assertEqual(ast_proc.returncode, 0, msg=ast_proc.stderr)

      # Execute generated user script in isolated LOCALAPPDATA!
      env_run = dict(os.environ, LOCALAPPDATA=str(tdir / "localapp"))
      run_proc = subprocess.run(
          ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1_path)],
          capture_output=True, text=True, encoding="utf-8", errors="replace", env=env_run, timeout=45,
      )
      self.assertEqual(run_proc.returncode, 0, msg=run_proc.stdout + "\n" + run_proc.stderr)
      self.assertFalse(f_ok.exists(), msg="Untouched matching file must be deleted")
      self.assertTrue(f_mod.exists(), msg="Modified file after scan MUST be skipped by TOCTOU guard")
      self.assertEqual(pca_f.read_bytes(), keep_line, msg="CP1254 kept line must stay byte-for-byte identical")

      # 3. Installer integrity & workspace install/uninstall parity test!
      mock_repo = tdir / "repo_copy"
      shutil.copytree(REPO_ROOT / "skills", mock_repo / "skills")
      shutil.copy2(REPO_ROOT / "install.ps1", mock_repo / "install.ps1")
      inst_p = subprocess.run(
          ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(mock_repo / "install.ps1"), "-Target", "workspace", "-WorkspacePath", str(mock_repo)],
          capture_output=True, text=True, timeout=45,
      )
      self.assertEqual(inst_p.returncode, 0, msg=inst_p.stdout + "\n" + inst_p.stderr)
      ws_dest = mock_repo / ".agents" / "skills" / "os-cleanup-skill"
      self.assertTrue((ws_dest / "scripts" / "_planner.py").is_file())

      # Break source by removing _planner.py: upgrade MUST fail and preserve previous working installation!
      (mock_repo / "skills" / "os-cleanup-skill" / "scripts" / "_planner.py").unlink()
      bad_up = subprocess.run(
          ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(mock_repo / "install.ps1"), "-Target", "workspace", "-WorkspacePath", str(mock_repo)],
          capture_output=True, text=True, timeout=45,
      )
      self.assertNotEqual(bad_up.returncode, 0)
      self.assertTrue((ws_dest / "scripts" / "_planner.py").is_file(), msg="Previous installation must remain untouched after failed staging")

      # Workspace uninstall from inside repo MUST succeed cleanly!
      uninst_p = subprocess.run(
          ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(mock_repo / "install.ps1"), "-Target", "workspace", "-WorkspacePath", str(mock_repo), "-Uninstall"],
          capture_output=True, text=True, timeout=30,
      )
      self.assertEqual(uninst_p.returncode, 0, msg=uninst_p.stdout + "\n" + uninst_p.stderr)
      self.assertFalse(ws_dest.exists())

  def test_cross_platform_path_and_installer_regressions(self) -> None:
    # canonicalize_os_path_str returns pure str (including drive root 'C:\\') and never causes TypeError!
    self.assertEqual(canonicalize_os_path_str(r"C:\\", "windows"), "C:\\")
    self.assertIsInstance(canonicalize_os_path_str("/Applications/Foo.app/", "darwin"), str)

    with tempfile.TemporaryDirectory() as td:
      tdir = Path(td)
      dead_dir = tdir / "DeadApp"
      dead_dir.mkdir()
      (dead_dir / "old.dat").write_bytes(b"x")
      scoop_dir = tdir / "Scoop" / "apps" / "7zip" / "current"
      scoop_dir.mkdir(parents=True)
      persist_dir = tdir / "Scoop" / "persist" / "7zip"
      persist_dir.mkdir(parents=True)
      pkg_rows = [{
          "package_manager": "scoop",
          "name": "7zip",
          "install_location": str(scoop_dir),
          "persist_path": str(persist_dir),
      }]
      if platform.system().lower() == "windows":
        rem = _scan_filesystem_remnants(
            TargetMatcher(["DeadApp"]),
            set(),
            set(),
            extra_install_locations=[str(dead_dir)],
            installed_apps=[],
            pkg_rows=pkg_rows,
        )
        self.assertTrue(any(f["layer"] == "snapshot_install_dir" and isinstance(f["location"], str) for f in rem))
      else:
        # On POSIX hosts, verify canonicalize_os_path_str returns a pure Windows str without raising TypeError.
        win_path_s = canonicalize_os_path_str(r"D:/Games/DeadApp/", "windows")
        self.assertEqual(win_path_s, r"D:\Games\DeadApp")
        self.assertIsInstance(win_path_s, str)

      # macOS POSIX path starting with '/' MUST NOT raise TypeError in _scan_broken_symlinks_and_path!
      empty_mac_root = tdir / "empty_mac_root"
      empty_mac_home = tdir / "empty_mac_home"
      empty_mac_root.mkdir()
      empty_mac_home.mkdir()
      mac_res = scan_macos_root(
          mode="hunt",
          targets=["Paperleaf Journal"],
          extra_bundle_ids=["org.orchard.journal"],
          extra_install_locations=["/Applications/NonExistentPaperleaf.app"],
          limit=50,
          fs_root=empty_mac_root,
          home=empty_mac_home,
          live_system_probes=False,
      )
      self.assertEqual(mac_res["mode"], "hunt")

      # mixed slashes in expand_win_path + missing cosmetic.ico DisplayIcon alongside healthy app -> "ok"!
      self.assertEqual(
          expand_win_path(r"C:\Program Files\Common Files\Adobe\Microsoft\EdgeWebView/icons/icon_pkg.ico"),
          r"C:\Program Files\Common Files\Adobe\Microsoft\EdgeWebView\icons\icon_pkg.ico",
      )
      inst_dir = tdir / "EdgeWebView"
      inst_dir.mkdir()
      uninst_exe = tdir / "Uninstaller.exe"
      uninst_exe.write_bytes(b"MZ")
      if platform.system().lower() == "windows":
        st_ok, _, _ = _classify_uninstall_entry({
            "install_location": str(inst_dir),
            "uninstall_string": f'"{uninst_exe}" --uninstall=1',
            "quiet_uninstall_string": "",
            "display_icon": str(inst_dir) + "/icons/missing_pkg.ico",
        })
        self.assertEqual(st_ok, "ok")
        # Pure MSI entry with NO InstallLocation and missing .ico DisplayIcon MUST still be "ghost"!
        st_ghost, _, _ = _classify_uninstall_entry({
            "install_location": "",
            "uninstall_string": "MsiExec.exe /X{11111111-1111-1111-1111-111111111111}",
            "quiet_uninstall_string": "",
            "display_icon": str(tdir / "missing_dead_msi" / "app.ico"),
        })
        self.assertEqual(st_ghost, "ghost")
      else:
        with mock.patch("_windows._drive_is_mounted", return_value=True), mock.patch(
            "_windows.win_path_exists",
            side_effect=lambda p: p.lower() in (r"c:\edgewebview", r"c:\uninstaller.exe"),
        ):
          st_ok, _, _ = _classify_uninstall_entry({
              "install_location": r"C:\EdgeWebView",
              "uninstall_string": r'"C:\Uninstaller.exe" --uninstall=1',
              "quiet_uninstall_string": "",
              "display_icon": r"C:\EdgeWebView/icons/missing_pkg.ico",
          })
          self.assertEqual(st_ok, "ok")
          st_ghost, _, _ = _classify_uninstall_entry({
              "install_location": "",
              "uninstall_string": "MsiExec.exe /X{11111111-1111-1111-1111-111111111111}",
              "quiet_uninstall_string": "",
              "display_icon": r"C:\missing_dead_msi\app.ico",
          })
          self.assertEqual(st_ghost, "ghost")

      # clean_sudo.zsh MUST guard root execution with id -u check!
      sudo_lines = "\n".join(_emit_macos_commands(
          [make_finding(os_name="darwin", layer="system_cache", kind="dir", location="/Library/Caches/com.dead.app", name="com.dead.app", reason="r", requires_elevation=True)],
          is_sudo=True,
          permanent=False,
      ))
      self.assertIn('if [ "$(id -u)" -ne 0 ]; then', sudo_lines)

      # README.md unittest discover -s <dir> points to an existing repo directory!
      readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
      import re as _re
      discover_matches = _re.findall(r"unittest\s+discover\s+-s\s+([^\s`\"']+)", readme_txt)
      self.assertTrue(discover_matches, msg="README.md should document a runnable unittest discover command")
      for rel_d in discover_matches:
        self.assertTrue((REPO_ROOT / rel_d).is_dir(), msg=f"README test directory does not exist: {rel_d}")

      # live Windows PowerShell runtime checks!
      if platform.system().lower() == "windows":
        # 1. Windows snapshot returns pure str install_locations
        with mock.patch("_windows._run_batched_ps", return_value={}), mock.patch(
            "_windows._collect_installed_apps",
            return_value=[{
                "hive": "HKLM", "key": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Git_is1",
                "query_key": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Git_is1",
                "registry_view": "64", "subkey": "Git_is1", "display_name": "Git",
                "publisher": "The Git Development Community", "version": "2.47", "install_date": "",
                "estimated_size_bytes": 0, "install_location": str(inst_dir),
                "uninstall_string": f'"{uninst_exe}"', "quiet_uninstall_string": "",
                "display_icon": "", "is_msi": False, "product_code": "", "package_manager": "desktop_installer",
            }],
        ):
          snap = run_windows_snapshot("Git")
        self.assertTrue(snap["install_locations"])
        self.assertTrue(all(isinstance(x, str) for x in snap["install_locations"]))

        # 2. Multi-column CP1252 PCA line + Normalize-WinProgramPath + locked directory under UseRecycleBin!
        pca_multi = tdir / "PcaMulti.txt"
        keep_b = "2026-01-01|C:\\Tools\\Keep.exe|1\r\n".encode("cp1252")
        drop_b = "2026-01-01|C:\\Tools\\Dead.exe|2\r\n".encode("cp1252")
        pca_multi.write_bytes(keep_b + drop_b)

        locked_dir = tdir / "LockedDir"
        locked_dir.mkdir()
        locked_file = locked_dir / "held.dat"
        locked_file.write_bytes(b"LOCKED")

        f_pca2 = make_finding(
            os_name="windows", layer="execution_trace_pca", kind="line_entry",
            location=str(pca_multi), name="C:\\Tools\\Dead.exe", target_path="C:\\Tools\\Dead.exe",
            reason="multi-col PCA", requires_elevation=False, extra={"codepage": 1252},
        )
        ps1_code = "\n".join(_emit_windows_commands([f_pca2], is_admin=False, permanent=False))
        # Append direct verification of Normalize-WinProgramPath AND locked-directory Recycle Bin non-blocking skip!
        harness = tdir / "r2_verify.ps1"
        harness.write_text(
            ps1_code + "\n"
            "$n1 = Normalize-WinProgramPath -RawPath '\"C:\\Dead App/bin\\tool.exe\"'\n"
            "$n2 = Normalize-WinProgramPath -RawPath '\\\\?\\C:\\Dead App\\bin\\tool.exe'\n"
            "if ($n1 -ne $n2) { Write-Error \"Normalize mismatch: $n1 vs $n2\"; exit 9 }\n"
            "$lockStream = [IO.File]::Open('" + str(locked_file).replace("'", "''") + "', [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)\n"
            "try {\n"
            "  $beforeSkip = $SkipCount\n"
            "  Remove-PathSafe -LiteralTarget '" + str(locked_dir).replace("'", "''") + "' -UseRecycleBin -IgnoreLocked\n"
            "  if ($SkipCount -le $beforeSkip) { Write-Error 'Locked directory was not skipped safely!'; exit 10 }\n"
            "} finally { $lockStream.Close() }\n",
            encoding="utf-8-sig",
        )
        env_run = dict(os.environ, LOCALAPPDATA=str(tdir / "localapp_r2"))
        proc_r2 = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(harness)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=env_run, timeout=45,
        )
        self.assertEqual(proc_r2.returncode, 0, msg=proc_r2.stdout + "\n" + proc_r2.stderr)
        self.assertEqual(pca_multi.read_bytes(), keep_b, msg="Multi-column CP1254 PCA entry must be removed while keeping sibling byte-exact")
        self.assertTrue(locked_dir.exists(), msg="Locked directory must be skipped without blocking modal dialog")


class MacOSHardeningAndDiskTests(unittest.TestCase):
  """Regression tests for macOS trash/zsh runtime hardening, APFS sparse awareness, and read-only disk analyzer."""

  def test_macos_trash_flag_apple_prefix_sparse_and_hardlinks(self) -> None:
    from _macos import _is_apple_identifier

    # APPLE_SYSTEM_PREFIXES must not skip non-Apple bundles starting with 'com.applet'.
    self.assertTrue(_is_apple_identifier("com.apple.Safari"))
    self.assertTrue(_is_apple_identifier("com.apple"))
    self.assertFalse(_is_apple_identifier("com.applet.editor"))

    # Generated macOS zsh script MUST NOT pass '--' to Apple /usr/bin/trash and MUST use case-insensitive ps check.
    user_zsh = "\n".join(_emit_macos_commands(
        [make_finding(os_name="darwin", layer="app_cache", kind="dir", location="/Users/demo/Library/Caches/com.dead.app", name="com.dead.app", reason="cache")],
        is_sudo=False,
        permanent=False,
    ))
    self.assertNotIn('/usr/bin/trash -- ', user_zsh)
    self.assertIn('[[ "$p" == /* ]] && /usr/bin/trash "$p"', user_zsh)
    self.assertIn('${(L)proc}', user_zsh)
    self.assertIn('launchctl print "$domain/$lbl"', user_zsh)
    self.assertIn('PlistBuddy -c "Print :Label"', user_zsh)

    # Sparse file (10 MB logical, 0 blocks on APFS/POSIX) must report 0 local bytes; hardlinks must not double count.
    if os.name == "posix":
      with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        sparse_f = tdir / "Docker.raw"
        with sparse_f.open("wb") as fh:
          fh.truncate(10 * 1024 * 1024)
        self.assertEqual(measure_path_size_info(sparse_f)[0], 0)

        hl_dir = tdir / "hl"
        hl_dir.mkdir()
        a_f = hl_dir / "a.bin"
        a_f.write_bytes(b"X" * 8192)
        os.link(a_f, hl_dir / "b.bin")
        self.assertEqual(measure_path_size_info(hl_dir)[0], 8192)

  def test_read_only_disk_analyzer_and_macos_zsh_runtime(self) -> None:
    from _disk import run_disk_analysis
    import shutil

    with tempfile.TemporaryDirectory() as td:
      tdir = Path(td)
      mock_home = tdir / "home"
      mock_root = tdir / "root"
      (mock_home / "Downloads").mkdir(parents=True)
      (mock_home / "Documents").mkdir(parents=True)
      (mock_home / "Library" / "Caches" / "com.dead.app").mkdir(parents=True)
      (mock_home / "Projects" / "demo" / "node_modules" / "pkg").mkdir(parents=True)
      (mock_root / "Applications" / "Sample.app" / "Contents").mkdir(parents=True)

      # Populate test artifacts (use small min_file_mb/min_dir_mb thresholds for fast test).
      dmg = mock_home / "Downloads" / "OldInstaller.dmg"
      dmg.write_bytes(b"D" * (2 * 1024 * 1024))
      doc = mock_home / "Documents" / "contract.pdf"
      doc.write_bytes(b"P" * (2 * 1024 * 1024))
      cache_f = mock_home / "Library" / "Caches" / "com.dead.app" / "blob.bin"
      cache_f.write_bytes(b"C" * (2 * 1024 * 1024))
      nm_f = mock_home / "Projects" / "demo" / "node_modules" / "pkg" / "index.js"
      nm_f.write_bytes(b"N" * (2 * 1024 * 1024))
      app_f = mock_root / "Applications" / "Sample.app" / "Contents" / "bin"
      app_f.write_bytes(b"A" * (2 * 1024 * 1024))

      if os.name == "posix":
        sparse_vm = mock_home / "Library" / "Containers" / "com.docker.docker" / "Docker.raw"
        sparse_vm.parent.mkdir(parents=True)
        with sparse_vm.open("wb") as fh:
          fh.truncate(60 * 1024 * 1024)

      report = run_disk_analysis(
          os_name="darwin",
          limit=50,
          min_file_mb=1,
          min_dir_mb=1,
          home=mock_home,
          fs_root=mock_root,
          live_system_probes=False,
      )
      self.assertEqual(report["mode"], "disk")
      self.assertTrue(report["read_only"])
      # Verify sibling directories do NOT snowball into each other (post-order true-parent propagation check!).
      hb_map = {r["name"]: r["disk_bytes"] for r in report["home_breakdown"]}
      self.assertEqual(hb_map["Documents"], 2 * 1024 * 1024)
      self.assertEqual(hb_map["Downloads"], 2 * 1024 * 1024)
      self.assertTrue(any(f["name"] == "OldInstaller.dmg" for f in report["largest_files"]))
      self.assertIn("dev_build_artifact", report["category_summary"])
      self.assertIn("installer_archive", report["category_summary"])
      self.assertIn("personal_data", report["category_summary"])
      self.assertIn("reclaimable_cache", report["category_summary"])
      self.assertIn("installed_app", report["category_summary"])
      # All disk findings must be strictly advisory (never auto-deleted by plan!).
      self.assertTrue(all(f["kind"] == "advisory" for f in report["findings"]))
      plan = generate_remediation_plan(report, ids=None, risks=["low", "medium", "high"], layers=None, include_elevated=True, script_dir=None)
      self.assertEqual(plan["user_actions_count"], 0)
      self.assertEqual(plan["elevated_actions_count"], 0)
      if os.name == "posix":
        self.assertTrue(any(s["name"] == "Docker.raw" and s["disk_bytes"] == 0 for s in report["sparse_files"]))
        self.assertGreaterEqual(report["system"]["icloud_dataless_files_count"], 1)

      # Live macOS zsh syntax + runtime TOCTOU / quarantine / symlink / non-root sudo guard checks.
      if platform.system().lower() == "darwin" and shutil.which("zsh"):
        real_tmp = Path(os.path.realpath(td))
        q_target = real_tmp / "quarantine_me.txt"
        q_target.write_text("hello", encoding="utf-8")
        replaced_target = real_tmp / "replaced.txt"
        replaced_target.write_text("v1", encoding="utf-8")

        f_ok = make_finding(os_name="darwin", layer="app_cache", kind="file", location=str(q_target), name="q", reason="test")
        f_rep = make_finding(os_name="darwin", layer="app_cache", kind="file", location=str(replaced_target), name="r", reason="test")
        # Mutate replaced_target AFTER fingerprint capture so TOCTOU inode guard MUST skip it!
        replaced_target.unlink()
        replaced_target.write_text("v2_replaced_new_inode", encoding="utf-8")

        m_plan = generate_remediation_plan(
            {"os": "darwin", "mode": "hunt", "findings": [f_ok, f_rep]},
            ids=[f_ok["id"], f_rep["id"]],
            risks=None,
            layers=None,
            include_elevated=False,
            script_dir=str(real_tmp / "scripts"),
            permanent=True,
        )
        u_script = Path(m_plan["generated_scripts"]["user_script"])
        syn = subprocess.run(["zsh", "-n", str(u_script)], capture_output=True, text=True, timeout=10)
        self.assertEqual(syn.returncode, 0, msg=syn.stderr)
        run_p = subprocess.run(["zsh", str(u_script)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run_p.returncode, 0, msg=run_p.stdout + "\n" + run_p.stderr)
        self.assertFalse(q_target.exists(), msg="Unmodified target should be removed")
        self.assertTrue(replaced_target.exists(), msg="Inode-replaced target MUST be skipped by verify_fs_identity")
        self.assertIn("Skipped=1", run_p.stdout)

        # CLI read-only `disk --paths` smoke test
        out_disk = real_tmp / "cli_disk.json"
        cli_p = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS_DIR / "cleanup_audit.py"), "disk", "--paths", str(mock_home), "--limit", "10", "--min-file-mb", "1", "--min-dir-mb", "1", "--output", str(out_disk)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(cli_p.returncode, 0, msg=cli_p.stdout + "\n" + cli_p.stderr)
        cli_data = json.loads(out_disk.read_text(encoding="utf-8"))
        self.assertEqual(cli_data["mode"], "disk")
        self.assertTrue(cli_data["read_only"])

        # install.sh syntax check + workspace staging test
        b_syn = subprocess.run(["bash", "-n", str(REPO_ROOT / "install.sh")], capture_output=True, text=True, timeout=10)
        self.assertEqual(b_syn.returncode, 0, msg=b_syn.stderr)
        ws_dir = real_tmp / "ws_test"
        ws_dir.mkdir()
        inst_p = subprocess.run([str(REPO_ROOT / "install.sh"), "workspace", str(ws_dir)], capture_output=True, text=True, timeout=30)
        self.assertEqual(inst_p.returncode, 0, msg=inst_p.stdout + "\n" + inst_p.stderr)
        self.assertTrue((ws_dir / ".agents" / "skills" / "os-cleanup-skill" / "scripts" / "_disk.py").is_file())


if __name__ == "__main__":
  unittest.main(verbosity=2)
