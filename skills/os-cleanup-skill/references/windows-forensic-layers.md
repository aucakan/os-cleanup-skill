# Windows 18-Layer Forensic & Uninstaller Reference

This reference maps every layer implemented in `_windows.py` and the exact rules for safe cleanup.

## Layer Map

| Layer | Registry / File Locations | Why It Matters | Safe Remediation Strategy |
| :--- | :--- | :--- | :--- |
| `uninstall_ghost` / `uninstall_entry` / `uninstall_conflict` | `HKLM\...\Uninstall` (`64`/`32` views), `HKCU\...\Uninstall` | Distinguishes true ghosts from conflicting metadata, offline UNC anchors, and active installed products (`msi` vs `desktop_installer`) | Active `uninstall_entry` and `uninstall_conflict` are **always `advisory`** (never raw-deleted); remove `uninstall_ghost` only when all recorded anchors are missing on mounted volumes |
| `broken_shortcut` | Start Menu, Desktop, Public Desktop, `User Pinned\TaskBar`, Startup (`.lnk` & `.url`) | Dead tiles, taskbar pins, and Steam/Epic `.url` links | Skip MSI advertised shortcuts; valid `http(s)://` `.url` with missing local icon is `advisory` only; Recycle Bin soft-delete via `Remove-PathSafe` |
| `startup_run` & `startup_approved_ghost` | `Run`, `RunOnce`, `WOW6432Node\Run`, `Explorer\StartupApproved\{Run,Run32}` | Broken auto-start pointers (UNC paths marked `advisory`) & disabled Task Manager ghosts | Literal `.NET` `Remove-RegValueLiteral` with explicit `RegistryView` after `reg export` backup |
| `orphan_service` / `orphan_driver_service` | `HKLM\SYSTEM\CurrentControlSet\Services\*` | Missing service/driver binaries generate boot Event Log errors | High risk / Admin: `reg export` + `sc.exe stop` + `sc.exe delete` |
| `orphan_scheduled_task` | `Get-ScheduledTask` (all actions incl. COM `ClassId`; inbox `\Microsoft\Windows\*` and unresolvable actions are never auto-unregistered) | Ghost updaters & telemetry triggers | Elevated `Remove-ScheduledTaskExact` (`-ceq` TaskPath + TaskName with `-InputObject` + XML backup) |
| `firewall_rule` | Windows Defender Firewall `ApplicationFilter` (excludes `@FirewallAPI.dll` inbox rules in `audit`) | Rules pointing to deleted `.exe` paths | Elevated `Remove-FirewallRuleExact` (verifies live `ApplicationFilter.Program` matches scan before deleting) |
| `shell_extension_com` | `ContextMenuHandlers`, `PropertySheetHandlers`, `DragDropHandlers`, `CopyHookHandlers`, `ShellIconOverlayIdentifiers`, `BHO` (`64`/`32`), deep `CLSID` (`hunt`) | Dead shell DLLs and deleted-CLSID orphans freeze/crash File Explorer | Detects both missing DLLs and non-existent CLSIDs; export `.reg` & remove handler with explicit `RegistryView` |
| `autoruns_persistence` | `ShellExecuteHooks`, `IFEO\*\Debugger`, `AppInit_DLLs`, `Print\Monitors` | Deep persistence vectors missed by standard uninstallers | High risk / Admin review (`advisory` for `AppInit_DLLs` & `Print\Monitors`) |
| `protocol_handler` | `Classes\Applications\*`, `HKCU\Software\Classes\<scheme>` (`URL Protocol` verified; `HKLM\SOFTWARE\Classes` also scanned in `hunt`) | Dead URI schemes (`foo://`) & "Open With" ghosts | Safe `.reg` export + key removal |
| `app_paths` & `shared_dll` | `...\CurrentVersion\App Paths`, `SharedDLLs` (`64`/`32`, excludes inbox `.NET v1.0/v1.1` in `audit`) | Dead `Win+R` aliases & stale DLL refcounts | Low risk once target binary is confirmed absent |
| `msi_installer` & `package_cache` | `Installer\UserData\S-1-5-18\Products`, `C:\Windows\Installer` orphan advisory, `C:\ProgramData\Package Cache` | Multi-GB orphaned MSI payloads & VS/SDK caches | **Never raw-delete `C:\Windows\Installer`**; `advisory` only (`msiexec /x` for active MSI) |
| `browser_native_host` & `browser_policy` | Chrome, Edge, Brave, Firefox `NativeMessagingHosts` (`HKCU` + `HKLM` `64`/`32` `WOW6432Node`) & `SOFTWARE\Policies` (incl. 1-level subkeys) | Dead extension bridges & `"Managed by your organization"` notices | Remove dead host key only; `Policies` is **advisory only** (never auto-wipe corporate MDM) |
| `shell_muicache` / `compat_*` / `feature_usage` | `Shell\MuiCache`, `AppCompatFlags\Store\|Persisted\|Layers`, `Explorer\FeatureUsage` | Stale full paths retained across years | Literal `.NET` `Remove-RegValueLiteral` (avoids PowerShell `[ ]` wildcard bug!) |
| `execution_trace_userassist` / `app_association_toast` / `taskband_pin_blob` | `UserAssist` (ROT13 + GUID expansion), `ApplicationAssociationToasts`, `Taskband` binary pin check | Historical launch & pin traces | Low risk (`Taskband` is `advisory` only — unpin cleanly in UI/TaskBar `.lnk`) |
| `execution_trace_pca` / `bam` / `prefetch` | `PcaAppLaunchDic.txt` (native ACP via `GetACP()` + PS7 `CodePagesEncodingProvider`), `PcaGeneralDb0.txt` (UTF-16LE), `Services\bam` (`QueryDosDeviceW` volume mapping), `C:\Windows\Prefetch` | Windows 11 execution logs (BAM/Prefetch report `skipped_no_privilege` if non-Admin) | Race-checked atomic filter on `PcaAppLaunchDic.txt` preserving native BOM-less ANSI with `.bak` copy |
| `notifications_aumid` & `defender_exclusion` | `Notifications\Settings\*`, `HKCU\Software\Classes\AppUserModelId\*` (preserves `/` in key names!), `Windows Defender\Exclusions\Paths` | Stale Action Center toggles, path-based AUMIDs & dead AV exclusions | Remove stale AUMID key; use `Remove-MpPreference` for Defender exclusions (`advisory`) |
| `env_path` / `env_var` / `broken_font` | User & Machine `PATH`, dead `*_HOME`/`*_ROOT`/`*_DIR`/`*_PATH` vars, `Windows NT\CurrentVersion\Fonts` | Broken CLI paths, dead SDK vars, missing `.ttf`/`.otf` registrations | Single-value JSON backup for `Environment` vars (never dumps sibling secrets); preserves original `PATH` `RegistryValueKind` (`REG_SZ` vs `REG_EXPAND_SZ`), empty segments, and re-appeared paths |
| `driver_oem_inf` & `wsl_distro` / `appx_package` / `package_manager_app` | `pnputil /enum-drivers`, `HKCU\...\Lxss`, `Get-AppxPackage`, Scoop (`SCOOP`/`SCOOP_GLOBAL`), WinGet (`settings.json`), Chocolatey (`ChocolateyInstall`), `snapshot` install dirs (`D:\`/`E:\`) | Third-party DriverStore `.inf`s, WSL VHDX disks, Store apps, pkg-manager roots, secondary-drive leftovers | `pnputil /delete-driver <oem.inf> /uninstall`; `wsl --unregister`; `Remove-AppxPackage`; package manager native uninstall commands |

## MSI Native Uninstall Exit Codes & Read-Only Verification

`cleanup_audit.py` never runs `msiexec /x` automatically; guide the user (or run with explicit consent) and interpret MSI return codes before hunting remnants. Post-uninstall `hunt --snapshot` and `verify` automatically query Windows Installer read-only via `MsiGetProductInfoExW` and report `product_status.overall` (`removed_verified`, `still_installed`, or `indeterminate`).

| Exit Code | Meaning | Required Agent Action |
| :--- | :--- | :--- |
| `0` (`ERROR_SUCCESS`) | Product uninstalled cleanly | Proceed to `hunt --snapshot` and verify `product_status.overall == "removed_verified"` |
| `3010` (`ERROR_SUCCESS_REBOOT_REQUIRED`) | Uninstall succeeded; reboot required to finish pending file removals | Stop remnant deletion, instruct the user to reboot first, then re-run `hunt --snapshot` |
| `1641` (`ERROR_SUCCESS_REBOOT_INITIATED`) | Installer initiated a system restart | Wait for reboot to complete before running post-uninstall cleanup |
| `1602` (`ERROR_INSTALL_USEREXIT`) | User cancelled the uninstall wizard | Do **not** hunt or delete application files; product is still installed |
| `1618` (`ERROR_INSTALL_ALREADY_RUNNING`) | Another MSI transaction is active | Wait for the other installer to finish and retry `msiexec /x`; never force-delete registry keys |
