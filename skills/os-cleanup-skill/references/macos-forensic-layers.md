# macOS 16-Layer Forensic & Uninstaller Reference

macOS has **no Windows Registry** — state lives in property lists (`.plist`), sandbox containers, `launchd` jobs, Background Task Management (BTM), System Extensions, installer BOM receipts, and APFS volumes.

## Layer Map

| Layer | Filesystem / Subsystem | Why It Matters | Safe Remediation Strategy |
| :--- | :--- | :--- | :--- |
| `installed_app_bundle` & `snapshot_install_dir` | `/Applications`, `~/Applications`, Spotlight `mdfind` fallback, `snapshot` paths | Primary `.app` bundle + `Info.plist` (`CFBundleIdentifier`, version) | Quit app (`osascript`), `brew uninstall --cask` or Trash `.app` |
| `launch_agent` / `system_launch_agent` / `launch_daemon` / `launchd_loaded_job` | `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, `BundleProgram` (macOS 13+), live `launchctl list` | Orphaned helpers respawn every 10s or remain loaded in `launchd` memory | **Unload BEFORE deleting:** `launchctl bootout gui/$(id -u) <plist>` or `sudo launchctl bootout system <plist>` |
| `btm_login_item` | `sudo sfltool dumpbtm` (`Identifier`, `Assoc. Bundle IDs`, `URL: file://`, `Executable Path`) | Ghost toggles in System Settings -> Login Items & Extensions | Strictly requires `sudo` (scanner reports `skipped_no_privilege` if non-root); clears once plist/helper is unloaded & removed |
| `privileged_helper` | `/Library/PrivilegedHelperTools` | Root `SMJobBless` helpers (Docker, VPNs, cleaners) | **Elevation required:** `bootout` matching LaunchDaemon + `sudo rm` helper |
| `sandbox_container` & `daemon_container` | `~/Library/Containers`, `~/Library/Daemon Containers` (`.com.apple.containermanagerd.metadata.plist`) | Sandboxed app & macOS 13+ daemon storage | Skip `com.apple.*`; requires Full Disk Access (FDA) for full visibility |
| `group_container` | `~/Library/Group Containers/<TeamID>.<group>` | Shared multi-app suites (Adobe, Microsoft `UBF8T346G9.*`, UTM) | Strip 10-char Team ID; verify ALL sibling suite apps are uninstalled first |
| `app_support` & `app_scripts` | `~/Library/Application Support` (depth-2 vendor hunt!), `Application Scripts`, `/Library/Application Support` | Databases, plugins, vendor subfolders (`JetBrains/*`, `Adobe/*`) | Verify shared vendor subfolders & user presets before moving to Trash |
| `preferences_plist` / `preferences_byhost` / `synced_preferences` | `~/Library/Preferences`, `ByHost`, `~/Library/SyncedPreferences`, `/Library/Preferences` | Local, host-UUID, and iCloud-synced `.plist` settings | Move to Trash, then run `killall cfprefsd` so cached defaults aren't rewritten |
| `saved_state`, `http_storage`, `webkit_data`, `app_cache`, `app_logs`, `crash_reports` | `Saved Application State`, `HTTPStorages`, `WebKit`, `Caches`, `Logs`, `DiagnosticReports` | Low-risk caches, resume state, and crash dumps | Reversible Trash via `/usr/bin/trash` or parameterized JXA `NSFileManager` |
| `pkg_receipt` | `pkgutil --pkgs` + `pkgutil --files <id>` BOM sample | Apple `.pkg` installer records & installed file manifests | Review BOM files; unregister with `sudo pkgutil --forget <id>` |
| `system_extension` & `kernel_extension` | `systemextensionsctl list`, `/Library/Extensions` | Orphaned/disabled macOS System Extensions & legacy `.kext`s | **Advisory / High Risk:** remove via app's uninstall flow or System Settings |
| `browser_native_host` & `managed_preference` | User + `/Library` Chrome, Edge, Brave, Arc, Firefox `NativeMessagingHosts`, `/Library/Managed Preferences` | Broken browser companion manifests & MDM policies | Remove dead `.json` manifests; treat `/Library/Managed Preferences` as advisory |
| `broken_symlink` & `homebrew_caskroom` | `/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`, `Caskroom` (detects both empty & orphaned app casks!) | Dangling CLI symlinks & orphaned casks after dragging `.app` to Trash | Unlink broken symlinks (`rm -f`); `brew uninstall --cask --force <cask>` |
| `cron_entry` & `shell_rc_entry` & `env_path` | `crontab -l`, `~/.zshrc`, `~/.zprofile`, `~/.bashrc`, `$PATH` | Dead cron tasks & stale shell exports (`conda`, `nvm`, `pyenv`) | Manual/reviewed edit (`crontab -e` or shell profile cleanup) |
| Plugins & Hooks | `Spotlight`, `QuickLook`, `PreferencePanes`, `Services`, `Screen Savers`, `Contextual Menu Items`, `Audio/Plug-Ins`, `Input Methods`, `SecurityAgentPlugins`, `StartupItems` | KnockKnock-level persistence & Finder/Audio/Login hooks | Review carefully; System `/Library/*` plugins require `sudo` |
| `bloat` & `inventory` | Xcode (`DerivedData`, `Archives`, `iOS/watchOS/tvOS DeviceSupport`, `CoreSimulator`), VS Code, JetBrains, `Homebrew`/dev caches, Docker/OrbStack/Lima/UTM (`risk=high`), `MobileSync/Backup` (`advisory`), `DARWIN_USER_CACHE_DIR`, `tmutil` local snapshots | Multi-GB reclaimable caches + `.app` size & `kMDItemLastUsedDate` inventory | Keep `vm_container`, `Archives`, `Devices`, and `MobileSync/Backup` high-risk; never delete Time Machine local snapshots without consent |

## Crucial macOS Notes

1. **Full Disk Access (FDA) & `sudo`:** If `warnings` reports `full_disk_access` permission errors or `sfltool_btm: skipped_no_privilege`, explain clearly to the user why those probes were partial and how to grant FDA (System Settings -> Privacy & Security -> Full Disk Access) or run `sudo sfltool dumpbtm` manually if needed.
2. **Safe Trash Without Finder Injection:** Generated `clean_user.zsh` unlinks symlinks with `rm -f`, prefers macOS 14/15+ `/usr/bin/trash` on verified absolute paths, falls back to parameterized JXA (`NSFileManager.trashItemAtURL` via `argv`), and stages into `~/.Trash/os_cleanup_<ts>/` on failure — never silently escalating to irreversible `rm -rf`.
3. **Privacy / TCC (`tccutil`):** Clean lingering privacy toggles for confirmed uninstalled bundle IDs via `tccutil reset All <CFBundleIdentifier>`.
