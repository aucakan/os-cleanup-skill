<#
.SYNOPSIS
  Installs or uninstalls os-cleanup-skill for Antigravity, Claude Code, Codex, Gemini CLI, or a project workspace.
#>
[CmdletBinding()]
param(
  [ValidateSet('antigravity-plugin', 'antigravity-skill', 'claude', 'codex', 'gemini', 'workspace')]
  [string]$Target = 'antigravity-plugin',
  [string]$WorkspacePath = (Get-Location).Path,
  [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$SkillSrc = Join-Path $RepoRoot 'skills\os-cleanup-skill'

function Test-PythonRequirement {
  $py = Get-Command python -ErrorAction SilentlyContinue
  $uv = Get-Command uv -ErrorAction SilentlyContinue
  if (-not $py -and -not $uv) {
    Write-Warning "Neither 'uv' nor 'python' (3.10+) was found on PATH. Install Python 3.10+ or uv to run cleanup_audit.py."
    return
  }
  if ($py) {
    $ver = & $py.Source -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null
    if ($ver) {
      $parts = $ver.Split('.')
      if ([int]$parts[0] -lt 3 -or ([int]$parts[0] -eq 3 -and [int]$parts[1] -lt 10)) {
        Write-Warning "Detected Python $ver. os-cleanup-skill recommends Python 3.10+ or uv."
      }
    }
  }
}

# Resolve physical paths across symlinks/NTFS junctions via GetFinalPathNameByHandleW.
try {
  if (-not ('DscPathResolver' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class DscPathResolver {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  private static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);
  public static string Resolve(string path) {
    using (var h = CreateFileW(path, 0u, 7u, IntPtr.Zero, 3u, 0x02000000u, IntPtr.Zero)) {
      if (h == null || h.IsInvalid) return null;
      var sb = new StringBuilder(1024);
      uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0u);
      if (n == 0) return null;
      if (n >= sb.Capacity) {
        sb = new StringBuilder((int)n + 16);
        n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0u);
        if (n == 0) return null;
      }
      string s = sb.ToString();
      if (s.StartsWith("\\\\?\\UNC\\", StringComparison.OrdinalIgnoreCase)) return "\\\\" + s.Substring(8);
      if (s.StartsWith("\\\\?\\", StringComparison.OrdinalIgnoreCase)) return s.Substring(4);
      return s;
    }
  }
}
'@ -ErrorAction Stop
  }
} catch {}

function Get-CanonicalPath {
  param([string]$PathValue)
  $full = [System.IO.Path]::GetFullPath($PathValue).TrimEnd('\', '/')
  $tail = New-Object System.Collections.Generic.List[string]
  $cur = $full
  while ($cur -and -not (Test-Path -LiteralPath $cur)) {
    $parent = Split-Path -Path $cur -Parent
    if (-not $parent -or $parent -eq $cur) { break }
    $tail.Insert(0, (Split-Path -Path $cur -Leaf))
    $cur = $parent
  }
  $resolved = $cur
  if ($cur -and (Test-Path -LiteralPath $cur) -and ('DscPathResolver' -as [type])) {
    $phys = [DscPathResolver]::Resolve($cur)
    if ($phys) { $resolved = $phys.TrimEnd('\', '/') }
  }
  if ($tail.Count -gt 0) {
    $resolved = Join-Path $resolved ($tail -join '\')
  }
  return $resolved.TrimEnd('\', '/').ToLowerInvariant()
}

function Assert-SafeDestination {
  param([string]$Source, [string]$Repo, [string]$Destination)
  $s = Get-CanonicalPath $Source
  $r = Get-CanonicalPath $Repo
  $d = Get-CanonicalPath $Destination
  if ($s -eq $d -or $d.StartsWith($s + '\') -or $s.StartsWith($d + '\')) {
    throw "Source ($s) and destination ($d) overlap or are identical; refusing to modify source tree."
  }
  if ($d -eq $r -or $r.StartsWith($d + '\')) {
    throw "Destination ($d) is identical to or contains repository root ($r); refusing."
  }
}

function Test-StagedSkillIntegrity {
  param([string]$SkillDir)
  $required = @(
    'SKILL.md',
    'scripts\cleanup_audit.py',
    'scripts\_common.py',
    'scripts\_windows.py',
    'scripts\_macos.py',
    'scripts\_disk.py',
    'scripts\_planner.py',
    'references\safety-and-llm-playbook.md',
    'references\windows-forensic-layers.md',
    'references\macos-forensic-layers.md'
  )
  foreach ($rel in $required) {
    if (-not (Test-Path -LiteralPath (Join-Path $SkillDir $rel))) {
      throw "Missing required staged file '$rel'; previous installation left untouched."
    }
  }
  $cliPath = Join-Path $SkillDir 'scripts\cleanup_audit.py'
  $py = Get-Command python -ErrorAction SilentlyContinue
  $uv = Get-Command uv -ErrorAction SilentlyContinue
  $prevB = $env:PYTHONDONTWRITEBYTECODE
  try {
    $env:PYTHONDONTWRITEBYTECODE = '1'
    if ($py) {
      & $py.Source -B $cliPath --help *> $null
      if ($LASTEXITCODE -ne 0) { throw "Staged CLI smoke test failed (cleanup_audit.py --help); previous installation left untouched." }
    } elseif ($uv) {
      & $uv.Source run --no-project $cliPath --help *> $null
      if ($LASTEXITCODE -ne 0) { throw "Staged CLI smoke test failed (uv run cleanup_audit.py --help); previous installation left untouched." }
    }
  } finally {
    $env:PYTHONDONTWRITEBYTECODE = $prevB
  }
}

function Copy-TreeClean {
  param([string]$Source, [string]$Destination)
  New-Item -ItemType Directory -Path $Destination -Force | Out-Null
  Get-ChildItem -LiteralPath $Source -Recurse -Force | Where-Object {
    $_.FullName -notmatch '[\\/]__pycache__([\\/]|$)' -and $_.Extension -ne '.pyc'
  } | ForEach-Object {
    $rel = $_.FullName.Substring($Source.Length).TrimStart('\', '/')
    $destPath = Join-Path $Destination $rel
    if ($_.PSIsContainer) {
      New-Item -ItemType Directory -Path $destPath -Force | Out-Null
    } else {
      New-Item -ItemType Directory -Path (Split-Path -Parent $destPath) -Force | Out-Null
      Copy-Item -LiteralPath $_.FullName -Destination $destPath -Force
    }
  }
}

$DestMap = @{
  'antigravity-plugin' = Join-Path $env:USERPROFILE '.gemini\config\plugins\os-cleanup-skill'
  'antigravity-skill'  = Join-Path $env:USERPROFILE '.gemini\config\skills\os-cleanup-skill'
  'claude'             = Join-Path $env:USERPROFILE '.claude\skills\os-cleanup-skill'
  'codex'              = Join-Path $env:USERPROFILE '.agents\skills\os-cleanup-skill'
  'gemini'             = Join-Path $env:USERPROFILE '.gemini\skills\os-cleanup-skill'
  'workspace'          = Join-Path $WorkspacePath '.agents\skills\os-cleanup-skill'
}

$Dest = $DestMap[$Target]
$SrcCheck = if ($Target -eq 'antigravity-plugin') { $RepoRoot } else { $SkillSrc }
Assert-SafeDestination -Source $SrcCheck -Repo $RepoRoot -Destination $Dest

if ($Uninstall) {
  if (Test-Path -LiteralPath $Dest) {
    Remove-Item -LiteralPath $Dest -Recurse -Force
    Write-Host "Removed $Target from: $Dest" -ForegroundColor Yellow
  } else {
    Write-Host "Nothing to remove at: $Dest"
  }
  exit 0
}

Test-PythonRequirement

if ($Target -eq 'antigravity-plugin' -and (Test-Path -LiteralPath $DestMap['antigravity-skill'])) {
  Write-Warning "Standalone Antigravity skill also exists at $($DestMap['antigravity-skill']). Consider running '.\install.ps1 -Target antigravity-skill -Uninstall' to avoid duplicate skill registration."
} elseif ($Target -eq 'antigravity-skill' -and (Test-Path -LiteralPath $DestMap['antigravity-plugin'])) {
  Write-Warning "Antigravity plugin also exists at $($DestMap['antigravity-plugin']). Consider keeping only one to avoid duplicate skill registration."
}

$DestParent = Split-Path -Parent $Dest
New-Item -ItemType Directory -Path $DestParent -Force | Out-Null
$StageDir = "$Dest.staging.$PID"
$PrevDir = "$Dest.prev.$PID"
if (Test-Path -LiteralPath $StageDir) { Remove-Item -LiteralPath $StageDir -Recurse -Force }
if (Test-Path -LiteralPath $PrevDir) { Remove-Item -LiteralPath $PrevDir -Recurse -Force }

try {
  if ($Target -eq 'antigravity-plugin') {
    New-Item -ItemType Directory -Path $StageDir -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'plugin.json') -Destination $StageDir -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'README.md') -Destination $StageDir -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'LICENSE') -Destination $StageDir -Force
    Copy-TreeClean -Source (Join-Path $RepoRoot 'skills') -Destination (Join-Path $StageDir 'skills')
    if (-not (Test-Path -LiteralPath (Join-Path $StageDir 'plugin.json')) -or
        -not (Test-Path -LiteralPath (Join-Path $StageDir 'README.md')) -or
        -not (Test-Path -LiteralPath (Join-Path $StageDir 'LICENSE'))) {
      throw "Staged plugin metadata verification failed; previous installation left untouched."
    }
    Test-StagedSkillIntegrity -SkillDir (Join-Path $StageDir 'skills\os-cleanup-skill')
  } else {
    Copy-TreeClean -Source $SkillSrc -Destination $StageDir
    Test-StagedSkillIntegrity -SkillDir $StageDir
  }

  $MovedPrev = $false
  if (Test-Path -LiteralPath $Dest) {
    Move-Item -LiteralPath $Dest -Destination $PrevDir -Force
    $MovedPrev = $true
  }
  try {
    Move-Item -LiteralPath $StageDir -Destination $Dest -Force
  } catch {
    $activateErr = $_
    if ($MovedPrev -and (Test-Path -LiteralPath $PrevDir) -and -not (Test-Path -LiteralPath $Dest)) {
      try {
        Move-Item -LiteralPath $PrevDir -Destination $Dest -Force -ErrorAction Stop
        Write-Warning "Activation failed; restored previous installation at $Dest."
      } catch {
        throw "CRITICAL: Activation failed ($($activateErr.Exception.Message)) AND rollback failed ($($_.Exception.Message))! Previous installation remains at: $PrevDir"
      }
    }
    throw $activateErr
  }
  if ($MovedPrev -and (Test-Path -LiteralPath $PrevDir)) {
    try {
      Remove-Item -LiteralPath $PrevDir -Recurse -Force -ErrorAction Stop
    } catch {
      Write-Warning "Installed successfully, but could not remove previous backup directory at $PrevDir : $($_.Exception.Message)"
    }
  }
} finally {
  if (Test-Path -LiteralPath $StageDir) {
    Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

if ($Target -eq 'antigravity-plugin') {
  Write-Host "Installed Antigravity plugin to: $Dest" -ForegroundColor Green
} else {
  Write-Host "Installed $Target skill to: $Dest" -ForegroundColor Green
}
