#!/usr/bin/env bash
set -euo pipefail

# Installs or uninstalls os-cleanup-skill for Antigravity (plugin or global skill),
# Claude Code, Codex, Gemini CLI, or a project workspace's .agents/skills directory.
#
# Usage:
#   ./install.sh [target] [workspace_path]
#   ./install.sh --uninstall [target] [workspace_path]

UNINSTALL=0
if [[ "${1:-}" == "--uninstall" || "${1:-}" == "uninstall" ]]; then
  UNINSTALL=1
  shift
fi

TARGET="${1:-antigravity-plugin}"
WORKSPACE_PATH="${2:-$(pwd)}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_SRC="$REPO_ROOT/skills/os-cleanup-skill"

PLUGIN_DEST="$HOME/.gemini/config/plugins/os-cleanup-skill"
AGY_SKILL_DEST="$HOME/.gemini/config/skills/os-cleanup-skill"

case "$TARGET" in
  antigravity-plugin) DEST="$PLUGIN_DEST" ;;
  antigravity-skill)  DEST="$AGY_SKILL_DEST" ;;
  claude)             DEST="$HOME/.claude/skills/os-cleanup-skill" ;;
  codex)              DEST="$HOME/.agents/skills/os-cleanup-skill" ;;
  gemini)             DEST="$HOME/.gemini/skills/os-cleanup-skill" ;;
  workspace)          DEST="$WORKSPACE_PATH/.agents/skills/os-cleanup-skill" ;;
  *)
    echo "Usage: ./install.sh [--uninstall] [antigravity-plugin|antigravity-skill|claude|codex|gemini|workspace] [workspace_path]" >&2
    exit 1
    ;;
esac

canonical_path() {
  local p="$1"
  local tail=""
  local cur="$p"
  while [[ ! -e "$cur" && ! -L "$cur" ]]; do
    local base parent
    base="$(basename "$cur")"
    parent="$(dirname "$cur")"
    if [[ "$parent" == "$cur" ]]; then break; fi
    tail="${base}${tail:+/$tail}"
    cur="$parent"
  done
  local resolved
  if [[ -d "$cur" ]]; then
    resolved="$(cd "$cur" 2>/dev/null && pwd -P)"
  elif [[ -e "$cur" ]]; then
    local d
    d="$(cd "$(dirname "$cur")" 2>/dev/null && pwd -P)"
    resolved="${d}/$(basename "$cur")"
  else
    resolved="$cur"
  fi
  if [[ -n "$tail" ]]; then
    echo "${resolved%/}/${tail}"
  else
    echo "$resolved"
  fi
}

check_safe_destination() {
  local src_c repo_c dst_c
  src_c="$(canonical_path "$1")"
  repo_c="$(canonical_path "$REPO_ROOT")"
  dst_c="$(canonical_path "$2")"
  if [[ "$src_c" == "$dst_c" || "$dst_c" == "$src_c/"* || "$src_c" == "$dst_c/"* ]]; then
    echo "Error: Source ($src_c) and destination ($dst_c) overlap or are identical; refusing to modify source tree." >&2
    exit 1
  fi
  if [[ "$dst_c" == "$repo_c" || "$repo_c" == "$dst_c/"* ]]; then
    echo "Error: Destination ($dst_c) is identical to or contains repository root ($repo_c); refusing." >&2
    exit 1
  fi
}

SRC_CHECK="$SKILL_SRC"
if [[ "$TARGET" == "antigravity-plugin" ]]; then
  SRC_CHECK="$REPO_ROOT"
fi
check_safe_destination "$SRC_CHECK" "$DEST"

if [[ "$UNINSTALL" -eq 1 ]]; then
  if [[ -e "$DEST" || -L "$DEST" ]]; then
    rm -rf "$DEST"
    echo "Removed $TARGET from: $DEST"
  else
    echo "Nothing to remove at: $DEST"
  fi
  exit 0
fi

# Verify Python 3.10+ or uv availability.
HAS_UV=0
HAS_PY310=0
if command -v uv >/dev/null 2>&1; then
  HAS_UV=1
fi
if command -v python3 >/dev/null 2>&1; then
  if python3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>/dev/null; then
    HAS_PY310=1
  fi
fi
if [[ "$HAS_UV" -eq 0 && "$HAS_PY310" -eq 0 ]]; then
  if command -v python3 >/dev/null 2>&1; then
    echo "Warning: Detected python3 < 3.10 and 'uv' was not found on PATH. Recommended: install 'uv' or Python 3.10+." >&2
  else
    echo "Warning: Neither 'uv' nor 'python3' (3.10+) was found on PATH." >&2
  fi
fi

if [[ "$TARGET" == "antigravity-plugin" && -d "$AGY_SKILL_DEST" ]]; then
  echo "Warning: Standalone skill also exists at $AGY_SKILL_DEST. Consider running './install.sh --uninstall antigravity-skill' to avoid duplicate registration." >&2
elif [[ "$TARGET" == "antigravity-skill" && -d "$PLUGIN_DEST" ]]; then
  echo "Warning: Plugin also exists at $PLUGIN_DEST. Consider keeping only one to avoid duplicate registration." >&2
fi

copy_clean_tree() {
  local src="$1"
  local dst="$2"
  mkdir -p "$dst"
  cp -R "$src"/. "$dst"/
  find "$dst" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
  find "$dst" -type f -name "*.pyc" -delete 2>/dev/null || true
}

verify_staged_skill() {
  local sdir="$1"
  local req
  for req in \
    "SKILL.md" \
    "scripts/cleanup_audit.py" \
    "scripts/_common.py" \
    "scripts/_windows.py" \
    "scripts/_macos.py" \
    "scripts/_disk.py" \
    "scripts/_planner.py" \
    "references/safety-and-llm-playbook.md" \
    "references/windows-forensic-layers.md" \
    "references/macos-forensic-layers.md"; do
    if [[ ! -f "$sdir/$req" ]]; then
      echo "Error: Missing required staged file '$req'; previous installation left untouched." >&2
      return 1
    fi
  done
  if [[ "$HAS_UV" -eq 1 ]]; then
    if ! PYTHONDONTWRITEBYTECODE=1 uv run --no-project "$sdir/scripts/cleanup_audit.py" --help >/dev/null 2>&1; then
      echo "Error: Staged CLI smoke test failed (uv run cleanup_audit.py --help); previous installation left untouched." >&2
      return 1
    fi
  elif command -v python3 >/dev/null 2>&1; then
    if ! PYTHONDONTWRITEBYTECODE=1 python3 -B "$sdir/scripts/cleanup_audit.py" --help >/dev/null 2>&1; then
      echo "Error: Staged CLI smoke test failed (cleanup_audit.py --help); previous installation left untouched." >&2
      return 1
    fi
  fi
  return 0
}

DEST_PARENT="$(dirname "$DEST")"
mkdir -p "$DEST_PARENT"
STAGE_DIR="${DEST}.staging.$$"
PREV_DIR="${DEST}.prev.$$"
rm -rf "$STAGE_DIR" "$PREV_DIR"
cleanup_stage() { rm -rf "$STAGE_DIR" 2>/dev/null || true; }
trap cleanup_stage EXIT

if [[ "$TARGET" == "antigravity-plugin" ]]; then
  mkdir -p "$STAGE_DIR"
  cp "$REPO_ROOT/plugin.json" "$REPO_ROOT/README.md" "$REPO_ROOT/LICENSE" "$STAGE_DIR/"
  copy_clean_tree "$REPO_ROOT/skills" "$STAGE_DIR/skills"
  chmod +x "$STAGE_DIR/skills/os-cleanup-skill/scripts/cleanup_audit.py" 2>/dev/null || true
  if [[ ! -f "$STAGE_DIR/plugin.json" || ! -f "$STAGE_DIR/README.md" || ! -f "$STAGE_DIR/LICENSE" ]] || ! verify_staged_skill "$STAGE_DIR/skills/os-cleanup-skill"; then
    echo "Error: Staged plugin verification failed; previous installation left untouched." >&2
    exit 1
  fi
else
  copy_clean_tree "$SKILL_SRC" "$STAGE_DIR"
  chmod +x "$STAGE_DIR/scripts/cleanup_audit.py" 2>/dev/null || true
  if ! verify_staged_skill "$STAGE_DIR"; then
    echo "Error: Staged skill verification failed; previous installation left untouched." >&2
    exit 1
  fi
fi

# Atomic swap with verified rollback if final move fails.
MOVED_PREV=0
if [[ -e "$DEST" || -L "$DEST" ]]; then
  mv "$DEST" "$PREV_DIR"
  MOVED_PREV=1
fi
if mv "$STAGE_DIR" "$DEST"; then
  if [[ "$MOVED_PREV" -eq 1 ]]; then
    rm -rf "$PREV_DIR" || echo "Warning: Could not remove backup copy at $PREV_DIR; remove manually." >&2
  fi
else
  if [[ "$MOVED_PREV" -eq 1 && -e "$PREV_DIR" && ! -e "$DEST" ]]; then
    if mv "$PREV_DIR" "$DEST"; then
      echo "Error: Failed to activate staged install; restored previous installation." >&2
    else
      echo "CRITICAL: Failed to activate staged install AND rollback failed! Previous installation remains at: $PREV_DIR" >&2
    fi
  else
    echo "Error: Failed to activate staged install." >&2
  fi
  exit 1
fi

if [[ "$TARGET" == "antigravity-plugin" ]]; then
  echo "Installed Antigravity plugin to: $DEST"
else
  echo "Installed $TARGET skill to: $DEST"
fi
