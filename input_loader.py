"""
input_loader.py — Loads a VS Code extension from a folder or a .vsix archive.

A .vsix file is a renamed ZIP (same as a .nupkg).  This module:
  1. Normalises the input to a directory (extracting .vsix to a temp dir if needed).
  2. Reads package.json to get the manifest and version info.
  3. Collects EVERY JS/TS file under the extension root (all_js_files).
  4. Resolves the ENTRY files: the subset that actually executes during
     install or activation (main field + install-hook scripts).

Step 4 mirrors DONAPI's Code Dependencies Reconstructor (Huang et al.,
USENIX Security 2024, §3.1): "we focus on the entrances involved in the
installation and import process" rather than scanning every file blindly.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class ExtensionPackage:
    """A loaded VS Code extension, ready for static analysis."""

    root_dir: Path           # directory containing package.json
    manifest: dict           # parsed package.json
    entry_files: list[Path]  # files that execute on install / activate
    all_js_files: list[Path] # every JS/TS file found under root_dir
    name: str = ""
    version: str = "0.0.0"
    _temp_dir: Optional[str] = field(default=None, repr=False)

    def cleanup(self) -> None:
        """Delete the temp directory if we extracted a .vsix."""
        if self._temp_dir and os.path.isdir(self._temp_dir):
            shutil.rmtree(self._temp_dir, ignore_errors=True)


# Extensions we consider "code" files worth scanning.
JS_EXTENSIONS: frozenset[str] = frozenset({".js", ".ts", ".mjs", ".cjs"})

# Directories we skip entirely when walking the extension tree.
SKIP_DIRS: frozenset[str] = frozenset({
    "node_modules", ".git", "__tests__", "test", "tests",
    ".vscode-test", "coverage",
})

# File suffixes to skip even if they have a JS extension.
SKIP_SUFFIXES: tuple[str, ...] = (".d.ts", ".js.map", ".min.js.map")



# Public API


def load_extension(path: str) -> ExtensionPackage:
    """
    Load a VS Code extension from *path*.

    Accepts:
      - A directory that contains a package.json  (extension source or extracted)
      - A .vsix file  (extracted to a temporary directory automatically)

    Returns an :class:`ExtensionPackage`.  Call ``.cleanup()`` when done if
    you loaded from a .vsix, to remove the temp directory.
    """
    p = Path(path).expanduser().resolve()

    if not p.exists():
        raise FileNotFoundError(f"Path does not exist: {p}")

    temp_dir: Optional[str] = None

    if p.suffix.lower() == ".vsix" and p.is_file():
        temp_dir = tempfile.mkdtemp(prefix="vsc_scanner_")
        _extract_vsix(p, temp_dir)
        root = _find_package_root(Path(temp_dir))
    elif p.is_dir():
        root = p
    else:
        raise ValueError(
            f"Expected a directory or a .vsix file, got: {p}"
        )

    manifest_path = root / "package.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"No package.json found under {root}")

    with open(manifest_path, encoding="utf-8", errors="replace") as fh:
        manifest = json.load(fh)

    all_js = _collect_js_files(root)
    entries = _resolve_entry_files(root, manifest, all_js)

    return ExtensionPackage(
        root_dir=root,
        manifest=manifest,
        entry_files=entries,
        all_js_files=all_js,
        name=manifest.get("name", "<unknown>"),
        version=manifest.get("version", "0.0.0"),
        _temp_dir=temp_dir,
    )


# Internal helpers


def _extract_vsix(vsix_path: Path, dest: str) -> None:
    """Unzip a .vsix archive into *dest*."""
    with zipfile.ZipFile(vsix_path, "r") as zf:
        zf.extractall(dest)


def _find_package_root(extracted: Path) -> Path:
    """
    Locate the directory that contains package.json inside an extracted .vsix.
    The VSIX spec places content under an 'extension/' subdirectory, but not
    all publishers follow the spec strictly.
    """
    # Direct hit (some publishers flatten the archive)
    if (extracted / "package.json").exists():
        return extracted

    # Standard VSIX layout: extension/package.json
    for child in sorted(extracted.iterdir()):
        if child.is_dir() and (child / "package.json").exists():
            return child

    # Fall back: let the caller handle the missing file
    return extracted


def _collect_js_files(root: Path) -> list[Path]:
    """
    Walk *root* and return every JS/TS source file, skipping:
      - node_modules and other non-extension dirs (SKIP_DIRS)
      - type-declaration and source-map files (SKIP_SUFFIXES)

    Result is sorted for deterministic output.
    """
    result: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        # Prune in-place so os.walk does not descend into skipped dirs
        dirnames[:] = [
            d for d in dirnames
            if d not in SKIP_DIRS and not d.startswith(".")
        ]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.suffix in JS_EXTENSIONS:
                if not fname.endswith(SKIP_SUFFIXES):
                    result.append(fpath)

    return sorted(result)


def _resolve_entry_files(
    root: Path,
    manifest: dict,
    all_js: list[Path],
) -> list[Path]:
    """
    Determine which files actually *execute* during extension install / activation.

    Priority (mirrors DONAPI §3.1 entry-file extraction):
      1. The 'main' field in package.json  → runs on extension activation.
      2. Any JS/SH files referenced by install hooks in package.json scripts.
      3. If nothing is found yet, the first file in out/ or dist/.

    This keeps the entry-file list small and meaningful.  all_js_files is
    still available for a full-file scan in the detectors.
    """
    entries: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        resolved = p.resolve()
        if resolved not in seen and resolved.exists():
            seen.add(resolved)
            entries.append(p)

    # --- 1. 'main' field ---
    main_raw = manifest.get("main", "")
    if main_raw:
        # Strip leading "./" or "/" the publisher may have added
        clean = main_raw.lstrip("./")
        for candidate in [root / clean, root / (clean + ".js")]:
            if candidate.exists():
                _add(candidate)
                break

    # --- 2. Install-hook script files ---
    # We look for tokens ending in .js or .sh inside the hook command string.
    # e.g.  "postinstall": "node install.js"  → install.js gets added.
    scripts: dict = manifest.get("scripts", {})
    for hook in ("preinstall", "install", "postinstall", "prepare"):
        cmd = scripts.get(hook, "")
        for token in cmd.split():
            if not token.startswith("-") and token.endswith((".js", ".sh")):
                candidate = root / token.lstrip("./")
                if candidate.exists():
                    _add(candidate)

    # --- 3. Fallback: first file in a standard output dir ---
    if not entries:
        for output_dir in ("out", "dist", "src"):
            subdir = root / output_dir
            if subdir.is_dir():
                for f in all_js:
                    try:
                        f.resolve().relative_to(subdir.resolve())
                        _add(f)
                    except ValueError:
                        pass
                if entries:
                    break

    # --- Final fallback: first JS file found ---
    if not entries and all_js:
        _add(all_js[0])

    return entries
