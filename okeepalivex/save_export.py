from __future__ import annotations

from .presence import path_exists, path_is_dir
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from .colours import C, color
from .config import CONFIG, _APP_DIR
from .exporters import EXPORTERS
from .ui import err, info, ok, warn

def _in(prompt: str, clr: str = C.CYAN) -> str:
    """input() that treats EOF (Ctrl-D / closed stdin) as an empty answer."""
    try:
        return input(color(prompt, clr)).strip()
    except EOFError:
        print()
        return ""

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask the user where to save the result — 4-option location chooser."""
    print()
    if ask_first and _in("  [»] Save to file? [y/N]: ", C.YELLOW).lower() != "y":
        return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = _in("  [»] Choose location [1]: ") or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = _in("  [»] Full save path (file or directory): ").strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not path_is_dir(custom_p):
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname = _in(f"  [»] Filename [{default_name}]: ") or default_name
    target = base_dir / fname
    if path_exists(target):
        if _in(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE).lower() != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_export(result: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser."""
    if not result or not result.get("reports"):
        return
    print()
    if _in("  [»] Export report? [y/N]: ", C.YELLOW).lower() != "y":
        return
    print()
    keys = list(EXPORTERS)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k.upper()}")
    ch = _in("  [»] Format [1]: ") or "1"
    try:
        fmt = keys[int(ch) - 1]
    except (ValueError, IndexError):
        warn("Invalid choice — using TXT.")
        fmt = "txt"
    fn, ext = EXPORTERS[fmt]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "okeepalivex-" + (label or "audit") + "-" + ts
    offer_save(fn(result), base + ext, ask_first=False)

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(s).name or "audit")[:60]
