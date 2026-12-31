from __future__ import annotations

import ipaddress
import os
import stat
from pathlib import Path
from typing import Any, Dict, Optional

from .patterns import _TEMP_DIRS

class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None
        self._passwd: Optional[Dict[str, int]] = None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the target host to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(Path(os.path.abspath(real_path)).relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

    def ref_uid(self) -> int:
        """UID treated as 'trusted owner' besides root (owner of --root for extracted images)."""
        if self.root:
            try:
                return self.root.stat().st_uid
            except OSError:
                return 0
        return 0

    def passwd(self) -> Optional[Dict[str, int]]:
        if self._passwd is None:
            pw = self.real("/etc/passwd")
            users: Dict[str, int] = {}
            try:
                for ln in pw.read_text(encoding="utf-8", errors="replace").splitlines():
                    parts = ln.split(":")
                    if len(parts) >= 3 and parts[2].isdigit():
                        users[parts[0]] = int(parts[2])
            except OSError:
                return None
            self._passwd = users
        return self._passwd

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def foreign_owner(p: Path, ctx: Ctx) -> Optional[int]:
    """Return the owning uid if it is neither root nor the trusted reference uid."""
    try:
        uid = p.stat().st_uid
    except OSError:
        return None
    return None if uid in (0, ctx.ref_uid()) else uid

def in_temp_dir(path: str) -> bool:
    p = os.path.normpath(path or "")
    return any(p == t or p.startswith(t + "/") for t in _TEMP_DIRS)

def writable_parent(real: Path, ctx: Ctx) -> Optional[str]:
    """First ancestor directory (inside the audited tree) writable by non-root, or None."""
    stop = ctx.root if ctx.root else Path("/")
    cur = real.parent
    for _ in range(40):
        try:
            st = cur.stat()
        except OSError:
            break
        m = stat.S_IMODE(st.st_mode)
        sticky = bool(m & stat.S_ISVTX)
        if (m & stat.S_IWOTH and not sticky) or (m & stat.S_IWGRP and st.st_gid != 0 and not sticky):
            return ctx.display(cur) + " (" + oct(m)[2:].zfill(4) + ")"
        if foreign_owner(cur, ctx) is not None:
            return ctx.display(cur) + " (owner uid " + str(st.st_uid) + ")"
        if cur == stop or cur.parent == cur:
            break
        cur = cur.parent
    return None

def ip_obj(s: str) -> Optional[Any]:
    s = (s or "").split("/")[0].strip()
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None

def is_public_ip(s: str) -> bool:
    ip = ip_obj(s)
    return bool(ip is not None and ip.is_global)

def to_num(v: Any) -> Optional[float]:
    try:
        return float(str(v).strip())
    except (TypeError, ValueError):
        return None
