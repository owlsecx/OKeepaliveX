from __future__ import annotations

from .presence import path_is_dir, path_is_file
import re
from pathlib import Path
from typing import List, Set, Tuple

from .checks import _FF, split_cmd
from .config import CONFIG
from .ctx_helpers import Ctx, foreign_owner, in_temp_dir, is_group_writable, is_world_writable, mode_str
from .patterns import _SANDBOX_KEYS
from .rules_catalog import finding

_UNIT_PATHS: Tuple[str, ...] = (
    "/etc/systemd/system/keepalived.service", "/usr/lib/systemd/system/keepalived.service",
    "/lib/systemd/system/keepalived.service", "/run/systemd/system/keepalived.service",
)
_DROPIN_DIRS: Tuple[str, ...] = (
    "/etc/systemd/system/keepalived.service.d", "/run/systemd/system/keepalived.service.d",
    "/usr/lib/systemd/system/keepalived.service.d",
)
_OPTION_FILES: Tuple[str, ...] = ("/etc/sysconfig/keepalived", "/etc/default/keepalived")

_FLAG_SNMP_RE = re.compile(r"(?:^|\s)(-x|--snmp|--snmp-agent-socket(?:=\S+)?|-A|--dbus)(?=\s|$)")
_FLAG_LOG_RE = re.compile(r"(?:^|\s)(-D|--log-detail|-d|--dump-conf|--debug(?:=\S+)?)(?=\s|$)")
_FLAG_FILE_RE = re.compile(r"(?:^|\s)(?:-f|--use-file)(?:\s+|=)(\S+)")
_FLAG_NORELEASE_RE = re.compile(r"(?:^|\s)(-V|--dont-release-vrrp|-I|--dont-release-ipvs)(?=\s|$)")

def discover_systemd(ctx: Ctx) -> List[Path]:
    out: List[Path] = []
    for p in _UNIT_PATHS + _OPTION_FILES:
        rp = ctx.real(p)
        if path_is_file(rp):
            out.append(rp)
    for dd in _DROPIN_DIRS:
        rd = ctx.real(dd)
        if path_is_dir(rd):
            out.extend(sorted(x for x in rd.glob("*.conf") if path_is_file(x)))
    return out

def _kv_lines(text: str) -> List[Tuple[int, str, str]]:
    out: List[Tuple[int, str, str]] = []
    cont = ""
    start = 0
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not cont and (not s or s[0] in "#;["):
            continue
        if s.endswith("\\"):
            if not cont:
                start = no
            cont += s[:-1] + " "
            continue
        if cont:
            s = cont + s
            no = start
            cont = ""
        if "=" in s:
            k, v = s.split("=", 1)
            out.append((no, k.strip(), v.strip().strip('"').strip("'")))
    return out

def audit_systemd(ctx: Ctx, paths: List[Path]) -> _FF:
    ff: _FF = []
    have_unit = False
    sandbox: Set[str] = set()
    for p in paths:
        disp = ctx.display(p)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            ff.append(finding("OKA-124", file=disp, evidence=str(e)))
            continue
        is_unit = p.suffix in (".service", ".conf")
        have_unit = have_unit or p.suffix == ".service"
        if CONFIG.get("check_perms", True):
            fo = foreign_owner(p, ctx)
            if is_world_writable(p) or is_group_writable(p) or fo is not None:
                ff.append(finding("OKA-104", evidence=disp + " mode " + mode_str(p) +
                                  ("" if fo is None else " owner uid " + str(fo)), file=disp))
        for no, k, v in _kv_lines(text):
            if is_unit and k in _SANDBOX_KEYS and v and v.lower() not in ("no", "false", "0"):
                sandbox.add(k)
            relevant = (k in ("ExecStart", "ExecReload") or k in ("KEEPALIVED_OPTIONS", "DAEMON_ARGS", "OPTIONS")
                        or (k == "Environment" and "KEEPALIVED_OPTIONS" in v))
            if k in ("ExecStartPre", "ExecStartPost", "ExecStopPost"):
                exe = split_cmd(v.lstrip("-@:+!"))
                if exe and (not exe[0].startswith("/") or in_temp_dir(exe[0])):
                    ff.append(finding("OKA-105", evidence=k + "=" + v[:70], file=disp, line=no))
            if not relevant:
                continue
            m = _FLAG_SNMP_RE.search(v)
            if m:
                ff.append(finding("OKA-100", evidence=k + ": " + m.group(1), file=disp, line=no))
            m = _FLAG_LOG_RE.search(v)
            if m:
                ff.append(finding("OKA-102", evidence=k + ": " + m.group(1), file=disp, line=no))
            m = _FLAG_FILE_RE.search(v)
            if m and (in_temp_dir(m.group(1)) or not m.group(1).startswith("/")):
                ff.append(finding("OKA-101", evidence=k + ": -f " + m.group(1), file=disp, line=no))
            m = _FLAG_NORELEASE_RE.search(v)
            if m:
                ff.append(finding("OKA-106", evidence=k + ": " + m.group(1), file=disp, line=no))
    if have_unit:
        if len(sandbox) >= 2:
            ff.append(finding("OKA-133", evidence=", ".join(sorted(sandbox)), file="keepalived.service"))
        else:
            ff.append(finding("OKA-103", evidence="sandbox directives: " + (", ".join(sorted(sandbox)) or "none"),
                              file="keepalived.service"))
    return ff

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

_MAIN_CANDIDATES: Tuple[str, ...] = (
    "/etc/keepalived/keepalived.conf", "/usr/local/etc/keepalived/keepalived.conf",
    "/etc/keepalived.conf", "/opt/keepalived/etc/keepalived.conf",
)

def discover(ctx: Ctx) -> List[Path]:
    """Find main keepalived configuration files under the (optional) root."""
    out: List[Path] = []
    seen: Set[str] = set()
    for c in _MAIN_CANDIDATES:
        rp = ctx.real(c)
        if path_is_file(rp) and str(rp) not in seen:
            seen.add(str(rp))
            out.append(rp)
    # also honour -f/--use-file in sysconfig / unit files
    for sp in discover_systemd(ctx):
        try:
            text = sp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in _FLAG_FILE_RE.finditer(text):
            cand = m.group(1).strip("'\"")
            if cand.startswith("/"):
                rp = ctx.real(cand)
                if path_is_file(rp) and str(rp) not in seen:
                    seen.add(str(rp))
                    out.append(rp)
    return out
