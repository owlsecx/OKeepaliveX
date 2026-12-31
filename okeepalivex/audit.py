from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .checks import _FF, check_auth, check_global, check_hygiene, check_lvs, check_perms, check_scripts, check_transport, check_vrrp, doc_summary
from .config import CONFIG
from .ctx_helpers import Ctx
from .grade import compute_score, dedupe, sort_findings
from .identity import __version__
from .parser import Doc
from .rules_catalog import finding
from .severity import _SEV_RANK, sev_at_least
from .systemd import audit_systemd
from .ui import stamp

def _safe_run(ff: _FF, fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OKA-125", file=display, evidence=type(e).__name__ + ": " + str(e)))

_CHECKS: List[Tuple[str, Any]] = [
    ("auth", check_auth), ("transport", check_transport), ("vrrp", check_vrrp),
    ("scripts", check_scripts), ("lvs", check_lvs), ("global", check_global),
    ("perms", check_perms), ("hygiene", check_hygiene),
]

def _report(target: str, path: str, kind: str, role: str, summary: Dict[str, Any], ff: _FF,
            t0: float) -> Dict[str, Any]:
    ff = sort_findings(dedupe(ff))
    return {
        "target": target, "path": path, "kind": kind, "role": role, "summary": summary,
        "findings": ff, "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    ff: _FF = []
    for disp, e in d.read_errors:
        ff.append(finding("OKA-124", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    role = "keepalived"
    if d.files:
        for _name, fn in _CHECKS:
            _safe_run(ff, lambda fn=fn: fn(d), d.display)
        try:
            summary = doc_summary(d)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("OKA-125", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("OKA-120", file=d.display,
                          evidence=str(len(d.files)) + " file(s), " + str(len(d.instances())) + " vrrp_instance, " +
                          str(len(d.virtual_servers())) + " virtual_server, " + str(len(d.scripts())) +
                          " vrrp_script"))
    return _report(d.display, str(d.main), "keepalived", role, summary, ff, t0)

def audit_targets(configs: List[Path], ctx: Ctx, systemd: Optional[List[Path]] = None) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    for p in configs:
        reports.append(audit_doc(Doc(p, ctx).load()))
    if systemd and CONFIG.get("check_systemd", True):
        t0 = time.time()
        ff: _FF = []
        _safe_run(ff, lambda: audit_systemd(ctx, systemd), "systemd")
        reports.append(_report("keepalived.service (systemd)", ", ".join(ctx.display(p) for p in systemd),
                               "systemd", "systemd unit / options", {"files": len(systemd)}, ff, t0))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OKeepaliveX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}
def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
