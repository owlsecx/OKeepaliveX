from __future__ import annotations

from .accepted import apply_accepted, load_accepted
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .colours import _strip_ansi






from .recognise import known_only
from .presence import denied_notes
import contextlib
from .presence import path_is_dir, path_is_file
import argparse
import csv
import io
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit import audit_targets, filter_min, worst_severity
from .colours import set_no_color
from .config import CONFIG
from .ctx_helpers import Ctx
from .demo import run_demo
from .exporters import EXPORTERS, _md_esc
from .identity import __version__, __website__
from .render import render_result
from .rules_catalog import RULES
from .severity import SEVERITIES, sev_at_least
from .systemd import discover, discover_systemd
from .templates import explain_rule, template_text

_EPILOG = """examples:
  OKeepaliveX -c /etc/keepalived/keepalived.conf        audit one config (includes followed)
  OKeepaliveX --root /mnt/image                         discover & audit an offline tree
  OKeepaliveX --scan                                    audit this host's standard locations
  OKeepaliveX --root /mnt/img --sarif -o okx.sarif --min-severity medium --fail-on high
  OKeepaliveX --list-rules --format md
  OKeepaliveX --explain OKA-002
  OKeepaliveX --template conf > keepalived.conf.hardened
  OKeepaliveX --demo                                    self-test (exit 3 if a detection is missed)

  OKeepaliveX … -o report.html --accept accepted.json      known exceptions stay out of the score
  OKeepaliveX … --baseline old.json                        what is new, what was resolved
exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(9) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    L.append("")
    L.append(str(len(rules)) + " rules")
    return "\n".join(L)


def _show_diff(diff: Dict[str, Any], fmt: str, args: argparse.Namespace) -> int:
    """Print or save a comparison; --fail-on looks at the new findings."""
    if fmt not in DIFF_FORMATS:
        print(f"[ERROR] a comparison cannot be written as {fmt}", file=sys.stderr)
        return 1
    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(DIFF_FORMATS[fmt](diff), args.output)
    else:
        render_diff(diff)
    floor = args.fail_on or CONFIG.get("fail_on", "none")
    if floor != "none" and any(sev_at_least(f["severity"], floor) for f in diff["added"]):
        print(f"[FAIL] new finding at or above --fail-on '{floor}'", file=sys.stderr)
        return 2
    return rc


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OKeepaliveX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OKeepaliveX — offline, read-only keepalived (VRRP / LVS) configuration auditor")
    parser.add_argument("-c", "--config", metavar="FILE", action="append",
                        help="keepalived.conf to audit (repeatable; include files are followed)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve absolute paths inside it")
    parser.add_argument("--scan", action="store_true", help="audit standard locations on this host (or --root)")
    parser.add_argument("--no-systemd", action="store_true", help="skip systemd unit / sysconfig review")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("--html", action="store_true", help="shortcut for --format html")
    parser.add_argument("--txt", action="store_true", help="shortcut for --format txt (plain report)")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the report to a file; its ending decides the format")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--no-perms", action="store_true", help="skip file permission / ownership checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask auth_pass values in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OKA-002)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all", "conf", "systemd", "nftables"],
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OKeepaliveX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_systemd:
        CONFIG["check_systemd"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = next((k for k in EXPORTERS if k != "txt" and getattr(args, k, False)), "") or args.format or (
        by_name if by_name in EXPORTERS else "txt")
    if args.compare:
        try:
            return _show_diff(compare_reports(*map(load_report, args.compare)), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1

    if args.list_rules:
        return _emit(_list_rules_text(fmt or "txt"), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        if fmt != "txt":
            print("[ERROR] --demo writes plain text only", file=sys.stderr)
            return 1
        if not args.output:
            return run_demo(verbose=not args.quiet)
        with contextlib.redirect_stdout(io.StringIO()) as shown_text:
            rc = run_demo(verbose=not args.quiet)
        return _emit(_strip_ansi(shown_text.getvalue()), args.output) or rc

    if args.root and not path_is_dir(Path(args.root).expanduser()):
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    configs: List[Path] = []
    for c in args.config or []:
        p = Path(c).expanduser()
        if not path_is_file(p) and ctx.root and c.startswith("/"):
            p = ctx.real(c)
        if not path_is_file(p):
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
        configs.append(p)
    systemd: List[Path] = []
    named = {str(p) for p in list(configs)}
    if args.root or args.scan:
        known = {os.path.abspath(p) for p in configs}
        for p in discover(ctx):
            if os.path.abspath(p) not in known:
                configs.append(p)
        if CONFIG.get("check_systemd", True):
            systemd = discover_systemd(ctx)
        if not configs and not systemd:
            print("[!] no keepalived configuration discovered under " + str(ctx.root or "/"), file=sys.stderr)
            return 0
    if not configs and not systemd:
        parser.print_help()
        return 0

    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    skipped: List[Tuple[Path, str]] = []
    configs = known_only(configs, skipped)
    for p, why in skipped:
        print(("[ERROR] " if str(p) in named else "[!] skipped, ") + f"not graded: {p} ({why})", file=sys.stderr)
    if not (configs or systemd):
        return 1
    result = audit_targets(configs, ctx, systemd)
    if not result["reports"]:
        print("[ERROR] nothing to audit", file=sys.stderr)
        return 1
    if accepted:
        result = apply_accepted(result, accepted)
    result["notes"] = (result.get("notes") or []) + denied_notes()
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = dict(filter_min(result, min_sev), min_severity=min_sev)
    if args.baseline:
        try:
            return _show_diff(compare_reports(load_report(args.baseline), shown), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rc = 1 if any(str(p) in named for p, _ in skipped) else 0
    if fmt != "txt" or args.txt or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output) or rc
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if ws != "pass" and sev_at_least(ws, fail_on):
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
