from __future__ import annotations

from .presence import denied_notes
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .accepted import apply_accepted, load_accepted
from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import audit_targets, filter_min
from .checks import pass_classes
from .colours import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, _LAST, save_config
from .ctx_helpers import Ctx
from .demo import run_demo
from .identity import __author__, __version__, __website__
from .patterns import _WEAK_AUTH_PASS
from .render import render_findings, render_result, top_actions
from .rules_catalog import RULES
from .save_export import _safe_name, offer_export, offer_save
from .severity import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .systemd import _MAIN_CANDIDATES, discover, discover_systemd
from .templates import explain_rule, template_text
from .ui import ask, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not path_is_dir(p):
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not path_is_file(p):
        err("Not a file: " + str(p))
        return None
    return p

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = _without_accepted(res)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def _run(configs: List[Path], ctx: Ctx, systemd: List[Path], label: str) -> None:
    if not configs and not systemd:
        warn("Nothing to audit.")
        return
    allp = configs + systemd
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(configs, ctx, systemd), "auditing")
    _show_result(res, label)

def module_audit_file() -> None:
    print_header("Audit a keepalived.conf")
    hint("Main configuration file; include directives are followed (paths relative to this host).")
    p = _ask_path("Path to keepalived.conf")
    if p is None:
        return
    ctx = Ctx(None)
    _run([p], ctx, [], _safe_name(str(p)))

def module_audit_root() -> None:
    print_header("Audit an offline root (mounted image / backup / container rootfs)")
    hint("Absolute paths in the configuration (includes, scripts, /etc/passwd) resolve inside this root.")
    p = _ask_path("Root directory", must_dir=True)
    if p is None:
        return
    ctx = Ctx(str(p))
    confs = discover(ctx)
    sysd = discover_systemd(ctx) if CONFIG.get("check_systemd", True) else []
    info(str(len(confs)) + " keepalived config(s), " + str(len(sysd)) + " systemd / options file(s) found")
    _run(confs, ctx, sysd, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host (read-only)")
    ctx = Ctx(None)
    confs = discover(ctx)
    sysd = discover_systemd(ctx) if CONFIG.get("check_systemd", True) else []
    if not confs and not sysd:
        warn("No keepalived configuration found in the standard locations.")
        for c in _MAIN_CANDIDATES:
            hint(c)
        return
    _run(confs, ctx, sysd, "localhost")

def module_category_view() -> None:
    print_header("Category view (last result)")
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    keys = list(CATEGORIES)
    for i, k in enumerate(keys, 1):
        n = sum(1 for r in res["reports"] for f in r["findings"] if f["category"] == k)
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {CATEGORIES[k]:<52} {color(str(n), C.CYAN)}")
    ch = ask("Category number")
    if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
        err("Invalid choice.")
        return
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[keys[int(ch) - 1]])

def module_password_check() -> None:
    print_header("auth_pass strength checker (offline)")
    hint("The value is checked locally and never stored or printed.")
    try:
        import getpass
        pw = getpass.getpass(color("  [»] auth_pass to evaluate: ", C.CYAN))
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if not pw:
        err("Empty value.")
        return
    eff = pw[:8]
    section("Result")
    if pw.lower() in _WEAK_AUTH_PASS or eff.lower() in _WEAK_AUTH_PASS:
        err("Well-known / default value (OKA-004).")
    if len(pw) > 8:
        warn("Longer than 8 chars — keepalived uses only the first 8 (OKA-005).")
    if len(pw) < int(CONFIG.get("min_auth_pass_len", 6)) or pass_classes(eff) <= 1:
        warn("Short or single character class (OKA-007).")
    print("  │ effective length " + str(len(eff)) + ", character classes " + str(pass_classes(eff)))
    hint("Remember: VRRP PASS authentication is plaintext on the wire — rely on unicast + firewalling.")

def module_rules() -> None:
    print_header("Rule catalogue — " + str(len(RULES)) + " rules")
    rows = []
    for k in sorted(RULES):
        r = RULES[k]
        rows.append([r["id"], sev_label(r["severity"]), r["category"], r["title"][:50], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=52)

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OKA-002 or 2)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule.")
        return
    print()
    for ln in txt.splitlines():
        print("  " + ln)

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=True)
    print()
    (ok if rc == 0 else err)("demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened templates")
    opts = {"1": "keepalived.conf baseline", "2": "systemd drop-in", "3": "nftables VRRP filter", "4": "All"}
    ch = menu_choice(opts, "Template")
    if ch is None:
        return
    which = {"1": "conf", "2": "systemd", "3": "nftables", "4": "all"}[ch]
    txt = template_text(which)
    print()
    print(color(txt, C.GREEN))
    offer_save(txt, "okeepalivex-" + which + "-template.txt")

def _without_accepted(res: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            res = apply_accepted(res, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(res, notes=(res.get("notes") or []) + denied_notes())


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OKeepaliveX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(load_report(old), load_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "okeepalivex-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings  (" + str(_CONFIG_FILE) + ")")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<20} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("auth_pass values will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES[:5] + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OKeepaliveX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]} (diminishing for repeats)")
    print("  │ grade A+ ≥95 · A ≥85 · B ≥75 · C ≥60 · D ≥45 · E ≥30 · F; any critical caps at E")
    print()
    hint("Offline & read-only: files are only read — no commands are executed, no network connections.")
    hint("Covers keepalived VRRP / LVS configuration, include files, scripts, systemd units and permissions.")
    hint("HAProxy configuration is out of scope (see OHaproxyX).")
    hint("auth_pass values are masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
