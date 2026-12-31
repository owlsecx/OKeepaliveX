from __future__ import annotations

from .interactive import module_compare
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .identity import __website__
from .interactive import module_about, module_audit_file, module_audit_root, module_category_view, module_demo, module_explain, module_hardening_template, module_password_check, module_rules, module_scan_local, module_settings
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Config File",    "keepalived.conf + includes"),
    ("2",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("3",  C.GREEN,   "Scan This Host",       "standard locations (read-only)"),
    ("4",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("5",  C.CYAN,    "auth_pass Checker",    "evaluate a VRRP password offline"),
    ("6",  C.MAGENTA, "Hardened Templates",   "conf / systemd / nftables"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened trees"),
    ("C",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": module_audit_file,
    "2": module_audit_root,
    "3": module_scan_local,
    "4": module_category_view,
    "5": module_password_check,
    "6": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "C": module_compare, "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
