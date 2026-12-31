from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .audit import audit_targets
from .colours import color
from .config import CONFIG
from .ctx_helpers import Ctx
from .exporters import EXPORTERS, report_to_json, report_to_sarif, report_to_txt
from .grade import grade_color
from .rules_catalog import RULES, mask_secret
from .severity import sev_at_least
from .systemd import discover, discover_systemd
from .ui import err, ok, print_header, spinner_run, table

_DEMO_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
@EXTRA@"""

_DEMO_WEAK_MAIN = """! OKeepaliveX demo — deliberately insecure keepalived node (do not deploy)
global_defs {
   router_id LVS_DEVEL
   notification_email {
     admin@example.com
     ops@example.com
   }
   notification_email_from keepalived@example.com
   smtp_server 192.0.2.25
   smtp_connect_timeout 30
   script_user root
   enable_script_securty            # typo: never applied
   enable_snmp_vrrp
   enable_snmp_checker
   snmp_socket tcp:0.0.0.0:705
   enable_dbus
   enable_traps
   dynamic_interfaces
   vrrp_mcast_group4 239.1.1.18
   vrrp_garp_master_repeat 50
   vrrp_skip_check_adv_addr
   lvs_sync_daemon eth0 VI_1
   lvs_id OLD_NODE
   state_dump_file /tmp/keepalived.data
   notify_fifo /tmp/keepalived.fifo
}

include /etc/keepalived/conf.d/*.conf
include /etc/keepalived/missing.d/*.conf
include /tmp/extra.conf

vrrp_script chk_haproxy {
    script "killall -0 haproxy"
    interval 2
}

vrrp_script chk_tmp {
    script "/tmp/check.sh"
    interval 2
    user root
}

vrrp_script chk_link {
    script "/etc/keepalived/scripts/link.sh"
    interval 2
    timeout 3
    fall 2
    rise 2
}

vrrp_script chk_unused {
    script "/etc/keepalived/scripts/ww.sh"
    timeout 3
    fall 2
    rise 2
}

vrrp_instance VI_1 {
    state MASTER
    interface eth0
    virtual_router_id 51
    priority 300
    nopreempt
    advert_int 30
    garp_master_refresh 2
    dont_track_primary
    accept
    authentication {
        auth_type PASS
        auth_pass 1111
    }
    virtual_ipaddress {
        203.0.113.10/24 dev eth0
    }
    track_script {
        chk_haproxy
        chk_tmp
        chk_link
        chk_missing
    }
    notify_master "/etc/keepalived/scripts/notify.sh master" root
    notify_backup "bash -c 'echo backup > /tmp/state'"
    notify_fault "sudo /usr/bin/systemctl restart nginx; curl http://10.0.0.1/alert"
    notify_stop /usr/local/bin/gone.sh
}

vrrp_instance VI_2
{
    interface eth1
    virtual_router_id 60
    enable_script_security
    virtual_ipaddress {
        203.0.113.10/24
        93.184.216.20/32
    }
}

vrrp_instance VI_2 {
    interface eth1
    virtual_router_id 60
    priority 90
    track_interface {
        eth1
    }
}

virtual_server 0.0.0.0 443 {
    delay_loop 120
    lb_algo wrr
    lb_kind TUN
    protocol TCP
    persistence_timeout 86400
    real_server 10.0.1.11 443 {
        HTTP_GET {
            url {
                path /
            }
            connect_timeout 30
        }
    }
    real_server 10.0.1.12 443 {
        weight 1
    }
}

virtual_server 192.0.2.80 8443 {
    lb_algo rr
    real_server 10.0.1.21 8443 {
        SSL_GET {
            url {
                path /health
                status_code 200
            }
            connect_timeout 3
        }
        MISC_CHECK {
            misc_path "check_rs.sh"
            user root
        }
    }
}
"""

_DEMO_WEAK_DB = """# included backend instances
vrrp_instance VI_DB {
    state BACKUP
    interface eth2
    virtual_router_id 70
    priority 100
    nopreemt
    skip_check_adv_addr
    authentication {
        auth_type PASS
        auth_pass Xk9#mPq2LongTail
    }
    unicast_peer {
        10.0.0.2
        8.8.8.8
    }
    virtual_ipaddress {
        10.0.0.50/24
    }
    track_interface {
        eth2
    }
}

vrrp_instance VI_DB2 {
    state BACKUP
    interface eth2
    virtual_router_id 71
    priority 100
    unicast_src_ip 10.0.0.3
    unicast_peer {
        10.0.0.3
        10.0.0.4
    }
    authentication {
        auth_type PASS
        auth_pass Xk9#mPq2
    }
    virtual_ipaddress {
        10.0.0.51/24
    }
    track_interface {
        eth2
    }
}

vrrp_instance VI_DB3 {
    state BACKUP
    interface eth3
    virtual_router_id 72
    priority 100
    advert_int 0.5
    garp_master_repeat 20
    authentication {
        auth_type AH
        auth_pass aaaa
    }
    virtual_ipaddress {
        10.0.0.52/24
    }
    track_interface {
        eth3
    }
}
}
"""

_DEMO_WEAK_LOOP = """# include loop
include /etc/keepalived/conf.d/10-loop.conf
"""

_DEMO_WEAK_UNIT = """[Unit]
Description=LVS and VRRP High Availability Monitor
After=network-online.target

[Service]
Type=forking
PIDFile=/run/keepalived.pid
KillMode=process
EnvironmentFile=-/etc/sysconfig/keepalived
ExecStart=/usr/sbin/keepalived $KEEPALIVED_OPTIONS
ExecReload=/bin/kill -HUP $MAINPID

[Install]
WantedBy=multi-user.target
"""

_DEMO_WEAK_OVERRIDE = """[Service]
ExecStart=
ExecStart=/usr/sbin/keepalived --dont-fork -D -x -V -f /tmp/keepalived.conf
ExecStartPre=check-config.sh
"""

_DEMO_WEAK_SYSCONFIG = """# Options for keepalived. See `keepalived --help' output and keepalived(8)
KEEPALIVED_OPTIONS="-D --snmp"
"""

_DEMO_WEAK2_MAIN = """# OKeepaliveX demo — second insecure node (VRRPv3 / strict conflicts)
global_defs {
    router_id node2
    vrrp_version 3
    vrrp_strict
    script_user keepalived_script
    enable_script_security
    smtp_alert
}

vrrp_instance V3_A {
    state MASTER
    interface eth0
    virtual_router_id 77
    priority 200
    nopreempt
    unicast_src_ip 10.1.0.1
    unicast_peer {
        10.1.0.2
    }
    authentication {
        auth_type PASS
        auth_pass Zq7!pW2x
    }
    virtual_ipaddress {
        10.1.0.100/24
    }
    track_interface {
        eth0
    }
}

vrrp_instance V3_B {
    state BACKUP
    interface eth0
    virtual_router_id 78
    priority 100
    authentication {
        auth_type FOO
        auth_pass
    }
    virtual_ipaddress {
        10.1.0.101/24
    }
    track_interface {
        eth0
    }
    notify_master /usr/libexec/keepalived/notify.sh
}
"""

_DEMO_HARD_MAIN = """! OKeepaliveX demo — hardened keepalived node
global_defs {
    router_id lb-node-01
    vrrp_version 3
    script_user keepalived_script
    enable_script_security
    smtp_server 127.0.0.1
    smtp_connect_timeout 30
    vrrp_garp_master_delay 5
    vrrp_garp_master_repeat 3
    vrrp_garp_master_refresh 60
}

SSL {
    ca /etc/keepalived/ssl/ca.pem
}

vrrp_script chk_haproxy {
    script "/etc/keepalived/scripts/check_haproxy.sh"
    interval 2
    timeout 3
    fall 2
    rise 2
    weight -20
}

vrrp_sync_group VG_WEB {
    group {
        VI_WEB
        VI_INT
    }
}

include /etc/keepalived/conf.d/*.conf

vrrp_instance VI_WEB {
    state BACKUP
    interface eth1
    virtual_router_id 142
    priority 150
    advert_int 1
    nopreempt
    unicast_src_ip 10.20.0.11
    unicast_peer {
        10.20.0.12
    }
    virtual_ipaddress {
        10.20.0.100/24 dev eth1
    }
    track_interface {
        eth1
    }
    track_script {
        chk_haproxy
    }
    notify "/etc/keepalived/scripts/notify.sh"
}

virtual_server 10.20.0.100 443 {
    delay_loop 5
    lb_algo wrr
    lb_kind DR
    protocol TCP
    persistence_timeout 300
    real_server 10.20.1.11 443 {
        weight 10
        SSL_GET {
            url {
                path /healthz
                status_code 200
            }
            connect_timeout 3
        }
    }
}
"""

_DEMO_HARD_INT = """# internal VIP
vrrp_instance VI_INT {
    state BACKUP
    interface eth2
    virtual_router_id 143
    priority 150
    advert_int 1
    nopreempt
    unicast_src_ip 10.30.0.11
    unicast_peer {
        10.30.0.12
    }
    virtual_ipaddress {
        10.30.0.100/24 dev eth2
    }
    track_script {
        chk_haproxy
    }
}
"""

_DEMO_HARD_UNIT = _DEMO_WEAK_UNIT

_DEMO_HARD_DROPIN = """[Service]
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_KILL
"""

_DEMO_HARD_SYSCONFIG = """# Options for keepalived
KEEPALIVED_OPTIONS=""
"""

_DEMO_SCRIPT = "#!/bin/sh\n# demo health check — never executed by OKeepaliveX\nexit 0\n"

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    "weak": [
        ("OKA-001", "VRRPv2 multicast without auth"), ("OKA-002", "auth_type PASS"), ("OKA-003", "auth_type AH"),
        ("OKA-004", "auth_pass 1111"), ("OKA-005", "auth_pass > 8 chars"), ("OKA-006", "auth_pass reused"),
        ("OKA-007", "short auth_pass"), ("OKA-010", "multicast adverts"), ("OKA-011", "unicast without src"),
        ("OKA-012", "public unicast peer"), ("OKA-013", "custom mcast group"), ("OKA-014", "self in peers"),
        ("OKA-015", "skip_check_adv_addr"), ("OKA-016", "public VIP multicast"), ("OKA-020", "VRRPv2"),
        ("OKA-021", "VRID 51"), ("OKA-022", "duplicate VRID"), ("OKA-023", "priority 300"),
        ("OKA-024", "nopreempt + MASTER"), ("OKA-025", "advert_int 30"), ("OKA-026", "advert_int 0.5 v2"),
        ("OKA-027", "no VIP"), ("OKA-028", "no tracking"), ("OKA-029", "undefined track_script"),
        ("OKA-030", "untracked vrrp_script"), ("OKA-031", "garp flood"), ("OKA-032", "dont_track_primary"),
        ("OKA-033", "no sync group"), ("OKA-034", "duplicate instance name"), ("OKA-035", "VIP in 2 instances"),
        ("OKA-036", "priority unset"), ("OKA-037", "accept"), ("OKA-040", "script_user root"),
        ("OKA-041", "no enable_script_security"), ("OKA-042", "relative script"), ("OKA-043", "/tmp script"),
        ("OKA-044", "world-writable script"), ("OKA-045", "group-writable script"),
        ("OKA-046", "writable script dir"), ("OKA-047", "missing script"), ("OKA-048", "shell metachars"),
        ("OKA-049", "no timeout/fall/rise"), ("OKA-050", "script runs as root"), ("OKA-052", "sudo"),
        ("OKA-053", "curl http://"), ("OKA-054", "notify_fifo in /tmp"), ("OKA-055", "symlink to /tmp"),
        ("OKA-056", "bash -c"), ("OKA-060", "lb_kind TUN"), ("OKA-061", "persistence 86400"),
        ("OKA-062", "no health check"), ("OKA-063", "HTTP_GET on 443"), ("OKA-064", "SSL_GET without CA"),
        ("OKA-065", "connect_timeout 30"), ("OKA-066", "no status_code"), ("OKA-067", "delay_loop 120"),
        ("OKA-068", "lb_kind/protocol missing"), ("OKA-069", "virtual_server 0.0.0.0"),
        ("OKA-070", "lvs_sync_daemon"), ("OKA-071", "wrr without weight"), ("OKA-080", "LVS_DEVEL"),
        ("OKA-081", "remote SMTP"), ("OKA-082", "notification_email"), ("OKA-084", "no vrrp_strict"),
        ("OKA-085", "dynamic_interfaces"), ("OKA-087", "misplaced enable_script_security"),
        ("OKA-090", "SNMP"), ("OKA-091", "AgentX over TCP"), ("OKA-092", "DBus"), ("OKA-093", "traps"),
        ("OKA-094", "state dump in /tmp"), ("OKA-110", "world-readable secrets"),
        ("OKA-111", "world-writable config"), ("OKA-112", "group-writable include"),
        ("OKA-113", "writable /etc/keepalived"), ("OKA-114", "include matches nothing"),
        ("OKA-115", "include from /tmp"), ("OKA-116", "symlinked include"), ("OKA-121", "unbalanced braces"),
        ("OKA-122", "typo keyword"), ("OKA-123", "deprecated lvs_id"), ("OKA-126", "include loop"),
        ("OKA-127", "auth_pass in include"),
    ],
    "weak-systemd": [
        ("OKA-100", "-x / --snmp"), ("OKA-101", "-f /tmp"), ("OKA-102", "-D"), ("OKA-103", "no sandbox"),
        ("OKA-104", "world-writable drop-in"), ("OKA-105", "relative ExecStartPre"),
        ("OKA-106", "--dont-release-vrrp"),
    ],
    "weak2": [
        ("OKA-008", "auth with VRRPv3"), ("OKA-009", "unknown auth_type / empty pass"),
        ("OKA-024", "nopreempt + MASTER"), ("OKA-051", "script_user missing from passwd"),
        ("OKA-083", "smtp_alert without server"), ("OKA-086", "vrrp_strict + unicast/auth"),
    ],
}

_DEMO_EXPECT_PASS: List[str] = ["OKA-130", "OKA-131", "OKA-132", "OKA-133"]

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_dirs(root: Path, mode: int = 0o755) -> None:
    for dp, _dn, _fn in os.walk(root):
        os.chmod(dp, mode)

def _demo_build(tmp: Path) -> Dict[str, Path]:
    w, w2, h = tmp / "weak", tmp / "weak2", tmp / "hard"
    ke = "etc/keepalived"
    # ── weak node 1 ──
    _demo_write(w / "etc/passwd", _DEMO_PASSWD.replace("@EXTRA@", ""), 0o644)
    _demo_write(w / ke / "keepalived.conf", _DEMO_WEAK_MAIN, 0o666)
    _demo_write(w / ke / "conf.d/20-db.conf", _DEMO_WEAK_DB, 0o664)
    _demo_write(w / ke / "conf.d/10-loop.conf", _DEMO_WEAK_LOOP, 0o644)
    _demo_write(w / ke / "real/30-empty.conf", "# intentionally empty\n", 0o644)
    os.symlink("../real/30-empty.conf", w / ke / "conf.d/30-link.conf")
    _demo_write(w / "tmp/extra.conf", "# pulled from /tmp\n", 0o644)
    _demo_write(w / "tmp/check.sh", _DEMO_SCRIPT, 0o777)
    _demo_write(w / "tmp/evil.sh", _DEMO_SCRIPT, 0o777)
    _demo_write(w / ke / "scripts/notify.sh", _DEMO_SCRIPT, 0o775)
    _demo_write(w / ke / "scripts/ww.sh", _DEMO_SCRIPT, 0o777)
    os.symlink("/tmp/evil.sh", w / ke / "scripts/link.sh")
    _demo_write(w / "etc/systemd/system/keepalived.service", _DEMO_WEAK_UNIT, 0o644)
    _demo_write(w / "etc/systemd/system/keepalived.service.d/override.conf", _DEMO_WEAK_OVERRIDE, 0o666)
    _demo_write(w / "etc/sysconfig/keepalived", _DEMO_WEAK_SYSCONFIG, 0o644)
    _demo_dirs(w)
    os.chmod(w / "tmp", 0o1777)
    os.chmod(w / ke, 0o777)
    os.chmod(w / ke / "scripts", 0o777)
    # ── weak node 2 ──
    _demo_write(w2 / "etc/passwd", _DEMO_PASSWD.replace("@EXTRA@", ""), 0o644)
    _demo_write(w2 / ke / "keepalived.conf", _DEMO_WEAK2_MAIN, 0o600)
    _demo_write(w2 / "usr/libexec/keepalived/notify.sh", _DEMO_SCRIPT, 0o755)
    _demo_dirs(w2)
    # ── hardened ──
    _demo_write(h / "etc/passwd", _DEMO_PASSWD.replace(
        "@EXTRA@", "keepalived_script:x:996:996::/nonexistent:/usr/sbin/nologin\n"), 0o644)
    _demo_write(h / ke / "keepalived.conf", _DEMO_HARD_MAIN, 0o640)
    _demo_write(h / ke / "conf.d/10-internal.conf", _DEMO_HARD_INT, 0o640)
    _demo_write(h / ke / "ssl/ca.pem", "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    _demo_write(h / ke / "scripts/check_haproxy.sh", _DEMO_SCRIPT, 0o755)
    _demo_write(h / ke / "scripts/notify.sh", _DEMO_SCRIPT, 0o755)
    _demo_write(h / "usr/lib/systemd/system/keepalived.service", _DEMO_HARD_UNIT, 0o644)
    _demo_write(h / "etc/systemd/system/keepalived.service.d/hardening.conf", _DEMO_HARD_DROPIN, 0o644)
    _demo_write(h / "etc/sysconfig/keepalived", _DEMO_HARD_SYSCONFIG, 0o644)
    _demo_dirs(h)
    return {"weak": w, "weak2": w2, "hard": h}

def _demo_check(got: Set[str], expect: List[Tuple[str, str]], missed: List[str], verbose: bool) -> None:
    for rid, why in expect:
        if rid in got:
            if verbose:
                ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def _audit_root(root: Path) -> Dict[str, Any]:
    ctx = Ctx(str(root))
    return audit_targets(discover(ctx), ctx, discover_systemd(ctx))

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="okeepalivex-demo-"))
    saved = dict(CONFIG)
    CONFIG.update({"check_perms": True, "check_scripts": True, "check_systemd": True, "show_secrets": False})
    missed: List[str] = []
    try:
        os.chmod(tmp, 0o700)
        roots = _demo_build(tmp)
        res = {k: spinner_run(lambda r=r: _audit_root(r), "auditing " + k) for k, r in roots.items()}
        print_header("Self-test — weak node 1 (keepalived.conf + includes)")
        kr = [r for r in res["weak"]["reports"] if r["kind"] == "keepalived"]
        sr = [r for r in res["weak"]["reports"] if r["kind"] == "systemd"]
        got = {f["rule"] for r in kr for f in r["findings"]}
        _demo_check(got, _DEMO_EXPECT["weak"], missed, verbose)
        print_header("Self-test — weak node 1 (systemd)")
        got_s = {f["rule"] for r in sr for f in r["findings"]}
        _demo_check(got_s, _DEMO_EXPECT["weak-systemd"], missed, verbose)
        print_header("Self-test — weak node 2 (VRRPv3 / strict)")
        got2 = {f["rule"] for r in res["weak2"]["reports"] for f in r["findings"]}
        _demo_check(got2, _DEMO_EXPECT["weak2"], missed, verbose)
        print_header("Self-test — hardened node")
        hard_f = [f for r in res["hard"]["reports"] for f in r["findings"]]
        got_h = {f["rule"] for f in hard_f}
        _demo_check(got_h, [(p, "positive confirmation") for p in _DEMO_EXPECT_PASS], missed, verbose)
        bad = [f for f in hard_f if sev_at_least(f["severity"], "medium")]
        for f in bad:
            err("hardened tree raised " + f["rule"] + " (" + f["severity"] + ") — " + f["evidence"])
            missed.append("hard:" + f["rule"])
        if not bad:
            ok("hardened tree: no medium / high / critical findings")
        # secret masking
        blob = report_to_json(res["weak"]) + report_to_txt(res["weak"]) + report_to_sarif(res["weak"])
        leaked = [s for s in ("Xk9#mPq2LongTail", "Xk9#mPq2", "Zq7!pW2x") if s in blob]
        if leaked:
            err("secret leaked in export: " + ", ".join(mask_secret(x) for x in leaked))
            missed.append("masking")
        else:
            ok("auth_pass values masked in TXT / JSON / SARIF exports")
        # exporter sanity
        for fmt, (fn, _ext) in EXPORTERS.items():
            out = fn(res["weak"])
            if fmt in ("json", "sarif"):
                json.loads(out)
            if not out.strip():
                err("empty " + fmt + " export"); missed.append("export:" + fmt)
        ok("all exporters produced output (TXT / MD / JSON / CSV / SARIF)")
        print_header("Self-test — scores")
        rows = []
        for k in ("weak", "weak2", "hard"):
            ov = res[k]["overall"]
            n = sum(len(r["findings"]) for r in res[k]["reports"])
            rows.append([k, str(n), str(ov["score"]), color(ov["grade"], grade_color(ov["grade"]))])
        table(["Tree", "Findings", "Score", "Grade"], rows)
        if res["hard"]["overall"]["grade"] not in ("A+", "A"):
            err("hardened tree grade " + res["hard"]["overall"]["grade"] + " (expected A / A+)")
            missed.append("hard-grade")
        if res["weak"]["overall"]["grade"] != "F":
            err("weak tree grade " + res["weak"]["overall"]["grade"] + " (expected F)")
            missed.append("weak-grade")
        total = sum(len(v) for v in _DEMO_EXPECT.values()) + len(_DEMO_EXPECT_PASS)
        print()
        if missed:
            err(str(len(missed)) + " expectation(s) failed: " + ", ".join(missed))
            return 3
        ok("Self-test passed — " + str(total) + " expected detections, " + str(len(RULES)) + " rules loaded")
        return 0
    finally:
        CONFIG.clear()
        CONFIG.update(saved)
        shutil.rmtree(tmp, ignore_errors=True)
