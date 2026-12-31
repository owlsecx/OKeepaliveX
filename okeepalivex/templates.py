from __future__ import annotations

import re
import textwrap
from typing import Dict, Optional

from .rules_catalog import RULES
from .severity import CATEGORIES

_TEMPLATES: Dict[str, str] = {
    "conf": """! /etc/keepalived/keepalived.conf — OKeepaliveX hardened baseline
! root:root 0640 · /etc/keepalived root:root 0755 · scripts root:root 0755
global_defs {
    router_id lb-node-01                  # unique per node
    vrrp_version 3                        # VRRPv3 (RFC 5798) on every peer
    script_user keepalived_script         # useradd -r -s /usr/sbin/nologin keepalived_script
    enable_script_security                # refuse scripts writable by non-root
    smtp_server 127.0.0.1                 # local relay forwards with TLS
    smtp_connect_timeout 30
    vrrp_garp_master_delay 5
    vrrp_garp_master_repeat 3
    vrrp_garp_master_refresh 60
    # no enable_snmp_* / enable_dbus unless monitored via a restricted agent
}

vrrp_script chk_service {
    script "/usr/libexec/keepalived/check_service.sh"
    interval 2
    timeout 3
    fall 2
    rise 2
    weight -20
}

vrrp_sync_group VG_1 {
    group {
        VI_1
    }
}

vrrp_instance VI_1 {
    state BACKUP                          # BACKUP everywhere + nopreempt
    nopreempt
    interface eth1                        # dedicated heartbeat interface / VLAN
    virtual_router_id 142                 # unique per L2 segment (not 51)
    priority 150                          # 1-254; peer uses e.g. 100
    advert_int 1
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
        chk_service
    }
    notify "/usr/libexec/keepalived/notify.sh"
}

SSL {
    ca /etc/keepalived/ssl/ca.pem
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
""",
    "systemd": """# /etc/systemd/system/keepalived.service.d/hardening.conf — root:root 0644
[Service]
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_KILL CAP_DAC_OVERRIDE
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX AF_PACKET
# /etc/sysconfig/keepalived (or /etc/default/keepalived):
#   KEEPALIVED_OPTIONS=""          # no -D / -d / -x / --snmp / -V
""",
    "nftables": """# /etc/nftables.d/vrrp.nft — accept VRRP (IP protocol 112) only from known peers
table inet keepalived {
    set vrrp_peers {
        type ipv4_addr
        elements = { 10.20.0.11, 10.20.0.12 }
    }
    chain input {
        type filter hook input priority 0; policy accept;
        ip protocol vrrp ip saddr @vrrp_peers accept
        ip protocol vrrp counter drop
        meta l4proto ah counter drop
    }
}
""",
}

def template_text(which: str) -> str:
    if which == "all":
        return "\n".join(_TEMPLATES[k] for k in ("conf", "systemd", "nftables"))
    return _TEMPLATES.get(which, "")

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d{1,3}", rid):
        rid = "OKA-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"], "",
         "Severity    : " + r["severity"].upper(),
         "Category    : " + CATEGORIES.get(r["category"], r["category"]),
         "CWE         : " + (r["cwe"] or "-"),
         "ATT&CK      : " + (r["mitre"] or "-"), "",
         "Description :"]
    L += ["  " + x for x in textwrap.wrap(r["description"], 90)]
    L += ["", "Remediation :"]
    L += ["  " + x for x in textwrap.wrap(r["remediation"], 90)]
    return "\n".join(L)
