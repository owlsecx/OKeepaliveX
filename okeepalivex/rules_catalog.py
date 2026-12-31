from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .config import CONFIG
from .severity import _SEV_PENALTY

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── VRRP authentication ─────────────────────────────────────
    _rule('OKA-001', 'auth', 'high', 'VRRPv2 instance without authentication or unicast restriction', 'CWE-306', 'T1557',
          'The vrrp_instance has no authentication block and advertises over multicast. Any host on the L2 segment'
          ' can inject VRRP adverts with priority 255 and take over the virtual IP addresses (VIP hijack / MitM).',
          'Use unicast_src_ip + unicast_peer to restrict peers and filter VRRP (IP proto 112) with nftables to the'
          ' known peers; if VRRPv2 authentication is still required, prefer a strong per-instance secret.'),
    _rule('OKA-002', 'auth', 'high', 'auth_type PASS — VRRP password sent in clear text', 'CWE-319', 'T1040',
          'With auth_type PASS the auth_pass is carried in every advertisement in plaintext. Anyone who can sniff'
          ' one packet can replay it and forge adverts; PASS authentication only protects against misconfiguration.',
          'Treat PASS as non-security; restrict VRRP with unicast peers and host firewall rules (ip protocol vrrp'
          ' saddr { peers } accept) or run VRRP over a dedicated, isolated VLAN.'),
    _rule('OKA-003', 'auth', 'medium', 'auth_type AH — deprecated IPsec-AH VRRP authentication', 'CWE-327', 'T1557',
          'AH authentication was removed from the VRRP standard (RFC 3768 / RFC 5798), is not supported by VRRPv3,'
          ' breaks interoperability and offers replay weaknesses (HMAC-MD5-96 with a 8-char key).',
          'Migrate to vrrp_version 3 with unicast peers and firewall filtering; drop the authentication block.'),
    _rule('OKA-004', 'auth', 'critical', 'Default / well-known auth_pass', 'CWE-1392', 'T1078.001',
          'The auth_pass is a vendor-sample or trivially guessable value (1111, 1234, password, keepalived, …)'
          ' copied from documentation. Attackers try these first when forging VRRP adverts.',
          'Generate a random 8-character secret per vrrp_instance (e.g. `openssl rand -base64 6`) and rotate it.'),
    _rule('OKA-005', 'auth', 'medium', 'auth_pass longer than 8 characters is silently truncated', 'CWE-1284', 'T1078',
          'keepalived only uses the first 8 characters of auth_pass. Long passphrases give a false sense of strength'
          ' and two different long passwords sharing a prefix authenticate each other.',
          'Use exactly 8 random characters.'),
    _rule('OKA-006', 'auth', 'medium', 'auth_pass reused across VRRP instances', 'CWE-521', 'T1078',
          'The same auth_pass is used by several vrrp_instances (different VRIDs / interfaces). Compromise of one'
          ' segment exposes the others and cross-instance advert injection becomes trivial.',
          'Use a unique auth_pass per vrrp_instance.'),
    _rule('OKA-007', 'auth', 'high', 'Short / low-entropy auth_pass', 'CWE-521', 'T1110',
          'The auth_pass is shorter than the configured minimum or consists of a single character class.',
          'Use 8 random characters mixing letters, digits and symbols.'),
    _rule('OKA-008', 'auth', 'medium', 'authentication block ignored with vrrp_version 3', 'CWE-1188', 'T1557',
          'VRRPv3 (RFC 5798) has no authentication; keepalived ignores the authentication block when'
          ' vrrp_version 3 is in effect, so operators may believe adverts are authenticated when they are not.',
          'Remove the authentication block and rely on unicast peers + nftables filtering of protocol 112.'),
    _rule('OKA-009', 'auth', 'medium', 'Unknown or empty auth_type / auth_pass', 'CWE-1188', 'T1557',
          'The authentication block has an unknown auth_type or an empty auth_pass, so authentication is effectively'
          ' disabled or the instance fails to start.', 'Use auth_type PASS with an 8-char random auth_pass, or remove'
          ' the block when using VRRPv3.'),
    # ── VRRP transport / exposure ───────────────────────────────
    _rule('OKA-010', 'network', 'medium', 'VRRP adverts sent via multicast (no unicast_peer)', 'CWE-923', 'T1557',
          'Without unicast_peer the instance multicasts to 224.0.0.18 / ff02::12 and accepts adverts from any host'
          ' on the segment.', 'Configure unicast_src_ip and unicast_peer { <peer IPs> } on every node.'),
    _rule('OKA-011', 'network', 'low', 'unicast_peer configured without unicast_src_ip', 'CWE-1188', 'T1557',
          'keepalived picks the primary interface address as source; after re-addressing or with multiple IPs, peers'
          ' may reject adverts (split-brain) or firewall rules may not match.',
          'Pin unicast_src_ip to the dedicated heartbeat address.'),
    _rule('OKA-012', 'network', 'high', 'VRRP peer / source on a public (Internet-routable) address', 'CWE-668', 'T1557',
          'unicast_peer or unicast_src_ip uses a globally routable address, so VRRP adverts traverse untrusted'
          ' networks where they can be observed, replayed and forged.',
          'Run VRRP over a private heartbeat network / VLAN or an encrypted tunnel (WireGuard).'),
    _rule('OKA-013', 'network', 'low', 'Non-default VRRP multicast group', 'CWE-923', 'T1557',
          'vrrp_mcast_group4/6 is changed from the link-local defaults; a routable group may leak adverts beyond'
          ' the local segment.', 'Keep 224.0.0.18 / ff02::12 or switch to unicast.'),
    _rule('OKA-014', 'network', 'medium', 'unicast_peer list contains the node\'s own source address', 'CWE-1188', 'T1499',
          'The unicast_src_ip also appears in unicast_peer, which produces self-adverts and unstable elections.',
          'Remove the local address from unicast_peer.'),
    _rule('OKA-015', 'network', 'medium', 'skip_check_adv_addr enabled', 'CWE-345', 'T1557',
          'skip_check_adv_addr disables verification that the addresses in received adverts match the local'
          ' configuration, making injection of crafted adverts easier.', 'Remove skip_check_adv_addr.'),
    _rule('OKA-016', 'network', 'low', 'VIP on a public address with multicast VRRP', 'CWE-668', 'T1557',
          'An Internet-facing VIP is protected only by an L2 multicast election; a compromised host on that'
          ' segment can steal production traffic.', 'Use unicast peers and protocol-112 firewall filtering.'),
    # ── VRRP instance sanity ───────────────────────────────────
    _rule('OKA-020', 'vrrp', 'low', 'VRRP version 2 in use', 'CWE-1104', 'T1557',
          'vrrp_version defaults to 2. VRRPv3 adds IPv6, sub-second adverts and is the maintained standard.',
          'Set vrrp_version 3 in global_defs (consistently on all peers).'),
    _rule('OKA-021', 'vrrp', 'low', 'Default virtual_router_id 51', 'CWE-1188', 'T1499',
          'VRID 51 is the documentation default; other clusters on the same segment frequently use it, causing'
          ' VRID collisions, MAC flapping and outages.', 'Choose a unique VRID (1-255) per L2 segment.'),
    _rule('OKA-022', 'vrrp', 'high', 'Duplicate virtual_router_id on the same interface', 'CWE-694', 'T1499',
          'Two vrrp_instances share a VRID on one interface; they fight over the same virtual MAC and the VIPs'
          ' become unreachable or flap.', 'Give every instance on an interface a unique virtual_router_id.'),
    _rule('OKA-023', 'vrrp', 'medium', 'priority out of range / 255 on non-owner', 'CWE-1284', 'T1499',
          'priority must be 1-254 for non-address-owners; 255 makes the node always preempt and 0 is reserved.',
          'Use 1-254 (e.g. 150 primary / 100 backup).'),
    _rule('OKA-024', 'vrrp', 'medium', 'nopreempt with state MASTER (ignored)', 'CWE-1188', 'T1499',
          'keepalived only honours nopreempt / preempt_delay when the initial state is BACKUP; with state MASTER the'
          ' setting is silently ignored and the node preempts.', 'Set state BACKUP on all nodes when using nopreempt.'),
    _rule('OKA-025', 'vrrp', 'low', 'advert_int very high — slow failover', 'CWE-1088', 'T1499',
          'Large advert_int values delay master-down detection (3 × advert_int) and extend outages.',
          'Use advert_int 1 (or sub-second with VRRPv3).'),
    _rule('OKA-026', 'vrrp', 'low', 'advert_int too low for VRRPv2', 'CWE-1284', 'T1499',
          'Sub-second advert_int requires VRRPv3; with VRRPv2 keepalived rounds/rejects it and flapping may occur.',
          'Use integer seconds with v2 or switch to vrrp_version 3.'),
    _rule('OKA-027', 'vrrp', 'medium', 'vrrp_instance without virtual_ipaddress', 'CWE-1188', 'T1499',
          'The instance protects nothing — a likely typo that leaves a service without HA.',
          'Add a virtual_ipaddress block or remove the instance.'),
    _rule('OKA-028', 'vrrp', 'medium', 'No health tracking (no track_script / track_interface)', 'CWE-754', 'T1499',
          'The node keeps the VIP even if the protected service is dead: VRRP only detects host failure.',
          'Add a vrrp_script that checks the service and reference it in track_script.'),
    _rule('OKA-029', 'vrrp', 'high', 'track_script references an undefined vrrp_script', 'CWE-754', 'T1562.001',
          'The tracked script name has no matching vrrp_script block, so keepalived ignores it and the health'
          ' check is silently absent.', 'Define the vrrp_script or correct the name.'),
    _rule('OKA-030', 'vrrp', 'low', 'vrrp_script defined but never tracked', 'CWE-561', 'T1562.001',
          'A health-check script exists but no vrrp_instance tracks it.', 'Reference it in track_script or delete it.'),
    _rule('OKA-031', 'vrrp', 'low', 'Aggressive gratuitous-ARP settings', 'CWE-400', 'T1498',
          'garp_master_repeat / garp_master_refresh / garp_interval values flood the segment with gratuitous ARP'
          ' (or disable refresh entirely when stale ARP caches are a risk).',
          'Use garp_master_delay 5, garp_master_repeat 1-5, garp_master_refresh 60+.'),
    _rule('OKA-032', 'vrrp', 'low', 'dont_track_primary set', 'CWE-754', 'T1562.001',
          'Failures of the primary interface are ignored by the instance, keeping a VIP on a node that cannot'
          ' forward traffic.', 'Remove dont_track_primary unless explicitly required.'),
    _rule('OKA-033', 'vrrp', 'low', 'Multiple instances without vrrp_sync_group', 'CWE-1188', 'T1499',
          'Several instances (e.g. front-end and back-end VIPs) fail over independently and may split across nodes.',
          'Group related instances in a vrrp_sync_group.'),
    _rule('OKA-034', 'vrrp', 'low', 'Duplicate vrrp_instance name', 'CWE-694', 'T1499',
          'Two vrrp_instance blocks share one name; keepalived refuses or merges them unpredictably.',
          'Rename the instances uniquely.'),
    _rule('OKA-035', 'vrrp', 'low', 'Same VIP in more than one vrrp_instance', 'CWE-694', 'T1499',
          'A virtual IP appears in multiple instances, causing ARP conflicts and flapping.',
          'Keep every VIP in exactly one instance.'),
    _rule('OKA-036', 'vrrp', 'info', 'priority not set (defaults to 100)', 'CWE-1188', '',
          'All nodes default to priority 100; election falls back to highest IP address which is unintuitive.',
          'Set explicit priorities on every node.'),
    _rule('OKA-037', 'vrrp', 'low', 'accept mode enabled', 'CWE-284', 'T1557',
          'accept lets a non-owner master accept packets addressed to the VIP that it does not own — required in'
          ' some designs but widens what a rogue master can intercept.', 'Use no_accept unless needed.'),
    # ── Scripts ─────────────────────────────────────────────────
    _rule('OKA-040', 'scripts', 'high', 'Scripts execute as root (no script_user)', 'CWE-250', 'T1548',
          'No global script_user is set, so vrrp_script / notify / MISC_CHECK scripts run as root (keepalived'
          ' falls back to root when the keepalived_script user does not exist).',
          'Create a dedicated user (useradd -r -s /sbin/nologin keepalived_script) and set script_user'
          ' keepalived_script in global_defs.'),
    _rule('OKA-041', 'scripts', 'high', 'enable_script_security not set', 'CWE-732', 'T1574.010',
          'Without enable_script_security keepalived executes scripts even when the script or any parent'
          ' directory is writable by a non-root user — a direct privilege-escalation path to root.',
          'Add enable_script_security to global_defs.'),
    _rule('OKA-042', 'scripts', 'high', 'Script path is not absolute', 'CWE-426', 'T1574.007',
          'The script command is resolved through PATH / CWD, allowing binary planting.',
          'Use a full absolute path (e.g. /usr/libexec/keepalived/check_nginx.sh).'),
    _rule('OKA-043', 'scripts', 'critical', 'Script located in a world-writable temp directory', 'CWE-379', 'T1574',
          'The script lives under /tmp, /var/tmp or /dev/shm where any local user can replace it (or a parent'
          ' symlink) and get code executed by keepalived as root.',
          'Move scripts to /usr/libexec/keepalived or /etc/keepalived/scripts, root:root 0755.'),
    _rule('OKA-044', 'scripts', 'critical', 'Script file is world-writable', 'CWE-732', 'T1574.010',
          'Any local user can modify the script that keepalived executes.', 'chmod 0755 (or 0700) and chown root:root.'),
    _rule('OKA-045', 'scripts', 'high', 'Script file group-writable or owned by another user', 'CWE-732', 'T1574.010',
          'A non-root user or group can modify the script executed by keepalived.', 'chown root:root; chmod go-w.'),
    _rule('OKA-046', 'scripts', 'high', 'Script parent directory writable by non-root', 'CWE-732', 'T1574.010',
          'A writable parent directory allows the script to be replaced via rename / symlink.',
          'chmod go-w on every directory in the script path.'),
    _rule('OKA-047', 'scripts', 'medium', 'Referenced script not found', 'CWE-754', 'T1562.001',
          'The script path does not exist in the audited tree; the check always fails or is skipped and an'
          ' attacker may later create it.', 'Install the script or fix the path.'),
    _rule('OKA-048', 'scripts', 'medium', 'Shell metacharacters in script command', 'CWE-78', 'T1059.004',
          'keepalived does not run a shell; commands with pipes, ; or $(...) either break or are wrapped in'
          ' sh -c, broadening the injection surface.', 'Put the logic into a dedicated script file.'),
    _rule('OKA-049', 'scripts', 'low', 'vrrp_script without timeout / fall / rise', 'CWE-400', 'T1499',
          'A hanging script blocks the checker and flapping is not damped.', 'Set timeout, fall and rise.'),
    _rule('OKA-050', 'scripts', 'high', 'Script explicitly runs as root', 'CWE-250', 'T1548',
          'A per-script user (e.g. `notify_master "/x.sh" root` or `user root`) forces root execution.',
          'Run scripts as an unprivileged user; grant narrow sudo / capabilities only where required.'),
    _rule('OKA-051', 'scripts', 'medium', 'script_user is not a valid local user', 'CWE-1188', 'T1548',
          'The script_user does not exist in /etc/passwd of the audited tree; keepalived falls back to root'
          ' or refuses to run scripts.', 'Create the user or fix script_user.'),
    _rule('OKA-052', 'scripts', 'medium', 'Script invokes sudo / su', 'CWE-250', 'T1548.003',
          'The command escalates privileges, nullifying script_user isolation.',
          'Use a fixed sudoers entry for a single wrapper, or a capability-limited helper.'),
    _rule('OKA-053', 'scripts', 'low', 'Health check over plaintext HTTP / curl -k', 'CWE-295', 'T1557',
          'The script uses curl/wget with http:// or disables TLS verification.', 'Use https with verification or a local socket.'),
    _rule('OKA-054', 'scripts', 'medium', 'notify_fifo in a world-writable location', 'CWE-379', 'T1574',
          'A notify_fifo under /tmp lets local users read state transitions or inject fake notifications.',
          'Place the FIFO under /run/keepalived with 0600 permissions.'),
    _rule('OKA-055', 'scripts', 'high', 'Script is a symlink to a writable / temp target', 'CWE-59', 'T1574',
          'The script path is a symbolic link resolving into a writable or temporary location.',
          'Replace the symlink with a root-owned regular file.'),
    _rule('OKA-056', 'scripts', 'low', 'Interpreter one-liner in script (bash -c / python -c)', 'CWE-94', 'T1059',
          'Inline interpreter code in keepalived.conf is hard to review and easy to inject into.',
          'Move the logic into a root-owned script file.'),
    # ── LVS ─────────────────────────────────────────────────────
    _rule('OKA-060', 'lvs', 'medium', 'lb_kind TUN — unencrypted IP-in-IP to real servers', 'CWE-319', 'T1040',
          'IPIP tunnelling sends client traffic unencrypted and requires real servers to accept tunnelled packets'
          ' from any source.', 'Prefer DR on a private VLAN or NAT; filter IPIP to the director address.'),
    _rule('OKA-061', 'lvs', 'low', 'Very long persistence_timeout', 'CWE-400', 'T1499',
          'Long persistence pins clients (and attackers) to one backend for hours, defeating load spreading and'
          ' prolonging failover.', 'Use persistence_timeout ≤ 3600 (typically 300-900).'),
    _rule('OKA-062', 'lvs', 'medium', 'real_server without a health check', 'CWE-754', 'T1499',
          'Traffic keeps being sent to failed backends.', 'Add TCP_CHECK / HTTP_GET / SSL_GET for every real_server.'),
    _rule('OKA-063', 'lvs', 'medium', 'HTTP_GET health check against a TLS port', 'CWE-319', 'T1040',
          'The service listens on 443/8443 but is checked with plaintext HTTP_GET: the check either fails or'
          ' exercises a different (plaintext) listener.', 'Use SSL_GET for TLS backends.'),
    _rule('OKA-064', 'lvs', 'low', 'SSL_GET without certificate validation material', 'CWE-295', 'T1557',
          'SSL_GET runs without an SSL block (ca / certificate), so the backend certificate is not verified.',
          'Add a global SSL { ca ... } block and use sni / verify where supported.'),
    _rule('OKA-065', 'lvs', 'low', 'connect_timeout missing or too long', 'CWE-400', 'T1499',
          'Long timeouts delay removal of dead real servers.', 'Use connect_timeout 3-5.'),
    _rule('OKA-066', 'lvs', 'low', 'HTTP_GET / SSL_GET without status_code or digest', 'CWE-754', 'T1499',
          'Without status_code / digest a check passes on any HTTP answer, including error pages.',
          'Add status_code 200 (and optionally digest) per url block.'),
    _rule('OKA-067', 'lvs', 'low', 'delay_loop very long', 'CWE-400', 'T1499',
          'Health checks run rarely, so failures are detected late.', 'Use delay_loop 3-10.'),
    _rule('OKA-068', 'lvs', 'low', 'lb_kind / protocol not specified', 'CWE-1188', '',
          'Defaults apply implicitly (NAT/TCP), which may not match the intended topology.',
          'Set lb_kind and protocol explicitly.'),
    _rule('OKA-069', 'lvs', 'medium', 'virtual_server on a wildcard address', 'CWE-1327', 'T1046',
          'virtual_server 0.0.0.0 balances traffic for every local address.', 'Bind to the specific VIP.'),
    _rule('OKA-070', 'lvs', 'medium', 'lvs_sync_daemon enabled (unauthenticated sync)', 'CWE-306', 'T1557',
          'IPVS connection sync is multicast and unauthenticated; anyone on the segment can inject connection'
          ' state.', 'Run sync on a dedicated VLAN, filter UDP 8848, or disable it.'),
    _rule('OKA-071', 'lvs', 'low', 'real_server without explicit weight on weighted scheduler', 'CWE-1188', '',
          'Weighted schedulers (wrr, wlc) default every server to weight 1.', 'Set weight explicitly.'),
    # ── global_defs ─────────────────────────────────────────────
    _rule('OKA-080', 'global', 'low', 'router_id missing or default (LVS_DEVEL)', 'CWE-1188', 'T1499',
          'Default router_id values make SNMP traps / alerts ambiguous between nodes.', 'Set a unique router_id per node.'),
    _rule('OKA-081', 'global', 'low', 'SMTP alerts over plaintext SMTP', 'CWE-319', 'T1040',
          'keepalived\'s built-in SMTP client has no TLS; alerts revealing topology and state changes travel'
          ' in clear text.', 'Point smtp_server at a local relay (127.0.0.1) that forwards with TLS, or use notify scripts.'),
    _rule('OKA-082', 'global', 'info', 'notification_email exposes recipients', 'CWE-200', 'T1589.002',
          'Mail addresses in the configuration are disclosed to anyone able to read it.', 'Use a role mailbox.'),
    _rule('OKA-083', 'global', 'low', 'smtp_alert enabled without smtp_server', 'CWE-1188', '',
          'Alerting is requested but no server is configured; alerts are dropped silently.', 'Configure smtp_server.'),
    _rule('OKA-084', 'global', 'low', 'vrrp_strict not enabled', 'CWE-1188', 'T1557',
          'Without vrrp_strict keepalived tolerates non-RFC behaviour. Note: vrrp_strict also installs firewall'
          ' rules and forbids unicast/auth combinations — test before enabling.',
          'Evaluate vrrp_strict (or enforce equivalent nftables rules manually).'),
    _rule('OKA-085', 'global', 'low', 'dynamic_interfaces enabled', 'CWE-1188', 'T1499',
          'Instances on missing interfaces are started in FAULT and silently wait — masking misconfiguration.',
          'Disable unless interfaces are created dynamically (VPN / containers).'),
    _rule('OKA-086', 'global', 'medium', 'vrrp_strict combined with unicast / auth (conflict)', 'CWE-1188', 'T1499',
          'vrrp_strict refuses unicast peers and authentication; the instance will fail to start or behave'
          ' unexpectedly.', 'Choose either vrrp_strict or unicast/auth.'),
    _rule('OKA-087', 'global', 'low', 'script_user / enable_script_security outside global_defs', 'CWE-1188', 'T1548',
          'These keywords are only honoured inside global_defs.', 'Move them into global_defs.'),
    # ── management exposure ─────────────────────────────────────
    _rule('OKA-090', 'mgmt', 'medium', 'SNMP subsystem enabled', 'CWE-200', 'T1602.001',
          'enable_snmp_vrrp/checker/rfc expose VRRP state, VIPs, real servers and (KEEPALIVED-MIB) configuration'
          ' via the SNMP agent — often reachable with weak communities.',
          'Disable SNMP or restrict snmpd to SNMPv3 authPriv and a management network.'),
    _rule('OKA-091', 'mgmt', 'high', 'AgentX socket over TCP (snmp_socket)', 'CWE-306', 'T1602.001',
          'snmp_socket tcp:… exposes the unauthenticated AgentX protocol over the network.',
          'Use the default unix socket (/var/agentx/master) with tight permissions.'),
    _rule('OKA-092', 'mgmt', 'medium', 'DBus control interface enabled', 'CWE-284', 'T1543',
          'enable_dbus lets DBus clients query and change instance state (PrintData, SendGarp, …).',
          'Disable enable_dbus or restrict org.keepalived.Vrrp1 via DBus policy.'),
    _rule('OKA-093', 'mgmt', 'low', 'SNMP traps enabled', 'CWE-319', 'T1040',
          'enable_traps sends state changes via SNMP traps (usually v2c, plaintext).', 'Use SNMPv3 informs or disable.'),
    _rule('OKA-094', 'mgmt', 'medium', 'Configuration / state dump to world-readable location', 'CWE-532', 'T1005',
          'Paths such as /tmp/keepalived.data or a world-readable state_dump expose VIPs and auth_pass.',
          'Write dumps under /run/keepalived (0700).'),
    # ── systemd / daemon options ────────────────────────────────
    _rule('OKA-100', 'systemd', 'medium', 'Daemon started with SNMP / DBus flags', 'CWE-200', 'T1602.001',
          'KEEPALIVED_OPTIONS / ExecStart contains -x / --snmp / --dbus, exposing management interfaces.',
          'Remove the flags unless monitoring requires them (and then restrict snmpd).'),
    _rule('OKA-101', 'systemd', 'high', 'Daemon reads configuration from a writable / temp path', 'CWE-379', 'T1574',
          'ExecStart / KEEPALIVED_OPTIONS uses -f / --use-file pointing into /tmp, /var/tmp or /dev/shm.',
          'Use /etc/keepalived/keepalived.conf owned by root.'),
    _rule('OKA-102', 'systemd', 'low', 'Verbose logging flags (-D / --log-detail / --dump-conf)', 'CWE-532', 'T1005',
          'Detailed logging / dump-conf writes the full configuration (including auth_pass) to logs.',
          'Drop -D / --dump-conf in production.'),
    _rule('OKA-103', 'systemd', 'low', 'Unit lacks systemd sandboxing', 'CWE-250', 'T1068',
          'No ProtectSystem / ProtectHome / NoNewPrivileges hardening is applied to keepalived.service.',
          'Add a drop-in with ProtectSystem=full, ProtectHome=yes, PrivateTmp=yes and CapabilityBoundingSet='
          'CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_KILL.'),
    _rule('OKA-104', 'systemd', 'high', 'Unit / drop-in / options file writable by non-root', 'CWE-732', 'T1543.002',
          'A writable unit file lets a local user change ExecStart and gain root at the next restart.',
          'chown root:root; chmod 0644.'),
    _rule('OKA-105', 'systemd', 'medium', 'ExecStartPre / ExecStartPost runs an unsafe command', 'CWE-426', 'T1543.002',
          'The unit executes a hook from a relative or temporary path as root.', 'Use absolute root-owned paths.'),
    _rule('OKA-106', 'systemd', 'medium', 'Unit runs keepalived with --dont-release-vrrp / --release-vips off', 'CWE-1188', 'T1499',
          '--dont-release-vrrp leaves VIPs configured after stop, causing duplicate addresses during failover.',
          'Remove the flag.'),
    # ── permissions ─────────────────────────────────────────────
    _rule('OKA-110', 'perms', 'medium', 'Configuration with auth_pass is world-readable', 'CWE-732', 'T1552.001',
          'Any local user can read the VRRP secrets.', 'chmod 0640 (root:root) or 0600.'),
    _rule('OKA-111', 'perms', 'critical', 'Configuration file is world-writable', 'CWE-732', 'T1574',
          'Any local user can add a notify script that keepalived runs as root.', 'chmod 0640; chown root:root.'),
    _rule('OKA-112', 'perms', 'high', 'Configuration group-writable or owned by non-root', 'CWE-732', 'T1574',
          'A non-root principal can modify the keepalived configuration.', 'chown root:root; chmod 0640.'),
    _rule('OKA-113', 'perms', 'high', 'Configuration directory writable by non-root', 'CWE-732', 'T1574',
          'A writable /etc/keepalived (or include directory) allows new include files to be planted.',
          'chmod 0755 (or 0750) root:root.'),
    _rule('OKA-114', 'perms', 'low', 'include pattern matches no file', 'CWE-1188', '',
          'The include directive matches nothing — intended configuration is missing, and the location may later'
          ' be populated by someone else.', 'Fix or remove the include.'),
    _rule('OKA-115', 'perms', 'high', 'include points into a world-writable / temp location', 'CWE-379', 'T1574',
          'Configuration is pulled from /tmp, /var/tmp, /dev/shm or a writable directory.', 'Keep includes under /etc/keepalived.'),
    _rule('OKA-116', 'perms', 'medium', 'Configuration file is a symlink', 'CWE-59', 'T1574',
          'The configuration resolves through a symlink; verify that the target is root-owned and immutable.',
          'Replace with a regular root-owned file.'),
    # ── hygiene ────────────────────────────────────────────────
    _rule('OKA-120', 'parser', 'info', 'Configuration parsed', '', '', 'Summary of the parsed configuration.', '—'),
    _rule('OKA-121', 'parser', 'low', 'Unbalanced braces', 'CWE-1188', '',
          'Opening and closing braces do not match; keepalived may ignore trailing sections.', 'Fix the block structure.'),
    _rule('OKA-122', 'parser', 'low', 'Unknown / misspelt keyword', 'CWE-1188', '',
          'An unrecognised keyword is ignored by keepalived — a typo in a security setting silently disables it.',
          'Correct the keyword (see suggestion).'),
    _rule('OKA-123', 'parser', 'low', 'Deprecated keyword', 'CWE-477', '',
          'The keyword is deprecated in current keepalived releases.', 'Use the modern equivalent.'),
    _rule('OKA-124', 'parser', 'info', 'File could not be read', '', '', 'I/O error reading a configuration file.',
          'Check path and permissions.'),
    _rule('OKA-125', 'parser', 'info', 'Internal check error', '', '', 'A check raised an exception.', 'Report a bug.'),
    _rule('OKA-126', 'parser', 'low', 'include recursion / depth limit reached', 'CWE-674', '',
          'Includes form a loop or exceed the depth limit.', 'Flatten the include structure.'),
    _rule('OKA-127', 'parser', 'medium', 'Plaintext secret in included / non-main file', 'CWE-312', 'T1552.001',
          'auth_pass is spread into include files that may be distributed with weaker permissions.',
          'Keep secrets in a single 0600 file.'),
    # ── positive confirmations ──────────────────────────────────
    _rule('OKA-130', 'network', 'pass', 'VRRP restricted to explicit unicast peers', '', '',
          'All instances use unicast_src_ip + unicast_peer.', '—'),
    _rule('OKA-131', 'scripts', 'pass', 'Script security enforced with an unprivileged script_user', '', '',
          'enable_script_security is on and script_user is not root.', '—'),
    _rule('OKA-132', 'vrrp', 'pass', 'Every vrrp_instance tracks service health', '', '',
          'All instances have track_script or track_interface.', '—'),
    _rule('OKA-133', 'systemd', 'pass', 'keepalived.service has sandboxing directives', '', '',
          'ProtectSystem / NoNewPrivileges style hardening present.', '—'),
])

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if len(s) <= 4:
        return "*" * len(s)
    return s[0] + "*" * min(10, max(4, len(s) - 2)) + s[-1]

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
