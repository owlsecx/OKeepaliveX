from __future__ import annotations

import re
from typing import Dict, Set, Tuple

_WEAK_AUTH_PASS: Set[str] = {
    "1111", "11111111", "1234", "12345", "123456", "1234567", "12345678", "123456789", "0000", "00000000",
    "pass", "passwd", "password", "password1", "secret", "secret12", "changeme", "keepalived", "keepaliv",
    "vrrp", "vrrppass", "vrrp_pass", "admin", "test", "test1234", "qwerty", "abc123", "abcd1234", "default",
    "mypass", "mypassword", "k@l!ve1", "k@l!ve", "kalive", "haproxy", "linux", "root", "toor", "letmein",
    "authpass", "auth_pass", "p@ssw0rd", "passw0rd", "42", "foobar", "redhat", "ubuntu", "debian",
}

_TEMP_DIRS: Tuple[str, ...] = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm", "/run/user")

_SHELL_META_RE = re.compile(r"[;|&`<>]|\$\(|\$\{|\|\||&&")
_INTERP_C_RE = re.compile(r"\b(?:ba|z|da|k)?sh\s+-c\b|\bpython[0-9.]*\s+-c\b|\bperl\s+-e\b|\bruby\s+-e\b")
_SUDO_RE = re.compile(r"(?:^|[\s/])(?:sudo|su|doas|pkexec)(?:\s|$)")
_HTTP_RE = re.compile(r"\b(?:curl|wget)\b.*(?:http://|\s-k\b|--insecure|--no-check-certificate)")

_TLS_PORTS: Set[int] = {443, 8443, 4443, 9443, 6443, 636, 993, 995, 465}
_WEIGHTED_ALGOS: Set[str] = {"wrr", "wlc", "lblc", "lblcr", "sed", "nq", "fo", "ovf", "mh"}

_SANDBOX_KEYS: Set[str] = {"ProtectSystem", "ProtectHome", "NoNewPrivileges", "PrivateTmp",
                           "CapabilityBoundingSet", "ProtectKernelModules", "ProtectControlGroups",
                           "RestrictAddressFamilies", "SystemCallFilter", "ReadOnlyPaths"}

# Keywords per block (used for typo detection — only close matches are reported).
_KW_GLOBAL: Set[str] = set("""
router_id notification_email notification_email_from smtp_server smtp_connect_timeout smtp_helo smtp_alert
smtp_alert_vrrp smtp_alert_checker checker_log_all_failures no_email_faults enable_snmp_vrrp enable_snmp_checker
enable_snmp_rfc enable_snmp_rfcv2 enable_snmp_rfcv3 enable_snmp_keepalived enable_traps snmp_socket enable_dbus
enable_dbus_read_only dbus_service_name dynamic_interfaces vrrp_strict vrrp_version vrrp_mcast_group4
vrrp_mcast_group6 vrrp_garp_master_delay vrrp_garp_master_repeat vrrp_garp_master_refresh
vrrp_garp_master_refresh_repeat vrrp_garp_lower_prio_delay vrrp_garp_lower_prio_repeat vrrp_garp_interval
vrrp_gna_interval vrrp_lower_prio_no_advert vrrp_higher_prio_send_advert vrrp_priority vrrp_no_swap
vrrp_rt_priority vrrp_iptables vrrp_ipsets vrrp_nftables vrrp_check_unicast_src vrrp_skip_check_adv_addr
vrrp_startup_delay vrrp_rx_bufs_policy script_user enable_script_security notify_fifo notify_fifo_script
vrrp_notify_fifo vrrp_notify_fifo_script lvs_notify_fifo lvs_notify_fifo_script lvs_id lvs_sync_daemon
lvs_flush lvs_flush_onstop lvs_timeouts lvs_sched_option checker_priority checker_no_swap checker_rt_priority
bfd_priority bfd_no_swap max_auto_priority min_auto_priority_delay linkbeat_use_polling net_namespace
instance process_names process_name vrrp_process_name checker_process_name bfd_process_name
default_interface local_address_v4 local_address_v6 umask state_dump_file stats_file json_version
vrrp_netlink_cmd_rcv_bufs vrrp_netlink_monitor_rcv_bufs checker_netlink_cmd_rcv_bufs reload_check_config
reload_time_file data_file uninitialised_script_user random_seed tmp_config_directory startup_script
shutdown_script startup_script_timeout shutdown_script_timeout config_save_dir
""".split())

_KW_INSTANCE: Set[str] = set("""
state interface use_vmac vmac_xmit_base native_ipv6 dont_track_primary track_interface track_script
track_file track_process track_bfd mcast_src_ip unicast_src_ip unicast_peer unicast_ttl
unicast_fault_no_peer old_unicast_checksum check_unicast_src version virtual_router_id priority
advert_int authentication virtual_ipaddress virtual_ipaddress_excluded virtual_routes virtual_rules
nopreempt preempt preempt_delay garp_master_delay garp_master_repeat garp_lower_prio_delay
garp_lower_prio_repeat garp_master_refresh garp_master_refresh_repeat garp_interval gna_interval
lower_prio_no_advert higher_prio_send_advert kernel_rx_buf_size notify_master notify_backup notify_fault
notify_stop notify_deleted notify notify_master_rx_lower_pri smtp_alert debug accept no_accept
skip_check_adv_addr strict_mode linkbeat_use_polling promote_secondaries no_promote_secondaries
vrrp_mcast_group4 vrrp_mcast_group6 mcast_dst_ip
""".split())

_KW_SCRIPT: Set[str] = {"script", "interval", "timeout", "weight", "rise", "fall", "user", "init_fail",
                        "weight_reverse"}

_KW_VS: Set[str] = set("""
delay_loop lb_algo lvs_sched lb_kind lvs_method persistence_timeout persistence_granularity protocol
ha_suspend virtualhost sorry_server sorry_server_inhibit sorry_server_lvs_method alpha omega quorum
quorum_up quorum_down hysteresis retry delay_before_retry warmup inhibit_on_failure real_server
ops one_packet_scheduling ip_family smtp_alert connect_timeout notify_up notify_down
""".split())

_KW_RS: Set[str] = set("""
weight inhibit_on_failure notify_up notify_down uthreshold lthreshold HTTP_GET SSL_GET TCP_CHECK
SMTP_CHECK DNS_CHECK MISC_CHECK BFD_CHECK UDP_CHECK PING_CHECK FILE_CHECK smtp_alert alpha retry
delay_before_retry warmup connect_timeout delay_loop lvs_method virtualhost
""".split())

_KW_TOP: Set[str] = {"global_defs", "vrrp_instance", "vrrp_sync_group", "vrrp_script", "virtual_server",
                     "virtual_server_group", "static_ipaddress", "static_routes", "static_rules",
                     "static_track_group", "track_file", "vrrp_track_file", "track_process", "SSL",
                     "linkbeat_interfaces", "bfd_instance", "include", "garp_group", "net_namespace",
                     "instance", "use_pid_dir", "@include", "$include"}

_DEPRECATED: Dict[str, str] = {
    "lvs_id": "router_id", "vrrp_sync_group_name": "vrrp_sync_group", "mcast_src_ip": "unicast_src_ip / interface address",
    "lvs_sync_daemon_interface": "lvs_sync_daemon", "nat_mask": "(removed)", "lb_algo": "lvs_sched",
    "lb_kind": "lvs_method", "dont_track_primary": "track_interface semantics", "vrrp_garp_interval": "garp_interval",
}
_DEPRECATED_SOFT: Set[str] = {"lb_algo", "lb_kind", "dont_track_primary", "vrrp_garp_interval"}
