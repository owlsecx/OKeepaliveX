from __future__ import annotations

from .presence import path_exists
import difflib
import os
import re
import shlex
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import CONFIG
from .ctx_helpers import foreign_owner, in_temp_dir, ip_obj, is_group_writable, is_public_ip, is_world_readable, is_world_writable, mode_str, to_num, writable_parent
from .parser import Doc, Node, list_values
from .patterns import _DEPRECATED, _DEPRECATED_SOFT, _HTTP_RE, _INTERP_C_RE, _KW_GLOBAL, _KW_INSTANCE, _KW_RS, _KW_SCRIPT, _KW_TOP, _KW_VS, _SHELL_META_RE, _SUDO_RE, _TLS_PORTS, _WEAK_AUTH_PASS, _WEIGHTED_ALGOS
from .rules_catalog import finding, mask_secret

_FF = List[Dict[str, Any]]

def _f(rid: str, node: Optional[Node], evidence: str = "", **kw: Any) -> Dict[str, Any]:
    return finding(rid, evidence=evidence, file=node.file if node else kw.pop("file", ""),
                   line=node.line if node else kw.pop("line", 0), **kw)

def inst_version(d: Doc, inst: Node) -> int:
    v = inst.val("version")
    try:
        return int(v) if v else d.vrrp_version()
    except ValueError:
        return d.vrrp_version()

def inst_peers(inst: Node) -> List[str]:
    return [v for v, _n in list_values(inst.get("unicast_peer")) if ip_obj(v) is not None]

def inst_vips(inst: Node) -> List[Tuple[str, Node]]:
    out = []
    for blk in ("virtual_ipaddress", "virtual_ipaddress_excluded"):
        for v, n in list_values(inst.get(blk)):
            if ip_obj(v) is not None:
                out.append((v.split("/")[0], n))
    return out

def pass_classes(s: str) -> int:
    return sum(1 for rx in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]") if re.search(rx, s))

def check_auth(d: Doc) -> _FF:
    ff: _FF = []
    seen_pass: Dict[str, List[str]] = {}
    min_len = int(CONFIG.get("min_auth_pass_len", 6))
    for inst in d.instances():
        name = inst.label()
        ver = inst_version(d, inst)
        auth = inst.get("authentication")
        peers = inst_peers(inst)
        if auth is None:
            if ver == 2 and not peers:
                ff.append(_f("OKA-001", inst, "vrrp_instance " + name + ": no authentication, multicast VRRPv2"))
            continue
        if ver == 3:
            ff.append(_f("OKA-008", auth, "vrrp_instance " + name + ": authentication with vrrp_version 3"))
        atype = (auth.val("auth_type") or "").upper()
        apass = auth.val("auth_pass")
        pnode = auth.get("auth_pass") or auth
        if atype == "PASS":
            ff.append(_f("OKA-002", auth.get("auth_type"), "vrrp_instance " + name + ": auth_type PASS"))
        elif atype == "AH":
            ff.append(_f("OKA-003", auth.get("auth_type"), "vrrp_instance " + name + ": auth_type AH"))
        else:
            ff.append(_f("OKA-009", auth, "vrrp_instance " + name + ": auth_type " + (atype or "<missing>")))
        if not apass:
            ff.append(_f("OKA-009", pnode, "vrrp_instance " + name + ": empty auth_pass"))
            continue
        eff = apass[:8]
        ev = "vrrp_instance " + name + ": auth_pass " + mask_secret(apass)
        if apass.lower() in _WEAK_AUTH_PASS or eff.lower() in _WEAK_AUTH_PASS:
            ff.append(_f("OKA-004", pnode, ev))
        elif len(apass) < min_len or pass_classes(eff) <= 1 or len(set(eff)) <= 2:
            ff.append(_f("OKA-007", pnode, ev + " (" + str(len(apass)) + " chars, " +
                         str(pass_classes(eff)) + " class(es))"))
        if len(apass) > 8:
            ff.append(_f("OKA-005", pnode, ev + " — only first 8 chars used (" + mask_secret(eff) + ")"))
        seen_pass.setdefault(eff, []).append(name)
        if d.ctx.display(d.main) != pnode.file:
            ff.append(_f("OKA-127", pnode, "auth_pass for " + name + " defined in include " + pnode.file))
    for pw, names in seen_pass.items():
        if len(names) > 1:
            ff.append(finding("OKA-006", evidence="auth_pass " + mask_secret(pw) + " shared by " + ", ".join(names),
                              file=d.display))
    return ff

def check_transport(d: Doc) -> _FF:
    ff: _FF = []
    gd = d.global_defs()
    insts = d.instances()
    all_unicast = bool(insts)
    for key, default in (("vrrp_mcast_group4", "224.0.0.18"), ("vrrp_mcast_group6", "ff02::12")):
        for holder in [gd] + insts:
            v = holder.val(key)
            if v and v.lower() != default:
                ff.append(_f("OKA-013", holder.get(key), key + " " + v))
    if gd.has("vrrp_skip_check_adv_addr"):
        ff.append(_f("OKA-015", gd.get("vrrp_skip_check_adv_addr"), "global_defs vrrp_skip_check_adv_addr"))
    for inst in insts:
        name = inst.label()
        peers = inst_peers(inst)
        src = inst.val("unicast_src_ip")
        if not peers:
            all_unicast = False
            ff.append(_f("OKA-010", inst, "vrrp_instance " + name + " uses multicast"))
            for vip, vn in inst_vips(inst):
                if is_public_ip(vip):
                    ff.append(_f("OKA-016", vn, "vrrp_instance " + name + " VIP " + vip))
        else:
            if not src:
                ff.append(_f("OKA-011", inst.get("unicast_peer"), "vrrp_instance " + name))
            pubs = [p for p in peers + ([src] if src else []) if is_public_ip(p)]
            if pubs:
                ff.append(_f("OKA-012", inst.get("unicast_peer"), "vrrp_instance " + name + ": " + ", ".join(pubs)))
            if src and src in peers:
                ff.append(_f("OKA-014", inst.get("unicast_src_ip"), "vrrp_instance " + name + ": " + src))
        if inst.has("skip_check_adv_addr"):
            ff.append(_f("OKA-015", inst.get("skip_check_adv_addr"), "vrrp_instance " + name))
    if all_unicast:
        ff.append(finding("OKA-130", evidence=str(len(insts)) + " instance(s) unicast-only", file=d.display))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — VRRP INSTANCE SANITY
# ═══════════════════════════════════════════════════════════════

def _track_names(blk: Optional[Node]) -> List[Tuple[str, Node]]:
    return [(v, n) for v, n in list_values(blk) if v not in ("weight",)]

def check_vrrp(d: Doc) -> _FF:
    ff: _FF = []
    insts = d.instances()
    if not insts:
        return ff
    gd = d.global_defs()
    if all(inst_version(d, i) == 2 for i in insts):
        ff.append(finding("OKA-020", evidence="vrrp_version " + (gd.val("vrrp_version") or "2 (default)"),
                          file=gd.file if gd.line else d.display, line=gd.line))
    scripts = d.scripts()
    tracked: Set[str] = set()
    vrids: Dict[Tuple[str, str], List[str]] = {}
    names: Dict[str, int] = {}
    vip_owner: Dict[str, List[str]] = {}
    all_tracked = True
    for sg in d.blocks("vrrp_sync_group"):
        for s, sn in _track_names(sg.get("track_script")):
            tracked.add(s)
            if s not in scripts:
                ff.append(_f("OKA-029", sn, "vrrp_sync_group " + sg.label() + " → " + s))
    for inst in insts:
        name = inst.label()
        names[name] = names.get(name, 0) + 1
        ver = inst_version(d, inst)
        vrid = inst.val("virtual_router_id")
        iface = inst.val("interface") or "?"
        if vrid == "51":
            ff.append(_f("OKA-021", inst.get("virtual_router_id"), "vrrp_instance " + name + " VRID 51"))
        if vrid:
            vrids.setdefault((iface, vrid), []).append(name)
        state = (inst.val("state") or "BACKUP").upper()
        prio_s = inst.val("priority")
        if prio_s is None:
            ff.append(_f("OKA-036", inst, "vrrp_instance " + name))
        else:
            p = to_num(prio_s)
            if p is None or p < 1 or p > 255 or (p == 255 and state != "MASTER"):
                ff.append(_f("OKA-023", inst.get("priority"), "vrrp_instance " + name + " priority " +
                             prio_s + " state " + state))
        for kw in ("nopreempt", "preempt_delay"):
            if inst.has(kw) and state == "MASTER":
                ff.append(_f("OKA-024", inst.get(kw), "vrrp_instance " + name + ": " + kw + " with state MASTER"))
        adv = to_num(inst.val("advert_int") or "1")
        if adv is not None:
            if adv > float(CONFIG.get("max_advert_int", 5)):
                ff.append(_f("OKA-025", inst.get("advert_int"), "vrrp_instance " + name + " advert_int " +
                             str(inst.val("advert_int"))))
            elif adv < 1 and ver == 2:
                ff.append(_f("OKA-026", inst.get("advert_int"), "vrrp_instance " + name + " advert_int " +
                             str(inst.val("advert_int")) + " with VRRPv2"))
        vips = inst_vips(inst)
        if not vips:
            ff.append(_f("OKA-027", inst, "vrrp_instance " + name))
        for v, _n in vips:
            vip_owner.setdefault(v, []).append(name)
        ts = _track_names(inst.get("track_script"))
        health = ts or inst.has("track_interface") or inst.has("track_process") or inst.has("track_file")
        if not health:
            all_tracked = False
            ff.append(_f("OKA-028", inst, "vrrp_instance " + name))
        for s, sn in ts:
            tracked.add(s)
            if s not in scripts:
                ff.append(_f("OKA-029", sn, "vrrp_instance " + name + " → " + s))
        for kw, lim_hi in (("garp_master_repeat", 10), ("garp_lower_prio_repeat", 10)):
            v = to_num(inst.val(kw))
            if v is not None and v > lim_hi:
                ff.append(_f("OKA-031", inst.get(kw), "vrrp_instance " + name + " " + kw + " " + str(inst.val(kw))))
        rf = to_num(inst.val("garp_master_refresh"))
        if rf is not None and 0 < rf < 10:
            ff.append(_f("OKA-031", inst.get("garp_master_refresh"), "vrrp_instance " + name +
                         " garp_master_refresh " + str(inst.val("garp_master_refresh"))))
        if inst.has("dont_track_primary"):
            ff.append(_f("OKA-032", inst.get("dont_track_primary"), "vrrp_instance " + name))
        if inst.has("accept"):
            ff.append(_f("OKA-037", inst.get("accept"), "vrrp_instance " + name))
    for kw in ("vrrp_garp_master_repeat", "vrrp_garp_lower_prio_repeat"):
        v = to_num(gd.val(kw))
        if v is not None and v > 10:
            ff.append(_f("OKA-031", gd.get(kw), "global_defs " + kw + " " + str(gd.val(kw))))
    gi = to_num(gd.val("vrrp_garp_interval"))
    if gi is not None and 0 < gi < 0.001:
        ff.append(_f("OKA-031", gd.get("vrrp_garp_interval"), "vrrp_garp_interval " + str(gd.val("vrrp_garp_interval"))))
    for (iface, vrid), ns in vrids.items():
        if len(ns) > 1:
            ff.append(finding("OKA-022", evidence="VRID " + vrid + " on " + iface + ": " + ", ".join(ns),
                              file=d.display))
    for n, c in names.items():
        if c > 1:
            ff.append(finding("OKA-034", evidence="vrrp_instance " + n + " ×" + str(c), file=d.display))
    for v, ns in vip_owner.items():
        if len(set(ns)) > 1:
            ff.append(finding("OKA-035", evidence=v + " in " + ", ".join(sorted(set(ns))), file=d.display))
    for sname, sn in scripts.items():
        if sname not in tracked:
            ff.append(_f("OKA-030", sn, "vrrp_script " + sname))
    if len(insts) > 1 and not d.blocks("vrrp_sync_group"):
        ff.append(finding("OKA-033", evidence=str(len(insts)) + " instances, no vrrp_sync_group", file=d.display))
    if all_tracked:
        ff.append(finding("OKA-132", evidence=str(len(insts)) + " instance(s) with health tracking", file=d.display))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — SCRIPTS
# ═══════════════════════════════════════════════════════════════

_NOTIFY_KW: Tuple[str, ...] = ("notify", "notify_master", "notify_backup", "notify_fault", "notify_stop",
                               "notify_deleted", "notify_master_rx_lower_pri", "notify_up", "notify_down")
_GLOBAL_SCRIPT_KW: Tuple[str, ...] = ("notify_fifo_script", "vrrp_notify_fifo_script", "lvs_notify_fifo_script",
                                      "startup_script", "shutdown_script")
_INTERPRETERS: Set[str] = {"sh", "bash", "dash", "zsh", "ksh", "python", "python3", "perl", "ruby", "env"}

class ScriptRef:
    __slots__ = ("cmd", "user", "node", "where")

    def __init__(self, cmd: str, user: Optional[str], node: Node, where: str) -> None:
        self.cmd = cmd
        self.user = user
        self.node = node
        self.where = where

def script_refs(d: Doc) -> List[ScriptRef]:
    refs: List[ScriptRef] = []
    for name, sb in d.scripts().items():
        sn = sb.get("script")
        if sn is not None and sn.args:
            un = sb.get("user")
            refs.append(ScriptRef(" ".join(sn.args), un.args[0] if un and un.args else None, sn,
                                  "vrrp_script " + name))
    holders: List[Tuple[Node, str]] = [(i, "vrrp_instance " + i.label()) for i in d.instances()]
    holders += [(g, "vrrp_sync_group " + g.label()) for g in d.blocks("vrrp_sync_group")]
    for vs in d.virtual_servers():
        vsl = "virtual_server " + " ".join(vs.args)
        holders.append((vs, vsl))
        for rs in vs.all("real_server"):
            rsl = vsl + " / real_server " + " ".join(rs.args)
            holders.append((rs, rsl))
            for mc in rs.all("MISC_CHECK"):
                mp = mc.get("misc_path")
                if mp is not None and mp.args:
                    un = mc.get("user")
                    refs.append(ScriptRef(mp.args[0], un.args[0] if un and un.args else None, mp,
                                          rsl + " MISC_CHECK"))
    for h, label in holders:
        for kw in _NOTIFY_KW:
            for n in h.all(kw):
                if n.args:
                    refs.append(ScriptRef(n.args[0], n.args[1] if len(n.args) > 1 else None, n, label + " " + kw))
    gd = d.global_defs()
    for kw in _GLOBAL_SCRIPT_KW:
        for n in gd.all(kw):
            if n.args:
                refs.append(ScriptRef(n.args[0], n.args[1] if len(n.args) > 1 else None, n, "global_defs " + kw))
    return refs

def split_cmd(cmd: str) -> List[str]:
    try:
        return shlex.split(cmd)
    except ValueError:
        return cmd.split()

def script_paths(cmd: str) -> List[str]:
    """Executable plus, for interpreters, the script file argument."""
    argv = split_cmd(cmd)
    if not argv:
        return []
    out = [argv[0]]
    if os.path.basename(argv[0]) in _INTERPRETERS:
        for a in argv[1:]:
            if a.startswith("-"):
                if a in ("-c", "-e"):
                    break
                continue
            if "/" in a or a.endswith((".sh", ".py", ".pl")):
                out.append(a)
            break
    return out

def _check_script_file(d: Doc, path: str, ref: ScriptRef) -> _FF:
    ff: _FF = []
    ctx = d.ctx
    ev = ref.where + ": " + path
    if not path.startswith("/"):
        ff.append(_f("OKA-042", ref.node, ev))
        return ff
    if in_temp_dir(path):
        ff.append(_f("OKA-043", ref.node, ev))
    if not CONFIG.get("check_scripts", True):
        return ff
    real = ctx.real(path)
    if real.is_symlink():
        try:
            tgt = os.readlink(real)
        except OSError:
            tgt = ""
        treal = ctx.real(tgt, real.parent) if tgt else real
        if tgt and (in_temp_dir(tgt) or is_world_writable(treal) or (path_exists(treal) and
                                                                    writable_parent(treal, ctx))):
            ff.append(_f("OKA-055", ref.node, ev + " → " + tgt))
    if not path_exists(real):
        ff.append(_f("OKA-047", ref.node, ev + " (not present in audited tree)"))
        return ff
    if not CONFIG.get("check_perms", True):
        return ff
    if is_world_writable(real):
        ff.append(_f("OKA-044", ref.node, ev + " mode " + mode_str(real)))
    else:
        fo = foreign_owner(real, ctx)
        if is_group_writable(real) or fo is not None:
            ff.append(_f("OKA-045", ref.node, ev + " mode " + mode_str(real) +
                         ("" if fo is None else " owner uid " + str(fo))))
    if not in_temp_dir(path):
        wp = writable_parent(real, ctx)
        if wp:
            ff.append(_f("OKA-046", ref.node, ev + " — " + wp))
    return ff

def check_scripts(d: Doc) -> _FF:
    ff: _FF = []
    gd = d.global_defs()
    refs = script_refs(d)
    su_node = gd.get("script_user")
    su = su_node.args[0] if su_node is not None and su_node.args else None
    sec = gd.has("enable_script_security")
    # misplaced keywords
    for n in d.root.children + [c for i in d.instances() for c in i.children]:
        if n.name in ("script_user", "enable_script_security"):
            ff.append(_f("OKA-087", n, n.name + " outside global_defs"))
    if su:
        pw = d.ctx.passwd()
        if pw is not None and su not in pw:
            ff.append(_f("OKA-051", su_node, "script_user " + su))
    if refs:
        if su is None:
            ff.append(finding("OKA-040", evidence=str(len(refs)) + " script(s), no script_user in global_defs",
                              file=gd.file if gd.line else d.display, line=gd.line))
        elif su == "root" or su == "0":
            ff.append(_f("OKA-040", su_node, "script_user " + su))
        if not sec:
            ff.append(finding("OKA-041", evidence=str(len(refs)) + " script(s) without enable_script_security",
                              file=gd.file if gd.line else d.display, line=gd.line))
        elif su and su not in ("root", "0"):
            ff.append(finding("OKA-131", evidence="script_user " + su + ", enable_script_security", file=d.display))
    for ref in refs:
        cmd = ref.cmd.strip()
        if not cmd:
            continue
        if ref.user in ("root", "0"):
            ff.append(_f("OKA-050", ref.node, ref.where + " runs as " + ref.user))
        if _INTERP_C_RE.search(cmd):
            ff.append(_f("OKA-056", ref.node, ref.where + ": " + cmd[:70]))
        elif _SHELL_META_RE.search(cmd):
            ff.append(_f("OKA-048", ref.node, ref.where + ": " + cmd[:70]))
        if _SUDO_RE.search(" " + cmd):
            ff.append(_f("OKA-052", ref.node, ref.where + ": " + cmd[:70]))
        if _HTTP_RE.search(cmd):
            ff.append(_f("OKA-053", ref.node, ref.where + ": " + cmd[:70]))
        for p in script_paths(cmd):
            ff.extend(_check_script_file(d, p, ref))
    for name, sb in d.scripts().items():
        missing = [k for k in ("timeout", "fall", "rise") if not sb.has(k)]
        if len(missing) >= 2:
            ff.append(_f("OKA-049", sb, "vrrp_script " + name + " missing " + ", ".join(missing)))
    for kw in ("notify_fifo", "vrrp_notify_fifo", "lvs_notify_fifo"):
        n = gd.get(kw)
        if n is not None and n.args:
            p = n.args[0]
            parent_w = False
            if not in_temp_dir(p) and CONFIG.get("check_perms", True):
                rp = d.ctx.real(p)
                parent_w = path_exists(rp.parent) and bool(writable_parent(rp, d.ctx))
            if in_temp_dir(p) or parent_w:
                ff.append(_f("OKA-054", n, kw + " " + p))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — LVS virtual_server
# ═══════════════════════════════════════════════════════════════

_CHECKERS: Tuple[str, ...] = ("HTTP_GET", "SSL_GET", "TCP_CHECK", "SMTP_CHECK", "DNS_CHECK", "MISC_CHECK",
                              "BFD_CHECK", "UDP_CHECK", "PING_CHECK", "FILE_CHECK")

def _int(v: Optional[str]) -> Optional[int]:
    try:
        return int(str(v))
    except (TypeError, ValueError):
        return None

def check_lvs(d: Doc) -> _FF:
    ff: _FF = []
    gd = d.global_defs()
    for kw in ("lvs_sync_daemon", "lvs_sync_daemon_interface"):
        if gd.has(kw):
            ff.append(_f("OKA-070", gd.get(kw), kw + " " + " ".join(gd.get(kw).args)))  # type: ignore[union-attr]
    has_ssl_block = bool(d.blocks("SSL"))
    max_ct = float(CONFIG.get("max_connect_timeout", 10))
    for vs in d.virtual_servers():
        label = "virtual_server " + " ".join(vs.args)
        vport = _int(vs.args[1]) if len(vs.args) > 1 and vs.args[0] not in ("fwmark", "group") else None
        if vs.args and vs.args[0] in ("0.0.0.0", "::", "[::]"):
            ff.append(_f("OKA-069", vs, label))
        kind = (vs.val("lb_kind") or vs.val("lvs_method") or "").upper()
        if kind == "TUN":
            ff.append(_f("OKA-060", vs.get("lb_kind") or vs.get("lvs_method"), label + " lb_kind TUN"))
        if not kind or not vs.has("protocol"):
            miss = [k for k, ok_ in (("lb_kind", bool(kind)), ("protocol", vs.has("protocol"))) if not ok_]
            ff.append(_f("OKA-068", vs, label + " missing " + ", ".join(miss)))
        pt = to_num(vs.val("persistence_timeout"))
        if pt is not None and pt > 3600:
            ff.append(_f("OKA-061", vs.get("persistence_timeout"), label + " persistence_timeout " +
                         str(vs.val("persistence_timeout"))))
        dl = to_num(vs.val("delay_loop"))
        if dl is not None and dl > 60:
            ff.append(_f("OKA-067", vs.get("delay_loop"), label + " delay_loop " + str(vs.val("delay_loop"))))
        algo = (vs.val("lb_algo") or vs.val("lvs_sched") or "").lower()
        for rs in vs.all("real_server"):
            rl = label + " / real_server " + " ".join(rs.args)
            rport = _int(rs.args[1]) if len(rs.args) > 1 else vport
            checks = [c for c in rs.children if c.name in _CHECKERS]
            if not checks:
                ff.append(_f("OKA-062", rs, rl))
            if algo in _WEIGHTED_ALGOS and not rs.has("weight"):
                ff.append(_f("OKA-071", rs, rl + " (" + algo + ")"))
            for c in checks:
                cport = _int(c.val("connect_port")) or rport
                if c.name == "HTTP_GET" and cport in _TLS_PORTS:
                    ff.append(_f("OKA-063", c, rl + " HTTP_GET on port " + str(cport)))
                if c.name == "SSL_GET" and not has_ssl_block:
                    ff.append(_f("OKA-064", c, rl + " SSL_GET without SSL { ca … }"))
                ct = to_num(c.val("connect_timeout") or rs.val("connect_timeout") or vs.val("connect_timeout"))
                if ct is not None and ct > max_ct:
                    ff.append(_f("OKA-065", c, rl + " " + c.name + " connect_timeout " + str(int(ct))))
                if c.name in ("HTTP_GET", "SSL_GET"):
                    urls = c.all("url")
                    if not urls or any(not (u.has("status_code") or u.has("digest")) for u in urls):
                        ff.append(_f("OKA-066", c, rl + " " + c.name))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — global_defs & MANAGEMENT INTERFACES
# ═══════════════════════════════════════════════════════════════

def check_global(d: Doc) -> _FF:
    ff: _FF = []
    gd = d.global_defs()
    gfile = gd.file if gd.line else d.display
    insts = d.instances()
    rid = gd.val("router_id")
    if rid is None or rid.upper() in ("LVS_DEVEL", "LVS_DEVEL1", "LVS_DEVEL2", ""):
        ff.append(finding("OKA-080", evidence="router_id " + (rid or "<missing>"), file=gfile, line=gd.line))
    emails = [v for v, _n in list_values(gd.get("notification_email")) if "@" in v]
    smtp = gd.val("smtp_server")
    if emails:
        ff.append(_f("OKA-082", gd.get("notification_email"), str(len(emails)) + " address(es): " +
                     ", ".join(e.split("@")[0][:2] + "…@" + e.split("@")[-1] for e in emails[:3])))
    if smtp:
        host = smtp.strip("[]")
        ipo = ip_obj(host)
        if not (host in ("localhost",) or (ipo is not None and ipo.is_loopback)):
            ff.append(_f("OKA-081", gd.get("smtp_server"), "smtp_server " + smtp))
    alert_nodes = [n for n in [gd.get("smtp_alert")] + [i.get("smtp_alert") for i in insts] if n is not None]
    if alert_nodes and not smtp:
        ff.append(_f("OKA-083", alert_nodes[0], "smtp_alert without smtp_server"))
    if insts:
        strict = gd.has("vrrp_strict") or any(i.has("strict_mode") for i in insts)
        if not strict:
            ff.append(finding("OKA-084", evidence="vrrp_strict absent", file=gfile, line=gd.line))
        else:
            bad = [i.label() for i in insts if i.has("authentication") or inst_peers(i)]
            if bad:
                ff.append(finding("OKA-086", evidence="vrrp_strict + unicast/auth in " + ", ".join(bad),
                                  file=gfile, line=gd.line))
    if gd.has("dynamic_interfaces"):
        ff.append(_f("OKA-085", gd.get("dynamic_interfaces"), "dynamic_interfaces"))
    snmp = [c for c in gd.children if c.name.startswith("enable_snmp")]
    for c in snmp:
        ff.append(_f("OKA-090", c, c.name))
    sock = gd.val("snmp_socket")
    if sock and re.match(r"^(tcp6?|udp6?):", sock, re.I):
        ff.append(_f("OKA-091", gd.get("snmp_socket"), "snmp_socket " + sock))
    if gd.has("enable_dbus"):
        ff.append(_f("OKA-092", gd.get("enable_dbus"), "enable_dbus"))
    if gd.has("enable_traps"):
        ff.append(_f("OKA-093", gd.get("enable_traps"), "enable_traps"))
    for kw in ("state_dump_file", "stats_file", "data_file", "json_file", "tmp_config_directory"):
        v = gd.val(kw)
        if v and in_temp_dir(v):
            ff.append(_f("OKA-094", gd.get(kw), kw + " " + v))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — FILE PERMISSIONS & HYGIENE
# ═══════════════════════════════════════════════════════════════

def check_perms(d: Doc) -> _FF:
    ff: _FF = []
    if not CONFIG.get("check_perms", True):
        return ff
    ctx = d.ctx
    for p in d.files:
        disp = ctx.display(p)
        text = d.texts.get(disp, "")
        secret = bool(re.search(r"^\s*auth_pass\s+\S", text, re.M))
        if p.is_symlink():
            try:
                tgt = os.readlink(p)
            except OSError:
                tgt = "?"
            ff.append(finding("OKA-116", evidence=disp + " → " + tgt, file=disp))
        if is_world_writable(p):
            ff.append(finding("OKA-111", evidence=disp + " mode " + mode_str(p), file=disp))
        else:
            fo = foreign_owner(p, ctx)
            if is_group_writable(p) or fo is not None:
                ff.append(finding("OKA-112", evidence=disp + " mode " + mode_str(p) +
                                  ("" if fo is None else " owner uid " + str(fo)), file=disp))
        if secret and is_world_readable(p):
            ff.append(finding("OKA-110", evidence=disp + " mode " + mode_str(p), file=disp))
    wp = writable_parent(d.main, ctx)
    if wp:
        ff.append(finding("OKA-113", evidence=wp, file=d.display))
    return ff

def check_hygiene(d: Doc) -> _FF:
    ff: _FF = []
    for disp, no, msg in d.brace_errors:
        ff.append(finding("OKA-121", evidence=msg, file=disp, line=no))
    for rid, ev, disp, no in d.include_issues:
        ff.append(finding(rid, evidence=ev, file=disp, line=no))

    def scan(children: List[Node], known: Set[str], where: str) -> None:
        for c in children:
            if c.name in _DEPRECATED and c.name not in _DEPRECATED_SOFT:
                ff.append(_f("OKA-123", c, where + ": " + c.name + " → " + _DEPRECATED[c.name]))
                continue
            if c.name in known or c.name in _DEPRECATED:
                continue
            m = difflib.get_close_matches(c.name, list(known), n=1, cutoff=0.8)
            if m:
                ff.append(_f("OKA-122", c, where + ": '" + c.name + "' — did you mean '" + m[0] + "'?"))

    scan(d.root.children, _KW_TOP, "top level")
    for g in d.blocks("global_defs"):
        scan(g.children, _KW_GLOBAL, "global_defs")
    for i in d.instances():
        scan(i.children, _KW_INSTANCE, "vrrp_instance " + i.label())
    for s in d.blocks("vrrp_script"):
        scan(s.children, _KW_SCRIPT, "vrrp_script " + s.label())
    for vs in d.virtual_servers():
        scan(vs.children, _KW_VS, "virtual_server")
        for rs in vs.all("real_server"):
            scan(rs.children, _KW_RS, "real_server")
    return ff

def doc_summary(d: Doc) -> Dict[str, Any]:
    insts = d.instances()
    gd = d.global_defs()
    auths = sorted({(i.get("authentication").val("auth_type") or "?").upper()  # type: ignore[union-attr]
                    for i in insts if i.has("authentication")})
    uni = sum(1 for i in insts if inst_peers(i))
    return {
        "role": "keepalived " + ("VRRP+LVS" if insts and d.virtual_servers() else
                                 "LVS" if d.virtual_servers() else "VRRP"),
        "files": len(d.files),
        "router_id": gd.val("router_id") or "-",
        "vrrp_version": d.vrrp_version(),
        "instances": len(insts),
        "transport": (str(uni) + " unicast / " + str(len(insts) - uni) + " multicast") if insts else "-",
        "auth": ", ".join(auths) if auths else "none",
        "script_user": gd.val("script_user") or "<root>",
        "script_security": "on" if gd.has("enable_script_security") else "off",
        "vrrp_scripts": len(d.scripts()),
        "virtual_servers": len(d.virtual_servers()),
        "snmp": "on" if any(c.name.startswith("enable_snmp") for c in gd.children) else "off",
    }
