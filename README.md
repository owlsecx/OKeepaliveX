<h1 align="center">🦉 OKeepaliveX</h1>

<p align="center"><b>keepalived (VRRP / LVS) Configuration Auditor</b><br/>
VRRP auth · unicast/multicast · scripts · LVS checks · global_defs · SNMP/DBus · systemd · file permissions</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OKeepaliveX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Audit only hosts and configurations you own or are
> explicitly permitted to assess. OKeepaliveX is strictly **read-only**.

## 📌 Overview

OKeepaliveX audits **keepalived** configurations (`keepalived.conf` and its
includes) for the mistakes that break VRRP failover security and LVS health
checking. It reviews **VRRP authentication** and unicast/multicast transport,
**notify / track scripts** (and the files they run), **LVS** virtual- and
real-server **health checks**, **global_defs** (SNMP, DBus, script security),
the **systemd** unit, drop-ins and sysconfig, and **file permissions /
ownership**. Findings are severity-graded with **CWE** and **MITRE ATT&CK**
context, rolled into a letter score, and can be exported to **HTML / TXT / MD / JSON /
CSV / SARIF**. It also ships **hardening templates** and a rule explainer.

## 💭 Why I built this

A keepalived cluster is only as safe as its config: an instance with no
`authentication` on a shared segment is a VIP hijack waiting to happen, a
`PASS` auth leaks the password on the wire, a notify script in `/tmp` is a root
code-exec path, and the systemd unit often runs with far more than it needs. I
wanted one read-only auditor that parses the real keepalived grammar, knows the
VRRP/LVS footguns, checks the scripts and the unit, and emits a graded SARIF
report.

## ✨ Features

- **VRRP** — missing/weak authentication, clear-text `PASS`, multicast exposure, priority/vrid review
- **Scripts** — notify/track/MISC_CHECK command and file review, `script_security`, interpreters, temp dirs
- **LVS** — virtual/real-server health-check and algorithm review
- **global_defs** — SNMP/DBus exposure, logging, script user
- **systemd** — unit, drop-ins and sysconfig hardening review
- **Permissions** — config file mode / ownership / writable parents
- **Output** — letter grade, hardening templates, rule explainer, HTML/TXT/MD/JSON/CSV/SARIF, `--fail-on`
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any keepalived setting is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OKeepaliveX.git
cd OKeepaliveX
pip install .           # installs the `OKeepaliveX` command
# or: python3 -m okeepalivex
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OKeepaliveX -c /etc/keepalived/keepalived.conf       # audit one config
OKeepaliveX --scan                                   # audit standard locations on this host
OKeepaliveX -r ./collected --scan                    # audit an offline collected tree
OKeepaliveX -c keepalived.conf --sarif -o out.sarif
OKeepaliveX --template conf                          # hardened config template
OKeepaliveX --list-rules
OKeepaliveX --explain OKA-002
OKeepaliveX --demo                                   # built-in self-test
OKeepaliveX                                           # interactive console
OKeepaliveX --root ./image -o report.html            # the file name decides the format
OKeepaliveX --root ./image --accept accepted.json    # known exceptions, see below
OKeepaliveX --root ./image --baseline old.json       # new and resolved findings
OKeepaliveX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a keepalived configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OKA-010", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`okeepalivex/`): `identity`, `colours`, `ui`, `config`,
`severity`, `rules_catalog`, `patterns`, `ctx_helpers`, `parser`, `checks`,
`systemd`, `grade`, `audit`, `render`, `exporters`, `save_export`, `demo`,
`templates`, `interactive`, `menu`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OKeepaliveX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
