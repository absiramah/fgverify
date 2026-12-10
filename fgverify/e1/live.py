"""Live-traffic check (Section V-A): real packets, policy IDs read from traffic logs.

1. :func:`sample_live_flows` draws flows whose source is a test host's own
   address (hosts cannot send from addresses they do not own) and recomputes the
   model decision for each.
2. ``fgverify live-send`` (see :func:`send_flows`) runs on the test host and
   opens each flow with ordinary sockets: TCP connect, UDP datagram, ICMP echo.
3. :func:`parse_traffic_log` reads a FortiGate forward-traffic log export
   (``key=value`` lines) and :func:`compare_live` matches entries to flows by
   (srcip, srcport, dstip, dstport, proto).

Enable logging on every policy and on the implicit deny before sending.
"""
from __future__ import annotations

import csv
import random
import re
import socket
import sys
import subprocess
from typing import Dict, List

from ..model import PROTO_ICMP, PROTO_TCP, PROTO_UDP, Policy, decode_service, service_code
from ..stats import clopper_pearson


def _ipint(s: str) -> int:
    a = [int(x) for x in s.split(".")]
    return (a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]


def _ipstr(x: int) -> str:
    return ".".join(str((x >> s) & 255) for s in (24, 16, 8, 0))


def sample_live_flows(policy: Policy, hosts: Dict[str, str], n: int = 300, seed: int = 11) -> List[dict]:
    """``hosts`` maps ingress interface name -> source IP of the test host there."""
    rng = random.Random(seed)
    flows = []
    rules = [r for r in policy.rules if r.inner]
    tries = 0
    while len(flows) < n and tries < 50 * n:
        tries += 1
        ifname = rng.choice(list(hosts))
        src = _ipint(hosts[ifname])
        r = rng.choice(rules)
        b = rng.choice(r.inner)
        dst = rng.randint(*b[3])
        proto = rng.choice([PROTO_TCP, PROTO_UDP, PROTO_ICMP])
        if proto == PROTO_ICMP:
            v = service_code(PROTO_ICMP, 8 * 256)   # echo request
        else:
            lo, hi = b[4]
            p_lo, p_hi = max(lo, service_code(proto, 1)), min(hi, service_code(proto, 65535))
            v = rng.randint(p_lo, p_hi) if p_lo <= p_hi else service_code(proto, rng.randint(1, 65535))
        egress = policy.route(dst)
        if egress is None or egress not in policy.interfaces or ifname not in policy.interfaces:
            continue
        if egress == ifname:
            continue   # stays on its own segment: never crosses the firewall, never logged
        flow = [policy.interfaces.index(ifname), policy.interfaces.index(egress), src, dst, v]
        decision, pid, certain = policy.decide(flow)
        pr, q = decode_service(v)
        flows.append({"flow_id": len(flows), "srcintf": ifname, "src": _ipstr(src), "dst": _ipstr(dst),
                      "protocol": pr, "dport": q if pr != PROTO_ICMP else 0,
                      "sport": 50000 + len(flows), "model_decision": decision,
                      "model_policy": pid or "0", "certain": certain})
    return flows


def send_flows(flows: List[dict], src_ip: str, timeout: float = 1.0) -> int:
    """Send each flow whose source is ``src_ip`` from this host."""
    sent = 0
    for f in flows:
        if f["src"] != src_ip:
            continue
        proto = int(f["protocol"])
        try:
            if proto == PROTO_TCP:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(timeout)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((src_ip, int(f["sport"])))
                try:
                    s.connect((f["dst"], int(f["dport"])))
                except OSError:
                    pass
                s.close()
            elif proto == PROTO_UDP:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.bind((src_ip, int(f["sport"])))
                s.sendto(b"fgverify", (f["dst"], int(f["dport"])))
                s.close()
            else:
                cmd = (["ping", "-n", "1", "-w", "1000", "-S", src_ip, f["dst"]] if sys.platform.startswith("win")
                       else ["ping", "-c", "1", "-W", "1", "-I", src_ip, f["dst"]])
                subprocess.run(cmd,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            sent += 1
        except OSError as exc:
            print(f"flow {f['flow_id']}: {exc}")
    return sent


_KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')


def parse_traffic_log(text: str) -> List[Dict[str, str]]:
    out = []
    for line in text.splitlines():
        rec = {m.group(1): (m.group(3) if m.group(3) is not None else m.group(2)) for m in _KV.finditer(line)}
        if "srcip" in rec and "dstip" in rec:
            out.append(rec)
    return out


def compare_live(flows: List[Dict[str, str]], log: List[Dict[str, str]]) -> dict:
    idx = {}
    for e in log:
        proto = e.get("proto", "")
        key = (e.get("srcip"), e.get("srcport", "0") if proto != "1" else "0", e.get("dstip"),
               e.get("dstport", "0") if proto != "1" else "0", proto)
        idx.setdefault(key, e)
    rows = []
    for f in flows:
        proto = str(f["protocol"])
        key = (f["src"], str(f["sport"]) if proto != "1" else "0", f["dst"], str(f["dport"]) if proto != "1" else "0", proto)
        e = idx.get(key)
        if e is None:
            continue
        rows.append(dict(f, log_policy=e.get("policyid", ""), log_action=e.get("action", ""),
                         agree=str(e.get("policyid", "")) == str(f["model_policy"])))
    sel = [r for r in rows if str(r["certain"]) == "True"]
    k = sum(r["agree"] for r in sel)
    names = {"6": "tcp", "17": "udp", "1": "icmp"}
    by_proto = {}
    for name in ("tcp", "udp", "icmp"):
        sent = [f for f in flows if names.get(str(f["protocol"])) == name]
        got = [r for r in sel if names.get(str(r["protocol"])) == name]
        by_proto[name] = {"sent": len(sent), "logged_certain": len(got), "agree": sum(r["agree"] for r in got)}
    return {"flows": len(flows), "matched_in_log": len(rows), "certain": len(sel), "agree": k,
            "ci95": clopper_pearson(k, len(sel)), "by_protocol": by_proto, "rows": rows}


def write_flows(flows: List[dict], path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(flows[0].keys()))
        w.writeheader()
        w.writerows(flows)
