"""Ask a FortiGate which policy matches each probe (Section V-A).

Two routes, both recording the raw answer of the device:

* REST API: ``GET /api/v2/monitor/firewall/policy-lookup`` with an API token
  (read-only REST API administrator, restricted with trusted hosts).
* CLI: a command file of ``diagnose firewall iprope lookup ...`` lines to paste
  into an SSH session, and a parser for the saved session output.

Results are appended to a JSON-lines file, one line per probe, so an
interrupted run resumes where it stopped.  Run ``--pilot`` first (about 100
probes) and inspect the raw answers: field names can differ between FortiOS
releases, and :func:`extract_policy_id` must find the matched ID.
"""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, Iterable, List, Optional

PROTO_PARAM = {"1": "icmp", "6": "tcp", "17": "udp", "132": "sctp"}


def extract_policy_id(answer: dict) -> Optional[str]:
    """Find the matched policy ID in a policy-lookup answer.

    '0' is returned only when the device itself reports policy 0 (no policy matched, so the
    implicit deny applies).  A failed query (HTTP or network error, ``success: false``, or an
    answer without a policy field) returns None and is counted as *missing*, never as a deny.
    """
    if not isinstance(answer, dict) or "http_error" in answer or "network_error" in answer:
        return None
    if answer.get("status") not in (None, "success"):
        return None
    res = answer.get("results", answer)
    if isinstance(res, list):
        res = res[0] if res else {}
    if not isinstance(res, dict) or res.get("success") is False:
        return None
    for key in ("policy_id", "policyid", "policy-id"):
        if key in res and res[key] not in (None, ""):
            return str(res[key])
    return None


class RestLookup:
    def __init__(self, host: str, token: str, vdom: str = "root", verify: bool = True,
                 cafile: Optional[str] = None, timeout: float = 15.0, delay: float = 0.05):
        self.base = host if host.startswith("https://") else f"https://{host}"
        self.token = token
        self.vdom = vdom
        self.timeout = timeout
        self.delay = delay
        if verify:
            self.ctx = ssl.create_default_context(cafile=cafile)
        else:
            self.ctx = ssl._create_unverified_context()  # lab device with self-signed certificate

    def query(self, probe: Dict[str, str]) -> dict:
        proto = probe["protocol"]
        params = {"vdom": self.vdom, "srcintf": probe["srcintf"], "sourceip": probe["src"],
                  "dest": probe["dst"], "protocol": PROTO_PARAM.get(proto, proto)}
        if proto == "1":
            params["icmptype"] = probe["icmptype"]
            params["icmpcode"] = probe["icmpcode"]
        else:
            params["sourceport"] = probe["sport"]
            params["destport"] = probe["dport"]
        url = f"{self.base}/api/v2/monitor/firewall/policy-lookup?{urllib.parse.urlencode(params)}"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self.token}"})
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                    return json.loads(r.read().decode())
            except urllib.error.HTTPError as e:
                if e.code in (429, 503) and attempt < 2:
                    time.sleep(2 ** attempt)
                    continue
                return {"http_error": e.code, "body": e.read().decode(errors="replace")[:500]}
            except (urllib.error.URLError, TimeoutError) as e:
                if attempt < 2:
                    time.sleep(2 ** attempt)
                    continue
                return {"network_error": str(e)}
        return {"network_error": "retries exhausted"}

    def run(self, probes: List[Dict[str, str]], out_path: str, platform: str, limit: Optional[int] = None) -> int:
        done = set()
        try:
            with open(out_path, encoding="utf-8") as fh:
                for line in fh:
                    rec = json.loads(line)
                    if rec.get("platform") == platform and rec.get("policy_id") is not None:
                        done.add(rec["probe_id"])
        except FileNotFoundError:
            pass
        n = 0
        with open(out_path, "a", encoding="utf-8") as fh:
            for p in probes:
                if limit is not None and n >= limit:
                    break
                if int(p["probe_id"]) in done:
                    continue
                ans = self.query(p)
                rec = {"platform": platform, "probe_id": int(p["probe_id"]), "time": time.time(),
                       "policy_id": extract_policy_id(ans), "raw": ans}
                fh.write(json.dumps(rec) + "\n")
                fh.flush()
                n += 1
                time.sleep(self.delay)
        return n


# --------------------------------------------------------------------------- CLI route
def cli_commands(probes: Iterable[Dict[str, str]]) -> List[str]:
    """One ``diagnose firewall iprope lookup`` line per TCP/UDP/SCTP probe.

    ICMP probes are left to the REST route (the CLI syntax for ICMP differs).
    """
    out = []
    for p in probes:
        if p["protocol"] == "1":
            continue
        out.append(f"diagnose firewall iprope lookup {p['src']} {p['sport']} {p['dst']} {p['dport']} "
                   f"{PROTO_PARAM.get(p['protocol'], p['protocol'])} {p['srcintf']}")
    return out


_LINE = re.compile(r"<src \[(?P<src>[\d.]+)-(?P<sport>\d+)\] dst \[(?P<dst>[\d.]+)-(?P<dport>\d+)\] "
                   r"proto (?P<proto>\w+) dev (?P<dev>[\w.\-]+)>\s*matches policy id: (?P<pid>\d+)")
_NEW = re.compile(r"firewall policy id:\s*(?P<pid>\d+)")


def parse_cli_output(text: str, probes: List[Dict[str, str]], platform: str) -> List[dict]:
    """Match saved CLI output to probes by (src, sport, dst, dport, proto, dev)."""
    key = {}
    for p in probes:
        if p["protocol"] == "1":
            continue
        key[(p["src"], p["sport"], p["dst"], p["dport"], PROTO_PARAM.get(p["protocol"]), p["srcintf"])] = int(p["probe_id"])
    recs = []
    for m in _LINE.finditer(text):
        k = (m["src"], m["sport"], m["dst"], m["dport"], m["proto"].lower(), m["dev"])
        if k in key:
            recs.append({"platform": platform, "probe_id": key[k], "policy_id": m["pid"], "raw": m.group(0)})
    if not recs and _NEW.search(text):
        raise ValueError("output uses the newer multi-line format; use the REST route or extend the parser")
    return recs
