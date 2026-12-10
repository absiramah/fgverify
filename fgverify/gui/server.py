"""Local web interface of fgverify.

Started with ``fgverify gui`` (or run.bat / start_gui.bat).  It listens on
127.0.0.1 only; state-changing requests must carry the X-FGV header, which a
page from another site cannot send without a CORS preflight that this server
never answers, so other web pages cannot drive it.

Data live in a workspace folder:

    workspace/datasets/<id>/  config.conf  meta.json  [truth.json]  [results.json]
    workspace/e1/<platform>/  probes.csv  answers.jsonl  e1_<platform>_summary.json ...
    workspace/live/           flows.csv  traffic_log.txt  live_summary.json
    workspace/e2/<run>/       e2_runs.csv  table2.md  fig2_*.png|pdf ...
"""
from __future__ import annotations

import base64
import csv
import html
import io
import json
import mimetypes
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback
import uuid
import webbrowser
from collections import OrderedDict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional
from urllib.parse import parse_qs, quote, urlparse

from .. import __version__
from ..boxes import (BoxLimitExceeded, box_intersect, boxes_overlap, bbox, is_subset,
                     sets_overlap, subtract_many)
from ..model import ADDR_MAX, decode_service, service_code
from .worker import clean

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
PKG_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 132: "SCTP"}
PROTO_NUM = {"tcp": 6, "udp": 17, "icmp": 1, "sctp": 132}
DEFAULT_SETTINGS = {"limit": 100_000, "ap_limit": 2_000_000, "timeout": 3600}


class ApiError(Exception):
    def __init__(self, msg: str, status: int = 400, **extra):
        super().__init__(msg)
        self.status, self.extra = status, extra


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _safe(s: str, what="name") -> str:
    s = (s or "").strip()
    if not SAFE_ID.match(s):
        raise ApiError(f"{what} غير صالح: استخدم حروفاً لاتينية وأرقاماً و . _ - فقط")
    return s


def _slug(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.")[:40] or "data"
    return f"{s}-{uuid.uuid4().hex[:6]}"


def _read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def _jload(path: str, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _jsave(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(clean(obj), fh, ensure_ascii=False, indent=1)


# ----------------------------------------------------------------- readable text
def ip_str(x: int) -> str:
    return ".".join(str((x >> s) & 255) for s in (24, 16, 8, 0))


def ip_int(s: str) -> int:
    parts = [int(p) for p in s.strip().split(".")]
    if len(parts) != 4 or any(not 0 <= p <= 255 for p in parts):
        raise ApiError(f"عنوان IPv4 غير صالح: {s}")
    return sum(p << sh for p, sh in zip(parts, (24, 16, 8, 0)))


def addr_text(lo: int, hi: int) -> str:
    if lo == 0 and hi == ADDR_MAX:
        return "any"
    if lo == hi:
        return ip_str(lo)
    size = hi - lo + 1
    if size & (size - 1) == 0 and lo % size == 0:
        return f"{ip_str(lo)}/{32 - size.bit_length() + 1}"
    return f"{ip_str(lo)} – {ip_str(hi)}"


def svc_text(lo: int, hi: int) -> str:
    p_lo, q_lo = decode_service(lo)
    p_hi, q_hi = decode_service(hi)
    if p_lo == 0 and p_hi >= 255 and q_lo == 0 and q_hi == 65535:
        return "ALL"
    if p_lo == p_hi:
        name = PROTO.get(p_lo, f"proto {p_lo}")
        if p_lo == 1:
            t1, c1, t2, c2 = q_lo // 256, q_lo % 256, q_hi // 256, q_hi % 256
            if q_lo == 0 and q_hi == 65535:
                return "ICMP (all)"
            if t1 == t2:
                return f"ICMP type {t1}" + ("" if (c1, c2) == (0, 255) else f" code {c1}" + (f"–{c2}" if c2 != c1 else ""))
            return f"ICMP types {t1}–{t2}"
        if q_lo == 0 and q_hi == 65535:
            return f"{name} (all ports)"
        return f"{name} {q_lo}" + (f"–{q_hi}" if q_hi != q_lo else "")
    return f"{PROTO.get(p_lo, p_lo)}:{q_lo} … {PROTO.get(p_hi, p_hi)}:{q_hi}"


def ifs_text(P, lo: int, hi: int) -> str:
    if lo == 0 and hi == len(P.interfaces) - 1 and len(P.interfaces) > 1:
        return "any"
    return ", ".join(P.interfaces[i] for i in range(lo, hi + 1))


def box_text(P, b) -> dict:
    return {"srcintf": ifs_text(P, *b[0]), "dstintf": ifs_text(P, *b[1]), "src": addr_text(*b[2]),
            "dst": addr_text(*b[3]), "service": svc_text(*b[4])}


def flow_text(P, p) -> dict:
    proto, q = decode_service(p[4])
    if proto == 1:
        svc = f"ICMP type {q // 256} code {q % 256}"
    elif proto in (6, 17, 132):
        svc = f"{PROTO[proto]} port {q}"
    else:
        svc = f"protocol {proto}"
    return {"srcintf": P.interfaces[p[0]], "dstintf": P.interfaces[p[1]], "src": ip_str(p[2]),
            "dst": ip_str(p[3]), "service": svc}


def _pick_ip(lo: int, hi: int) -> int:
    """A usable address in [lo, hi]: the middle, unless that is loopback, multicast or 0/8."""
    bad = lambda x: (x >> 24) in (0, 127) or x >= 0xE0000000
    mid = (lo + hi) // 2
    if not bad(mid):
        return mid
    for cand in ("203.0.113.10", "198.51.100.10", "192.0.2.10", "10.0.0.10", "172.16.0.10", "192.168.1.10"):
        x = ip_int(cand)
        if lo <= x <= hi:
            return x
    return lo if not bad(lo) else mid


def _witness(P, boxes) -> Optional[dict]:
    """A concrete flow in a box set: prefer a TCP/UDP/ICMP point near the middle."""
    for b in boxes[:50]:
        p = [b[0][0], b[1][0], _pick_ip(*b[2]), _pick_ip(*b[3]), b[4][0]]
        lo, hi = b[4]
        for proto, q in ((6, 443), (6, 80), (17, 53), (1, 8 * 256), (6, 1024)):
            v = service_code(proto, q)
            if lo <= v <= hi:
                p[4] = v
                break
        else:
            pr, q = decode_service(lo)
            if pr in (6, 17, 132) and q == 0 and lo + 1 <= hi:
                p[4] = lo + 1
        return {"point": p, "text": flow_text(P, p)}
    return None


# -------------------------------------------------------------------- workspace
class Workspace:
    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        for d in ("datasets", "e1", "e2", "live", "reports"):
            os.makedirs(os.path.join(self.root, d), exist_ok=True)
        self._cache: "OrderedDict[str, tuple]" = OrderedDict()
        self._lock = threading.Lock()

    # settings
    def settings(self) -> dict:
        s = dict(DEFAULT_SETTINGS)
        s.update(_jload(os.path.join(self.root, "settings.json"), {}) or {})
        return s

    def save_settings(self, upd: dict) -> dict:
        s = self.settings()
        for k in DEFAULT_SETTINGS:
            if k in upd:
                v = int(upd[k])
                if v <= 0:
                    raise ApiError(f"{k} يجب أن يكون موجباً")
                s[k] = v
        _jsave(os.path.join(self.root, "settings.json"), s)
        return s

    def path(self, *parts) -> str:
        p = os.path.abspath(os.path.join(self.root, *parts))
        if not (p == self.root or p.startswith(self.root + os.sep)):
            raise ApiError("path outside the workspace", 403)
        return p

    # datasets
    def ds_dir(self, did: str) -> str:
        d = self.path("datasets", _safe(did, "معرّف البيانات"))
        if not os.path.isdir(d):
            raise ApiError("مجموعة البيانات غير موجودة", 404)
        return d

    def meta(self, did: str) -> dict:
        return _jload(os.path.join(self.ds_dir(did), "meta.json"), {})

    def datasets(self) -> List[dict]:
        out = []
        base = self.path("datasets")
        for did in os.listdir(base):
            m = _jload(os.path.join(base, did, "meta.json"))
            if not m:
                continue
            res = _jload(os.path.join(base, did, "results.json"))
            m = dict(m)
            m["detected"] = bool(res)
            if res and "effective" in res.get("methods", {}):
                m["anomalies"] = _label_counts(res["methods"]["effective"]["rules"])
            out.append(m)
        out.sort(key=lambda m: m.get("created", ""), reverse=True)
        return out

    def create(self, name: str, text: str, source: str, vdom: Optional[str] = None,
               params: Optional[dict] = None, truth: Optional[dict] = None, extra: Optional[dict] = None) -> dict:
        from ..fortios.config_tree import ConfigSyntaxError, parse, vdoms
        from ..fortios.objects import load_policy
        if not text.strip():
            raise ApiError("الملف فارغ")
        try:
            vd = sorted(vdoms(parse(text)))
        except ConfigSyntaxError as exc:
            raise ApiError(f"ليس ملف إعدادات FortiOS صالحاً: {exc}")
        if vdom is None and len(vd) > 1:
            raise ApiError("الملف يحتوي عدة VDOMs؛ اختر واحداً", 409, vdoms=vd)
        try:
            P = load_policy(text, vdom)
        except Exception as exc:
            raise ApiError(f"تعذّر بناء النموذج: {exc}")
        if not P.rules and not P.disabled:
            raise ApiError("لا توجد سياسات جدار ناري IPv4 في هذا الملف")
        did = _slug(name)
        d = self.path("datasets", did)
        os.makedirs(d)
        _write(os.path.join(d, "config.conf"), text)
        if truth is not None:
            _jsave(os.path.join(d, "truth.json"), truth)
        meta = {"id": did, "name": name.strip() or did, "source": source, "created": _now(),
                "vdom": P.vdom, "vdoms": vd, "params": params or {}, "has_truth": truth is not None,
                "summary": _policy_summary(P)}
        meta.update(extra or {})
        _jsave(os.path.join(d, "meta.json"), meta)
        return meta

    def delete(self, did: str) -> None:
        shutil.rmtree(self.ds_dir(did))
        with self._lock:
            self._cache.pop(did, None)

    def policy(self, did: str):
        """Model of a dataset (cached; rebuilt if the file changed)."""
        from ..fortios.objects import load_policy
        d = self.ds_dir(did)
        mt = os.path.getmtime(os.path.join(d, "config.conf"))
        with self._lock:
            hit = self._cache.get(did)
            if hit and hit[0] == mt:
                self._cache.move_to_end(did)
                return hit[1]
        P = load_policy(_read(os.path.join(d, "config.conf")), self.meta(did).get("vdom"))
        with self._lock:
            self._cache[did] = (mt, P)
            while len(self._cache) > 6:
                self._cache.popitem(last=False)
        return P


def _policy_summary(P) -> dict:
    return {"rules": len(P.rules), "exact": sum(r.exact for r in P.rules),
            "opaque": sum(not r.exact for r in P.rules), "disabled": len(P.disabled),
            "ipv6_only": len(P.skipped_ipv6), "routes": len(P.routes), "interfaces": P.interfaces}


def _label_counts(rules: List[dict]) -> dict:
    c = {"shadowing": 0, "upward_redundancy": 0, "downward_redundancy": 0, "generalisation": 0,
         "correlation": 0, "collective": 0, "unresolved": 0, "undecided": 0, "rules_with_anomaly": 0}
    for r in rules:
        for l in r.get("labels", []):
            c[l] = c.get(l, 0) + 1
        c["collective"] += bool(r.get("collective"))
        c["unresolved"] += r.get("status") == "unresolved"
        c["undecided"] += bool(r.get("type_undecided") or r.get("downward_undecided"))
        c["rules_with_anomaly"] += bool(r.get("labels"))
    return c


# ------------------------------------------------------------------------- jobs
class Job:
    def __init__(self, kind: str, title: str, steps: List[List[str]], lane: str, env=None, cwd=None,
                 dataset=None, on_done=None, ref=None):
        self.id = uuid.uuid4().hex[:10]
        self.kind, self.title, self.steps, self.lane = kind, title, steps, lane
        self.env, self.cwd, self.dataset, self.on_done, self.ref = env or {}, cwd, dataset, on_done, ref
        self.status = "queued"
        self.created, self.started, self.ended = _now(), None, None
        self.log: deque = deque(maxlen=3000)
        self.proc: Optional[subprocess.Popen] = None
        self.returncode: Optional[int] = None
        self.cancelled = False
        self.step = 0
        self.result = None

    def to_dict(self, tail: int = 0) -> dict:
        d = {"id": self.id, "kind": self.kind, "title": self.title, "status": self.status, "lane": self.lane,
             "created": self.created, "started": self.started, "ended": self.ended, "dataset": self.dataset,
             "step": self.step, "steps": len(self.steps), "returncode": self.returncode, "ref": self.ref,
             "result": self.result, "last": self.log[-1] if self.log else ""}
        if tail:
            d["log"] = list(self.log)[-tail:]
        return d


class Jobs:
    """Two lanes: 'fast' (detection, E1, ...) and 'exp' (timed experiments run alone)."""

    def __init__(self):
        self.jobs: "OrderedDict[str, Job]" = OrderedDict()
        self.lock = threading.Lock()
        self.queues = {"fast": deque(), "exp": deque()}
        self.cv = threading.Condition(self.lock)
        for lane in self.queues:
            threading.Thread(target=self._loop, args=(lane,), daemon=True).start()

    def submit(self, job: Job) -> Job:
        with self.cv:
            self.jobs[job.id] = job
            while len(self.jobs) > 200:
                old = next(iter(self.jobs.values()))
                if old.status in ("queued", "running"):
                    break
                self.jobs.popitem(last=False)
            self.queues[job.lane].append(job)
            self.cv.notify_all()
        return job

    def get(self, jid: str) -> Job:
        j = self.jobs.get(jid)
        if not j:
            raise ApiError("المهمة غير موجودة", 404)
        return j

    def cancel(self, jid: str) -> Job:
        j = self.get(jid)
        with self.cv:
            j.cancelled = True
            if j.status == "queued":
                try:
                    self.queues[j.lane].remove(j)
                except ValueError:
                    pass
                j.status, j.ended = "cancelled", _now()
                return j
        if j.proc and j.proc.poll() is None:
            _kill_tree(j.proc)
        return j

    def _loop(self, lane: str):
        while True:
            with self.cv:
                while not self.queues[lane]:
                    self.cv.wait()
                job = self.queues[lane].popleft()
            self._run(job)

    def _run(self, job: Job):
        job.status, job.started = "running", _now()
        env = dict(os.environ)
        env.update({"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"})
        env.update(job.env)
        ok = True
        for i, argv in enumerate(job.steps):
            job.step = i + 1
            if job.cancelled:
                ok = False
                break
            shown = " ".join(a if " " not in a else f'"{a}"' for a in argv[2:] if a != sys.executable)
            job.log.append(f"$ {shown}")
            kw = {}
            if os.name == "nt":
                kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            else:
                kw["start_new_session"] = True
            try:
                job.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=job.cwd,
                                            env=env, text=True, encoding="utf-8", errors="replace", **kw)
                for line in job.proc.stdout:
                    job.log.append(line.rstrip("\n"))
                job.returncode = job.proc.wait()
            except OSError as exc:
                job.log.append(f"ERROR: {exc}")
                job.returncode = -1
            if job.returncode != 0:
                ok = False
                break
        job.env = {}                         # drop secrets as soon as the work is done
        if job.cancelled:
            job.status = "cancelled"
        elif ok:
            status = "done"
            if job.on_done:
                try:
                    job.result = job.on_done(job)
                except Exception as exc:     # post-processing failure is reported
                    job.log.append(f"post-processing error: {exc}")
                    status = "failed"
            job.ended = _now()
            job.status = status              # set last: watchers see 'done' only when outputs exist
            return
        else:
            job.status = "failed"
        job.ended = _now()


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
        else:
            os.killpg(proc.pid, signal.SIGTERM)
    except Exception:
        proc.terminate()


def _cli(*args) -> List[str]:
    return [sys.executable, "-m", "fgverify", *[str(a) for a in args]]


def _json_tail(lines) -> Optional[dict]:
    """The last JSON object printed by a CLI command."""
    text = "\n".join(lines)
    i = text.rfind("\n{")
    i = 0 if text.startswith("{") and i < 0 else i
    try:
        return json.loads(text[i:].strip()) if i >= 0 else None
    except ValueError:
        return None


# -------------------------------------------------------------------- the app
class App:
    def __init__(self, workspace: str):
        self.ws = Workspace(workspace)
        self.jobs = Jobs()

    # ---------------------------------------------------------------- info
    def info(self) -> dict:
        import matplotlib
        import numpy
        import scipy
        return {"version": __version__, "workspace": self.ws.root, "python": platform.python_version(),
                "os": f"{platform.system()} {platform.release()}", "numpy": numpy.__version__,
                "scipy": scipy.__version__, "matplotlib": matplotlib.__version__,
                "tests": os.path.isdir(os.path.join(PKG_ROOT, "tests")), "settings": self.ws.settings()}

    # ------------------------------------------------------------ datasets
    def import_config(self, b: dict) -> dict:
        name, text = b.get("name") or "imported", b.get("text") or ""
        extra = {"file_name": b.get("file_name", "")}
        if b.get("anonymise"):
            from ..anonymise import anonymise
            key = b.get("key") or ""
            if len(key) < 8:
                raise ApiError("مفتاح الإخفاء يجب أن يكون 8 أحرف على الأقل")
            text = anonymise(text, key.encode())
            extra["anonymised"] = True
            name = name + " (anon)"
        return self.ws.create(name, text, "anonymised" if b.get("anonymise") else "imported",
                              vdom=b.get("vdom") or None, extra=extra)

    def generate(self, b: dict) -> dict:
        from ..generator import GenParams, generate
        p = GenParams(n_rules=int(b.get("rules", 200)), seed=int(b.get("seed", 42)),
                      n_interfaces=int(b.get("interfaces", 6)), group_fraction=float(b.get("group_fraction", 0.5)),
                      overlap=float(b.get("overlap", 0.4)), max_nesting=int(b.get("nesting", 2)),
                      opaque_share=float(b.get("opaque", 0.05)))
        if not 5 <= p.n_rules <= 20000:
            raise ApiError("عدد القواعد يجب أن يكون بين 5 و 20,000")
        g = generate(p)
        name = b.get("name") or f"synthetic-{p.n_rules}-{p.seed}"
        params = {k: getattr(p, k) for k in ("n_rules", "seed", "n_interfaces", "group_fraction", "overlap",
                                                "max_nesting", "opaque_share")}
        return self.ws.create(name, g.config, "generated", params=params, truth=g.truth)

    def sample(self) -> dict:
        path = os.path.join(PKG_ROOT, "examples", "sample_fortios.conf")
        if os.path.exists(path):
            return self.ws.create("Sample FortiOS", _read(path), "sample")
        return self.generate({"rules": 60, "seed": 7, "name": "Sample (generated)"})

    def dataset(self, did: str) -> dict:
        m = self.ws.meta(did)
        res = _jload(os.path.join(self.ws.ds_dir(did), "results.json"))
        if res:
            m["results_summary"] = {k: {"time_s": v["time_s"], "failed": v["failed"],
                                        "counts": _label_counts(v["rules"]), "metrics": v.get("metrics")}
                                    for k, v in res["methods"].items()}
            m["results_created"] = res.get("created")
            m["agreement"] = res.get("agreement_effective_atomic")
            m["collective_missed"] = res.get("collective_missed_by_pairwise")
        return m

    def policy_rows(self, did: str) -> dict:
        from ..fortios.config_tree import parse, vdoms
        P = self.ws.policy(did)
        meta = self.ws.meta(did)
        blk = vdoms(parse(_read(os.path.join(self.ws.ds_dir(did), "config.conf"))))[meta["vdom"]]
        model = P.by_id()
        rows = []
        for pid, e in blk.configs.get("firewall policy").edits if blk.configs.get("firewall policy") else []:
            r = model.get(pid)
            g = lambda k: " ".join(e.get(k) or [])
            rows.append({"policy_id": pid, "seq": r.seq if r else None, "name": g("name"),
                         "srcintf": g("srcintf"), "dstintf": g("dstintf"), "srcaddr": g("srcaddr"),
                         "dstaddr": g("dstaddr"), "service": g("service"), "action": g("action") or "deny",
                         "schedule": g("schedule"), "status": "disabled" if pid in P.disabled else
                         ("ipv6-only" if pid in P.skipped_ipv6 else ("exact" if r and r.exact else "opaque")),
                         "opaque_reasons": r.opaque_reasons if r else [], "features": r.features if r else []})
        return {"rows": rows, "interfaces": P.interfaces, "summary": _policy_summary(P)}

    def results(self, did: str) -> dict:
        res = _jload(os.path.join(self.ws.ds_dir(did), "results.json"))
        if not res:
            return {"methods": {}}
        P = self.ws.policy(did)
        names = {r.policy_id: (r.name, r.action) for r in P.rules}
        truth = _jload(os.path.join(self.ws.ds_dir(did), "truth.json"))
        rows: Dict[str, dict] = {}
        for m, v in res["methods"].items():
            for r in v["rules"]:
                row = rows.setdefault(r["policy_id"], {"policy_id": r["policy_id"], "seq": r["seq"],
                                                       "name": names.get(r["policy_id"], ("", ""))[0],
                                                       "action": names.get(r["policy_id"], ("", ""))[1]})
                row[m] = {k: r[k] for k in ("labels", "status", "collective", "type_undecided",
                                            "downward_undecided", "generalises", "correlates", "note",
                                            "opaque_unreachable")}
        if truth:
            for pid, t in truth.items():
                if pid in rows:
                    rows[pid]["truth"] = {"labels": t.get("labels", []), "type": t.get("type"),
                                          "group": t.get("group")}
        out = {k: v for k, v in res.items() if k != "methods"}
        out["methods"] = {m: {k: v[k] for k in ("time_s", "failed", "peak_boxes")} |
                          {"counts": _label_counts(v["rules"]), "metrics": v.get("metrics")}
                          for m, v in res["methods"].items()}
        out["rows"] = sorted(rows.values(), key=lambda r: r["seq"])
        out["has_truth"] = bool(truth)
        return out

    def detect(self, did: str, b: dict) -> dict:
        d = self.ws.ds_dir(did)
        methods = [m for m in (b.get("methods") or ["effective", "pairwise", "atomic"])
                   if m in ("effective", "pairwise", "atomic")]
        if not methods:
            raise ApiError("اختر كاشفاً واحداً على الأقل")
        s = self.ws.settings()
        argv = [sys.executable, "-m", "fgverify.gui.worker", "detect", d, "--methods", ",".join(methods),
                "--limit", str(int(b.get("limit") or s["limit"])), "--ap-limit", str(int(b.get("ap_limit") or s["ap_limit"]))]
        name = self.ws.meta(did).get("name", did)
        return self.jobs.submit(Job("detect", f"كشف الشذوذات: {name}", [argv], "fast", dataset=did)).to_dict()

    def export_csv(self, did: str) -> str:
        r = self.results(did)
        buf = io.StringIO()
        w = csv.writer(buf)
        methods = list(r["methods"])
        w.writerow(["seq", "policy_id", "name", "action"] + [f"{m}_{k}" for m in methods for k in
                                                              ("labels", "status", "collective")] +
                   (["truth_labels"] if r.get("has_truth") else []))
        for row in r.get("rows", []):
            vals = [row["seq"], row["policy_id"], row["name"], row["action"]]
            for m in methods:
                x = row.get(m, {})
                vals += [";".join(x.get("labels", [])), x.get("status", ""), x.get("collective", "")]
            if r.get("has_truth"):
                vals.append(";".join(row.get("truth", {}).get("labels", [])))
            w.writerow(vals)
        return "﻿" + buf.getvalue()            # BOM: Excel opens UTF-8 correctly

    # ------------------------------------------------------------ evidence
    def rule_detail(self, did: str, pid: str) -> dict:
        P = self.ws.policy(did)
        r = P.by_id().get(pid)
        if r is None:
            raise ApiError("القاعدة ليست في النموذج (معطّلة أو IPv6 فقط)", 404)
        k = r.seq
        B = r.inner if r.exact else r.outer
        res = _jload(os.path.join(self.ws.ds_dir(did), "results.json")) or {}
        labels = {m: next((x for x in v["rules"] if x["policy_id"] == pid), None)
                  for m, v in res.get("methods", {}).items()}
        bb = bbox(B) if B else None
        related = []
        for j in P.rules[:k]:
            Bj = j.inner if j.exact else j.outer
            if not Bj or bb is None or not any(boxes_overlap(bb, x) for x in Bj):
                continue
            inter = [x for a in B for c in Bj for x in [box_intersect(a, c)] if x]
            if not inter:
                continue
            if is_subset(B, Bj):
                rel = "equal" if is_subset(Bj, B) else "covers"
            elif is_subset(Bj, B):
                rel = "inside"
            else:
                rel = "partial"
            w = _witness(P, inter)
            related.append({"policy_id": j.policy_id, "seq": j.seq, "name": j.name, "action": j.action,
                            "exact": j.exact, "relation": rel, "same_action": j.action == r.action,
                            "witness": w["text"] if w else None})
            if len(related) >= 40:
                break
        eff = {"status": "ok"}
        try:
            cutters = [x for j in P.rules[:k] for x in j.inner if bb is None or boxes_overlap(bb, x)]
            E = subtract_many(list(B), cutters, limit=100_000) if B else []
            eff["boxes"] = len(E)
            eff["empty"] = not E
            if E:
                w = _witness(P, E)
                if w:
                    d1, p1, c1 = P.decide(w["point"])
                    d2, p2, c2 = P.decide(w["point"], skip=k)
                    eff["witness"] = {"flow": w["text"], "with_rule": {"decision": d1, "policy": p1 or "0"},
                                      "without_rule": {"decision": d2, "policy": p2 or "0", "certain": c2}}
        except BoxLimitExceeded:
            eff = {"status": "unresolved"}
        later = []
        for j in P.rules[k + 1:]:
            Bj = j.inner if j.exact else j.outer
            if Bj and bb is not None and any(boxes_overlap(bb, x) for x in Bj) and sets_overlap(B, Bj):
                later.append({"policy_id": j.policy_id, "seq": j.seq, "name": j.name, "action": j.action})
                if len(later) >= 20:
                    break
        return {"policy_id": pid, "seq": k, "name": r.name, "action": r.action, "exact": r.exact,
                "opaque_reasons": r.opaque_reasons, "features": r.features,
                "match_set": [box_text(P, x) for x in B[:30]], "match_boxes": len(B),
                "outer_set": [box_text(P, x) for x in r.outer[:10]] if not r.exact else None,
                "labels": labels, "earlier": related, "later": later, "effective": eff}

    def trace(self, did: str, b: dict) -> dict:
        P = self.ws.policy(did)
        src, dst = ip_int(b.get("src", "")), ip_int(b.get("dst", ""))
        sif = b.get("srcintf")
        if sif not in P.interfaces:
            raise ApiError("اختر واجهة الدخول")
        dif = b.get("dstintf") or P.route(dst)
        routed = not b.get("dstintf")
        if dif not in P.interfaces:
            raise ApiError("لا يوجد مسار إلى الوجهة؛ اختر واجهة الخروج")
        proto = PROTO_NUM.get(str(b.get("protocol", "tcp")).lower())
        if proto is None:
            raise ApiError("البروتوكول يجب أن يكون tcp أو udp أو icmp أو sctp")
        if proto == 1:
            q = int(b.get("icmptype", 8)) * 256 + int(b.get("icmpcode", 0))
        else:
            q = int(b.get("port", 0))
            if not 1 <= q <= 65535:
                raise ApiError("المنفذ يجب أن يكون بين 1 و 65535")
        p = [P.interfaces.index(sif), P.interfaces.index(dif), src, dst, service_code(proto, q)]
        decision, pid, certain = P.decide(p)
        from ..boxes import boxset_contains_point
        matches = []
        for r in P.rules:
            if boxset_contains_point(r.inner, p):
                matches.append({"policy_id": r.policy_id, "seq": r.seq, "name": r.name, "action": r.action,
                                "kind": "certain"})
            elif not r.exact and boxset_contains_point(r.outer, p):
                matches.append({"policy_id": r.policy_id, "seq": r.seq, "name": r.name, "action": r.action,
                                "kind": "possible", "reasons": r.opaque_reasons})
        return {"flow": flow_text(P, p), "routed": routed, "decision": decision, "policy": pid or "0",
                "certain": certain, "matches": matches}

    # ------------------------------------------------------------------- E1
    def e1_dir(self, plat: str) -> str:
        return self.ws.path("e1", _safe(plat, "اسم المنصة"))

    def e1_testpolicy(self, b: dict) -> dict:
        from ..e1.testpolicy import build
        ifs = [b.get("wan") or "wan", b.get("lan") or "internal1", b.get("dmz") or "internal2"]
        gw = (b.get("gateway") or "").strip() or None
        if gw:
            ip_int(gw)
        return {"text": build(ifs, int(b.get("seed", 3)), gateway=gw, set_interface_ips=bool(b.get("set_ips")))}

    def e1_platforms(self) -> List[dict]:
        out = []
        base = self.ws.path("e1")
        for plat in sorted(os.listdir(base)):
            d = os.path.join(base, plat)
            if not os.path.isdir(d):
                continue
            m = _jload(os.path.join(d, "meta.json"), {}) or {}
            st = {"platform": plat, "dataset": m.get("dataset"), "dataset_name": m.get("dataset_name")}
            pr = os.path.join(d, "probes.csv")
            if os.path.exists(pr):
                with open(pr, encoding="utf-8") as fh:
                    rows = list(csv.DictReader(fh))
                st["probes"] = len(rows)
                st["probes_exact"] = sum(r["deciding_exact"] == "True" for r in rows)
            an = os.path.join(d, "answers.jsonl")
            if os.path.exists(an):
                n = filled = 0
                with open(an, encoding="utf-8") as fh:
                    for line in fh:
                        try:
                            rec = json.loads(line)
                        except ValueError:
                            continue
                        n += 1
                        filled += rec.get("policy_id") not in (None, "")
                st["answers"], st["answers_filled"] = n, filled
            sm = _jload(os.path.join(d, f"e1_{plat}_summary.json"))
            if sm:
                st["summary"] = {k: sm[k] for k in ("answered", "missing", "exact", "opaque", "all",
                                                    "acceptance_met", "decision_disagreements", "id_disagreements",
                                                    "probe_categories") if k in sm}
            out.append(st)
        return out

    def e1_probes(self, b: dict) -> dict:
        plat = _safe(b.get("platform", ""), "اسم المنصة")
        did = b.get("dataset") or ""
        d = self.ws.ds_dir(did)
        pd = self.e1_dir(plat)
        os.makedirs(pd, exist_ok=True)
        meta = self.ws.meta(did)
        _jsave(os.path.join(pd, "meta.json"), {"dataset": did, "dataset_name": meta.get("name"), "created": _now()})
        argv = _cli("e1-probes", os.path.join(d, "config.conf"), "--vdom", meta["vdom"], "--n", int(b.get("n", 10000)),
                    "--seed", int(b.get("seed", 7)), "--out", os.path.join(pd, "probes.csv"))
        return self.jobs.submit(Job("e1", f"E1 – توليد التدفقات ({plat})", [argv], "fast", ref=plat)).to_dict()

    def e1_lookup(self, b: dict) -> dict:
        plat = _safe(b.get("platform", ""), "اسم المنصة")
        pd = self.e1_dir(plat)
        if not os.path.exists(os.path.join(pd, "probes.csv")):
            raise ApiError("ولّد تدفقات الاختبار أولاً (الخطوة 2)")
        host, token = (b.get("host") or "").strip(), b.get("token") or ""
        if not host or not token:
            raise ApiError("عنوان الجهاز ورمز API مطلوبان")
        if not re.match(r"^[A-Za-z0-9.:\-\[\]]+$", host):
            raise ApiError("عنوان الجهاز غير صالح")
        argv = _cli("e1-lookup", "--probes", os.path.join(pd, "probes.csv"), "--host", host, "--platform", plat,
                    "--out", os.path.join(pd, "answers.jsonl"), "--token-env", "FGT_TOKEN",
                    "--delay", float(b.get("delay", 0.05)))
        if b.get("vdom"):
            argv += ["--vdom", b["vdom"]]
        if b.get("insecure"):
            argv.append("--insecure")
        if b.get("pilot"):
            argv.append("--pilot")
        title = f"E1 – {'تجربة أولية (100)' if b.get('pilot') else 'الاستعلام الكامل'} ({plat})"
        return self.jobs.submit(Job("e1", title, [argv], "fast", env={"FGT_TOKEN": token}, ref=plat)).to_dict()

    def e1_answers(self, b: dict) -> dict:
        plat = _safe(b.get("platform", ""), "اسم المنصة")
        pd = self.e1_dir(plat)
        text = b.get("text") or ""
        if not os.path.exists(os.path.join(pd, "probes.csv")):
            raise ApiError("ولّد تدفقات الاختبار أولاً (الخطوة 2)")
        if b.get("kind") == "cli":
            from ..e1.lookup import parse_cli_output
            from ..e1.probes import read_probes
            recs = parse_cli_output(text, read_probes(os.path.join(pd, "probes.csv")), plat)
            with open(os.path.join(pd, "answers.jsonl"), "a", encoding="utf-8") as fh:
                for r in recs:
                    fh.write(json.dumps(r) + "\n")
            return {"added": len(recs)}
        n = 0
        with open(os.path.join(pd, "answers.jsonl"), "a", encoding="utf-8") as fh:
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                rec["platform"] = plat
                fh.write(json.dumps(rec) + "\n")
                n += 1
        return {"added": n}

    def e1_cli_commands(self, plat: str) -> str:
        from ..e1.lookup import cli_commands
        from ..e1.probes import read_probes
        pd = self.e1_dir(plat)
        return "\n".join(cli_commands(read_probes(os.path.join(pd, "probes.csv")))) + "\n"

    def e1_compare(self, b: dict) -> dict:
        plat = _safe(b.get("platform", ""), "اسم المنصة")
        pd = self.e1_dir(plat)
        m = _jload(os.path.join(pd, "meta.json"), {}) or {}
        d = self.ws.ds_dir(m.get("dataset", ""))
        if not os.path.exists(os.path.join(pd, "answers.jsonl")):
            raise ApiError("لا توجد إجابات من الجهاز بعد (الخطوة 3)")
        argv = _cli("e1-compare", os.path.join(d, "config.conf"), "--vdom", self.ws.meta(m["dataset"])["vdom"],
                    "--probes", os.path.join(pd, "probes.csv"), "--answers", os.path.join(pd, "answers.jsonl"),
                    "--platform", plat, "--out-prefix", os.path.join(pd, "e1"))
        return self.jobs.submit(Job("e1", f"E1 – المقارنة ({plat})", [argv], "fast", ref=plat)).to_dict()

    def e1_summary(self, plat: str) -> dict:
        pd = self.e1_dir(plat)
        sm = _jload(os.path.join(pd, f"e1_{plat}_summary.json"))
        if not sm:
            raise ApiError("لم تُجرَ مقارنة بعد", 404)
        sm = {k: v for k, v in sm.items() if k != "rows"}
        dp = os.path.join(pd, f"e1_{plat}_disagreements.csv")
        dis = []
        if os.path.exists(dp):
            with open(dp, encoding="utf-8") as fh:
                dis = list(csv.DictReader(fh))
        sm["disagreements"] = dis[:300]
        sm["n_disagreements"] = len(dis)
        return sm

    def e1_table(self) -> str:
        from ..e1.compare import table1_markdown
        res = {}
        for st in self.e1_platforms():
            p = os.path.join(self.e1_dir(st["platform"]), f"e1_{st['platform']}_summary.json")
            if os.path.exists(p):
                res[st["platform"]] = _jload(p)
        return table1_markdown(res) if res else ""

    # ------------------------------------------------------------- live
    def live_sample(self, b: dict) -> dict:
        from ..e1.live import sample_live_flows, write_flows
        P = self.ws.policy(b.get("dataset", ""))
        hosts = {}
        for item in re.split(r"[\s,;]+", b.get("hosts", "").strip()):
            if not item:
                continue
            if "=" not in item:
                raise ApiError("اكتب المضيفين بالصيغة واجهة=عنوان، مثل internal1=10.10.0.5")
            ifn, ip = item.split("=", 1)
            if ifn not in P.interfaces:
                raise ApiError(f"واجهة غير معروفة {ifn}؛ المتاحة: {', '.join(P.interfaces)}")
            ip_int(ip)
            hosts[ifn] = ip
        if not hosts:
            raise ApiError("أدخل مضيف اختبار واحداً على الأقل")
        flows = sample_live_flows(P, hosts, int(b.get("n", 300)))
        write_flows(flows, self.ws.path("live", "flows.csv"))
        _jsave(self.ws.path("live", "meta.json"), {"dataset": b.get("dataset"), "hosts": hosts, "created": _now()})
        return {"flows": len(flows), "sample": flows[:15], "hosts": hosts}

    def live_compare(self, b: dict) -> dict:
        from ..e1.live import compare_live, parse_traffic_log
        fp = self.ws.path("live", "flows.csv")
        if not os.path.exists(fp):
            raise ApiError("خذ عيّنة التدفقات أولاً")
        text = b.get("text") or ""
        if not text.strip():
            raise ApiError("سجل الحركة فارغ")
        _write(self.ws.path("live", "traffic_log.txt"), text)
        with open(fp, encoding="utf-8") as fh:
            flows = list(csv.DictReader(fh))
        res = compare_live(flows, parse_traffic_log(text))
        _jsave(self.ws.path("live", "live_summary.json"), res)
        return {k: v for k, v in res.items() if k != "rows"} | {"rows": [r for r in res.get("rows", []) if not r.get("agree")][:100]}

    # --------------------------------------------------------------- E2
    def e2_run(self, b: dict) -> dict:
        name = _safe(b.get("name") or time.strftime("run-%Y%m%d-%H%M"), "اسم التشغيل")
        out = self.ws.path("e2", name)
        if os.path.exists(out):
            raise ApiError("يوجد تشغيل بهذا الاسم؛ اختر اسماً آخر")
        sizes = [int(x) for x in re.split(r"[\s,]+", str(b.get("sizes", "50 200 1000")).strip()) if x]
        seeds = [int(x) for x in re.split(r"[\s,]+", str(b.get("seeds", "42 43 44")).strip()) if x]
        methods = [m for m in (b.get("methods") or ["effective", "pairwise", "atomic"])]
        if not sizes or not seeds or any(s < 5 or s > 20000 for s in sizes):
            raise ApiError("الأحجام بين 5 و 20,000 ويلزم بذرة واحدة على الأقل")
        s = self.ws.settings()
        steps = [_cli("e2-run", "--out", out, "--sizes", *sizes, "--seeds", *seeds, "--methods", *methods,
                      "--limit", s["limit"], "--ap-limit", s["ap_limit"], "--timeout", s["timeout"]),
                 _cli("e2-summary", out),
                 _cli("e2-figure", out, "--out", os.path.join(out, "fig2_en.png")),
                 _cli("e2-figure", out, "--out", os.path.join(out, "fig2_ar.png"), "--lang", "ar"),
                 _cli("e2-figure", out, "--out", os.path.join(out, "fig2_en.pdf")),
                 _cli("e2-figure", out, "--out", os.path.join(out, "fig2_ar.pdf"), "--lang", "ar")]

        def done(job):
            r = subprocess.run(_cli("e2-table", out), capture_output=True, text=True, encoding="utf-8",
                               env=dict(os.environ, PYTHONUTF8="1"))
            _write(os.path.join(out, "table2.md"), r.stdout)
            return {"run": name}
        _jsave(os.path.join(out, "gui_meta.json"), {"name": name, "sizes": sizes, "seeds": seeds,
                                                     "methods": methods, "created": _now()})
        return self.jobs.submit(Job("e2", f"E2 – {name} ({len(sizes)}×{len(seeds)}×{len(methods)})",
                                    steps, "exp", on_done=done, ref=name)).to_dict()

    def e2_runs(self) -> List[dict]:
        out = []
        base = self.ws.path("e2")
        for name in sorted(os.listdir(base), reverse=True):
            d = os.path.join(base, name)
            if not os.path.isdir(d):
                continue
            m = _jload(os.path.join(d, "gui_meta.json"), {}) or {"name": name}
            m["name"] = name
            rc = os.path.join(d, "e2_runs.csv")
            if os.path.exists(rc):
                with open(rc, encoding="utf-8") as fh:
                    m["runs"] = sum(1 for _ in fh) - 1
            m["complete"] = os.path.exists(os.path.join(d, "table2.md"))
            out.append(m)
        return out

    def e2_data(self, name: str) -> dict:
        d = self.ws.path("e2", _safe(name, "اسم التشغيل"))
        if not os.path.isdir(d):
            raise ApiError("التشغيل غير موجود", 404)
        series: Dict[str, Dict[int, list]] = {}
        mem: Dict[str, Dict[int, list]] = {}
        rc = os.path.join(d, "e2_runs.csv")
        failures = []
        if os.path.exists(rc):
            with open(rc, encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    if r.get("ok") == "True" and not r.get("failed") and r.get("time_s"):
                        series.setdefault(r["method"], {}).setdefault(int(r["n_rules"]), []).append(float(r["time_s"]))
                        if r.get("peak_rss_mb"):
                            mem.setdefault(r["method"], {}).setdefault(int(r["n_rules"]), []).append(float(r["peak_rss_mb"]))
                    else:
                        failures.append({k: r.get(k) for k in ("method", "n_rules", "seed", "failed")})

        def agg(src):
            return {m: [{"n": n, "median": sorted(v)[len(v) // 2], "min": min(v), "max": max(v)}
                        for n, v in sorted(by.items())] for m, by in src.items()}
        figs = {f: f"e2/{name}/{f}" for f in ("fig2_en.png", "fig2_ar.png", "fig2_en.pdf", "fig2_ar.pdf")
                if os.path.exists(os.path.join(d, f))}
        tp = os.path.join(d, "table2.md")
        return {"name": name, "meta": _jload(os.path.join(d, "gui_meta.json"), {}), "time": agg(series),
                "memory": agg(mem), "failures": failures[:50],
                "table2": _read(tp) if os.path.exists(tp) else "",
                "summary": _jload(os.path.join(d, "e2_summary.json")), "figures": figs}

    def enumcheck(self, b: dict) -> dict:
        n = int(b.get("policies", 500))

        def done(job):
            res = _json_tail(job.log)
            if res:
                _jsave(self.ws.path("e2", "enumcheck.json"), res | {"created": _now(), "policies": n})
            return res
        return self.jobs.submit(Job("enum", f"التحقق بالعدّ الشامل ({n} سياسة)",
                                    [_cli("enumcheck", "--policies", n)], "exp", on_done=done)).to_dict()

    def run_tests(self) -> dict:
        if not os.path.isdir(os.path.join(PKG_ROOT, "tests")):
            raise ApiError("مجلد الاختبارات غير موجود في هذا التثبيت")
        return self.jobs.submit(Job("tests", "الاختبارات الذاتية", [[sys.executable, "-m", "pytest", "-q", "tests"]],
                                    "fast", cwd=PKG_ROOT, on_done=lambda j: {"line": j.log[-1] if j.log else ""})).to_dict()

    # ------------------------------------------------------------ report
    def report(self, e2run: Optional[str] = None) -> dict:
        runs = [r for r in self.e2_runs() if r.get("complete")]
        sel = e2run or (runs[0]["name"] if runs else None)
        prod = []
        for m in self.ws.datasets():
            if m.get("source") in ("anonymised", "imported") and m.get("detected"):
                res = self.dataset(m["id"])
                prod.append({"id": m["id"], "name": m["name"], "source": m["source"], "summary": m["summary"],
                             "results": res.get("results_summary"), "collective_missed": res.get("collective_missed"),
                             "agreement": res.get("agreement")})
        return {"info": self.info(), "e1": self.e1_platforms(), "table1": self.e1_table(),
                "live": _jload(self.ws.path("live", "live_summary.json")),
                "enumcheck": _jload(self.ws.path("e2", "enumcheck.json")),
                "e2_runs": [r["name"] for r in runs], "e2": self.e2_data(sel) if sel else None,
                "production": prod}

    def report_html(self, e2run: Optional[str] = None) -> str:
        R = self.report(e2run)
        esc = html.escape

        def md_table(md: str) -> str:
            lines = [l for l in md.splitlines() if l.strip().startswith("|")]
            if len(lines) < 2:
                return f"<pre>{esc(md)}</pre>" if md.strip() else ""
            cells = lambda l: [c.strip().replace("**", "") for c in l.strip().strip("|").split("|")]
            h = "".join(f"<th>{esc(c)}</th>" for c in cells(lines[0]))
            body = "".join("<tr>" + "".join(f"<td>{esc(c)}</td>" for c in cells(l)) + "</tr>" for l in lines[2:])
            rest = "".join(f"<p>{esc(l)}</p>" for l in md.splitlines() if l.strip() and not l.strip().startswith("|"))
            return f"<table><thead><tr>{h}</tr></thead><tbody>{body}</tbody></table>{rest}"

        parts = [f"<h1>تقرير fgverify</h1><p class='muted'>أُنشئ في {_now()} · الإصدار {R['info']['version']}</p>"]
        parts.append("<h2>1. التحقق من النموذج على الجهاز (E1)</h2>")
        parts.append(md_table(R["table1"]) if R["table1"] else "<p class='muted'>لم تُجرَ مقارنة مع جهاز بعد.</p>")
        if R["live"]:
            L = R["live"]
            parts.append(f"<h3>الحركة الحية</h3><p>تدفقات: {L.get('flows')} · وُجدت في السجل: {L.get('matched_in_log')}"
                         f" · متطابقة: {L.get('agree')} من {L.get('certain')}</p>")
        parts.append("<h2>2. صحة الكواشف بالعدّ الشامل</h2>")
        ec = R["enumcheck"]
        parts.append(f"<p>{ec.get('policies')} سياسة: المناطق الفعّالة {ec.get('effective_rate')}، المسندات الذرية "
                     f"{ec.get('atomic_rate')}</p>" if ec else "<p class='muted'>لم يُشغَّل بعد.</p>")
        parts.append("<h2>3. مقارنة طرق الكشف (E2)</h2>")
        if R["e2"]:
            parts.append(f"<p>التشغيل: {esc(R['e2']['name'])}</p>" + md_table(R["e2"]["table2"]))
            for f in ("fig2_ar.png", "fig2_en.png"):
                p = os.path.join(self.ws.root, "e2", R["e2"]["name"], f)
                if os.path.exists(p):
                    data = base64.b64encode(open(p, "rb").read()).decode()
                    parts.append(f"<figure><img src='data:image/png;base64,{data}'><figcaption>الشكل 2 – زمن التشغيل"
                                 f" مقابل حجم السياسة</figcaption></figure>")
                    break
        else:
            parts.append("<p class='muted'>لا يوجد تشغيل مكتمل.</p>")
        parts.append("<h2>4. السياسات الحقيقية والمستوردة</h2>")
        if R["production"]:
            rows = ""
            for p in R["production"]:
                eff = (p.get("results") or {}).get("effective", {}).get("counts", {})
                rows += (f"<tr><td>{esc(p['name'])}</td><td>{p['summary']['rules']}</td><td>{p['summary']['opaque']}</td>"
                         f"<td>{eff.get('rules_with_anomaly', '–')}</td><td>{eff.get('collective', '–')}</td>"
                         f"<td>{p.get('collective_missed', '–')}</td></tr>")
            parts.append("<table><thead><tr><th>السياسة</th><th>القواعد</th><th>معتمة</th><th>قواعد بشذوذ</th>"
                         "<th>تغطية جماعية</th><th>فاتت الكشف الزوجي</th></tr></thead><tbody>" + rows + "</tbody></table>")
        else:
            parts.append("<p class='muted'>لا توجد سياسة مستوردة محللة.</p>")
        i = R["info"]
        parts.append(f"<h2>5. بيئة التشغيل</h2><p>Python {i['python']} · NumPy {i['numpy']} · SciPy {i['scipy']} · "
                     f"Matplotlib {i['matplotlib']} · {esc(i['os'])} · حد الصناديق {i['settings']['limit']:,}</p>")
        css = ("body{font-family:'Segoe UI',Tahoma,Arial,sans-serif;max-width:960px;margin:40px auto;padding:0 24px;"
               "color:#1e2235;line-height:1.7}h1{color:#4f46e5}h2{border-bottom:2px solid #e5e7f2;padding-bottom:6px;"
               "margin-top:36px}table{border-collapse:collapse;width:100%;margin:12px 0;font-size:14px}"
               "th,td{border:1px solid #dfe2ee;padding:6px 10px;text-align:right}th{background:#f2f3fb}"
               ".muted{color:#7a7f99}img{max-width:100%}figure{text-align:center}"
               "td:not(:first-child){direction:ltr;text-align:center}")
        return (f"<!DOCTYPE html><html lang='ar' dir='rtl'><head><meta charset='utf-8'><title>fgverify report</title>"
                f"<style>{css}</style></head><body>{''.join(parts)}</body></html>")


# ---------------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    app: App = None
    port: int = 8765
    server_version = "fgverify"

    def log_message(self, fmt, *args):       # quiet console
        pass

    # helpers
    def _send(self, code: int, body: bytes, ctype: str, extra: Optional[dict] = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(clean(obj), ensure_ascii=False, allow_nan=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _download(self, data: bytes, name: str, ctype: str, inline=False):
        disp = "inline" if inline else "attachment"
        self._send(200, data, ctype, {"Content-Disposition": f"{disp}; filename*=UTF-8''{quote(name)}"})

    def _host_ok(self) -> bool:
        h = (self.headers.get("Host") or "").lower()
        return h in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 200 * 1024 * 1024:
            raise ApiError("request too large", 413)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            raise ApiError("invalid JSON")

    # dispatch
    def do_GET(self):
        self._handle("GET")

    def do_HEAD(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_DELETE(self):
        self._handle("DELETE")

    def _handle(self, method: str):
        try:
            if not self._host_ok():
                raise ApiError("forbidden host", 403)
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            parts = [p for p in u.path.split("/") if p]
            if method != "GET" and self.headers.get("X-FGV") != "1":
                raise ApiError("missing X-FGV header", 403)
            if not parts or parts[0] != "api":
                return self._static(u.path)
            self._api(method, parts[1:], q)
        except ApiError as e:
            self._json({"error": str(e), **e.extra}, e.status)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            traceback.print_exc()
            self._json({"error": f"{type(e).__name__}: {e}"}, 500)

    def _static(self, path: str):
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        p = os.path.abspath(os.path.join(STATIC, rel))
        if not p.startswith(STATIC + os.sep) or not os.path.isfile(p):
            p = os.path.join(STATIC, "index.html")
        ctype = mimetypes.guess_type(p)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype.endswith("javascript"):
            ctype += "; charset=utf-8"
        self._send(200, open(p, "rb").read(), ctype)

    def _api(self, m: str, p: List[str], q: dict):
        A = self.app
        r = lambda: self._body()
        if p == ["info"] and m == "GET":
            return self._json(A.info())
        if p == ["settings"]:
            return self._json(A.ws.save_settings(r()) if m == "POST" else A.ws.settings())
        # datasets
        if p == ["datasets"] and m == "GET":
            return self._json(A.ws.datasets())
        if p == ["datasets", "import"] and m == "POST":
            return self._json(A.import_config(r()))
        if p == ["datasets", "generate"] and m == "POST":
            return self._json(A.generate(r()))
        if p == ["datasets", "sample"] and m == "POST":
            return self._json(A.sample())
        if len(p) >= 2 and p[0] == "datasets":
            did = p[1]
            if len(p) == 2 and m == "GET":
                return self._json(A.dataset(did))
            if len(p) == 2 and m == "DELETE":
                A.ws.delete(did)
                return self._json({"ok": True})
            if p[2:] == ["config"]:
                txt = _read(os.path.join(A.ws.ds_dir(did), "config.conf"))
                return self._download(txt.encode("utf-8"), f"{did}.conf", "text/plain; charset=utf-8")
            if p[2:] == ["policy"]:
                return self._json(A.policy_rows(did))
            if p[2:] == ["results"]:
                return self._json(A.results(did))
            if p[2:] == ["export.csv"]:
                return self._download(A.export_csv(did).encode("utf-8"), f"{did}_labels.csv", "text/csv; charset=utf-8")
            if p[2:] == ["detect"] and m == "POST":
                return self._json(A.detect(did, r()))
            if len(p) == 4 and p[2] == "rule":
                return self._json(A.rule_detail(did, p[3]))
            if p[2:] == ["trace"] and m == "POST":
                return self._json(A.trace(did, r()))
        # jobs
        if p == ["jobs"]:
            return self._json([j.to_dict() for j in reversed(list(A.jobs.jobs.values()))][:60])
        if len(p) == 2 and p[0] == "jobs":
            return self._json(A.jobs.get(p[1]).to_dict(int(q.get("tail", 300))))
        if len(p) == 3 and p[0] == "jobs" and p[2] == "cancel" and m == "POST":
            return self._json(A.jobs.cancel(p[1]).to_dict())
        # E1 / live
        if p[:1] == ["e1"]:
            if p == ["e1", "testpolicy"] and m == "POST":
                return self._json(A.e1_testpolicy(r()))
            if p == ["e1", "platforms"]:
                return self._json(A.e1_platforms())
            if p == ["e1", "probes"] and m == "POST":
                return self._json(A.e1_probes(r()))
            if p == ["e1", "lookup"] and m == "POST":
                return self._json(A.e1_lookup(r()))
            if p == ["e1", "answers"] and m == "POST":
                return self._json(A.e1_answers(r()))
            if p == ["e1", "compare"] and m == "POST":
                return self._json(A.e1_compare(r()))
            if p == ["e1", "table"]:
                return self._json({"markdown": A.e1_table()})
            if len(p) == 3 and p[2] == "summary":
                return self._json(A.e1_summary(p[1]))
            if len(p) == 3 and p[2] == "cli-commands":
                return self._download(A.e1_cli_commands(p[1]).encode(), f"e1_{p[1]}_cli_commands.txt", "text/plain")
        if p == ["live", "sample"] and m == "POST":
            return self._json(A.live_sample(r()))
        if p == ["live", "compare"] and m == "POST":
            return self._json(A.live_compare(r()))
        # E2
        if p == ["e2", "runs"]:
            return self._json(A.e2_runs())
        if p == ["e2", "run"] and m == "POST":
            return self._json(A.e2_run(r()))
        if p == ["e2", "enumcheck"]:
            return self._json(A.enumcheck(r()) if m == "POST" else (_jload(A.ws.path("e2", "enumcheck.json")) or {}))
        if len(p) == 3 and p[0] == "e2" and p[2] == "data":
            return self._json(A.e2_data(p[1]))
        if p == ["tests"] and m == "POST":
            return self._json(A.run_tests())
        # report & files
        if p == ["report"]:
            return self._json(A.report(q.get("e2")))
        if p == ["report.html"]:
            return self._download(A.report_html(q.get("e2")).encode("utf-8"), "fgverify_report.html",
                                  "text/html; charset=utf-8")
        if p == ["file"]:
            path = A.ws.path(q.get("path", ""))
            if not os.path.isfile(path):
                raise ApiError("الملف غير موجود", 404)
            ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
            return self._download(open(path, "rb").read(), os.path.basename(path), ctype,
                                  inline=q.get("inline") == "1")
        raise ApiError("unknown request", 404)


def serve(workspace: str = "workspace", port: int = 8765, open_browser: bool = True) -> None:
    Handler.app = App(workspace)
    Handler.port = port
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError:
        url = f"http://127.0.0.1:{port}/"
        print(f"Port {port} is busy - fgverify may already be running: {url}")
        if open_browser:
            webbrowser.open(url)
        return
    httpd.daemon_threads = True
    url = f"http://127.0.0.1:{port}/"
    print(f"fgverify {__version__} – interface at {url}")
    print(f"workspace: {Handler.app.ws.root}")
    print("Keep this window open while you use the interface. Press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("stopped.")
