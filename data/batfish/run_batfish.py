"""Run Batfish on the three lab policies P1-P3 and save every answer as CSV.

Needs: a Batfish container listening on localhost (ports 9996/9997) and
`pip install pybatfish`. Run from this folder:  python run_batfish.py
Writes batfish_results4/ ; nothing is sent anywhere except to the local container.
"""
import json
import os
import sys

import pybatfish
from pybatfish.client.session import Session

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "batfish_results4")
os.makedirs(OUT, exist_ok=True)

bf = Session(host="localhost")
bf.set_network("fgverify4")

info = {"pybatfish": pybatfish.__version__, "python": sys.version}
try:
    info["components"] = bf.get_component_versions()
except Exception as e:  # older clients
    info["components_error"] = repr(e)

QUESTIONS = [
    ("parse_status", lambda: bf.q.fileParseStatus()),
    ("init_issues", lambda: bf.q.initIssues()),
    ("parse_warnings", lambda: bf.q.parseWarning()),
    ("filter_line_reachability", lambda: bf.q.filterLineReachability()),
    ("node_properties", lambda: bf.q.nodeProperties()),
    ("interface_properties", lambda: bf.q.interfaceProperties()),
]

summary = {}
for name in ("P1", "P2", "P3"):
    snap = os.path.join(HERE, "snapshots", name)
    print(f"== {name}: loading snapshot ...", flush=True)
    bf.init_snapshot(snap, name=name, overwrite=True)
    summary[name] = {}
    for qname, q in QUESTIONS:
        try:
            df = q().answer(snapshot=name).frame()
            df.to_csv(os.path.join(OUT, f"{name}_{qname}.csv"), index=False)
            summary[name][qname] = len(df)
            print(f"   {qname}: {len(df)} rows", flush=True)
        except Exception as e:
            summary[name][qname] = "ERROR: " + repr(e)
            print(f"   {qname}: ERROR {e!r}", flush=True)

info["summary"] = summary
with open(os.path.join(OUT, "run_info.json"), "w", encoding="utf-8") as f:
    json.dump(info, f, indent=1, default=str)
print("Done. Send the folder batfish_results4 (zip it).")
