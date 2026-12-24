"""Command-line interface: ``python -m fgverify <command> ...``  (``--help`` on each command)."""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import sys
from typing import List


def _read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _policy(args):
    from .fortios import load_policy
    return load_policy(_read(args.config), getattr(args, "vdom", None))


# ------------------------------------------------------------------ model & detection
def cmd_parse(args):
    P = _policy(args)
    out = {"vdom": P.vdom, "interfaces": P.interfaces, "rules": len(P.rules),
           "exact": sum(r.exact for r in P.rules), "opaque": sum(not r.exact for r in P.rules),
           "disabled_skipped": P.disabled, "ipv6_only_skipped": P.skipped_ipv6, "routes": len(P.routes),
           "opaque_rules": {r.policy_id: r.opaque_reasons for r in P.rules if not r.exact}}
    print(json.dumps(out, indent=2))


def cmd_detect(args):
    from .detect import DETECTORS
    P = _policy(args)
    methods = list(DETECTORS) if args.method == "all" else [args.method]
    rows = {}
    for m in methods:
        lim = args.ap_limit if m == "atomic" else args.limit
        res = DETECTORS[m](P, limit=lim)
        if res.failed:
            print(f"[{m}] failed: {res.failed}", file=sys.stderr)
            continue
        for r in res.rules:
            rows.setdefault(r.policy_id, {"policy_id": r.policy_id, "seq": r.seq,
                                          "name": P.rules[r.seq].name, "status": r.status})
            rows[r.policy_id][f"{m}_labels"] = ";".join(r.labels)
            if m == "effective":
                rows[r.policy_id].update(collective=r.collective, type_undecided=r.type_undecided,
                                         downward_undecided=r.downward_undecided,
                                         generalises=";".join(r.generalises), correlates=";".join(r.correlates),
                                         opaque_unreachable=r.opaque_unreachable, note=r.note)
    rows = sorted(rows.values(), key=lambda x: x["seq"])
    fields = sorted({k for r in rows for k in r}, key=lambda k: (k != "seq", k != "policy_id", k))
    w = csv.DictWriter(open(args.out, "w", newline="", encoding="utf-8") if args.out else sys.stdout, fieldnames=fields)
    w.writeheader(); w.writerows(rows)
    if args.out:
        print(f"wrote {len(rows)} rules to {args.out}", file=sys.stderr)


def cmd_generate(args):
    from .generator import GenParams, generate
    gp = GenParams(n_rules=args.rules, seed=args.seed, n_interfaces=args.interfaces, overlap=args.overlap,
                   max_nesting=args.nesting, opaque_share=args.opaque, group_fraction=args.group_fraction)
    g = generate(gp)
    os.makedirs(args.out, exist_ok=True)
    base = os.path.join(args.out, f"policy_n{args.rules}_s{args.seed}")
    open(base + ".conf", "w", encoding="utf-8").write(g.config)
    json.dump({"params": vars(gp), "truth": g.truth}, open(base + "_truth.json", "w", encoding="utf-8"), indent=1)
    print(base + ".conf")


def cmd_enumcheck(args):
    from .e2.runner import enum_check
    r = enum_check(args.policies, args.rules, args.seed, save_dir=args.save_dir)
    print(json.dumps({k: v for k, v in r.items() if k != "mismatches"}, indent=2))
    if r["mismatches"]:
        print("MISMATCHES (first 50):", json.dumps(r["mismatches"], indent=1))
        sys.exit(1)


def cmd_interpcheck(args):
    from .detect.interpret import run
    st = run(args.policies, args.seed, exhaustive_only=args.exhaustive)
    out = {k: v for k, v in st.__dict__.items() if k != "violations"}
    out["violations"] = len(st.violations)
    print(json.dumps(out, indent=2))
    if st.violations:
        print("VIOLATIONS (first 50):", json.dumps(st.violations[:50], indent=1))
        sys.exit(1)


# ------------------------------------------------------------------ E1
def cmd_e1_testpolicy(args):
    from .e1.testpolicy import build
    text = build(args.interfaces, args.seed, gateway=args.gateway, set_interface_ips=args.set_interface_ips)
    # The FortiGate script runner rejects a file whose lines start with '#' ("Configuration file error"),
    # so the notes go to the console and the file holds CLI commands only.
    notes = [l for l in text.splitlines() if l.startswith("#")]
    cli = "\n".join(l for l in text.splitlines() if not l.startswith("#")) + "\n"
    open(args.out, "w", encoding="utf-8", newline="\n").write(cli)
    for l in notes:
        print(l)
    print(args.out)


def cmd_e1_adapt(args):
    from .e1.adapt import adapt, parse_ids
    txt = adapt(_read(args.config), parent=args.parent, lab_port=args.lab_port,
                drop_policies=parse_ids(args.drop_policies or []))
    open(args.out, "w", encoding="utf-8", newline="\n").write(txt)
    print(f"wrote {args.out} ({txt.count(chr(10))} lines); load it on the LAB unit only, after a backup")


def cmd_e1_probes(args):
    from .e1.probes import generate_probes, write_probes
    P = _policy(args)
    probes = generate_probes(P, args.n, args.seed, only_interfaces=args.only_interfaces)
    write_probes(probes, args.out)
    ex = sum(p.deciding_exact for p in probes)
    print(f"{len(probes)} probes ({ex} decided by exactly modelled rules) -> {args.out}")


def cmd_e1_lookup(args):
    from .e1.lookup import RestLookup
    from .e1.probes import read_probes
    token = os.environ.get(args.token_env)
    if not token:
        sys.exit(f"set the API token in the environment variable {args.token_env} (never on the command line)")
    probes = read_probes(args.probes)
    c = RestLookup(args.host, token, args.vdom, verify=not args.insecure, cafile=args.cafile, delay=args.delay)
    n = c.run(probes, args.out, args.platform, limit=100 if args.pilot else None)
    print(f"{n} new answers appended to {args.out}")
    if args.pilot:
        print("Pilot done: open the file and check that 'policy_id' is filled for every answer.")


def cmd_e1_boundscheck(args):
    from .e1.bounds import check, write_outside
    from .e1.compare import load_answers
    from .e1.probes import read_probes
    P = _policy(args)
    res = check(P, read_probes(args.probes), load_answers(args.answers, args.platform))
    print(f"model predictions not reproduced: {res['mismatched_predictions']} (must be 0)")
    for k, v in sorted(res["counts"].items()):
        print(f"  {k}: {v}")
    write_outside(res["outside"], args.out)
    print(f"answers outside the bounds: {len(res['outside'])} -> {args.out}")


def cmd_e1_cli(args):
    from .e1.lookup import cli_commands, parse_cli_output
    from .e1.probes import read_probes
    probes = read_probes(args.probes)
    if args.session_log:
        recs = parse_cli_output(_read(args.session_log), probes, args.platform)
        with open(args.out, "a", encoding="utf-8") as fh:
            for r in recs:
                fh.write(json.dumps(r) + "\n")
        print(f"{len(recs)} answers parsed -> {args.out}")
    else:
        open(args.out, "w", encoding="utf-8").write("\n".join(cli_commands(probes)) + "\n")
        print(f"commands -> {args.out}")


def cmd_e1_compare(args):
    from . import manifest
    from .e1.compare import compare, load_answers, write_outputs
    from .e1.probes import read_probes
    P = _policy(args)
    probes = read_probes(args.probes)
    res = compare(P, probes, load_answers(args.answers, args.platform))
    import hashlib
    raw = open(args.config, "rb").read()
    res["setup"] = {"vdom": P.vdom, "policies_enabled": len(P.rules), "policies_disabled": len(P.disabled),
                    "exact_rules": sum(r.exact for r in P.rules),
                    "rules_bounded_only_at_vip": sum(set(r.opaque_reasons) == {"vip-destination"} for r in P.rules),
                    "interfaces": len(P.interfaces), "routes": len(P.routes),
                    "config_sha256": hashlib.sha256(raw).hexdigest(), "probes": len(probes)}
    write_outputs(res, args.out_prefix, args.platform)
    manifest.write(f"{args.out_prefix}_{args.platform}_manifest.json", vars(args),
                   [args.config, args.probes, args.answers, f"{args.out_prefix}_{args.platform}_summary.json"])
    e = res["exact"]
    print(f"[{args.platform}] exact rules: {e['agree']}/{e['n']} = {100 * e['rate']:.3f}% "
          f"(95% CI {100 * e['ci95'][0]:.3f}-{100 * e['ci95'][1]:.3f}); disagreements: {len(res['disagreements'])}; "
          f"policy-ID agreement: {e['id_agree']}/{e['n']}; acceptance (100% on exact flows) met: {res['acceptance_met']}")


def cmd_e1_table(args):
    from .e1.compare import table1_markdown
    res = {}
    for item in args.summaries:
        plat, path = item.split("=", 1)
        res[plat] = json.load(open(path, encoding="utf-8"))
    print(table1_markdown(res))


def cmd_live_sample(args):
    from .e1.live import sample_live_flows, write_flows
    P = _policy(args)
    hosts = dict(h.split("=", 1) for h in args.hosts)
    flows = sample_live_flows(P, hosts, args.n, args.seed)
    write_flows(flows, args.out)
    print(f"{len(flows)} flows -> {args.out}")


def cmd_live_send(args):
    from .e1.live import send_flows
    flows = list(csv.DictReader(open(args.flows, encoding="utf-8")))
    print(f"sent {send_flows(flows, args.src_ip)} flows from {args.src_ip}")


def cmd_live_compare(args):
    from .e1.live import compare_live, parse_traffic_log
    flows = list(csv.DictReader(open(args.flows, encoding="utf-8")))
    res = compare_live(flows, parse_traffic_log(_read(args.log)))
    rows = res.pop("rows")
    json.dump(res, open(args.out, "w", encoding="utf-8"), indent=2)
    print(json.dumps(res, indent=2))


# ------------------------------------------------------------------ E2 & production
def cmd_e2_run(args):
    from . import manifest
    from .e2.runner import run_grid
    gen = dict(overlap=args.overlap, max_nesting=args.nesting, opaque_share=args.opaque,
               group_fraction=args.group_fraction)
    path = run_grid(args.out, args.sizes, args.seeds, args.methods, args.limit, args.ap_limit, args.timeout, gen,
                    repeats=args.repeats)
    manifest.write(os.path.join(args.out, "manifest.json"), vars(args), [path])
    print(path)


def cmd_e2_summary(args):
    from .e2.runner import summarise
    print(json.dumps(summarise(args.dir), indent=2, default=str))


def cmd_e2_figure(args):
    from .report.figures import fig2
    print(fig2(os.path.join(args.dir, "e2_runs.csv"), args.out, args.lang))


def cmd_e2_memory(args):
    from .e2.runner import run_memory
    path = run_memory(args.dir, args.sizes, args.seeds, args.methods)
    print("Written:", path)


def cmd_reproduce_e2(args):
    """One command for the whole of E2: enumeration check (reduced policies saved), the timed grid,
    the traced-memory pass, the tables and both figures, all under one output folder."""
    import contextlib, io, types
    from . import manifest
    from .e2.runner import enum_check, run_grid, run_memory
    out = args.out
    os.makedirs(out, exist_ok=True)
    print("[1/5] enumeration check", flush=True)
    r = enum_check(args.policies, 8, 1000, save_dir=os.path.join(out, "enumcheck"))
    with open(os.path.join(out, "enumcheck.json"), "w", encoding="utf-8") as f:
        json.dump(r, f, indent=2)
    if r["mismatches"]:
        print("enumeration check found mismatches; stopping (see enumcheck.json)")
        sys.exit(1)
    print("[2/5] timed grid", flush=True)
    gen = dict(overlap=args.overlap, max_nesting=2, opaque_share=0.05, group_fraction=args.group_fraction)
    path = run_grid(out, args.sizes, args.seeds, ["effective", "pairwise", "atomic"], 100_000, 2_000_000,
                    3600, gen, repeats=args.repeats)
    print("[3/5] memory pass", flush=True)
    run_memory(out, args.sizes, [s for s in args.seeds if s in range(42, 52)] or args.seeds[:10],
               ["effective", "pairwise", "atomic"])
    print("[4/5] tables", flush=True)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        cmd_e2_table(types.SimpleNamespace(dir=out, size=None))
    with open(os.path.join(out, "table2.md"), "w", encoding="utf-8") as f:
        f.write(buf.getvalue())
    print("[5/5] figures", flush=True)
    from .report.figures import fig2
    for lang in ("en", "ar"):
        fig2(os.path.join(out, "e2_runs.csv"), os.path.join(out, f"fig2_{lang}.pdf"), lang)
    manifest.write(os.path.join(out, "manifest.json"), vars(args), [path])
    print("Done:", out)


def cmd_e2_downward(args):
    """Fourth review: causes of the downward redundancies missed by pairwise detection,
    pairwise with the implicit deny as a final rule, pooled counts and excluded rules."""
    from .e2.downward import analyse, summarise
    os.makedirs(args.out, exist_ok=True)
    path = analyse(args.sizes, args.seeds, os.path.join(args.out, "e2_downward.jsonl"))
    s = summarise(path)
    with open(os.path.join(args.out, "e2_downward_summary.json"), "w", encoding="utf-8") as f:
        json.dump(s, f, indent=2)
    print(json.dumps(s, indent=2))


def cmd_e2_table(args):
    """Table II (per type: support, TP/FP/FN and P/R for exact and pairwise detection, with micro and
    macro averages), the collective-coverage table and the cost table (Section VI-B)."""
    from .detect.common import TYPES
    rows = [r for r in csv.DictReader(open(os.path.join(args.dir, "e2_runs.csv"), encoding="utf-8")) if r["ok"] == "True" and not r["failed"]]
    if args.size:
        rows = [r for r in rows if int(r["n_rules"]) == args.size]

    def fnum(x):
        try:
            v = float(x)
            return None if math.isnan(v) else v
        except (TypeError, ValueError):
            return None

    def stat(method, key):
        # per seed: mean over sizes; then mean [min-max] over seeds
        by_seed = {}
        for r in rows:
            v = fnum(r.get(key))
            if r["method"] == method and v is not None:
                by_seed.setdefault(r["seed"], []).append(v)
        vals = [sum(v) / len(v) for v in by_seed.values()]
        if not vals:
            return "n/a"
        return f"{sum(vals) / len(vals):.3f} [{min(vals):.3f}–{max(vals):.3f}]"

    def count(method, key):
        return sum(int(fnum(r.get(key)) or 0) for r in rows if r["method"] == method)

    seeds = sorted({r["seed"] for r in rows})
    print(f"Runs: {len(rows)} ({len(seeds)} seeds). Counts are summed over all runs; P and R are mean [min–max] over seeds.\n")
    print("| Anomaly type | Support | Exact TP/FP/FN | Exact P | Exact R | Pairwise TP/FP/FN | Pairwise P | Pairwise R |")
    print("|---|---|---|---|---|---|---|---|")
    for t in TYPES:
        sup = count("effective", "TP_" + t) + count("effective", "FN_" + t)
        tri = lambda m: f"{count(m, 'TP_' + t)}/{count(m, 'FP_' + t)}/{count(m, 'FN_' + t)}"
        print(f"| {t} | {sup} | {tri('effective')} | {stat('effective', 'P_' + t)} | {stat('effective', 'R_' + t)} | "
              f"{tri('pairwise')} | {stat('pairwise', 'P_' + t)} | {stat('pairwise', 'R_' + t)} |")
    print(f"| **Micro average** | – | – | {stat('effective', 'precision_all')} | {stat('effective', 'recall_all')} | – | "
          f"{stat('pairwise', 'precision_all')} | {stat('pairwise', 'recall_all')} |")
    print(f"| **Macro average** | – | – | {stat('effective', 'precision_macro')} | {stat('effective', 'recall_macro')} | – | "
          f"{stat('pairwise', 'precision_macro')} | {stat('pairwise', 'recall_macro')} |")
    cross = [json.loads(l) for l in open(os.path.join(args.dir, "e2_cross.jsonl"), encoding="utf-8")]
    if args.size:
        cross = [c for c in cross if c["n_rules"] == args.size]
    # collective coverage per size
    print("\n| Rules | Collectively covered (injected) | Missed by pairwise (injected) | Collectively covered (all rules, exact) | Missed by pairwise (all rules) |")
    print("|---|---|---|---|---|")
    truth_counts = {}
    for c in cross:
        tf = os.path.join(args.dir, f"policy_n{c['n_rules']}_s{c['seed']}_truth.json")
        if os.path.exists(tf):
            tr = json.load(open(tf, encoding="utf-8"))["truth"]
            truth_counts.setdefault(c["n_rules"], 0)
            truth_counts[c["n_rules"]] += sum(1 for v in tr.values() if v.get("collective"))
    for n in sorted({c["n_rules"] for c in cross}):
        cs = [c for c in cross if c["n_rules"] == n]
        print(f"| {n} | {truth_counts.get(n, 'n/a')} | {sum(c.get('collective_missed_injected', 0) for c in cs)} | "
              f"{sum(c['collective_all'] for c in cs) if all('collective_all' in c for c in cs) else 'n/a'} | "
              f"{sum(c.get('collective_missed_all', 0) for c in cs)} |")
    # cost per size (median over seeds)
    memf = os.path.join(args.dir, "e2_memory.csv")
    mem = {}
    if os.path.exists(memf):
        for r in csv.DictReader(open(memf, encoding="utf-8")):
            if r["ok"] == "True" and r["mem_peak_mb"]:
                mem.setdefault((int(r["n_rules"]), r["method"]), []).append(float(r["mem_peak_mb"]))
    memhead = "Detection memory, traced peak (MB)" if mem else "Memory above baseline (MB)"
    print(f"\n| Rules | Method | Partition (s) | Detection (s) | Total (s) | {memhead} | Peak boxes | Atoms | Unresolved |")
    print("|---|---|---|---|---|---|---|---|---|")
    med = lambda xs: sorted(xs)[len(xs) // 2] if xs else None
    for n in sorted({int(r["n_rules"]) for r in rows}):
        for m in ("effective", "atomic", "pairwise"):
            sel = [r for r in rows if int(r["n_rules"]) == n and r["method"] == m]
            if not sel:
                continue
            g = lambda k: med([v for v in (fnum(r.get(k)) for r in sel) if v is not None])
            fmt = lambda v, d=3: "–" if v is None else f"{v:.{d}f}"
            print(f"| {n} | {m} | {fmt(g('prep_s')) if m == 'atomic' else '–'} | {fmt(g('detect_s'))} | {fmt(g('time_s'))} | "
                  f"{(fmt(med(mem.get((n, m), [])), 2) + ' (' + str(len(mem.get((n, m), []))) + ')') if mem else fmt(med([fnum(r['peak_rss_mb']) - fnum(r['rss_before_mb']) for r in sel if fnum(r.get('peak_rss_mb')) is not None and fnum(r.get('rss_before_mb')) is not None]), 1)} | {fmt(g('peak_boxes'), 0)} | {fmt(g('atoms'), 0) if m == 'atomic' else '–'} | "
                  f"{sum(int(fnum(r.get('unresolved')) or 0) for r in sel)} |")
    comp = sum(c.get("eff_vs_atomic_compared", 0) for c in cross)
    agr = sum(c.get("eff_vs_atomic_agree", 0) for c in cross)
    failed = [r for r in csv.DictReader(open(os.path.join(args.dir, "e2_runs.csv"), encoding="utf-8")) if r["ok"] != "True" or r["failed"]]
    # paired recall differences (exact - pairwise) per size, with effect size
    from .e2.runner import summarise
    pr = summarise(args.dir).get("paired_recall_effective_minus_pairwise", {})
    if pr:
        print("\n| Rules | Mean recall difference | 95% bootstrap CI | Wilcoxon p (exact, two-sided) | Rank-biserial r | Differences |")
        print("|---|---|---|---|---|---|")
        for n in sorted(pr, key=int):
            d = pr[n]
            f3 = lambda v: "n/a" if v is None else f"{v:.3f}"
            print(f"| {n} | {d['mean']:.4f} | [{d['ci95'][0]:.4f}, {d['ci95'][1]:.4f}] | {f3(d['wilcoxon_p'])} | "
                  f"{f3(d.get('rank_biserial'))} | {', '.join(f'{x:.3f}' for x in d['diffs'])} |")
    # generator characteristics (mean over seeds)
    gs = {}
    for c in cross:
        tf = os.path.join(args.dir, f"policy_n{c['n_rules']}_s{c['seed']}_truth.json")
        if os.path.exists(tf):
            st = json.load(open(tf, encoding="utf-8")).get("gen_stats")
            if st:
                gs.setdefault(c["n_rules"], []).append(st)
    if gs:
        print("\n| Rules | Overlapping an earlier rule | With address groups | With service groups | Opaque | "
              "Anomaly-group rules | Control groups | Groups by type | Source prefix lengths |")
        print("|---|---|---|---|---|---|---|---|---|")
        for n in sorted(gs):
            L = gs[n]
            mean = lambda k: sum(x[k] for x in L) / len(L)
            pct = lambda k: f"{100 * mean(k) / mean('rules'):.1f}%"
            types, plens = {}, {}
            for x in L:
                for k, v in x["groups_by_type"].items():
                    types[k] = types.get(k, 0) + v
                for k, v in x["src_prefix_lengths"].items():
                    plens[k] = plens.get(k, 0) + v
            tot = sum(plens.values())
            print(f"| {n} | {pct('rules_overlapping_an_earlier_rule')} | {pct('rules_with_address_groups')} | "
                  f"{pct('rules_with_service_groups')} | {pct('opaque_rules')} | {pct('anomaly_group_rules')} | "
                  f"{mean('control_groups'):.1f} | " + ", ".join(f"{k}: {v}" for k, v in sorted(types.items())) + " | "
                  + ", ".join(f"/{k}: {100 * v / tot:.0f}%" if k != "range" else f"range: {100 * v / tot:.0f}%" for k, v in sorted(plens.items(), key=lambda kv: (kv[0] == "range", int(kv[0]) if kv[0] != "range" else 0))) + " |")
    print(f"\nEffective vs atomic agreement: {agr}/{comp}" + (f" = {100 * agr / comp:.3f}%" if comp else ""))
    print(f"Failed or timed-out runs: {len(failed)}" + (" (" + "; ".join(f"{r['method']} n={r['n_rules']} seed={r['seed']}: {r['failed'] or r['error']}" for r in failed[:10]) + ")" if failed else ""))


def cmd_production(args):
    from . import manifest
    from .detect import DETECTORS
    import time
    P = _policy(args)
    os.makedirs(args.out, exist_ok=True)
    res = {}
    summary = {"rules": len(P.rules), "opaque": sum(not r.exact for r in P.rules)}
    for m, f in DETECTORS.items():
        t = time.perf_counter()
        r = f(P, limit=args.ap_limit if m == "atomic" else args.limit)
        summary[f"{m}_time_s"] = time.perf_counter() - t
        summary[f"{m}_failed"] = r.failed
        res[m] = r
        json.dump([x.to_dict() for x in r.rules], open(os.path.join(args.out, f"{m}_labels.json"), "w", encoding="utf-8"))
    eff = res["effective"].by_id()
    pair = res["pairwise"].by_id()
    atom = res["atomic"].by_id() if not res["atomic"].failed else {}
    coll = [pid for pid, r in eff.items() if r.covered and r.collective]
    confirmed = [pid for pid in coll if atom.get(pid) and atom[pid].covered and atom[pid].collective]
    missed = [pid for pid in coll if not ({"shadowing", "upward_redundancy"} & set(pair[pid].labels))]
    summary.update(collective_found=len(coll), collective_confirmed_by_atomic=len(confirmed),
                   collective_missed_by_pairwise=len(missed),
                   unresolved=sum(r.status == "unresolved" for r in eff.values()),
                   collective_rule_ids=coll)
    json.dump(summary, open(os.path.join(args.out, "production_summary.json"), "w", encoding="utf-8"), indent=2)
    manifest.write(os.path.join(args.out, "manifest.json"), vars(args), [args.config])
    print(json.dumps(summary, indent=2))


def cmd_anonymise(args):
    from .anonymise import anonymise
    key = os.environ.get(args.key_env)
    if not key:
        sys.exit(f"set the anonymisation key in the environment variable {args.key_env}")
    open(args.out, "w", encoding="utf-8").write(anonymise(_read(args.config), key.encode()))
    print(args.out)


def cmd_gui(args):
    from .gui.server import serve
    serve(args.workspace, args.port, not args.no_browser)


def main(argv: List[str] = None):
    ap = argparse.ArgumentParser(prog="fgverify", description=__doc__)
    sp = ap.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_):
        p = sp.add_parser(name, help=help_)
        p.set_defaults(fn=fn)
        return p

    p = add("parse", cmd_parse, "summarise a FortiOS configuration as the model sees it")
    p.add_argument("config"); p.add_argument("--vdom")
    p = add("detect", cmd_detect, "classify anomalies in a configuration")
    p.add_argument("config"); p.add_argument("--vdom"); p.add_argument("--out")
    p.add_argument("--method", default="effective", choices=["effective", "pairwise", "atomic", "all"])
    p.add_argument("--limit", type=int, default=100_000); p.add_argument("--ap-limit", type=int, default=2_000_000)
    p = add("generate", cmd_generate, "generate a synthetic policy with reference labels")
    p.add_argument("--rules", type=int, default=100); p.add_argument("--seed", type=int, default=42)
    p.add_argument("--interfaces", type=int, default=6); p.add_argument("--overlap", type=float, default=0.4)
    p.add_argument("--nesting", type=int, default=2); p.add_argument("--opaque", type=float, default=0.05)
    p.add_argument("--group-fraction", type=float, default=0.5); p.add_argument("--out", default="generated")
    p = add("enumcheck", cmd_enumcheck, "check both exact detectors against exhaustive enumeration")
    p.add_argument("--policies", type=int, default=500); p.add_argument("--rules", type=int, default=8)
    p.add_argument("--seed", type=int, default=1000)
    p.add_argument("--save-dir", default=None, help="write each reduced policy and its enumerated labels as JSON here")
    p = add("interpcheck", cmd_interpcheck, "check the effective-region detector under every admissible interpretation of opaque rules")
    p.add_argument("--policies", type=int, default=1000); p.add_argument("--seed", type=int, default=11)
    p.add_argument("--exhaustive", action="store_true", help="only policies whose interpretations can all be enumerated")

    p = add("e1-testpolicy", cmd_e1_testpolicy, "write the E1 test policy (CLI) for the lab unit")
    p.add_argument("--interfaces", nargs="+", default=["port1", "port2", "port3"], help="WAN LAN DMZ"); p.add_argument("--seed", type=int, default=3)
    p.add_argument("--gateway", help="next hop of the default route via the WAN interface (lab network)")
    p.add_argument("--set-interface-ips", action="store_true", help="also set LAN/DMZ interface addresses (10.10.0.1/16, 172.20.0.1/16)")
    p.add_argument("--out", default="e1_test_policy.conf")
    p = add("e1-adapt", cmd_e1_adapt, "turn a designed configuration into a CLI script for the lab unit")
    p.add_argument("config"); p.add_argument("--parent", default="lan"); p.add_argument("--lab-port", default="lan1")
    p.add_argument("--drop-policies", nargs="*", help="policy IDs to delete first, e.g. 1 9001-9036"); p.add_argument("--out", required=True)
    p = add("e1-probes", cmd_e1_probes, "generate probe flows from the device's configuration export")
    p.add_argument("config"); p.add_argument("--vdom"); p.add_argument("--n", type=int, default=10_000)
    p.add_argument("--seed", type=int, default=7); p.add_argument("--out", default="probes.csv")
    p.add_argument("--only-interfaces", nargs="+", help="interfaces whose link is up on the device (e.g. wan lan1 lan2)")
    p = add("e1-lookup", cmd_e1_lookup, "query the device's policy lookup through the REST API")
    p.add_argument("--probes", required=True); p.add_argument("--host", required=True)
    p.add_argument("--platform", required=True); p.add_argument("--out", default="answers.jsonl")
    p.add_argument("--token-env", default="FGT_TOKEN"); p.add_argument("--vdom", default="root")
    p.add_argument("--insecure", action="store_true", help="accept a self-signed certificate (lab only)")
    p.add_argument("--cafile"); p.add_argument("--delay", type=float, default=0.05)
    p.add_argument("--pilot", action="store_true", help="first 100 probes only")
    p = add("e1-boundscheck", cmd_e1_boundscheck, "check every device answer against the model's bounds")
    p.add_argument("config"); p.add_argument("--vdom"); p.add_argument("--probes", required=True)
    p.add_argument("--answers", required=True); p.add_argument("--platform", required=True)
    p.add_argument("--out", default="bounds_outside.csv")
    p = add("e1-cli", cmd_e1_cli, "write CLI lookup commands, or parse a saved SSH session")
    p.add_argument("--probes", required=True); p.add_argument("--out", required=True)
    p.add_argument("--session-log"); p.add_argument("--platform", default="device")
    p = add("e1-compare", cmd_e1_compare, "compare model and device; writes summary, disagreements, manifest")
    p.add_argument("config"); p.add_argument("--vdom"); p.add_argument("--probes", required=True)
    p.add_argument("--answers", required=True); p.add_argument("--platform", required=True)
    p.add_argument("--out-prefix", default="e1")
    p = add("e1-table", cmd_e1_table, "Table I from summaries: PLATFORM=summary.json ...")
    p.add_argument("summaries", nargs="+")
    p = add("live-sample", cmd_live_sample, "sample flows for the live-traffic check")
    p.add_argument("config"); p.add_argument("--vdom"); p.add_argument("--hosts", nargs="+", required=True,
                                                                    help="INTERFACE=HOST_IP ...")
    p.add_argument("--n", type=int, default=300); p.add_argument("--seed", type=int, default=11)
    p.add_argument("--out", default="live_flows.csv")
    p = add("live-send", cmd_live_send, "send the sampled flows from this host")
    p.add_argument("--flows", required=True); p.add_argument("--src-ip", required=True)
    p = add("live-compare", cmd_live_compare, "match a traffic-log export to the sampled flows")
    p.add_argument("--flows", required=True); p.add_argument("--log", required=True); p.add_argument("--out", default="live_summary.json")

    p = add("e2-run", cmd_e2_run, "run the E2 grid (sizes x seeds x detectors)")
    p.add_argument("--out", default="e2_results")
    p.add_argument("--sizes", type=int, nargs="+", default=[50, 100, 250, 500, 1000, 2500, 5000])
    p.add_argument("--seeds", type=int, nargs="+", default=list(range(42, 72)))
    p.add_argument("--methods", nargs="+", default=["effective", "pairwise", "atomic"])
    p.add_argument("--limit", type=int, default=100_000); p.add_argument("--ap-limit", type=int, default=2_000_000)
    p.add_argument("--timeout", type=float, default=3600)
    p.add_argument("--overlap", type=float, default=0.4); p.add_argument("--nesting", type=int, default=2)
    p.add_argument("--opaque", type=float, default=0.05)
    p.add_argument("--repeats", type=int, default=5, help="timing repetitions per run (median time, max memory)")
    p.add_argument("--group-fraction", type=float, default=0.5,
                   help="share of generated rules that receive an injected covering group (0 = overlap scenario, no injection)")
    p = add("e2-memory", cmd_e2_memory, "second pass: traced peak memory of each detection on the saved policies")
    p.add_argument("dir")
    p.add_argument("--sizes", type=int, nargs="+", default=[50, 100, 250, 500, 1000, 2500, 5000])
    p.add_argument("--seeds", type=int, nargs="+", default=list(range(42, 52)))
    p.add_argument("--methods", nargs="+", default=["effective", "pairwise", "atomic"])
    p = add("e2-downward", cmd_e2_downward, "analyse pairwise downward-redundancy misses and excluded rules (fourth review)")
    p.add_argument("--out", default="results/e2_downward")
    p.add_argument("--sizes", type=int, nargs="+", default=[50, 100, 250, 500, 1000, 2500, 5000])
    p.add_argument("--seeds", type=int, nargs="+", default=list(range(42, 72)))
    p = add("reproduce-e2", cmd_reproduce_e2, "reproduce all of E2 in one command (check, grid, memory, tables, figures)")
    p.add_argument("--out", default="results/e2_reproduce")
    p.add_argument("--sizes", type=int, nargs="+", default=[50, 100, 250, 500, 1000, 2500, 5000])
    p.add_argument("--seeds", type=int, nargs="+", default=list(range(42, 72)))
    p.add_argument("--repeats", type=int, default=5); p.add_argument("--policies", type=int, default=500)
    p.add_argument("--overlap", type=float, default=0.4); p.add_argument("--group-fraction", type=float, default=0.5)
    p = add("e2-summary", cmd_e2_summary, "aggregate an E2 results folder"); p.add_argument("dir")
    p = add("e2-figure", cmd_e2_figure, "draw Fig. 2 from an E2 results folder")
    p.add_argument("dir"); p.add_argument("--out", default="fig2_runtime.pdf"); p.add_argument("--lang", default="en")
    p = add("e2-table", cmd_e2_table, "print Table II from an E2 results folder")
    p.add_argument("dir"); p.add_argument("--size", type=int)
    p = add("production", cmd_production, "run all detectors on an (anonymised) production configuration")
    p.add_argument("config"); p.add_argument("--vdom"); p.add_argument("--out", default="production_results")
    p.add_argument("--limit", type=int, default=100_000); p.add_argument("--ap-limit", type=int, default=2_000_000)
    p = add("anonymise", cmd_anonymise, "prefix-preserving anonymisation of a configuration")
    p.add_argument("config"); p.add_argument("--out", required=True); p.add_argument("--key-env", default="FGV_KEY")

    p = add("gui", cmd_gui, "start the graphical interface in the browser (127.0.0.1 only)")
    p.add_argument("--workspace", default="workspace"); p.add_argument("--port", type=int, default=8765)
    p.add_argument("--no-browser", action="store_true")

    args = ap.parse_args(argv)
    for attr in ("out", "out_prefix"):          # create the parent folder of any output path
        v = getattr(args, attr, None)
        if v and os.path.dirname(v):
            os.makedirs(os.path.dirname(v), exist_ok=True)
    args.fn(args)


if __name__ == "__main__":
    main()
