import json
import math

from conftest import SAMPLE
from fgverify.anonymise import PrefixPreserving, anonymise
from fgverify.detect import effective
from fgverify.e1.compare import compare
from fgverify.e1.lookup import extract_policy_id, parse_cli_output
from fgverify.e1.live import compare_live, parse_traffic_log
from fgverify.e1.probes import generate_probes
from fgverify.e1.testpolicy import build
from fgverify.fortios import load_policy
from fgverify.generator import GenParams, generate
from fgverify.stats import bootstrap_mean_ci, clopper_pearson, wilcoxon_exact


def test_clopper_pearson_known_values():
    lo, hi = clopper_pearson(0, 10)
    assert lo == 0.0 and abs(hi - 0.3085) < 1e-3
    lo, hi = clopper_pearson(10000, 10000)
    assert hi == 1.0 and abs(lo - (0.025 ** (1 / 10000))) < 1e-6


def test_wilcoxon_and_bootstrap():
    assert wilcoxon_exact([0, 0, 0]) is None
    p = wilcoxon_exact([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0])
    assert abs(p - 0.001953125) < 1e-9
    lo, hi = bootstrap_mean_ci([1.0] * 10)
    assert lo == hi == 1.0


def test_probes_and_perfect_device():
    P = load_policy(SAMPLE)
    probes = generate_probes(P, n_min=2000, seed=1)
    assert len(probes) >= 2000
    rows = [{k: str(v) for k, v in p.__dict__.items()} for p in probes]
    # a device that behaves exactly like the model on certain flows
    answers = {int(r["probe_id"]): r["model_policy"] for r in rows if r["certain"] == "True"}
    res = compare(P, rows, answers)
    assert res["exact"]["n"] > 0 and res["exact"]["agree"] == res["exact"]["n"]
    # one wrong answer is found and listed
    k = next(int(r["probe_id"]) for r in rows if r["deciding_exact"] == "True" and r["model_policy"] != "0")
    answers[k] = "0" if P.by_id()[rows[k]["model_policy"]].action == "accept" else "10"
    res = compare(P, rows, answers)
    assert len(res["disagreements"]) == 1


def test_lookup_answer_parsing():
    assert extract_policy_id({"results": {"success": True, "policy_id": 7}}) == "7"
    assert extract_policy_id({"results": {"policyid": 0}}) == "0"
    assert extract_policy_id({"results": {"success": False}}) is None       # a failed query is not a deny
    assert extract_policy_id({"http_error": 500, "body": ""}) is None
    assert extract_policy_id({"status": "error", "results": {"policy_id": 3}}) is None
    assert extract_policy_id({"weird": 1}) is None
    probes = [{"probe_id": "0", "protocol": "17", "src": "10.187.1.100", "sport": "12345",
               "dst": "8.8.8.8", "dport": "53", "srcintf": "port2"}]
    text = "<src [10.187.1.100-12345] dst [8.8.8.8-53] proto udp dev port2> matches policy id: 0\n"
    assert parse_cli_output(text, probes, "X")[0]["policy_id"] == "0"


def test_live_log():
    log = parse_traffic_log('date=2026-12-01 srcip=10.1.1.5 srcport=50000 dstip=198.51.100.7 dstport=80 '
                            'proto=6 action="accept" policyid=10\n')
    flows = [{"flow_id": 0, "src": "10.1.1.5", "sport": 50000, "dst": "198.51.100.7", "dport": 80,
              "protocol": 6, "model_policy": "10", "certain": True}]
    r = compare_live(flows, log)
    assert r["matched_in_log"] == 1 and r["agree"] == 1


def test_anonymise_prefix_preserving_and_invariant():
    pp = PrefixPreserving(b"k")
    a, b = pp.map_int(0x0A010203), pp.map_int(0x0A0102FF)
    assert a >> 8 == b >> 8 and a != 0x0A010203
    g = generate(GenParams(n_rules=120, seed=3))
    P1, P2 = load_policy(g.config), load_policy(anonymise(g.config, b"secret"))
    assert [r.labels for r in effective.detect(P1).rules] == [r.labels for r in effective.detect(P2).rules]


def test_e1_testpolicy_parses():
    text = "config system interface\nedit \"port1\"\nnext\nedit \"port2\"\nnext\nedit \"port3\"\nnext\nend\n" + build()
    P = load_policy(text)
    assert len(P.rules) >= 30
    assert any(not r.exact for r in P.rules)
    feats = set(f for r in P.rules for f in r.features)
    assert {"subnet", "range", "nested-group", "tcp", "udp", "icmp", "zone"} <= feats


def test_cli_smoke(tmp_path, capsys):
    from fgverify.__main__ import main
    main(["generate", "--rules", "60", "--seed", "1", "--out", str(tmp_path)])
    conf = next(tmp_path.glob("*.conf"))
    out = tmp_path / "labels.csv"
    main(["detect", str(conf), "--method", "all", "--out", str(out)])
    assert out.read_text().count("\n") == 61
    main(["enumcheck", "--policies", "20"])
    assert '"effective_rate": 1.0' in capsys.readouterr().out


LAB_EXPORT = ('config system interface\n    edit "port1"\n        set ip 192.0.2.1 255.255.255.0\n    next\n'
              '    edit "port2"\n    next\n    edit "port3"\n    next\nend\n')


def _lab_policy():
    return load_policy(LAB_EXPORT + build(gateway="192.0.2.254", set_interface_ips=True))


def test_e1_probes_reach_every_reachable_rule():
    """Every exact rule with a non-empty effective region decides some probe,
    and no probe-less exact rule has one (routing-consistent test policy)."""
    from collections import Counter
    from fgverify.e1.probes import generate_probes
    P = _lab_policy()
    probes = generate_probes(P, 10_000)
    assert len(probes) >= 10_000
    deciding = Counter(p.model_policy for p in probes)
    res = {r.policy_id: r for r in effective.detect(P).rules}
    for r in P.rules:
        if not r.exact:
            continue
        covered = bool(res[r.policy_id].covered)
        assert (r.policy_id in deciding) == (not covered), r.policy_id
    assert deciding["0"] < 0.6 * len(probes)          # implicit deny does not dominate
    dis = [p for p in probes if p.kind == "disabled"]
    assert dis and all(p.target_rule in P.disabled for p in dis)   # disabled policies are exercised
    assert all(p.model_policy not in P.disabled for p in dis)     # ... and never decide a flow


def test_live_flows_cross_the_firewall():
    from fgverify.e1.live import sample_live_flows
    P = _lab_policy()
    flows = sample_live_flows(P, {"port2": "10.10.0.5", "port3": "172.20.1.9"}, n=200)
    ip = lambda s: sum(int(x) << k for x, k in zip(s.split("."), (24, 16, 8, 0)))
    assert flows and all(P.route(ip(f["dst"])) != f["srcintf"] for f in flows)


def test_outputs_create_folders(tmp_path):
    from fgverify.__main__ import main
    out = tmp_path / "a" / "b" / "tp.conf"
    main(["e1-testpolicy", "--out", str(out)])
    assert out.exists()
