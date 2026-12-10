"""Second revision: effect size, generator statistics, order-sensitive probes, count-based Table V."""
from fgverify.stats import rank_biserial
from fgverify.generator import GenParams, generate
from fgverify.e1.compare import compare, table1_markdown


def test_rank_biserial():
    assert rank_biserial([0.1, 0.2, 0.3]) == 1.0
    assert rank_biserial([-0.1, -0.2]) == -1.0
    assert rank_biserial([0, 0]) is None
    assert -1 < rank_biserial([0.3, -0.1, 0.2]) < 1


def test_generator_stats_consistent():
    g = generate(GenParams(n_rules=120, seed=5))
    st = g.stats
    assert st["rules"] == 120
    assert st["anomaly_group_rules"] + st["background_rules"] == 120
    assert sum(st["src_prefix_lengths"].values()) == 120
    assert 0 <= st["rules_overlapping_an_earlier_rule"] < 120
    assert st["opaque_rules"] <= st["background_rules"]


def test_order_sensitive_row_and_counts():
    from fgverify.model import Policy, Rule
    from fgverify.boxes import product
    U = [(0, 1), (0, 1), (0, 100), (0, 100), (0, 10)]
    r1 = Rule("1", 0, "deny", product([[(0, 1)], [(0, 1)], [(0, 50)], [(0, 100)], [(0, 10)]]),
              product([[(0, 1)], [(0, 1)], [(0, 50)], [(0, 100)], [(0, 10)]]))
    r2 = Rule("2", 1, "accept", product([[x] for x in U]), product([[x] for x in U]))
    pol = Policy(rules=[r1, r2], interfaces=["a", "b"], universe=tuple(U))
    probes = [dict(probe_id="0", kind="random", model_decision="deny", model_policy="1", deciding_exact="True",
                   features="subnet", n_matching="2"),
              dict(probe_id="1", kind="corner", model_decision="accept", model_policy="2", deciding_exact="True",
                   features="subnet", n_matching="1")]
    res = compare(pol, probes, {0: "1", 1: "2"})
    assert res["per_feature"]["Order-sensitive (>= 2 matching rules)"]["n"] == 1
    assert res["random_stratum"]["n"] == 1 and res["acceptance_met"] is True
    md = table1_markdown({"FG": res})
    assert "1 / 1" in md and "Clopper-Pearson" in md


_BASE = """config system interface
    edit "wan"
        set ip 192.0.2.1 255.255.255.0
    next
    edit "lan"
        set ip 10.0.0.1 255.255.255.0
    next
end
{settings}config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
{extra}    next
end
"""


def _load(settings="", extra=""):
    from fgverify.fortios import load_policy
    return load_policy(_BASE.format(settings=settings, extra=extra))


def test_plain_rule_is_exact():
    P = _load()
    assert P.rules[0].exact and P.rules[0].inner


def test_central_nat_makes_rules_opaque():
    P = _load(settings="config system settings\n    set central-nat enable\nend\n")
    r = P.rules[0]
    assert "central-nat" in r.opaque_reasons and r.inner == []


def test_consolidated_mode_makes_rules_opaque():
    P = _load(settings="config system settings\n    set consolidated-firewall-mode enable\nend\n")
    r = P.rules[0]
    assert "consolidated-mode" in r.opaque_reasons and r.inner == []


def test_ztna_and_device_conditions_are_identity():
    for line in ('        set ztna-status enable\n', '        set ztna-ems-tag "EMS1_ZTNA_tag"\n',
                 '        set src-vendor-mac "1"\n'):
        r = _load(extra=line).rules[0]
        assert "identity" in r.opaque_reasons and r.inner == [], line
