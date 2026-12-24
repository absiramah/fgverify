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


def test_multiline_quoted_values_in_full_configuration():
    """A full configuration holds replacement messages whose quoted HTML spans many lines,
    including lines that start with '#'; the parser must keep them inside one value."""
    from fgverify.fortios.config_tree import parse
    text = ('config system replacemsg mail "email-block"\n'
            '    set buffer "<!DOCTYPE html>\n<html>\n# not a comment\n<p class=\\"x\\">a</p>\n</html>"\n'
            'end\n'
            'config firewall policy\n    edit 1\n        set name "a b"\n    next\nend\n')
    root = parse(text)
    assert root.configs["firewall policy"].edits[0][1].first("name") == "a b"
    buf = next(b for k, b in root.configs.items() if k.startswith("system replacemsg")).first("buffer")
    assert buf.startswith("<!DOCTYPE html>") and "# not a comment" in buf


def test_probes_respect_reverse_path_and_avoid_invalid_addresses():
    """FG-30G pilot: the device answers error_unknown_source_route when the source is not
    routed back through the ingress interface, and no policy for network addresses or 0.0.0.0."""
    from fgverify.e1.testpolicy import build
    from fgverify.e1.probes import generate_probes
    from fgverify.fortios import load_policy
    text = build(["wan", "lan1", "lan2"], gateway="192.0.2.1", set_interface_ips=True)
    P = load_policy(text)
    probes = generate_probes(P, 3000, only_interfaces=["wan", "lan1", "lan2"])
    ip = lambda s: sum(int(x) << k for x, k in zip(s.split("."), (24, 16, 8, 0)))
    for p in probes:
        assert P.route(ip(p.src)) == p.srcintf and P.route(ip(p.dst)) == p.dstintf
        for a in (p.src, p.dst):
            top = int(a.split(".")[0])
            assert top not in (0, 127) and top < 224 and a not in ("10.10.0.0", "10.10.255.255", "172.20.0.0", "172.20.255.255")


def test_e1_adapt_designed_policy():
    """e1-adapt: parent interface renamed, WAN/admin/DHCP dropped, default deny made explicit, groups local."""
    from fgverify.e1.adapt import adapt
    from fgverify.fortios.config_tree import parse
    src = '''#config-version=FGT30G-7.6.7
config system admin
    edit "admin"
        set password secret
    next
end
config system interface
    edit "wan"
        set mode dhcp
    next
    edit "lan"
        set ip 10.10.1.1 255.255.255.0
        set allowaccess ping https fabric
    next
    edit "STAFF"
        set vdom "root"
        set ip 10.10.20.1 255.255.255.0
        set interface "lan"
        set vlanid 20
    next
end
config user group
    edit "G1"
        set group-type fsso-service
        set member "CN=X"
    next
end
config firewall policy
    edit 1
        set srcintf "lan" "STAFF"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set groups "G1"
    next
    edit 2
        set srcintf "STAFF"
        set dstintf "wan"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
end
'''
    out = adapt(src, drop_policies=[1, 9001])
    parse(out)
    assert "secret" not in out and "#" not in out and "fabric" not in out
    assert 'edit "wan"' not in out and 'set interface "lan1"' in out
    assert '"lan"' not in out and 'set srcintf "lan1" "STAFF"' in out
    assert out.count("set action deny") == 1 and "delete 9001" in out
    assert out.index("config user group") < out.rindex("config firewall policy")
    assert 'set member "fgv-lab-user"' in out
