"""Theorem 1: the effective-region detector against every admissible interpretation.

Exact labels must hold under every choice of M_j with B_j^- <= M_j <= B_j^+; a
robust label is either reported or the rule is marked undecided or unresolved.
"""
from fgverify.detect import interpret


def test_detector_sound_and_no_silent_miss_sampled():
    st = interpret.run(150, seed=3)
    assert st.violations == []
    assert st.exact_rules > 0 and st.unresolved > 0


def test_detector_sound_and_no_silent_miss_exhaustive():
    st = interpret.run(60, seed=4, exhaustive_only=True)
    assert st.violations == []
    assert st.interpretations > 60


def test_mixed_ipv6_policy_is_flagged():
    from fgverify.fortios.objects import load_policy
    from fgverify.detect import effective
    cfg = """config system interface
    edit "port1"
        set ip 10.0.0.1 255.255.255.0
    next
    edit "port2"
        set ip 10.1.0.1 255.255.255.0
    next
end
config firewall address
    edit "all"
    next
end
config firewall address6
    edit "all"
    next
end
config firewall policy
    edit 1
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set srcaddr6 "all"
        set dstaddr6 "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
    edit 2
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set srcaddr6 "all"
        set dstaddr6 "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""
    pol = load_policy(cfg)
    res = effective.detect(pol).rules
    assert res[1].covered and "removal not recommended" in res[1].note


def _ex_policy(opaque_r2=False):
    """Section I example on a reduced domain: source 0..255 (10.0.0.x), one interface pair, one service."""
    from fgverify.model import Rule, Policy
    U = ((0, 0), (0, 0), (0, 255), (0, 0), (0, 0))
    lo = ((0, 0), (0, 0), (0, 127), (0, 0), (0, 0)); hi = ((0, 0), (0, 0), (128, 255), (0, 0), (0, 0))
    r1 = Rule("1", 0, "deny", [lo], [lo])
    r2 = Rule("2", 1, "deny", [] if opaque_r2 else [hi], [hi], opaque_reasons=["schedule"] if opaque_r2 else [])
    r3 = Rule("3", 2, "accept", [U], [U])
    return Policy([r1, r2, r3], ["i0"], U)


def test_hand_example_collective_coverage():
    from fgverify.detect import effective, pairwise
    res = effective.detect(_ex_policy()).rules
    # E3 = B3 \ (B1 u B2) = empty, no single earlier rule contains B3, earlier action differs
    assert res[2].covered and res[2].collective and "shadowing" in res[2].labels
    assert res[2].generalises == ["1", "2"]  # r1 and r2 are strictly inside r3 with the other action
    assert "shadowing" not in pairwise.detect(_ex_policy()).rules[2].labels


def test_hand_example_opaque_rule_blocks_the_label():
    from fgverify.detect import effective
    res = effective.detect(_ex_policy(opaque_r2=True)).rules
    # with r2 scheduled, its inner set is empty: E3 = 128..255 is non-empty, r3 decides it under I-,
    # and removing r3 would turn accept into the implicit deny, so no label is the robust answer
    assert not res[2].covered
    assert not {"shadowing", "upward_redundancy", "downward_redundancy"} & set(res[2].labels)
    assert res[2].generalises == ["1"]      # generalization is computed between exact rules only
