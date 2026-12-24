import ipaddress

import pytest

from conftest import SAMPLE
from fgverify.fortios import load_policy
from fgverify.fortios.config_tree import ConfigSyntaxError, parse
from fgverify.model import service_code


def ip(s):
    return int(ipaddress.IPv4Address(s))


@pytest.fixture(scope="module")
def P():
    return load_policy(SAMPLE)


def test_order_disabled_ipv6(P):
    assert [r.policy_id for r in P.rules] == ["10", "3", "5", "6", "7", "8", "9", "12"]
    assert P.disabled == ["4"]
    assert P.skipped_ipv6 == ["11"]


def test_opaque_reasons(P):
    by = P.by_id()
    assert by["10"].exact and by["3"].exact
    assert by["5"].opaque_reasons == ["vip-destination"]   # destination 'all' includes the VIP address
    assert "fqdn" in by["6"].opaque_reasons
    assert "vip" in by["7"].opaque_reasons
    assert "source-port" in by["8"].opaque_reasons
    assert "srcaddr-negate" in by["9"].opaque_reasons
    assert {"schedule", "identity"} <= set(by["12"].opaque_reasons)
    assert by["12"].inner == []          # conjunctive conditions: nothing certain
    assert "nested-group" in by["10"].features and "zone" in by["10"].features


def test_decisions_first_match(P):
    p1, p2, p3 = (P.iface_index(x) for x in ("port1", "port2", "port3"))
    http = service_code(6, 80)
    # rule 10 (accept, zone + nested group incl. range) precedes rule 3 (deny)
    assert P.decide([p1, p2, ip("1.2.3.4"), ip("10.1.1.5"), http]) == ("accept", "10", True)
    assert P.decide([p1, p3, ip("1.2.3.4"), ip("10.1.3.15"), service_code(6, 8050)]) == ("accept", "10", True)
    # outside the range -> no match in rule 10; rule 3 needs net-a
    d = P.decide([p1, p3, ip("1.2.3.4"), ip("10.1.3.21"), http])
    assert d[0] == "deny" and d[1] is None
    # ICMP echo and GRE in rule 5
    assert P.decide([p2, p1, ip("10.1.2.9"), ip("8.8.8.8"), service_code(1, 8 * 256 + 0)])[1] == "5"
    assert P.decide([p2, p1, ip("10.1.2.9"), ip("8.8.8.8"), service_code(47, 0)])[1] == "5"
    assert P.decide([p2, p1, ip("10.1.2.9"), ip("8.8.8.8"), service_code(1, 0)])[1] != "5"


def test_uncertain_when_opaque_may_match(P):
    p1, p2 = P.iface_index("port1"), P.iface_index("port2")
    # destination in gfq's fqdn part could match rule 6 (opaque) -> uncertain
    dec, pid, certain = P.decide([p1, p2, ip("1.2.3.4"), ip("203.0.113.7"), service_code(17, 53)])
    assert certain is False


def test_routes_longest_prefix(P):
    assert P.route(ip("198.51.100.7")) == "port1"
    assert P.route(ip("10.1.200.1")) == "port2"
    assert P.route(ip("8.8.8.8")) == "port1"   # default route


def test_syntax_errors():
    with pytest.raises(ConfigSyntaxError):
        parse("config firewall policy\n edit 1\n set action accept\n")
    with pytest.raises(ConfigSyntaxError):
        parse("next\n")


def test_multivdom():
    text = ("config global\nconfig system interface\nedit \"p1\"\nnext\nend\nend\nconfig vdom\nedit \"A\"\n"
            "config firewall policy\nedit 1\nset srcintf \"p1\"\nset dstintf \"p1\"\nset srcaddr \"all\"\n"
            "set dstaddr \"all\"\nset service \"ALL\"\nset action accept\nnext\nend\nnext\nedit \"B\"\nnext\nend\n")
    PA = load_policy(text, "A")
    assert len(PA.rules) == 1 and PA.interfaces == ["p1"]
    with pytest.raises(ValueError):
        load_policy(text)          # two VDOMs: must choose


def test_vip_destinations_are_never_claimed():
    """VIP policies and match-vip deny policies take priority for traffic to a VIP;
    the model must not decide such flows, nor use them as coverage."""
    from fgverify.detect import effective
    text = """config system interface
    edit "wan"
        set ip 192.0.2.1 255.255.255.0
    next
    edit "lan"
        set ip 10.0.0.1 255.255.255.0
    next
end
config firewall vip
    edit "web"
        set extip 192.0.2.80
        set mappedip "10.0.0.80"
        set extintf "wan"
    next
end
config firewall policy
    edit 1
        set srcintf "wan"
        set dstintf "lan"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set schedule "always"
        set service "ALL"
    next
    edit 2
        set srcintf "wan"
        set dstintf "lan"
        set srcaddr "all"
        set dstaddr "web"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""
    P = load_policy(text)
    vip = 0xC0000250                       # 192.0.2.80
    flow = [0, 1, 0x08080808, vip, 6 * 65536 + 443]
    decision, pid, certain = P.decide(flow)
    assert certain is False                # the device lets policy 2 win; the model must not claim
    other = [0, 1, 0x08080808, 0xC0000251, 6 * 65536 + 443]
    assert P.decide(other) == ("deny", "1", True)
    res = {r.policy_id: r for r in effective.detect(P).rules}
    assert not res["2"].labels or res["2"].type_undecided    # never reported shadowed by policy 1


def test_match_vip_deny_outer_covers_vip_on_any_egress():
    """A deny rule with match-vip may match VIP traffic after DNAT on any egress interface."""
    from fgverify.fortios.objects import load_policy
    from fgverify.boxes import boxset_contains_point
    import ipaddress
    cfg = """
config system interface
    edit "wan"
    next
    edit "lan1"
    next
    edit "guest"
    next
end
config firewall vip
    edit "v1"
        set extip 192.0.2.10
        set mappedip "10.0.0.10"
        set extintf "wan"
    next
end
config firewall policy
    edit 5
        set srcintf "guest"
        set dstintf "lan1"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set schedule "always"
        set service "ALL"
        set match-vip enable
    next
end
"""
    pol = load_policy(cfg)
    r = pol.rules[0]
    f = (pol.iface_index("guest"), pol.iface_index("wan"), int(ipaddress.ip_address("10.9.9.9")),
         int(ipaddress.ip_address("192.0.2.10")), 6 * 65536 + 443)
    assert boxset_contains_point(r.outer, f)
    assert not boxset_contains_point(r.inner, f)
