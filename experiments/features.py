"""Per-feature test suite: one small FortiOS configuration per feature, read by the parser.

For each feature the suite records the model status of the rule that uses it
(exact / bounded with a non-empty inner set / bounded with an empty inner set /
skipped as out of scope) and the opaque reasons, and checks a hand-computed
expectation.  This is the model side; the device side is E1 (and the VM micro-tests).
"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from fgverify.fortios.objects import load_policy

HEAD = """config system interface
    edit "wan"
        set ip 192.0.2.1 255.255.255.0
    next
    edit "lan"
        set ip 10.1.0.1 255.255.0.0
    next
end
config router static
    edit 1
        set gateway 192.0.2.254
        set device "wan"
    next
end
config firewall address
    edit "all"
    next
    edit "net1"
        set subnet 10.1.1.0 255.255.255.0
    next
    edit "net2"
        set subnet 10.1.2.0 255.255.255.0
    next
    edit "host1"
        set subnet 10.1.1.10 255.255.255.255
    next
    edit "rng1"
        set type iprange
        set start-ip 10.1.3.5
        set end-ip 10.1.3.20
    next
    edit "fq1"
        set type fqdn
        set fqdn "www.example.com"
    next
    edit "geo1"
        set type geography
        set country "LY"
    next
    edit "dyn1"
        set type dynamic
        set sub-type sdn
    next
end
config firewall addrgrp
    edit "g1"
        set member "net1" "net2"
    next
    edit "g2"
        set member "g1" "host1"
    next
end
config firewall vip
    edit "vip1"
        set extip 192.0.2.10
        set mappedip "10.1.1.10"
        set extintf "wan"
    next
end
config firewall service custom
    edit "ALL"
        set protocol IP
    next
    edit "HTTPS"
        set tcp-portrange 443
    next
    edit "web"
        set tcp-portrange 80 8080-8090
    next
    edit "dns"
        set udp-portrange 53
    next
    edit "echo"
        set protocol ICMP
        set icmptype 8
    next
    edit "srcport"
        set tcp-portrange 443:1024-2048
    next
end
config firewall service group
    edit "sg1"
        set member "web" "dns"
    next
end
config firewall schedule recurring
    edit "always"
        set day sunday monday tuesday wednesday thursday friday saturday
    next
    edit "work"
        set start 08:00
        set end 17:00
        set day sunday monday tuesday wednesday thursday
    next
end
config firewall schedule onetime
    edit "old"
        set start "00:00 2024/01/01"
        set end "00:00 2024/01/02"
    next
end
"""


def pol(extra="", src='"net1"', dst='"net2"', svc='"HTTPS"', action="accept", srcintf="lan", dstintf="wan"):
    return f"""config firewall policy
    edit 1
        set srcintf "{srcintf}"
        set dstintf "{dstintf}"
        set srcaddr {src}
        set dstaddr {dst}
        set action {action}
        set schedule "always"
        set service {svc}
{extra}    next
end
"""


CASES = [
    # name, policy text, expected status, expected reasons subset
    ("IPv4 subnet", pol(), "exact", []),
    ("Single host /32", pol(src='"host1"'), "exact", []),
    ("Address range", pol(src='"rng1"'), "exact", []),
    ("Address group, two levels", pol(src='"g2"'), "exact", []),
    ("TCP port ranges", pol(svc='"web"'), "exact", []),
    ("ICMP type", pol(svc='"echo"'), "exact", []),
    ("Service group", pol(svc='"sg1"'), "exact", []),
    ("Any protocol (ALL)", pol(svc='"ALL"'), "exact", []),
    ("Deny rule", pol(action="deny"), "exact", []),
    ("Deny rule with match-vip", pol(action="deny", extra="        set match-vip enable\n"), "bounded", ["vip-destination"]),
    ("Disabled rule", pol(extra="        set status disable\n"), "skipped", []),
    ("FQDN address", pol(dst='"fq1"'), "bounded-empty", ["fqdn"]),
    ("Geography address", pol(src='"geo1"', srcintf="wan", dstintf="lan", dst='"net1"'), "bounded-empty", ["geography"]),
    ("Dynamic (SDN) address", pol(dst='"dyn1"'), "bounded-empty", ["dynamic"]),
    ("Internet-service destination", pol(dst='"net2"', extra='        set internet-service enable\n        set internet-service-name "Microsoft-Office365"\n'), "bounded-empty", ["internet-service"]),
    ("Recurring schedule", pol(extra='        set schedule "work"\n'), "bounded-empty", ["schedule"]),
    ("Expired one-time schedule", pol(extra='        set schedule "old"\n'), "bounded-empty", ["schedule"]),
    ("User group", pol(extra='        set groups "staff"\n'), "bounded-empty", ["identity"]),
    ("Negated destination", pol(dst='"net2"', extra="        set dstaddr-negate enable\n"), "bounded-empty", ["dstaddr-negate"]),
    ("Service restricting source port", pol(svc='"srcport"'), "bounded-empty", ["source-port"]),
    ("VIP destination", pol(src='"all"', dst='"vip1"', srcintf="wan", dstintf="lan"), "bounded-empty", ["vip"]),
    ("Rule to all with a VIP configured", pol(dst='"all"'), "bounded", ["vip-destination"]),
    ("IPv6-only policy", pol(src="", dst="", extra='        set srcaddr6 "all"\n        set dstaddr6 "all"\n').replace("        set srcaddr \n", "").replace("        set dstaddr \n", ""), "skipped", []),
]


def classify(text):
    P = load_policy(HEAD + text)
    if not P.rules:
        return "skipped", [], P
    r = P.rules[0]
    if r.exact:
        return "exact", [], P
    return ("bounded-empty" if not r.inner else "bounded"), list(r.opaque_reasons), P


def main():
    rows = []
    for name, text, exp, reasons in CASES:
        try:
            st, rs, P = classify(text)
            ok = st == exp and all(any(x in y for y in rs) for x in reasons)
            rows.append(dict(feature=name, status=st, reasons=rs, expected=exp, ok=ok))
        except Exception as e:  # a parser error is a result too
            rows.append(dict(feature=name, status="error", reasons=[repr(e)[:120]], expected=exp, ok=False))
    for r in rows:
        print(f"{'OK ' if r['ok'] else 'BAD'} {r['feature']:36s} {r['status']:14s} {r['reasons']}")
    json.dump(rows, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "features.json"), "w"), indent=1)
    return rows


if __name__ == "__main__":
    main()
