import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SAMPLE = r'''
config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
    edit "port2"
        set ip 10.1.0.1 255.255.0.0
    next
    edit "port3"
    next
end
config system zone
    edit "lanzone"
        set interface "port2" "port3"
    next
end
config firewall address
    edit "net-a"
        set subnet 10.1.1.0 255.255.255.0
    next
    edit "net-b"
        set subnet 10.1.2.0/24
    next
    edit "rng"
        set type iprange
        set start-ip 10.1.3.10
        set end-ip 10.1.3.20
    next
    edit "web"
        set subnet 198.51.100.0 255.255.255.0
    next
    edit "fq"
        set type fqdn
        set fqdn "example.org"
    next
    edit "all"
    next
end
config firewall addrgrp
    edit "g1"
        set member "net-a" "net-b"
    next
    edit "g2"
        set member "g1" "rng"
    next
    edit "gfq"
        set member "net-a" "fq"
    next
end
config firewall vip
    edit "vip1"
        set extip 192.0.2.10
        set mappedip "10.1.9.9"
    next
end
config firewall service custom
    edit "HTTP"
        set tcp-portrange 80
    next
    edit "WEB"
        set tcp-portrange 80 443 8000-8080
    next
    edit "DNS"
        set tcp-portrange 53
        set udp-portrange 53
    next
    edit "PING"
        set protocol ICMP
        set icmptype 8
    next
    edit "GRE"
        set protocol IP
        set protocol-number 47
    next
    edit "SRCP"
        set tcp-portrange 9000:1000-2000
    next
end
config firewall service group
    edit "sg"
        set member "HTTP" "DNS"
    next
end
config firewall policy
    edit 10
        set name "web-in"
        set srcintf "port1"
        set dstintf "lanzone"
        set srcaddr "all"
        set dstaddr "g2"
        set action accept
        set schedule "always"
        set service "WEB"
    next
    edit 3
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "net-a"
        set action deny
        set schedule "always"
        set service "HTTP"
    next
    edit 4
        set status disable
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
    next
    edit 5
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "g1"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "PING" "GRE"
    next
    edit 6
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "gfq"
        set action accept
        set schedule "always"
        set service "sg"
    next
    edit 7
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "vip1"
        set action accept
        set schedule "always"
        set service "HTTP"
    next
    edit 8
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "net-b"
        set dstaddr "web"
        set action accept
        set schedule "always"
        set service "SRCP"
    next
    edit 9
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "net-a"
        set dstaddr "web"
        set srcaddr-negate enable
        set action deny
        set schedule "always"
        set service "ALL"
    next
    edit 11
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr6 "all"
        set dstaddr6 "all"
        set action accept
        set service "ALL"
    next
    edit 12
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "net-a"
        set dstaddr "web"
        set action accept
        set schedule "workhours"
        set groups "staff"
        set service "WEB"
    next
end
config router static
    edit 1
        set gateway 192.0.2.254
        set device "port1"
    next
    edit 2
        set dst 198.51.100.0 255.255.255.0
        set device "port1"
    next
end
'''
