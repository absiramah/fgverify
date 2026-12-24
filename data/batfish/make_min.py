"""Build a minimal FortiOS config for Batfish: only the blocks and statements the
policy analysis needs. Rules, objects and their values are copied unchanged."""
import re, sys
KEEP = {
 'config system interface': {'vdom','ip','type','vlanid','interface','status'},
 'config system zone': {'interface','intrazone'},
 'config firewall address': {'type','subnet','start-ip','end-ip','fqdn'},
 'config firewall addrgrp': {'member'},
 'config firewall service custom': {'protocol','tcp-portrange','udp-portrange','sctp-portrange','icmptype','icmpcode','protocol-number'},
 'config firewall service group': {'member'},
 'config firewall policy': {'name','srcintf','dstintf','srcaddr','dstaddr','service','action','status'},
}
IFTYPES={'physical','vlan','loopback','aggregate','redundant','tunnel'}
def build(text, host):
    L=text.split('\n')
    if L[0].startswith('FortiGate-30G # '): L[0]=L[0][16:]
    out=['config system global', f'    set hostname "{host}"','end']
    stats={}
    i=0; top=None
    while i<len(L):
        l=L[i]
        if l.startswith('config ') and l in KEEP:
            top=l; out.append(l); i+=1; depth=0; kept=dropped=0
            while i<len(L) and not (L[i]=='end' and depth==0):
                s=L[i].strip()
                if s.startswith('config '): depth+=1
                elif s=='end': depth-=1
                elif depth==0 and (s.startswith('edit ') or s=='next'):
                    out.append(L[i])
                elif depth==0 and s.startswith('set '):
                    key=s.split()[1]
                    val=s.split(None,2)[2] if len(s.split())>2 else ''
                    ok=key in KEEP[top]
                    if ok and top=='config system interface' and key=='type' and val not in IFTYPES: ok=False
                    if ok and top=='config system interface' and key=='ip' and val.split()[-1]=='0.0.0.0': ok=False
                    if ok and top=='config firewall service custom' and key=='protocol' and val=='TCP/UDP/UDP-Lite/SCTP': ok=False
                    if ok and top=='config firewall address' and key=='type' and val in ('ipmask',): ok=False
                    if ok and (val.count('"')%2==1 or val=="''"): ok=False
                    if ok: out.append(L[i]); kept+=1
                    else: dropped+=1
                i+=1
            out.append('end'); stats[top]=(kept,dropped); top=None
        elif l.startswith('config ') and l.count(' ')>=1 and not L[i].startswith(' '):
            # skip whole top-level block
            depth=1; i+=1
            while i<len(L) and depth>0:
                s=L[i].strip()
                if s.startswith('config '): depth+=1
                elif s=='end': depth-=1
                i+=1
            continue
        i+=1
    # interfaces without a supported type: Batfish needs one; mark them physical
    res=[];inif=False;cur=[]
    for l in out:
        if l=='config system interface': inif=True; res.append(l); continue
        if inif and l=='end': inif=False; res.append(l); continue
        if inif:
            cur.append(l)
            if l.strip()=='next':
                if not any(x.strip().startswith('set type ') for x in cur):
                    cur.insert(-1,'        set type physical'); stats['iface_type_added']=stats.get('iface_type_added',0)+1
                res.extend(cur); cur=[]
            continue
        res.append(l)
    return '\n'.join(res)+'\n', stats
if __name__=='__main__':
    for host,src,dst in [a.split(',') for a in sys.argv[1:]]:
        t,st=build(open(src,encoding='utf-8',errors='replace').read(),host)
        open(dst,'w').write(t); print(host,st)
