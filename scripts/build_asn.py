#!/usr/bin/env python3
import bisect,gzip,ipaddress,os,re
from collections import defaultdict
from pathlib import Path

MIN_PEERS=int(os.getenv("MIN_RIS_PEERS","2"))
if not 1<=MIN_PEERS<=1000: raise SystemExit("MIN_RIS_PEERS must be between 1 and 1000")
jp=[]
for line in Path("work/jp_ipv4_consensus.txt").read_text().splitlines():
 s=line.strip()
 if s and not s.startswith("#"):
  n=ipaddress.ip_network(s,strict=True)
  if n.version!=4: raise SystemExit("IPv6 in IPv4 source")
  jp.append(n)
if not 10000<=len(jp)<=20000: raise SystemExit(f"Unexpected JP CIDRs: {len(jp)}")
jp=sorted(set(jp),key=lambda n:int(n.network_address)); starts=[int(n.network_address) for n in jp]

# RISwhois dump schemas supported:
#   origin-AS<TAB>prefix<TAB>num-peers
#   prefix<TAB>origin-AS-list<TAB>num-peers (newer tabular exports)
routes=defaultdict(set); rows=0
with gzip.open("work/riswhoisdump.IPv4.gz","rt",encoding="utf-8") as f:
 for ln,line in enumerate(f,1):
  s=line.strip()
  if not s or s.startswith(("%","#")): continue
  c=s.split("\t")
  if len(c)<3: raise SystemExit(f"Unknown RIS schema line {ln}: {s[:120]!r}")
  try:
   if "/" in c[0]:
    net=ipaddress.ip_network(c[0].strip(),strict=True)
    origin_text=c[1].strip()
    peers=int(c[2].strip())
   else:
    origin_text=c[0].strip()
    net=ipaddress.ip_network(c[1].strip(),strict=True)
    peers=int(c[2].strip())
   origins=[int(x) for x in re.findall(r"(?i)(?:AS)?([0-9]+)",origin_text)]
  except Exception as e: raise SystemExit(f"Bad RIS row {ln}: {e}")
  if net.version!=4 or not origins or any(not 1<=a<=4294967295 for a in origins) or peers<0:
   raise SystemExit(f"Bad values line {ln}")
  if peers>=MIN_PEERS:
   routes[net].update(origins); rows+=1
if rows<100000: raise SystemExit(f"RIS dump too small: {rows}")
ambiguous={n for n,a in routes.items() if len(a)!=1}
clean=[(n,next(iter(a))) for n,a in routes.items() if len(a)==1]
if len(clean)<50000: raise SystemExit(f"Too few unique-origin routes: {len(clean)}")

orgs={}
for line in Path("work/asn.txt").read_text(errors="replace").splitlines():
 p=line.split(None,1)
 if len(p)==2 and p[0].upper().startswith("AS"):
  try: orgs[int(p[0][2:])]=p[1].strip()
  except ValueError: pass

out=[]
for route,asn in clean:
 lo,hi=int(route.network_address),int(route.broadcast_address)
 i=max(0,bisect.bisect_right(starts,lo)-1)
 while i<len(jp):
  j=jp[i]; a,b=int(j.network_address),int(j.broadcast_address)
  if a>hi: break
  x,y=max(lo,a),min(hi,b)
  if x<=y:
   for part in ipaddress.summarize_address_range(ipaddress.IPv4Address(x),ipaddress.IPv4Address(y)):
    out.append((part,asn,orgs.get(asn,"")))
  i+=1
if len(out)<10000: raise SystemExit(f"Too few Japan ASN records: {len(out)}")
seen={}
for n,a,_ in out:
 if n in seen and seen[n]!=a: raise SystemExit(f"Conflicting origin for {n}: {seen[n]} vs {a}")
 seen[n]=a
out.sort(key=lambda x:(x[0].prefixlen,int(x[0].network_address)))
with open("work/asn_records.tsv","w") as f:
 for n,a,o in out: f.write(f"{n}\t{a}\t{o.replace(chr(9),' ')}\n")
print(f"Japan CIDRs={len(jp)} RIS rows={rows} ambiguous/multi-origin prefixes excluded={len(ambiguous)} records={len(out)}")
