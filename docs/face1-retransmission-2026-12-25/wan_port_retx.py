import struct
from collections import defaultdict
from datetime import datetime, timezone, timedelta

def load(path):
    data=open(path,'rb').read(); off=24; recs=[]
    while off+16<=len(data):
        ts,tu,incl,orig=struct.unpack('<IIII',data[off:off+16]); off+=16
        p=data[off:off+incl]; off+=incl
        proto,_,ifidx,hatype,pkttype,halen,addr=struct.unpack('!HHiHBB8s',p[:20]); p=p[20:]
        if proto!=0x0800 or len(p)<20: continue
        ihl=(p[0]&0xf)*4; tlen=struct.unpack('!H',p[2:4])[0]
        if p[9]!=6: continue
        src='.'.join(map(str,p[12:16])); dst='.'.join(map(str,p[16:20]))
        t=p[ihl:tlen]; sport,dport=struct.unpack('!HH',t[:4]); seq,ack=struct.unpack('!II',t[4:12])
        doff=(t[12]>>4)*4; flags=t[13]; plen=tlen-ihl-doff
        recs.append((ts+tu/1e6, ifidx, src,sport,dst,dport,seq,ack,flags,plen))
    return recs

recs=[r for r in load(r'F:\410-F50\scripts\_face1\face1b.pcap') if r[1]==13]
# retrans per client port
g=defaultdict(list)
for r in recs: g[(r[2],r[3],r[4],r[5],r[6],r[8],r[9])].append(r[0])
retx=defaultdict(int)
for k,ts in g.items():
    ts.sort(); cl=[[ts[0]]]
    for t in ts[1:]:
        if t-cl[-1][-1] < 0.05: cl[-1].append(t)
        else: cl.append([t])
    if len(cl)>1: retx[k[1] if k[0].startswith('10.') else k[3]] += 1

# per client port duration from src 10.x
byport=defaultdict(list)
for r in recs:
    if r[2].startswith('10.'): byport[r[3]].append(r[0])
    else: byport[r[5]].append(r[0])
ports=sorted(byport)
print('ports:',len(ports),'range',ports[0],ports[-1])
print('ports with retx:', {p:retx[p] for p in ports if retx.get(p)})
print('count affected:',sum(1 for p in ports if retx.get(p)))
print('durations (ms) all: median %.0f max %.0f' % (sorted([(max(v)-min(v))*1000 for v in byport.values()])[len(ports)//2], max((max(v)-min(v))*1000 for v in byport.values())))
print('durations with retx:', sorted(round((max(byport[p])-min(byport[p]))*1000) for p in ports if retx.get(p)))
print('durations without retx (median):', sorted(round((max(byport[p])-min(byport[p]))*1000) for p in ports if not retx.get(p))[45])
# map port -> request index by order (ports ascending should match request order)
# curl csv times: compare pcap start epoch to local: epoch -> UTC+8
for p in ports[:3]:
    t=min(byport[p]); print('port',p, datetime.fromtimestamp(t, timezone(timedelta(hours=8))).strftime('%H:%M:%S.%f')[:-3])