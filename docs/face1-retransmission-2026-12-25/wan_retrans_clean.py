import struct
from collections import defaultdict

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

def fls(f):
    return ''.join(v for k,v in [(2,'S'),(16,'A'),(8,'P'),(1,'F'),(4,'R')] if f&k)

THRESH=0.05
for path in [r'F:\410-F50\scripts\_face1\face1.pcap', r'F:\410-F50\scripts\_face1\face1b.pcap']:
    recs=[r for r in load(path) if r[1]==13]
    sh=set((r[2],r[3],r[4],r[5]) for r in recs if r[5]==18108)
    # connection id by client port
    groups=defaultdict(list)
    for r in recs:
        groups[(r[2],r[3],r[4],r[5],r[6],r[8],r[9])].append(r[0])
    events=[]
    for k,ts in groups.items():
        ts.sort(); clusters=[[ts[0]]]
        for t in ts[1:]:
            if t-clusters[-1][-1] < THRESH: clusters[-1].append(t)
            else: clusters.append([t])
        if len(clusters)>1: events.append((k, [ (min(c),max(c),len(c)) for c in clusters]))
    print('===',path.split('\\')[-1], 'sipa_eth0 recs',len(recs), 'conns',len(sh), 'retrans events (gap>%.2fs):'%THRESH, len(events))
    byc=defaultdict(int); conns=set()
    for k,cl in events:
        conns.add(k[1]); 
        typ = 'data' if k[6]>0 else ('FIN' if k[5]&1 else ('SYN' if k[5]&2 else 'ACK'))
        byc[typ]+=1
        print('  port %d %s seq=%d flags=%s len=%d clusters=%s' % (k[1],'c2s' if k[2].startswith('10.') else 's2c', k[4], fls(k[5]), k[6], [(round(a,3), round(b,3)) for a,b,_ in cl]))
    print('  events by type:',dict(byc),'conns affected:',len(conns))