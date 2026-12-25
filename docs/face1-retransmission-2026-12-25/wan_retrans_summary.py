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

recs=[r for r in load(r'F:\410-F50\scripts\_face1\face1b.pcap') if r[1]==13]
g=defaultdict(list)
for r in recs: g[(r[2],r[3],r[4],r[5],r[6],r[8],r[9])].append(r[0])
ev=[]
for k,ts in g.items():
    ts.sort(); cl=[[ts[0]]]
    for t in ts[1:]:
        if t-cl[-1][-1] < 0.05: cl[-1].append(t)
        else: cl.append([t])
    if len(cl)>1:
        ev.append((k,[c[0] for c in cl]))

from collections import Counter
c=Counter(); delay=[]
for k,cl in ev:
    src,sp,dst,dp,seq,flags,plen=k
    d='client->server' if src.startswith('10.') else 'server->client'
    typ='data' if plen>0 else ('FIN' if flags&1 else ('SYN' if flags&2 else 'ACK'))
    c[(d,typ)]+=1
    delay.append(round((cl[1]-cl[0])*1000))
print('events:',len(ev))
for k,v in c.items(): print(' ',k,v)
print('retrans delay ms:',sorted(delay))
print('median delay', sorted(delay)[len(delay)//2])
print('conns with retrans:', len(set(k[1] for k,_ in ev if k[2].startswith('10.')) | set(k[3] for k,_ in ev if not k[2].startswith('10.'))) if False else len(set((k[1] if k[2].startswith('10.') else k[3]) for k,_ in ev)))
# how many events are client data (TLS handshake/request) vs server data
for k,cl in ev:
    src,sp,dst,dp,seq,flags,plen=k
    print(('C>S' if src.startswith('10.') else 'S>C'), 'len=%d'%plen, 'seq=%d'%seq, 'flags=%x'%flags, 'gap=%dms'%round((cl[1]-cl[0])*1000))