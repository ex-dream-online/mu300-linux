import struct
from collections import defaultdict
d=open(r'F:\410-F50\scripts\_face1\face1b.pcap','rb').read(); off=24; recs=[]
while off+16<=len(d):
    ts,tu,il,ol=struct.unpack('<IIII',d[off:off+16]); off+=16; p=d[off:off+il]; off+=il
    proto,_,ifidx,_,_,_,_=struct.unpack('!HHiHBB8s',p[:20]); p=p[20:]
    if proto!=0x0800: continue
    ihl=(p[0]&0xf)*4; tl=struct.unpack('!H',p[2:4])[0]
    if p[9]!=6: continue
    t=p[ihl:tl]; sp,dp=struct.unpack('!HH',t[:4]); seq,ack=struct.unpack('!II',t[4:12]); fl=t[13]; plen=tl-ihl-(t[12]>>4)*4
    recs.append((ts+tu/1e6, ifidx, '.'.join(map(str,p[12:16])),sp,'.'.join(map(str,p[16:20])),dp,seq,fl,plen))
recs=[r for r in recs if r[1]==13]
g=defaultdict(list)
for r in recs: g[(r[2],r[3],r[4],r[5],r[6],r[7],r[8])].append(r[0])
trans=0; retx=0
for k,ts in g.items():
    ts.sort(); n=1
    for a,b in zip(ts,ts[1:]):
        if b-a>=0.05: n+=1
    trans+=n; retx+=n-1
print('unique transmissions:',trans,'retrans:',retx,'ratio %.1f%%'%(100*retx/trans))