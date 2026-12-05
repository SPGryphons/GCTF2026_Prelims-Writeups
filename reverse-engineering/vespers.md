# vespers

| | |
|---|---|
| **Category** | Reverse Engineering |
| **Difficulty** | Hard |
| **Author** | yanganyi |
| **Phase** | Wave 2 |

**Challenge Description:**

> some people are like slinkies. not really good for much, but bring a smile to your face when you push them down the stairs

---

## Solve script

```python
import argparse
import hashlib
from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM
from elftools.elf.elffile import ELFFile

def rol(v, n, bits=32):
    m = (1 << bits) - 1
    v &= m
    n %= bits
    return ((v << n) | (v >> ((bits - n) % bits))) & m

def crypt(data, key, salt):
    out = bytearray()
    for i in range(0, len(data), 32):
        block = hashlib.sha256(key + salt + struct.pack('<I', i // 32)).digest()
        out.extend(a ^ b for a, b in zip(data[i:i + 32], block))
    return bytes(out)

def recover_tasks(binary):
    with binary.open('rb') as f:
        elf=ELFFile(f);sec=elf.get_section_by_name('.text');text=sec.data();base=sec['sh_addr']
        segments=[s.data() for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True;found={};start=0
    wanted=['endbr64','mov','add','rol','xor','mov','xor','add','mov','xchg','mov','ret']
    while True:
        start=text.find(bytes.fromhex('f30f1efa'),start)
        if start<0:break
        ins=list(md.disasm(text[start:start+96],base+start));start+=1
        if [x.mnemonic for x in ins[:12]]!=wanted:continue
        mem=lambda x:next(o.mem.disp//4 for o in x.operands if o.type==X86_OP_MEM)
        a=mem(ins[1]);b=mem(ins[4]);c=mem(ins[7]);d=mem(ins[9])
        k0=ins[2].operands[1].imm&0xffffffff;k1=ins[6].operands[1].imm&0xffffffff;s=ins[3].operands[1].imm
        found[ins[0].address]=(a,b,c,d,k0,k1,s)
    assert len(found)==48
    for data in segments:
        for off in range(0,len(data)-48*8+1,8):
            addr=struct.unpack_from('<48Q',data,off)
            if len(set(addr))==48 and all(x in found for x in addr):return [found[x] for x in addr]
    raise RuntimeError('callback table not found')

def solve(folder):
    tasks=recover_tasks(folder/'vespers');data=(folder/'register').read_bytes();assert data[:4]==b'VSP2'
    count,ne,salt=struct.unpack_from('<HHI',data,4);assert count==48
    records=[]
    for i in range(count):
        raw=data[12+i*16:28+i*16]
        rec=bytes(x^(((salt>>(8*(j&3)))+i*19+j*7)&255) for j,x in enumerate(raw))
        records.append(struct.unpack('<IIHHI',rec))
    edges=[v^((salt+i*313)&65535) for i,v in enumerate(struct.unpack_from(f'<{ne}H',data,780))]
    dep=[0]*count
    for v in edges:dep[v]+=1
    ready={i:records[i][0] for i in range(count) if not dep[i]};order=[]
    while ready:
        u=min(ready,key=lambda i:(ready[i],records[i][1],i));tick=ready.pop(u);order.append(records[u][4])
        first,n=records[u][2:4]
        for v in edges[first:first+n]:
            dep[v]-=1
            if not dep[v]:ready[v]=tick+records[v][0]
    assert len(order)==count
    tail=780+ne*2;state=list(struct.unpack_from('<8I',data,tail))
    for slot in reversed(order):
        a,b,c,d,k0,k1,s=tasks[slot]
        state[a],state[d]=state[d],state[a]
        state[c]=(state[c]-(state[b]^k1))&0xffffffff
        state[b]^=rol((state[a]+k0)&0xffffffff,s)
    key=struct.pack('<8I',*state);n,=struct.unpack_from('<I',data,tail+48)
    return key.hex(),crypt(data[tail+52:tail+52+n],hashlib.sha256(key).digest(),data[tail+32:tail+48]).decode()

ap=argparse.ArgumentParser();ap.add_argument('dist',type=Path);args=ap.parse_args()
key,flag=solve(args.dist);print(key);print(flag)
```

## Flag

```text
GCTF26{nothing_arrives_in_order_28c6a1ef}
```
