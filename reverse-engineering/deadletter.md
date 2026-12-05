# deadletter

| | |
|---|---|
| **Category** | Reverse Engineering |
| **Difficulty** | Medium |
| **Author** | yanganyi |
| **Phase** | Wave 2 |

**Challenge Description:**

> the first to apologise is the bravest. the first to forgive is the strongest. the first to forget is the happiest

---

## Solve script

```python
import argparse
from pathlib import Path
import re
import struct
import hashlib

def rol(v, n, bits=32):
    m = (1 << bits) - 1
    v &= m
    n %= bits
    return ((v << n) | (v >> ((bits - n) % bits))) & m

def ror(v, n, bits=32):
    return rol(v, -n, bits)

def fnv(data):
    s=2166136261
    for b in data:s=((s^b)*16777619)&0xffffffff
    return s

def solve(folder):
    data=(folder/'return.dlr').read_bytes();assert data[:4]==b'DLR2'
    count,off,total,checksum=struct.unpack_from('<4I',data,4)
    assert total==len(data) and fnv(data[:16])==checksum
    texts=[];seen=set()
    for _ in range(count):
        assert off not in seen;seen.add(off)
        nxt,n,nl,_,nonce,h=struct.unpack_from('<IIHHII',data,off)
        name=bytes(b^((nonce>>(8*(i%4)))&255)^((i*23+0x5d)&255) for i,b in enumerate(data[off+20:off+20+nl])).decode()
        body=data[off+20+nl:off+20+nl+n];state=nonce^0x91e10da5;prev=0;plain=bytearray()
        for i,c in enumerate(body):
            b=((ror(c,i%7+1,8)-prev)&255)^(rol(state,7)&255)
            state=(rol(state^((b+i*0x9e3779b9)&0xffffffff),9)+0x7f4a7c15)&0xffffffff
            plain.append(b);prev=c
        assert fnv(plain)==h;texts.append((name,plain.decode()));off=nxt
    assert off==0
    lines=[line for _,text in texts for line in text.splitlines()]
    a=next(x for x in lines if x.startswith('GCTF26{'));start=lines.index(a)
    for b in lines[start+1:]:
        if b.endswith('}'):
            flag=a+b;assert re.fullmatch(r'GCTF26\{[a-z0-9_]+\}',flag);return texts,flag
    raise RuntimeError('reference incomplete')

ap=argparse.ArgumentParser();ap.add_argument('dist',type=Path);args=ap.parse_args()
texts,flag=solve(args.dist)
for name,text in texts:print(name+'\n'+text)
print(flag)
```

## Flag

```text
GCTF26{return_to_sender_93b71ea4}
```
