# obol

| | |
|---|---|
| **Category** | Reverse Engineering |
| **Difficulty** | Medium |
| **Author** | yanganyi |
| **Phase** | Wave 2 |

**Challenge Description:**

> in the end itll be okay, if its not okay its not the end

---

## Solve script

```python
import argparse
import hashlib
from pathlib import Path
import zipfile
import struct

def rol(v, n, bits=32):
    m = (1 << bits) - 1
    v &= m
    n %= bits
    return ((v << n) | (v >> ((bits - n) % bits))) & m

def ror(v, n, bits=32):
    return rol(v, -n, bits)

def crypt(data, key, salt):
    out = bytearray()
    for i in range(0, len(data), 32):
        block = hashlib.sha256(key + salt + struct.pack('<I', i // 32)).digest()
        out.extend(a ^ b for a, b in zip(data[i:i + 32], block))
    return bytes(out)

def solve(folder):
    with zipfile.ZipFile(folder/'obol.apk') as z:data=z.read('lib/arm64-v8a/libobol.so')
    at=data.index(b'OBL2');target=data[at+4:at+28];salt=data[at+28:at+44]
    state=0x9f;physical=bytearray()
    for i,t in enumerate(target):
        c=(ror(t^((i*31+0x4b)&255),3,8)-state)&255
        physical.append(c);state=(rol(state^c,1,8)+0x3d)&255
    carry=0x67;receipt=bytearray()
    for i in range(24):
        c=ror(physical[(i*7+5)%24]^carry,i%7+1,8);receipt.append(c);carry=(carry+c+i*11)&255
    cipher=data[at+44:at+44+29]
    plain=crypt(cipher,hashlib.sha256(physical).digest(),salt)
    end=plain.find(b'}');assert end>=0
    return receipt.decode(),plain[:end+1].decode()

ap=argparse.ArgumentParser();ap.add_argument('dist',type=Path);args=ap.parse_args()
key,flag=solve(args.dist);print(key);print(flag)
```

## Flag

```text
GCTF26{paid_in_full_0c72e69b}
```
