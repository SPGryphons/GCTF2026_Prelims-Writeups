# palimpsest

| | |
|---|---|
| **Category** | Reverse Engineering |
| **Difficulty** | Hard |
| **Author** | yanganyi |
| **Phase** | Wave 1 |

**Challenge Description:**

> you cannot see your reflection in boiling water the same way you cannot see yourself in a state of anger. when the water calms, clarity comes

---

## Solve script

```python
import argparse
import hashlib
from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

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
    data=(folder/'leaves.dat').read_bytes()
    assert data[:4]==b'PLM4'
    root=data[4:20];pos=24;known=b''
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    for stage in range(4):
        n,=struct.unpack_from('<I',data,pos);salt=data[pos+4:pos+20]
        code=crypt(data[pos+20:pos+20+n],hashlib.sha256(root+known).digest(),salt);pos+=20+n
        ins=list(md.disasm(code,0));rounds=[];targets=[]
        for i,x in enumerate(ins):
            if x.mnemonic=='add' and x.op_str.startswith('ecx,'):
                rounds.append((x.operands[1].imm&0xffffffff,ins[i+1].operands[2].imm&0xffffffff,ins[i+3].operands[1].imm))
            if x.mnemonic=='cmp' and x.op_str.startswith(('eax,','edx,')):
                targets.append(x.operands[1].imm&0xffffffff)
        assert len(rounds)==9 and len(targets)==2
        l,r=targets
        for a,b,s in reversed(rounds):l,r=ror(r,s)^(((l+a)*b)&0xffffffff),l
        known+=struct.pack('<II',l,r)
    n,=struct.unpack_from('<I',data,pos);salt=data[pos+4:pos+20]
    flag=crypt(data[pos+20:pos+20+n],hashlib.sha256(root+known).digest(),salt).decode()
    return known.decode(),flag

ap=argparse.ArgumentParser();ap.add_argument('dist',type=Path);args=ap.parse_args()
key,flag=solve(args.dist);print(key);print(flag)
```

## Flag

```text
GCTF26{the_ink_remembers_6d14c208}
```
