# weft

| | |
|---|---|
| **Category** | Reverse Engineering |
| **Difficulty** | Hard |
| **Author** | yanganyi |
| **Phase** | Wave 1 |

**Challenge Description:**

> you will find your rhythm when you realise that even the steps backwards are part of the dance

---

## Solve script

```python
import argparse
import hashlib
from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UcError
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP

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

def recover_substitution(binary):
    with binary.open('rb') as f:
        elf=ELFFile(f);segs=[(s['p_vaddr'],s['p_memsz'],s.data()) for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
        sec=elf.get_section_by_name('.text');text=sec.data();base=sec['sh_addr']
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    entries=sorted({x.operands[0].imm for x in md.disasm(text,base) if x.mnemonic=='call' and x.operands[0].type==2 and base<=x.operands[0].imm<base+len(text)})
    for entry in entries:
        u=Uc(UC_ARCH_X86,UC_MODE_64)
        low=min(v for v,n,d in segs)&~4095;high=max(v+n for v,n,d in segs)
        u.mem_map(low,((high-low+4095)//4096)*4096)
        for v,n,d in segs:u.mem_write(v,d)
        u.mem_map(0x70000000,0x10000);u.mem_map(0x71000000,0x10000);u.mem_map(0x72000000,0x1000)
        table=[]
        try:
            for z in range(16):
                inp=b''.join(bytes([255 if z&(1<<b) else 0])*16 for b in range(4))
                u.mem_write(0x71000000,inp);u.mem_write(0x71001000,b'\xa5'*64)
                u.mem_write(0x7000fff0,struct.pack('<Q',0x72000000));u.reg_write(UC_X86_REG_RSP,0x7000fff0)
                u.reg_write(UC_X86_REG_RDI,0x71000000);u.reg_write(UC_X86_REG_RSI,0x71001000)
                u.emu_start(entry,0x72000000,count=20000)
                out=bytes(u.mem_read(0x71001000,64))
                if any(out[b*16:(b+1)*16] not in (bytes(16),bytes([255])*16) for b in range(4)):break
                table.append(sum((out[b*16]==255)<<b for b in range(4)))
        except UcError:
            continue
        if len(table)==16 and len(set(table))==16 and table!=list(range(16)):
            return table
    raise RuntimeError('substitution not found')

def solve(folder):
    table=recover_substitution(folder/'weft');inv=[table.index(i) for i in range(16)]
    data=(folder/'selvage').read_bytes();assert data[:4]==b'WFT3'
    planes=[int.from_bytes(data[872+b*16:888+b*16],'little') for b in range(4)]
    for r in reversed(range(12)):
        rec=data[8+r*72:80+r*72];v=[]
        for b,x in enumerate(planes):
            lo=x&((1<<64)-1);hi=x>>64
            if rec[4]&(1<<b):lo,hi=hi,lo
            v.append(ror(lo,rec[b],64)|(ror(hi,rec[b],64)<<64))
        old=[0]*4
        for lane in range(128):
            z=inv[sum(((v[b]>>lane)&1)<<b for b in range(4))]
            for b in range(4):old[b]|=((z>>b)&1)<<lane
        planes=[old[b]^int.from_bytes(rec[8+b*16:24+b*16],'little') for b in range(4)]
    raw=bytearray(64)
    for i in range(128):raw[i//2]|=sum(((planes[b]>>i)&1)<<b for b in range(4))<<(4*(i%2))
    key=bytes(raw[:32]);assert bytes(raw[32:])==bytes(x^((i*17+57)&255) for i,x in enumerate(key))
    n,=struct.unpack_from('<I',data,952)
    return key.hex(),crypt(data[956:956+n],hashlib.sha256(key).digest(),data[936:952]).decode()

ap=argparse.ArgumentParser();ap.add_argument('dist',type=Path);args=ap.parse_args()
key,flag=solve(args.dist);print(key);print(flag)
```

## Flag

```text
GCTF26{cut_across_the_grain_b9073d61}
```
